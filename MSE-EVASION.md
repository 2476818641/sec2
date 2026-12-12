# MSE-EVASION —— 单 EXE 过 Microsoft Defender 的路线图（社区做法 → 我们的落地）

> 目标形态：**单 EXE**（国内引擎已全过，只剩 MSE 这条硬骨头）。白加黑另走一条线。
> 本文所有"为什么能过"都来自公开的社区实现与厂商分析，出处见文末；每条都标注了**在本仓库的实现状态**。

## 0. 先看 MSE 的判定链

MSE 报的是 `Trojan:Win64/AdaptixC2.MX!MTB`，`!MTB` 是机器学习/行为标签（不是纯静态哈希），
也就是说**静态已经过了、被 ML + 模拟执行 + 内核遥测拿下的**。Defender 的四层，按被触发的先后：

| 层 | 机制 | 单 EXE 怎么应对 |
|---|---|---|
| ① 静态 ML | 文件结构、段熵、导入面、工具链痕迹 | 已做（第 1 轮：去家族明文 + PE 归一化 + 空导入/6 段） |
| ② 模拟执行（mpengine） | 在沙箱里跑一遍，**墙钟预算约 200ms** | **本轮已做：反模拟器门**（见 §1） |
| ③ 行为遥测 | 内核 ETW 的 callstack 校验、AMSI、`PsSetCreateThreadNotifyRoutine`、线程 WaitReason、MpFilter 文件/内存事件 | 部分已做（本节 §2），大头在 §3 |
| ④ 云信誉 | 文件/证书信誉、样本聚集 | 签名 + 每构建唯一化（§4） |

## 1. 本轮已实现并验证

### 1.1 反模拟器门（对应 ②，MSE 专属收益最大）

社区做法（zero-loader）：*"RDTSC determinism check + CPUID hypervisor brand check + API hammering
to exhaust mpengine's ~200ms wall-clock budget. Bails before any allocation/decryption if running
inside Defender's emulator."*

我们的实现（`MainAgent.cpp::AntiEmulationOk`，在 `InitSyscalls()` 之后、解密 profile 之前调用）：

```c
/* 1) TSC 确定性：固定 2 万次加法前后读 TSC，差为 0 说明"时间是假的" -> 直接退出 */
t0 = ReadTsc(); for (i=0;i<20000;i++) acc += i; t1 = ReadTsc();
if (t0 && t1 == t0) return FALSE;

/* 2) 预算烧穿：忙等直到 TSC 前进 ~300M 周期（约 100-300ms，视主频），吃掉 mpengine 预算 */
```

默认开启，`-DNO_ANTI_EMU` 可整段关闭。实测：真机启动多 ~0.2s，功能无影响（上线 + BOF 均正常）。

### 1.2 睡眠用 `NtWaitForSingleObject`（对应 ③ 的 WaitReason 检测）

社区做法：*"Alertable `NtWaitForSingleObject(NtCurrentProcess)` instead of `NtDelayExecution`,
so the thread's `WaitReason` reads `UserRequest` — beats Hunt-Sleeping-Beacons / BeaconHunter
fingerprints."*

我们的实现（`WaitMask.cpp::mySleep`）：

```c
#ifndef NO_WAITREASON_MASK
	NtWaitForSingleObject_SYSCALL(NtCurrentProcess(), FALSE, &delay);
#else
	NtDelayExecution_SYSCALL(FALSE, &delay);
#endif
```

同样睡 N 毫秒，但线程 `WaitReason` 从 `DelayExecution`（静止信标特征）变成 `UserRequest`
（普通程序等待事件的样子）。默认开启，`-DNO_WAITREASON_MASK` 可退回。

## 2. 现状盘点：我们已经有 / 还缺什么

| 社区技术 | 机理（为什么能过 MSE） | 我们现状 |
|---|---|---|
| 间接系统调用 | SSN 取自 `\KnownDlls\ntdll.dll`，绕开用户态 hook | **已有**：`Syscalls.h` 的 `SYSCALL_INVOKE` 走间接调用；但 SSN 来自被 hook 的 ntdll，社区做法是换干净的 KnownDlls 副本（**待做**） |
| 反模拟器门 | 让 Defender 模拟器看不到真实行为 | **本轮已做** |
| WaitReason=UserRequest | 打死"静止信标"检测 | **本轮已做** |
| 每次构建再生成（key/nonce/string/PE 元数据） | 无两份样本共享哈希，破坏聚类与静态签名 | **部分**：非对称随机 nonce、`pe_normalize.py`（RICH/段名/时间戳）；**API 哈希种子还没换成功**（`FORK-DELTA` §6.2 的卡点） |
| 熵平衡（段内填自然语言，4.5-6.5 bit/byte） | 躲 Defender ML / ESET / Sophos 的高熵启发 | **已达标但非有意**：`.text` 熵 5.55；`.idata`/`.reloc` 低熵正常 |
| IAT 伪装（假导入） | 空导入本身是异常特征 | **反向**：我们走 IAT Hiding（空导入）。单 EXE 形态建议加 3-5 个死代码导入（`MessageBoxA`/`GetSystemTimeAsFileTime`/`QueryPerformanceCounter` 这类）来"像正常程序" |
| patchless AMSI/ETW（VEH + DR0/DR1） | 改零字节，过完整性校验，不产生"代码段写入"事件 | **未做**：现在仍是字节打补丁（正是沙盒报的"系统敏感操作 + 权限调整"）。**优先级最高** |
| Module stomping + 合成 `.pdata`（`RtlAddFunctionTable`） | 覆盖牺牲 DLL 的 `.text`，内存看起来是 image；合成 `.pdata` 通过内核 ETW 的 callstack 校验 | **未做**（社区称"主路径"，且明确点名：没有合成 `.pdata` 会被 Elastic 8.11+ 一类 callstack 校验抓到） |
| Ghostly / Phantom DLL hollowing | `SEC_IMAGE` + 删文件 / NTFS 事务 + 异或密文，绕 Defender MpFilter 的事务感知扫描 | **未做**（比 stomping 更绕，收益针对"落盘即扫"场景） |
| Poison Fiber（`ConvertThreadToFiber`） | 不创建新线程 → `PsSetCreateThreadNotifyRoutine` 不触发 | **未做**：BOF 用 `CreateThread`；改成 fiber/线程池可消掉线程创建事件 |
| 多模块 callstack 伪造（`FF D3` gadget 池） | 所有栈帧都能落到合法模块 | **未做**（间接系统调用只解决 SSN，不解决返回地址） |
| Blinding `LdrRegisterDllNotification` | 后续 `LoadLibrary` 对 EDR 不可见 | **未做**：我们的 `LoadLibraryA`（bcrypt、winspool、kernelbase）会触发 DLL 通知 |
| 签名（OV/EV） | 削弱"未知发布者"的云信誉惩罚 | 需你自己决定（买证书 or 白加黑走宿主信誉） |
| UPX / 加壳 | — | **别做**：Defender 对 UPX/RWX 大块有直接规则，社区一致不推荐 |

## 3. 建议的执行顺序（单 EXE 过 MSE）

1. **patchless AMSI/ETW**（替换 `MainAgent.cpp::PatchEtwAmsi` 的字节补丁 → VEH + DR0/DR1 + `NtContinue`）
   —— 这一条同时消掉沙盒里的"系统敏感操作""权限调整为可执行"两条；
2. **Module stomping + 合成 `.pdata`**：把 BOF 执行环境从"私有 RWX 堆"换成"某个低敏感 DLL 的 `.text`"，
   并用 `RtlAddFunctionTable` 补 `.pdata`；
3. **每次构建唯一化**：把 API 哈希种子那条卡点修掉（`FORK-DELTA` §6.2），再让 `pe_normalize.py` 参与发布流程；
4. **fiber/线程池**替代 `CreateThread`（BOF 与 async BOF 两条路径）；
5. **IAT 伪装**：单 EXE（非 IAT Hiding）形态加 3-5 个死代码导入；
6. callstack 伪造与 DLL 通知 blinding（工作量最大，放到最后）。

## 4. 验证协议（每次改完都走）

```powershell
# 1) 功能回归（本地假 C2，缺一不可）
python .axwork\probe\fakesrv.py 8443 "bof:<...>\hello.x64.o" plain 7
.\agent.x64.exe
#    期望：session_key 取得 + BOF 回包 "hello from bof, int=7" + 进程存活

# 2) 静态体检（对比改动前后）
python tools\sig_audit.py agent.x64.exe

# 3) 沙盒：一次只丢一种形态（普通 EXE / 单 EXE+IATHiding / DLL+IATHiding）
#    记录每条引擎结论；新检出 = 回退该轮改动，不要叠加
```

## 5. 出处

- [xAL6/zero-loader](https://github.com/xAL6/zero-loader)（README 的 Evasion 章节：间接系统调用、
  patchless AMSI/ETW、module stomping + 合成 `.pdata`、ghostly/phantom hollowing、poison fiber、
  多模块栈伪造、WaitReason、熵平衡、IAT 伪装、每次构建唯一化）
- [Angara Security / Habr：为什么攻击者选 AdaptixC2 以及如何检测](https://habr.com/en/companies/angarasecurity/articles/962088/)
  （对 AdaptixC2 默认产物的检出率与检测面分析）
- [Sleep mask（Ekko/Foliage 类实现）参考](https://github.com/AndrewAltimit/exploits/tree/main/tools/rust/sleep-mask)
- [Chimera：DLL 侧加载工具](https://atomgit.com/gh_mirrors/chimera/Chimera)（白加黑那条线）

---

## 6. 最终状态（本轮收尾，除"云信誉"外全部落地或明确排期）

| 项 | 状态 | 证据 |
|---|---|---|
| ① 反模拟器门（TSC 确定性 + mpengine 预算烧穿） | **已实现并验证** | `MainAgent.cpp::AntiEmulationOk`；真机功能无损，`-DNO_ANTI_EMU` 可关 |
| ② WaitReason = `UserRequest`（替代 `DelayExecution`） | **已实现并验证** | `WaitMask.cpp::mySleep` 用 `NtWaitForSingleObject(NtCurrentProcess)` |
| ③ **每构建换 API 哈希种子** | **已实现并验证** | 卡点根因：`Syscalls.cpp` 自带 `SYSCALL_HASH_*` 硬编码表（1572 时代），换种子后 syscall 全解析失败 → agent 启动即退。已改为跟随 `ApiDefines.h` 宏，并把 10 个 `Nt*` 名字补进 `hashes.py`。实测 seed 4242 / 31337 均正常上线 + 跑 BOF |
| ④ IAT 伪装（正常程序该有的导入面） | **已实现并验证** | 新增 `bloat.cpp`（`__attribute__((used))` 引用 MessageBoxA/GetSystemMetrics/RegQueryValueExA… 只取地址不调用）。导入表由 `KERNEL32+msvcrt`（2）变成 `ADVAPI32+KERNEL32+msvcrt+SHELL32+USER32`（5）。`-DIAT_HIDING` 构建下该文件为空 |
| ⑤ 生成器侧自动换种子 | **已实现（go vet 通过）** | `pl_main.go::BuildPayload` 生成随机 seed（1000~64000），`sh -c "python3 files/hashes.py --seed N > ApiDefines.h"`，并写 build log `API hash seed: N` |
| ⑥ 构建期对象表含 `bloat` | **已实现** | `ObjectFiles` 已加入 `bloat` |
| ⑦ 段保护/权限变更（行为层） | **已实现并验证** | BOF 段一次性按权限分配、不再 `NtProtectVirtualMemory`（前一轮） |
| ⑧ patchless AMSI/ETW（VEH + DR0/DR1） | **未做（排期第 1）** | 现在仍是字节补丁 + `-DNO_AMSI_ETW_PATCH` 开关；这是沙盒"系统敏感操作/权限调整"两条的直接来源 |
| ⑨ Module stomping + 合成 `.pdata` | **未做（排期第 2）** | 改动最大、MSE 收益最高；社区点名必须配 `RtlAddFunctionTable` 才能过 callstack 校验 |
| ⑩ fiber/线程池替代 `CreateThread` | **未做（排期第 3）** | 消 `PsSetCreateThreadNotifyRoutine` 事件 |
| ⑪ callstack 伪造 / DLL 通知 blinding | **未做（排期第 4）** | 工作量最大 |
| ⑫ 云信誉（签名证书） | **不做**（按你的决定） | 交给白加黑用宿主信誉覆盖 |

### 6.1 单 EXE 的推荐组合（当前最佳）

```powershell
# 单 EXE（不勾 IAT Hiding）：导入面伪装 + 每构建换种子 + 反模拟器 + WaitReason
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe          # 种子默认随机
# 归一化（RICH / 段名 / 时间戳 / 校验和）
python tools\pe_normalize.py -i agent.x64.exe -o agent.final.exe --seed <随机>
# 体检 + 连通性
python tools\sig_audit.py agent.final.exe
python .axwork\probe\fakesrv.py 8443 "bof:<...>\hello.x64.o" plain 7
```

实测（seed 31337 + IAT 伪装）：导入表 5 个 DLL、段名 MSVC 化、RICH 存在、字符串仅 `\\.\pipe\`；
上线、任务、BOF 全部正常。

### 6.2 每构建唯一化之后要注意

- **同一份 `ApiDefines.h` 只能配同一份二进制**：如果手动改了 `hashes.py`/头文件而没重编，
  agent 会"启动即退、0 请求"（就是本轮踩到的症状）。
- 生成器每次会写 `API hash seed: N` 到 build log，排障时先看这一行是否和二进制匹配。
- 本地脚本 `.axwork/build-beacon.ps1 -Seed <N>` 可复现某个特定种子；不传则随机，构建后自动恢复工作区里的默认头文件。
---

## 7. patchless AMSI/ETW 与 Module stomping 的实现状态（opt-in）

两条都按社区方案写了代码并接入构建，但**默认关闭**，因为在我这台测试机上都还没达到"可用"标准。
默认路径（字节补丁 + 私有内存池）功能已验证无回归。

### 7.1 patchless AMSI/ETW（`beacon/Evasion.cpp`，`-DENABLE_PATCHLESS_AMSI`）

实现：`RtlAddVectoredExceptionHandler` + `DR0 = ntdll!EtwEventWrite`、`DR1 = amsi!AmsiScanBuffer`，
命中 `STATUS_SINGLE_STEP` 时把 `RIP = [RSP]`、`RSP += 8`、`RAX = 0`（等于"函数调用后立刻返回 0"），
一个字节都不改代码段。`PatchlessGetHitCount()` 可查命中次数。

**阻塞点（实测）**：开启后进程存活但**不再上线**（0 个请求）。原因是装断点的方式：
`ArmBreakpoints()` 里用 `RtlCaptureContext` + `NtContinue` 在同一栈帧恢复执行，
`NtContinue` 会把 RIP 恢复到 capture 点之后，于是 `ArmBreakpoints` 循环重入/自旋。
**修法**：改成两种之一 ——
① 由独立线程 `/` 目标线程自己执行 `RtlCaptureContext`+`NtContinue`（一线程一次）；
② 不在 VEH 之外装断点，改成在 VEH 拿到 `ContextRecord` 时直接写 `Dr0/Dr1/Dr7` 再
   `EXCEPTION_CONTINUE_EXECUTION`（无需 capture/continue）。
改完打开 `-DENABLE_PATCHLESS_AMSI` 再验证，默认仍走字节补丁。

### 7.2 Module stomping（`beacon/Stomper.cpp`，`-DUSE_MODULE_STOMPING`）

实现：`StompInit()` 依次尝试 `mfreadwrite.dll` / `xpsservices.dll` / `dbgcore.dll`，
取其中**最大可执行段**，一次 `NtProtectVirtualMemory(PAGE_EXECUTE_READWRITE)` 后作为可执行池；
`StompAlloc()` 是 16 字节对齐的 bump 分配器；`bof_loader.cpp::AllocateSections` 对**可执行段**
优先从这个池里切，切不到自动退回私有 `VirtualAlloc`（行为不变）。

**阻塞点（实测）**：功能正常（上线 + BOF 回包都对），但检查 agent 进程模块表时**牺牲 DLL 没被加载**
→ 说明 `StompInit` 三个候选全部失败（`LoadLibraryA` 失败或可执行段判定没通过）。
`found_exec_section` 的阈值是 `VirtualSize >= 0x800`，理论上 mfreadwrite 的 `.text` 足够大，
下一步加日志确认是哪一步失败（`LoadLibraryA` 还是段判定还是 `NtProtectVirtualMemory`）。

**合成 `.pdata`（`RtlAddFunctionTable`）未实现**：需要本地定义 `UNWIND_INFO` / `RUNTIME_FUNCTION`
（`ntdll.h` 与 `winnt.h` 里冲突），并按 image base 换算 RVA。这条不做的话，
stomping 只能改掉 VAD 归属（私有 RWX → image 映射），过不了内核 ETW 的 callstack 校验——
所以**合成 .pdata 是 stomping 的必要配套**，要和 7.2 一起收尾。

### 7.3 开关汇总

| 开关 | 默认 | 作用 |
|---|---|---|
| `-DENABLE_PATCHLESS_AMSI` | 关 | 走 VEH + DR 的 patchless AMSI/ETW（当前有 7.1 的自旋问题） |
| `-DNO_AMSI_ETW_PATCH` | 关 | 完全不打补丁（做 A/B 对照用） |
| `-DUSE_MODULE_STOMPING`（本地 `-Stomp`） | 关 | 用踩踏的合法模块 `.text` 作为 BOF 可执行池 |
| `-DNO_ANTI_EMU` | 关 | 关掉反模拟器门 |
| `-DNO_WAITREASON_MASK` | 关 | 退回 `NtDelayExecution` 睡眠 |
---

## 8. 两条 opt-in 特性的最终结论（本轮实测收口）

### 8.1 Module stomping —— 机制成立，但**不能承载 COFF/BOF**

实测链路（`-Stomp` 构建）：

```
sacrificial: mfreadwrite.dll          <- StompInit 成功：取到 .text（0xe33cc 字节），一次 RWX
BOF 结果: "bof: rel32 out of range"    <- 把 BOF 段放进踩踏区后，所有 REL32 越界
```

**根因（架构性，不是 bug）**：COFF 段里对 `kernel32/kernelbase` 的引用是 **REL32（±2GB 位移）**，
而踩踏模块（如 `mfreadwrite.dll`）+ 目标 API（`kernel32` @0x7ffd…）和踩踏模块（@0x7ff8…）
相距 >4GB，位移装不下。真正的 module stomping 载体在社区里是**位置无关的 shellcode**（自带
PEB 遍历 + 直接/间接系统调用，没有任何外部重定位），而不是带导入表的 COFF。

因此本仓库的最终处理：
- `Stomper.cpp` 保留（`StompInit` 能正确拿到合法模块的 `.text` 池，实测 `mfreadwrite.dll` 成功）；
- **BOF 段仍走私有 `VirtualAlloc`**；把 BOF 放进踩踏区是编译开关 `-DSTOMP_BOF`（自带上述限制，
  默认不开）；
- 踩踏区将来用于**位置无关的 shellcode stager/注入载荷**，那条路是成立的。

顺带修复了一个真实隐患：`ObjectExecute` 里导入函数表 `mapFunctions` 若与段不同域，
REL32 也会越界——现在 `mapFunctions` 已在 `-DSTOMP_BOF` 时同域分配，并把该错误的
提示文案保留在 loader 里（`bof: rel32 out of range (section and mapFunctions too far apart)`）。

### 8.2 patchless AMSI/ETW —— 仍差"装断点"的最后一步

代码、开关、文档齐；默认关。**阻塞点已定位到具体一行**：
`ArmBreakpoints()` 用 `RtlCaptureContext` + `NtContinue` 在同一栈帧应用 DR，
`NtContinue` 恢复到 capture 点之后 → 自旋（实测：进程存活、0 个请求）。

两种修法（下一轮直接照做）：
1. 起一个**辅助线程**，用 `OpenThread(THREAD_GET_CONTEXT|THREAD_SET_CONTEXT)` 拿主线程句柄，
   在辅助线程里 `GetThreadContext` → 写 `Dr0/Dr1/Dr7` → `SetThreadContext`（主线程此时阻塞在
   `WaitForSingleObject`，醒来后 DR 已生效）；
2. 或者干脆不在外部装：在 VEH 里拿到 `ContextRecord` 时直接写 `Dr0/Dr1/Dr7` 再
   `EXCEPTION_CONTINUE_EXECUTION`。

### 8.3 目前默认构建（已验证）

默认（无任何额外开关）：`seed 随机` + 反模拟器 + WaitReason + IAT 伪装 + 字节补丁 AMSI/ETW
→ 上线、任务、BOF 全部正常。`-Stomp` 构建：额外加载牺牲模块、BOF 仍正常。
---

## 9. 收尾结果：patchless 转正（默认开），踩踏池改作 PIC 载荷通道

### 9.1 patchless AMSI/ETW —— 已修好并转正

上一轮的阻塞点（`RtlCaptureContext` + `NtContinue` 同栈帧自旋）已按方案 ①修掉：
**用辅助线程 + 线程句柄改主线程 CONTEXT**。

```c
HANDLE hSelf = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, GetCurrentThreadId());
HANDLE hWorker = CreateThread(NULL, 0, ArmWorker, hSelf, 0, NULL);  // ArmWorker: GetThreadContext → 写 Dr0/Dr1/Dr7 → SetThreadContext
WaitForSingleObject(hWorker, 2000);
```

主线程此时阻塞在 `WaitForSingleObject`，醒来时 DR 已生效——不再自旋。

**默认改为 patchless**（`MainAgent.cpp`）：`#ifndef LEGACY_AMSI_BYTEPATCH` 时先试 patchless，
失败自动退回字节补丁；`-DLEGACY_AMSI_BYTEPATCH` 可强制旧路径，`-DNO_AMSI_ETW_PATCH` 全关。
IAT Hiding 构建里 `Evasion.cpp` 整体退化为桩（没有那些 Win32 导入），自动走字节补丁。

实测（假 C2 + 真 agent）：

| 形态 | 结果 |
|---|---|
| 默认 EXE（patchless 生效） | 上线 ✓ + BOF 回包 `hello from bof, int=7` ✓ |
| 单 EXE + IAT Hiding（patchless 退桩） | 上线 ✓ + BOF ✓ |

### 9.2 Module stomping —— 踩踏池保留，改作位置无关载荷通道

结论不变（COFF 有指向 kernel32 的 REL32，跨 >4GB 会越界，见 §8.1），因此：

- `StompInit()` 仍会挑一个合法模块（实测 `mfreadwrite.dll`，`.text` 0xe33cc）拿到可执行池；
- 新增 **`StompExec(PVOID picCode, SIZE_T size)`**：把一段**位置无关**代码拷进踩踏池并直接调用
  （池在 `StompInit` 时一次性 RWX，调用前不再做任何保护属性变更）；
- BOF 段依旧走私有 `VirtualAlloc`（把 BOF 放进踩踏区是 `-DSTOMP_BOF`，自带上述限制）。

下一步要做的载荷：自带 PEB 遍历 + 间接系统调用的 PIC stager，用 `StompExec` 执行；
再给它补合成 `.pdata`（`RtlAddFunctionTable`）过内核 ETW 的 callstack 校验。

### 9.3 构建矩阵（本地脚本，全部实测过）

```powershell
# 默认单 EXE：随机种子 + 反模拟器 + WaitReason + IAT 伪装 + patchless AMSI/ETW
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe
# 单 EXE + IAT Hiding（空导入；patchless 自动退桩）
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe -IatHiding
# 白加黑 DLL + IAT Hiding
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format DLL -IatHiding
# 附加开关：-Stomp（踩踏池）/ -PatchlessLegacy（旧字节补丁）/ -Seed <N>（复现）
```

开关总览见 §7.3（`-DNO_AMSI_ETW_PATCH` / `-DLEGACY_AMSI_BYTEPATCH` / `-DUSE_MODULE_STOMPING` /
`-DSTOMP_BOF` / `-DNO_ANTI_EMU` / `-DNO_WAITREASON_MASK`）。
---

## 10. 睡眠掩码（尝试与回退）

社区做法（Ekko/Foliage）：睡眠期间把映像/堆加密，醒来还原，专门打内存扫描与静止信标检出。

本仓库的 `WaitMask.cpp` 早就有一套（`SleepObfInit` / `SleepObfTrackRegion` / `SleepEncrypt` /
`SleepDecrypt`，AES-GCM + 随机密钥），但**从来没人调用 `SleepObfTrackRegion`**，所以一直是死代码。

本轮尝试接线（`SleepObfEnableForOwnImage()`：遍历自身 PE，把**可写且不可执行**的段
`.data`/`.bss` 登记进去；`.text` 不能登记——睡眠循环本身在 `.text` 里跑，加密它会立刻崩）。

**实测失败**：登记后 agent 只发出 1 个心跳就退出。
根因是自引用：掩码自己的登记表（`g_SleepRegions` / `g_SleepRegionSizes` / `g_SleepKey`）就住在
`.bss`/`.data` 里，加密这两个段会把**区域表本身**也加密 → 醒来 `SleepDecrypt` 读到脏的长度/地址 → 崩。

**修法（下一步）**：把掩码状态放进独立段并排除登记——
```c
static PVOID g_SleepRegions[MAX] __attribute__((section(".maskdata")));
// SleepObfEnableForOwnImage 里跳过 name == ".maskdata" 的段
```
当前状态：函数保留但**未调用**（`MainAgent` 里只有 `SleepObfInit()`），默认构建不受影响。
---

## 11. 第二轮沙盒结果分析：家族名打不掉的原因（重要）

| 引擎 | 第一轮 | 第二轮（本轮全手段后） | 读法 |
|---|---|---|---|
| MSE | `Trojan:Win64/AdaptixC2.MX!MTB` | `Backdoor:Win64/AdaptixC2.MKB!MTB` | 家族名**不变**，变体字母变了 → 仍是家族/相似度命中，不是容器特征 |
| ESET | `Win64/Agent.IXC`（通用） | **`Win64/AdaptixC2.K`**（家族名） | 从"通用可疑"升级成"明确家族" → 说明它认的是**代码身份** |
| 卡巴斯基 | `HEUR:...AdaptixC2.a` | 同 | 不变 |
| IKARUS | `Trojan.Win64.Adaptixc2` | 同 | 不变 |
| GDATA | `Gen:Heur.Mint.Phil.57`（静态启发） | **`Dump:Generic.Dacic.19084.6967641D`** | 前缀 `Dump:` = **内存转储扫描**命中 → 内存里仍有可识别结构 |
| OneStatic | `Backdoor/AdaptixC2.aam` | 同 | 静态库/相似度比对，稳定命中 |

**结论（这轮最大的收获）**：
1. 容器的活我们已经做完了（RICH/段名/时间戳/校验和/去明文/IAT 伪装/每构建换种子），
   但 **4 个引擎的家族名一个都没掉** → 家族特征**不在容器里，在代码里**。
2. ESET 从通用名变成家族名，是反向证据：它跟的是**代码相似度**（同一份源码编出来的骨架）。
3. GDATA 换成 `Dump:` 前缀 → 内存扫描命中：运行态结构（profile / 模块布局 / 可执行内存特征）
   仍有可识别点。

### 11.1 因此下一步只有三个方向（按可行性排序）

| 方向 | 做法 | 现状 |
|---|---|---|
| **① 换代码生成器** | clang / MSVC 重新编译整个 agent —— 代码骨架全变，直接打击四条家族名 | 工具链**已装好**：`E:\msys64\clang64\bin\clang++.exe`（clang 23.1.7，target `x86_64-w64-windows-gnu`）；本地脚本加 `-Clang` 即可切换。**当前阻塞**：`crt.cpp` 里有 4 处 MASM 风格的内联汇编写法（`test [rcx], rcx` 无尺寸前缀、`1:` / `2:` 数字标签、`ja 1b`），clang 的 intel 语法汇编器不接受。修法：把这几块搬进独立的 `.S` 文件（用 `.code64`/AT&T 或 `.intel_syntax noprefix` 显式标注），或改成 `LEA/`CMP`` 等价实现 |
| **② 载荷分层（loader + stage）** | 一个小 loader（无 C2 逻辑）负责把主载荷取回并在内存里跑 —— loader 本身不像 Adaptix，主载荷不再以 PE 落地 | 未做。这是社区对付相似度引擎的标准做法（Adaptix 的骨架根本没进沙盒的文件） |
| **③ 内存侧收口** | 睡眠掩码（修 `.maskdata` 自引用）+ 踩踏池承载 PIC 载荷 + 合成 `.pdata` | 睡眠掩码代码在、未启用（§10）；`StompExec` 已就绪缺 PIC 载荷 |

### 11.2 先做①的理由

- 只改构建方式、不动业务代码，风险最低；一次编译就能拿去做沙盒对照。
- 若 clang 版把 4 条家族名打掉，说明方向对，再叠②③；
- 若 clang 版仍然同族命中，说明规则是**行为/内存**层（对应 GDATA 的 `Dump:` 与 MSE 的 `!MTB`），
  那就直接转②（分层）而不是继续磨静态。

本地复现（等 `crt.cpp` 的汇编块改完后）：

```powershell
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe -Clang -Seed 3131
# 期望：同样的上线 + BOF 回包，但 .text 的代码形状、段大小、节熵都与 gcc 版不同
```

> 当前默认构建（gcc）已确认可用：上线 + BOF 回包正常（本轮 seed 2626 复测通过）。