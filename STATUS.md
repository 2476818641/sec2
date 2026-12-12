# STATUS —— 本 fork 当前能力与验证矩阵（收官版）

> 一眼看清"现在能用什么、哪些默认开、怎么验证、还差什么"。
> 详细机理见 `MSE-EVASION.md`（MSE 规避）、`SIGNATURE-EVASION.md`（静态特征）、
> `FORK-DELTA.md`（与官方 AdaptixC2 的全部差异）。

## 1. 默认构建（无任何额外开关）= 当前最佳单 EXE

```powershell
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe
python tools\pe_normalize.py -i agent.x64.exe -o agent.final.exe --seed <随机>
```

默认生效的全部手段：

| 层 | 手段 | 开关（关闭方式） |
|---|---|---|
| 加密 | AES-128-GCM（Windows CNG），替代官方的 RC4 | 与 `pl_main.go` 成对，不可单侧关 |
| 反分析 | 反模拟器门：TSC 确定性 + mpengine 预算烧穿 | `-DNO_ANTI_EMU` |
| 行为 | 睡眠 `WaitReason=UserRequest`（`NtWaitForSingleObject`） | `-DNO_WAITREASON_MASK` |
| 行为 | **patchless AMSI/ETW**（VEH + DR0/DR1 + 辅助线程装断点，零字节修改） | `-DLEGACY_AMSI_BYTEPATCH`（旧字节补丁）/ `-DNO_AMSI_ETW_PATCH`（全关） |
| 行为 | BOF 段一次性按权限分配，不做保护属性变更 | 无（代码内固定） |
| 唯一化 | 每构建随机 API 哈希种子（`DJB2_SEED`/`STR_XOR_KEY`）、随机 nonce、随机时间戳/RICH key | 生成器自动；本地 `-Seed <N>` 复现 |
| 静态 | 去家族明文（`bcrypt.dll`/`kernelbase.dll` HdChrA 编码、`BCrypt*`/`EtwEventWrite`/`AmsiScanBuffer` 按哈希取） | 无 |
| 静态 | IAT 伪装（`bloat.cpp`：2 DLL → 5 DLL） | IAT Hiding 构建下自动为空 |
| 静态 | PE 归一化（RICH 注入 / 段名 MSVC 化 / 时间戳随机 / 校验和重算） | 由 `tools/pe_normalize.py` 做 |

## 2. 构建矩阵（全部在真 agent + 假 C2 上验证过）

```powershell
# A. 默认单 EXE（patchless 生效，导入面 5 DLL）
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe

# B. 单 EXE + IAT Hiding（空导入表；patchless 自动退化为字节补丁）
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format Exe -IatHiding

# C. 白加黑 DLL + IAT Hiding（有 .edata，供宿主调用）
.axwork\build-beacon.ps1 -Transport http -Arch x64 -Format DLL -IatHiding

# 附加开关
#   -Stomp            踩踏池（StompInit 会加载 mfreadwrite.dll 并把 .text 变成可执行池）
#   -PatchlessLegacy  退回旧的字节补丁 AMSI/ETW
#   -Seed <N>         固定 API 哈希种子（复现特定构建）
```

| 形态 | 大小 | 导入表 | 段 | 上线 + BOF |
|---|---|---|---|---|
| A 默认 EXE | 118784 | KERNEL32+msvcrt+ADVAPI32+SHELL32+USER32 | 10 | ✓ |
| B EXE + IAT Hiding | 104448 | **空** | 6 | ✓ |
| C DLL + IAT Hiding | 105472 | KERNEL32 | 7（含 `.edata`） | ✓ |

## 3. 验证协议（每次改动都跑）

```powershell
# 1) 连通性（不需要服务器）
python .axwork\probe\fakesrv.py 8443 "bof:<...>\hello.x64.o" plain 7
.\agent.final.exe
#    期望：session_key 取得 + BOF 回包 "hello from bof, int=7" + 进程存活

# 2) 静态体检
python tools\sig_audit.py agent.final.exe

# 3) 沙盒：一次只丢一种形态，记录每个引擎结论；新检出 = 回退该轮改动
```

## 4. 还差什么（按投入产出排序）

| 项 | 现状 | 下一步 |
|---|---|---|
| **PIC stager 走踩踏池** | `StompInit()` 能拿到合法模块的 `.text`（实测 `mfreadwrite.dll`），`StompExec()` 可执行位置无关代码；缺载荷 | 写一个自带 PEB 遍历 + 间接系统调用的 PIC stager，`StompExec` 执行 |
| 合成 `.pdata` | 未做 | 本地定义 `UNWIND_INFO`/`RUNTIME_FUNCTION`（与 `ntdll.h` 冲突），按 image base 换 RVA，给踩踏区注册 `RtlAddFunctionTable` |
| **睡眠掩码** | 代码在（`SleepObf*`），但**未启用**：掩码自己的登记表在 `.data/.bss`，加密它会把区域表一起加密 → 醒来读脏数据 → 崩溃（实测 1 个心跳后退出） | 把登记表放进独立段（`__attribute__((section(".maskdata")))`）并在登记时排除该段 |
| fiber/线程池 | 未做 | 用 `ConvertThreadToFiber`/`TpAllocWork` 替代 BOF 的 `CreateThread`，消 `PsSetCreateThreadNotifyRoutine` 事件 |
| callstack 伪造 / DLL 通知 blinding | 未做 | 多模块 `FF D3` gadget 池 + `LdrRegisterDllNotification` 摘链 |
| 云信誉（签名） | 不做 | 交给白加黑用宿主信誉覆盖 |

## 5. 排障速查

| 症状 | 原因 | 处理 |
|---|---|---|
| agent 启动即退、0 请求 | `ApiDefines.h` 的种子与二进制不匹配（手动改过 `hashes.py`/头文件但没重编） | 生成器的 build log 里有 `API hash seed: N`；重编或对齐种子 |
| BOF 报 `bof: rel32 out of range` | 段与 `mapFunctions` 相距 >4GB（`-DSTOMP_BOF` 时必然出现） | 不要用踩踏区承载 COFF（架构限制） |
| BOF 报 `BOF_ERROR_SYMBOL` | `$` 导入在目标模块里没有该名字 | 用 `KERNELBASE$` 或让 loader 的跨模块兜底处理（已支持） |
| 命令发出、无回显、agent 存活 | BOF 打印链路问题 | 用副作用判断（写文件 / 起进程），或开 dbg 版看 `agent_crypto.log` |
| terminate 后会话还显示在线 | `TsAgentTerminate` 只标记不删除 | 用 `/agent/remove` 删除 |
