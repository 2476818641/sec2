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
