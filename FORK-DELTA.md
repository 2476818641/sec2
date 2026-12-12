# FORK-DELTA —— 本 fork 相对**官方 AdaptixC2** 的差异清单

> **基准**：`https://github.com/Adaptix-Framework/AdaptixC2` 的 `main` 分支（不是本 fork 的历史版本）。
> 本文所有「上游」都指官方原版代码；「fork 基线」指本仓库在开始修改之前的状态 —— 那也是官方代码的一份拷贝，
> 但已被前人改动过几处，这类回归单独列在第 5 节与第 6 节。
>
> 本次核对过的官方文件（行号以核对时 main 为准）：
> `beacon/Crypt.cpp`、`beacon/MainAgent.cpp`、`beacon/bof_loader.cpp`、`beacon/ConnectorHTTP.cpp`、
> `beacon/ProcLoader.cpp`、`beacon/beacon_functions.cpp`、`beacon/utils.cpp`、
> `extenders/beacon_agent/pl_main.go`。

## 0. 差异分三类

| 类别 | 含义 | 章节 |
|---|---|---|
| **A. 有意替换** | 本 fork 主动换掉官方实现 | §1（加密）、§8.1 |
| **B. 上游缺陷 → fork 修复** | 官方代码本身有 bug，本 fork 修掉 | §6、§7、§8.2-8.5 |
| **C. 基线回归 → 恢复/改进** | 官方没问题，是本仓库历史提交改坏的 | §2、§3、§4、§5 |

---

## 1. 【A】加密：官方 RC4 → 本 fork AES-128-GCM（Windows CNG）

| 项 | 官方 AdaptixC2 | 本 fork |
|---|---|---|
| Agent `beacon/Crypt.cpp` | 纯 RC4，全文只有 `RC4Init` / `RC4EncryptDecrypt` / `EncryptRC4` / `DecryptRC4` | 动态解析 `bcrypt.dll`，`BCryptEncrypt/BCryptDecrypt` + `BCRYPT_CHAINING_MODE = BCRYPT_CHAIN_MODE_GCM`，报文 `nonce(12) ‖ ciphertext ‖ tag(16)` |
| Extender `pl_main.go` | `RC4Crypt(data, key)`：`Encrypt()` / `Decrypt()` / profile 参数加密都是 RC4 | `AESGCMEncrypt` / `AESGCMDecrypt`（Go 标准库 GCM） |
| 加解密位置 | **原地**：`ConnectorHTTP::Exchange()` 里 `EncryptRC4(plainData,…)` / `DecryptRC4(dataPtr,…)`（官方 ConnectorHTTP.cpp:444/455），缓冲区地址与长度都不变 | `Exchange()` 解密到**新缓冲**，`recvData` 换指向明文（由此带出 §5.2 的连带问题） |
| 完整性 | RC4 无 MAC，密文被篡改 agent 无感 | GCM 标签校验，篡改即解密失败 |
| 现状 | RC4 早已被废弃 | AES-GCM 是当前标准做法 |

**迁移影响（重要）**

1. **跨版本不兼容**：本 fork 的 server 只认 AES-GCM agent；官方 agent/官方 server 与本 fork 互不通。生成 agent 必须用本 fork 的 server。
2. profile 生成（`GenerateProfiles` 里的 `cryptParams`）也已改成 AES-GCM，profile 与 agent 必须同源。
3. `-DIAT_HIDING`（`-nostdlib`）构建仍为空导入表：`bcrypt.dll` 是运行期 `LoadLibraryA` 取的，不进 IAT。
4. 需要 `_WIN32_WINNT >= 0x0600`（`Crypt.cpp` 里已 pin；`bcrypt.h` 缺 GCM 常量时 `#error` 直接失败）。
5. 合并上游时：`Crypt.cpp` 与 `pl_main.go` 的 `Encrypt/Decrypt` **必须成对**，只换一边 = 全网掉线。

自检夹具：`src_beacon/tests/crypt_selftest.cpp`（`make crypto-selftest`）—— NIST SP800-38D、FIPS-197 向量、与 Go `crypto/aes` 的互操作 blob、往返测试。

---

## 2. 【C】profile 解密失败 fail-closed

| | 官方 | 本 fork |
|---|---|---|
| `beacon/AgentConfig.cpp` | 解密失败后继续按"原文当配置"解析 | 新增 `BOOL configValid`（结构体首成员）；失败置 FALSE 并释放中间缓冲 |
| `beacon/MainAgent.cpp` | 无 | `if (!g_Agent->config->configValid) return 0;` |

原因：失败时把密文当字段解析会得到随机的 `sleep`／服务器地址，表现为"agent 上线后行为随机"。
另外 `download_chunk_size` 默认 `0x19000`（DNS 传输 `0x8000`）。

## 3. 【C】`sleep_delay == 0` 除零

官方 `MainAgent.cpp:85` 直接 `Sleep(..., config->sleep_delay, config->jitter_delay, …)`，`sleep=0` 时等待逻辑里的取模/除法会崩。本 fork 加了零值保护。

实测（profile `sleep=0`）：改前 agent 启动即退出（0 个请求），改后 25 秒内 21944 个请求。

## 4. 【C】匿名管道读取的空数据分配

官方 `utils.cpp::ReadDataFromAnonPipe`：`MemAllocLocal(0)` 起手，循环里按需 `MemReallocLocal`，末尾返回该指针 —— 无数据时也返回一个非 NULL 的空分配，调用方每轮心跳泄漏一次。本 fork 在 `*bufferSize == 0` 时释放并返回 NULL。

## 5. 【C】HTTP 传输两处

### 5.1 心跳头缺 CRLF

官方 `ConnectorHTTP.cpp::SetProfile`（:100-110）：

```c
CHAR* HttpHeaders = LocalAlloc(LPTR, param_length + enc_beat_length + headers_length + 5);
memcpy(HttpHeaders, profile.http_headers, headers_length);
memcpy(HttpHeaders + index, profile.parameter, param_length);   /* ← 直接接在后面 */
```

`http_headers` 没有结尾换行时，`X-Session:` 会粘到上一行（抓包实测 `...urlencodedX-Session: <b64>`），部分服务端会直接忽略这个头。

本 fork：分配 `+5 → +7`，先补 `\r\n` 再拼头，实测变成独立行。

### 5.2 `ans_pre_size` / `ans_size` 窗口（**"只有第一条命令有回显"的根因**）

| | 官方 | fork 基线（改坏的地方） | 本 fork 现状 |
|---|---|---|---|
| 语义来源 | listener 每个响应都带 `page-payload` 页面外壳（`beacon_listener_http/pl_transport.go`：`ReplaceAll(page, "<<<PAYLOAD_DATA>>>", responseData)`）；agent 用 `ans_pre_size`（前缀长）/ `ans_size`（前后缀总长）跳过外壳 | 同 | 同 |
| 解密方式 | RC4 **原地**（`Exchange` 里 `DecryptRC4(dataPtr, dataSize, …)`），指针与长度不变 → 窗口参数**每次响应都有效** | 改成 AES-GCM 后解密到新缓冲，却保留了"窗口针对原始缓冲"的假设，于是干脆把 `ans_pre_size = ans_size = 0` 清零 | 新增 `BOOL recvIsPlain`：`SendData()` 置 FALSE；`RecvData()/RecvSize()` 仅在该标志为 FALSE 时套用窗口；`Exchange()` 成功后置 TRUE |
| 后果（基线） | — | 第一个响应能解密，之后所有响应把整页当负载，GCM 校验失败 → 任务再也收不到 | 每次响应都正确跳过外壳 |
| 复现 | — | 假 listener（响应包页面）连发三条命令：只有第 1 条有输出 | 三条依次 ack + output + finished |

**合并上游注意**：自定义 connector 若也维护 `ans_*`，必须区分"页面缓冲"和"已解密明文缓冲"两种状态，不能简单清零。

---

## 6. 【B+C】BOF / COFF 加载器

官方 `bof_loader.cpp` 的分配与保护：

```c
/* 官方 :160  段 */
VirtualAlloc(NULL, SizeOfRawData, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
/* 官方 :337  导入函数表 */
VirtualAlloc(NULL, MAP_FUNCTIONS_SIZE, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
```

fork 基线把它改成"普通 RW 分配 + 事后 `PAGE_EXECUTE_READ`"，由此引出两个必崩问题。本 fork 现在：

| # | 位置 | 官方 | 本 fork | 为什么 |
|---|---|---|---|---|
| 6.1 | `AllocateSections` | `MEM_TOP_DOWN` + 全段 `PAGE_EXECUTE_READWRITE` | 去掉 `MEM_TOP_DOWN`；可执行段 `PAGE_EXECUTE_READWRITE`，数据段 `PAGE_READWRITE` | 段与 `mapFunctions` 相距 >4GB 时所有 `REL32` 重定位越界 → **整个 BOF 静默不执行**；数据段只读会让 BOF 写全局变量时访问违例（打死 agent） |
| 6.2 | `ObjectExecute` | 表用 `MEM_TOP_DOWN` + RWX | `mapFunctions` 重定位前后都保持 `PAGE_READWRITE` | 重定位就是往这张表写函数指针；它是纯数据表，不需要执行权限 |
| 6.3 | `ProcessRelocations` 的 REL32 越界分支 | 静默 `return FALSE` | 打印 `bof: rel32 out of range (section and mapFunctions too far apart)` | 否则线上表现为"点了没反应" |
| 6.4 | `beacon_functions.cpp::BeaconPrintf` | `vsnprintf(NULL, 0, fmt, args)`，`length == -1` 直接 `return`（官方 :170） | 先格式化到 1KB 栈缓冲；`need >= sizeof(small)` 时按返回值精确重来 | msvcrt 旧语义返回 -1，会把**所有** BOF 输出吞掉 |
| 6.5 | `FindProcBySymbol` | 只在自己请求的模块里按 djb2 哈希找，失手即 `BOF_ERROR_SYMBOL` | 哈希 → `GetProcAddress` → **跨模块兜底链** kernelbase → kernel32 → advapi32 → ntdll | 实测平台事实：`kernel32!ImpersonateNamedPipeClient` / `RevertToSelf` 的名字**根本不存在**（`GetProcAddress` 直接 NULL），只有 kernelbase 有；BOF 生态习惯写 `KERNEL32$Xxx`，不兜底就一票否决 |
| 6.6 | 入口符号 | x64 `go`，x86 补 `_` 前缀 | 未改 | — |

**合并上游必查**：`AllocateSections`、`ObjectExecute`（mapFunctions 的分配与保护）、`ProcessRelocations`（REL32 分支）、`FindProcBySymbol`、`BeaconPrintf`。上游若重写这几处，上述修复要重做。

> 说明：官方把**所有段**都设成 RWX。本 fork 改为"执行段 RWX / 数据段 RW"，是可选加固（减少可写可执行页），不影响 BOF 行为；若要完全对齐官方语义，把 6.1 的 prot 改成恒定 `PAGE_EXECUTE_READWRITE` 即可。

## 7. 【B】符号解析（`ProcLoader.cpp`）

| # | 官方 | 本 fork |
|---|---|---|
| 7.1 | 转发导出分支：apiset 走 `GetProcAddress`，其余走 djb2 哈希递归（官方 :115-119） | 一律先 `GetProcAddress(forwardModule, funcName)`，失败再退回哈希 |
| 7.2 | 直接调用 `ApiWin->GetProcAddress` | **先判空**：`ApiLoader.cpp` 解析同批符号时 `ApiWin->GetProcAddress` 自身可能尚未赋值（`ApiLoader.cpp:115` 才赋值），未判空会导致 **agent 启动即崩**（本次实测踩到：进程瞬间消失） |

夹具：`src_beacon/tests/test_symres.cpp` —— 不依赖 agent/C2，直接链 `ProcLoader.cpp + utils.cpp`：

```bash
g++ -O1 -std=c++17 -D_NO_NTDLL_CRT_ -D_WIN32_WINNT=0x0600 \
    -o tests/test_symres.exe tests/test_symres.cpp beacon/ProcLoader.cpp beacon/utils.cpp \
    -I beacon -w
./tests/test_symres.exe     # 期望最后一行 RESULT: PASS (failures=0)
```

## 8. 【A/B】Extender 侧

| # | 文件 | 官方 | 本 fork |
|---|---|---|---|
| 8.1 | `beacon_agent/pl_main.go` | `Encrypt/Decrypt` = `RC4Crypt`；profile 参数同样 RC4 | `AESGCMEncrypt/AESGCMDecrypt`（与 §1 配套） |
| 8.2 | 同上 | 无 | `COMMAND_PS_RUN` 的 ack 解析结果打到 agent 控制台：`[diag] ps run ack: task=… pid=… output=0\|1 prog=…`；解析失败时打印剩余字节数 |
| 8.3 | 同上 | `_ = Ts.TsAgentTerminate(...)` 吞掉错误 | 成功/失败都写控制台（`Terminate(…) acknowledged/failed`） |
| 8.4 | 同上 | 无 | `ProcessData` 解析失败打印 `beacon reply rejected: size header says %d bytes, payload carries %d` |
| 8.5 | `gopher_agent/pl_main.go` | `fmt.Println(profileString)` 会把 profile + 密钥写进服务器日志 | 已删除 |

## 9. 新增测试夹具

| 文件 | 用途 | 依赖 |
|---|---|---|
| `src_beacon/tests/crypt_selftest.cpp` | AES-GCM 标准向量 + Go 互操作 + 往返 | 无（`make crypto-selftest`） |
| `src_beacon/tests/test_symres.cpp` | `GetSymbolAddress` / 跨模块兜底链 | 无（直接链 `ProcLoader.cpp` + `utils.cpp`） |

## 10. 构建与部署

| 项 | 说明 |
|---|---|
| Go | 官方用 Go 1.25.4 + `GOEXPERIMENT=jsonv2,greenteagc`；extender 是 `-buildmode=plugin` 的 `.so`，**必须与 server 用同版本编译** |
| mingw | agent 与 BOF 都用 msys2 mingw64（GCC 15.x）；BOF 参数见 `potato-kit` 仓库 `scripts/build.sh` |
| 32 位 | 需要 `i686-w64-mingw32-gcc`；本机没装时走 CI（`potato-kit` 的 workflow 已覆盖 x86） |
| **部署顺序** | §1/§5/§6/§7 全在 **agent 侧**：改完必须 **重新生成 agent** 才生效，只重启 server 无效 |

---

## 附：已知未修项

| 项 | 现状 | 影响 |
|---|---|---|
| `BOF_ERROR_*` 不回传 | agent 侧 `BeaconOutput(BOF_ERROR_X, NULL, 0)` 因 `data == NULL` 直接 return（`beacon_functions.cpp`），错误类型到不了 extender | BOF 符号/解析失败时只能靠 `[diag]` 或夹具排查 |
| 自检客户端 impersonate 报 1368 | 平台行为：客户端必须 `SECURITY_SQOS_PRESENT \| SECURITY_IMPERSONATION` 且保持连接 | 只影响 `potato-kit` 的 `selftest`，不影响真实 spooler/DCOM 触发 |
| §5.1 头 CRLF | 只在 `http_headers` 无结尾换行时才有意义 | 用默认 profile 就会命中 |
| 上游其余 UI/文案差异 | 未逐条对齐 | 观感 |

---

## 11. 【A】每构建唯一化：API 哈希种子与 IAT 伪装（追加）

| # | 项 | 官方 AdaptixC2 | 本 fork |
|---|---|---|---|
| 11.1 | API 哈希种子 | `ApiDefines.h` 固定（seed 1572），二进制里所有 `HASH_FUNC_*` 常量所有用户一致 | `files/hashes.py` 输出自带 `#define DJB2_SEED` / `#define STR_XOR_KEY`；`ProcLoader.cpp` / `ApiLoader.cpp` / `Syscalls.cpp` 自动采用；生成器每次构建重新生成（`pl_main.go` 写 build log `API hash seed: N`） |
| 11.2 | 系统调用号解析 | `Syscalls.cpp` 自带 `SYSCALL_HASH_*` 硬编码表（seed 1572） | 改为跟随 `HASH_FUNC_NT*` 宏；`hashes.py` 补了 10 个 `Nt*` 名字。**这是"换种子导致 agent 启动即退"的真正根因** |
| 11.3 | 导入面 | `KERNEL32 + msvcrt`（31 函数） | 新增 `bloat.cpp`：`__attribute__((used))` 引用一组正常程序会用到的 API（只取地址不调用），导入面变成 `ADVAPI32/KERNEL32/msvcrt/SHELL32/USER32`；`-DIAT_HIDING` 构建下为空 |
| 11.4 | 反模拟器 | 无 | `MainAgent.cpp::AntiEmulationOk`：TSC 确定性 + mpengine 预算烧穿（`-DNO_ANTI_EMU` 可关） |
| 11.5 | 睡眠实现 | `NtDelayExecution`（WaitReason = DelayExecution） | `NtWaitForSingleObject(NtCurrentProcess)`（WaitReason = UserRequest，`-DNO_WAITREASON_MASK` 可退） |
| 11.6 | AMSI/ETW | 字节打补丁 | 仍为字节打补丁，但加了 `-DNO_AMSI_ETW_PATCH` 开关（默认开）；patchless（VEH+DR）待做 |

**合并上游必查**：`Syscalls.cpp` 的 `SYSCALL_HASH_*`（上游是硬编码）、`ApiDefines.h` 的种子定义、`bloat.cpp` 是否在对象表里、`MainAgent.cpp` 的 `AntiEmulationOk` 与 `PatchEtwAmsi` 开关、`WaitMask.cpp::mySleep`。