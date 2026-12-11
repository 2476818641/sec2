# FORK-DELTA —— 本 fork 与上游 AdaptixC2 的差异清单

> 目的：这个仓库是 `Adaptix-Framework/AdaptixC2` 的魔改分支（面向自有部署 + 插件生态）。
> 本文列出**所有偏离上游的行为**，以及合并/升级上游代码时**必须注意或需要手动修改**的地方。
> 维护规则：改一处就加一行；每行给出文件、上游行为、本 fork 行为、影响面。

## 0. 总览

| 方向 | 差异数量 | 影响面 |
|---|---|---|
| Agent 密码学（AES-GCM） | 1 | 所有 agent 与 server 的加密通道；**agent 必须用本 fork 的 server 生成** |
| Agent 配置解析（profile） | 2 | agent 启动可靠性 |
| 传输层（HTTP） | 2 | 心跳头、listener 页面外壳（`ans_*`） |
| BOF / COFF 加载器 | 6 | 所有 `execute bof`、所有第三方 BOF 插件 |
| 符号解析（ProcLoader） | 2 | agent 启动、BOF `$` 导入 |
| Extender（beacon/gopher） | 3 | 控制台诊断、job 回显 |
| 测试 | 2 | 新增自检夹具（CI 可跑） |

---

## 1. Agent 密码学：自研 AES 换成 Windows CNG（BCrypt）

| 项 | 内容 |
|---|---|
| 文件 | `AdaptixServer/extenders/beacon_agent/src_beacon/beacon/Crypt.cpp` |
| 上游行为 | 手写 AES/GHASH 实现 |
| 本 fork | 通过 `ApiWin->LoadLibraryA/GetProcAddress` 动态解析 `bcrypt.dll`，用 `BCryptEncrypt/BCryptDecrypt` + `BCRYPT_CHAINING_MODE=GCM` |
| 原因 | 上游手写实现与标准 AES-GCM 不兼容：NIST SP800-38D / FIPS-197 向量以及 OpenSSL / Go `crypto/aes` / Python `cryptography` 都对不上（每块 keystream 差 8/16 字节），agent 收不到可解密的任务 |
| 影响 / 注意 | ① 加密/解密必须成对使用本 fork 的 server（上游 client+server 与本 fork agent 不通用）；② `-DIAT_HIDING` 构建下导入表仍为空，可继续用；③ 需要 `_WIN32_WINNT >= 0x0600`（头文件已 pin） |
| 自检 | `src_beacon/tests/crypt_selftest.cpp`（`make crypto-selftest`）：NIST 向量 + Go/stdlib 互操作 blob + 往返 |

## 2. Agent 配置（profile）：解密失败 fail-closed

| 项 | 内容 |
|---|---|
| 文件 | `src_beacon/beacon/AgentConfig.cpp` / `.h` |
| 上游行为 | 解密失败后仍按"原文当配置"继续解析 |
| 本 fork | 新增 `BOOL configValid`（首成员）；解密失败即置 FALSE，并释放中间缓冲；`MainAgent.cpp` 里 `if (!g_Agent->config->configValid) return 0;` |
| 原因 | 失败时会把密文当字段解析，产生随机 sleep/服务器地址，表现为"agent 上线后行为随机" |
| 另外 | `download_chunk_size` 默认 `0x19000`（DNS 传输 `0x8000`） |

## 3. Agent 主循环：`sleep_delay == 0` 除零

| 项 | 内容 |
|---|---|
| 文件 | `src_beacon/beacon/MainAgent.cpp` |
| 上游行为 | `initDelay = sleep_delay * 1000` 之后取模/除法，`sleep=0` 时崩溃 |
| 本 fork | 加零值保护 |
| 现象 | 上游默认 profile `sleep=0` 时 agent 启动即退出（本地实测：改前 0 个请求，改后 25 秒 21944 个请求） |

## 4. 匿名管道读取：0 字节时泄漏一次分配

| 项 | 内容 |
|---|---|
| 文件 | `src_beacon/beacon/utils.cpp::ReadDataFromAnonPipe` |
| 本 fork | `*bufferSize == 0` 时释放并返回 NULL |
| 影响 | 长时间 job（`ps run`）每轮心跳泄漏一次 |

## 5. HTTP 传输两处

### 5.1 心跳头缺 CRLF

| 项 | 内容 |
|---|---|
| 文件 | `src_beacon/beacon/ConnectorHTTP.cpp::SetProfile` |
| 上游行为 | `http_headers` 没有结尾换行时，`X-Session:` 会拼到上一行（抓包实测 `...urlencodedX-Session: <b64>`） |
| 本 fork | 分配 `+5 → +7`，确保心跳头独立成行 |

### 5.2 `ans_pre_size` / `ans_size` 被清零（**第二次及以后的响应解不开**）

| 项 | 内容 |
|---|---|
| 文件 | `src_beacon/beacon/ConnectorHTTP.cpp` / `ConnectorHTTP.h` |
| 上游行为 | `Exchange()` 首次解密成功后把 `ans_pre_size = 0; ans_size = 0;` |
| 后果 | listener 每个响应都带 `page-payload` 页面外壳（`beacon_listener_http/pl_transport.go` 里的 `<<<PAYLOAD_DATA>>>`），清掉窗口后**第二次响应起永远解不开** → 现象是"只有第一个命令有回显" |
| 本 fork | 新增 `BOOL recvIsPlain`；`SendData()` 置 FALSE，`RecvData()/RecvSize()` 仅在该标志为 FALSE 时套用窗口，`Exchange()` 成功后置 TRUE |
| 合并注意 | 如果自定义 connector 也维护 `ans_*`，要照同样语义处理 |

## 6. BOF / COFF 加载器（改动最多，务必逐条看）

| # | 文件 | 上游行为 | 本 fork 行为 | 为什么 |
|---|---|---|---|---|
| 6.1 | `bof_loader.cpp::AllocateSections` | 段用 `MEM_TOP_DOWN` 分配，且**所有段**统一设 `PAGE_EXECUTE_READ` | 去掉 `MEM_TOP_DOWN`；按段特性给权限：可执行段 `PAGE_EXECUTE_READWRITE`、数据段 `PAGE_READWRITE` | ① 段与 `mapFunctions` 相距 >4GB 时所有 `REL32` 重定位越界 → 整个 BOF 静默不执行；② 数据段只读会让 BOF 写自己的全局变量时访问违例（打死 agent） |
| 6.2 | 同上 `ObjectExecute` | `mapFunctions` 在重定位前就设 `PAGE_EXECUTE_READ` | 重定位前后都保持 `PAGE_READWRITE`（它是纯数据表） | 重定位就是往这张表写指针 |
| 6.3 | `ProcessRelocations` | REL32 越界时静默 `return FALSE` | 越界时 `BeaconPrintf(CALLBACK_ERROR, "bof: rel32 out of range ...")` | 否则线上表现为"点了没反应" |
| 6.4 | `beacon_functions.cpp::BeaconPrintf` | `vsnprintf(NULL, 0, fmt, args)` 返回 -1 直接 `return` | 先格式化到 1KB 栈缓冲，需要更大再按返回值精确重来 | msvcrt 旧语义返回 -1，会把所有 BOF 输出吞掉 |
| 6.5 | `bof_loader.cpp::FindProcBySymbol` | 只在自己请求的模块里按 djb2 哈希找 | 先哈希、再 `GetProcAddress`，最后**跨模块兜底**：kernelbase → kernel32 → advapi32 → ntdll | 现代 Windows 里大量 API 只在 `kernelbase` 按名导出（实测 `kernel32!ImpersonateNamedPipeClient`/`RevertToSelf` 两个名字根本不存在），不兜底就报 `BOF_ERROR_SYMBOL` |
| 6.6 | 入口符号 | x64 用 `go`，x86 补 `_` 前缀（未变） | 未改 | — |

**合并上游时的必查点**：`AllocateSections`、`ObjectExecute`（mapFunctions 分配/保护）、`ProcessRelocations`（REL32 分支）、`FindProcBySymbol`、`BeaconPrintf`。上游如果重写了这几处，上面的修复要重做一遍。

## 7. 符号解析（ProcLoader）

| # | 文件 | 上游行为 | 本 fork 行为 |
|---|---|---|---|
| 7.1 | `ProcLoader.cpp::GetSymbolAddress` 转发导出分支 | 非 apiset 的转发目标走 djb2 哈希递归 | 先 `GetProcAddress(forwardModule, funcName)`，失败再退回哈希 |
| 7.2 | 同上 | 直接调用 `ApiWin->GetProcAddress` | **必须判空**：`ApiLoader` 解析同批符号时 `ApiWin->GetProcAddress` 可能尚未赋值，未判空会导致 agent 启动即崩 |

## 8. Extender 侧

| # | 文件 | 差异 |
|---|---|---|
| 8.1 | `extenders/beacon_agent/pl_main.go` | `COMMAND_PS_RUN` 的 ack 解析结果打到 agent 控制台（`[diag] ps run ack: task=… pid=… output=0|1 prog=…`），解析失败时打印剩余字节数 |
| 8.2 | 同上 | `terminate` 的 `TsAgentTerminate` 返回值不再用 `_ =` 吞掉，成功/失败都会写控制台 |
| 8.3 | 同上 | `ProcessData` 解析失败时打印 `beacon reply rejected: size header says %d bytes, payload carries %d` |
| 8.4 | `extenders/gopher_agent/pl_main.go` | 删除 `fmt.Println(profileString)`（会把 profile+密钥打到服务器日志） |

## 9. 新增测试夹具（CI 可跑）

| 文件 | 用途 |
|---|---|
| `src_beacon/tests/crypt_selftest.cpp` | AES-GCM 标准向量 + Go 互操作 + 往返（`make crypto-selftest`） |
| `src_beacon/tests/test_symres.cpp` | `GetSymbolAddress` / 跨模块兜底链的独立验证；不需要 agent 或 C2，直接链接 `ProcLoader.cpp` + `utils.cpp` 跑 |

编译夹具（Windows / MSYS2 示例）：

```bash
g++ -O1 -std=c++17 -D_NO_NTDLL_CRT_ -D_WIN32_WINNT=0x0600 \
    -o tests/test_symres.exe tests/test_symres.cpp beacon/ProcLoader.cpp beacon/utils.cpp \
    -I beacon -w
./tests/test_symres.exe    # 期望最后一行 RESULT: PASS (failures=0)
```

## 10. 构建 / 版本注意

| 项 | 说明 |
|---|---|
| Go | 上游用 Go 1.25.4 + `GOEXPERIMENT=jsonv2,greenteagc`；extender 是 `-buildmode=plugin` 的 `.so`，**必须与 server 用同一 Go 版本编译** |
| mingw | BOF 与 agent 都用 msys2 mingw（GCC 15.x）；BOF 编译参数见 `potato-kit` 仓库的 `scripts/build.sh` |
| 交叉 32 位 | 本机若缺 `i686-w64-mingw32-gcc`，x86 agent/BOF 需要在 CI 或装了 i686 工具链的机器上编 |
| 部署顺序 | **agent 里的改动（密码学、传输、BOF 加载器）必须重新生成 agent 才生效**；只重启 server 不够 |

---

## 附：本 fork 的已知未修项

| 项 | 现状 | 影响的场景 |
|---|---|---|
| `BOF_ERROR_*` 只在 extender 侧打印 | agent 侧 `BeaconOutput(BOF_ERROR_X, NULL, 0)` 因为 `data == NULL` 直接 return，错误类型不会回传 | BOF 符号解析失败时只能靠 `[diag]`/手工排查 |
| `ImpersonateNamedPipeClient` 在同进程自检客户端下报 1368 | 平台行为（客户端必须显式 `SECURITY_SQOS_PRESENT \| SECURITY_IMPERSONATION` 且保持连接），不是 bug | 只影响 potato-kit 的 `selftest`，不影响真实 spooler/DCOM 触发 |
| 上游 UI 与 upstream 有少量文案差异 | 未逐条对齐 | 只影响观感 |
