# AdaptixC2 v1.2 — i18n-Edition (sec2)

本项目基于 [AdaptixC2 v1.2](https://github.com/Adaptix-Framework/AdaptixC2) 进行汉化，并对服务端及 Agent 进行了安全加固修改。

---

## 声明

本项目仅供 **授权安全测试** 与 **红队行动** 使用。未经授权使用本工具可能违反当地及国际法律，使用者自行承担一切责任。

本项目为 AdaptixC2 的第三方修改版，与原项目开发者无关。原始项目使用 [GPL v3](LICENSE) 协议，本修改版持续沿用该协议。

```
Copyright (C) Adaptix-Framework
Modifications (C) 2025 sec2
Licensed under GNU General Public License v3.0
```

---

## 修改内容

| 类别 | 说明 |
|------|------|
| 流量特征 | 移除 `Server: AdaptixC2` / `Adaptix-Version` 等标识头，404 页面去特征化，TLS 仅保留 GCM 套件 |
| 加密升级 | RC4 → AES-128-GCM（服务端 Go 标准库 + Agent 紧凑型自实现），覆盖所有通信层级 |
| DNS 传输 | 移除 `encrypt_key` 重复加密层，仅保留 `SessionKey` 保护 |
| 内存特征 | 睡眠 XOR 混淆改为 AES-128-GCM；DJB2 哈希种子可构建时定制；Syscall stub 指令多样化；ETW/AMSI 补丁运行时混淆；DLL 名称 XOR 键可定制 |
| **静态身份** | agent 代码对象改用 **clang** 编译（28 引擎沙盒检出 5 → 0）；生成时内置 PE 归一化（RICH / 段名 / 时间戳 / 校验和）；每构建唯一化 |
| **无外部依赖** | 产物只依赖 `KERNEL32.dll` + `msvcrt.dll`（Win7 SP1 起直接可运行），无 libstdc++/UCRT |
| **行为规避** | 反模拟器门、`WaitReason=UserRequest`、patchless AMSI/ETW（VEH + DR0/DR1，不改代码段）、syscall stub 不再改内存保护 |
| **部署** | `install.sh` 一条命令向导（环境探测 / 证书 / 配置 / systemd 服务 / 证书更新自动重启）；teamserver 响应头与证书字段去特征 |
| **反扫描** | `deploy/nginx-c2.conf`：listener 藏 nginx 后、扫描器 UA 过滤、诱饵站兜底；配合 CDN 端口回程隐藏源站 |
| i18n | 客户端界面简体中文本地化 |

---

## 构建与兼容性

构建方式与原项目相同。自定义哈希种子（可选）：

```bash
# 生成自定义 API 哈希头文件
python hashes.py --seed <value> > ApiDefines.h

# 构建代理时传递种子和 XOR 密钥
make CFLAGS="-DDJb2_SEED=<value> -DSTR_XOR_KEY=<value>"
```

跨版本通信不兼容（AES-GCM 格式不同于原始 RC4），须配套使用修改版服务端与代理。


---

## 文档

| 文档 | 内容 |
|---|---|
| **README.md**（本文） | 项目是什么、改了哪些地方、怎么构建 |
| **[FORK-DELTA.md](FORK-DELTA.md)** | 与官方 AdaptixC2 的**全部**差异（合并上游前必读） |
| **[OPERATIONS.md](OPERATIONS.md)** | 运维手册：构建链路、沙盒实测、部署（install.sh / systemd / 证书）、反扫描加固、排障速查 |

部署相关文件：`AdaptixServer/install.sh`（一条命令部署向导）、`deploy/nginx-c2.conf`（listener 前置/去指纹）、`tools/pe_deps.py`（依赖与 Win7 兼容检查）、`tools/check-mingw-toolchain.sh`（交叉工具链自检）。

---

## 快速开始（Linux 部署）

```bash
tar -xzf AdaptixServer-Linux.tar.gz && cd ./
chmod +x install.sh && sudo ./install.sh
# 1/3 环境探测 → 2/3 证书（已有 .cer+.key 或自签）→ 3/3 端口/密码
# → 暴露面检查 → systemd 服务（开机自启 + 证书更新自动重启）→ 启动
```

生成 agent 时看两行日志确认走的是 clang（签名差异的关键）：

```
[*] Compiler: clang++ (clang=true) → Linker: x86_64-w64-mingw32-g++
[*] Payload: ~120KB, sections=10, compiler=clang++
```

细节与排障见 [OPERATIONS.md](OPERATIONS.md)。
---

## 原始项目

- [AdaptixC2 GitHub](https://github.com/Adaptix-Framework/AdaptixC2)
- [官方文档](https://adaptix-framework.gitbook.io/adaptix-framework)
- 版本：v1.2

---

> 汉化 + 加固 by sec2 · GPL v3
