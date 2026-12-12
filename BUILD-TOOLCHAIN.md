# 构建工具链与跨发行版兼容性

单 EXE 的签名优势依赖 **clang 编译**（同一份源码，clang 产物的代码骨架与 GCC 不同；
沙盒实测：clang 版把 MSE / ESET / 卡巴 / IKARUS / GDATA / OneStatic 的家族检出全部打掉）。

但 clang 交叉到 Windows 需要一整套 mingw 组件，各发行版放的位置不一样。本文是部署前的检查表。

## 1. 一条命令自检（部署前必跑）

```bash
sh tools/check-mingw-toolchain.sh          # x64
sh tools/check-mingw-toolchain.sh i686     # x86
```

它逐项打印 "有没有 / 在哪"，最后做一次端到端编译，输出 `PE32+ executable ... for MS Windows` 即为齐全。
**这套探测与服务端 extender 的 `probeClangCross()` 逻辑完全一致**，所以本地通过 = 服务端能通过。

## 2. 各发行版安装

### Debian 12 / Ubuntu 22.04+ / Kali

```bash
sudo apt install -y clang lld \
     gcc-mingw-w64-x86-64-posix g++-mingw-w64-x86-64-posix \
     binutils-mingw-w64 python3
# x86 目标再加： gcc-mingw-w64-i686-posix g++-mingw-w64-i686-posix
```

### Arch / Manjaro

```bash
sudo pacman -S --needed clang mingw-w64-gcc python
```

### Fedora / RHEL 9

```bash
sudo dnf install -y clang mingw64-gcc-c++ mingw32-gcc-c++ python3
# Fedora 的库在 /usr/x86_64-w64-mingw32/sys-root/mingw/lib
```

### Windows（msys2，本地测试用）

```powershell
pacman -S mingw-w64-clang-x86_64-clang mingw-w64-x86_64-gcc python
```

## 3. 组件清单（为什么会一层层报错）

| 组件 | 典型位置 | 缺了会报 |
|---|---|---|
| clang/alang++ 前端 | `/usr/bin/clang++` | `not found` |
| mingw bin（`-B`） | `/usr/x86_64-w64-mingw32/bin` | 用宿主 as/ld |
| mingw 链接器 (`-fuse-ld`) | `/usr/bin/x86_64-w64-mingw32-ld` | `unknown file type`（若用上 ELF lld） |
| 导入库 (`-L`) | `/usr/x86_64-w64-mingw32/lib` | `cannot find -lkernel32` |
| gcc 运行时 (`-L`) | `/usr/lib/gcc/x86_64-w64-mingw32/12-posix/` | `cannot find -lstdc++` / `-lgcc` |
| CRT 风味（`-lucrt`） | 同上 `lib` 目录 | `undefined reference to __acrt_iob_func` |
| gcc++ 交叉编译器（回落用） | `x86_64-w64-mingw32-g++` | `not found` |

`libucrt.a` / `libmsvcrt.a` / `libmoldname.a` 三者按"存在才加"处理，因此 UCRT 版与老 msvcrt 版发行版都能编。

## 4. 服务端的行为（`pl_main.go`）

```
probeClangCross(arch)      逐项探测 bin / ld / lib 目录（含 gcc 版本目录与 gcc-cross）
clangCrossReady(arch)      检查 ld + 库目录 + libkernel32.a 是否齐
clangCompilerFor(arch)     探测 clang++ 可执行名（带 arch 前缀优先）
```

- 三者齐备 → 用 clang，链接参数全部由探测结果生成（`-B` / `-fuse-ld=<mingw ld>` / 多个 `-L` /
  `-Wl,--start-group … --end-group`），build log 打印：

  ```
  Compiler: clang++ (clang=true)
  clang cross: triple=x86_64-w64-mingw32 bin=... ld=... libs=N crt=-lmingw32 -lmingwex -lmoldname -lucrt …
  ```

- **任何一项探测不到 → 自动回落 mingw g++**，并在 build log 打错误行：

  ```
  [!] clang 交叉工具链不完整（缺 x86_64-w64-mingw32-ld / 库目录），回落 mingw g++
  ```

  这条设计保证：**换发行版最坏情况是出 gcc 版（能上线），不会留下编不过的构建**。

- 想强制用 gcc（例如排查）：启动服务端前 `export HELMD_FORCE_GCC=1`。

## 5. 产物自查（生成 agent 之后）

```bash
# 走的是 clang 吗
grep -E "Compiler:|clang cross:" buildlog.txt

# 大小：clang ≈ 141 KB / gcc ≈ 120 KB（x64 单 EXE）
ls -l agent.x64.exe

# 家族锚点（应零匹配）
strings agent.x64.exe | grep -Ei "amsi|pipe|Adaptix|bcrypt|kernelbase"

# 导入面（clang 版：KERNEL32 + api-ms-win-crt-*；gcc 版：5 个 DLL）
python tools/sig_audit.py agent.x64.exe
```

## 6. 已知边界

| 场景 | 行为 |
|---|---|
| 只有 gcc、没有 clang | 出 gcc 版，能上线；家族检出会回来 |
| clang 有但缺 mingw ld | 自动回落 gcc（日志有 `[!]` 警告） |
| clang 有、mingw 全，但发行版是 UCRT | 自动加 `-lucrt`（Debian 12 / 新 Ubuntu 都是这种） |
| 发行版是 msvcrt 老布局 | 不自动加 `-lucrt`，用 `-lmsvcrt` |
| x86 目标 | 三元组换成 `i686-w64-mingw32`，路径同步换 |
| IAT Hiding / 白加黑 DLL / Service Exe | 链接参数与格式无关，clang 分支一律生效 |

## 7. 为什么换成 clang 效果这么大（以及 DLL 依赖意味着什么）

### 7.1 为什么 clang 能一次打掉 6 家的家族检出

家族检出（MSE `!MTB`、卡巴 `HEUR:...AdaptixC2.a`、IKARUS、ESET、GDATA、OneStatic）用的不是
"某个字节序列"，而是**代码骨架的相似度**。而公开的 AdaptixC2 样本、以及所有厂商建库时拿到的
参考样本，**全部是 mingw g++ 编译的**。所以它们的模型/规则里刻的是 GCC 的代码形状：

| 维度 | GCC 产物 | clang 产物 |
|---|---|---|
| 指令选择 | 大量 `mov`+`lea` 组合，`rep stos` 惯用 | 更多 `xor`/`cmov`、`movzx` 链 |
| 寄存器分配 | 更保守，栈上传参多 | 更激进，寄存器复用多 |
| 函数布局 | 源文件顺序、对齐固定 | 内联/重排差异大，冷热分离 |
| 异常/栈展开表 | `.eh_frame` 风格 → `.pdata` 内容不同 | 由 clang 生成，条目数与边界都变 |
| 字符串/常量池 | 合并方式不同 | 合并与对齐不同 |
| CRT 胶合代码 | mingw 的 `__main`/`_pei386_runtime_relocator` 等 | 走自己的 CRT 路径 |

相似度规则一旦离开它见过的分布（GCC 形状），命中率会**断崖式下降**——这就是同一个 agent、
同一套行为、只换编译器，28 个引擎从 5 家命中变成 0 家的原因。
注意：**行为层（运行时）没变**；换的是"静态身份"。

### 7.2 依赖的 DLL —— 这才是"沙盒说缺 DLL"的原因

用 `python tools/pe_deps.py agent.x64.exe` 一条命令看清。实测三个样本的差别：

| 样本 | DLL 数 | CRT | Win7 SP1 |
|---|---|---|---|
| gcc 链接（旧） | 5 | `msvcrt.dll` | ✅ 直接可跑 |
| clang 链接 + `-lucrt`（v1.2-84 前后） | 12-13 | `api-ms-win-crt-*`（**UCRT**） | ⚠️ 需 KB2999226 |
| v1.2-85（clang 编对象、g++ 链接） | 5-6 | `msvcrt.dll` | ✅ 直接可跑 |

- **UCRT**（`api-ms-win-crt-*.dll`）从 Win10 才自带；Win7 要装 KB2999226（Universal C Runtime）。
  Win7 上没有它 → 加载器直接报"缺少 DLL" → 沙盒无法分析（**这时 0 检出是不可信的**）。
- `msvcrt.dll` 在 Win7 SP1 自带 ✓，所以 **clang 编对象 + mingw g++ 链接** 是同时满足
  "clang 代码骨架" 和 "Win7 兼容" 的唯一组合（v1.2-85 起就是这样）。

必查两条：

```bash
python tools/pe_deps.py agent.x64.exe         # DLL 清单 + UCRT 判定 + PE 版本字段
python tools/pe_deps.py agent.x64.exe --json  # 机器可读
```

期望输出（Win7 都能跑的真 clang 版）：

```
  ── 系统核心（Win7 SP1 原生就有） ──
    ADVAPI32.dll   KERNEL32.dll   SHELL32.dll   USER32.dll   msvcrt.dll
  [ OK ] 没有 UCRT 依赖（走的是 msvcrt，Win7 SP1 直接可用）
  PE 版本字段: MinOS=6.0  SubsystemVersion=6.0  subsystem=2
  [结论] Win7 SP1 及以上可直接运行
```

若出现 `api-ms-win-crt-*`：说明链接走了 UCRT（要么旧版服务端、要么对象是 UCRT 头编的），
换成 v1.2-85+ 的包重新生成即可。