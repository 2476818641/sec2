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
