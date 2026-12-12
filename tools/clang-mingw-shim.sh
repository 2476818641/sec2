#!/bin/sh
# ============================================================================
# clang++ 包装：让 Adaptix 的 agent 交叉编译走 clang（Debian/Ubuntu/Arch 通用）
#
# 安装：
#   sudo cp tools/clang-mingw-shim.sh /usr/local/bin/clang++
#   sudo chmod +x /usr/local/bin/clang++
#   hash -r && command -v clang++      # 应为 /usr/local/bin/clang++
#
# 这个包装解决两类问题，两类都能在没有新版服务端时先顶上：
#   ① 调用方（旧版 extender）**没传 --target** —— 那链接阶段 clang 会按宿主 ELF 目标
#      调用链接器，mingw 的 ld 收到 "-m elf_x86_64" 报
#      "unrecognised emulation mode: elf_x86_64（Supported: i386pep i386pe）"。
#      -> 本脚本在参数里没有 --target 时自动补上。
#   ② mingw 工具链路径不全（宿主 ld / 缺库 / gcc 运行时目录 / UCRT）—— 逐项探测后补上。
#
# 自检：
#   cd /tmp && echo 'int main(){return 0;}' > t.cpp
#   clang++ t.cpp -o t.exe && file t.exe     # 注意：故意不写 --target
#   # 期望：PE32+ executable (console) x86-64, for MS Windows
# ============================================================================

REAL_CLANG=/usr/bin/clang++
T=x86_64-w64-mingw32

# ---- 1) --target：调用方没给就补（x86 用 i686；显式给了就不动） ----
TARGET_FLAG=""
case " $* " in
  *" --target="*) : ;;
  *" -m32 "*)     TARGET_FLAG="--target=i686-w64-mingw32" ;;
  *)              TARGET_FLAG="--target=$T-windows-gnu" ;;
esac

# x86 时把三元组也切过去
case "$TARGET_FLAG" in
  *i686*) T=i686-w64-mingw32 ;;
esac

# ---- 2) 探测工具链路径 ----
MINGW_BIN=""
for d in "/usr/$T/bin" "/usr/lib/mingw-w64-tools/$T/bin" "/usr/bin"; do
  [ -d "$d" ] && { MINGW_BIN="$d"; break; }
done

MINGW_LD=""
for f in "/usr/bin/$T-ld" "/usr/$T/bin/ld" "/usr/lib/mingw-w64-tools/$T/bin/ld" "/usr/local/bin/$T-ld"; do
  [ -f "$f" ] && { MINGW_LD="$f"; break; }
done

MINGW_LIB=""
for d in "/usr/$T/lib" "/usr/$T/lib64" "/usr/lib/mingw/sys-root/mingw/lib" "/usr/lib/gcc/$T"; do
  [ -d "$d" ] && { MINGW_LIB="$d"; break; }
done

GCC_LIB=$(ls -d /usr/lib/gcc/$T/*/ 2>/dev/null | tail -1)

# ---- 3) 编译（-c）只补工具链查找路径；链接再补库 ----
case " $* " in
  *" -c "*)
    exec "$REAL_CLANG" $TARGET_FLAG ${MINGW_BIN:+-B"$MINGW_BIN"} "$@"
    ;;
esac

CRT="-lmingw32 -lmingwex"
[ -n "$MINGW_LIB" ] && [ -f "$MINGW_LIB/libmoldname.a" ] && CRT="$CRT -lmoldname"
[ -n "$MINGW_LIB" ] && [ -f "$MINGW_LIB/libucrt.a" ]     && CRT="$CRT -lucrt"
[ -n "$MINGW_LIB" ] && [ -f "$MINGW_LIB/libmsvcrt.a" ]   && CRT="$CRT -lmsvcrt"

exec "$REAL_CLANG" \
  $TARGET_FLAG \
  ${MINGW_BIN:+-B"$MINGW_BIN"} \
  ${MINGW_LD:+-fuse-ld="$MINGW_LD"} \
  "$@" \
  ${MINGW_LIB:+-L"$MINGW_LIB"} \
  ${GCC_LIB:+-L"$GCC_LIB"} \
  -Wl,--start-group $CRT -ladvapi32 -lshell32 -luser32 -lkernel32 -Wl,--end-group
