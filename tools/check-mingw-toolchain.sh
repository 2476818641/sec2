#!/bin/sh
# ============================================================================
# check-mingw-toolchain.sh —— 检查"clang 交叉编译 Windows PE"所需组件是否齐全
#
# 用法：
#   sh tools/check-mingw-toolchain.sh            # 检查 x64
#   sh tools/check-mingw-toolchain.sh i686       # 检查 x86
#
# 输出每一项的路径；缺哪项就装对应包（见 OPERATIONS.md 第 2.2 节）。
# 全部 OK 时退出码 0，否则 1。
#
# 这套探测与 AdaptixServer 的 extender（pl_main.go: probeClangCross）完全一致，
# 所以在别的发行版上部署前先跑这个，能提前知道会不会编不过。
# ============================================================================

ARCH=${1:-x86_64}
if [ "$ARCH" = "i686" ] || [ "$ARCH" = "x86" ]; then
  TRIPLE=i686-w64-mingw32
else
  TRIPLE=x86_64-w64-mingw32
fi

fail=0
ok()   { printf '  [ OK ] %-14s %s\n' "$1" "$2"; }
miss() { printf '  [MISS] %-14s %s\n' "$1" "$2"; fail=1; }

echo "== 目标: $TRIPLE =="

# 1) clang 前端
CLANG=$(command -v clang++ 2>/dev/null || true)
[ -n "$CLANG" ] && ok "clang++" "$CLANG ($(clang++ --version 2>/dev/null | head -1))" || miss "clang++" "apt install clang"

# 2) mingw bin 目录（-B）
BIN=""
for d in "/usr/$TRIPLE/bin" "/usr/lib/mingw-w64-tools/$TRIPLE/bin" "/usr/bin"; do
  [ -d "$d" ] && { BIN="$d"; break; }
done
[ -n "$BIN" ] && ok "-B" "$BIN" || miss "-B" "缺少 $TRIPLE/bin"

# 3) mingw 链接器（-fuse-ld）
LD=""
for f in "/usr/bin/$TRIPLE-ld" "/usr/$TRIPLE/bin/ld" "/usr/lib/mingw-w64-tools/$TRIPLE/bin/ld" "/usr/local/bin/$TRIPLE-ld"; do
  [ -f "$f" ] && { LD="$f"; break; }
done
[ -n "$LD" ] && ok "ld" "$LD" || miss "ld" "apt install binutils-mingw-w64"

# 4) 导入库目录（-L）
LIB=""
for d in "/usr/$TRIPLE/lib" "/usr/$TRIPLE/lib64" "/usr/lib/mingw/sys-root/mingw/lib" "/usr/lib/gcc/$TRIPLE"; do
  [ -d "$d" ] && { LIB="$d"; break; }
done
[ -n "$LIB" ] && ok "-L" "$LIB" || miss "-L" "apt install mingw-w64-$([ "$ARCH" = "x86_64" ] && echo x86-64 || echo i686)-dev"

# 5) gcc 运行时库（libstdc++/libgcc）
GCCDIR=$(ls -d /usr/lib/gcc/$TRIPLE/*/ 2>/dev/null | tail -1)
[ -n "$GCCDIR" ] && ok "gcc runtime" "$GCCDIR" || miss "gcc runtime" "apt install g++-mingw-w64-$([ "$ARCH" = "x86_64" ] && echo x86-64 || echo i686)-posix"

# 6) CRT 风味 + 关键导入库
if [ -n "$LIB" ]; then
  for k in libkernel32.a libmingw32.a libmingwex.a libucrt.a libmsvcrt.a libmoldname.a; do
    if [ -f "$LIB/$k" ]; then
      printf '  [ OK ] %-14s %s\n' "$k" "有"
    else
      printf '  [ -- ] %-14s %s\n' "$k" "无（可选，看发行版）"
    fi
  done
fi

# 7) 端到端：编一个最小 PE
if [ -n "$CLANG" ] && [ -n "$LD" ] && [ -n "$LIB" ] && [ -n "$GCCDIR" ]; then
  TMP=$(mktemp -d)
  printf 'int main(){return 0;}\n' > "$TMP/t.cpp"
  CRT="-lmingw32 -lmingwex"
  [ -f "$LIB/libmoldname.a" ] && CRT="$CRT -lmoldname"
  [ -f "$LIB/libucrt.a" ]     && CRT="$CRT -lucrt"
  [ -f "$LIB/libmsvcrt.a" ]   && CRT="$CRT -lmsvcrt"
  if clang++ --target=$TRIPLE-windows-gnu -B"$BIN" -fuse-ld="$LD" \
        -L"$LIB" -L"$GCCDIR" "$TMP/t.cpp" -o "$TMP/t.exe" \
        -Wl,--start-group $CRT -ladvapi32 -lshell32 -luser32 -lkernel32 -Wl,--end-group 2>"$TMP/err"; then
    ok "端到端" "$(file "$TMP/t.exe" | cut -d: -f2- | sed 's/^ //')"
  else
    miss "端到端" "见下方错误"
    sed 's/^/         /' "$TMP/err" | head -12
  fi
  rm -rf "$TMP"
fi

echo
if [ $fail -eq 0 ]; then
  echo "结论：工具链齐全，Adaptix 会用 clang 生成 agent（日志里 Compiler: clang++ (clang=true)）"
  exit 0
else
  echo "结论：有缺项 —— Adaptix 会自动回落 mingw g++（能上线，但家族特征会回来）"
  exit 1
fi
