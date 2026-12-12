#!/bin/sh
# ============================================================================
# clang++ 包装：给 Adaptix 的 agent 交叉编译补上 mingw 工具链
#
# 用途：Debian/Ubuntu 上 clang 的 mingw 交叉支持不完整 ——
#   ① 默认用宿主 ld，找不到 mingw 导入库（cannot find -lkernel32）
#   ② 用 -fuse-ld=lld 会挑到 /usr/bin/ld.lld（ELF），读 COFF 报 unknown file type
# 正解：显式指定 mingw 自己的 ld + 库路径。
#
# 安装：
#   sudo cp clang-mingw-shim.sh /usr/local/bin/clang++
#   sudo chmod +x /usr/local/bin/clang++
#   # /usr/local/bin 在 PATH 中优先于 /usr/bin；必要时 hash -r
#
# 自检（不经服务端）：
#   cd /tmp && echo 'int main(){return 0;}' > t.cpp
#   clang++ --target=x86_64-w64-windows-gnu t.cpp -o t.exe && file t.exe
#   # 期望：PE32+ executable (console) x86-64, for MS Windows
# ============================================================================

REAL_CLANG=/usr/bin/clang++
MINGW_BIN=/usr/x86_64-w64-mingw32/bin
MINGW_LIB=/usr/x86_64-w64-mingw32/lib
MINGW_LD=/usr/bin/x86_64-w64-mingw32-ld

# 只在"链接"时补库（-c 编译时补 -l 会触发 unused argument 警告）
case " $* " in
  *" -c "*)
    exec "$REAL_CLANG" -B"$MINGW_BIN" "$@"
    ;;
  *)
    exec "$REAL_CLANG" \
      -B"$MINGW_BIN" \
      -fuse-ld="$MINGW_LD" \
      "$@" \
      -L"$MINGW_LIB" \
      -lkernel32 -luser32 -lshell32 -ladvapi32 -lmsvcrt -lmingwex -lmingw32
    ;;
esac
