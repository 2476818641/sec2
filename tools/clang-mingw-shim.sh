#!/bin/sh
# ============================================================================
# clang++ 包装：给 Adaptix 的 agent 交叉编译补上 mingw 工具链（Debian/Ubuntu）
#
# Debian 上 clang 的 mingw 交叉支持不完整，三个坑按顺序：
#   ① 默认用宿主 ld，找不到 mingw 导入库        -> cannot find -lkernel32
#   ② -fuse-ld=lld 会挑到 /usr/bin/ld.lld（ELF）-> unknown file type (COFF)
#   ③ 光给 /usr/x86_64-w64-mingw32/lib 还不够：libstdc++/libgcc/libgcc_s
#      在 gcc 自己的版本目录里（/usr/lib/gcc/x86_64-w64-mingw32/<ver>-posix）
#      -> cannot find -lstdc++ / -lgcc / -lgcc_s
#
# 安装：
#   sudo cp tools/clang-mingw-shim.sh /usr/local/bin/clang++
#   sudo chmod +x /usr/local/bin/clang++
#   hash -r && command -v clang++      # 应为 /usr/local/bin/clang++
#
# 自检：
#   cd /tmp && echo 'int main(){return 0;}' > t.cpp
#   clang++ --target=x86_64-w64-windows-gnu t.cpp -o t.exe && file t.exe
#   # 期望：PE32+ executable (console) x86-64, for MS Windows
# ============================================================================

REAL_CLANG=/usr/bin/clang++
ARCH_TRIPLE=x86_64-w64-mingw32
MINGW_BIN=/usr/$ARCH_TRIPLE/bin
MINGW_LIB=/usr/$ARCH_TRIPLE/lib
MINGW_LD=/usr/bin/$ARCH_TRIPLE-ld

# gcc 运行时库目录（版本号会变，动态找最新的一个）
GCC_LIB=$(ls -d /usr/lib/gcc/$ARCH_TRIPLE/*/ 2>/dev/null | tail -1)
[ -z "$GCC_LIB" ] && GCC_LIB=/usr/lib/gcc/$ARCH_TRIPLE/12-posix/

# 编译阶段只补工具链查找路径；链接阶段再补库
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
      -L"$GCC_LIB" \
      -lkernel32 -luser32 -lshell32 -ladvapi32 -lmsvcrt -lmingwex -lmingw32
    ;;
esac
