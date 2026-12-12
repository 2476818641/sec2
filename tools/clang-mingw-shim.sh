#!/bin/sh
# ============================================================================
# clang++ 包装：给 Adaptix 的 agent 交叉编译补上 mingw 工具链（Debian/Ubuntu）
#
# Debian 上 clang 的 mingw 交叉支持不完整，四个坑按顺序：
#   ① 默认用宿主 ld，找不到 mingw 导入库        -> cannot find -lkernel32
#   ② -fuse-ld=lld 会挑到 /usr/bin/ld.lld（ELF）-> unknown file type (COFF)
#   ③ 只给 /usr/<triple>/lib 不够：libstdc++/libgcc 在
#      /usr/lib/gcc/<triple>/<ver>-posix/       -> cannot find -lstdc++ / -lgcc
#   ④ Debian 12 的 libmingw32.a 是 UCRT 版构建，缺 -lucrt ->
#      undefined reference to `__acrt_iob_func' / fprintf / signal / calloc
#      （且 CRT 库之间有循环依赖，必须用 --start-group 包起来，顺序才不敏感）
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
T=x86_64-w64-mingw32
MINGW_BIN=/usr/$T/bin
MINGW_LIB=/usr/$T/lib
MINGW_LD=/usr/bin/$T-ld

# gcc 运行时库目录（版本号会变，动态找最新一个）
GCC_LIB=$(ls -d /usr/lib/gcc/$T/*/ 2>/dev/null | tail -1)
[ -z "$GCC_LIB" ] && GCC_LIB=/usr/lib/gcc/$T/12-posix/

# CRT 库：Debian 12 是 UCRT 构建，需要 -lucrt
CRT="-lmingw32 -lmingwex -lmoldname"
[ -f "$MINGW_LIB/libucrt.a" ] && CRT="$CRT -lucrt"
[ -f "$MINGW_LIB/libmsvcrt.a" ] && CRT="$CRT -lmsvcrt"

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
      -Wl,--start-group \
      $CRT -ladvapi32 -lshell32 -luser32 -lkernel32 \
      -Wl,--end-group
    ;;
esac
