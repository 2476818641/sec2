#!/usr/bin/env bash
# ============================================================================
# AdaptixServer 一键部署：环境探测 → 自签证书 → 交互式配置 → 启动
#
#   1) 环境探测：检查 clang / mingw 交叉链 / openssl / python3 / 端口占用，
#      并端到端编一个最小 PE 验证"能不能出 Windows 载荷"。
#   2) 自签证书：RSA 2048，生成 server.rsa.key / server.rsa.crt（已存在则跳过）。
#   3) 交互配置：询问 teamserver 监听端口与密码；直接回车 = 保持 profile.yaml 原值。
#      only_password 固定为 true（本工具只用一个团队密码，不需要 operator 表）。
#
# 用法：
#   ./install.sh                 # 全流程，最后启动
#   ./install.sh --no-start      # 配置完不启动
#   ./install.sh --probe-only    # 只做第 1 步
#   ./install.sh --yes           # 非交互：全部用配置文件的现值
# ============================================================================
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE="$HERE/profile.yaml"
SERVER_BIN="$HERE/adaptixserver"
NO_START=0
PROBE_ONLY=0
ASSUME_YES=0
CERT_ARG=""
KEY_ARG=""

for a in "$@"; do
    case "$a" in
        --no-start)   NO_START=1 ;;
        --probe-only) PROBE_ONLY=1 ;;
        --yes|-y)     ASSUME_YES=1 ;;
        --cert=*)     CERT_ARG="${a#--cert=}" ;;
        --key=*)      KEY_ARG="${a#--key=}" ;;
        -h|--help)    sed -n '2,18p' "$0"; exit 0 ;;
        *) echo "未知参数: $a"; exit 2 ;;
    esac
done

# 交互判定：默认看 stdin 是否为 TTY；INSTALL_FORCE_INTERACTIVE=1 可强制交互
# （用于"管道喂答案"的自动化场景，也方便自测）
if [ "${INSTALL_FORCE_INTERACTIVE:-}" = "1" ]; then
    INTERACTIVE=1
elif [ "$ASSUME_YES" = "0" ] && [ -t 0 ]; then
    INTERACTIVE=1
else
    INTERACTIVE=0
fi

if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_ERR=$'\033[31m'; C_DIM=$'\033[2m'; C_B=$'\033[1m'; C_Z=$'\033[0m'
else
    C_OK=; C_WARN=; C_ERR=; C_DIM=; C_B=; C_Z=
fi
step() { printf '\n%s== %s ==%s\n' "$C_B" "$1" "$C_Z"; }
ok()   { printf '  %s[ OK ]%s %s\n' "$C_OK" "$C_Z" "$1"; }
warn() { printf '  %s[WARN]%s %s\n' "$C_WARN" "$C_Z" "$1"; }
bad()  { printf '  %s[FAIL]%s %s\n' "$C_ERR" "$C_Z" "$1"; }
dim()  { printf '  %s%s%s\n' "$C_DIM" "$1" "$C_Z"; }

# ============================================================================
# 第 1 步：环境探测
# ============================================================================
probe_env() {
    step "1/3 环境探测"
    local fail=0

    # --- 必需：python3（agent 生成时用来重生成 API 哈希种子） ---
    if command -v python3 >/dev/null 2>&1; then
        ok "python3 $(python3 --version 2>&1 | awk '{print $2}')"
    else
        bad "缺少 python3 —— agent 无法生成（apt install python3）"; fail=1
    fi

    # --- 必需：服务端二进制 ---
    if [ -f "$SERVER_BIN" ]; then
        if [ ! -x "$SERVER_BIN" ]; then
            chmod +x "$SERVER_BIN" 2>/dev/null && dim "    已补上可执行位（chmod +x adaptixserver）"
        fi
        ok "adaptixserver"
    else
        bad "当前目录没有 adaptixserver（是不是在别的目录里解包了？）"; fail=1
    fi

    # --- 必需：profile.yaml ---
    if [ -f "$PROFILE" ]; then
        ok "profile.yaml"
    else
        bad "缺少 profile.yaml"; fail=1
    fi

    # --- 必需：openssl（第 2 步要用） ---
    if command -v openssl >/dev/null 2>&1; then
        ok "openssl $(openssl version 2>/dev/null | awk '{print $2}')"
    else
        bad "缺少 openssl（apt install openssl）"; fail=1
    fi

    # --- 关键：clang 交叉工具链（决定 agent 会不会带家族特征） ---
    local triple="x86_64-w64-mingw32"
    local arch_clang bin_dir ld_path lib_dir gcc_dir clang_bin
    arch_clang=$(command -v clang++ 2>/dev/null || true)
    bin_dir=""
    for d in "/usr/$triple/bin" "/usr/lib/mingw-w64-tools/$triple/bin" "/usr/bin"; do
        [ -d "$d" ] && { bin_dir="$d"; break; }
    done
    ld_path=""
    for f in "/usr/bin/$triple-ld" "/usr/$triple/bin/ld" "/usr/lib/mingw-w64-tools/$triple/bin/ld" "/usr/local/bin/$triple-ld"; do
        [ -f "$f" ] && { ld_path="$f"; break; }
    done
    lib_dir=""
    for d in "/usr/$triple/lib" "/usr/$triple/lib64" "/usr/lib/mingw/sys-root/mingw/lib" "/usr/lib/gcc/$triple"; do
        [ -d "$d" ] && { lib_dir="$d"; break; }
    done
    gcc_dir=$(ls -d /usr/lib/gcc/$triple/*/ 2>/dev/null | tail -1)

    local clang_ok=1
    [ -n "$arch_clang" ] || { warn "没有 clang++ → agent 会用 mingw g++ 编译（能上线，但 MSE/ESET/卡巴等家族特征会回来）"; clang_ok=0; }
    [ -n "$bin_dir" ]    || { warn "缺少 $triple/bin（-B 路径）"; clang_ok=0; }
    [ -n "$ld_path" ]    || { warn "缺少 $triple-ld（binutils-mingw-w64）"; clang_ok=0; }
    [ -n "$lib_dir" ]    || { warn "缺少 mingw 导入库目录"; clang_ok=0; }
    [ -n "$gcc_dir" ]    || { warn "缺少 mingw gcc 运行时目录（g++-mingw-w64-*-posix）"; clang_ok=0; }

    if [ "$clang_ok" = "1" ]; then
        # 端到端：编一个最小 PE，确认这套组合真能出 Windows 载荷
        local tmp; tmp=$(mktemp -d)
        printf 'int main(){return 0;}\n' > "$tmp/t.cpp"
        local crt="-lmingw32 -lmingwex"
        [ -f "$lib_dir/libmoldname.a" ] && crt="$crt -lmoldname"
        [ -f "$lib_dir/libucrt.a" ]     && crt="$crt -lucrt"
        [ -f "$lib_dir/libmsvcrt.a" ]   && crt="$crt -lmsvcrt"
        if clang++ --target=$triple-windows-gnu -B"$bin_dir" -fuse-ld="$ld_path" \
              -L"$lib_dir" -L"$gcc_dir" "$tmp/t.cpp" -o "$tmp/t.exe" \
              -Wl,--start-group $crt -ladvapi32 -lshell32 -luser32 -lkernel32 -Wl,--end-group \
              2>"$tmp/err"; then
            ok "clang 交叉链可用 → $(file -b "$tmp/t.exe" 2>/dev/null | cut -c1-60)"
            dim "    bin=$bin_dir  ld=$ld_path  lib=$lib_dir  gcc=$gcc_dir"
            dim "    CRT: $crt"
        else
            bad "clang 交叉链端到端失败（服务端会自动回落 gcc）"
            sed 's/^/         /' "$tmp/err" | head -8
            clang_ok=0
        fi
        rm -rf "$tmp"
    fi

    # --- 提示：端口占用（只警告，不阻塞） ---
    if command -v ss >/dev/null 2>&1 && [ -f "$PROFILE" ]; then
        local sport
        sport=$(awk '/^Teamserver:/{f=1} f&&/^  port:/{print $2; exit}' "$PROFILE")
        if [ -n "${sport:-}" ] && ss -ltn 2>/dev/null | grep -q ":$sport "; then
            warn "端口 $sport 已被占用（可能是上一次的服务端还在跑）"
        fi
    fi

    if [ "$fail" = "1" ]; then
        printf '\n%s环境探测有致命缺项，先装好再继续。%s\n' "$C_ERR" "$C_Z"
        return 1
    fi
    if [ "$clang_ok" = "0" ]; then
        printf '\n%s工具链可生成 agent，但不会走 clang —— 产物会带家族特征。%s\n' "$C_WARN" "$C_Z"
        dim "Debian/Ubuntu: apt install clang binutils-mingw-w64 gcc-mingw-w64-x86-64-posix g++-mingw-w64-x86-64-posix"
    fi
    return 0
}

# ============================================================================
# 第 2 步：证书 —— 自签 或 使用已有证书（acme.sh / certbot / CF Origin Cert）
# ============================================================================

# 校验 cert 与 key 是否配对（RSA / ECC 都适用：比较公钥指纹）
cert_key_match() {
    local c="$1" k="$2" a b
    a=$(openssl x509 -noout -pubkey -in "$c" 2>/dev/null | openssl sha256 2>/dev/null)
    b=$(openssl pkey -pubout -in "$k" 2>/dev/null | openssl sha256 2>/dev/null)
    [ -n "$a" ] && [ "$a" = "$b" ]
}

# 列出机器上能自动找到的证书，每行：cert|key|描述
discover_certs() {
    local d dd name
    # 1) acme.sh（ECC 与 RSA 两种目录布局）
    local seen_dirs=" "
    for base in /root/.acme.sh "$HOME/.acme.sh" /etc/acme.sh; do
        [ -d "$base" ] || continue
        for dd in "$base"/*; do
            [ -d "$dd" ] || continue
            case "$seen_dirs" in *" $dd "*) continue ;; esac
            seen_dirs="$seen_dirs$dd "
            name=$(basename "$dd")
            if [ -f "$dd/fullchain.cer" ] && [ -f "$dd/$name.key" ]; then
                printf '%s|%s|acme.sh %s\n' "$dd/fullchain.cer" "$dd/$name.key" "$name"
            elif [ -f "$dd/fullchain.cer" ] && [ -f "$dd/${name%_ecc}.key" ]; then
                printf '%s|%s|acme.sh %s\n' "$dd/fullchain.cer" "$dd/${name%_ecc}.key" "$name"
            fi
        done
    done
    # 2) certbot / Let's Encrypt
    for d in /etc/letsencrypt/live/*; do
        [ -f "$d/fullchain.pem" ] || continue
        printf '%s|%s|Let'"'"'s Encrypt %s\n' "$d/fullchain.pem" "$d/privkey.pem" "$(basename "$d")"
    done
    # 3) 当前目录里已有的
    [ -s "$HERE/server.rsa.crt" ] && [ -s "$HERE/server.rsa.key" ] && \
        printf '%s|%s|本地 server.rsa（已有）\n' "$HERE/server.rsa.crt" "$HERE/server.rsa.key"
    return 0
}

# 把证书装到服务端目录并写进 profile.yaml
install_cert() {
    local src_crt="$1" src_key="$2"
    local dst_crt="$HERE/server.rsa.crt" dst_key="$HERE/server.rsa.key"

    if ! cert_key_match "$src_crt" "$src_key"; then
        bad "证书与私钥不配对：$src_crt / $src_key"; return 1
    fi

    if [ "$(readlink -f "$src_crt")" != "$(readlink -f "$dst_crt" 2>/dev/null || echo)" ]; then
        cp -f "$src_crt" "$dst_crt"
        cp -f "$src_key" "$dst_key"
    fi
    chmod 644 "$dst_crt"; chmod 600 "$dst_key"

    # profile.yaml 里指向新文件（用 python3 正则替换，保持其它内容不动）
    if [ -f "$PROFILE" ]; then
        python3 - "$PROFILE" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p, encoding='utf-8').read()
s = re.sub(r'(?m)^  cert: .*', '  cert: "server.rsa.crt"', s, count=1)
s = re.sub(r'(?m)^  key: .*',  '  key: "server.rsa.key"',  s, count=1)
open(p, 'w', encoding='utf-8').write(s)
PY
    fi

    ok "证书已就位：$dst_crt / $dst_key（key 权限 600）"
    dim "    主体: $(openssl x509 -noout -subject -in "$dst_crt" 2>/dev/null | sed 's/^subject=//')"
    dim "    生效: $(openssl x509 -noout -startdate -in "$dst_crt" 2>/dev/null | cut -d= -f2)  →  到期: $(openssl x509 -noout -enddate -in "$dst_crt" 2>/dev/null | cut -d= -f2)"
    dim "    SAN : $(openssl x509 -noout -ext subjectAltName -in "$dst_crt" 2>/dev/null | tail -1 | sed 's/^ *//')"
    dim "    指纹: $(openssl x509 -noout -fingerprint -sha256 -in "$dst_crt" 2>/dev/null | cut -d= -f2)"
    return 0
}

make_cert_selfsigned() {
    local crt="$HERE/server.rsa.crt" key="$HERE/server.rsa.key"
    local cn="localhost"

    if [ "$INTERACTIVE" = "1" ]; then
        printf '  自签证书 CN（你的域名，回车用 localhost）: '
        read -r ans || true
        [ -n "${ans:-}" ] && cn="$ans"
    fi

    # 自签 CN=localhost + 3650 天是扫描器眼里的强特征；这里用域名 + SAN + 397 天（LE 风格）
    local orgs=("Example Consulting" "Acme Digital" "Nordwind Systems" "Lumen Media" "Blue Harbor Ltd")
    local org="${orgs[$((RANDOM % ${#orgs[@]}))]}"
    local san="DNS:$cn"
    if printf '%s' "$cn" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
        san="IP:$cn"
    fi

    if ! openssl req -x509 -nodes -newkey rsa:2048 -sha256 \
            -keyout "$key" -out "$crt" -days 397 \
            -subj "/C=US/ST=California/L=San Francisco/O=$org/OU=IT/CN=$cn" \
            -addext "subjectAltName=$san" \
            -addext "basicConstraints=CA:FALSE" \
            -addext "keyUsage=digitalSignature,keyEncipherment" \
            -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1; then
        bad "openssl 生成失败"; return 1
    fi
    chmod 600 "$key"
    install_cert "$crt" "$key" || return 1
    return 0
}

make_cert() {
    step "2/3 证书"

    if ! command -v openssl >/dev/null 2>&1; then
        bad "没有 openssl"; return 1
    fi

    # 非交互（--yes / --cert=...）优先
    if [ -n "${CERT_ARG:-}" ] && [ -n "${KEY_ARG:-}" ]; then
        install_cert "$CERT_ARG" "$KEY_ARG"; return $?
    fi
    case "${CERT_ARG:-}" in
        selfsigned) make_cert_selfsigned; return $? ;;
    esac

    if [ "$INTERACTIVE" = "0" ]; then
        # 非交互时：已有证书就沿用，否则自签
        if [ -s "$HERE/server.rsa.crt" ] && [ -s "$HERE/server.rsa.key" ]; then
            ok "沿用已有 server.rsa.crt / server.rsa.key"
            dim "    到期: $(openssl x509 -enddate -noout -in "$HERE/server.rsa.crt" 2>/dev/null | cut -d= -f2)"
            return 0
        fi
        make_cert_selfsigned; return $?
    fi

    # 交互：列出候选
    local cands=() i=0
    while IFS= read -r line; do
        [ -n "$line" ] && cands+=("$line")
    done <<EOF
$(discover_certs)
EOF

    printf '  证书来源：\n'
    if [ ${#cands[@]} -gt 0 ]; then
        for line in "${cands[@]}"; do
            i=$((i + 1))
            printf '    %d) %s\n' "$i" "$(printf '%s' "$line" | awk -F'|' '{print $3}')"
            printf '       %s\n' "$(printf '%s' "$line" | awk -F'|' '{print $1}')"
        done
    else
        dim "    （没有自动找到 acme.sh / certbot 的证书）"
    fi
    printf '    %d) 手动输入证书路径\n' "$((i + 1))"
    printf '    %d) 自签一张（397 天，CN/SAN 用你的域名）\n' "$((i + 2))"
    printf '  选择 [%d 自签，回车默认]: ' "$((i + 2))"
    read -r sel || true
    [ -z "${sel:-}" ] && sel=$((i + 2))

    if [ "$sel" -ge 1 ] 2>/dev/null && [ "$sel" -le "$i" ]; then
        local pick="${cands[$((sel - 1))]}"
        local c k
        c=$(printf '%s' "$pick" | awk -F'|' '{print $1}')
        k=$(printf '%s' "$pick" | awk -F'|' '{print $2}')
        install_cert "$c" "$k" || return 1
        case "$pick" in
            *acme.sh*|*/.acme.sh/*)
                printf '\n'; dim "  想让 acme.sh 以后自动续期并直接部署到这里，加一条（一次性）："
                dim "    acme.sh --install-cert -d <你的域名> \\"
                dim "      --key-file $HERE/server.rsa.key \\"
                dim "      --fullchain-file $HERE/server.rsa.crt \\"
                dim "      --reloadcmd \"systemctl restart adaptix\"" ;;
        esac
        return 0
    fi

    if [ "$sel" = "$((i + 1))" ]; then
        printf '  证书文件（fullchain / cert）路径: '; read -r cpath || true
        printf '  私钥文件（key）路径: ';            read -r kpath || true
        if [ -z "${cpath:-}" ] || [ -z "${kpath:-}" ]; then
            bad "路径为空"; return 1
        fi
        install_cert "$cpath" "$kpath"; return $?
    fi

    make_cert_selfsigned; return $?
}

# ============================================================================
# 第 3 步：交互配置（监听端口 + 密码）
# ============================================================================
ask_config() {
    step "3/3 配置"

    if [ ! -f "$PROFILE" ]; then
        bad "找不到 $PROFILE"; return 1
    fi

    local cur_port cur_pass
    cur_port=$(awk '/^Teamserver:/{f=1} f&&/^  port:/{print $2; exit}' "$PROFILE")
    cur_pass=$(awk '/^Teamserver:/{f=1} f&&/^  password:/{print; exit}' "$PROFILE" | sed -E 's/^  password: *"?([^"]*)"?.*/\1/')

    local new_port="$cur_port" new_pass=""

    if [ "$INTERACTIVE" = "1" ]; then
        printf '  Teamserver 监听端口 [当前 %s，回车保持不变]: ' "$cur_port"
        read -r ans || true
        if [ -n "${ans:-}" ]; then
            if printf '%s' "$ans" | grep -Eq '^[0-9]+$' && [ "$ans" -ge 1 ] && [ "$ans" -le 65535 ]; then
                new_port="$ans"
            else
                warn "端口非法（1-65535 的整数），保持 $cur_port"
            fi
        fi

        printf '  团队密码 [当前已设置，回车保持不变]: '
        read -rs ans || true
        printf '\n'
        if [ -n "${ans:-}" ]; then
            new_pass="$ans"
        fi
    fi

    # 备份后写回（用 python3 做正则替换，密码里有特殊字符也不会坏）
    cp -p "$PROFILE" "$PROFILE.bak.$(date +%Y%m%d-%H%M%S)"
    python3 - "$PROFILE" "$new_port" "$new_pass" <<'PY'
import re, sys
path, port, pw = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path, encoding='utf-8').read()
if port:
    s = re.sub(r'(?m)^  port: \d+', '  port: %s' % port, s, count=1)
if pw:
    esc = pw.replace('\\', '\\\\').replace('"', '\\"')
    s = re.sub(r'(?m)^  password: .*', '  password: "%s"' % esc, s, count=1)
# 本工具只需要一个团队密码
s = re.sub(r'(?m)^  only_password: .*', '  only_password: true', s, count=1)
# 证书文件名兜底（防止用户改过）
if 'server.rsa.crt' not in s:
    s = re.sub(r'(?m)^  cert: .*', '  cert: "server.rsa.crt"', s, count=1)
if 'server.rsa.key' not in s:
    s = re.sub(r'(?m)^  key: .*', '  key: "server.rsa.key"', s, count=1)
open(path, 'w', encoding='utf-8').write(s)
PY

    ok "已写入 profile.yaml（备份: $(basename "$PROFILE".bak.* 2>/dev/null | tail -1)）"
    dim "    port: $new_port"
    dim "    only_password: true"
    if [ -n "$new_pass" ]; then dim "    password: 已更新"; else dim "    password: 未改动"; fi
    return 0
}

# ============================================================================
# 启动
# ============================================================================
run_server() {
    step "启动"
    local port
    port=$(awk '/^Teamserver:/{f=1} f&&/^  port:/{print $2; exit}' "$PROFILE")
    printf '  HTTPS:  https://0.0.0.0:%s/endpoint\n' "${port:-?}"
    dim "    客户端连接时接受证书指纹即可（自签）"
    dim "    以后想换成 gcc 编译 agent：export HELMD_FORCE_GCC=1 再启动"
    printf '\n'
    cd "$HERE" || exit 1
    exec ./adaptixserver -profile profile.yaml
}

# ============================================================================

# ============================================================================
# 附加检查：暴露面（防止被网络空间搜索引擎收录成 C2）
# ============================================================================
check_exposure() {
    step "附加：暴露面检查"
    local iface port
    iface=$(awk '/^Teamserver:/{f=1} f&&/^  interface:/{gsub(/"/,"",$2); print $2; exit}' "$PROFILE")
    port=$(awk '/^Teamserver:/{f=1} f&&/^  port:/{print $2; exit}' "$PROFILE")

    if [ "${iface:-}" = "0.0.0.0" ] || [ -z "${iface:-}" ]; then
        warn "Teamserver 绑在 0.0.0.0:${port}（管理面暴露在公网）"
        dim "    建议改成 127.0.0.1，客户端用 ssh -L ${port}:127.0.0.1:${port} 或 WireGuard 连接"
        dim "    理由：Shodan/Censys 会直接扫到团队服务端的管理面板"
    else
        ok "Teamserver 绑在 ${iface}:${port}（未暴露到公网）"
    fi

    if command -v ss >/dev/null 2>&1; then
        local pub
        pub=$(ss -lntH 2>/dev/null | awk '$4 ~ /^(0\.0\.0\.0|\*|\[::\]):/ {print $4}' | sort -u)
        if [ -n "$pub" ]; then
            dim "    当前对外监听的端口："
            printf '%s\n' "$pub" | sed 's/^/      /'
            dim "    只应保留 80/443（前面挂 nginx）；8443/8009 建议只监听 127.0.0.1"
        fi
    fi

    if [ -f "$HERE/server.rsa.crt" ]; then
        local cn
        cn=$(openssl x509 -noout -subject -in "$HERE/server.rsa.crt" 2>/dev/null | sed -n 's/.*CN *= *//p')
        if [ "${cn:-localhost}" = "localhost" ]; then
            warn "证书 CN=localhost（自签）—— 公网暴露会被 Censys 索引并打标"
            dim "    建议：nginx 用 Let's Encrypt 真证书（certbot -d <你的域名>），或挂 CF 用它的证书"
        fi
    fi

    if [ -f "$HERE/deploy/nginx-c2.conf" ] || [ -f "$HERE/nginx-c2.conf" ]; then
        ok "检测到 nginx 前置配置（JARM/证书/错误页都会被换成普通站点的样子）"
    else
        dim "    提示：仓库 deploy/nginx-c2.conf 可把 listener 藏在 nginx 后面（推荐）"
    fi
}
main() {
    printf '%sAdaptixServer 部署向导%s\n' "$C_B" "$C_Z"
    dim "目录: $HERE"

    probe_env || exit 1
    if [ "$PROBE_ONLY" = "1" ]; then
        printf '\n%s只做探测，退出。%s\n' "$C_DIM" "$C_Z"; exit 0
    fi

    make_cert || exit 1
    ask_config || exit 1
    check_exposure

    if [ "$NO_START" = "1" ]; then
        printf '\n%s配置完成。启动：%s./adaptixserver -profile profile.yaml\n' "$C_DIM" "$C_Z"
        exit 0
    fi
    run_server
}
main
