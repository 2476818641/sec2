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

# 打印一张证书的摘要（主体/有效期/SAN/指纹）
cert_summary() {
    local c="$1"
    dim "    主体: $(openssl x509 -noout -subject -in "$c" 2>/dev/null | sed 's/^subject=//')"
    dim "    生效: $(openssl x509 -noout -startdate -in "$c" 2>/dev/null | cut -d= -f2)  →  到期: $(openssl x509 -noout -enddate -in "$c" 2>/dev/null | cut -d= -f2)"
    dim "    SAN : $(openssl x509 -noout -ext subjectAltName -in "$c" 2>/dev/null | tail -1 | sed 's/^ *//')"
    dim "    指纹: $(openssl x509 -noout -fingerprint -sha256 -in "$c" 2>/dev/null | cut -d= -f2)"
}

# 把证书装到服务端目录并写进 profile.yaml
install_cert() {
    local src_crt="$1" src_key="$2"
    local dst_crt="$HERE/server.rsa.crt" dst_key="$HERE/server.rsa.key"

    if [ ! -s "$src_crt" ]; then bad "证书文件不存在或为空: $src_crt"; return 1; fi
    if [ ! -s "$src_key" ]; then bad "私钥文件不存在或为空: $src_key"; return 1; fi
    if ! cert_key_match "$src_crt" "$src_key"; then
        bad "证书与私钥不配对：$src_crt / $src_key"; return 1
    fi

    if [ "$(readlink -f "$src_crt" 2>/dev/null)" != "$(readlink -f "$dst_crt" 2>/dev/null)" ]; then
        cp -f "$src_crt" "$dst_crt"
    fi
    if [ "$(readlink -f "$src_key" 2>/dev/null)" != "$(readlink -f "$dst_key" 2>/dev/null)" ]; then
        cp -f "$src_key" "$dst_key"
    fi
    chmod 644 "$dst_crt"; chmod 600 "$dst_key"

    # profile.yaml 里指向新文件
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
    cert_summary "$dst_crt"
    CERT_INSTALLED=1
    return 0
}

# 自签：CN/SAN 用域名，397 天（接近 Let's Encrypt 风格），组织字段随机
make_cert_selfsigned() {
    local crt="$HERE/server.rsa.crt" key="$HERE/server.rsa.key"
    local cn="localhost"

    if [ "$INTERACTIVE" = "1" ]; then
        printf '  自签证书 CN（你的域名，回车用 localhost）: '
        read -r ans || true
        [ -n "${ans:-}" ] && cn="$ans"
    fi

    local orgs=("Example Consulting" "Acme Digital" "Nordwind Systems" "Lumen Media" "Blue Harbor Ltd")
    local org="${orgs[$((RANDOM % ${#orgs[@]}))]}"
    local san="DNS:$cn"
    printf '%s' "$cn" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' && san="IP:$cn"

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
        bad "没有 openssl（apt install openssl）"; return 1
    fi

    # 非交互/参数指定优先
    if [ -n "${CERT_ARG:-}" ] && [ -n "${KEY_ARG:-}" ]; then
        install_cert "$CERT_ARG" "$KEY_ARG"; return $?
    fi
    if [ "${CERT_ARG:-}" = "selfsigned" ]; then
        make_cert_selfsigned; return $?
    fi

    if [ "$INTERACTIVE" = "0" ]; then
        if [ -s "$HERE/server.rsa.crt" ] && [ -s "$HERE/server.rsa.key" ]; then
            ok "沿用已有的 server.rsa.crt / server.rsa.key"
            cert_summary "$HERE/server.rsa.crt"
            return 0
        fi
        make_cert_selfsigned; return $?
    fi

    printf '  证书来源：\n'
    printf '    1) 使用已有证书（输入 .cer/.crt 与 .key 的路径）\n'
    printf '    2) 自签一张（397 天，CN/SAN 用你的域名）\n'
    printf '  选择 [1 已有证书，回车默认]: '
    read -r sel || true
    [ -z "${sel:-}" ] && sel=1

    if [ "$sel" = "1" ]; then
        local cpath kpath
        printf '  证书文件路径（.cer / .crt / fullchain，例：/root/.acme.sh/1q.l.cd_ecc/fullchain.cer）: '
        read -r cpath || true
        printf '  私钥文件路径（.key，例：/root/.acme.sh/1q.l.cd_ecc/1q.l.cd.key）: '
        read -r kpath || true
        printf '  去掉可能存在的引号/空格: '
        cpath=$(printf '%s' "${cpath:-}" | sed 's/^["'\'']//; s/["'\'']$//; s/^ *//; s/ *$//')
        kpath=$(printf '%s' "${kpath:-}" | sed 's/^["'\'']//; s/["'\'']$//; s/^ *//; s/ *$//')
        if [ -z "$cpath" ] || [ -z "$kpath" ]; then
            bad "路径不能为空"; return 1
        fi
        install_cert "$cpath" "$kpath" || return 1
        dim ""
        dim "  以后证书续期后，让 Adaptix 生效有两种方式："
        dim "    · 手动：systemctl restart adaptix（若已装成服务）或重新运行本脚本"
        dim "    · 自动：acme.sh --install-cert -d <域名> --key-file $HERE/server.rsa.key --fullchain-file $HERE/server.rsa.crt --reloadcmd \"systemctl restart adaptix\""
        return 0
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

    local bak; bak=$(ls -1t "$PROFILE".bak.* 2>/dev/null | head -1)
    ok "已写入 profile.yaml（备份: ${bak:-无}）"
    dim "    port: $new_port"
    dim "    only_password: true"
    if [ -n "$new_pass" ]; then dim "    password: 已更新"; else dim "    password: 未改动"; fi
    return 0
}

# ============================================================================
# 附加：注册为 systemd 服务（开机自启）+ 证书更新后自动重启
# ============================================================================
install_service() {
    step "附加：systemd 服务"
    local unit=/etc/systemd/system/adaptix.service
    local do_svc=0 do_watch=0

    if [ "$INTERACTIVE" = "1" ]; then
        printf '  是否注册为 systemd 服务（开机自启、崩溃自动拉起）？[y/N]: '
        read -r ans || true
        case "${ans:-}" in y|Y|yes|YES) do_svc=1 ;; esac
        if [ "$do_svc" = "1" ]; then
            printf '  证书文件变化时自动重启（配合 acme 续期）？[Y/n]: '
            read -r ans || true
            case "${ans:-}" in ""|y|Y|yes|YES) do_watch=1 ;; esac
        fi
    fi

    if [ "$do_svc" = "0" ]; then
        dim "  未注册服务。以后需要时按下面模板手写（或再跑一次本脚本选 y）："
        dim "    /etc/systemd/system/adaptix.service"
        dim "      [Unit]"
        dim "      Description=Adaptix Teamserver"
        dim "      After=network-online.target"
        dim "      [Service]"
        dim "      Type=simple"
        dim "      WorkingDirectory=$HERE"
        dim "      ExecStart=$HERE/adaptixserver -profile profile.yaml"
        dim "      Restart=on-failure"
        dim "      RestartSec=5"
        dim "      LimitNOFILE=65535"
        dim "      [Install]"
        dim "      WantedBy=multi-user.target"
        dim "    然后：systemctl daemon-reload && systemctl enable --now adaptix"
        return 0
    fi

    if [ "$(id -u)" != "0" ]; then
        bad "注册服务需要 root（sudo ./install.sh）"; return 1
    fi
    if ! command -v systemctl >/dev/null 2>&1; then
        bad "没有 systemctl（不是 systemd 系统？）"; return 1
    fi

    cat > "$unit" <<EOF
[Unit]
Description=Adaptix Teamserver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$HERE
ExecStart=$HERE/adaptixserver -profile profile.yaml
Restart=on-failure
RestartSec=5
LimitNOFILE=65535
StandardOutput=journal
StandardError=journal
# 证书续期后生效的两种做法：
#   1) acme.sh --install-cert ... --reloadcmd "systemctl restart adaptix"
#   2) 启用 adaptix-cert.path（监听 server.rsa.crt 变化）

[Install]
WantedBy=multi-user.target
EOF
    ok "已写入 $unit"

    if [ "$do_watch" = "1" ]; then
        cat > /etc/systemd/system/adaptix-cert.path <<EOF
[Unit]
Description=Watch Adaptix TLS certificate changes

[Path]
PathChanged=$HERE/server.rsa.crt
PathChanged=$HERE/server.rsa.key
Unit=adaptix-cert.service

[Install]
WantedBy=paths.target
EOF
        cat > /etc/systemd/system/adaptix-cert.service <<'EOF2'
[Unit]
Description=Restart Adaptix after TLS certificate update

[Service]
Type=oneshot
ExecStart=/bin/systemctl restart adaptix.service
EOF2
        ok "已写入 adaptix-cert.path / adaptix-cert.service（证书变化 → 自动重启）"
    fi

    systemctl daemon-reload 2>/dev/null || true
    if systemctl enable adaptix.service >/dev/null 2>&1; then
        ok "已设为开机自启（systemctl enable adaptix）"
    else
        bad "enable 失败，手动执行：systemctl enable adaptix"
    fi
    if [ "$do_watch" = "1" ]; then
        systemctl enable --now adaptix-cert.path >/dev/null 2>&1 \
            && ok "已启用证书监听（adaptix-cert.path）" \
            || dim "    证书监听未启用：systemctl enable --now adaptix-cert.path"
    fi

    pkill -f "$HERE/adaptixserver -profile" >/dev/null 2>&1 && dim "    已停掉手动运行的实例（避免端口冲突）"
    if systemctl restart adaptix.service >/dev/null 2>&1; then
        ok "服务已启动：systemctl status adaptix / journalctl -u adaptix -f"
        SVC_INSTALLED=1
    else
        bad "启动失败，看日志：journalctl -u adaptix -n 50 --no-pager"
    fi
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
    check_ports || exit 1
    install_service

    if [ "${SVC_INSTALLED:-0}" = "1" ]; then
        printf '\n%s已作为 systemd 服务运行。常用命令：%s\n' "$C_DIM" "$C_Z"
        printf '  systemctl status adaptix      # 状态\n'
        printf '  journalctl -u adaptix -f      # 日志\n'
        printf '  systemctl restart adaptix     # 证书更新/改配置后重启\n'
        exit 0
    fi
    if [ "$NO_START" = "1" ]; then
        printf '\n%s配置完成。启动：%s./adaptixserver -profile profile.yaml\n' "$C_DIM" "$C_Z"
        exit 0
    fi
    run_server
}
main
