# 部署前的"别被扫出来"清单（新 VPS 用）

> 你上一个 IP 被网络空间搜索引擎（Shodan / Censys / FOFA / Quake / ZoomEye）
> 收录过 CS 的监听器，所以那个 IP 已经"烧了"。换新 VPS 时按这份清单走，
> 目标是：**扫描器扫到这台机器时，看到的是一台普通网站，而不是 C2。**

## 0. 扫描器到底看什么（先知道对手）

| 维度 | 它们如何识别 | 我们要做的 |
|---|---|---|
| **开放端口** | 全网 masscan 定期扫常见端口（443/8443/8080/50050/8443…） | 公网只暴露 443（或经 CDN），其它端口一律只监听 127.0.0.1 |
| **TLS 证书** | 自签 + `CN=localhost` + 10 年有效期 = 一眼可疑（Censys 会索引证书） | 用真证书（Let's Encrypt / CF Origin Cert） |
| **TLS 指纹（JARM/JA3S）** | Go `crypto/tls` 的扩展顺序/套件集合有稳定指纹 | 前面挂 nginx（OpenSSL），把指纹换成 nginx 的 |
| **HTTP 头** | `Server:`、`X-*`、错误页 HTML 特征 | nginx 统一发正常头；`server_tokens off`；错误页用真实 404 页 |
| **响应语义** | 任意 URI 都返回 200/空体 = 强特征 | 非 beacon 请求一律落到静态诱饵站，返回真实页面/404 |
| **路径枚举** | 扫 `/api`、`/admin`、`.git`、`/endpoint` 等 | 诱饵站里放正常的目录结构；C2 路径只接受"POST + 心跳头" |
| **UA / 行为** | Shodan/Censys/Zgrab/Nuclei 的 UA 是公开的 | nginx 直接 `return 444` |
| **CT 日志** | 证书会被写进 Certificate Transparency 日志 → 域名暴露 | 用 CF Origin Cert（不进 CT）或 LE（进 CT，但域名本身也算正常） |

## 1. 端口分层（最关键的一条）

```
公网:  443   → nginx（真证书 + 诱饵站 + 只把 beacon 转给后端）
公网:  80    → 301 到 443
本地:  127.0.0.1:8443   → Adaptix HTTP listener（SSL 关，由 nginx 终止 TLS）
本地:  127.0.0.1:8009   → Adaptix teamserver（客户端通过 SSH 隧道/WireGuard 连）
```

- **teamserver 千万不要绑 0.0.0.0**：它是管理面，暴露即等于把后台给扫描器；
  客户端连它用 `ssh -L 8009:127.0.0.1:8009 root@VPS` 或 WireGuard。
- 改 `profile.yaml`：

```yaml
Teamserver:
  interface: "127.0.0.1"     # ← 不要 0.0.0.0
  port: 8009
```

- 监听器（客户端里建）：
  - **Host & port (Bind)**：`127.0.0.1` / `8443`
  - **Callback addresses**：`c2.1q.l.cd:443`（走 CF 时）或 `c2.1q.l.cd:8443`（灰云直连）
  - **Use SSL**：**不勾**（TLS 由 nginx 负责；否则双重 TLS 会失败）

## 2. nginx 前置（本仓库 `deploy/nginx-c2.conf` + `deploy/snippets/c2-proxy.conf`）

```bash
sudo apt install -y nginx certbot python3-certbot-nginx
sudo certbot --nginx -d c2.1q.l.cd            # 真证书，别自签
sudo cp deploy/nginx-c2.conf /etc/nginx/conf.d/c2.conf
sudo mkdir -p /etc/nginx/snippets /var/www/decoy
sudo cp deploy/snippets/c2-proxy.conf /etc/nginx/snippets/c2-proxy.conf
# 放一个真实的静态站（公司介绍/博客/文档，随便什么正常内容）+ 自己的 404.html
sudo cp -r /path/to/decoy-site/. /var/www/decoy/
sudo nginx -t && sudo systemctl reload nginx
```

它做了四件事：扫描器 UA → 444；非 POST/无心跳头 → 诱饵站；真 beacon → 127.0.0.1:8443；
后端错误页 → 诱饵 404（不让扫描器从错误页认出 Go）。

## 3. TLS / 证书

| 做法 | 评价 |
|---|---|
| 自签 `CN=localhost`（Adaptix 默认自动生成） | ❌ Censys 直接索引，最容易被标 |
| Let's Encrypt for `c2.1q.l.cd` | ✅ 最常见、最不显眼（进 CT 日志，但域名本身正常） |
| CF Origin Certificate（15 年，私有 CA） | ✅ 不进 CT；但只在 CF↔源站之间用，公网看到的是 CF 的证书 |
| 不用 TLS（纯 HTTP） | ❌ 明文 `POST /api/v1/status` 会被中间设备记录 |

**推荐组合**：公网 443 用 LE 证书（或挂 CF 用 CF 的证书），源站 8443 由 nginx 终止 TLS。

## 4. 云厂商 / IP 侧

- 选**没被收录过**的新 IP：部署前先查
  `shodan host <IP>`、`https://search.censys.io`、`https://fofa.info`、`https://quake.360.net`
  —— 有任何 C2/扫描历史就换 IP/换地域，别浪费配置时间。
- 云厂商防火墙（安全组）只放 80/443；8443 与 8009 **不要**在安全组里开。
- 别在同一 IP 上跑其它对外服务（web/邮件/面板）；不要装常见面板（宝塔等会自己暴露端口）。
- 服务器时区/主机名/language 这些不重要；**别用默认主机名里带产品名的镜像**。

## 5. 域名与 CDN

- `c2.1q.l.cd` → CF **橙云**，源站 IP 完全隐藏（Origin Rule 把 443 转到 8443，免费版支持）。
- 一条域名只服务一条链路；换样本换子域（`c2b.`、`c2c.`），别让一个域名被打标带走全部。
- CF 侧要关：Bot Fight Mode、Security Level（调 Essentially Off）、对 C2 路径 Bypass cache。
- CF 的 100s 超时与 100MB 上限要记住（大文件下载分片）。

## 6. 部署后自检（每项都要过）

```bash
# 1) 公网只应有 80/443
sudo ss -lntp | awk 'NR==1 || /LISTEN/'

# 2) 从外部扫自己（换一台机器跑）
nmap -Pn -p 1-10000 --open <VPS_IP>          # 期望：只有 80/443
curl -sk https://c2.1q.l.cd/ -I              # 期望：nmap/nginx 的正常头（Server: nginx）
curl -sk https://c2.1q.l.cd/wp-admin -o /dev/null -w '%{http_code}\n'   # 期望 404（诱饵站）
curl -sk -X POST https://c2.1q.l.cd/api/v1/status -o /dev/null -w '%{http_code}\n'
#    无心跳头 -> 应落到诱饵 404；带 X-Request-Id 才是 beacon 通道

# 3) TLS 指纹对比（在外部机器）
#    有 TLS 指纹工具（ja3/ja4/jarm）时比对：应与同机其它 nginx 站点一致
curl -sk https://c2.1q.l.cd/api/v1/status --data x -o /dev/null -w '%{http_version} %{http_code}\n'

# 4) 扫描器视角复查（部署 24h 后再查，确认没被收录）
#    shodan / censys / fofa / quake 搜 c2.1q.l.cd 与 IP
```

## 7. 常见错误（会让 IP 立刻"烧掉"）

| 错误 | 后果 |
|---|---|
| teamserver 绑 0.0.0.0:8009 + 安全组开 | 直接被扫描器识别为 Adaptix 管理面 |
| 监听器自签证书暴露在公网 | Censys 索引证书，域名/IP 进库 |
| 任何 URI 都 200 空响应 | 指纹库靠这个标 C2 |
| 用 `8443/50050/50051` 这类常见 C2 端口 | 这些端口本来就是 masscan 的重点 |
| 一台机器上同时开 CS/Adaptix 多个 C2 | 交叉关联，一次被抓全烧 |
| 不关 CF 的 Bot Fight | beacon 被挑战，链路不稳定（也容易被沙盒观察到） |

## 8. 不开 SSH 隧道：teamserver 走高位端口 + 特征伪装

不想每次都开 `ssh -L` 的话，按下面三点做就够（客户端直连 `高位端口`，无需隧道）。

### 8.1 端口选择

| 端口类型 | 例子 | 评价 |
|---|---|---|
| C2 常见端口 | 50050、8443、8080、443 | ❌ 全网 masscan 的重点，长期被扫 |
| 云厂商高频端口 | 3389、22、2375、7001 | ❌ 同样在扫描列表里 |
| **看起来像正常服务的端口** | 9443（管理面常用）、10443、20443、39000+、49152+（动态端口区） | ✅ 扫描收益低 |
| 随机高位（每次部署换） | `$(shuf -i 30000-60000 -n 1)` | ✅ 最省心 |

```yaml
Teamserver:
  interface: "0.0.0.0"
  port: 39127          # ← 随机高位，别用 50050/8443
  endpoint: "/v1/session"   # ← 别用默认 /endpoint
```

### 8.2 让"扫到也进不来"

三层叠加，任何一层挡住扫描器就够：

1. **云安全组白名单**：teamserver 端口只允许你常出网的 IP/网段（`x.x.x.x/32`）。
   动态 IP 就放一个 /24 + 用 DDNS 脚本定时更新，比 SSH 隧道省事。
2. **fail2ban**：连续 5 次 401/404 就封 1 小时
   ```ini
   [adaptix]
   enabled  = true
   port     = 39127
   filter   = adaptix
   logpath  = /root/go/Adaptix/logs/adaptix.log
   maxretry = 5
   bantime  = 3600
   ```
3. **端口敲门（可选）**：`knockd` 或一个 cloud-init 脚本，按顺序访问三个高位端口才临时放行。

### 8.3 服务端特征（本仓库已改）

| 特征 | 改前 | 改后（v1.2-94 起） |
|---|---|---|
| 响应头 | Go/gin 默认，没有 `Server` | 所有响应带 `Server: nginx/1.24.0` + `X-Content-Type-Options`/`Referrer-Policy`/`X-Frame-Options`（`camouflageMiddleware`，值可在 profile.yaml 改） |
| 未知路径 | gin 默认 404 | 返回 `404page.html` + 你在 profile 里配置的头（已存在） |
| 证书 | 自签 `CN=localhost`、3650 天 | `CN=<你的域名>` + SAN、397 天、随机组织字段（`install.sh` 生成；有真证书就换成真证书） |
| 端点路径 | `/endpoint` | 改成随机路径，例如 `/v1/session`（`profile.yaml` 的 `endpoint`） |
| TLS 版本/套件 | 默认 | 限制 TLS1.2–1.3 + 现代套件（已存在于 profile） |

> 想更彻底：在 teamserver 前面再挂一层 nginx（`deploy/nginx-c2.conf` 的思路），
> 把 JARM/JA3S 指纹也换成 nginx 的；客户端改成连 nginx 的 443（或用同一台 nginx 的另一个 server_name）。