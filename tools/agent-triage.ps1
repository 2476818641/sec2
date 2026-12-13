<#
.SYNOPSIS
  agent-triage.ps1 —— 在"agent 上不了线"的那台 Windows 上跑一遍，定位是"跑不起来"还是"连不出去"。

.DESCRIPTION
  同一个 exe 在 A 机能上线、B 机不能，差异只可能来自四类：
    ① 进程根本没起来（被杀软拦、反模拟器门判定失败、缺 DLL）
    ② 起来了但连不出去（DNS / 代理 / 防火墙 / 端口被封 / IPv6-only）
    ③ 连上了但服务端没响应（服务端端口没绑、域名解析到旧 IP）
    ④ 上线了但很快掉（会话被清、kill date）

  本脚本只读不写、不联网扫描，输出一张判定表 + 下一步动作。

.PARAMETER AgentPath
  被测 agent 的路径（默认：当前目录 agent.x64.exe）

.PARAMETER Callback
  回调地址 host:port（如 c2.1q.l.cd:8443；默认从参数缺省时只做本地检查）

.PARAMETER WatchSeconds
  观察 agent 存活的时间（默认 25 秒）

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File agent-triage.ps1 -AgentPath C:\Users\x\Desktop\agent.x64.exe -Callback c2.1q.l.cd:8443
#>
param(
    [string]$AgentPath = ".\agent.x64.exe",
    [string]$Callback  = "",
    [int]$WatchSeconds = 25
)

$ErrorActionPreference = 'Continue'
$ok   = @(); $bad = @(); $warn = @()
function Ok($m)   { $script:ok   += $m; Write-Host ("  [ OK ] "   + $m) -ForegroundColor Green }
function Bad($m)  { $script:bad  += $m; Write-Host ("  [FAIL] "   + $m) -ForegroundColor Red }
function Warn($m) { $script:warn += $m; Write-Host ("  [WARN] "   + $m) -ForegroundColor Yellow }
function Sec($m)  { Write-Host ""; Write-Host ("== " + $m + " ==") -ForegroundColor Cyan }
function Get-SysInfo([string]$Class, [string]$Namespace = 'root\cimv2') {
    # PowerShell 5.1 某些机器上 CimCmdlets 自动加载会失败，退回到 Get-WmiObject
    try { return @(Get-CimInstance -ClassName $Class -Namespace $Namespace -ErrorAction Stop) } catch { }
    try { return @(Get-WmiObject  -Class $Class -Namespace $Namespace -ErrorAction Stop) } catch { }
    return @()
}

Write-Host "agent 上线失败排查" -ForegroundColor White
Write-Host ("  主机: " + $env:COMPUTERNAME + "  用户: " + $env:USERNAME + "  时间: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
$osName = ""
try {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $osName = "$($cv.ProductName) $($cv.DisplayVersion) build $($cv.CurrentBuild).$($cv.UBR)"
} catch {
    $osInfo = Get-SysInfo 'Win32_OperatingSystem'
    if ($osInfo.Count) { $osName = $osInfo[0].Caption }
}
Write-Host ("  OS  : " + $osName + "  (" + [Environment]::OSVersion.Version + ")")

# ============================================================ 1. 样本本体
Sec "1/6 样本本体"
if (-not (Test-Path $AgentPath)) {
    Bad ("找不到文件: " + $AgentPath)
    Write-Host "  结论：先确认 agent 真的拷到这台机器上了（路径/权限/杀软隔离区）。"
    exit 1
}
$fi = Get-Item $AgentPath
$bytes = [System.IO.File]::ReadAllBytes($AgentPath)
try { $sha = (Get-FileHash $AgentPath -Algorithm SHA256).Hash.ToLower() } catch { $sha = ([System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join '' }
Write-Host ("  大小: {0} 字节" -f $fi.Length)
Write-Host ("  SHA256: " + $sha)

# PE 解析：子系统 / 段 / 导入
$pe = $null
try {
    $e_lfanew = [BitConverter]::ToInt32($bytes, 0x3C)
    if (($bytes[0] -ne 0x4D) -or ($bytes[1] -ne 0x5A)) { throw "不是 MZ" }
    $opt  = $e_lfanew + 24
    $magic = [BitConverter]::ToUInt16($bytes, $opt)
    $is64  = ($magic -eq 0x20B)
    $subsys = [BitConverter]::ToUInt16($bytes, $opt + 68)
    $nsec   = [BitConverter]::ToUInt16($bytes, $e_lfanew + 6)
    $optSize = [BitConverter]::ToUInt16($bytes, $e_lfanew + 20)
    $subMajor = [BitConverter]::ToUInt16($bytes, $opt + 48)
    $subMinor = [BitConverter]::ToUInt16($bytes, $opt + 50)
    $pe = [pscustomobject]@{ Is64=$is64; Subsys=$subsys; Sections=$nsec; SubVer="$subMajor.$subMinor"; Opt=$opt; OptSize=$optSize; E=$e_lfanew }

    # 段名
    $secOff = $opt + $optSize
    $names = @()
    for ($i = 0; $i -lt $nsec; $i++) {
        $o = $secOff + $i * 40
        $n = -join ($bytes[$o..($o+7)] | ForEach-Object { if ($_ -ge 32 -and $_ -lt 127) { [char]$_ } else { '' } })
        $names += $n
    }
    Write-Host ("  PE: " + $(if ($is64) { "PE32+" } else { "PE32" }) + "  段数=" + $nsec + "  SubsystemVersion=" + $pe.SubVer + "  段名=" + ($names -join ' '))

    # 导入 DLL（解析 Import Directory）
    $ddOff = $opt + $(if ($is64) { 112 } else { 96 })
    $impRva = [BitConverter]::ToUInt32($bytes, $ddOff + 8)   # 目录[1] = Import，目录[0] 是 Export
    $dlls = @()
    if ($impRva -ne 0) {
        # rva -> file offset
        $secOff2 = $opt + $optSize
        $sections = @()
        for ($i = 0; $i -lt $nsec; $i++) {
            $o = $secOff2 + $i * 40
            $sections += [pscustomobject]@{
                VA  = [BitConverter]::ToUInt32($bytes, $o + 12)
                VS  = [BitConverter]::ToUInt32($bytes, $o + 8)
                RS  = [BitConverter]::ToUInt32($bytes, $o + 16)
                RP  = [BitConverter]::ToUInt32($bytes, $o + 20)
            }
        }
        function RvaToOff([uint32]$rva) {
            foreach ($s in $sections) {
                if ($rva -ge $s.VA -and $rva -lt ($s.VA + [Math]::Max($s.VS, $s.RS))) {
                    $d = $rva - $s.VA
                    if ($d -lt $s.RS) { return [int]($s.RP + $d) }
                }
            }
            return -1
        }
        $o = RvaToOff $impRva
        while ($o -gt 0 -and $o + 20 -le $bytes.Length) {
            $nameRva = [BitConverter]::ToUInt32($bytes, $o + 12)
            $firstThunk = [BitConverter]::ToUInt32($bytes, $o)
            if ($nameRva -eq 0 -and $firstThunk -eq 0) { break }
            $no = RvaToOff $nameRva
            if ($no -gt 0) {
                $end = $no
                while ($end -lt $bytes.Length -and $bytes[$end] -ne 0) { $end++ }
                $dlls += [System.Text.Encoding]::ASCII.GetString($bytes, $no, $end - $no)
            }
            $o += 20
            if ($dlls.Count -gt 64) { break }
        }
    }
    if ($dlls.Count -eq 0) {
        Write-Host "  导入: （空导入表）"
    } else {
        Write-Host ("  导入: " + ($dlls -join ', '))
        $ucrt = $dlls | Where-Object { $_ -like 'api-ms-win-crt-*' -or $_ -eq 'ucrtbase.dll' }
        $stdcpp = $dlls | Where-Object { $_ -like 'libstdc++*' -or $_ -like 'libgcc*' -or $_ -like 'libwinpthread*' }
        if ($ucrt)   { Warn ("依赖 UCRT（" + ($ucrt -join ',') + "）—— Win7 需 KB2999226；Win10+ 自带") }
        if ($stdcpp) { Bad  ("依赖 " + ($stdcpp -join ',') + " —— Windows 上没有这些 DLL，进程会直接起不来（换非 clang 链接或静态链接的版本）") }
    }
} catch {
    Bad ("PE 解析失败: " + $_.Exception.Message)
}

# ============================================================ 2. 进程能否起来
Sec "2/6 进程能否起来（最关键：分清「跑不起来」和「连不出去」）"
$proc = $null
try {
    $proc = Start-Process -FilePath (Resolve-Path $AgentPath) -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds $WatchSeconds
    if ($proc.HasExited) {
        Bad ("进程在 " + $WatchSeconds + " 秒内退出，退出码 0x" + ("{0:X8}" -f $proc.ExitCode))
        switch ([uint32]$proc.ExitCode) {
            0xC0000135 { Write-Host "  → STATUS_DLL_NOT_FOUND：缺 DLL（看上面「导入」那行的警告）" }
            0xC0000005 { Write-Host "  → STATUS_ACCESS_VIOLATION：崩溃（换 -DNO_ANTI_EMU 或 dbg 版看日志）" }
            0xC0000409 { Write-Host "  → STATUS_STACK_BUFFER_OVERRUN / __fastfail：通常是杀软或反模拟器门主动终止" }
            default    { Write-Host "  → 也可能是杀软直接 TerminateProcess（见第 3 项检测记录）" }
        }
    } else {
        Ok ("进程存活（PID " + $proc.Id + "，观察 " + $WatchSeconds + " 秒）→ 说明代码在跑，问题在「连不出去」")
    }
} catch {
    Bad ("启动失败: " + $_.Exception.Message + "（被杀软拦截/权限/隔离区？）")
}

# ============================================================ 3. 杀软是否动手
Sec "3/6 杀软/EDR 是否拦截过"
# Get-Mp* 只在 Windows PowerShell 5.1 里存在；pwsh(7) 下改用事件日志
$mpChecked = $false
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    try {
        Import-Module Defender -ErrorAction SilentlyContinue
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $mpChecked = $true
        Write-Host ("  Defender 实时保护: " + $mp.RealTimeProtectionEnabled + "  Tamper: " + $mp.IsTamperProtected)
        $det = Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 5
        if ($det) {
            Bad ("发现 Defender 检测记录 " + $det.Count + " 条：")
            $det | ForEach-Object { Write-Host ("      " + $_.InitialDetectionTime + "  " + ($_.Resources -join ';')) }
        } else { Ok "Defender 无检测记录" }
    } catch { Warn ("Defender 模块不可用（常见于装了第三方杀软后 Defender 被接管）：" + $_.Exception.Message) }
}
if (-not $mpChecked) {
    try {
        $ev = Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 60 -ErrorAction Stop |
              Where-Object { $_.Id -eq 1006 -or $_.Id -eq 1007 -or $_.Id -eq 1116 -or $_.Id -eq 1117 } |
              Select-Object -First 5
        if ($ev) {
            Bad ("Defender 事件日志有 " + $ev.Count + " 条检测/处置记录（最近 60 条内）：")
            $ev | ForEach-Object { Write-Host ("      " + $_.TimeCreated + "  EventID=" + $_.Id) }
        } else { Ok "Defender 事件日志无检测记录（最近 60 条）" }
    } catch { Warn ("读不到 Defender 事件日志（权限/未启用/非 Defender）：" + $_.Exception.Message) }
}

try {
    $third = Get-SysInfo 'AntiVirusProduct' 'root\SecurityCenter2'
    if ($third) { Write-Host ("  已注册的杀软: " + (($third | ForEach-Object { $_.displayName }) -join ', ')) }
} catch { }

# ============================================================ 4. 网络可达性
Sec "4/6 网络可达性（DNS / TCP / 代理）"
if ([string]::IsNullOrWhiteSpace($Callback)) {
    Warn "未提供 -Callback host:port，跳过连接测试"
} else {
    $parts = $Callback.Split(':')
    $host_ = $parts[0]; $port_ = if ($parts.Count -gt 1) { [int]$parts[1] } else { 443 }

    $isIp = $host_ -match '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
    if ($isIp) {
        Ok ("回调地址是裸 IP（跳过 DNS）: " + $host_)
    } else {
    try {
        $dns = Resolve-DnsName $host_ -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 6
        if ($dns) {
            Ok ("DNS: " + $host_ + " -> " + (($dns | ForEach-Object { $_.IPAddress }) -join ', '))
            $priv = $dns | Where-Object { $_.IPAddress -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' }
            if ($priv) { Warn "解析到内网地址（DNS 劫持/企业 DNS？agent 会连不出去）" }
        } else { Bad ("DNS 无解析结果: " + $host_) }
    } catch { Bad ("DNS 解析失败: " + $_.Exception.Message) }
    }

    $t = Test-NetConnection -ComputerName $host_ -Port $port_ -InformationLevel Quiet -WarningAction SilentlyContinue
    if ($t) { Ok ("TCP " + $host_ + ":" + $port_ + " 可达") } else { Bad ("TCP " + $host_ + ":" + $port_ + " 不可达（防火墙/企业网络/端口被封）") }

    try {
        $wp = netsh winhttp show proxy 2>$null
        if ($wp -match 'Proxy Server\(s\)\s*:\s*(\S+)') {
            Warn ("系统 WinHTTP 代理: " + $Matches[1] + "（agent 直连不走代理，可能被企业网络拦）")
        } else { Ok "系统 WinHTTP 代理: 未设置（直连）" }
    } catch { }
    $envProxy = @($env:HTTP_PROXY, $env:HTTPS_PROXY) | Where-Object { $_ }
    if ($envProxy) { Warn ("环境变量代理: " + ($envProxy -join ', ')) }
}

# ============================================================ 5. 虚拟化/反模拟器门
Sec "5/6 虚拟化状态（关系到反模拟器门是否误判）"
$model = ""; $vendor = ""; $hv = "?"
try {
    $bios = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction Stop
    $model = ("$($bios.SystemManufacturer) $($bios.SystemProductName)").Trim()
} catch { }
try {
    $disk = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Disk\Enum' -ErrorAction Stop).'0'
    if ($disk) { $vendor = [string]$disk }
} catch { }
$cpuArr = Get-SysInfo 'Win32_Processor'
$cpuName = if ($cpuArr.Count) { $cpuArr[0].Name } else { "" }
if (-not $cpuName) {
    try { $cpuName = (Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction Stop).ProcessorNameString } catch { }
}
$csArr  = Get-SysInfo 'Win32_ComputerSystem'
if ($csArr.Count) {
    $hv = [string]$csArr[0].HypervisorPresent
    if (-not $model) { $model = [string]$csArr[0].Model }
}
Write-Host ("  型号: " + $(if ($model) { $model } else { "（读不到）" }) + "   CPU: " + $(if ($cpuName) { $cpuName } else { "（读不到）" }) + "   HypervisorPresent: " + $hv)
if ($vendor) { Write-Host ("  系统盘设备: " + $vendor) }

$vmHit = ($model -match 'Virtual|VMware|VirtualBox|KVM|QEMU|Hyper|innotek|Bochs|Xen') -or
         ($cpuName -match 'QEMU|VMware|Virtual') -or
         ($vendor -match 'VMware|VirtualBox|QEMU|Msft Virtual|Xen')
if ($vmHit) {
    Warn "本机是虚拟机（型号/CPU/磁盘命中 VM 特征）→ 反模拟器门可能误判，用 -NoAntiEmu 版对照"
} elseif ($hv -eq "False") {
    Ok "物理机（HypervisorPresent=False）→ 无反模拟器误判风险"
} elseif ($vendor -and -not $vmHit) {
    Ok ("物理机（系统盘为真实硬件：" + $vendor + "）→ 反模拟器误判风险低")
} else {
    Warn "虚拟化状态读不到；若进程秒退，直接试用 -NoAntiEmu 版"
}
# ============================================================ 6. 结论
Sec "6/6 结论"
if ($proc -and -not $proc.HasExited) { try { Stop-Process -Id $proc.Id -Force } catch { } }

if ($bad.Count -eq 0 -and $warn.Count -eq 0) {
    Write-Host "  本机一切正常：进程存活、网络可达、无反模拟器风险 → 问题在服务端侧（端口未绑/域名解析旧 IP/会话被清）" -ForegroundColor Yellow
} else {
    if ($bad.Count)  { Write-Host ("  明确异常 " + $bad.Count + " 项（上面标 [FAIL]），优先处理这些") -ForegroundColor Red }
    if ($warn.Count) { Write-Host ("  可疑项   " + $warn.Count + " 项（上面标 [WARN]）") -ForegroundColor Yellow }
}
Write-Host ""
Write-Host "下一步对照实验（同一 exe 在 A 机正常、B 机异常时最有效）："
Write-Host "  1) 若第 2 项显示进程秒退 → 换 -DNO_ANTI_EMU 构建再试（反模拟器门误判）"
Write-Host "  2) 若第 4 项 TCP 不通      → 用浏览器/curl 访问同一 host:port，确认是否企业网络限制"
Write-Host "  3) 若第 3 项有检测记录     → 换签名版本或白加黑宿主，别在同机反复试（样本会被拉黑）"
Write-Host "  4) 若全部通过但没上线     → 在服务端看是否有该 IP 的请求（tcpdump/nginx 日志），区分「到达但被丢」vs「根本没到」"

