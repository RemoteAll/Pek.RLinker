# 第 184 步 · 打包产物「开箱」验收：dist zip → 解压 → **默认参数直接起**（不改任何配置）
#   → 自动分配唯一 ID（写回配置）→ 自动组网 → P2P 打洞成功（type=0 端口映射传输）
#   → 打洞不可用（--relay-only）走服务器中继（type=1 TcpRelay）。
# 用法： .\tools\smoke-package.ps1        （取 dist 里最新的 win-x64-server / win-x64-client zip）
# 端口： 服务端默认 61802(控制)/61803(信标)/61805(面板)；agent A 默认 61804；B 61806；C(--relay-only) 61807
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$work = Join-Path $root 'artifacts\pkg184'
$log = New-Object System.Collections.Generic.List[string]
function L($s) { $log.Add([string]$s); Write-Output ([string]$s) }
$fail = 0
function Check($name, $cond) { if ($cond) { L "OK   $name" } else { L "FAIL $name"; $script:fail++ } }

function WaitPort([int]$p, [int]$ms) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $ms) {
        try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect('127.0.0.1', $p); $c.Close(); return $true } catch { Start-Sleep -Milliseconds 250 }
    }
    return $false
}

function Start-App([string]$exe, [string[]]$argList, [string]$wd, [string]$outName) {
    $o = Join-Path $work $outName
    $e = Join-Path $work ($outName -replace '\.out\.txt$', '.err.txt')
    if ($argList -and $argList.Count -gt 0) {
        return Start-Process -FilePath $exe -ArgumentList $argList -WorkingDirectory $wd -RedirectStandardOutput $o -RedirectStandardError $e -PassThru -WindowStyle Hidden
    }
    return Start-Process -FilePath $exe -WorkingDirectory $wd -RedirectStandardOutput $o -RedirectStandardError $e -PassThru -WindowStyle Hidden
}

function Read-Text([string]$name) {
    $p = Join-Path $work $name
    if (-not (Test-Path $p)) { return '' }
    try { return (Get-Content $p -Raw -Encoding UTF8) } catch { return '' }
}

# 从日志里取随机令牌（不传 --token / RLINKER_TOKEN 时程序随机生成并打印）
function Wait-Token([string]$outName, [string]$pattern, [int]$ms = 25000) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $ms) {
        $t = Read-Text $outName
        $m = [regex]::Match($t, $pattern)
        if ($m.Success) { return $m.Groups[1].Value }
        Start-Sleep -Milliseconds 400
    }
    return ''
}

function Get-AgentStatus([int]$port, [string]$tok) {
    try { return Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/status" -Headers @{ 'x-token' = $tok } -TimeoutSec 8 } catch { return $null }
}

$sz = Get-ChildItem $dist -Filter 'rlinker-*-win-x64-server.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$cz = Get-ChildItem $dist -Filter 'rlinker-*-win-x64-client.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $sz -or -not $cz) { L 'SKIP: dist 里没有 win-x64-server / -client zip（先跑 .\tools\pack.ps1）'; exit 2 }
L ("package: server=" + $sz.Name + "  client=" + $cz.Name)

$busy = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
    Where-Object { @(61802, 61803, 61804, 61805, 61806, 61807, 61808) -contains $_.Port } | Select-Object -ExpandProperty Port
if ($busy) { L ("SKIP: 默认端口被占（本机已有实例在跑）: " + ($busy -join ',')); exit 2 }

Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
$srv = Join-Path $work 'srv'; $aDir = Join-Path $work 'a'; $bDir = Join-Path $work 'b'; $cDir = Join-Path $work 'c'; $dDir = Join-Path $work 'd'
foreach ($d in @($srv, $aDir, $bDir, $cDir, $dDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
Expand-Archive -Path $sz.FullName -DestinationPath $srv -Force
Expand-Archive -Path $cz.FullName -DestinationPath $aDir -Force
Expand-Archive -Path $cz.FullName -DestinationPath $bDir -Force
Expand-Archive -Path $cz.FullName -DestinationPath $cDir -Force
Expand-Archive -Path $cz.FullName -DestinationPath $dDir -Force

$sigExe = (Get-ChildItem $srv -Recurse -Filter 'rlinker-signal.exe' | Select-Object -First 1)
$agExe = (Get-ChildItem $aDir -Recurse -Filter 'rlinker-agent.exe' | Select-Object -First 1)
Check 'zip 解压出 rlinker-signal.exe' ($null -ne $sigExe)
Check 'zip 解压出 rlinker-agent.exe' ($null -ne $agExe)
if (-not $sigExe -or -not $agExe) { L 'EXTRACT-FAIL'; exit 1 }
$srv = $sigExe.DirectoryName
$aDir = $agExe.DirectoryName
$bDir = (Get-ChildItem $bDir -Recurse -Filter 'rlinker-agent.exe' | Select-Object -First 1).DirectoryName
$cDir = (Get-ChildItem $cDir -Recurse -Filter 'rlinker-agent.exe' | Select-Object -First 1).DirectoryName
$dDir = (Get-ChildItem $dDir -Recurse -Filter 'rlinker-agent.exe' | Select-Object -First 1).DirectoryName
# 每个客户端用「各自解压出来的那份」exe（开箱验收不共用一份.exe）
$aExe = Join-Path $aDir 'rlinker-agent.exe'; $bExe = Join-Path $bDir 'rlinker-agent.exe'
$cExe = Join-Path $cDir 'rlinker-agent.exe'; $dExe = Join-Path $dDir 'rlinker-agent.exe'
Check 'Windows 客户端包自带 wintun.dll（虚拟网卡驱动）' (Test-Path (Join-Path $aDir 'wintun.dll'))
Check '服务端包不带 wintun.dll（服务端不建虚拟网卡）' (-not (Test-Path (Join-Path $srv 'wintun.dll')))

# 清掉一切可能影响「默认值」的环境变量（开箱 = 什么都不设）
foreach ($n in @('RLINKER_TOKEN', 'RLINKER_AGENT_BASE', 'RLINKER_SIGNAL_BASE', 'RLINKER_VNET_AUTO', 'RLINKER_FLOW_REPORT', 'RLINKER_SIGNIN_ENABLED', 'RLINKER_SIGNIN_ANONYMOUS')) {
    Remove-Item "Env:$n" -ErrorAction SilentlyContinue
}
$env:RUST_LOG = 'info'
# 第 188 步：`own_tuntap_info` 按真实虚拟网卡设备状态上报 `Status`（C# `tuntapTransfer.Status`）→ 对端 `Status`
# 不是 Running 时 `TuntapPingTransfer.Ping` / 自动组网都不会理它 → 开箱验收必须让虚拟网卡真起来。
# 同机 4 个实例都用默认 wintun 适配器名 `rlinker` 会撞（os error 1247）→ A 走默认（无参），B/C/D 各带 `--vnet-name`。

# ---- 1) 服务端：不带任何参数 ----
$psig = Start-App $sigExe.FullName @() $srv 'signal.out.txt'
Check '服务端默认控制端口 61802 监听（无参启动）' (WaitPort 61802 30000)
Check '服务端默认面板端口 61805 监听（无参启动）' (WaitPort 61805 20000)
$tokSig = Wait-Token 'signal.out.txt' '程序令牌\s+([0-9a-f]{16})'
Check '服务端日志里取到随机程序令牌' ($tokSig -ne '')
$scfg = Join-Path $srv 'rlinker-signal.config.json'
Check '首启自生成 rlinker-signal.config.json' (Test-Path $scfg)
if (Test-Path $scfg) {
    $sc = Get-Content $scfg -Raw -Encoding UTF8 | ConvertFrom-Json
    Check '配置里 web_password 为随机 16 hex' ($sc.web_password -match '^[0-9a-f]{16}$')
    Check '配置里 control_port=61802 / beacon_port=61803' ($sc.control_port -eq 61802 -and $sc.beacon_port -eq 61803)
}

# ---- 2) 客户端 A：不带任何参数（默认 server 127.0.0.1:61802 / 面板 61804）----
$pa = Start-App $aExe @() $aDir 'a.out.txt'
Check '客户端 A 默认面板端口 61804 监听（无参启动）' (WaitPort 61804 40000)
$tokA = Wait-Token 'a.out.txt' 'web 访问令牌: ([0-9a-f]{16})'
Check '客户端 A 日志里取到随机程序令牌' ($tokA -ne '')

# 客户端 B：同一台机上只把面板端口错开（其余全默认）
$pb = Start-App $bExe @('--web-port', '61806', '--vnet-name', 'rlinker-b') $bDir 'b.out.txt'
Check '客户端 B 面板端口 61806 监听' (WaitPort 61806 40000)
$tokB = Wait-Token 'b.out.txt' 'web 访问令牌: ([0-9a-f]{16})'
Check '客户端 B 日志里取到随机程序令牌' ($tokB -ne '')

# ---- 3) 登录 + 服务端分配唯一 ID 并写回配置 ----
$sa = $null
$sw = [System.Diagnostics.Stopwatch]::StartNew()
while ($sw.ElapsedMilliseconds -lt 45000) {
    $sa = Get-AgentStatus 61804 $tokA
    if ($sa -and $sa.connected) { break }
    Start-Sleep -Milliseconds 700
}
Check '客户端 A 已登录信令（connected=true）' ($null -ne $sa -and $sa.connected -eq $true)
$sb = $null
$sw = [System.Diagnostics.Stopwatch]::StartNew()
while ($sw.ElapsedMilliseconds -lt 45000) {
    $sb = Get-AgentStatus 61806 $tokB
    if ($sb -and $sb.connected) { break }
    Start-Sleep -Milliseconds 700
}
Check '客户端 B 已登录信令（connected=true）' ($null -ne $sb -and $sb.connected -eq $true)
L ("A id=" + $sa.machine_id + "  B id=" + $sb.machine_id)
Check 'A 的 machine_id 由服务端分配（24 hex）' ($sa.machine_id -match '^[0-9a-f]{24}$')
Check 'B 的 machine_id 由服务端分配（24 hex）' ($sb.machine_id -match '^[0-9a-f]{24}$')
Check 'A/B machine_id 不同' ($sa.machine_id -ne $sb.machine_id)
$acfg = Join-Path $aDir 'rlinker-agent.config.json'
$acfgOk = $false
if (Test-Path $acfg) {
    $t = Get-Content $acfg -Raw -Encoding UTF8
    $acfgOk = ($t -match ('"machine_id"\s*:\s*"' + [regex]::Escape($sa.machine_id) + '"'))
}
Check 'A 的配置已生成且写回 machine_id（第一台无需手工配 ID）' $acfgOk

$ss = $null
try { $ss = Invoke-RestMethod -Uri 'http://127.0.0.1:61805/api/status' -Headers @{ Authorization = "Bearer $tokSig" } -TimeoutSec 8 } catch { }
Check '服务端 /api/status 在线节点数 = 2' ($null -ne $ss -and @($ss.nodes | Where-Object { $_.connected }).Count -eq 2)
Check '服务端 /api/status app_version 非空' ($null -ne $ss -and -not [string]::IsNullOrEmpty($ss.app_version))

# ---- 4) 自动组网 + P2P 打洞（两端都不手工 /api/connect）----
$p2p = $false; $p2pTxt = ''
$sw = [System.Diagnostics.Stopwatch]::StartNew()
while ($sw.ElapsedMilliseconds -lt 90000) {
    $sa = Get-AgentStatus 61804 $tokA
    $hit = @($sa.connections | Where-Object { $_.type -eq 0 -and $_.transport -match 'PortMap' })
    if ($hit.Count -gt 0) { $p2p = $true; $p2pTxt = ($hit | ConvertTo-Json -Compress); break }
    Start-Sleep -Milliseconds 1000
}
L ("p2p conn -> " + $p2pTxt)
Check '自动组网：A↔B 打洞成功（type=0 + Udp/TcpPortMap）' $p2p

# ---- 5) 打洞不可用（两端都 --relay-only）走服务器中继 ----
# 注1：只一端 --relay-only 不够 —— 对端（默认配置）会先试 P2P 并握手成功（实测 A→C 建了 UdpPortMap），
#      所以这里起 C / D 两个客户端都带 --relay-only，逼着 C↔D 那条隧道只能走 TcpRelay。
# 注2：C# 里中继许可走白名单（无白名单且非 super → 主控 `GetNodes` 回空 / `Bandwidth = Super ? 0 : -1`），
#      本项目 1:1。服务端首启随机生成 super_key/super_password 并写进 rlinker-signal.config.json，
#      运维把这对口令填到要当中继管理员的客户端即可（这里直接取它来验中继通）。
$sKey = ''; $sPwd = ''
if (Test-Path $scfg) {
    $s2 = Get-Content $scfg -Raw -Encoding UTF8 | ConvertFrom-Json
    $sKey = [string]$s2.super_key; $sPwd = [string]$s2.super_password
}
Check '服务端首启自生成 super_key/super_password（不再是默认 snltty）' ($sKey -ne '' -and $sPwd -ne '' -and $sKey -ne 'snltty')
$pc = Start-App $cExe @('--web-port', '61807', '--relay-only', '--super-key', $sKey, '--super-password', $sPwd, '--vnet-name', 'rlinker-c') $cDir 'c.out.txt'
Check '客户端 C（--relay-only）面板端口 61807 监听' (WaitPort 61807 40000)
$tokC = Wait-Token 'c.out.txt' 'web 访问令牌: ([0-9a-f]{16})'
Check '客户端 C 日志里取到随机程序令牌' ($tokC -ne '')
$pd = Start-App $dExe @('--web-port', '61808', '--relay-only', '--super-key', $sKey, '--super-password', $sPwd, '--vnet-name', 'rlinker-d') $dDir 'd.out.txt'
Check '客户端 D（--relay-only）面板端口 61808 监听' (WaitPort 61808 40000)
$tokD = Wait-Token 'd.out.txt' 'web 访问令牌: ([0-9a-f]{16})'
Check '客户端 D 日志里取到随机程序令牌' ($tokD -ne '')
$relay = $false; $relayTxt = ''
$sw = [System.Diagnostics.Stopwatch]::StartNew()
while ($sw.ElapsedMilliseconds -lt 120000) {
    $sc2 = Get-AgentStatus 61807 $tokC
    $hit = @($sc2.connections | Where-Object { $_.type -eq 1 })
    if ($hit.Count -gt 0) { $relay = $true; $relayTxt = ($hit | ConvertTo-Json -Compress); break }
    Start-Sleep -Milliseconds 1000
}
L ("relay conn -> " + $relayTxt)
Check '打洞不可用走中继：C↔D 建中继隧道（type=1 TcpRelay）' $relay

if ($fail -eq 0) { L 'SMOKE-PACKAGE-OK' } else { L ("SMOKE-PACKAGE-FAIL(" + $fail + ")") }
[System.IO.File]::WriteAllLines((Join-Path $root 'artifacts\smoke-package-result.txt'), $log, (New-Object System.Text.UTF8Encoding($false)))

# 收尾：只杀本次起的进程（按可执行文件路径在 pkg184 下）
foreach ($proc in @($psig, $pa, $pb, $pc, $pd)) {
    if ($proc) { try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch { } }
}
Get-CimInstance Win32_Process -Filter "Name='rlinker-agent.exe' OR Name='rlinker-signal.exe'" |
    Where-Object { $_.CommandLine -like '*pkg184*' -or $_.ExecutablePath -like '*pkg184*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
if ($fail -eq 0) { exit 0 } else { exit 1 }
