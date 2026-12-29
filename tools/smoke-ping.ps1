# 对端延迟端到端冒烟（C# `TuntapPingTransfer.Ping` / `SubscribePing`）：
#   起 signal + A/B -> A、B 虚拟 IP 设成回环地址（127.0.0.1 / 127.0.0.2，本机可 ping 通）并开 AutoConnect 开关；
#   等 decenter 同步 -> A 起 loopback 设备 -> POST /api/tuntap/subscribeping：
#     首次 ran=true，delays 里自己与对端都 >= 0（-1 表示不通）；
#     紧接着再调一次 → ran=false（C# 3000ms 节流）；
#   /api/vnet 的 `delays` / `switch` 字段与本次结果一致。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Start-Bg($exe, $argsArr, $outName, $errName) {
    return Start-Process -FilePath (Join-Path $bin $exe) -ArgumentList $argsArr `
        -RedirectStandardOutput (Join-Path $art $outName) -RedirectStandardError (Join-Path $art $errName) -PassThru -WindowStyle Hidden
}
function PostApi($port, $path, $body) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 20 -UseBasicParsing).Content
}
function GetApi($port, $path) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method GET -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
}

# 等某 TCP 端口进入监听（debug 构建的 signal 从起到 control 端口监听实测 ~3.5s；
# 原先固定 `Start-Sleep -Milliseconds 800` 会让 agent 撞 `os error 10061`、10s 重试后冒烟已超时 → 假失败）
function Wait-Port([int]$port, [int]$timeoutMs = 15000) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        try {
            $hit = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
                Where-Object { $_.Port -eq $port } | Select-Object -First 1
            if ($hit) { return $true }
        } catch { }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18580','--beacon-port','18581') 'sv-pg-sig.out.txt' 'sv-pg-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18580 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18580','--beacon-port','18581','--web-port','18590','--token','test') 'sv-pg-a.out.txt' 'sv-pg-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18580','--beacon-port','18581','--web-port','18591','--token','test') 'sv-pg-b.out.txt' 'sv-pg-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18590, 18591)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$ok = $true
try {
    $null = PostApi 18590 '/api/connect' '{"to":"B"}'
    # switch=8 = TuntapSwitch.AutoConnect（开着就不按「有隧道」过滤对端）
    Write-Output ("VNET-A: " + (PostApi 18590 '/api/vnet' '{"vip":"127.0.0.1","prefix":24,"switch":8,"peers":{"127.0.0.2":"B"}}'))
    Write-Output ("VNET-B: " + (PostApi 18591 '/api/vnet' '{"vip":"127.0.0.2","prefix":24,"switch":8,"peers":{"127.0.0.1":"A"}}'))
    Write-Output ("DEV-A: " + (PostApi 18590 '/api/vnet/device' '{"kind":"loopback","name":"rl-a"}'))
    # 第 188 步：`own_tuntap_info` 按真实虚拟网卡设备状态报 `Status`（C# `tuntapTransfer.Status`）→
    # 两端都要起设备（loopback 即可），否则对端 Status 不是 Running，`TuntapPingTransfer.Ping` 同款过滤会把该端排除
    Write-Output ("DEV-B: " + (PostApi 18591 '/api/vnet/device' '{"kind":"loopback","name":"rl-b"}'))
    # 等 decenter 把两端 TuntapInfo 互报过去（A 看到 B 的 Status 含 Running=2 再 ping）
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt 10000) {
        try {
            $va = (GetApi 18590 '/api/vnet') | ConvertFrom-Json
            if ($va.peer_infos -and $va.peer_infos.B -and (([int]$va.peer_infos.B.status) -band 2) -eq 2) { break }
        } catch { }
        Start-Sleep -Milliseconds 300
    }
} catch { Write-Output ("SETUP-ERR: " + $_.Exception.Message); $ok = $false }

try {
    $r = PostApi 18590 '/api/tuntap/subscribeping' '{}'
    Write-Output ("PING-1: " + $r)
    if ($r -notlike '*"ran":true*') { Write-Output 'PING-NOT-RAN'; $ok = $false }
    if ($r -notlike '*"ok":true*') { Write-Output 'PING-NOT-OK'; $ok = $false }
    # 自己的回环地址一定能 ping 通（>= 0）；对端 127.0.0.2 在 Windows 上也能通
    if ($r -match '"A":-[0-9]') { Write-Output 'PING-SELF-FAILED'; $ok = $false }
    if ($r -notlike '*"B":*') { Write-Output 'PING-PEER-MISSING'; $ok = $false }
    if ($r -match '"B":-[0-9]') { Write-Output 'PING-PEER-UNREACHABLE'; $ok = $false }
} catch { Write-Output ("PING-1-ERR: " + $_.Exception.Message); $ok = $false }

try {
    $r2 = PostApi 18590 '/api/tuntap/subscribeping' '{}'
    Write-Output ("PING-2: " + $r2)
    if ($r2 -notlike '*"ran":false*') { Write-Output 'PING-THROTTLE-MISSING'; $ok = $false }
} catch { Write-Output ("PING-2-ERR: " + $_.Exception.Message); $ok = $false }

try {
    $v = GetApi 18590 '/api/vnet'
    $dl = [regex]::Match($v, '"delays":\{[^}]*\}').Value
    Write-Output ("VNET-DELAYS: " + $dl)
    if ($dl -notmatch '"B":') { Write-Output 'VNET-DELAYS-MISSING-PEER'; $ok = $false }
    if ($v -notlike '*"switch":8*') { Write-Output 'VNET-SWITCH-WRONG'; $ok = $false }
} catch { Write-Output ("VNET-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) { Write-Output 'PING-OK' } else { Write-Output 'PING-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
