$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Start-Bg($exe, $argsArr, $outName, $errName) {
    $o = Join-Path $art $outName
    $e = Join-Path $art $errName
    return Start-Process -FilePath (Join-Path $bin $exe) -ArgumentList $argsArr `
        -RedirectStandardOutput $o -RedirectStandardError $e -PassThru -WindowStyle Hidden
}

# decenter 同步（C# DecenterMessenger 2812/2813/2814/2816）端到端：
# A、B 各自在 /api/vnet 上报自己的 VIP + 自报 LAN，不手工配对端 peers / lans；
# 期望：A 通过 decenter 收到 B 的 TuntapInfo → 自动派生 192.168.70.0/24 → B，并能把包送给 B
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','28080','--beacon-port','28081') 'svr-sig.out.txt' 'svr-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 28080 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28090','--token','test') 'svr-a.out.txt' 'svr-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28091','--token','test') 'svr-b.out.txt' 'svr-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(28090, 28091)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$hdr = @{'X-Token'='test'}
$ok = $true
try {
    $va = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"vip":"10.0.0.1","lans":{"A":["172.16.1.0/24"]}}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-A: " + $va.Content)
    $vb = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"vip":"10.0.0.2","lans":{"B":["192.168.70.0/24"]}}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-B: " + $vb.Content)
} catch { Write-Output ("VNET-ERR: " + $_.Exception.Message); $ok = $false }

# 等 decenter 把 B 的 TuntapInfo 同步到 A（300ms 轮询周期）：有上限轮询 A 的 /api/vnet
$ga = $null
for ($i = 0; $i -lt 25; $i++) {
    try {
        $ga = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet' -Headers $hdr -TimeoutSec 5 -UseBasicParsing
        if ($ga.Content -like '*192.168.70.0/24*') { break }
    } catch { Write-Output ("GET-A-ERR: " + $_.Exception.Message) }
    Start-Sleep -Milliseconds 400
}
try {
    Write-Output ("GET-A: " + $ga.Content)
    if ($ga.Content -notlike '*192.168.70.0/24*') { Write-Output 'DECENTER-LAN-MISS'; $ok = $false }
    if ($ga.Content -notlike '*"10.0.0.2":"B"*') { Write-Output 'DECENTER-VIP-MISS'; $ok = $false }
} catch { Write-Output ("GET-A-ERR: " + $_.Exception.Message); $ok = $false }

try {
    $inj = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet/inject' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"dst":"192.168.70.7","payload":"decenter"}' -TimeoutSec 25 -UseBasicParsing
    Write-Output ("INJECT: " + $inj.Content)
    if ($inj.Content -notlike '*"ok":true*') { Write-Output 'INJECT-NOT-OK'; $ok = $false }
} catch { Write-Output ("INJECT-ERR: " + $_.Exception.Message); $ok = $false }

# 送到 B 需要按需打洞建 tuntap 通道（约 2 秒），轮询 B 的 rx（有上限）
$rb = $null
for ($i = 0; $i -lt 25; $i++) {
    try {
        $rb = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/vnet/rx' -Headers $hdr -TimeoutSec 5 -UseBasicParsing
        if ($rb.Content -like '*646563656e746572*') { break }
    } catch { Write-Output ("RX-B-ERR: " + $_.Exception.Message) }
    Start-Sleep -Milliseconds 400
}
try {
    Write-Output ("RX-B: " + $rb.Content)
    if ($rb.Content -notlike '*646563656e746572*') { Write-Output 'RX-B-MISS'; $ok = $false }
} catch { Write-Output ("RX-B-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) { Write-Output 'DECENTER-OK' } else { Write-Output 'DECENTER-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
