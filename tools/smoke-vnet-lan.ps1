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

# 2 节点对端 LAN 上报 → core::tuntap_cidr::parse_ips（C# ParseIPs 1:1）派生路由
# A(vip 10.0.0.1/24) 上报 B 的 LAN：192.168.50.0/24（可用，报两次去重）
#   + 10.0.0.0/24（与 vip 网段重复，应被剔除）
# 期望：派生路由只有一条 192.168.50.0/24 → B；inject 到 192.168.50.7 送达；10.0.0.7 无路由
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
    $vb = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"vip":"10.0.0.2","peers":{"10.0.0.1":"A"}}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-B: " + $vb.Content)
    $bodyA = '{"vip":"10.0.0.1","peers":{"10.0.0.2":"B"},"lans":{"B":["192.168.50.0/24","192.168.50.0/24","10.0.0.0/24"]}}'
    $va = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body $bodyA -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-A: " + $va.Content)
    if ($va.Content -notlike '*192.168.50.0/24*') { Write-Output 'LAN-ROUTE-MISS'; $ok = $false }
    if ($va.Content -like '*10.0.0.0/24*') { Write-Output 'VIP-NET-NOT-FILTERED'; $ok = $false }
    # lan_routes 里只能出现一条（cidr_routes 里也会出现一次，属正常）
    $dupCount = ([regex]::Matches($va.Content, [regex]::Escape('"cidr":"192.168.50.0/24"'))).Count
    if ($dupCount -ne 1) { Write-Output ("DUP-LAN-NOT-FILTERED: " + $dupCount); $ok = $false }
    # CIDR 表（C# TuntapCidrDecenterManager）：派生网段 + 各机虚拟 IP /32 都在表里
    if ($va.Content -notmatch '"192\.168\.50\.0/24":"B"') { Write-Output 'CIDR-LAN-MISS'; $ok = $false }
    if ($va.Content -notmatch '"10\.0\.0\.2/32":"B"') { Write-Output 'CIDR-VIP-B-MISS'; $ok = $false }
    if ($va.Content -notmatch '"10\.0\.0\.1/32":"A"') { Write-Output 'CIDR-VIP-A-MISS'; $ok = $false }
} catch { Write-Output ("VNET-ERR: " + $_.Exception.Message); $ok = $false }

try {
    $inj = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet/inject' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"dst":"192.168.50.7","payload":"vnet-lan"}' -TimeoutSec 25 -UseBasicParsing
    Write-Output ("INJECT: " + $inj.Content)
    if ($inj.Content -notlike '*"ok":true*') { Write-Output 'INJECT-NOT-OK'; $ok = $false }
} catch { Write-Output ("INJECT-ERR: " + $_.Exception.Message); $ok = $false }

try {
    $bad = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet/inject' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"dst":"10.0.0.7","payload":"conflict-net"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("INJECT-CONFLICT: " + $bad.Content)
    if ($bad.Content -like '*"ok":true*') { Write-Output 'CONFLICT-NET-ROUTABLE'; $ok = $false }
} catch { Write-Output ("INJECT-CONFLICT-ERR: " + $_.Exception.Message) }

# B 需要按需打洞建 tuntap 通道（约 2 秒），轮询 B 的 rx（有上限）
$rb = $null
for ($i = 0; $i -lt 25; $i++) {
    try {
        $rb = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/vnet/rx' -Headers $hdr -TimeoutSec 5 -UseBasicParsing
        if ($rb.Content -like '*766e65742d6c616e*') { break }
    } catch { Write-Output ("RX-B-ERR: " + $_.Exception.Message) }
    Start-Sleep -Milliseconds 400
}
try {
    Write-Output ("RX-B: " + $rb.Content)
    if ($rb.Content -notlike '*766e65742d6c616e*') { Write-Output 'RX-B-MISS'; $ok = $false }
} catch { Write-Output ("RX-B-ERR: " + $_.Exception.Message); $ok = $false }

# 再报一次：B 上报与本机 vip 网段重复的 LAN，派生路由必须被清掉
try {
    $bodyA2 = '{"vip":"10.0.0.1","peers":{"10.0.0.2":"B"},"lans":{"B":["10.0.0.0/24"]}}'
    $va2 = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body $bodyA2 -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-A2: " + $va2.Content)
    if ($va2.Content -notmatch '"lan_routes":\[\]') { Write-Output 'DUP-NET-NOT-FILTERED'; $ok = $false }
    # 旧网段从 CIDR 表也清掉了（清空重建），但两台机器的 vip /32 仍在
    if ($va2.Content -match '192\.168\.50\.0/24') { Write-Output 'STALE-CIDR-LAN'; $ok = $false }
    if ($va2.Content -notmatch '"10\.0\.0\.2/32":"B"') { Write-Output 'CIDR-VIP-B-LOST'; $ok = $false }
    # 旧派生网段不得再可路由
    $gone = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet/inject' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"dst":"192.168.50.7","payload":"stale-net"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("INJECT-STALE: " + $gone.Content)
    if ($gone.Content -like '*"ok":true*') { Write-Output 'STALE-NET-STILL-ROUTABLE'; $ok = $false }
} catch { Write-Output ("VNET-A2-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) { Write-Output 'VNET-LAN-OK' } else { Write-Output 'VNET-LAN-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
