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

# 3 节点网对网：A(vip 10.0.0.1) --route 10.9.9.0/24--> B(vip 10.0.0.2) --route 10.9.9.0/24--> C(vip 10.0.0.3)
# 验证：前缀路由、两跳转发、TTL 递减、逐跳按需建 tuntap 通道（全程不调 /api/connect）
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
$c = Start-Bg 'rlinker-agent.exe' @('--machine-id','C','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','18092','--token','test') 'svr-c.out.txt' 'svr-c.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(28090, 28091, 18092)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$hdr = @{'X-Token'='test'}
try {
    $va = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"vip":"10.0.0.1","peers":{"10.0.0.2":"B"},"routes":[{"cidr":"10.9.9.0/24","peer":"B"}]}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-A: " + $va.Content)
    $vb = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"vip":"10.0.0.2","peers":{"10.0.0.1":"A","10.0.0.3":"C"},"routes":[{"cidr":"10.9.9.0/24","peer":"C"}]}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-B: " + $vb.Content)
    $vc = Invoke-WebRequest -Uri 'http://127.0.0.1:18092/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"vip":"10.0.0.3","peers":{"10.0.0.2":"B"}}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-C: " + $vc.Content)
} catch { Write-Output ("VNET-ERR: " + $_.Exception.Message) }

try {
    $inj = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet/inject' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"dst":"10.9.9.9","payload":"vnet-route"}' -TimeoutSec 25 -UseBasicParsing
    Write-Output ("INJECT: " + $inj.Content)
} catch { Write-Output ("INJECT-ERR: " + $_.Exception.Message) }

try {
    $bad = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet/inject' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"dst":"10.8.8.8","payload":"no-route"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("INJECT-NOROUTE: " + $bad.Content)
} catch { Write-Output ("INJECT-NOROUTE-ERR: " + $_.Exception.Message) }

$ok = $true
try {
    $rb = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/vnet/rx' -Headers $hdr -TimeoutSec 5 -UseBasicParsing
    Write-Output ("RX-B: " + $rb.Content)
    if ($rb.Content -notlike '*766e65742d726f757465*') { Write-Output 'RX-B-MISS'; $ok = $false }
} catch { Write-Output ("RX-B-ERR: " + $_.Exception.Message); $ok = $false }

# B → C 需要按需打洞建 tuntap 通道（约 2 秒），轮询 C 的 rx（有上限）
$rc = $null
for ($i = 0; $i -lt 25; $i++) {
    try {
        $rc = Invoke-WebRequest -Uri 'http://127.0.0.1:18092/api/vnet/rx' -Headers $hdr -TimeoutSec 5 -UseBasicParsing
        if ($rc.Content -like '*766e65742d726f757465*') { break }
    } catch { Write-Output ("RX-C-ERR: " + $_.Exception.Message) }
    Start-Sleep -Milliseconds 400
}
try {
    Write-Output ("RX-C: " + $rc.Content)
    if ($rc.Content -notlike '*766e65742d726f757465*') { Write-Output 'RX-C-MISS'; $ok = $false }
    # A 注入默认 TTL=64，B 转发 -1 → C 收到应为 63
    if ($rc.Content -notlike '*"ttl":63*') { Write-Output 'TTL-NOT-DECREMENTED'; $ok = $false }
} catch { Write-Output ("RX-C-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) { Write-Output 'VNET-ROUTE-OK' } else { Write-Output 'VNET-ROUTE-FAIL' }

foreach ($p in @($a, $b, $c, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
