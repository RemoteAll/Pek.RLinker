$ErrorActionPreference = 'Continue'
$root = 'G:\Code\Rust\Pek.RLinker'
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Start-Bg($exe, $argsArr, $outName, $errName) {
    $o = Join-Path $art $outName
    $e = Join-Path $art $errName
    return Start-Process -FilePath (Join-Path $bin $exe) -ArgumentList $argsArr `
        -RedirectStandardOutput $o -RedirectStandardError $e -PassThru -WindowStyle Hidden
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081') 'sv-sig.out.txt' 'sv-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18080 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18090','--token','test') 'sv-a.out.txt' 'sv-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18091','--token','test') 'sv-b.out.txt' 'sv-b.err.txt'
Start-Sleep -Milliseconds 1500

$hdrA = @{'X-Token'='test'}
try {
    $c = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/connect' -Method POST -Headers $hdrA -ContentType 'application/json' -Body '{"to":"B"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("CONNECT: " + $c.Content)
} catch { Write-Output ("CONNECT-ERR: " + $_.Exception.Message) }

try {
    $va = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/vnet' -Method POST -Headers $hdrA -ContentType 'application/json' -Body '{"vip":"10.0.0.1","peers":{"10.0.0.2":"B"}}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-A: " + $va.Content)
    $vb = Invoke-WebRequest -Uri 'http://127.0.0.1:18091/api/vnet' -Method POST -Headers $hdrA -ContentType 'application/json' -Body '{"vip":"10.0.0.2","peers":{"10.0.0.1":"A"}}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-B: " + $vb.Content)
} catch { Write-Output ("VNET-ERR: " + $_.Exception.Message) }

try {
    $inj = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/vnet/inject' -Method POST -Headers $hdrA -ContentType 'application/json' -Body '{"dst":"10.0.0.2","payload":"vnet-ping"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("INJECT: " + $inj.Content)
} catch { Write-Output ("INJECT-ERR: " + $_.Exception.Message) }

Start-Sleep -Milliseconds 400
try {
    $rx = Invoke-WebRequest -Uri 'http://127.0.0.1:18091/api/vnet/rx' -Headers $hdrA -TimeoutSec 5 -UseBasicParsing
    Write-Output ("RX-B: " + $rx.Content)
    if ($rx.Content -like '*766e65742d70696e67*') { Write-Output 'VNET-OK' } else { Write-Output 'VNET-FAIL' }
} catch { Write-Output ("RX-ERR: " + $_.Exception.Message) }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
