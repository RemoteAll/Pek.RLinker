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

# 不先调 /api/connect：只设虚拟网卡配置，然后 inject 触发 C# 风格「按需建 tuntap 通道」
$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081') 'sva-sig.out.txt' 'sva-sig.err.txt'
Start-Sleep -Milliseconds 800
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18090','--token','test') 'sva-a.out.txt' 'sva-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18091','--token','test') 'sva-b.out.txt' 'sva-b.err.txt'
Start-Sleep -Milliseconds 1500

$hdrA = @{'X-Token'='test'}
try {
    $va = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/vnet' -Method POST -Headers $hdrA -ContentType 'application/json' -Body '{"vip":"10.0.0.1","peers":{"10.0.0.2":"B"}}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-A: " + $va.Content)
    $vb = Invoke-WebRequest -Uri 'http://127.0.0.1:18091/api/vnet' -Method POST -Headers $hdrA -ContentType 'application/json' -Body '{"vip":"10.0.0.2","peers":{"10.0.0.1":"A"}}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-B: " + $vb.Content)
} catch { Write-Output ("VNET-ERR: " + $_.Exception.Message) }

try {
    $inj = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/vnet/inject' -Method POST -Headers $hdrA -ContentType 'application/json' -Body '{"dst":"10.0.0.2","payload":"vnet-auto"}' -TimeoutSec 25 -UseBasicParsing
    Write-Output ("INJECT: " + $inj.Content)
} catch { Write-Output ("INJECT-ERR: " + $_.Exception.Message) }

Start-Sleep -Milliseconds 600
try {
    $rx = Invoke-WebRequest -Uri 'http://127.0.0.1:18091/api/vnet/rx' -Headers $hdrA -TimeoutSec 5 -UseBasicParsing
    Write-Output ("RX-B: " + $rx.Content)
    if ($rx.Content -like '*766e65742d6175746f*') { Write-Output 'VNET-AUTO-OK' } else { Write-Output 'VNET-AUTO-FAIL' }
} catch { Write-Output ("RX-ERR: " + $_.Exception.Message) }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
