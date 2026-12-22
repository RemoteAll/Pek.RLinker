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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081') 'sf-sig.out.txt' 'sf-sig.err.txt'
Start-Sleep -Milliseconds 800
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18090','--token','test') 'sf-a.out.txt' 'sf-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18091','--token','test','--echo-port','19000') 'sf-b.out.txt' 'sf-b.err.txt'
Start-Sleep -Milliseconds 1500

$hdr = @{'X-Token'='test'}
try {
    $c = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/connect' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"to":"B"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("CONNECT: " + $c.Content)
} catch { Write-Output ("CONNECT-ERR: " + $_.Exception.Message) }

try {
    $f = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/forward' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"peer":"B","local_port":19001,"target":"127.0.0.1:19000"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("FORWARD: " + $f.Content)
} catch { Write-Output ("FORWARD-ERR: " + $_.Exception.Message) }

$payload = 'ping-forward'
$result = 'NO-RESULT'
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.Connect('127.0.0.1', 19001)
    $stream = $tcp.GetStream()
    $stream.ReadTimeout = 5000
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
    $rbuf = New-Object byte[] 256
    $n = $stream.Read($rbuf, 0, $rbuf.Length)
    $result = [System.Text.Encoding]::UTF8.GetString($rbuf, 0, $n)
    $tcp.Close()
} catch { $result = 'ERR: ' + $_.Exception.Message }
Write-Output ("ECHO: '" + $result + "' expected '" + $payload + "'")
if ($result -eq $payload) { Write-Output 'FORWARD-OK' } else { Write-Output 'FORWARD-FAIL' }

# status: sessions info (active_streams / listeners)
try {
    $st = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/status' -Headers $hdr -TimeoutSec 5 -UseBasicParsing
    Write-Output ("STATUS: " + $st.Content)
} catch { Write-Output ("STATUS-ERR: " + $_.Exception.Message) }

# close forward and verify port stops accepting
try {
    $cl = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/forward/close' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"local_port":19001}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("CLOSE: " + $cl.Content)
} catch { Write-Output ("CLOSE-ERR: " + $_.Exception.Message) }
Start-Sleep -Milliseconds 300
$closedOk = $false
try {
    $t2 = New-Object System.Net.Sockets.TcpClient
    $t2.Connect('127.0.0.1', 19001)
    $t2.Close()
} catch { $closedOk = $true }
if ($closedOk) { Write-Output 'CLOSE-OK' } else { Write-Output 'CLOSE-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
