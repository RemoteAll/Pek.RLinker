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
function Read-Exact($stream, $n) {
    $buf = New-Object byte[] $n
    $off = 0
    while ($off -lt $n) {
        $r = $stream.Read($buf, $off, $n - $off)
        if ($r -le 0) { break }
        $off += $r
    }
    return $buf
}

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081') 'ss-sig.out.txt' 'ss-sig.err.txt'
Start-Sleep -Milliseconds 800
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18090','--token','test') 'ss-a.out.txt' 'ss-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18091','--token','test','--echo-port','19000') 'ss-b.out.txt' 'ss-b.err.txt'
Start-Sleep -Milliseconds 1500

$hdr = @{'X-Token'='test'}
try {
    $c = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/connect' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"to":"B"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("CONNECT: " + $c.Content)
} catch { Write-Output ("CONNECT-ERR: " + $_.Exception.Message) }

try {
    $s = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/socks5' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"peer":"B","local_port":11080}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("SOCKS5: " + $s.Content)
} catch { Write-Output ("SOCKS5-ERR: " + $_.Exception.Message) }

$payload = 'socks-echo'
$result = 'NO-RESULT'
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.Connect('127.0.0.1', 11080)
    $st = $tcp.GetStream()
    $st.ReadTimeout = 5000
    # greeting: ver5, 1 method (no auth)
    $g = [byte[]](5,1,0); $st.Write($g,0,$g.Length); $st.Flush()
    $rep1 = Read-Exact $st 2
    # CONNECT to 127.0.0.1:19000 (0x4A38)
    $req = [byte[]](5,1,0,1,127,0,0,1,74,56); $st.Write($req,0,$req.Length); $st.Flush()
    $rep2 = Read-Exact $st 10
    # data
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
    $st.Write($bytes,0,$bytes.Length); $st.Flush()
    $rbuf = Read-Exact $st $bytes.Length
    $result = [System.Text.Encoding]::UTF8.GetString($rbuf, 0, $rbuf.Length)
    $tcp.Close()
} catch { $result = 'ERR: ' + $_.Exception.Message }
Write-Output ("SOCKS-ECHO: '" + $result + "' expected '" + $payload + "'")
if ($result -eq $payload) { Write-Output 'SOCKS5-OK' } else { Write-Output 'SOCKS5-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
