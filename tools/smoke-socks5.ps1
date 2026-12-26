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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','28080','--beacon-port','28081') 'ss-sig.out.txt' 'ss-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 28080 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28090','--token','test') 'ss-a.out.txt' 'ss-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28091','--token','test','--echo-port','19000') 'ss-b.out.txt' 'ss-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(28090, 28091)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$hdr = @{'X-Token'='test'}
try {
    $c = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/connect' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"to":"B"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("CONNECT: " + $c.Content)
} catch { Write-Output ("CONNECT-ERR: " + $_.Exception.Message) }

try {
    $s = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/socks5' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"peer":"B","local_port":11080}' -TimeoutSec 10 -UseBasicParsing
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
