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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','28080','--beacon-port','28081') 'sf-sig.out.txt' 'sf-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 28080 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28090','--token','test') 'sf-a.out.txt' 'sf-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28091','--token','test','--echo-port','19000') 'sf-b.out.txt' 'sf-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(28090, 28091)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$hdr = @{'X-Token'='test'}
try {
    $c = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/connect' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"to":"B"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("CONNECT: " + $c.Content)
} catch { Write-Output ("CONNECT-ERR: " + $_.Exception.Message) }

try {
    $f = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/forward' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"peer":"B","local_port":19001,"target":"127.0.0.1:19000"}' -TimeoutSec 10 -UseBasicParsing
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
    $st = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/status' -Headers $hdr -TimeoutSec 5 -UseBasicParsing
    Write-Output ("STATUS: " + $st.Content)
} catch { Write-Output ("STATUS-ERR: " + $_.Exception.Message) }

# close forward and verify port stops accepting
try {
    $cl = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/forward/close' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"local_port":19001}' -TimeoutSec 10 -UseBasicParsing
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
