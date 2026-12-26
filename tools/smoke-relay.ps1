# Relay smoke test（第 28 步起走 C# 对齐的中继：2103 Ask → 中继节点握手 + TLS → TcpRelay）：
# signal 开 --relay-port 18502（中继节点）；两端 --relay-only -> A 连 B 走 TcpRelay -> 端口转发 echo
# -> TCP port forward -> small packet + 100KB echo. Ports: 18580/18581 ctrl/beacon,
# 18590/18591 web, 19500 echo target, 19501 forward local port.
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
function PostApi($port, $path, $body) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 20 -UseBasicParsing).Content
}
function GetApi($port, $path) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method GET -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
}
function EchoRoundTrip($port, [byte[]]$bytes) {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.Connect('127.0.0.1', $port)
    $stream = $tcp.GetStream()
    $stream.ReadTimeout = 20000
    $stream.WriteTimeout = 20000
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
    $got = New-Object System.Collections.Generic.List[byte]
    $buf = New-Object byte[] 8192
    while ($got.Count -lt $bytes.Length) {
        $n = $stream.Read($buf, 0, [Math]::Min($buf.Length, $bytes.Length - $got.Count))
        if ($n -le 0) { break }
        for ($i = 0; $i -lt $n; $i++) { $got.Add($buf[$i]) }
    }
    $tcp.Close()
    return ,$got.ToArray()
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18580','--beacon-port','18581','--relay-port','18502') 'srel-sig.out.txt' 'srel-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18580 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18580','--beacon-port','18581','--web-port','18590','--token','test','--relay-only') 'srel-a.out.txt' 'srel-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18580','--beacon-port','18581','--web-port','18591','--token','test','--relay-only','--echo-port','19500') 'srel-b.out.txt' 'srel-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18590, 18591)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$ok = 0
try {
    $c = PostApi 18590 '/api/connect' '{"to":"B"}'
    Write-Output ("CONNECT: " + $c)
    if ($c -like '*TcpRelay*') { Write-Output 'CONNECT-RELAY-OK'; $ok++ } else { Write-Output 'CONNECT-RELAY-FAIL' }

    $st = GetApi 18590 '/api/status'
    Write-Output ("STATUS: " + $st)
    if ($st -like '*"relay_only":true*') { Write-Output 'STATUS-RELAY-OK'; $ok++ } else { Write-Output 'STATUS-RELAY-FAIL' }

    $f = PostApi 18590 '/api/forward' '{"peer":"B","local_port":19501,"target":"127.0.0.1:19500"}'
    Write-Output ("FORWARD: " + $f)

    # 1) small packet echo
    $small = [System.Text.Encoding]::UTF8.GetBytes('ping-relay')
    $r1 = EchoRoundTrip 19501 $small
    $s1 = [System.Text.Encoding]::UTF8.GetString($r1)
    Write-Output ("ECHO-SMALL: '" + $s1 + "'")
    if ($s1 -eq 'ping-relay') { Write-Output 'ECHO-SMALL-OK'; $ok++ } else { Write-Output 'ECHO-SMALL-FAIL' }

    # 2) 100KB big packet
    $big = New-Object byte[] 102400
    $rnd = New-Object System.Random 54321
    $rnd.NextBytes($big)
    $r2 = EchoRoundTrip 19501 $big
    $same = ($r2.Length -eq $big.Length)
    if ($same) { for ($i = 0; $i -lt $big.Length; $i++) { if ($r2[$i] -ne $big[$i]) { $same = $false; break } } }
    Write-Output ("ECHO-BIG: got=" + $r2.Length + " expected=" + $big.Length + " equal=" + $same)
    if ($same) { Write-Output 'ECHO-BIG-OK'; $ok++ } else { Write-Output 'ECHO-BIG-FAIL' }

    if ($ok -eq 4) { Write-Output 'RELAY-OK' } else { Write-Output ("RELAY-FAIL ok=$ok") }
} catch {
    Write-Output ("ERR: " + $_.Exception.Message)
    try { Write-Output ("A-ERR: " + ((Get-Content (Join-Path $art 'srel-a.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 6) -join ' | ')) } catch {}
    try { Write-Output ("B-ERR: " + ((Get-Content (Join-Path $art 'srel-b.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 6) -join ' | ')) } catch {}
    try { Write-Output ("SIG-ERR: " + ((Get-Content (Join-Path $art 'srel-sig.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 6) -join ' | ')) } catch {}
}
foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
