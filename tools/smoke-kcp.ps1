# KCP 隧道冒烟：两端 agent 带 --kcp -> A 连 B（UDP/KCP）-> TCP 端口转发 -> 小包 + 100KB 大包回显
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
    $stream.ReadTimeout = 15000
    $stream.WriteTimeout = 15000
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18480','--beacon-port','18481') 'skcp-sig.out.txt' 'skcp-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18480 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18480','--beacon-port','18481','--web-port','18490','--token','test','--kcp') 'skcp-a.out.txt' 'skcp-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18480','--beacon-port','18481','--web-port','18491','--token','test','--kcp','--echo-port','19400') 'skcp-b.out.txt' 'skcp-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18490, 18491)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$ok = 0
try {
    $c = PostApi 18490 '/api/connect' '{"to":"B"}'
    Write-Output ("CONNECT: " + $c)
    if ($c -like '*"kcp":true*') { Write-Output 'CONNECT-KCP-OK'; $ok++ } else { Write-Output 'CONNECT-KCP-FAIL' }

    $st = GetApi 18490 '/api/status'
    Write-Output ("STATUS: " + $st)
    if ($st -like '*"kcp":true*') { Write-Output 'STATUS-KCP-OK'; $ok++ } else { Write-Output 'STATUS-KCP-FAIL' }

    $f = PostApi 18490 '/api/forward' '{"peer":"B","local_port":19401,"target":"127.0.0.1:19400"}'
    Write-Output ("FORWARD: " + $f)

    # 1) 小包回显
    $small = [System.Text.Encoding]::UTF8.GetBytes('ping-kcp')
    $r1 = EchoRoundTrip 19401 $small
    $s1 = [System.Text.Encoding]::UTF8.GetString($r1)
    Write-Output ("ECHO-SMALL: '" + $s1 + "'")
    if ($s1 -eq 'ping-kcp') { Write-Output 'ECHO-SMALL-OK'; $ok++ } else { Write-Output 'ECHO-SMALL-FAIL' }

    # 2) 100KB 大包（跨 KCP 分片/重组）
    $big = New-Object byte[] 102400
    $rnd = New-Object System.Random 12345
    $rnd.NextBytes($big)
    $r2 = EchoRoundTrip 19401 $big
    $same = ($r2.Length -eq $big.Length)
    if ($same) { for ($i = 0; $i -lt $big.Length; $i++) { if ($r2[$i] -ne $big[$i]) { $same = $false; break } } }
    Write-Output ("ECHO-BIG: got=" + $r2.Length + " expected=" + $big.Length + " equal=" + $same)
    if ($same) { Write-Output 'ECHO-BIG-OK'; $ok++ } else { Write-Output 'ECHO-BIG-FAIL' }

    if ($ok -eq 4) { Write-Output 'KCP-OK' } else { Write-Output ("KCP-FAIL ok=$ok") }
} catch {
    Write-Output ("ERR: " + $_.Exception.Message)
    try { Write-Output ("A-ERR: " + ((Get-Content (Join-Path $art 'skcp-a.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 6) -join ' | ')) } catch {}
}
foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
