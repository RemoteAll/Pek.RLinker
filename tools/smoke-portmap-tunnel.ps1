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

function Wait-Text([string]$file, [string]$pattern, [int]$timeoutMs = 15000) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        try {
            if ((Test-Path $file) -and ((Get-Content $file -Encoding UTF8 -Raw) -match $pattern)) { return $true }
        } catch { }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

# 端口：控制 18576 / 信标 18577 / web 18586、18587 / 两端的端口映射 18511、18512
$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18576','--beacon-port','18577') 'pmt-sig.out.txt' 'pmt-sig.err.txt'
if (-not (Wait-Port 18576 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18576','--beacon-port','18577','--web-port','18586','--token','test') 'pmt-a.out.txt' 'pmt-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18576','--beacon-port','18577','--web-port','18587','--token','test') 'pmt-b.out.txt' 'pmt-b.err.txt'
if (-not (Wait-Port 18586 30000)) { Write-Output 'AGENT-A-NOT-READY' }
if (-not (Wait-Port 18587 30000)) { Write-Output 'AGENT-B-NOT-READY' }

$hdr = @{'X-Token'='test'}
$ok = $true

# 1) 两端各自配端口映射（C# `TunnelClientStore.PortMapPrivate/PortMapPublic` → `Refresh()` → `SetMap` →
#    `TransportTcpPortMap.Listen` + `TransportUdpPortMap.Listen`）
try {
    $r1 = Invoke-WebRequest -Uri 'http://127.0.0.1:18586/api/tunnel/setroutelevel' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"MachineId":"A","RouteLevelPlus":0,"PortMapWan":18511,"PortMapLan":18511,"InIp":"0.0.0.0"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("SETMAP-A: " + $r1.Content)
    $r2 = Invoke-WebRequest -Uri 'http://127.0.0.1:18587/api/tunnel/setroutelevel' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"MachineId":"B","RouteLevelPlus":0,"PortMapWan":18512,"PortMapLan":18512,"InIp":"0.0.0.0"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("SETMAP-B: " + $r2.Content)
} catch { Write-Output ("SETMAP-ERR: " + $_.Exception.Message); $ok = $false }

$udpA = Wait-Text (Join-Path $art 'pmt-a.out.txt') 'UdpPortMap 监听 UDP 18511' 20000
$udpB = Wait-Text (Join-Path $art 'pmt-b.out.txt') 'UdpPortMap 监听 UDP 18512' 20000
$tcpA = Wait-Text (Join-Path $art 'pmt-a.out.txt') 'TcpPortMap 监听 TCP 18511' 20000
Write-Output ("LISTEN udpA=" + $udpA + " udpB=" + $udpB + " tcpA=" + $tcpA)
if (-not ($udpA -and $udpB -and $tcpA)) { $ok = $false }

# 2) 打洞：UdpPortMap 是 C# `Order = 1`，应优先于 UdpP2PNAT 选中
try {
    $c = Invoke-WebRequest -Uri 'http://127.0.0.1:18586/api/connect' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"to":"B"}' -TimeoutSec 30 -UseBasicParsing
    Write-Output ("CONNECT: " + $c.Content)
    if ($c.Content -match '"transport":"UdpPortMap"') { Write-Output 'TRANSPORT-UDPPORTMAP-OK' } else { Write-Output 'TRANSPORT-UDPPORTMAP-FAIL'; $ok = $false }
    if ($c.Content -match ':18512') { Write-Output 'REMOTE-PORT-OK' } else { Write-Output 'REMOTE-PORT-FAIL'; $ok = $false }
} catch { Write-Output ("CONNECT-ERR: " + $_.Exception.Message); $ok = $false }

$hs = Wait-Text (Join-Path $art 'pmt-a.out.txt') 'UdpPortMap 握手成功' 10000
Write-Output ("HANDSHAKE-LOG=" + $hs)
if (-not $hs) { $ok = $false }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}

if ($ok) { Write-Output 'PORTMAP-TUNNEL-OK' } else { Write-Output 'PORTMAP-TUNNEL-FAIL' }
