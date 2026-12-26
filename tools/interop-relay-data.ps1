# Rust <-> C# 互通冒烟（第 37 步）：数据面 —— Rust agent A 的端口转发经 TcpRelay 打到 C# 侧并回显
#   1) 起本地 TCP 回显服务 127.0.0.1:19500（PowerShell 后台作业，假装是 C# 那台机器上的目标服务）；
#   2) C# 配置（Host=127.0.0.1:18080 / Group=default / Name=CS-B，Modes=["client"]、Install=true）；
#   3) 起 Rust rlinker-signal --relay-port 18082（主控+中继节点）、C# linker.exe -d、Rust agent A（--relay-only，web 18390）；
#   4) A: POST /api/forward {"peer":"<CS-B>","local_port":19501,"target":"127.0.0.1:19500"}
#      （内部先 ensure_forward_channel：建 forward 通道隧道（TcpRelay）→ start_forward 监听 19501）；
#   5) 连 127.0.0.1:19501 发 "ping-cs" → 期望收到同样字节（A→中继→C#→本地 19500→回程）。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null
$csdir = 'G:\Temp\linker-cs\src\linker\bin\Debug\net8.0'
$cfg = Join-Path $csdir 'configs'

# --- 0) 本地回显服务（19500）：独立 powershell 进程 ---
# 不用 Start-Job：PS 5.1 的 Stop-Job 会卡在阻塞的 Read() 上（实测会一直挂住），
# 且脚本被杀后 job 子进程会成为孤儿继续占 19500。改成独立进程 + Stop-Process。
$echoScript = Join-Path $art 'echo-19500.ps1'
@'
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 19500)
$listener.Start()
try {
    while ($true) {
        $client = $listener.AcceptTcpClient()
        $s = $client.GetStream()
        $buf = New-Object byte[] 4096
        while ($true) {
            $n = $s.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            $s.Write($buf, 0, $n)
            $s.Flush()
        }
        $client.Close()
    }
} catch { }
finally { $listener.Stop() }
'@ | Set-Content -Path $echoScript -Encoding utf8
$echoProc = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',$echoScript) -PassThru -WindowStyle Hidden
# 探活：确认 19500 真的在听（最多 5s），否则直接报错退出（不再黑盒跑到底）
$echoUp = $false
for ($i = 0; $i -lt 20 -and -not $echoUp; $i++) {
    try {
        $probe = New-Object System.Net.Sockets.TcpClient
        $probe.Connect('127.0.0.1', 19500)
        $probe.Close()
        $echoUp = $true
    } catch { Start-Sleep -Milliseconds 250 }
}
if (-not $echoUp) { Write-Output 'ECHO-LISTEN-FAIL（19500 未在监听）'; return }
Write-Output 'ECHO-LISTEN-OK'

# --- 1) C# 配置 ---
$clientPath = Join-Path $cfg 'client.json'
$c = Get-Content $clientPath -Encoding UTF8 -Raw
$c = $c -replace '"Host": "[^"]*"', '"Host": "127.0.0.1:18080"'
$c = $c -replace '"Id": "snltty"', '"Id": "default"'
$c = $c -replace '"Name": "[^"]*"(,\s*"Avatar")', '"Name": "CS-B"$1'
Set-Content -Path $clientPath -Value $c -Encoding UTF8
$commonPath = Join-Path $cfg 'common.json'
$m = Get-Content $commonPath -Encoding UTF8 -Raw
$m = $m -replace '"Modes": \[[^\]]*\]', '"Modes": ["client"]'
$m = $m -replace '"Install": false', '"Install": true'
Set-Content -Path $commonPath -Value $m -Encoding UTF8

# --- 2) 起 Rust 信令 ---
$sigLog = Join-Path $art 'io3-sig.err.txt'
$sig = Start-Process -FilePath (Join-Path $bin 'rlinker-signal.exe') `
    -ArgumentList @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081','--relay-port','18082') `
    -RedirectStandardOutput (Join-Path $art 'io3-sig.out.txt') -RedirectStandardError $sigLog -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 900

# --- 3) 起 C# 与 Rust agent A ---
$cs = Start-Process -FilePath (Join-Path $csdir 'linker.exe') -ArgumentList @('-d') -WorkingDirectory $csdir `
    -RedirectStandardOutput (Join-Path $art 'io3-cs.out.txt') -RedirectStandardError (Join-Path $art 'io3-cs.err.txt') -PassThru -WindowStyle Hidden
$a = Start-Process -FilePath (Join-Path $bin 'rlinker-agent.exe') `
    -ArgumentList @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18390','--token','test','--relay-only','--group','default') `
    -RedirectStandardOutput (Join-Path $art 'io3-a.out.txt') -RedirectStandardError (Join-Path $art 'io3-a.err.txt') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 7

$sigText = Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue
$loginB = $sigText | Select-String -Pattern 'name=CS-B' | Select-Object -Last 1
$bId = ''
if ($loginB) { $bId = [regex]::Match($loginB.Line, 'machine_id=([^ ]+)').Groups[1].Value }
Write-Output ("CS-B machine_id=" + $bId)

$ok = $false
if ($bId) {
    $hdr = @{'X-Token'='test'}
    try {
        $fbody = '{"peer":"' + $bId + '","local_port":19501,"target":"127.0.0.1:19500"}'
        $f = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/forward' -Method POST -Headers $hdr -ContentType 'application/json' -Body $fbody -TimeoutSec 40 -UseBasicParsing).Content
        Write-Output ("FORWARD: " + $f)
    } catch { Write-Output ("FORWARD-ERR: " + $_.Exception.Message) }
    Start-Sleep -Seconds 1

    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $tcp.Connect('127.0.0.1', 19501)
        $st = $tcp.GetStream(); $st.ReadTimeout = 15000; $st.WriteTimeout = 15000
        $bytes = [System.Text.Encoding]::UTF8.GetBytes('ping-cs-relay')
        $st.Write($bytes, 0, $bytes.Length); $st.Flush()
        $got = New-Object byte[] 64
        $n = $st.Read($got, 0, $got.Length)
        $tcp.Close()
        $s = ''
        if ($n -gt 0) { $s = [System.Text.Encoding]::UTF8.GetString($got, 0, $n) }
        Write-Output ("ECHO: '" + $s + "'")
        if ($s -eq 'ping-cs-relay') { Write-Output 'ECHO-OK'; $ok = $true } else { Write-Output 'ECHO-FAIL' }
    } catch { Write-Output ("ECHO-ERR: " + $_.Exception.Message) }
}

if (-not $ok) {
    Write-Output "=== SIG tail"
    (Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 12) -join "`n"
    $csOut = Get-Content (Join-Path $art 'io3-cs.out.txt') -Encoding UTF8 -ErrorAction SilentlyContinue
    Write-Output "=== CS tail"
    ($csOut | Select-Object -Last 16) -join "`n"
    Write-Output "=== A tail"
    (Get-Content (Join-Path $art 'io3-a.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 12) -join "`n"
}

if ($ok) { Write-Output 'INTEROP-RELAY-DATA-OK' } else { Write-Output 'INTEROP-RELAY-DATA-FAIL' }

foreach ($p in @($a, $cs, $sig)) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }
try { if ($echoProc -and -not $echoProc.HasExited) { Stop-Process -Id $echoProc.Id -Force -ErrorAction SilentlyContinue } } catch {}
