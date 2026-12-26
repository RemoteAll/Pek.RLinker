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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','28080','--beacon-port','28081') 'sig.out.txt' 'sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 28080 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }

# 等信令端口真正可连（否则 agent 会抢在 listen 之前启动，直接 connection refused 退出）
for ($i = 0; $i -lt 60; $i++) {
    try {
        $tc = New-Object System.Net.Sockets.TcpClient
        $tc.Connect('127.0.0.1', 28080)
        if ($tc.Connected) { $tc.Close(); break }
    } catch { }
    Start-Sleep -Milliseconds 250
}
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28090','--token','test') 'a.out.txt' 'a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28091','--token','test') 'b.out.txt' 'b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(28090, 28091)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

# 等两个 agent 的 Web 面板起来（agent 登录成功后才起 Web；慢时要 2s+）
for ($i = 0; $i -lt 40; $i++) {
    try {
        $probe = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/status' -Headers @{'X-Token'='test'} -TimeoutSec 3 -UseBasicParsing
        if ($probe.StatusCode -eq 200) { break }
    } catch { }
    Start-Sleep -Milliseconds 500
}

try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/connect' -Method POST -Headers @{'X-Token'='test'} -ContentType 'application/json' -Body '{"to":"B"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("CONNECT: " + $r.Content)
} catch {
    Write-Output ("CONNECT-ERR: " + $_.Exception.Message)
}

try {
    $s = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/status' -Headers @{'X-Token'='test'} -TimeoutSec 5 -UseBasicParsing
    Write-Output ("STATUS-A: " + $s.Content)
} catch {
    Write-Output ("STATUS-ERR: " + $_.Exception.Message)
}

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
