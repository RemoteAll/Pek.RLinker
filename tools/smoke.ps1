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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081') 'sig.out.txt' 'sig.err.txt'
Start-Sleep -Milliseconds 800

# 等信令端口真正可连（否则 agent 会抢在 listen 之前启动，直接 connection refused 退出）
for ($i = 0; $i -lt 60; $i++) {
    try {
        $tc = New-Object System.Net.Sockets.TcpClient
        $tc.Connect('127.0.0.1', 18080)
        if ($tc.Connected) { $tc.Close(); break }
    } catch { }
    Start-Sleep -Milliseconds 250
}
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18090','--token','test') 'a.out.txt' 'a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18091','--token','test') 'b.out.txt' 'b.err.txt'
Start-Sleep -Milliseconds 1500

# 等两个 agent 的 Web 面板起来（agent 登录成功后才起 Web；慢时要 2s+）
for ($i = 0; $i -lt 40; $i++) {
    try {
        $probe = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/status' -Headers @{'X-Token'='test'} -TimeoutSec 3 -UseBasicParsing
        if ($probe.StatusCode -eq 200) { break }
    } catch { }
    Start-Sleep -Milliseconds 500
}

try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/connect' -Method POST -Headers @{'X-Token'='test'} -ContentType 'application/json' -Body '{"to":"B"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("CONNECT: " + $r.Content)
} catch {
    Write-Output ("CONNECT-ERR: " + $_.Exception.Message)
}

try {
    $s = Invoke-WebRequest -Uri 'http://127.0.0.1:18090/api/status' -Headers @{'X-Token'='test'} -TimeoutSec 5 -UseBasicParsing
    Write-Output ("STATUS-A: " + $s.Content)
} catch {
    Write-Output ("STATUS-ERR: " + $_.Exception.Message)
}

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
