# 第 150 步冒烟：内存环形日志（C# LoggerApiController 四入口）+ /api/rapp
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File tools\smoke-logger150.ps1
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

function Wait-Port([int]$port, [int]$timeoutMs) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        try {
            $c = New-Object System.Net.Sockets.TcpClient
            $c.Connect('127.0.0.1', $port)
            if ($c.Connected) { $c.Close(); return $true }
        } catch { }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

$exe = 'target\debug\rlinker-agent.exe'
if (-not (Test-Path $exe)) { Write-Host 'LOGGER150-SKIP: 缺少 target\debug\rlinker-agent.exe（先 cargo build -p rlinker-agent）'; exit 0 }

$webPort = 28104
$token = 'logger150tok'
$out = 'artifacts\s150-agent.out.txt'
$err = 'artifacts\s150-agent.err.txt'
Remove-Item $out, $err -ErrorAction SilentlyContinue
$args = @('--server','127.0.0.1','--control-port','28102','--beacon-port','28103',
          '--web-port',"$webPort",'--token',$token,'--web-user','admin','--web-password','p150pass',
          '--no-auto-connect')
$p = Start-Process -FilePath $exe -ArgumentList $args -PassThru -RedirectStandardOutput $out -RedirectStandardError $err -WindowStyle Hidden
try {
    if (-not (Wait-Port $webPort 30000)) { Write-Host 'LOGGER150-FAIL: 面板端口未监听'; exit 1 }
    $h = @{ Authorization = "Bearer $token" }
    $base = "http://127.0.0.1:$webPort"
    $ok = $true

    # 1) GET /api/logger/config
    $cfg = Invoke-RestMethod -Uri "$base/api/logger/config" -Headers $h -TimeoutSec 10
    if ($cfg.ok -ne $true) { Write-Host 'FAIL: /api/logger/config'; $ok = $false }
    Write-Host "GET  /api/logger/config -> logger_type=$($cfg.logger_type) size=$($cfg.size) buffered=$($cfg.buffered)"

    # 2) POST /api/logger/config（级别 DEBUG + 条数 5）
    $body = @{ logger_type = 0; size = 5 } | ConvertTo-Json
    $set = Invoke-RestMethod -Uri "$base/api/logger/config" -Method Post -Headers $h -Body $body -ContentType 'application/json' -TimeoutSec 10
    if ($set.ok -ne $true -or $set.size -ne 5) { Write-Host 'FAIL: POST /api/logger/config'; $ok = $false }
    Write-Host "POST /api/logger/config -> logger_type=$($set.logger_type) size=$($set.size)"

    # 3) 等日志进来（级别 DEBUG 后应有记录）
    Start-Sleep -Seconds 2
    $page = Invoke-RestMethod -Uri "$base/api/logger/get?page=1&size=5&type=-1" -Headers $h -TimeoutSec 10
    if ($page.ok -ne $true) { Write-Host 'FAIL: /api/logger/get'; $ok = $false }
    Write-Host "GET  /api/logger/get -> count=$($page.count) list=$($page.list.Count) 首条=$($page.list[0].content)"
    if ($page.list.Count -gt 5) { Write-Host 'FAIL: 环形上限未生效'; $ok = $false }

    # 4) 类型过滤
    $f = Invoke-RestMethod -Uri "$base/api/logger/get?page=1&size=10&type=1" -Headers $h -TimeoutSec 10
    $bad = @($f.list | Where-Object { $_.type -ne 1 }).Count
    if ($bad -gt 0) { Write-Host "FAIL: type=1 过滤出现非 INFO 记录 $bad 条"; $ok = $false }
    Write-Host "GET  /api/logger/get?type=1 -> count=$($f.count)"

    # 5) POST /api/logger/clear
    $cl = Invoke-RestMethod -Uri "$base/api/logger/clear" -Method Post -Headers $h -Body '{}' -ContentType 'application/json' -TimeoutSec 10
    if ($cl.ok -ne $true) { Write-Host 'FAIL: /api/logger/clear'; $ok = $false }
    Start-Sleep -Milliseconds 200
    $after = Invoke-RestMethod -Uri "$base/api/logger/get?page=1&size=5&type=-1" -Headers $h -TimeoutSec 10
    Write-Host "清空后 count=$($after.count)（清空与查询之间新日志可能 > 0）"

    # 6) 401 守卫
    $unauth = $false
    try { Invoke-RestMethod -Uri "$base/api/logger/get?page=1&size=5" -TimeoutSec 10 | Out-Null } catch { $unauth = $true }
    if (-not $unauth) { Write-Host 'FAIL: 无令牌应 401'; $ok = $false }
    Write-Host "无令牌 -> 401=$unauth"

    # 7) GET /api/rapp
    $rapp = Invoke-RestMethod -Uri "$base/api/rapp" -Headers $h -TimeoutSec 10
    if ($rapp.ok -ne $true) { Write-Host 'FAIL: /api/rapp'; $ok = $false }
    Write-Host "GET  /api/rapp -> count=$($rapp.count) path=$($rapp.path)"

    if ($ok) { Write-Host 'LOGGER150-OK' } else { Write-Host 'LOGGER150-FAIL'; exit 1 }
} finally {
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
}
