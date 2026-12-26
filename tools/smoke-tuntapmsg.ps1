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

# TuntapMessenger 2200~2221 管理消息端到端：
#   Routes(2216/2217) 查对端 CidrRoutes、ID/SetID(2218~2221) 读写对端 Guid、Update(2204/2205) 下发对端 vip、Stop(2202/2203)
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','28080','--beacon-port','28081') 'svr-sig.out.txt' 'svr-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 28080 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28090','--token','test') 'svr-a.out.txt' 'svr-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','28080','--beacon-port','28081','--web-port','28091','--token','test') 'svr-b.out.txt' 'svr-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(28090, 28091)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$hdr = @{'X-Token'='test'}
$ok = $true
try {
    $va = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"vip":"10.0.0.1"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-A: " + $va.Content)
    $vb = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/vnet' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"vip":"10.0.0.2"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("VNET-B: " + $vb.Content)
} catch { Write-Output ("VNET-ERR: " + $_.Exception.Message); $ok = $false }

# 1) Routes：A 查 B 的 CidrRoutes（B 自己的 vip /32 必在里面）
try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/tuntap/routes?peer=B' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
    Write-Output ("ROUTES-B: " + $r.Content)
    if ($r.Content -notlike '*"10.0.0.2/32":"B"*') { Write-Output 'ROUTES-MISS'; $ok = $false }
} catch { Write-Output ("ROUTES-ERR: " + $_.Exception.Message); $ok = $false }

# 2) SetID → ID：A 把 Guid 写给 B，再读回来
$g = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0'
try {
    $s = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/tuntap/setid' -Method POST -Headers $hdr -ContentType 'application/json' -Body ('{"peer":"B","id":"' + $g + '"}') -TimeoutSec 10 -UseBasicParsing
    Write-Output ("SETID: " + $s.Content)
    if ($s.Content -notlike '*"ok":true*') { Write-Output 'SETID-NOT-OK'; $ok = $false }
} catch { Write-Output ("SETID-ERR: " + $_.Exception.Message); $ok = $false }
$idGot = $null
for ($i = 0; $i -lt 10; $i++) {
    try {
        $idGot = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/tuntap/id?peer=B' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
        if ($idGot.Content -like "*$g*") { break }
    } catch { Write-Output ("ID-ERR: " + $_.Exception.Message) }
    Start-Sleep -Milliseconds 300
}
try {
    Write-Output ("ID-B: " + $idGot.Content)
    if ($idGot.Content -notlike "*$g*") { Write-Output 'ID-MISMATCH'; $ok = $false }
} catch { Write-Output ("ID-ERR: " + $_.Exception.Message); $ok = $false }

# 3) Update：A 给 B 下发新的 vip → B 的 /api/vnet 应变成 10.0.0.9
try {
    $u = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/tuntap/update' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"peer":"B","vip":"10.0.0.9"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("UPDATE: " + $u.Content)
    if ($u.Content -notlike '*"ok":true*') { Write-Output 'UPDATE-NOT-OK'; $ok = $false }
} catch { Write-Output ("UPDATE-ERR: " + $_.Exception.Message); $ok = $false }
$gb = $null
for ($i = 0; $i -lt 15; $i++) {
    try {
        $gb = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/vnet' -Headers $hdr -TimeoutSec 5 -UseBasicParsing
        if ($gb.Content -like '*10.0.0.9*') { break }
    } catch { Write-Output ("GET-B-ERR: " + $_.Exception.Message) }
    Start-Sleep -Milliseconds 300
}
try {
    Write-Output ("VNET-B2: " + $gb.Content)
    if ($gb.Content -notlike '*10.0.0.9*') { Write-Output 'UPDATE-NOT-APPLIED'; $ok = $false }
} catch { Write-Output ("VNET-B2-ERR: " + $_.Exception.Message); $ok = $false }

# 4) Stop：A 让 B 停网卡（B 当前无设备，只验证消息链路 ok）
try {
    $st = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/tuntap/stop' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"peer":"B"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("STOP: " + $st.Content)
    if ($st.Content -notlike '*"ok":true*') { Write-Output 'STOP-NOT-OK'; $ok = $false }
} catch { Write-Output ("STOP-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) { Write-Output 'TUNTAPMSG-OK' } else { Write-Output 'TUNTAPMSG-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
