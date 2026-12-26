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

# 租约（TuntapMessengerIds 2208~2213）端到端：
#   A 给本分组配网段 10.20.0.1/24 + 子网 10.20.0.128/25；
#   B 动态申请 → 10.20.0.2；A 动态申请 → 10.20.0.3；B 再申请一次 → 仍 10.20.0.2；
#   B 选子网 sub1 申请 → 前缀 25、地址 10.20.0.130；续期 / 广播 LeaseChange 都 ok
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
    $body = '{"ip":"10.20.0.1","prefix":24,"name":"linker","subs":[{"ip":"10.20.0.128","prefix":25,"name":"sub1"}]}'
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/lease/network' -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 10 -UseBasicParsing
    Write-Output ("ADD-NET: " + $r.Content)
    if ($r.Content -notlike '*"ok":true*') { Write-Output 'ADD-NET-NOT-OK'; $ok = $false }
} catch { Write-Output ("ADD-NET-ERR: " + $_.Exception.Message); $ok = $false }

try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/lease/network' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
    Write-Output ("GET-NET: " + $r.Content)
    if ($r.Content -notlike '*10.20.0.1*' -or $r.Content -notlike '*"prefix":24*') { Write-Output 'GET-NET-MISMATCH'; $ok = $false }
} catch { Write-Output ("GET-NET-ERR: " + $_.Exception.Message); $ok = $false }

# VLSM 钩子开关（C# `LinkerTunPacketHookVlsm`：`status` 取 `LeaseInfo.VlsmStatus`，
#   `enable_sub` = `SubCount > 0` = `Subs` 里 IP 非 0.0.0.0 的条数 > 0）
try {
    $rv = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/vnet' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
    $vl = [regex]::Match($rv.Content, '"vlsm":\{[^}]*\}').Value
    Write-Output ("VLSM-STATE: " + $vl)
    if ($vl -notmatch '"enable_sub":true') { Write-Output 'VLSM-ENABLE-SUB-FALSE'; $ok = $false }
    if ($vl -notmatch '"status":2') { Write-Output 'VLSM-STATUS-NOT-ONEWAY'; $ok = $false }
} catch { Write-Output ("VLSM-STATE-ERR: " + $_.Exception.Message); $ok = $false }

# B 动态申请 → 10.20.0.2
try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/lease/ip' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"ip":"0.0.0.0","prefix":24}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("LEASE-B: " + $r.Content)
    if ($r.Content -notlike '*10.20.0.2*') { Write-Output 'LEASE-B-MISMATCH'; $ok = $false }
} catch { Write-Output ("LEASE-B-ERR: " + $_.Exception.Message); $ok = $false }

# A 动态申请 → 10.20.0.3
try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/lease/ip' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"ip":"0.0.0.0","prefix":24}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("LEASE-A: " + $r.Content)
    if ($r.Content -notlike '*10.20.0.3*') { Write-Output 'LEASE-A-MISMATCH'; $ok = $false }
} catch { Write-Output ("LEASE-A-ERR: " + $_.Exception.Message); $ok = $false }

# B 再申请（带 0.0.0.0）：`ExistsIp` 的 value==0 分支 → 仍是自己的 10.20.0.2
try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/lease/ip' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"ip":"0.0.0.0","prefix":24}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("LEASE-B-AGAIN: " + $r.Content)
    if ($r.Content -notlike '*10.20.0.2*') { Write-Output 'LEASE-B-AGAIN-MISMATCH'; $ok = $false }
} catch { Write-Output ("LEASE-B-AGAIN-ERR: " + $_.Exception.Message); $ok = $false }

# B 选子网 sub1 → 前缀 25、地址 10.20.0.130
try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28091/api/lease/ip' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{"ip":"0.0.0.0","prefix":24,"sub_name":"sub1"}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("LEASE-SUB: " + $r.Content)
    if ($r.Content -notlike '*10.20.0.130*' -or $r.Content -notlike '*"prefix":25*') { Write-Output 'LEASE-SUB-MISMATCH'; $ok = $false }
} catch { Write-Output ("LEASE-SUB-ERR: " + $_.Exception.Message); $ok = $false }

# 续期与广播
try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/lease/exp' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("EXP: " + $r.Content)
    if ($r.Content -notlike '*"ok":true*') { Write-Output 'EXP-NOT-OK'; $ok = $false }
    $r2 = Invoke-WebRequest -Uri 'http://127.0.0.1:28090/api/lease/change' -Method POST -Headers $hdr -ContentType 'application/json' -Body '{}' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("CHANGE: " + $r2.Content)
    if ($r2.Content -notlike '*"ok":true*') { Write-Output 'CHANGE-NOT-OK'; $ok = $false }
} catch { Write-Output ("EXP-CHANGE-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) { Write-Output 'LEASE-OK' } else { Write-Output 'LEASE-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
