# 公网信息探测冒烟（第 96 步 · C# `TunnelNetworkTransfer.RefreshNet` / `SignInArgsNet`）：
#   起 signal + agent A -> agent 后台三路查询（isp-api / myip.la / STUN nat）→ `15 PushArg` 上报 tunnelNet；
#   POST /api/tunnel/refresh 回 {route_level, route_ips, net{...}}，断言 isp / city 非空、nat 形如 `X/Y/IPV4-n%`；
#   agent 日志里应有「公网信息已更新并上报（15 PushArg ok=True）」。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Start-Bg($exe, $argsArr, $outName, $errName) {
    return Start-Process -FilePath (Join-Path $bin $exe) -ArgumentList $argsArr `
        -RedirectStandardOutput (Join-Path $art $outName) -RedirectStandardError (Join-Path $art $errName) -PassThru -WindowStyle Hidden
}
function PostApi($port, $path, $body) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 40 -UseBasicParsing).Content
}

$ok = $true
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18585','--beacon-port','18586','--db', (Join-Path $art 'smoke96.db')) 'sv-ni-sig.out.txt' 'sv-ni-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18585 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18585','--beacon-port','18586','--web-port','18595','--token','test','--no-update-check') 'sv-ni-a.out.txt' 'sv-ni-a.err.txt'

# agent 连不上信号时每 10s 重试一次（`SIGNIN_RETRY_INTERVAL`）；Web 配置面在登录成功后才起，
# 所以这里最多等 6 × 5s = 30s，有一次拿到 `ok:true` 就继续。
# 冒烟口径：Web 面一起就调一次，但 `RefreshNet`（外网 http + STUN）可能还没跑完 → `net.isp` 为空就继续等（最多 8 × 5s）。
$r = $null
for ($i = 0; $i -lt 8 -and -not $r; $i++) {
    Start-Sleep -Seconds 5
    try { $r = PostApi 18595 '/api/tunnel/refresh' '{}' } catch { $r = $null }
    if ($r) {
        $j0 = $r | ConvertFrom-Json
        if ([string]::IsNullOrWhiteSpace($j0.net.isp)) { $r = $null }
    }
}

try {
    if (-not $r) { throw '30s 内 /api/tunnel/refresh 一直没有响应（Web 配置面未起）' }
    Write-Output ("REFRESH: " + $r)
    $j = $r | ConvertFrom-Json
    if ($j.ok -ne $true) { Write-Output 'OK-FALSE'; $ok = $false }
    if ([string]::IsNullOrWhiteSpace($j.net.isp)) { Write-Output 'ISP-EMPTY'; $ok = $false }
    if ([string]::IsNullOrWhiteSpace($j.net.city)) { Write-Output 'CITY-EMPTY'; $ok = $false }
    if ([string]::IsNullOrWhiteSpace($j.net.nat) -or $j.net.nat -notmatch '/') { Write-Output 'NAT-EMPTY'; $ok = $false }
} catch { Write-Output ("REFRESH-ERR: " + $_.Exception.Message); $ok = $false }

Start-Sleep -Seconds 8
$log = ''
# 日志走 `dhrust::logs` 的 ConsoleLog（**stdout**，不再是 env_logger 的 stderr）→ 两个流都并起来看
$log = ''
try { $log += (Get-Content (Join-Path $art 'sv-ni-a.err.txt') -Encoding UTF8 -Raw) } catch { }
try { $log += (Get-Content (Join-Path $art 'sv-ni-a.out.txt') -Encoding UTF8 -Raw) } catch { }
# 三路查询多半在登录之前就完成了 → 走的是「登录参数带上快照」那条（C# 同样：构造即 Refresh，
# 登录时 `SignInArgsNet` 取当时快照）；登录之后才完成的才走 `15 PushArg`。两条路径任一条即可。
if ($log -notmatch '15 PushArg ok=true' -and $log -notmatch '尚未登录，登录参数 tunnelNet') {
    Write-Output 'NET-REPORT-MISSING'; $ok = $false
}
if ($log -notmatch 'tunnelNet=\{"Lat"') { Write-Output 'TUNNELNET-LOG-MISSING'; $ok = $false }
if ($log -notmatch '公网信息刷新完成') { Write-Output 'REFRESH-DONE-MISSING'; $ok = $false }
# 第 97 步：`Transfer::refresh`（C# `RefreshNetwork`）的日志 —— 路由层级 + LocalIPs + UPnP SetMap
if ($log -notmatch 'tunnel route level:\d+ route ips:.* local ips:') { Write-Output 'ROUTELEVEL-LOG-MISSING'; $ok = $false }
if ($log -notmatch 'tunnel SetMap') { Write-Output 'SETMAP-LOG-MISSING'; $ok = $false }

foreach ($p in @($a, $sig)) { try { if ($p -and -not $p.HasExited) { $p.Kill() } } catch { } }

if ($ok) { Write-Output 'NETINFO-OK' } else { Write-Output 'NETINFO-FAILED' }
