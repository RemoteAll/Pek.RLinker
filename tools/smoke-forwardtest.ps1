# 转发连通测试端到端冒烟（TuntapMessengerIds.SubscribeForwardTest 2214 / SubscribeForwardTestForward 2215）：
#   起 signal + A/B -> A 请 B 跑测试：
#     PASS 项（连 B 自己的 web 端口）→ error 为空；
#     FAIL 项（连一个没人监听的端口）→ error 非空；
#     machine_id = A（自己）→ 本地跑；
#     machine_id = 不存在 → 服务端回空载荷（Helper.EmptyArray），客户端沿用原始 Wrap（error 全空）。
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
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 20 -UseBasicParsing).Content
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18480','--beacon-port','18481') 'sv-ft-sig.out.txt' 'sv-ft-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18480 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18480','--beacon-port','18481','--web-port','18490','--token','test') 'sv-ft-a.out.txt' 'sv-ft-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18480','--beacon-port','18481','--web-port','18491','--token','test') 'sv-ft-b.out.txt' 'sv-ft-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18490, 18491)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$ok = $true
# B 的 web 端口一定在监听 → 用作「连通」项；18499 上没人监听 → 用作「不通」项
try {
    $body = '{"machine_id":"B","list":[{"listen_port":19201,"connect_addr":"127.0.0.1","connect_port":18491},{"listen_port":19202,"connect_addr":"127.0.0.1","connect_port":18499}]}'
    $r = PostApi 18490 '/api/tuntap/forwardtest' $body
    Write-Output ("FT-REMOTE: " + $r)
    if ($r -notlike '*"ok":true*') { Write-Output 'FT-REMOTE-NOT-OK'; $ok = $false }
    # JSON 字段顺序 = 插入顺序（`dhrust` 打开了 serde_json 的 `preserve_order`）：listen_port → connect_addr → connect_port → error
    if ($r -notlike '*"listen_port":19201,"connect_addr":"127.0.0.1","connect_port":18491,"error":""*') { Write-Output 'FT-PASS-ITEM-WRONG'; $ok = $false }
    if ($r -like '*"listen_port":19202,"connect_addr":"127.0.0.1","connect_port":18499,"error":""*') { Write-Output 'FT-FAIL-ITEM-EMPTY-ERROR'; $ok = $false }
    if ($r -notlike '*"connect_port":18499,"error":"*') { Write-Output 'FT-FAIL-ITEM-NO-ERROR-TEXT'; $ok = $false }
    if ($r -like '*"connect_port":18499,"error":""*') { Write-Output 'FT-FAIL-ITEM-EMPTY-AGAIN'; $ok = $false }
} catch { Write-Output ("FT-REMOTE-ERR: " + $_.Exception.Message); $ok = $false }

# 目标是自己 → 本地跑测试（不经过信令）
try {
    $body = '{"machine_id":"A","list":[{"listen_port":19203,"connect_addr":"127.0.0.1","connect_port":18490},{"listen_port":19204,"connect_addr":"127.0.0.1","connect_port":18499}]}'
    $r = PostApi 18490 '/api/tuntap/forwardtest' $body
    Write-Output ("FT-LOCAL: " + $r)
    if ($r -notlike '*"listen_port":19203,"connect_addr":"127.0.0.1","connect_port":18490,"error":""*') { Write-Output 'FT-LOCAL-PASS-WRONG'; $ok = $false }
} catch { Write-Output ("FT-LOCAL-ERR: " + $_.Exception.Message); $ok = $false }

# 目标不存在 → 服务端回空载荷 → 客户端沿用原始 Wrap（error 仍空）
try {
    $body = '{"machine_id":"ZZZ","list":[{"listen_port":19205,"connect_addr":"127.0.0.1","connect_port":18499}]}'
    $r = PostApi 18490 '/api/tuntap/forwardtest' $body
    Write-Output ("FT-MISSING: " + $r)
    if ($r -notlike '*"listen_port":19205,"connect_addr":"127.0.0.1","connect_port":18499,"error":""*') { Write-Output 'FT-MISSING-SHOULD-KEEP-ORIGINAL'; $ok = $false }
} catch { Write-Output ("FT-MISSING-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) { Write-Output 'FWTEST-OK' } else { Write-Output 'FWTEST-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
