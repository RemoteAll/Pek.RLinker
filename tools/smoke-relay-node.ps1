# 中继端到端冒烟（主控 2103 Ask → 中继节点握手配对 → 双向透传）：
#   signal 开 `--relay-port 18702`（中继节点，ResolverType.Relay = 2）+ 两个 agent A/B；
#   节点对外 `Host` = **控制端口**（18780，C# 一个 ServicePort 全角色：首字节 1/2/9 分流）；
#   A 调 `POST /api/relay/ask`（to=B, flow=7）→ 主控建许可 + 回节点表（host = 127.0.0.1:18780，master_id 非空）；
#   `GET /api/relay/nodes` 也看得到这个节点；
#   A 在后台做 `mode=ask` 握手（发 "hello" 等回显），B 随后 `mode=answer` 握手（读 "hello" 写回）→ 双方都拿到 "hello"。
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
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 30 -UseBasicParsing).Content
}
function GetApi($port, $path) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method GET -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18780','--beacon-port','18781','--relay-port','18702') 'sv-rn-sig.out.txt' 'sv-rn-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18780 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18780','--beacon-port','18781','--web-port','18790','--token','test') 'sv-rn-a.out.txt' 'sv-rn-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18780','--beacon-port','18781','--web-port','18791','--token','test') 'sv-rn-b.out.txt' 'sv-rn-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18790, 18791)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$ok = $true
$node = ''
$master = ''
try {
    $ask = PostApi 18790 '/api/relay/ask' '{"to":"B","transaction":"t1","flow":7}'
    Write-Output ("ASK: " + $ask)
    if ($ask -notlike '*"ok":true*') { Write-Output 'ASK-NOT-OK'; $ok = $false }
    $node = [regex]::Match($ask, '"host":"([^"]+)"').Groups[1].Value
    $master = [regex]::Match($ask, '"master_id":"([^"]+)"').Groups[1].Value
    Write-Output ("NODE=$node MASTER=$master")
    if ($node -notlike '*18780*') { Write-Output 'ASK-NODE-HOST-WRONG'; $ok = $false }
    if ([string]::IsNullOrEmpty($master)) { Write-Output 'ASK-MASTER-ID-EMPTY'; $ok = $false }
} catch { Write-Output ("ASK-ERR: " + $_.Exception.Message); $ok = $false }

try {
    # 2112 GetCache：Ask 之后主控应能按 `{from}->{to}->{flow}` 取到许可
    # （C# `RelayServerMasterTransfer.TryGetRelayCache`：无白名单命中时 `cache.Bandwidth = cache.Super ? 0 : -1`；
    #  本冒烟不传 super 凭据 → super=false → -1.0；带超管凭据才是 0.0。第 172 步按 C# 校正断言。）
    $nodeId = [regex]::Match($ask, '"node_id":"([^"]+)"').Groups[1].Value
    $gc = PostApi 18790 '/api/relay/getcache' ('{"key":"A->B->7","node":"' + $nodeId + '"}')
    Write-Output ("GETCACHE: " + $gc)
    if ($gc -notlike '*"ok":true*' -or $gc -notlike '*"from_id":"A"*' -or $gc -notlike '*"to_id":"B"*') { Write-Output 'GETCACHE-HIT-FAIL'; $ok = $false }
    $wantBw = if ($gc -match '"super":true') { '*"bandwidth":0.0*' } else { '*"bandwidth":-1.0*' }
    if ($gc -notlike $wantBw) { Write-Output ('GETCACHE-BANDWIDTH-FAIL want=' + $wantBw); $ok = $false }
    $gcBad = PostApi 18790 '/api/relay/getcache' ('{"key":"A->B->7","node":"wrong-node"}')
    Write-Output ("GETCACHE-BADNODE: " + $gcBad)
    if ($gcBad -notlike '*"ok":false*') { Write-Output 'GETCACHE-BADNODE-FAIL'; $ok = $false }
} catch { Write-Output ("GETCACHE-ERR: " + $_.Exception.Message); $ok = $false }

try {
    $nodes = GetApi 18790 '/api/relay/nodes'
    Write-Output ("NODES: " + $nodes)
    if ($nodes -notlike '*18780*') { Write-Output 'NODES-LIST-MISSING'; $ok = $false }
} catch { Write-Output ("NODES-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) {
    $askBody = '{"mode":"ask","peer":"B","flow":7,"master":"' + $master + '","node":"' + $node + '","payload":"hello"}'
    $job = Start-Job -ScriptBlock {
        param($body)
        $hdr = @{'X-Token'='test'}
        (Invoke-WebRequest -Uri 'http://127.0.0.1:18790/api/relay/handshake' -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 30 -UseBasicParsing).Content
    } -ArgumentList $askBody
    Start-Sleep -Milliseconds 1200
    try {
        $ansBody = '{"mode":"answer","peer":"A","flow":7,"master":"' + $master + '","node":"' + $node + '"}'
        $ans = PostApi 18791 '/api/relay/handshake' $ansBody
        Write-Output ("ANSWER: " + $ans)
        if ($ans -notlike '*"echo":"hello"*') { Write-Output 'ANSWER-ECHO-WRONG'; $ok = $false }
    } catch { Write-Output ("ANSWER-ERR: " + $_.Exception.Message); $ok = $false }
    $askRes = Receive-Job -Job $job -Wait -AutoRemoveJob
    Write-Output ("ASKER: " + $askRes)
    if ("$askRes" -notlike '*"echo":"hello"*') { Write-Output 'ASKER-ECHO-WRONG'; $ok = $false }
}

if ($ok) { Write-Output 'RELAYNODE-OK' } else { Write-Output 'RELAYNODE-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
