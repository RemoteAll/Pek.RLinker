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

function PostJson($url, $body) {
    return (Invoke-WebRequest -Uri $url -Method POST -Headers @{'X-Token'='test'} -ContentType 'application/json' -Body $body -TimeoutSec 20 -UseBasicParsing).Content
}

# 第 105 步：relay 客户端余项（`/api/relay/*` 9 个端点 + RelayDefault 配置同步）
# 端口：控制 18640 / 信标 18641 / web 18650（A）、18651（B）
$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18640','--beacon-port','18641') 'ra-sig.out.txt' 'ra-sig.err.txt'
if (-not (Wait-Port 18640 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18640','--beacon-port','18641','--web-port','18650','--token','test') 'ra-a.out.txt' 'ra-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18640','--beacon-port','18641','--web-port','18651','--token','test') 'ra-b.out.txt' 'ra-b.err.txt'
if (-not (Wait-Port 18650 30000)) { Write-Output 'AGENT-A-NOT-READY' }
if (-not (Wait-Port 18651 30000)) { Write-Output 'AGENT-B-NOT-READY' }

$hdr = @{'X-Token'='test'}
$ok = $true

# 1) 默认中继节点：初始空 / None(0)
try {
    $d0 = (Invoke-WebRequest -Uri 'http://127.0.0.1:18651/api/relay/getdefault' -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
    Write-Output ("GETDEFAULT-INIT: " + $d0)
    if ($d0 -match '"ok":true' -and $d0 -match '"value":0') { Write-Output 'GETDEFAULT-INIT-OK' } else { Write-Output 'GETDEFAULT-INIT-FAIL'; $ok = $false }
} catch { Write-Output ("GETDEFAULT-ERR: " + $_.Exception.Message); $ok = $false }

# 2) SyncDefault（Ids 空 → 本地也改）
try {
    $s1 = PostJson 'http://127.0.0.1:18651/api/relay/syncdefault' '{"Ids":[],"Data":{"Key":"N1","Value":2}}'
    Write-Output ("SYNCDEFAULT-SELF: " + $s1)
    $d1 = (Invoke-WebRequest -Uri 'http://127.0.0.1:18651/api/relay/getdefault' -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
    Write-Output ("GETDEFAULT-AFTER: " + $d1)
    if ($d1 -match '"key":"N1"' -and $d1 -match '"value":2') { Write-Output 'SYNCDEFAULT-SELF-OK' } else { Write-Output 'SYNCDEFAULT-SELF-FAIL'; $ok = $false }
} catch { Write-Output ("SYNCDEFAULT-ERR: " + $_.Exception.Message); $ok = $false }

# 3) 只同步给 A（Ids=["A"]）：A 变、B 自己不变（C# `SyncDefault` 的 `Ids.Contains(自己)` 判定）
try {
    $s2 = PostJson 'http://127.0.0.1:18651/api/relay/syncdefault' '{"Ids":["A"],"Data":{"Key":"N2","Value":1}}'
    Write-Output ("SYNCDEFAULT-TO-A: " + $s2)
    $d2 = (Invoke-WebRequest -Uri 'http://127.0.0.1:18651/api/relay/getdefault' -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
    Write-Output ("GETDEFAULT-B-AFTER: " + $d2)
    if ($d2 -match '"key":"N1"') { Write-Output 'SYNCDEFAULT-SELF-KEPT-OK' } else { Write-Output 'SYNCDEFAULT-SELF-KEPT-FAIL'; $ok = $false }
    $hitA = $false
    for ($i = 0; $i -lt 30; $i++) {
        $d3 = (Invoke-WebRequest -Uri 'http://127.0.0.1:18650/api/relay/getdefault' -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
        if ($d3 -match '"key":"N2"' -and $d3 -match '"value":1') { $hitA = $true; break }
        Start-Sleep -Milliseconds 200
    }
    Write-Output ("GETDEFAULT-A: " + $d3)
    if ($hitA) { Write-Output 'SYNCDEFAULT-TO-A-OK' } else { Write-Output 'SYNCDEFAULT-TO-A-FAIL'; $ok = $false }
} catch { Write-Output ("SYNCDEFAULT-TO-A-ERR: " + $_.Exception.Message); $ok = $false }

# 4) 节点不在表里（无 Node 边）→ 各端点应回「默认/空/false」，且不报错
foreach ($case in @(
    @{ p = '/api/relay/masters';  b = '{"node_id":"nope","page":1,"size":15}'; want = '"count":0' },
    @{ p = '/api/relay/denys';    b = '{"node_id":"nope","page":1,"size":15,"str":""}'; want = '"count":0' },
    @{ p = '/api/relay/denysadd'; b = '{"node_id":"nope","id":0,"str":"10.0.0.0/24","remark":""}'; want = '"result":false' },
    @{ p = '/api/relay/denysdel'; b = '{"node_id":"nope","id":1}'; want = '"result":false' },
    @{ p = '/api/relay/update';   b = '{"node_id":"nope","name":"n"}'; want = '"result":false' },
    @{ p = '/api/relay/upgrade';  b = '{"node_id":"nope","version":"v2.0.22"}'; want = '"result":false' },
    @{ p = '/api/relay/exit';     b = '{"node_id":"nope"}'; want = '"result":false' }
)) {
    try {
        $r = PostJson ('http://127.0.0.1:18650' + $case.p) $case.b
        $short = $case.p.Substring(11).ToUpper()
        Write-Output ("$short`: " + $r)
        if ($r -match '"ok":true' -and $r -match [regex]::Escape($case.want)) { Write-Output "$short-OK" }
        else { Write-Output "$short-FAIL"; $ok = $false }
    } catch { Write-Output ("$($case.p)-ERR: " + $_.Exception.Message); $ok = $false }
}

# 5) 第 106 步：`/api/relay/subscribe`（C# `RelayClientTestTransfer`）—— 回缓存的节点表（含 ping 出来的 `delay`），
#    并刷新「有人在看」时间戳（3s 任务据此去 `2105` 拉表 + ping）
try {
    $sub = (Invoke-WebRequest -Uri 'http://127.0.0.1:18650/api/relay/subscribe' -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
    Write-Output ("SUBSCRIBE: " + $sub)
    if ($sub -match '"ok":true' -and $sub -match '"nodes":\[') { Write-Output 'SUBSCRIBE-OK' } else { Write-Output 'SUBSCRIBE-FAIL'; $ok = $false }
} catch { Write-Output ("SUBSCRIBE-ERR: " + $_.Exception.Message); $ok = $false }

# 6) 第 106 步：`2701 List`（flow 项）应含新补的 RelayReport / External（agent `/api/flow/getflows`）
try {
    $fl = (Invoke-WebRequest -Uri 'http://127.0.0.1:18650/api/flow/getflows' -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
    Write-Output ("FLOWLIST: " + $fl)
    if ($fl -match 'RelayReport' -and $fl -match 'External') { Write-Output 'FLOWLIST-OK' } else { Write-Output 'FLOWLIST-FAIL'; $ok = $false }
} catch { Write-Output ("FLOWLIST-ERR: " + $_.Exception.Message); $ok = $false }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}

if ($ok) { Write-Output 'RELAY-API-OK' } else { Write-Output 'RELAY-API-FAIL' }
