# Rust <-> C# 互通冒烟（第 46 步）：多主控 / 主控↔节点（Rust 主控拨 C# 中继节点）
#   1) C# 配置：client.json（Host=127.0.0.1:18080 / Group=default / Name=CS-B）、
#      common.json（Modes=["client","server"] → server 模式才有 ServicePort 1802 + NodeConnectionResolver + ReportTask）、
#      server.json（Relay.Host="127.0.0.1"，否则 BuildShareKey 会去 https://linker.snltty.com/ip 取公网 IP）；
#   2) 起 Rust rlinker-signal（主控 + 中继节点 18082）与 C# linker.exe -d（双角色）；
#   3) 从 C# 日志取 `build default share key manager: <b64>`（含 MasterKey → 导入后 Manageable=true）与 `share key :`；
#   4) Rust agent A（super 默认 snltty）POST /api/relay/import → 期望回 `""`（C# 同文案：成功是空串）；
#   5) 等 Rust 主控拨 C#（10s 拨号周期）→ C# 回 2134 SignIn `[1]` → C# 每 5s 发 2135 Report →
#      GET /api/relay/nodes 应出现 C# 的 NodeId（server.json 的 Relay.NodeId）；
#   6) POST /api/relay/share {"node":"<C# NodeId>"} → 期望回 C# 的 `build ... share key :` 那个值（非 manager）；
#   7) POST /api/relay/remove {"node":"<C# NodeId>"} → 期望 `""` 且 nodes 里不再有它。
$ErrorActionPreference = 'Continue'
$root = 'G:\Code\Rust\Pek.RLinker'
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null
$csdir = 'G:\Temp\linker-cs\src\linker\bin\Debug\net8.0'
$cfg = Join-Path $csdir 'configs'

# --- 1) C# 配置 ---
$clientPath = Join-Path $cfg 'client.json'
$c = Get-Content $clientPath -Encoding UTF8 -Raw
$c = $c -replace '"Host": "[^"]*"', '"Host": "127.0.0.1:18080"'
$c = $c -replace '"Id": "snltty"', '"Id": "default"'
$c = $c -replace '"Name": "[^"]*"(,\s*"Avatar")', '"Name": "CS-B"$1'
Set-Content -Path $clientPath -Value $c -Encoding UTF8
$commonPath = Join-Path $cfg 'common.json'
$m = Get-Content $commonPath -Encoding UTF8 -Raw
$m = $m -replace '"Modes": \[[^\]]*\]', '"Modes": ["client", "server"]'
$m = $m -replace '"Install": false', '"Install": true'
Set-Content -Path $commonPath -Value $m -Encoding UTF8
$serverPath = Join-Path $cfg 'server.json'
$s = Get-Content $serverPath -Encoding UTF8 -Raw
$iRelay = $s.IndexOf('"Relay"')
$iRev = $s.IndexOf('"Reverse"')
if ($iRelay -ge 0 -and $iRev -gt $iRelay) {
    $head = $s.Substring(0, $iRelay)
    $mid = $s.Substring($iRelay, $iRev - $iRelay)
    $tail = $s.Substring($iRev)
    $mid = $mid -replace '"Host": "[^"]*"', '"Host": "127.0.0.1"'
    $s = $head + $mid + $tail
} else {
    Write-Output 'SERVER-JSON-SHAPE-UNEXPECTED'
}
$s = $s -replace '"ServicePort": \d+', '"ServicePort": 1802'
Set-Content -Path $serverPath -Value $s -Encoding UTF8
$csNodeId = [regex]::Match($s, '"NodeId": "([^"]+)"').Groups[1].Value
Write-Output ("CS node_id=" + $csNodeId)
Write-Output ("CS Modes: " + ((Select-String -Path $commonPath -Pattern '"Modes"|"server"' | ForEach-Object { $_.Line.Trim() }) -join ' | '))

# --- 2) 起 Rust 信令（主控 + 中继节点） ---
$sigLog = Join-Path $art 'io4-sig.err.txt'
$sig = Start-Process -FilePath (Join-Path $bin 'rlinker-signal.exe') `
    -ArgumentList @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081','--relay-port','18082') `
    -RedirectStandardOutput (Join-Path $art 'io4-sig.out.txt') -RedirectStandardError $sigLog -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 900

# --- 3) 起 C#（client + server 双角色）与 Rust agent A ---
$csOut = Join-Path $art 'io4-cs.out.txt'
$cs = Start-Process -FilePath (Join-Path $csdir 'linker.exe') -ArgumentList @('-d') -WorkingDirectory $csdir `
    -RedirectStandardOutput $csOut -RedirectStandardError (Join-Path $art 'io4-cs.err.txt') -PassThru -WindowStyle Hidden
$a = Start-Process -FilePath (Join-Path $bin 'rlinker-agent.exe') `
    -ArgumentList @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18390','--token','test','--relay-only','--group','default') `
    -RedirectStandardOutput (Join-Path $art 'io4-a.out.txt') -RedirectStandardError (Join-Path $art 'io4-a.err.txt') -PassThru -WindowStyle Hidden

# --- 4) 等 C# 打出 share key（BuildShareKey 在 server 模式启动时跑） ---
$shareKey = ''
$shareKeyMgr = ''
for ($i = 0; $i -lt 40 -and -not $shareKeyMgr; $i++) {
    Start-Sleep -Milliseconds 500
    $txt = Get-Content $csOut -Encoding UTF8 -ErrorAction SilentlyContinue
    foreach ($line in $txt) {
        if (-not $shareKey) {
            $mm = [regex]::Match($line, 'build \S+ share key : (\S+)')
            if ($mm.Success) { $shareKey = $mm.Groups[1].Value }
        }
        if (-not $shareKeyMgr) {
            $mm = [regex]::Match($line, 'build \S+ share key manager: (\S+)')
            if ($mm.Success) { $shareKeyMgr = $mm.Groups[1].Value }
        }
    }
}
Write-Output ("CS share key len=" + $shareKey.Length + " manager len=" + $shareKeyMgr.Length)
if (-not $shareKeyMgr) { Write-Output 'SHARE-KEY-NOT-FOUND' }

# --- 5) 等 Rust agent 连上信令（/api/relay/nodes 返回 ok） ---
$hdr = @{'X-Token'='test'}
$agentUp = $false
for ($i = 0; $i -lt 30 -and -not $agentUp; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $r = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/nodes' -Headers $hdr -TimeoutSec 5 -UseBasicParsing).Content
        if ($r -like '*"ok":true*') { $agentUp = $true }
    } catch { }
}
if (-not $agentUp) { Write-Output 'AGENT-NOT-READY' }

$ok = $false
if ($shareKeyMgr -and $agentUp -and $csNodeId) {
    $j = @{ share_key = $shareKeyMgr } | ConvertTo-Json -Compress
    try {
        $imp = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/import' -Method POST -Headers $hdr -ContentType 'application/json' -Body $j -TimeoutSec 20 -UseBasicParsing).Content
    } catch { $imp = 'ERR ' + $_.Exception.Message }
    Write-Output ("IMPORT: " + $imp.Trim())

    # 等 Rust 主控拨 C# 并拿到 2135 Report（拨号 10s 周期 + 上报 5s）：
    # 判据 = 节点表里该节点的 `protocol` 从导入默认 0 变成 C# 上报的 1（`server.json` 的 Relay.Protocol）
    $nodeJson = ''
    for ($i = 0; $i -lt 30 -and -not $nodeJson; $i++) {
        Start-Sleep -Seconds 1
        try {
            $nodes = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/nodes' -Headers $hdr -TimeoutSec 5 -UseBasicParsing).Content
        } catch { $nodes = '' }
        if ($nodes -notlike ('*' + $csNodeId + '*')) { continue }
        try {
            $parsed = $nodes | ConvertFrom-Json
            foreach ($n in $parsed.nodes) {
                if ($n.node_id -eq $csNodeId -and $n.protocol -eq 1) { $nodeJson = $nodes }
            }
        } catch { }
    }
    if ($nodeJson) {
        Write-Output ("NODES: " + $nodeJson.Trim())
        Write-Output 'CS-NODE-IN-TABLE-OK'

        # 2137 ShareForward → C# 回的应是 `build ... share key :`（非 manager）
        $jb = @{ node = $csNodeId } | ConvertTo-Json -Compress
        try {
            $sh = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/share' -Method POST -Headers $hdr -ContentType 'application/json' -Body $jb -TimeoutSec 20 -UseBasicParsing).Content
        } catch { $sh = 'ERR ' + $_.Exception.Message }
        $shVal = ''
        try { $shVal = ($sh | ConvertFrom-Json).share_key } catch { }
        $shareOk = ($shareKey -and $shVal -eq $shareKey)
        Write-Output ("SHARE: len=" + $shVal.Length + " same_as_log=" + $shareOk + " (" + $sh + ")")

        # 2139 Remove → "" 且节点表里消失
        try {
            $rm = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/remove' -Method POST -Headers $hdr -ContentType 'application/json' -Body $jb -TimeoutSec 20 -UseBasicParsing).Content
        } catch { $rm = 'ERR ' + $_.Exception.Message }
        Write-Output ("REMOVE: " + $rm.Trim())
        Start-Sleep -Milliseconds 300
        $after = ''
        try { $after = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/nodes' -Headers $hdr -TimeoutSec 5 -UseBasicParsing).Content } catch { }
        $gone = ($after -notlike ('*' + $csNodeId + '*'))
        Write-Output ("AFTER-REMOVE: gone=" + $gone)

        if ($shareOk -and $gone) { $ok = $true }
    } else {
        Write-Output 'CS-NODE-IN-TABLE-FAIL'
    }
}

if (-not $ok) {
    Write-Output "=== SIG tail"
    (Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 20) -join "`n"
    Write-Output "=== CS tail"
    ((Get-Content $csOut -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 24) -join "`n")
}

if ($ok) { Write-Output 'INTEROP-MULTIMASTER-OK' } else { Write-Output 'INTEROP-MULTIMASTER-FAIL' }

foreach ($p in @($a, $cs, $sig)) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }
