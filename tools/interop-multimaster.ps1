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
#   7) POST /api/relay/remove {"node":"<C# NodeId>"} → 期望 `""` 且 nodes 里不再有它；
#   8) 【反向】C# 主控 → Rust 中继节点：从 Rust 日志取 `build relay share key manager: <b64>`；
#      C# 的 `relay/import` API 是**客户端侧**（RelayApiController 发 2138 给 signin server）——
#      所以再起一个纯 client 的 C# 实例 CS-C（Host=127.0.0.1:1802 指向 C# 主控）→ 它的 ApiServer 1806 调
#      `relay/import` → C# 主控收到 2138 → SignInTask（10s）拨 127.0.0.1:18080（首字节 9 + TLS + 2134 SignIn）→
#      Rust 日志 `relay SignIn 成功：server_id=<C# NodeId> ... manageable=true` + C# 主控日志
#      `sign in to node default 127.0.0.1:18080 success` → Rust 节点 5s 发 2135 Report →
#      C# 主控收到（版本不同）回 2145 Upgrade → Rust 日志 `relay Upgrade：...`。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null
$csdir = 'G:\Temp\linker-cs\src\linker\bin\Debug\net8.0'
$cfg = Join-Path $csdir 'configs'

# C# ApiServer（linker.libs.web.WebServer）：WebSocket 文本帧 JSON `ApiControllerRequestInfo{Path,RequestId,Content}`；
# 第一帧必须 `Path="password"` + `Content=<CApi.ApiPassword>`，不然直接 ProtocolError 关连接。
function Invoke-CsApi {
    param([int]$port, [string]$password, [string]$path, [string]$content)
    $ct = [System.Threading.CancellationToken]::None
    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    try {
        $ws.ConnectAsync([Uri]("ws://127.0.0.1:$port/"), $ct).GetAwaiter().GetResult()
        $buf = New-Object byte[] 131072
        $seg = New-Object 'System.ArraySegment[byte]' -ArgumentList (,$buf)
        $auth = '{"Path":"password","RequestId":0,"Content":' + (ConvertTo-Json $password) + '}'
        $ab = [Text.Encoding]::UTF8.GetBytes($auth)
        $ws.SendAsync([System.ArraySegment[byte]]::new($ab), [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $ct).GetAwaiter().GetResult()
        $r = $ws.ReceiveAsync($seg, $ct).GetAwaiter().GetResult()
        $authResp = [Text.Encoding]::UTF8.GetString($buf, 0, $r.Count)
        $req = '{"Path":"' + $path + '","RequestId":2,"Content":' + (ConvertTo-Json $content) + '}'
        $rb = [Text.Encoding]::UTF8.GetBytes($req)
        $ws.SendAsync([System.ArraySegment[byte]]::new($rb), [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $ct).GetAwaiter().GetResult()
        $r2 = $ws.ReceiveAsync($seg, $ct).GetAwaiter().GetResult()
        $resp = [Text.Encoding]::UTF8.GetString($buf, 0, $r2.Count)
        return @{ auth = $authResp; resp = $resp }
    } finally {
        try { $ws.Dispose() } catch { }
    }
}

# --- 1) C# 配置 ---
# 清掉上次运行残留的 LiteDB（`configs/db.db`：节点表 + 登录缓存），否则 C# 主控会拿历次的旧节点反复拨号
Remove-Item (Join-Path $cfg 'db.db') -Force -ErrorAction SilentlyContinue
$clientPath = Join-Path $cfg 'client.json'
$c = Get-Content $clientPath -Encoding UTF8 -Raw
$c = $c -replace '"Host": "[^"]*"', '"Host": "127.0.0.1:18080"'
$c = $c -replace '"Id": "snltty"', '"Id": "default"'
$c = $c -replace '"Name": "[^"]*"(,\s*"Avatar")', '"Name": "CS-B"$1'
# 本机 1804 被 F:\Soft\linker-win-x64 的 HttpListener（http.sys）占着（不能停用户的应用）→ 测试实例换 1805
$c = $c -replace '"WebPort": \d+', '"WebPort": 1805'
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

# --- 1b) 第二实例（纯 client，CS-C，ApiServer 1806）：只有它能向 C# 主控发 2138 Import ---
$csdirB = 'G:\Temp\linker-cs-b'
if (Test-Path $csdirB) { Remove-Item -Recurse -Force $csdirB }
New-Item -ItemType Directory -Force -Path $csdirB | Out-Null
Copy-Item -Path (Join-Path $csdir '*') -Destination $csdirB -Recurse -Force
$cfgB = Join-Path $csdirB 'configs'
$cb = Get-Content (Join-Path $cfgB 'client.json') -Encoding UTF8 -Raw
$cb = $cb -replace '"Host": "[^"]*"', '"Host": "127.0.0.1:1802"'
$cb = $cb -replace '"Id": "CS-B"', '"Id": "CS-C"'
$cb = $cb -replace '"Name": "CS-B"', '"Name": "CS-C"'
$cb = $cb -replace '"WebPort": \d+', '"WebPort": 1806'
Set-Content -Path (Join-Path $cfgB 'client.json') -Value $cb -Encoding UTF8
$mb = Get-Content (Join-Path $cfgB 'common.json') -Encoding UTF8 -Raw
$mb = $mb -replace '"Modes": \[[^\]]*\]', '"Modes": ["client"]'
$mb = $mb -replace '"Install": false', '"Install": true'
Set-Content -Path (Join-Path $cfgB 'common.json') -Value $mb -Encoding UTF8
Write-Output ("CS-C cfg: " + ((Select-String -Path (Join-Path $cfgB 'client.json') -Pattern '"Host"|"Id"|"Name"|"WebPort"' | ForEach-Object { $_.Line.Trim() }) -join ' | '))

# --- 2) 起 Rust 信令（主控 + 中继节点） ---
$sigLog = Join-Path $art 'io4-sig.err.txt'
$sig = Start-Process -FilePath (Join-Path $bin 'rlinker-signal.exe') `
    -ArgumentList @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081','--relay-port','18082') `
    -RedirectStandardOutput (Join-Path $art 'io4-sig.out.txt') -RedirectStandardError $sigLog -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 900

# --- 2b) 等 Rust 信令端口真正可连（否则 agent 会抢在 listen 之前启动，直接 connection refused 退出） ---
for ($i = 0; $i -lt 60; $i++) {
    try {
        $tc = New-Object System.Net.Sockets.TcpClient
        $tc.Connect('127.0.0.1', 18080)
        if ($tc.Connected) { $tc.Close(); break }
    } catch { }
    Start-Sleep -Milliseconds 250
}

# --- 3) 起 C#（client + server 双角色）与 Rust agent A ---
$csOut = Join-Path $art 'io4-cs.out.txt'
$cs = Start-Process -FilePath (Join-Path $csdir 'linker.exe') -ArgumentList @('-d') -WorkingDirectory $csdir `
    -RedirectStandardOutput $csOut -RedirectStandardError (Join-Path $art 'io4-cs.err.txt') -PassThru -WindowStyle Hidden
$csBOut = Join-Path $art 'io4-csc.out.txt'
$csB = Start-Process -FilePath (Join-Path $csdirB 'linker.exe') -ArgumentList @('-d') -WorkingDirectory $csdirB `
    -RedirectStandardOutput $csBOut -RedirectStandardError (Join-Path $art 'io4-csc.err.txt') -PassThru -WindowStyle Hidden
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
$okA = $ok

# --- 6) 反向：C# 主控 → Rust 中继节点 ---
$okB = $false
if ($okA) {
    # Rust 中继节点自己的 shareKey manager（C# 同格式日志行 `build relay share key manager: ...`）
    $rustKeyMgr = ''
    foreach ($line in (Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        $mm = [regex]::Match($line, 'build relay share key manager: (\S+)')
        if ($mm.Success) { $rustKeyMgr = $mm.Groups[1].Value }
    }
    Write-Output ("RUST share key manager len=" + $rustKeyMgr.Length)
    if ($rustKeyMgr) {
        try {
            $api = Invoke-CsApi -port 1806 -password 'snltty' -path 'relay/import' -content $rustKeyMgr
            Write-Output ("CS-C-API-AUTH: " + $api.auth)
            Write-Output ("CS-C-API-IMPORT: " + $api.resp)
        } catch {
            Write-Output ("CS-C-API-ERR: " + $_.Exception.Message)
        }

        # 等 C# 主控 SignInTask（10s）拨 Rust 节点（127.0.0.1:18080）：两边日志各一条
        $csSigned = $false
        $rustSigned = $false
        for ($i = 0; $i -lt 40 -and -not ($csSigned -and $rustSigned); $i++) {
            Start-Sleep -Seconds 1
            $csAll = (Get-Content $csOut -Encoding UTF8 -ErrorAction SilentlyContinue) -join "`n"
            if ($csAll -match 'relay sign in to node default 127\.0\.0\.1:18080 recv success') { $csSigned = $true }
            $ruAll = (Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue) -join "`n"
            if ($ruAll -match ('relay SignIn 成功：server_id=' + [regex]::Escape($csNodeId) + ' .*manageable=true')) { $rustSigned = $true }
        }
        Write-Output ("CS-SIGNIN-RUST-NODE=" + $csSigned + " RUST-SIGNIN-FROM-CS=" + $rustSigned)

        # 第 49 步起 Rust 报的版本 = C# 参考版本 v2.0.22（`APP_VERSION`）→ C# 收到 2135 Report 后**不再**回 2145 Upgrade
        # （以前靠版本不等触发 Upgrade 间接证明 Report 到达；现在“C# 收到 Report”改用
        #  `tools\\interop-agent-cs-master.ps1` 的 2105 节点表断言。这里只看两边 SignIn 日志）
        $upgraded = $false
        for ($i = 0; $i -lt 8 -and -not $upgraded; $i++) {
            Start-Sleep -Seconds 1
            $ruAll = (Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue) -join "`n"
            if ($ruAll -match 'relay Upgrade：收到可管理 Master 边的升级请求') { $upgraded = $true }
        }
        Write-Output ("CS-SENT-UPGRADE（版本相同则应为 False）=" + $upgraded)
        if ($csSigned -and $rustSigned) { $okB = $true }
    }
}
$ok = $okA -and $okB

if (-not $ok) {
    Write-Output "=== SIG tail"
    (Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 20) -join "`n"
    Write-Output "=== CS tail"
    ((Get-Content $csOut -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 24) -join "`n")
}

if ($ok) { Write-Output 'INTEROP-MULTIMASTER-OK' } else { Write-Output 'INTEROP-MULTIMASTER-FAIL' }

foreach ($p in @($a, $cs, $csB, $sig)) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }
