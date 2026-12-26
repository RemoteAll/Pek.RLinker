# Rust agent → C# 主控 互通（第 49 步）：Rust 客户端登录 C# 主控（SignIn_V_1_3_1）+ 跨语言 2138/2105
#   1) C# 配置：client.json（Host=127.0.0.1:18080 / Group=default / Name=CS-B）、
#      common.json（Modes=["client","server"]：server 才有 ServicePort 1802 + 节点管理）、
#      server.json（Relay.Host="127.0.0.1"、ServicePort=1802、SignIn.SuperKey/SuperPassword=snltty）；
#   2) 起 Rust rlinker-signal（主控 + 中继节点 18080/18081/18082）与 C# linker.exe -d（双角色主控）；
#   3) 起 **Rust agent A**，登录地址指向 **C# 主控 127.0.0.1:1802**（`--server 127.0.0.1 --control-port 1802`）：
#      Rust 客户端 ↔ C# 服务端 `SignIn_V_1_3_1`（C# `SignInArgsVersionServer` 要求 version ≥ v1.9.8 → 我们报 v2.0.22）；
#   4) 从 Rust 日志取本机中继节点 `build relay share key manager: <b64>` →
#      agent `POST /api/relay/import`（2138 发给 **C# 主控**）→ 回 `{"ok":true,"result":""}`；
#   5) C# 主控 SignInTask（10s）拨 Rust 节点 127.0.0.1:18080（首字节 9 + TLS + 2134 SignIn）：
#      C# 日志 `relay sign in to node default 127.0.0.1:18080 recv success` +
#      Rust 日志 `relay SignIn 成功：server_id=<C# NodeId> ... manageable=true`；
#   6) agent `GET /api/relay/nodes`（2105 发给 C# 主控）→ 期望同时有 Rust 节点与 C# 节点（`GetNodes(super=true)` 全量）。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null
$csdir = 'G:\Temp\linker-cs\src\linker\bin\Debug\net8.0'
$cfg = Join-Path $csdir 'configs'

# --- 1) C# 配置 ---
# 清掉上次运行残留的 LiteDB（`configs/db.db`：节点表 + 登录缓存），否则 C# 主控会拿历次的旧节点反复拨号
Remove-Item (Join-Path $cfg 'db.db') -Force -ErrorAction SilentlyContinue
$clientPath = Join-Path $cfg 'client.json'
$c = Get-Content $clientPath -Encoding UTF8 -Raw
$c = $c -replace '"Host": "[^"]*"', '"Host": "127.0.0.1:18080"'
$c = $c -replace '"Id": "snltty"', '"Id": "default"'
$c = $c -replace '"Name": "[^"]*"(,\s*"Avatar")', '"Name": "CS-B"$1'
# 本机 1804 被 F:\Soft\linker-win-x64 的 http.sys 占着 → 测试实例换 1805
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

# --- 2) 起 Rust 信令（主控 + 中继节点） ---
$sigLog = Join-Path $art 'io5-sig.err.txt'
$sig = Start-Process -FilePath (Join-Path $bin 'rlinker-signal.exe') `
    -ArgumentList @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081','--relay-port','18082') `
    -RedirectStandardOutput (Join-Path $art 'io5-sig.out.txt') -RedirectStandardError $sigLog -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 900

# Rust 节点自己的 node_id（日志 `中继节点 shareKey 已构建：node_id=...`）
$rustNodeId = ''
for ($i = 0; $i -lt 30 -and -not $rustNodeId; $i++) {
    Start-Sleep -Milliseconds 300
    $line = Select-String -Path $sigLog -Pattern '中继节点 shareKey 已构建：node_id=(\S+)' -ErrorAction SilentlyContinue | Select-Object -Last 1
    if ($line) { $rustNodeId = [regex]::Match($line.Line, 'node_id=([^ ]+)').Groups[1].Value }
}
Write-Output ("RUST node_id=" + $rustNodeId)

# --- 3) 起 C# 主控（双角色）与 **Rust agent（登录 C# 主控 1802）** ---
$csOut = Join-Path $art 'io5-cs.out.txt'
$cs = Start-Process -FilePath (Join-Path $csdir 'linker.exe') -ArgumentList @('-d') -WorkingDirectory $csdir `
    -RedirectStandardOutput $csOut -RedirectStandardError (Join-Path $art 'io5-cs.err.txt') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
$agentLog = Join-Path $art 'io5-a.err.txt'
$a = Start-Process -FilePath (Join-Path $bin 'rlinker-agent.exe') `
    -ArgumentList @('--machine-id','A','--server','127.0.0.1','--control-port','1802','--beacon-port','18081','--web-port','18390','--token','test','--relay-only','--group','default') `
    -RedirectStandardOutput (Join-Path $art 'io5-a.out.txt') -RedirectStandardError $agentLog -PassThru -WindowStyle Hidden

# --- 4) 等 Rust agent 登录 C# 主控成功 ---
$loginOk = $false
for ($i = 0; $i -lt 30 -and -not $loginOk; $i++) {
    Start-Sleep -Milliseconds 500
    if (Select-String -Path $agentLog -Pattern '信令登录成功：machine_id=A' -Quiet -ErrorAction SilentlyContinue) { $loginOk = $true }
}
Write-Output ("AGENT-LOGIN-CS-MASTER=" + $loginOk)

$ok = $false
if ($loginOk) {
    # Rust 中继节点自己的 shareKey manager（C# 同格式日志）
    $rustKeyMgr = ''
    foreach ($line in (Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        $mm = [regex]::Match($line, 'build relay share key manager: (\S+)')
        if ($mm.Success) { $rustKeyMgr = $mm.Groups[1].Value }
    }
    Write-Output ("RUST share key manager len=" + $rustKeyMgr.Length)

    # 5) agent → C# 主控 2138 Import
    $hdr = @{'X-Token'='test'}
    $agentUp = $false
    for ($i = 0; $i -lt 20 -and -not $agentUp; $i++) {
        Start-Sleep -Milliseconds 500
        try {
            $r = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/nodes' -Headers $hdr -TimeoutSec 5 -UseBasicParsing).Content
            if ($r -like '*"ok":true*') { $agentUp = $true }
        } catch { }
    }
    if ($rustKeyMgr -and $agentUp) {
        $j = @{ share_key = $rustKeyMgr } | ConvertTo-Json -Compress
        try {
            $imp = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/import' -Method POST -Headers $hdr -ContentType 'application/json' -Body $j -TimeoutSec 20 -UseBasicParsing).Content
        } catch { $imp = 'ERR ' + $_.Exception.Message }
        Write-Output ("IMPORT: " + $imp.Trim())

        # 6) 等 C# 主控拨 Rust 节点（两边日志）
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

        # 7) agent 2105（发给 C# 主控）→ 节点表同时含 Rust 节点与 C# 节点
        $nodes = ''
        try { $nodes = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/relay/nodes' -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content } catch { $nodes = '' }
        Write-Output ("NODES: " + $nodes.Trim())
        $hasRust = ($rustNodeId -and ($nodes -like ('*' + $rustNodeId + '*')))
        $hasCs = ($csNodeId -and ($nodes -like ('*' + $csNodeId + '*')))
        Write-Output ("NODES-HAS-RUST=" + $hasRust + " NODES-HAS-CS=" + $hasCs)
        if ($csSigned -and $rustSigned -and $hasRust -and $hasCs) { $ok = $true }
        # 8) 第 69 步：agent 的 signin 客户端消息打到 **C# 主控**（验 Rust 客户端 ↔ C# 服务端线格式一致）
        function Get-Signin($path) {
            try { return (Invoke-WebRequest -Uri ("http://127.0.0.1:18390" + $path) -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content }
            catch { return ('ERR ' + $_.Exception.Message) }
        }
        $sNames = Get-Signin '/api/signin/names'
        Write-Output ("SIGNIN-NAMES: " + $sNames.Trim())
        $sIds = Get-Signin '/api/signin/ids?page=1&size=10'
        Write-Output ("SIGNIN-IDS: " + $sIds.Trim())
        $sList = Get-Signin '/api/signin/list?page=1&size=10'
        Write-Output ("SIGNIN-LIST: " + $sList.Trim())
        $sNew = Get-Signin '/api/signin/newid'
        Write-Output ("SIGNIN-NEWID: " + $sNew.Trim())
        $sOn = Get-Signin '/api/signin/online?machine_id=A'
        Write-Output ("SIGNIN-ONLINE-A: " + $sOn.Trim())
        $sOk = ($sNames -like '*"ok":true*') -and ($sNames -like '*"machine_id":"A"*') -and
               ($sIds -like '*"ok":true*') -and ($sList -like '*"ok":true*') -and
               ($sNew -like '*"ok":true*') -and ($sOn -like '*"online":true*')
        Write-Output ("SIGNIN-API-OK=" + $sOk)
        if ($csSigned -and $rustSigned -and $hasRust -and $hasCs -and $sOk) { $ok = $true }
    } else {
        Write-Output 'AGENT-NOT-READY'
    }
}

if (-not $ok) {
    Write-Output "=== SIG tail"
    (Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 14) -join "`n"
    Write-Output "=== A tail"
    (Get-Content $agentLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 14) -join "`n"
    Write-Output "=== CS tail"
    ((Get-Content $csOut -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 14) -join "`n")
}

if ($ok) { Write-Output 'INTEROP-AGENT-CS-MASTER-OK' } else { Write-Output 'INTEROP-AGENT-CS-MASTER-FAIL' }

foreach ($p in @($a, $cs, $sig)) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }
