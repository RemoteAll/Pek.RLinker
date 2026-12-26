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

function Wait-Text([string]$file, [string]$pattern, [int]$timeoutMs = 15000) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        try {
            if ((Test-Path $file) -and ((Get-Content $file -Encoding UTF8 -Raw) -match $pattern)) { return $true }
        } catch { }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

# 第 104 步：ReSignIn（C# `SignInClientTransfer.ReSignIn`）冒烟
# 端口：控制 18620 / 信标 18621 / web 18630（A）、18631（B）
$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18620','--beacon-port','18621') 'ri-sig.out.txt' 'ri-sig.err.txt'
if (-not (Wait-Port 18620 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18620','--beacon-port','18621','--web-port','18630','--token','test') 'ri-a.out.txt' 'ri-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18620','--beacon-port','18621','--web-port','18631','--token','test') 'ri-b.out.txt' 'ri-b.err.txt'
if (-not (Wait-Port 18630 30000)) { Write-Output 'AGENT-A-NOT-READY' }
if (-not (Wait-Port 18631 30000)) { Write-Output 'AGENT-B-NOT-READY' }

$hdr = @{'X-Token'='test'}
$ok = $true

# 1) 初始：A 看到的名单里 B 的机名 = 机 ID（CLI 未给 --machine-name）
try {
    $n1 = Invoke-WebRequest -Uri 'http://127.0.0.1:18630/api/signin/names' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
    Write-Output ("NAMES-BEFORE: " + $n1.Content)
    if ($n1.Content -match '"machine_id":"B","machine_name":"B"') { Write-Output 'NAME-INIT-OK' } else { Write-Output 'NAME-INIT-FAIL'; $ok = $false }
} catch { Write-Output ("NAMES-BEFORE-ERR: " + $_.Exception.Message); $ok = $false }

# 2) B 自己改名 → 本地改配置 + ReSignIn（C# `SignInApiController.SetName` 自己分支）
try {
    $s1 = Invoke-WebRequest -Uri 'http://127.0.0.1:18631/api/signin/setname' -Method POST -Headers $hdr -ContentType 'application/json' `
        -Body '{"id":"B","name":"B-renamed","avatar":"a.png"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("SETNAME-SELF: " + $s1.Content)
    if ($s1.Content -match '"ok":true') { Write-Output 'SETNAME-SELF-OK' } else { Write-Output 'SETNAME-SELF-FAIL'; $ok = $false }
} catch { Write-Output ("SETNAME-SELF-ERR: " + $_.Exception.Message); $ok = $false }

$logB = Wait-Text (Join-Path $art 'ri-b.out.txt') 'ReSignIn 成功' 15000
Write-Output ("RESIGNIN-LOG=" + $logB)
if (-not $logB) { $ok = $false }

# 3) 重登后 A 的名单里机名应为 B-renamed，且同组只有两条记录（没有多出来的旧会话）
try {
    $n2 = Invoke-WebRequest -Uri 'http://127.0.0.1:18630/api/signin/names' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
    Write-Output ("NAMES-AFTER: " + $n2.Content)
    if ($n2.Content -match '"machine_id":"B","machine_name":"B-renamed","online":true') { Write-Output 'NAME-RENAMED-OK' } else { Write-Output 'NAME-RENAMED-FAIL'; $ok = $false }
    # 名单里会带历史上离线的记录（C# `SignInServerStore` 也留着），所以只数「在线」条数
    $cnt = ([regex]::Matches($n2.Content, '"online":true')).Count
    Write-Output ("ONLINE-COUNT=" + $cnt)
    if ($cnt -eq 2) { Write-Output 'NO-DUP-SESSION-OK' } else { Write-Output 'NO-DUP-SESSION-FAIL'; $ok = $false }
} catch { Write-Output ("NAMES-AFTER-ERR: " + $_.Exception.Message); $ok = $false }

# 4) A 改 B 的名字 → 服务端转发 `3 SetName` 给 B → B 侧事件臂改名 + ReSignIn（C# `SignInClientMessenger.Name`）
try {
    $s2 = Invoke-WebRequest -Uri 'http://127.0.0.1:18630/api/signin/setname' -Method POST -Headers $hdr -ContentType 'application/json' `
        -Body '{"id":"B","name":"B-forward","avatar":"a.png"}' -TimeoutSec 20 -UseBasicParsing
    Write-Output ("SETNAME-FORWARD: " + $s2.Content)
} catch { Write-Output ("SETNAME-FORWARD-ERR: " + $_.Exception.Message); $ok = $false }

$logF = Wait-Text (Join-Path $art 'ri-b.out.txt') '3 SetName' 15000
Write-Output ("SETNAME-EVENT-LOG=" + $logF)
if (-not $logF) { $ok = $false }

try {
    $n3 = Invoke-WebRequest -Uri 'http://127.0.0.1:18630/api/signin/names' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
    Write-Output ("NAMES-FORWARD: " + $n3.Content)
    if ($n3.Content -match '"machine_name":"B-forward"') { Write-Output 'NAME-FORWARD-OK' } else { Write-Output 'NAME-FORWARD-FAIL'; $ok = $false }
} catch { Write-Output ("NAMES-FORWARD-ERR: " + $_.Exception.Message); $ok = $false }

# 5) B 自己的 web 在换连接后照常可用（/api/signin/info）
try {
    $i = Invoke-WebRequest -Uri 'http://127.0.0.1:18631/api/signin/info' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
    Write-Output ("B-INFO: " + $i.Content)
} catch { Write-Output ("B-INFO-ERR: " + $_.Exception.Message); $ok = $false }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}

if ($ok) { Write-Output 'RESIGNIN-OK' } else { Write-Output 'RESIGNIN-FAIL' }
