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

# 第 110 步：面板账号登录（`dhrust::net::panel::PanelSession`）
# 端口：控制 18690 / 信标 18691 / web 18730（A，账号 admin / testpw，程序令牌 test）
$cfgFile = Join-Path $bin 'rlinker-agent.config.json'
$sessFile = Join-Path $bin 'Config\panel-sessions.json'
Remove-Item $cfgFile -Force -ErrorAction SilentlyContinue
Remove-Item $sessFile -Force -ErrorAction SilentlyContinue

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18690','--beacon-port','18691') 'sl-sig.out.txt' 'sl-sig.err.txt'
if (-not (Wait-Port 18690 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18690','--beacon-port','18691','--web-port','18730','--token','test','--web-password','testpw') 'sl-a.out.txt' 'sl-a.err.txt'
if (-not (Wait-Port 18730 30000)) { Write-Output 'AGENT-A-NOT-READY' }

$ok = $true
$base = 'http://127.0.0.1:18730'

function PostJson([string]$path, [string]$json, [hashtable]$extra = @{}) {
    $hdr = @{}
    foreach ($k in $extra.Keys) { $hdr[$k] = $extra[$k] }
    try {
        $r = Invoke-WebRequest -Uri ($base + $path) -Method POST -Headers $hdr -ContentType 'application/json' -Body $json -TimeoutSec 10 -UseBasicParsing
        return $r.Content
    } catch { return ('ERR: ' + $_.Exception.Message) }
}
function GetText([string]$path, [hashtable]$hdr = @{}) {
    try {
        $r = Invoke-WebRequest -Uri ($base + $path) -Headers $hdr -TimeoutSec 10 -UseBasicParsing
        return $r.Content
    } catch { return ('ERR: ' + $_.Exception.Message) }
}

# 1) 启动日志：面板登录已启用
$logText = ''
try { $logText = Get-Content (Join-Path $art 'sl-a.out.txt') -Encoding UTF8 -Raw } catch { }
if ($logText -match '面板登录已启用') { Write-Output 'LOGIN-ENABLED-LOG-OK' } else { Write-Output 'LOGIN-ENABLED-LOG-FAIL'; $ok = $false }

# 2) 登录：对 / 错 / 空
$loginOk = PostJson '/api/panel/login' '{"user":"admin","password":"testpw"}'
Write-Output ("LOGIN-OK: " + $loginOk)
if ($loginOk -match '"code":0' -and $loginOk -match '"token":"') { Write-Output 'LOGIN-OK' } else { Write-Output 'LOGIN-FAIL'; $ok = $false }
$loginBad = PostJson '/api/panel/login' '{"user":"admin","password":"bad"}'
Write-Output ("LOGIN-BAD: " + $loginBad)
if ($loginBad -match '"code":401') { Write-Output 'LOGIN-BAD-OK' } else { Write-Output 'LOGIN-BAD-FAIL'; $ok = $false }
$loginEmpty = PostJson '/api/panel/login' '{"user":"admin","password":""}'
if ($loginEmpty -match '"code":400') { Write-Output 'LOGIN-EMPTY-OK' } else { Write-Output ("LOGIN-EMPTY-FAIL: " + $loginEmpty); $ok = $false }

$token = ''
if ($loginOk -match '"token":"([^"]+)"') { $token = $Matches[1] }
$auth = @{ 'Authorization' = ('Bearer ' + $token) }

# 3) 会话令牌可用：/api/panel/me、/api/status
$me = GetText '/api/panel/me' $auth
Write-Output ("ME: " + $me)
if ($me -match '"user":"admin"' -and $me -match '"authLevel":"Full"') { Write-Output 'ME-OK' } else { Write-Output 'ME-FAIL'; $ok = $false }
$st = GetText '/api/status' $auth
if ($st -match '"machine_id":"A"') { Write-Output 'SESSION-STATUS-OK' } else { Write-Output ("SESSION-STATUS-FAIL: " + $st); $ok = $false }

# 4) 无凭据 → 401；程序令牌（X-Token）继续可用
$noAuth = ''
try {
    $r = Invoke-WebRequest -Uri ($base + '/api/status') -TimeoutSec 10 -UseBasicParsing
    $noAuth = $r.Content
} catch { $noAuth = 'HTTP401' }
if ($noAuth -match 'unauthorized' -or $noAuth -eq 'HTTP401') { Write-Output 'NO-AUTH-DENIED-OK' } else { Write-Output ("NO-AUTH-FAIL: " + $noAuth); $ok = $false }
$legacy = GetText '/api/status' @{ 'X-Token' = 'test' }
if ($legacy -match '"machine_id":"A"') { Write-Output 'LEGACY-TOKEN-OK' } else { Write-Output ("LEGACY-TOKEN-FAIL: " + $legacy); $ok = $false }

# 5) 会话落盘（重启不掉线）文件存在
if (Test-Path $sessFile) { Write-Output 'SESSION-FILE-OK' } else { Write-Output 'SESSION-FILE-MISSING' }

# 6) 改口令热更新：POST /api/config web_password
$cfg = PostJson '/api/config' '{"web_password":"newpw2"}' @{ 'X-Token' = 'test' }
Write-Output ("CFG-SAVE: " + $cfg.Substring(0, [Math]::Min(120, $cfg.Length)))
if ($cfg -match '"ok":true') { Write-Output 'CFG-SAVE-OK' } else { Write-Output 'CFG-SAVE-FAIL'; $ok = $false }
$newLogin = PostJson '/api/panel/login' '{"user":"admin","password":"newpw2"}'
if ($newLogin -match '"code":0') { Write-Output 'HOT-UPDATE-LOGIN-OK' } else { Write-Output ("HOT-UPDATE-LOGIN-FAIL: " + $newLogin); $ok = $false }
$oldLogin = PostJson '/api/panel/login' '{"user":"admin","password":"testpw"}'
if ($oldLogin -match '"code":401') { Write-Output 'OLD-PASSWORD-REJECTED-OK' } else { Write-Output ("OLD-PASSWORD-FAIL: " + $oldLogin); $ok = $false }

# 7) 登出：吊销当前令牌
$out = PostJson '/api/panel/logout' '{}' $auth
Write-Output ("LOGOUT: " + $out)
if ($out -match '"code":0') { Write-Output 'LOGOUT-OK' } else { Write-Output 'LOGOUT-FAIL'; $ok = $false }
$afterOut = ''
try {
    $r = Invoke-WebRequest -Uri ($base + '/api/status') -Headers $auth -TimeoutSec 10 -UseBasicParsing
    $afterOut = $r.Content
} catch { $afterOut = 'HTTP401' }
if ($afterOut -match 'unauthorized' -or $afterOut -eq 'HTTP401') { Write-Output 'TOKEN-REVOKED-OK' } else { Write-Output ("TOKEN-REVOKED-FAIL: " + $afterOut); $ok = $false }

# 8) 星尘（Pek.RAgent）注册往返：-RegisterAgent 写影子模式条目（Mode=11 + ReloadOnChange），-UnregisterAgent 移除
$saCfg = Join-Path $art 'sa-smoke.config'
Set-Content -Path $saCfg -Encoding UTF8 -Value @(
    '<?xml version="1.0" encoding="utf-8"?>',
    '<StarAgent>',
    '  <Services>',
    '  </Services>',
    '</StarAgent>'
)
$agentExe = Join-Path $bin 'rlinker-agent.exe'
& $agentExe -RegisterAgent $saCfg -AgentName RLinkerAgentSmoke | Out-Null
$saText = ''
try { $saText = Get-Content $saCfg -Encoding UTF8 -Raw } catch { }
if (($saText -match 'Name="RLinkerAgentSmoke"') -and ($saText -match 'Mode="11"') -and ($saText -match 'ReloadOnChange="true"')) {
    Write-Output 'STARAGENT-REGISTER-OK'
} else { Write-Output 'STARAGENT-REGISTER-FAIL'; $ok = $false }
& $agentExe -UnregisterAgent $saCfg -AgentName RLinkerAgentSmoke | Out-Null
$saText2 = ''
try { $saText2 = Get-Content $saCfg -Encoding UTF8 -Raw } catch { }
if ($saText2 -notmatch 'RLinkerAgentSmoke') { Write-Output 'STARAGENT-UNREGISTER-OK' } else { Write-Output 'STARAGENT-UNREGISTER-FAIL'; $ok = $false }
Remove-Item $saCfg -Force -ErrorAction SilentlyContinue

foreach ($p in @($a, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
# 清理自生成文件（配置文件 / 会话文件都不该留）
Remove-Item $cfgFile -Force -ErrorAction SilentlyContinue
Remove-Item $sessFile -Force -ErrorAction SilentlyContinue

if ($ok) { Write-Output 'PANEL-LOGIN-OK' } else { Write-Output 'PANEL-LOGIN-FAIL' }
