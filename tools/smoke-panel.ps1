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

# 第 108 步：内嵌 Web 面板 + 配置持久化闭环 + 信令断连自动重登（C# SignInTask 未连接分支）冒烟
# 端口：控制 18670 / 信标 18671 / web 18710（A）、18711（B）
$cfgFile = Join-Path $bin 'rlinker-agent.config.json'
Remove-Item $cfgFile -Force -ErrorAction SilentlyContinue

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18670','--beacon-port','18671') 'sp-sig.out.txt' 'sp-sig.err.txt'
if (-not (Wait-Port 18670 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18670','--beacon-port','18671','--web-port','18710','--token','test') 'sp-a.out.txt' 'sp-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18670','--beacon-port','18671','--web-port','18711','--token','test') 'sp-b.out.txt' 'sp-b.err.txt'
if (-not (Wait-Port 18710 30000)) { Write-Output 'AGENT-A-NOT-READY' }
if (-not (Wait-Port 18711 30000)) { Write-Output 'AGENT-B-NOT-READY' }

$hdr = @{'X-Token'='test'}
$ok = $true

# 1) 三条静态路由：/ 、/assets/app.css 、/assets/app.js
try {
    $h = Invoke-WebRequest -Uri 'http://127.0.0.1:18710/' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("INDEX: $($h.StatusCode) $($h.RawContentLength) bytes")
    if ($h.StatusCode -eq 200 -and $h.Content -match 'Pek\.RLinker 管理面板' -and $h.Content -match 'id="dlg-overlay"') { Write-Output 'INDEX-OK' } else { Write-Output 'INDEX-FAIL'; $ok = $false }
} catch { Write-Output ("INDEX-ERR: " + $_.Exception.Message); $ok = $false }
try {
    $c = Invoke-WebRequest -Uri 'http://127.0.0.1:18710/assets/app.css' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("CSS: $($c.StatusCode) $($c.RawContentLength) bytes " + $c.Headers['Content-Type'])
    if ($c.StatusCode -eq 200 -and $c.Content -match 'modal-mask' -and $c.Content -match '--brand-500') { Write-Output 'CSS-OK' } else { Write-Output 'CSS-FAIL'; $ok = $false }
} catch { Write-Output ("CSS-ERR: " + $_.Exception.Message); $ok = $false }
try {
    $j = Invoke-WebRequest -Uri 'http://127.0.0.1:18710/assets/app.js' -TimeoutSec 10 -UseBasicParsing
    Write-Output ("JS: $($j.StatusCode) $($j.RawContentLength) bytes " + $j.Headers['Content-Type'])
    $hasDlg = ($j.Content -match 'function dialogOpen') -and ($j.Content -match 'function dlgConfirm') -and ($j.Content -match 'function dlgPrompt')
    # 原生弹窗守卫：app.js / index.html 里不得出现 alert( / confirm( / prompt( 调用（dlgConfirm 等前缀不是单词边界）
    $noNative = -not ($j.Content -match '\balert\(|\bconfirm\(|\bprompt\(')
    Write-Output ("DLG-PARADIGM=$hasDlg NO-NATIVE-DIALOG=$noNative")
    if ($hasDlg -and $noNative) { Write-Output 'JS-OK' } else { Write-Output 'JS-FAIL'; $ok = $false }
} catch { Write-Output ("JS-ERR: " + $_.Exception.Message); $ok = $false }
try {
    $ih = (Invoke-WebRequest -Uri 'http://127.0.0.1:18710/' -TimeoutSec 10 -UseBasicParsing).Content
    if ($ih -match '\balert\(|\bconfirm\(|\bprompt\(') { Write-Output 'INDEX-NATIVE-DIALOG-FAIL'; $ok = $false } else { Write-Output 'INDEX-NO-NATIVE-OK' }
} catch { Write-Output ("INDEX-NATIVE-ERR: " + $_.Exception.Message); $ok = $false }

# 2) 配置保存闭环：POST /api/config → 磁盘文件生成 → GET 回读
try {
    $s = Invoke-WebRequest -Uri 'http://127.0.0.1:18710/api/config' -Method POST -Headers $hdr -ContentType 'application/json' `
        -Body '{"server_host":"127.0.0.1","control_port":18670,"beacon_port":18671,"web_port":18710,"kcp":true,"fec":true,"relay":false,"relay_only":false}' `
        -TimeoutSec 15 -UseBasicParsing
    Write-Output ("CFG-SAVE: " + $s.Content)
    if ($s.Content -match '"ok":true') { Write-Output 'CFG-SAVE-OK' } else { Write-Output 'CFG-SAVE-FAIL'; $ok = $false }
} catch { Write-Output ("CFG-SAVE-ERR: " + $_.Exception.Message); $ok = $false }

$fileOk = (Test-Path $cfgFile) -and ((Get-Content $cfgFile -Encoding UTF8 -Raw) -match '"kcp":\s*true')
Write-Output ("CFG-FILE=" + $fileOk + " path=" + $cfgFile)
if (-not $fileOk) { Write-Output 'CFG-FILE-FAIL'; $ok = $false } else { Write-Output 'CFG-FILE-OK' }

try {
    $g = Invoke-WebRequest -Uri 'http://127.0.0.1:18710/api/config' -Headers $hdr -TimeoutSec 10 -UseBasicParsing
    Write-Output ("CFG-REREAD: " + $g.Content)
    if (($g.Content -match '"kcp":true') -and ($g.Content -match '"fec":true')) { Write-Output 'CFG-REREAD-OK' } else { Write-Output 'CFG-REREAD-FAIL'; $ok = $false }
} catch { Write-Output ("CFG-REREAD-ERR: " + $_.Exception.Message); $ok = $false }

# 3) 信令断连 → connected 立刻 false → 10s 内自动重登（C# SignInTask 未连接分支）
try {
    Stop-Process -Id $sig.Id -Force -ErrorAction SilentlyContinue
    # 通道关闭要到服务端 FIN 被读任务看到才反映出来（本机实测 0.1~0.8s）→ 最多等 5s
    $sawFalse = $false
    $st1 = ''
    $sw1 = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw1.ElapsedMilliseconds -lt 5000) {
        $st1 = (Invoke-WebRequest -Uri 'http://127.0.0.1:18710/api/status' -Headers $hdr -TimeoutSec 5 -UseBasicParsing).Content
        if ($st1 -match '"connected":false') { $sawFalse = $true; break }
        Start-Sleep -Milliseconds 200
    }
    Write-Output ("STATUS-AFTER-KILL: " + $st1)
    if ($sawFalse) { Write-Output 'CONNECTED-FALSE-OK' } else { Write-Output 'CONNECTED-FALSE-FAIL'; $ok = $false }
} catch { Write-Output ("STATUS-KILL-ERR: " + $_.Exception.Message); $ok = $false }

$sig2 = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18670','--beacon-port','18671') 'sp-sig2.out.txt' 'sp-sig2.err.txt'
$null = Wait-Port 18670 15000
$relogin = $false
$sw = [System.Diagnostics.Stopwatch]::StartNew()
while ($sw.ElapsedMilliseconds -lt 20000) {
    try {
        $st2 = (Invoke-WebRequest -Uri 'http://127.0.0.1:18710/api/status' -Headers $hdr -TimeoutSec 5 -UseBasicParsing).Content
        if ($st2 -match '"connected":true') { $relogin = $true; break }
    } catch { }
    Start-Sleep -Milliseconds 500
}
Write-Output ("RELOGIN-CONNECTED=" + $relogin)
if ($relogin) { Write-Output 'RELOGIN-OK' } else { Write-Output 'RELOGIN-FAIL'; $ok = $false }
# stdout 重定向到文件是块缓冲 → 日志行可能晚于 HTTP 状态出现，最多等 5s
$logLine = $false
$sw2 = [System.Diagnostics.Stopwatch]::StartNew()
while ($sw2.ElapsedMilliseconds -lt 5000) {
    try {
        if ((Get-Content (Join-Path $art 'sp-a.out.txt') -Encoding UTF8 -Raw) -match '重新登录成功') { $logLine = $true; break }
    } catch { }
    Start-Sleep -Milliseconds 300
}
Write-Output ("RELOGIN-LOG=" + $logLine)
if (-not $logLine) { $ok = $false }

foreach ($p in @($a, $b, $sig2)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
# 冒烟不留下配置实例文件（运行期自生成的配置文件不入仓库）
Remove-Item $cfgFile -Force -ErrorAction SilentlyContinue

if ($ok) { Write-Output 'PANEL-OK' } else { Write-Output 'PANEL-FAIL' }
