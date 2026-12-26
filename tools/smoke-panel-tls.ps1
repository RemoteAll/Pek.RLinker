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

# 第 109 步：面板 HTTPS（自签证书）+ **同一端口**同时跑 HTTP / HTTPS
# 端口：控制 18680 / 信标 18681 / web 18720（A，带 --web-tls）
$keyDir = Join-Path $bin 'Config\keys'
Remove-Item $keyDir -Recurse -Force -ErrorAction SilentlyContinue

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18680','--beacon-port','18681') 'st-sig.out.txt' 'st-sig.err.txt'
if (-not (Wait-Port 18680 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18680','--beacon-port','18681','--web-port','18720','--token','test','--web-tls') 'st-a.out.txt' 'st-a.err.txt'
if (-not (Wait-Port 18720 30000)) { Write-Output 'AGENT-A-NOT-READY' }

$ok = $true

# 1) 启动日志：自签证书已生成 + 同端口监听
$logText = ''
try { $logText = Get-Content (Join-Path $art 'st-a.out.txt') -Encoding UTF8 -Raw } catch { }
if ($logText -match '已生成面板自签证书') { Write-Output 'CERT-GEN-LOG-OK' } else { Write-Output 'CERT-GEN-LOG-FAIL'; $ok = $false }
if ($logText -match 'listening on https://') { Write-Output 'DUAL-LISTEN-LOG-OK' } else { Write-Output 'DUAL-LISTEN-LOG-FAIL'; $ok = $false }

# 2) 证书落盘位置（{exe}/Config/keys/panel.pem + panel.key；程序自生成、不入仓库）
$certPath = Join-Path $keyDir 'panel.pem'
$keyPath = Join-Path $keyDir 'panel.key'
if ((Test-Path $certPath) -and (Test-Path $keyPath)) { Write-Output 'CERT-FILE-OK' } else { Write-Output 'CERT-FILE-FAIL'; $ok = $false }

# 3) 同端口：明文 HTTP 与 HTTPS 都取到 /api/status（TLS 用 -k 跳过自签校验）
$httpBody = & curl.exe -s -m 10 -H 'X-Token: test' 'http://127.0.0.1:18720/api/status'
Write-Output ("HTTP-STATUS: " + $httpBody)
if ($httpBody -match '"machine_id":"A"') { Write-Output 'HTTP-OK' } else { Write-Output 'HTTP-FAIL'; $ok = $false }

$httpsBody = & curl.exe -sk -m 10 -H 'X-Token: test' 'https://127.0.0.1:18720/api/status'
Write-Output ("HTTPS-STATUS: " + $httpsBody)
if ($httpsBody -match '"machine_id":"A"') { Write-Output 'HTTPS-OK' } else { Write-Output 'HTTPS-FAIL'; $ok = $false }

# 4) /api/tls 证书状态（生态公共库 dhrust::net::panel_cert::status 的 JSON）
$tls = & curl.exe -sk -m 10 -H 'X-Token: test' 'https://127.0.0.1:18720/api/tls'
Write-Output ("TLS-STATUS: " + $tls)
if (($tls -match '"enabled":true') -and ($tls -match '"active":true') -and ($tls -match '"exists":true') -and ($tls -match '127\.0\.0\.1')) {
    Write-Output 'TLS-STATUS-OK'
} else { Write-Output 'TLS-STATUS-FAIL'; $ok = $false }

# 5) 证书下载 / 一键导入脚本下载 / 重签
$certHead = (& curl.exe -sk -m 10 -D - -o NUL 'https://127.0.0.1:18720/api/tls/cert?token=test') -join "`n"
if ($certHead -match 'filename="panel.pem"') { Write-Output 'CERT-DOWNLOAD-OK' } else { Write-Output 'CERT-DOWNLOAD-FAIL'; $ok = $false }
$certBody = (& curl.exe -sk -m 10 'https://127.0.0.1:18720/api/tls/cert?token=test') -join "`n"
if ($certBody -match 'BEGIN CERTIFICATE') { Write-Output 'CERT-PEM-OK' } else { Write-Output 'CERT-PEM-FAIL'; $ok = $false }

$winHead = (& curl.exe -sk -m 10 -D - -o NUL 'https://127.0.0.1:18720/api/tls/install?os=win&token=test') -join "`n"
if ($winHead -match 'install-panel-cert\.cmd') { Write-Output 'INSTALL-WIN-OK' } else { Write-Output 'INSTALL-WIN-FAIL'; $ok = $false }
$unixHead = (& curl.exe -sk -m 10 -D - -o NUL 'https://127.0.0.1:18720/api/tls/install?os=unix&token=test') -join "`n"
if ($unixHead -match 'install-panel-cert\.sh') { Write-Output 'INSTALL-UNIX-OK' } else { Write-Output 'INSTALL-UNIX-FAIL'; $ok = $false }

$renew = & curl.exe -sk -m 20 -X POST -H 'X-Token: test' 'https://127.0.0.1:18720/api/tls/renew'
Write-Output ("RENEW: " + $renew)
if ($renew -match '"ok":true') { Write-Output 'RENEW-OK' } else { Write-Output 'RENEW-FAIL'; $ok = $false }

# 6) 鉴权仍然生效（无 token → 401）
$unauth = (& curl.exe -sk -m 10 -o NUL -w '%{http_code}' 'https://127.0.0.1:18720/api/tls') -join ''
if ($unauth -eq '401') { Write-Output 'NO-TOKEN-401-OK' } else { Write-Output ("NO-TOKEN-FAIL: " + $unauth); $ok = $false }

foreach ($p in @($a, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}

if ($ok) { Write-Output 'PANEL-TLS-OK' } else { Write-Output 'PANEL-TLS-FAIL' }
