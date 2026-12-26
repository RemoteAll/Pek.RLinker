# Rust <-> C# 互通（第 36 步·场景 A-2）：Rust agent(A, --relay-only) + C# linker.exe(B) 经 Rust 信令+中继节点走 TcpRelay
#   1) C# configs/client.json：Id/Name=CS-B、Servers[0].Host=127.0.0.1:18080、Groups[0].Id=default；
#      configs/common.json：Modes=["client"]、Install=true；
#   2) 起 Rust rlinker-signal（--control-port 18080 --beacon-port 18081 --relay-port 18082）；
#   3) 起 C# linker.exe -d；起 Rust agent A（--machine-id A --relay-only --web-port 18090）；
#   4) A 调 POST /api/connect {"to":"CS-B"} → 断言返回 transport=TcpRelay、信令日志有「中继节点开始转发」。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null
$csdir = 'G:\Temp\linker-cs\src\linker\bin\Debug\net8.0'
$cfg = Join-Path $csdir 'configs'

# --- 改 C# 配置（用 JSON 解析改字段，避免正则误伤） ---
$clientPath = Join-Path $cfg 'client.json'
$j = Get-Content $clientPath -Encoding UTF8 -Raw | ConvertFrom-Json
$j.Servers[0].Host = '127.0.0.1:18080'
$j.Groups[0].Id = 'default'
$j.Id = 'CS-B'
$j.Name = 'CS-B'
$j | ConvertTo-Json -Depth 10 | Set-Content -Path $clientPath -Encoding UTF8
$commonPath = Join-Path $cfg 'common.json'
$m = Get-Content $commonPath -Encoding UTF8 -Raw | ConvertFrom-Json
# C# `SignInClientTransfer.SignIn`：`commonStore.Installed == false` 直接报 not initialized（不登录）
$m.Modes = @('client')
$m.Install = $true
$m | ConvertTo-Json -Depth 10 | Set-Content -Path $commonPath -Encoding UTF8
Write-Output ("CS client: Id=" + $j.Id + " Name=" + $j.Name + " Host=" + $j.Servers[0].Host + " Group=" + $j.Groups[0].Id + " Install=" + $m.Install)

function PostApi($port, $path, $body) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 45 -UseBasicParsing).Content
}

$sig = Start-Process -FilePath (Join-Path $bin 'rlinker-signal.exe') `
    -ArgumentList @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081','--relay-port','18082') `
    -RedirectStandardOutput (Join-Path $art 'io-r-sig.out.txt') -RedirectStandardError (Join-Path $art 'io-r-sig.err.txt') -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 900
$cs = Start-Process -FilePath (Join-Path $csdir 'linker.exe') -ArgumentList @('-d') -WorkingDirectory $csdir `
    -RedirectStandardOutput (Join-Path $art 'io-r-cs.out.txt') -RedirectStandardError (Join-Path $art 'io-r-cs.err.txt') -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 4200
$a = Start-Process -FilePath (Join-Path $bin 'rlinker-agent.exe') `
    -ArgumentList @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18090','--token','test','--relay-only') `
    -RedirectStandardOutput (Join-Path $art 'io-r-a.out.txt') -RedirectStandardError (Join-Path $art 'io-r-a.err.txt') -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 1800

$resp = ''
try { $resp = PostApi 18090 '/api/connect' '{"to":"CS-B"}'; Write-Output ("CONNECT: " + $resp) }
catch { Write-Output ("CONNECT-ERR: " + $_.Exception.Message) }

Start-Sleep -Milliseconds 1500
$sigErr = Get-Content (Join-Path $art 'io-r-sig.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue
$aErr = Get-Content (Join-Path $art 'io-r-a.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue
$csOut = Get-Content (Join-Path $art 'io-r-cs.out.txt') -Encoding UTF8 -ErrorAction SilentlyContinue
Write-Output ("SIG-RELAY: " + ((($sigErr | Select-String -Pattern 'Relay Ask|中继节点|客户端登录成功') | Select-Object -Last 6 | ForEach-Object { $_.Line }) -join ' || '))
Write-Output ("A-LOG: " + ((($aErr | Select-Object -Last 6) -join ' || ')))
Write-Output ("CS-LOG: " + ((($csOut | Select-String -Pattern 'relay|Relay|signin to server success' | Select-Object -Last 6 | ForEach-Object { $_.Line }) -join ' || ')))

$ok = ($resp -like '*TcpRelay*') -and ($sigErr -match '中继节点开始转发|开始转发')
if ($ok) { Write-Output 'INTEROP-RELAY-OK' } else { Write-Output 'INTEROP-RELAY-FAIL' }

foreach ($p in @($a, $cs, $sig)) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }
