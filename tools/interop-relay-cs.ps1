# Rust <-> C# 互通冒烟（第 36 步·场景 A-2）：Rust agent A 发起 -> 经 Rust rlinker-signal 的中继节点 -> 对端是 C# linker.exe (CS-B)
#   1) C# 配置：client.json（Host=127.0.0.1:18080、Groups[0].Id=default、Name=CS-B）、common.json（Modes=["client"]、Install=true）；
#   2) 起 Rust rlinker-signal（控制 18080 / 信标 18081 / 中继节点 18082）；
#   3) 起 C# linker.exe -d（等它登录，Rust 日志里拿到 CS-B 的 machine_id）；
#   4) 起 Rust agent A（--relay-only，web 18390）；
#   5) A 调 POST /api/connect {"to":"<CS-B 机 ID>"}：A 走 2103 Ask -> 节点 -> TcpRelay，BeginForward 转发给 C#；
#   6) 断言 A 的 /api/connect 返回 transport=TcpRelay，并打印两端日志尾部。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null
$csdir = 'G:\Temp\linker-cs\src\linker\bin\Debug\net8.0'
$cfg = Join-Path $csdir 'configs'

# --- 1) 改 C# 配置 ---
$clientPath = Join-Path $cfg 'client.json'
$c = Get-Content $clientPath -Encoding UTF8 -Raw
$c = $c -replace '"Host": "[^"]*"', '"Host": "127.0.0.1:18080"'
$c = $c -replace '"Id": "snltty"', '"Id": "default"'
$c = $c -replace '"Id": "default"(\s*,\s*"Name")', '"Id": "default"$1'
$c = $c -replace '"Name": "CS-[^"]*"', '"Name": "CS-B"'
$c = $c -replace '"Name": "DESKTOP-[^"]*"', '"Name": "CS-B"'
Set-Content -Path $clientPath -Value $c -Encoding UTF8
$commonPath = Join-Path $cfg 'common.json'
$m = Get-Content $commonPath -Encoding UTF8 -Raw
$m = $m -replace '"Modes": \[[^\]]*\]', '"Modes": ["client"]'
$m = $m -replace '"Install": false', '"Install": true'
Set-Content -Path $commonPath -Value $m -Encoding UTF8
Write-Output ("CS client cfg: " + ((Select-String -Path $clientPath -Pattern 'Host|CS-B|"default"' | ForEach-Object { $_.Line.Trim() }) -join ' | '))

# --- 2) 起 Rust 信令 ---
$sigLog = Join-Path $art 'io2-sig.err.txt'
$sig = Start-Process -FilePath (Join-Path $bin 'rlinker-signal.exe') `
    -ArgumentList @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081','--relay-port','18082') `
    -RedirectStandardOutput (Join-Path $art 'io2-sig.out.txt') -RedirectStandardError $sigLog -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 900

# --- 3) 起 C# linker.exe ---
$cs = Start-Process -FilePath (Join-Path $csdir 'linker.exe') -ArgumentList @('-d') -WorkingDirectory $csdir `
    -RedirectStandardOutput (Join-Path $art 'io2-cs.out.txt') -RedirectStandardError (Join-Path $art 'io2-cs.err.txt') -PassThru -WindowStyle Hidden

# --- 4) 起 Rust agent A ---
$a = Start-Process -FilePath (Join-Path $bin 'rlinker-agent.exe') `
    -ArgumentList @('--machine-id','A','--server','127.0.0.1','--control-port','18080','--beacon-port','18081','--web-port','18390','--token','test','--relay-only','--group','default') `
    -RedirectStandardOutput (Join-Path $art 'io2-a.out.txt') -RedirectStandardError (Join-Path $art 'io2-a.err.txt') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 7

# --- 5) 从信令日志里拿 CS-B 的 machine_id ---
$sigText = Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue
$loginB = $sigText | Select-String -Pattern 'name=CS-B' | Select-Object -Last 1
$bId = ''
if ($loginB) { $bId = [regex]::Match($loginB.Line, 'machine_id=([^ ]+)').Groups[1].Value }
Write-Output ("CS-B machine_id=" + $bId)
if (-not $bId) { Write-Output 'CSB-LOGIN-NOT-FOUND' }

$ok = $false
if ($bId) {
    try {
        $hdr = @{'X-Token'='test'}
        $body = '{"to":"' + $bId + '"}'
        $resp = (Invoke-WebRequest -Uri 'http://127.0.0.1:18390/api/connect' -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 30 -UseBasicParsing).Content
        Write-Output ("CONNECT: " + $resp)
        if ($resp -like '*TcpRelay*') { Write-Output 'CONNECT-RELAY-OK'; $ok = $true } else { Write-Output 'CONNECT-RELAY-FAIL' }
    } catch {
        Write-Output ("CONNECT-ERR: " + $_.Exception.Message)
    }
    Start-Sleep -Seconds 2
}

Write-Output "=== SIG tail"
(Get-Content $sigLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 12) -join "`n"
Write-Output "=== CS log (relay-related)"
$csOut = Get-Content (Join-Path $art 'io2-cs.out.txt') -Encoding UTF8 -ErrorAction SilentlyContinue
($csOut | Select-String -Pattern 'relay|Relay|Begin|begin|Tunnel|tunnel|ERROR' | Select-Object -Last 14 | ForEach-Object { $_.Line }) -join "`n"
Write-Output "=== A tail"
(Get-Content (Join-Path $art 'io2-a.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 10) -join "`n"

if ($ok) { Write-Output 'INTEROP-RELAY-OK' } else { Write-Output 'INTEROP-RELAY-FAIL' }

foreach ($p in @($a, $cs, $sig)) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }
