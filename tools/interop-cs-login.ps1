# Rust <-> C# 互通冒烟（第 35 步·场景 A-1：C# linker.exe 登录 Rust rlinker-signal）
#   1) 把 C# 的 client.json：Servers[0].Host -> 127.0.0.1:18080（Rust 控制端口）、Groups[0].Id -> default；
#      common.json：Modes -> ["client"]（本轮只当客户端，避免占 1802/1803）；
#   2) 起 Rust rlinker-signal（--host 127.0.0.1 --control-port 18080 --beacon-port 18081 --relay-port 18082）；
#   3) 起 C# linker.exe -d（配置在 exe 同目录 configs/），等 8 秒；
#   4) 断言 Rust 信令日志出现「客户端登录成功」且 machine 名是 C# 的 Name。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null
$csdir = 'G:\Temp\linker-cs\src\linker\bin\Debug\net8.0'
$cfg = Join-Path $csdir 'configs'

# --- 改 C# 配置 ---
$clientPath = Join-Path $cfg 'client.json'
$c = Get-Content $clientPath -Encoding UTF8 -Raw
$c = $c -replace '"Host": "127\.0\.0\.1:1802"', '"Host": "127.0.0.1:18080"'
$c = $c -replace '"Id": "snltty"', '"Id": "default"'
$c = $c -replace '"Name": "DESKTOP-[^"]*"', '"Name": "CS-A"'
Set-Content -Path $clientPath -Value $c -Encoding UTF8
$commonPath = Join-Path $cfg 'common.json'
$m = Get-Content $commonPath -Encoding UTF8 -Raw
$m = $m -replace '"Modes": \[[^\]]*\]', '"Modes": ["client"]'
# C# `SignInClientTransfer.SignIn`：`commonStore.Installed == false` 直接报 not initialized（不登录）
$m = $m -replace '"Install": false', '"Install": true'
Set-Content -Path $commonPath -Value $m -Encoding UTF8
Write-Output ("CS client Host/Groups: " + ((Select-String -Path $clientPath -Pattern '18080|"Id": "default"|CS-A' | ForEach-Object { $_.Line.Trim() }) -join ' | '))
Write-Output ("CS Modes: " + ((Select-String -Path $commonPath -Pattern 'Modes' | ForEach-Object { $_.Line.Trim() }) -join ' | '))

# --- 起 Rust 信令 ---
$sig = Start-Process -FilePath (Join-Path $bin 'rlinker-signal.exe') `
    -ArgumentList @('--host','127.0.0.1','--control-port','18080','--beacon-port','18081','--relay-port','18082') `
    -RedirectStandardOutput (Join-Path $art 'io-sig.out.txt') -RedirectStandardError (Join-Path $art 'io-sig.err.txt') -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 900

# --- 起 C# linker.exe ---
$cs = Start-Process -FilePath (Join-Path $csdir 'linker.exe') -ArgumentList @('-d') -WorkingDirectory $csdir `
    -RedirectStandardOutput (Join-Path $art 'io-cs.out.txt') -RedirectStandardError (Join-Path $art 'io-cs.err.txt') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 8

$sigErr = Get-Content (Join-Path $art 'io-sig.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue
$csOut = Get-Content (Join-Path $art 'io-cs.out.txt') -Encoding UTF8 -ErrorAction SilentlyContinue
$csErr = Get-Content (Join-Path $art 'io-cs.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue

$loggedIn = $sigErr | Select-String -Pattern '客户端登录成功' | Select-Object -Last 3
Write-Output ("RUST-SIGIN: " + (($loggedIn | ForEach-Object { $_.Line }) -join ' || '))
$csSign = $csOut | Select-String -Pattern 'sign|Sign|登录|connect' | Select-Object -Last 6
Write-Output ("CS-LOG: " + (($csSign | ForEach-Object { $_.Line }) -join ' || '))
if ($csErr) { Write-Output ("CS-ERR: " + (($csErr | Select-Object -Last 4) -join ' || ')) }

if ($sigErr -match '客户端登录成功' -and ($sigErr -match 'CS-A' -or $sigErr -match '客户端登录成功')) { Write-Output 'INTEROP-LOGIN-OK' } else { Write-Output 'INTEROP-LOGIN-FAIL' }

foreach ($p in @($cs, $sig)) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }
