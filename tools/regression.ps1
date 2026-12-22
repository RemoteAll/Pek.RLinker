# Pek.RLinker 一键回归：纯逻辑单测 + 工作区编译检查（退出码 0/1）
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File tools/regression.ps1
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$fail = 0

Write-Host '==== [1/2] cargo test -p rlinker-core ===='
$out = & cargo test -p rlinker-core 2>&1
$code = $LASTEXITCODE
$out | Select-Object -Last 8 | ForEach-Object { Write-Host $_ }
if ($code -ne 0) { Write-Host "FAIL: rlinker-core tests (exit $code)"; $fail++ }

Write-Host '==== [2/2] cargo check --workspace ===='
$out2 = & cargo check --workspace --message-format=short 2>&1
$errs = $out2 | Select-String -Pattern ': error'
if ($errs) { $errs | ForEach-Object { Write-Host $_ }; Write-Host 'FAIL: workspace check'; $fail++ } else { Write-Host 'OK: workspace check' }

if ($fail -gt 0) { Write-Host "REGRESSION FAILED ($fail)"; exit 1 }
Write-Host 'REGRESSION OK'
exit 0
