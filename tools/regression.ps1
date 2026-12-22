# Pek.RLinker 一键回归：纯逻辑单测 + 运行时单测 + 工作区编译检查（退出码 0/1）
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File tools/regression.ps1
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$fail = 0
$minCore = 46
$minRt = 2

function Run-Tests($pkg, $minPassed, $label) {
    $out = & cargo test -p $pkg 2>&1
    $code = $LASTEXITCODE
    $out | Select-Object -Last 4 | ForEach-Object { Write-Host $_ }
    $passed = 0
    $m = $out | Select-String -Pattern 'test result: ok\. (\d+) passed' | Select-Object -First 1
    if ($m) { $passed = [int]$m.Matches[0].Groups[1].Value }
    if ($code -ne 0) { Write-Host "FAIL: $label tests (exit $code)"; return 1 }
    if ($passed -lt $minPassed) { Write-Host "FAIL: $label passed=$passed < min=$minPassed"; return 1 }
    Write-Host "OK: $label passed=$passed (min=$minPassed)"
    return 0
}

Write-Host '==== [1/3] cargo test -p rlinker-core ===='
if ((Run-Tests 'rlinker-core' $minCore 'rlinker-core') -ne 0) { $fail++ }

Write-Host '==== [2/3] cargo test -p rlinker-rt ===='
if ((Run-Tests 'rlinker-rt' $minRt 'rlinker-rt') -ne 0) { $fail++ }

Write-Host '==== [3/3] cargo check --workspace ===='
$out2 = & cargo check --workspace --message-format=short 2>&1
$errs = $out2 | Select-String -Pattern ': error'
if ($errs) { $errs | ForEach-Object { Write-Host $_ }; Write-Host 'FAIL: workspace check'; $fail++ } else { Write-Host 'OK: workspace check' }

if ($fail -gt 0) { Write-Host "REGRESSION FAILED ($fail)"; exit 1 }
Write-Host 'REGRESSION OK'
exit 0
