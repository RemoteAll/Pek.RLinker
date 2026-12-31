# Pek.RLinker 一键回归：纯逻辑单测 + 运行时单测 + 工作区编译检查（退出码 0/1）
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File tools/regression.ps1
#       -SkipPackage 可跳过 [18/18] 打包产物开箱验收（缺省跑；dist 无包或默认端口被占时自动 SKIP）
param([switch]$SkipPackage)
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$fail = 0
$minCore = 232
$minRt = 85
$minAgent = 53
$minSignal = 65
$minMobile = 2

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

Write-Host '==== [1/18] cargo test -p rlinker-core ===='
if ((Run-Tests 'rlinker-core' $minCore 'rlinker-core') -ne 0) { $fail++ }

Write-Host '==== [2/18] cargo test -p rlinker-rt ===='
if ((Run-Tests 'rlinker-rt' $minRt 'rlinker-rt') -ne 0) { $fail++ }

Write-Host '==== [3/18] cargo test -p rlinker-signal ===='
if ((Run-Tests 'rlinker-signal' $minSignal 'rlinker-signal') -ne 0) { $fail++ }

Write-Host '==== [4/18] cargo test -p rlinker-agent ===='
if ((Run-Tests 'rlinker-agent' $minAgent 'rlinker-agent') -ne 0) { $fail++ }

Write-Host '==== [5/18] cargo test -p rlinker-mobile ===='
if ((Run-Tests 'rlinker-mobile' $minMobile 'rlinker-mobile') -ne 0) { $fail++ }

Write-Host '==== [6/18] cargo check --workspace ===='
$out2 = & cargo check --workspace --message-format=short 2>&1
$errs = $out2 | Select-String -Pattern ': error'
if ($errs) { $errs | ForEach-Object { Write-Host $_ }; Write-Host 'FAIL: workspace check'; $fail++ } else { Write-Host 'OK: workspace check' }

Write-Host '==== [7/18] Zig 对齐校验（zig build test + Rust<->Zig 向量逐行对比）===='
$zigCmd = Get-Command zig -ErrorAction SilentlyContinue
if (-not $zigCmd) {
    Write-Host 'SKIP: 未找到 zig 命令，跳过 Zig 对齐校验（不计入 PASS）'
} else {
    $alignOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-core.ps1') 2>&1
    $alignCode = $LASTEXITCODE
    $alignOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($alignCode -ne 0) { Write-Host "FAIL: zig align (exit $alignCode)"; $fail++ } else { Write-Host 'OK: zig align' }
}

Write-Host '==== [8/18] C#<->Rust FEC 对齐校验（真实 C# linker.fec 源码 vs Rust fec_linker）===='
$dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
# 有 dotnet 命令但**没有 SDK**（只装了运行时）时 C# 向量工程编不了 → 显式 SKIP 并写原因
$dotnetSdk = $false
if ($dotnetCmd) {
    $sdks = @(& dotnet --list-sdks 2>$null | Where-Object { $_ -match '^\d+\.' })
    $dotnetSdk = ($sdks.Count -gt 0)
    if (-not $dotnetSdk) { Write-Host 'SKIP-REASON: dotnet 已安装但无 .NET SDK（dotnet --list-sdks 为空），C# 向量工程无法编译' }
}
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# 对齐校验（不计入 PASS）'
} else {
    $csOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-fec.ps1') 2>&1
    $csCode = $LASTEXITCODE
    $csOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($csCode -ne 0) { Write-Host "FAIL: csharp fec align (exit $csCode)"; $fail++ } else { Write-Host 'OK: csharp fec align' }
}

Write-Host '==== [9/18] C#<->Rust 信令帧对齐校验（真实 C# MessengerWrap.cs vs Rust messenger）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# 信令对齐校验（不计入 PASS）'
} else {
    $sigOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-signal.ps1') 2>&1
    $sigCode = $LASTEXITCODE
    $sigOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($sigCode -ne 0) { Write-Host "FAIL: csharp signal align (exit $sigCode)"; $fail++ } else { Write-Host 'OK: csharp signal align' }
}

Write-Host '==== [10/18] C#<->Rust 信令 payload 对齐校验（真 MemoryPack + TunnelSerializer.cs vs Rust tunnel_signal）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# payload 对齐校验（不计入 PASS）'
} else {
    $payOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-payload.ps1') 2>&1
    $payCode = $LASTEXITCODE
    $payOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($payCode -ne 0) { Write-Host "FAIL: csharp payload align (exit $payCode)"; $fail++ } else { Write-Host 'OK: csharp payload align' }
}

Write-Host '==== [11/18] C#<->Rust 转发报头对齐校验（真实 C# ForwardReadPacket.cs vs Rust forward）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# 转发报头对齐校验（不计入 PASS）'
} else {
    $fwOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-forward.ps1') 2>&1
    $fwCode = $LASTEXITCODE
    $fwOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($fwCode -ne 0) { Write-Host "FAIL: csharp forward align (exit $fwCode)"; $fail++ } else { Write-Host 'OK: csharp forward align' }
}

Write-Host '==== [12/18] C#<->Rust SOCKS5 协议对齐校验（真实 C# Socks5Parser.cs vs Rust socks5）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# SOCKS5 对齐校验（不计入 PASS）'
} else {
    $s5Out = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-socks5.ps1') 2>&1
    $s5Code = $LASTEXITCODE
    $s5Out | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($s5Code -ne 0) { Write-Host "FAIL: csharp socks5 align (exit $s5Code)"; $fail++ } else { Write-Host 'OK: csharp socks5 align' }
}

Write-Host '==== [13/18] C#<->Rust tuntap 纯逻辑对齐校验（真 NetworkHelper.cs / ILinkerTunDevice.cs vs Rust tuntap）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# tuntap 对齐校验（不计入 PASS）'
} else {
    $tpOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-tuntap.ps1') 2>&1
    $tpCode = $LASTEXITCODE
    $tpOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($tpCode -ne 0) { Write-Host "FAIL: csharp tuntap align (exit $tpCode)"; $fail++ } else { Write-Host 'OK: csharp tuntap align' }
}

Write-Host '==== [14/18] C#<->Rust tuntap 消息体对齐校验（真 TuntapSerializer.cs + MemoryPack vs Rust tuntap_signal）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# tuntapmsg 对齐校验（不计入 PASS）'
} else {
    $tmOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-tuntapmsg.ps1') 2>&1
    $tmCode = $LASTEXITCODE
    $tmOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($tmCode -ne 0) { Write-Host "FAIL: csharp tuntapmsg align (exit $tmCode)"; $fail++ } else { Write-Host 'OK: csharp tuntapmsg align' }
}

Write-Host '==== [15/18] C#<->Rust tuntap CIDR 分发对齐校验（真 TuntapCidrDecenterManager.cs vs Rust tuntap_cidr）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# tuntapcidr 对齐校验（不计入 PASS）'
} else {
    $tcOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-tuntapcidr.ps1') 2>&1
    $tcCode = $LASTEXITCODE
    $tcOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($tcCode -ne 0) { Write-Host "FAIL: csharp tuntapcidr align (exit $tcCode)"; $fail++ } else { Write-Host 'OK: csharp tuntapcidr align' }
}

Write-Host '==== [16/18] C#<->Rust decenter 同步消息对齐校验（真 DecenterSerializer.cs + MemoryPack vs Rust decenter_signal）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# decenter 对齐校验（不计入 PASS）'
} else {
    $dcOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-decenter.ps1') 2>&1
    $dcCode = $LASTEXITCODE
    $dcOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($dcCode -ne 0) { Write-Host "FAIL: csharp decenter align (exit $dcCode)"; $fail++ } else { Write-Host 'OK: csharp decenter align' }
}

Write-Host '==== [17/18] C#<->Rust relay 线格式对齐校验（真 RelaySerializer.cs + Crypto.cs vs Rust relay_signal）===='
if (-not $dotnetSdk) {
    Write-Host 'SKIP: 未找到 dotnet SDK，跳过 C# relay 对齐校验（不计入 PASS）'
} else {
    $rlOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\align-cs-relay.ps1') 2>&1
    $rlCode = $LASTEXITCODE
    $rlOut | Select-Object -Last 5 | ForEach-Object { Write-Host $_ }
    if ($rlCode -ne 0) { Write-Host "FAIL: csharp relay align (exit $rlCode)"; $fail++ } else { Write-Host 'OK: csharp relay align' }
}

Write-Host '==== [18/18] 打包产物「开箱」验收（dist zip：默认参数启动 → 自动组网/P2P 打洞 → 打洞失败走中继）===='
if ($SkipPackage) {
    Write-Host 'SKIP: 传了 -SkipPackage，跳过包体开箱验收（不计入 PASS）'
} else {
    $pkgOut = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\smoke-package.ps1') 2>&1
    $pkgCode = $LASTEXITCODE
    $pkgOut | Select-Object -Last 8 | ForEach-Object { Write-Host $_ }
    if ($pkgCode -eq 2) { Write-Host 'SKIP: 包体开箱验收跳过（dist 无包 / 默认端口被占，不计入 PASS）' }
    elseif ($pkgCode -ne 0) { Write-Host "FAIL: package smoke (exit $pkgCode)"; $fail++ }
    else { Write-Host 'OK: package smoke' }
}

if ($fail -gt 0) { Write-Host "REGRESSION FAILED ($fail)"; exit 1 }
Write-Host 'REGRESSION OK'
exit 0
