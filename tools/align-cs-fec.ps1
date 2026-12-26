# C# <-> Rust alignment check for linker.fec (step 1+2+3: Options + EncodedSymbol + Internal math + codec).
# C# side compiles G:\GitHub\linker\src\linker.fec\**\*.cs directly (tools/cs-fec-vectors);
# Rust side is crates/rlinker-core (module fec_linker). Outputs must match line by line.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Fec($lines) {
    $out = @()
    foreach ($l in $lines) {
        $s = "$l"
        if ($s -match '^fec_linker\.') { $out += $s }
    }
    return $out
}

Push-Location $root
# 2026-12-22 实测：C# linker.fec 的 GFNI SIMD 路径在本机（支持 GFNI 的 CPU）算出全 0，
# `SymbolOperations.AddScaled(dest,src,185)` 返回全 0；关掉硬件内建走标量分支才与算法语义一致。
# 黄金向量一律在标量路径下生成（两边比较的是算法语义，不是某台机器的 SIMD 指令）。
$env:DOTNET_EnableHWIntrinsic = '0'
$csLines = @(Filter-Fec (& dotnet run --project (Join-Path $root 'tools\cs-fec-vectors\CsFecVectors.csproj') -v q 2>&1))
$csExit = $LASTEXITCODE
$rustLines = @(Filter-Fec (& cargo run -q -p rlinker-core --example fec_linker_vectors 2>&1))
$rustExit = $LASTEXITCODE
Pop-Location

$csLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-fec-cs.txt')
$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-fec-rust.txt')

Write-Output ("csharp: exit=$csExit lines=" + $csLines.Count)
Write-Output ("rust  : exit=$rustExit lines=" + $rustLines.Count)

$ok = $true
if ($csExit -ne 0 -or $rustExit -ne 0) { $ok = $false }
if ($csLines.Count -lt 64 -or $rustLines.Count -lt 64) { $ok = $false }

if ($csLines.Count -gt 0 -and $rustLines.Count -gt 0) {
    $diff = @(Compare-Object $csLines $rustLines -SyncWindow 0)
    if ($diff.Count -gt 0) {
        $ok = $false
        Write-Output ("DIFF count=" + $diff.Count)
        $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
    } elseif ($ok) {
        Write-Output ("FEC VECTORS IDENTICAL (" + $csLines.Count + " lines)")
    }
} else {
    $ok = $false
    Write-Output 'NO VECTORS (one side produced 0 lines)'
}

if ($ok) {
    Write-Output 'CS-FEC-ALIGN-OK'
    exit 0
} else {
    Write-Output 'CS-FEC-ALIGN-FAIL'
    exit 1
}
