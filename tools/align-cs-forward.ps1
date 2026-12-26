# C# <-> Rust alignment check for linker.forward port-forward packets
# (ForwardReadPacket / ForwardWritePacket / ForwardFlags).
# C# side compiles G:\GitHub\linker\src\linker.forward\Forward*.cs + linker.libs\extends\NumberExtends.cs
# (tools/cs-forward-vectors); Rust side is crates/rlinker-core (module forward).
# Outputs must match line by line.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Forward($lines) {
    $out = @()
    foreach ($l in $lines) {
        $s = "$l"
        if ($s -match '^forward\.') { $out += $s }
    }
    return $out
}

Push-Location $root
$csLines = @(Filter-Forward (& dotnet run --project (Join-Path $root 'tools\cs-forward-vectors\CsForwardVectors.csproj') -v q 2>&1))
$csExit = $LASTEXITCODE
$rustLines = @(Filter-Forward (& cargo run -q -p rlinker-core --example forward_vectors 2>&1))
$rustExit = $LASTEXITCODE
Pop-Location

$csLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-forward-cs.txt')
$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-forward-rust.txt')

Write-Output ("csharp: exit=$csExit lines=" + $csLines.Count)
Write-Output ("rust  : exit=$rustExit lines=" + $rustLines.Count)

$ok = $true
if ($csExit -ne 0 -or $rustExit -ne 0) { $ok = $false }
if ($csLines.Count -lt 111 -or $rustLines.Count -lt 111) { $ok = $false }

if ($csLines.Count -gt 0 -and $rustLines.Count -gt 0) {
    $diff = @(Compare-Object $csLines $rustLines -SyncWindow 0)
    if ($diff.Count -gt 0) {
        $ok = $false
        Write-Output ("DIFF count=" + $diff.Count)
        $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
    } elseif ($ok) {
        Write-Output ("FORWARD VECTORS IDENTICAL (" + $csLines.Count + " lines)")
    }
} else {
    $ok = $false
    Write-Output 'NO VECTORS (one side produced 0 lines)'
}

if ($ok) {
    Write-Output 'CS-FORWARD-ALIGN-OK'
    exit 0
} else {
    Write-Output 'CS-FORWARD-ALIGN-FAIL'
    exit 1
}
