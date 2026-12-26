# C# <-> Rust alignment check for relay wire format (MemoryPack + AesCrypto).
# C# side: tools/cs-relay-vectors (真 RelaySerializer.cs + 真 Crypto.cs + 真 MemoryPack 1.21.3);
# Rust side: crates/rlinker-core (module relay_signal). Outputs must match line by line.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Rl($lines) {
    $out = @()
    foreach ($l in $lines) {
        $s = "$l"
        if ($s -match '^relay\.') { $out += $s }
    }
    return $out
}

Push-Location $root
$csLines = @(Filter-Rl (& dotnet run --project (Join-Path $root 'tools\cs-relay-vectors\CsRelayVectors.csproj') -v q 2>&1))
$csExit = $LASTEXITCODE
$rustLines = @(Filter-Rl (& cargo run -q -p rlinker-core --example relay_vectors 2>&1))
$rustExit = $LASTEXITCODE
Pop-Location

$csLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-relay-cs.txt')
$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-relay-rust.txt')

Write-Output ("csharp: exit=$csExit lines=" + $csLines.Count)
Write-Output ("rust  : exit=$rustExit lines=" + $rustLines.Count)

$ok = $true
if ($csExit -ne 0 -or $rustExit -ne 0) { $ok = $false }
if ($csLines.Count -lt 69 -or $rustLines.Count -lt 69) { $ok = $false }

if ($csLines.Count -gt 0 -and $rustLines.Count -gt 0) {
    $diff = @(Compare-Object $csLines $rustLines -SyncWindow 0)
    if ($diff.Count -gt 0) {
        $ok = $false
        Write-Output ("DIFF count=" + $diff.Count)
        $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
    } elseif ($ok) {
        Write-Output ("RELAY VECTORS IDENTICAL (" + $csLines.Count + " lines)")
    }
} else {
    $ok = $false
    Write-Output 'NO VECTORS (one side produced 0 lines)'
}

if ($ok) {
    Write-Output 'CS-RELAY-ALIGN-OK'
    exit 0
} else {
    Write-Output 'CS-RELAY-ALIGN-FAIL'
    exit 1
}
