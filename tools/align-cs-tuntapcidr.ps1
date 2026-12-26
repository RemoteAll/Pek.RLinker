# C# <-> Rust alignment check for tuntap CIDR decenter (TuntapCidrDecenterManager).
# C# side: tools/cs-tuntapcidr-vectors; Rust side: crates/rlinker-core (module tuntap_cidr).
# Outputs must match line by line.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Cidr($lines) {
    $out = @()
    foreach ($l in $lines) {
        $s = "$l"
        if ($s -match '^tuntapcidr\.') { $out += $s }
    }
    return $out
}

Push-Location $root
$csLines = @(Filter-Cidr (& dotnet run --project (Join-Path $root 'tools\cs-tuntapcidr-vectors\CsTuntapCidrVectors.csproj') -v q 2>&1))
$csExit = $LASTEXITCODE
$rustLines = @(Filter-Cidr (& cargo run -q -p rlinker-core --example tuntap_cidr_vectors 2>&1))
$rustExit = $LASTEXITCODE
Pop-Location

$csLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-tuntapcidr-cs.txt')
$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-tuntapcidr-rust.txt')

Write-Output ("csharp: exit=$csExit lines=" + $csLines.Count)
Write-Output ("rust  : exit=$rustExit lines=" + $rustLines.Count)

$ok = $true
if ($csExit -ne 0 -or $rustExit -ne 0) { $ok = $false }
if ($csLines.Count -lt 17 -or $rustLines.Count -lt 17) { $ok = $false }

if ($csLines.Count -gt 0 -and $rustLines.Count -gt 0) {
    $diff = @(Compare-Object $csLines $rustLines -SyncWindow 0)
    if ($diff.Count -gt 0) {
        $ok = $false
        Write-Output ("DIFF count=" + $diff.Count)
        $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
    } elseif ($ok) {
        Write-Output ("TUNTAPCIDR VECTORS IDENTICAL (" + $csLines.Count + " lines)")
    }
} else {
    $ok = $false
    Write-Output 'NO VECTORS (one side produced 0 lines)'
}

if ($ok) {
    Write-Output 'CS-TUNTAPCIDR-ALIGN-OK'
    exit 0
} else {
    Write-Output 'CS-TUNTAPCIDR-ALIGN-FAIL'
    exit 1
}
