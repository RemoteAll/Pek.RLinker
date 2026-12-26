# C# <-> Rust alignment check for tuntap pure logic
# (linker.libs\NetworkHelper.cs + extends\IPEndPointExtends.cs + linker.tun\device\ILinkerTunDevice.cs).
# C# side: tools/cs-tuntap-vectors; Rust side: crates/rlinker-core (module tuntap).
# Outputs must match line by line.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Tuntap($lines) {
    $out = @()
    foreach ($l in $lines) {
        $s = "$l"
        if ($s -match '^tuntap\.') { $out += $s }
    }
    return $out
}

Push-Location $root
$csLines = @(Filter-Tuntap (& dotnet run --project (Join-Path $root 'tools\cs-tuntap-vectors\CsTuntapVectors.csproj') -v q 2>&1))
$csExit = $LASTEXITCODE
$rustLines = @(Filter-Tuntap (& cargo run -q -p rlinker-core --example tuntap_vectors 2>&1))
$rustExit = $LASTEXITCODE
Pop-Location

$csLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-tuntap-cs.txt')
$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-tuntap-rust.txt')

Write-Output ("csharp: exit=$csExit lines=" + $csLines.Count)
Write-Output ("rust  : exit=$rustExit lines=" + $rustLines.Count)

$ok = $true
if ($csExit -ne 0 -or $rustExit -ne 0) { $ok = $false }
if ($csLines.Count -lt 87 -or $rustLines.Count -lt 87) { $ok = $false }

if ($csLines.Count -gt 0 -and $rustLines.Count -gt 0) {
    $diff = @(Compare-Object $csLines $rustLines -SyncWindow 0)
    if ($diff.Count -gt 0) {
        $ok = $false
        Write-Output ("DIFF count=" + $diff.Count)
        $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
    } elseif ($ok) {
        Write-Output ("TUNTAP VECTORS IDENTICAL (" + $csLines.Count + " lines)")
    }
} else {
    $ok = $false
    Write-Output 'NO VECTORS (one side produced 0 lines)'
}

if ($ok) {
    Write-Output 'CS-TUNTAP-ALIGN-OK'
    exit 0
} else {
    Write-Output 'CS-TUNTAP-ALIGN-FAIL'
    exit 1
}
