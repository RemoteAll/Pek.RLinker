# Cross-language alignment check (Rust rlinker-core  <->  Zig zig/src).
# Runs the same deterministic vectors in both languages and diffs the output line by line.
# Also runs the Zig unit tests. Exit code 0 = aligned, 1 = mismatch / failure.
$ErrorActionPreference = 'Continue'
$root = 'G:\Code\Rust\Pek.RLinker'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Vectors($lines) {
    return @($lines | ForEach-Object { "$_" } | Where-Object { $_ -match '^(crypto|packet|mux|beacon|signaling)\.' })
}

Push-Location $root
$rustLines = Filter-Vectors (& cargo run -q -p rlinker-core --example vectors 2>&1)
$rustExit = $LASTEXITCODE
Pop-Location

Push-Location (Join-Path $root 'zig')
$zigLines = Filter-Vectors (& zig build vectors 2>&1)
$zigExit = $LASTEXITCODE
& zig build test 2>&1 | Out-Null
$zigTestExit = $LASTEXITCODE
Pop-Location

$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-rust.txt')
$zigLines | Out-File -Encoding ascii (Join-Path $art 'align-zig.txt')

Write-Output ("rust: exit=$rustExit lines=" + $rustLines.Count)
Write-Output ("zig : exit=$zigExit testExit=$zigTestExit lines=" + $zigLines.Count)

$diff = Compare-Object $rustLines $zigLines -SyncWindow 0
$ok = $true
if ($rustExit -ne 0 -or $zigExit -ne 0 -or $zigTestExit -ne 0) { $ok = $false }
if ($rustLines.Count -lt 15 -or $zigLines.Count -lt 15) { $ok = $false }
if ($diff) {
    $ok = $false
    Write-Output ("DIFF count=" + $diff.Count)
    $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
} else {
    Write-Output ("VECTORS IDENTICAL (" + $rustLines.Count + " lines)")
}

if ($ok) {
    Write-Output 'ALIGN-OK'
    exit 0
} else {
    Write-Output 'ALIGN-FAIL'
    exit 1
}
