# C# <-> Rust alignment check for linker.messenger signaling frames (MessageRequestWrap / MessageResponseWrap).
# C# side compiles G:\GitHub\linker\src\linker.messenger\MessengerWrap.cs + linker.libs\extends\NumberExtends.cs
# (tools/cs-signal-vectors); Rust side is crates/rlinker-core (module messenger).
# Outputs must match line by line.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Signal($lines) {
    $out = @()
    foreach ($l in $lines) {
        $s = "$l"
        if ($s -match '^signal\.') { $out += $s }
    }
    return $out
}

Push-Location $root
$csLines = @(Filter-Signal (& dotnet run --project (Join-Path $root 'tools\cs-signal-vectors\CsSignalVectors.csproj') -v q 2>&1))
$csExit = $LASTEXITCODE
$rustLines = @(Filter-Signal (& cargo run -q -p rlinker-core --example signal_vectors 2>&1))
$rustExit = $LASTEXITCODE
Pop-Location

$csLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-signal-cs.txt')
$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-signal-rust.txt')

Write-Output ("csharp: exit=$csExit lines=" + $csLines.Count)
Write-Output ("rust  : exit=$rustExit lines=" + $rustLines.Count)

$ok = $true
if ($csExit -ne 0 -or $rustExit -ne 0) { $ok = $false }
if ($csLines.Count -lt 18 -or $rustLines.Count -lt 18) { $ok = $false }

if ($csLines.Count -gt 0 -and $rustLines.Count -gt 0) {
    $diff = @(Compare-Object $csLines $rustLines -SyncWindow 0)
    if ($diff.Count -gt 0) {
        $ok = $false
        Write-Output ("DIFF count=" + $diff.Count)
        $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
    } elseif ($ok) {
        Write-Output ("SIGNAL VECTORS IDENTICAL (" + $csLines.Count + " lines)")
    }
} else {
    $ok = $false
    Write-Output 'NO VECTORS (one side produced 0 lines)'
}

if ($ok) {
    Write-Output 'CS-SIGNAL-ALIGN-OK'
    exit 0
} else {
    Write-Output 'CS-SIGNAL-ALIGN-FAIL'
    exit 1
}
