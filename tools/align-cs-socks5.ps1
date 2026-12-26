# C# <-> Rust alignment check for SOCKS5 protocol parsing/building
# (linker.libs\socks5\Socks5Parser.cs + Socks5Enum.cs).
# C# side: tools/cs-socks5-vectors; Rust side: crates/rlinker-core (module socks5).
# Outputs must match line by line.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Socks5($lines) {
    $out = @()
    foreach ($l in $lines) {
        $s = "$l"
        if ($s -match '^socks5\.') { $out += $s }
    }
    return $out
}

Push-Location $root
$csLines = @(Filter-Socks5 (& dotnet run --project (Join-Path $root 'tools\cs-socks5-vectors\CsSocks5Vectors.csproj') -v q 2>&1))
$csExit = $LASTEXITCODE
$rustLines = @(Filter-Socks5 (& cargo run -q -p rlinker-core --example socks5_vectors 2>&1))
$rustExit = $LASTEXITCODE
Pop-Location

$csLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-socks5-cs.txt')
$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-socks5-rust.txt')

Write-Output ("csharp: exit=$csExit lines=" + $csLines.Count)
Write-Output ("rust  : exit=$rustExit lines=" + $rustLines.Count)

$ok = $true
if ($csExit -ne 0 -or $rustExit -ne 0) { $ok = $false }
if ($csLines.Count -lt 32 -or $rustLines.Count -lt 32) { $ok = $false }

if ($csLines.Count -gt 0 -and $rustLines.Count -gt 0) {
    $diff = @(Compare-Object $csLines $rustLines -SyncWindow 0)
    if ($diff.Count -gt 0) {
        $ok = $false
        Write-Output ("DIFF count=" + $diff.Count)
        $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
    } elseif ($ok) {
        Write-Output ("SOCKS5 VECTORS IDENTICAL (" + $csLines.Count + " lines)")
    }
} else {
    $ok = $false
    Write-Output 'NO VECTORS (one side produced 0 lines)'
}

if ($ok) {
    Write-Output 'CS-SOCKS5-ALIGN-OK'
    exit 0
} else {
    Write-Output 'CS-SOCKS5-ALIGN-FAIL'
    exit 1
}
