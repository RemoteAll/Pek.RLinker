# C# <-> Rust alignment check for linker.messenger MemoryPack payloads (tunnel signaling bodies).
# C# side compiles real MemoryPack 1.21.3 + linker.messenger.serializer.memorypack\TunnelSerializer.cs
# + IPEndPointFormatter.cs + IPAddressFormatter.cs (tools/cs-payload-vectors); Rust side is crates/rlinker-core
# (modules memorypack + tunnel_signal). Outputs must match line by line.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Filter-Payload($lines) {
    $out = @()
    foreach ($l in $lines) {
        $s = "$l"
        if ($s -match '^payload\.') { $out += $s }
    }
    return $out
}

Push-Location $root
$csLines = @(Filter-Payload (& dotnet run --project (Join-Path $root 'tools\cs-payload-vectors\CsPayloadVectors.csproj') -v q 2>&1))
$csExit = $LASTEXITCODE
$rustLines = @(Filter-Payload (& cargo run -q -p rlinker-core --example payload_vectors 2>&1))
$rustExit = $LASTEXITCODE
Pop-Location

$csLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-payload-cs.txt')
$rustLines | Out-File -Encoding ascii (Join-Path $art 'align-cs-payload-rust.txt')

Write-Output ("csharp: exit=$csExit lines=" + $csLines.Count)
Write-Output ("rust  : exit=$rustExit lines=" + $rustLines.Count)

$ok = $true
if ($csExit -ne 0 -or $rustExit -ne 0) { $ok = $false }
if ($csLines.Count -lt 57 -or $rustLines.Count -lt 57) { $ok = $false }

if ($csLines.Count -gt 0 -and $rustLines.Count -gt 0) {
    $diff = @(Compare-Object $csLines $rustLines -SyncWindow 0)
    if ($diff.Count -gt 0) {
        $ok = $false
        Write-Output ("DIFF count=" + $diff.Count)
        $diff | Select-Object -First 8 | ForEach-Object { Write-Output ("  " + $_.SideIndicator + " " + $_.InputObject) }
    } elseif ($ok) {
        Write-Output ("PAYLOAD VECTORS IDENTICAL (" + $csLines.Count + " lines)")
    }
} else {
    $ok = $false
    Write-Output 'NO VECTORS (one side produced 0 lines)'
}

if ($ok) {
    Write-Output 'CS-PAYLOAD-ALIGN-OK'
    exit 0
} else {
    Write-Output 'CS-PAYLOAD-ALIGN-FAIL'
    exit 1
}
