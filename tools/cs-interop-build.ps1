# C# 侧（G:\GitHub\linker）构建脚本 —— 用于 Rust <-> C# 互通验证。
# 为什么要复制到临时目录：上游仓库 `global.json` 把 SDK 钉在 8.0.422（rollForward=patch），
# 本机只有 10.0.x / 11.x SDK，直接在原仓库 `dotnet build` 会因找不到 SDK 失败；
# 复制一份并**删掉 global.json** 后可用本机 SDK 构建（net8.0 目标框架运行时本机已有 8.0.34）。
$ErrorActionPreference = 'Stop'
$src = 'G:\GitHub\linker'
$dst = 'G:\Temp\linker-cs'
New-Item -ItemType Directory -Force -Path $dst | Out-Null
robocopy "$src\src" "$dst\src" /E /XD .git bin obj /NFL /NDL /NJH /NP /R:0 | Out-Null
Copy-Item "$src\linker.sln" $dst -ErrorAction SilentlyContinue
Copy-Item "$src\version.txt" $dst -ErrorAction SilentlyContinue
Remove-Item "$dst\global.json" -ErrorAction SilentlyContinue
Push-Location $dst
try {
    & dotnet build 'src\linker\linker.csproj' -c Debug 2>&1 | Select-Object -Last 6
    Write-Output ("CS-BUILD-EXIT=" + $LASTEXITCODE)
} finally {
    Pop-Location
}
$exe = Join-Path $dst 'src\linker\bin\Debug\net8.0\linker.exe'
if (Test-Path $exe) { Write-Output ("C# linker: " + $exe) } else { Write-Output 'C# linker.exe NOT FOUND' }
