# 手机端（Android aarch64）构建 `librlinker_mobile.so`（第 202 步）
#
# 用法：
#   .\tools\build-android.ps1                       # debug（快）
#   .\tools\build-android.ps1 -Release              # release（fast 档）
#   .\tools\build-android.ps1 -NdkDir D:\Android\Sdk\ndk\28.2.13676358 -Api 21
#
# 需要：rustup target `aarch64-linux-android`（首次 `rustup target add aarch64-linux-android`）+ Android NDK（clang）。
# 产物：target\aarch64-linux-android\{debug,fast}\librlinker_mobile.so
# 说明：本脚本只编 Rust 库；Kotlin `VpnService` / Flutter 壳由 Android 工程引用这个 .so（见 docs\部署文档.md §6）。
param(
    [switch]$Release,
    [string]$NdkDir = '',
    [int]$Api = 21,
    [string]$Target = 'aarch64-linux-android'
)
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $NdkDir) {
    foreach ($c in @($env:ANDROID_NDK_HOME, $env:ANDROID_NDK_ROOT, 'D:\Android\Sdk\ndk\28.2.13676358')) {
        if ($c -and (Test-Path $c)) { $NdkDir = $c; break }
    }
    if (-not $NdkDir) {
        $sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif (Test-Path 'D:\Android\Sdk') { 'D:\Android\Sdk' } else { '' }
        if ($sdk -and (Test-Path (Join-Path $sdk 'ndk'))) {
            $NdkDir = (Get-ChildItem (Join-Path $sdk 'ndk') -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
        }
    }
}
if (-not $NdkDir -or -not (Test-Path $NdkDir)) {
    Write-Output 'ANDROID-NDK-MISSING: 找不到 Android NDK（设 ANDROID_NDK_HOME 或传 -NdkDir）'
    exit 1
}
$bin = Join-Path $NdkDir 'toolchains\llvm\prebuilt\windows-x86_64\bin'
if (-not (Test-Path $bin)) {
    Write-Output "ANDROID-NDK-BIN-MISSING: $bin"
    exit 1
}
$envKey = $Target.Replace('-', '_')
$cc = Join-Path $bin ("aarch64-linux-android$Api-clang.cmd")
$ar = Join-Path $bin 'llvm-ar.exe'
if (-not (Test-Path $cc)) {
    Write-Output "ANDROID-CLANG-MISSING: $cc"
    exit 1
}
Set-Item -Path "Env:CC_$envKey" -Value $cc
Set-Item -Path "Env:AR_$envKey" -Value $ar
Set-Item -Path "Env:CARGO_TARGET_$($envKey.ToUpper())_LINKER" -Value $cc
Write-Output "ANDROID-NDK=$NdkDir API=$Api CC=$cc"

$profileArgs = if ($Release) { @('--profile', 'fast') } else { @() }
$outDir = if ($Release) { 'fast' } else { 'debug' }
cargo build --target $Target -p rlinker-mobile --lib @profileArgs 2>&1 | Select-Object -Last 6 | Out-String
if ($LASTEXITCODE -ne 0) {
    Write-Output 'BUILD-ANDROID-FAIL'
    exit 1
}
$so = Join-Path $root ("target\$Target\$outDir\librlinker_mobile.so")
if (-not (Test-Path $so)) {
    Write-Output "SO-MISSING: $so"
    exit 1
}
Write-Output ("ANDROID-BUILD-OK " + $so + " (" + (Get-Item $so).Length + " bytes)")
