param(
    [string]$Profile = 'fast',
    [switch]$SkipLinux,
    # 默认每次打包自动升 patch 版本（0.1.0 → 0.1.1）；不想升就传 -NoBump
    [switch]$NoBump,
    # Windows 客户端的 wintun.dll 路径（空 = 自动找 tools\wintun\wintun.dll / C# 目录）
    [string]$WintunDll = ''
)
# Pek.RLinker 打包：构建 + 组装 dist\win-x64 / dist\linux-x64 + 打 zip + 反向自检
# 用法：.\tools\pack.ps1            （Windows fast + Linux 交叉）
#       .\tools\pack.ps1 -SkipLinux （只打 Windows）
#       .\tools\pack.ps1 -NoBump    （不自动升版本号）
# 约束（配置文件不进发布包）：包里不得出现 rlinker-agent.config.json / Config\keys / *.db
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

# 版本号：默认每次打包自动升 patch（写回根 Cargo.toml 的 `[workspace.package] version` 与 src-tauri\Cargo.toml，
# 这样 exe 里的 `CARGO_PKG_VERSION`（/api/status 的 app_version）、面板显示与 zip 名三者一致）。
# 协议版本 `APP_VERSION`（v2.0.22，对齐 C#）不变。
$verLine = Select-String -Path 'Cargo.toml' -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
$ver = if ($verLine) { $verLine.Matches[0].Groups[1].Value } else { '0.0.0' }
if (-not $NoBump) {
    $parts = $ver.Split('.')
    if ($parts.Length -ge 3) {
        $newVer = "$($parts[0]).$($parts[1]).$([int]$parts[2] + 1)"
        $pat = '(?m)^version\s*=\s*"' + [regex]::Escape($ver) + '"'
        foreach ($f in @('Cargo.toml', 'src-tauri\Cargo.toml')) {
            $fp = Join-Path $root $f
            if (-not (Test-Path $fp)) { continue }
            $t = [IO.File]::ReadAllText($fp)
            $t2 = [regex]::Replace($t, $pat, ('version = "' + $newVer + '"'), 1)
            if ($t2 -ne $t) {
                [IO.File]::WriteAllText($fp, $t2, (New-Object System.Text.UTF8Encoding($false)))
                Write-Output "PACK bump $f : $ver -> $newVer"
            }
        }
        $ver = $newVer
    }
}
Write-Output ("PACK version=$ver profile=$Profile")

# 1) Windows 构建
cargo build --workspace --profile $Profile --bins 2>&1 | Select-Object -Last 2 | Out-String
if ($LASTEXITCODE -ne 0) { Write-Output 'BUILD-WIN-FAIL'; exit 1 }

# 清空/重建 dist 子目录：目录本身被占用（如某个终端的当前目录在里面，Windows 会锁目录）时只清内容，不报死
function Reset-Stage([string]$Dir) {
    Remove-Item $Dir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $Dir) {
        Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $Dir) {
        $left = @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue)
        if ($left.Count -gt 0) {
            Write-Output ('STAGE-LOCKED: ' + $Dir + ' 仍有 ' + $left.Count + ' 项删不掉（先停运行中的 rlinker-* / 关闭占用该目录的终端再打包）')
            exit 1
        }
    } else {
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    }
}

$winSrc = Join-Path $root ("target\" + $Profile)
# Windows 客户端虚拟网卡驱动 wintun.dll（**服务端不需要**，只有 Windows 客户端建 TUN 时用）。
# 来源：Wintun 0.14.1 x64（WireGuard LLC，GPL-2.0），与 C# 版 `src\linker\wintun-win-x64.dll` 同一文件
# （SHA-256 E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE）。
# 查找顺序：-WintunDll > tools\wintun\wintun.dll > C# 目录（本机）
$wintunSrc = $WintunDll
if (-not $wintunSrc -or -not (Test-Path $wintunSrc)) { $wintunSrc = Join-Path $root 'tools\wintun\wintun.dll' }
if (-not (Test-Path $wintunSrc)) { $wintunSrc = 'E:\GitHub\linker\src\linker\wintun-win-x64.dll' }
if (Test-Path $wintunSrc) { Write-Output ('WINTUN ' + $wintunSrc) } else { $wintunSrc = ''; Write-Output 'WINTUN-MISSING: 找不到 wintun.dll → 客户端包不带它（虚拟网卡不可用）；可用 -WintunDll 指定路径' }
$winStage = Join-Path $root 'dist\win-x64'
Reset-Stage $winStage
foreach ($f in @('rlinker-signal.exe', 'rlinker-agent.exe')) {
    $p = Join-Path $winSrc $f
    if (-not (Test-Path $p)) { Write-Output ("MISSING " + $p); exit 1 }
    Copy-Item $p $winStage -Force
}
# 全量包也带 wintun.dll（里面有 agent，客户端要用虚拟网卡）
if ($wintunSrc) { Copy-Item $wintunSrc (Join-Path $winStage 'wintun.dll') -Force }
Copy-Item (Join-Path $root 'docs\部署文档.md') (Join-Path $winStage '部署文档.md') -Force
# 双击启停脚本（照 DH.IOT deploy\single 范式）：包根 .bat + tools\rlinker.ps1
foreach ($b in @('启动.bat', '启动服务端.bat', '启动客户端.bat', '停止.bat', '状态.bat', '重启.bat')) {
    $src = Join-Path $root $b
    if (-not (Test-Path $src)) { Write-Output ("MISSING " + $src); exit 1 }
    Copy-Item $src $winStage -Force
}
$winTools = Join-Path $winStage 'tools'
New-Item -ItemType Directory -Force -Path $winTools | Out-Null
Copy-Item (Join-Path $root 'tools\rlinker.ps1') $winTools -Force
Write-Output 'WIN-STAGE-OK'

# 1b) 纯 Server 包（只含 rlinker-signal.exe + 启停脚本）
$srvStage = Join-Path $root 'dist\win-x64-server'
Reset-Stage $srvStage
Copy-Item (Join-Path $winSrc 'rlinker-signal.exe') $srvStage -Force
Copy-Item (Join-Path $root 'docs\部署文档.md') (Join-Path $srvStage '部署文档.md') -Force
foreach ($b in @('启动.bat', '启动服务端.bat', '停止.bat', '状态.bat', '重启.bat')) {
    Copy-Item (Join-Path $root $b) $srvStage -Force
}
$srvTools = Join-Path $srvStage 'tools'
New-Item -ItemType Directory -Force -Path $srvTools | Out-Null
Copy-Item (Join-Path $root 'tools\rlinker.ps1') $srvTools -Force
Write-Output 'SERVER-STAGE-OK'

# 1c) 纯 Client 包（只含 rlinker-agent.exe + 启停脚本）
$cliStage = Join-Path $root 'dist\win-x64-client'
Reset-Stage $cliStage
Copy-Item (Join-Path $winSrc 'rlinker-agent.exe') $cliStage -Force
# Windows 客户端包自带 wintun.dll（否则虚拟网卡「加载 wintun.dll 失败」）
if ($wintunSrc) { Copy-Item $wintunSrc (Join-Path $cliStage 'wintun.dll') -Force }
Copy-Item (Join-Path $root 'docs\部署文档.md') (Join-Path $cliStage '部署文档.md') -Force
foreach ($b in @('启动.bat', '启动客户端.bat', '停止.bat', '状态.bat', '重启.bat')) {
    Copy-Item (Join-Path $root $b) $cliStage -Force
}
$cliTools = Join-Path $cliStage 'tools'
New-Item -ItemType Directory -Force -Path $cliTools | Out-Null
Copy-Item (Join-Path $root 'tools\rlinker.ps1') $cliTools -Force
Write-Output 'CLIENT-STAGE-OK'

# 2) Linux 交叉构建（zig cc；见 docs\部署文档.md §6）
if (-not $SkipLinux) {
    # zig 包装脚本自愈：artifacts/ 不入库（会被清空），缺了就按 zig 位置现生成。
    # cc-rs 传 `--target=x86_64-unknown-linux-gnu`，zig cc 只认 `x86_64-linux-gnu` → 过滤后转发。
    $zigExe = $null
    $zc = Get-Command zig -ErrorAction SilentlyContinue
    if ($zc) { $zigExe = $zc.Source }
    if (-not $zigExe -and $env:ZIG_EXE -and (Test-Path $env:ZIG_EXE)) { $zigExe = $env:ZIG_EXE }
    if (-not $zigExe) {
        Write-Output 'LINUX-CROSS-NO-ZIG: 找不到 zig（PATH 里没有 zig，也没设 ZIG_EXE）→ 无法交叉构建 Linux；可加 -SkipLinux 只打 Windows'
        exit 1
    }
    $wrapPy = Join-Path $art 'zigcc_wrap.py'
    [IO.File]::WriteAllText($wrapPy, @'
import os, subprocess, sys
zig = os.environ.get("ZIG_EXE", "zig")
mode = sys.argv[1]  # cc | ar
args = []
i = 2
while i < len(sys.argv):
    a = sys.argv[i]
    if a.startswith("--target="):
        i += 1
        continue
    if a == "--target":
        i += 2
        continue
    args.append(a)
    i += 1
if mode == "ar":
    cmd = [zig, "ar"] + args
else:
    cmd = [zig, "cc", "-target", "x86_64-linux-gnu"] + args
sys.exit(subprocess.call(cmd))
'@, (New-Object System.Text.UTF8Encoding($false)))
    $pyExe = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $pyExe) { Write-Output 'LINUX-CROSS-NO-PYTHON: 交叉构建的 zig 包装需要 python（PATH 里找不到 python）'; exit 1 }
    $env:ZIG_EXE = $zigExe
    $ccCmd = Join-Path $art 'zigcc-x64.cmd'
    $arCmd = Join-Path $art 'zigar-x64.cmd'
    [IO.File]::WriteAllText($ccCmd, "@echo off`r`n`"$pyExe`" `"$wrapPy`" cc %*`r`n", (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($arCmd, "@echo off`r`n`"$pyExe`" `"$wrapPy`" ar %*`r`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Output ("PACK zig=" + $zigExe)
    $env:CC_x86_64_unknown_linux_gnu = $ccCmd
    $env:AR_x86_64_unknown_linux_gnu = $arCmd
    $env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER = $ccCmd
    cargo build --target x86_64-unknown-linux-gnu --profile $Profile --bins 2>&1 | Select-Object -Last 12 | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Output 'BUILD-LINUX-FAIL'; exit 1 }

    $linSrc = Join-Path $root ("target\x86_64-unknown-linux-gnu\" + $Profile)
    $linStage = Join-Path $root 'dist\linux-x64'
    Remove-Item $linStage -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $linStage | Out-Null
    foreach ($f in @('rlinker-signal', 'rlinker-agent')) {
        $p = Join-Path $linSrc $f
        if (-not (Test-Path $p)) { Write-Output ("MISSING " + $p); exit 1 }
        Copy-Item $p $linStage -Force
    }
    Copy-Item (Join-Path $root 'docs\部署文档.md') (Join-Path $linStage '部署文档.md') -Force
    Write-Output 'LINUX-STAGE-OK'
}

# 3) 反向自检：运行期自生成的文件不得进包（配置文件不进发布包 铁律）
$bad = @()
Get-ChildItem (Join-Path $root 'dist') -Recurse -File | ForEach-Object {
    $n = $_.Name
    if ($n -like '*.config.json' -or $n -like '*.db' -or $n -like '*.db-*' -or $n -eq 'panel.pem' -or $n -eq 'panel.key' -or $n -eq 'panel-sessions.json') {
        $bad += $_.FullName
    }
    if ($_.FullName -match '\\Config\\keys\\|\\Config\\panel-sessions') { $bad += $_.FullName }
}
if ($bad.Count -gt 0) {
    Write-Output ("PACK-CONTAMINATED: " + ($bad -join '; '))
    exit 1
}
Write-Output 'PACK-CLEAN-OK'

# 3b) wintun.dll 自检：带 agent 的 Windows 包必须有；服务端包必须没有（rlinker-signal 不建虚拟网卡）
if ($wintunSrc) {
    foreach ($d in @($winStage, $cliStage)) {
        if (-not (Test-Path (Join-Path $d 'wintun.dll'))) { Write-Output ('PACK-WINTUN-MISSING: ' + $d); exit 1 }
    }
    if (Test-Path (Join-Path $srvStage 'wintun.dll')) { Write-Output 'PACK-WINTUN-ON-SERVER: 服务端包不该带 wintun.dll'; exit 1 }
    Write-Output 'PACK-WINTUN-OK'
}

# 4) 打 zip
$outFiles = @()
$zipWin = Join-Path $root ("dist\rlinker-" + $ver + "-win-x64.zip")
Remove-Item $zipWin -Force -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $winStage '*') -DestinationPath $zipWin -Force
$outFiles += $zipWin

$zipSrv = Join-Path $root ("dist\rlinker-" + $ver + "-win-x64-server.zip")
Remove-Item $zipSrv -Force -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $srvStage '*') -DestinationPath $zipSrv -Force
$outFiles += $zipSrv

$zipCli = Join-Path $root ("dist\rlinker-" + $ver + "-win-x64-client.zip")
Remove-Item $zipCli -Force -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $cliStage '*') -DestinationPath $zipCli -Force
$outFiles += $zipCli

if (-not $SkipLinux) {
    $zipLin = Join-Path $root ("dist\rlinker-" + $ver + "-linux-x64.zip")
    Remove-Item $zipLin -Force -ErrorAction SilentlyContinue
    Compress-Archive -Path (Join-Path $root 'dist\linux-x64\*') -DestinationPath $zipLin -Force
    $outFiles += $zipLin
}

foreach ($z in $outFiles) {
    $zi = Get-Item $z
    Write-Output ("ZIP " + $zi.Name + " " + [int]($zi.Length / 1024) + "KB")
}
Write-Output 'PACK-OK'
