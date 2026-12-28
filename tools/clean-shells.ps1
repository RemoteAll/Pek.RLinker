# 清理 VS Code 里累积的空闲 powershell 终端（Copilot 工具调用「一次一个新终端」留下的）
#
# 背景（2026-12-28 实测）：12-27 那一轮 400+ 次工具调用累积了 **612 个常驻 powershell**（4.5GB）
# + 633 个 OpenConsole（1.1GB），32GB 机器只剩 3.9GB → 内存压缩 1.6GB → OOM / 重启。
# 本脚本只杀「父进程是 Code.exe（pty host utility）」且「启动早于 N 小时」的 powershell，以及它们的 OpenConsole 子进程；
# 不带 -Force 时只列清单不动手。
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\clean-shells.ps1              # 干跑，看能清多少
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\clean-shells.ps1 -Force       # 真杀（默认 6 小时前）
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\clean-shells.ps1 -Force -OlderThanHours 2
param(
    [switch]$Force,
    [int]$OlderThanHours = 6
)

$ErrorActionPreference = 'Continue'

$os = Get-CimInstance Win32_OperatingSystem
"内存：可用 {0:N1} GB / 总 {1:N1} GB；压缩内存 {2} MB" -f `
    ($os.FreePhysicalMemory / 1MB), ($os.TotalVisibleMemorySize / 1MB), `
    [int]((Get-Process 'Memory Compression' -ErrorAction SilentlyContinue).WS / 1MB)
"powershell={0}  OpenConsole={1}  Code={2}" -f `
    (Get-Process powershell -ErrorAction SilentlyContinue).Count,
    (Get-Process OpenConsole -ErrorAction SilentlyContinue).Count,
    (Get-Process Code -ErrorAction SilentlyContinue).Count

# VS Code 的 pty host（终端由它 fork）：`Code.exe --type=utility ... node.mojom.NodeService`
$ptyHosts = @{}
Get-CimInstance Win32_Process -Filter "Name='Code.exe'" |
    Where-Object { $_.CommandLine -match '--type=utility' -and $_.CommandLine -match 'NodeService' } |
    ForEach-Object { $ptyHosts[[int]$_.ProcessId] = $true }

$cutoff = (Get-Date).AddHours(-$OlderThanHours)
$all = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'"
$targets = @()
foreach ($p in $all) {
    if (-not $ptyHosts.ContainsKey([int]$p.ParentProcessId)) { continue }
    if ($p.CreationDate -ge $cutoff) { continue }
    $targets += $p
}
"候选（VS Code 终端、早于 $OlderThanHours 小时）：$($targets.Count)"

$ws = 0
foreach ($t in $targets) {
    $gp = Get-Process -Id $t.ProcessId -ErrorAction SilentlyContinue
    if ($gp) { $ws += [int]$gp.WS }
}
"合计工作集 ≈ {0} MB" -f [int]($ws / 1MB)

# 连带子进程（OpenConsole / conhost）
$childCount = 0
foreach ($t in $targets) {
    $childCount += @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($t.ProcessId)").Count
}
"连带子进程：$childCount"

if (-not $Force) {
    "（干跑）加 -Force 才会真清理；只杀上面这些空闲终端，不动今天的 shell"
    return 0
}

$killed = 0
foreach ($t in $targets) {
    # 先收子进程，再收壳
    Get-CimInstance Win32_Process -Filter "ParentProcessId=$($t.ProcessId)" | ForEach-Object {
        try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop } catch { }
    }
    try { Stop-Process -Id $t.ProcessId -Force -ErrorAction Stop; $killed++ } catch { }
}
"已清理 $killed 个"

$os2 = Get-CimInstance Win32_OperatingSystem
"清理后：可用 {0:N1} GB；powershell={1} OpenConsole={2}" -f `
    ($os2.FreePhysicalMemory / 1MB), `
    (Get-Process powershell -ErrorAction SilentlyContinue).Count, `
    (Get-Process OpenConsole -ErrorAction SilentlyContinue).Count
return 0
