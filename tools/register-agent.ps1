# 把 Pek.RLinker（rlinker-agent / rlinker-signal）注册到星尘（Pek.RAgent / C# StarAgent）托管。
#
# 复制自 HaiLinXCom\tools\register-agent.ps1，改动仅两处：
#   1) 程序名换成 rlinker-agent.exe / rlinker-signal.exe（本项目有两个可托管二进制 → 加 -Which）；
#   2) 找程序的候选目录加上 dist\win-x64 与 target\fast（本项目打包/构建位置）。
#
# 参考实现：Pek.RDbProxy\scripts\install.ps1（-RegisterAgent 段）、Pek.RPanlServer\install.sh。
# 注册/注销/定位配置全部由程序自己调 dhrust::staragent 完成，本脚本只负责「找程序 + 找星尘 + 调用」。
#
# 用法（必须以 .\ 方式执行）：
#   .\register-agent.ps1                              # 默认注册 rlinker-agent（自动找程序与星尘配置）
#   .\register-agent.ps1 -Which signal                # 注册 rlinker-signal（服务端）
#   .\register-agent.ps1 -Exe .\rlinker-agent.exe  # 指定程序
#   .\register-agent.ps1 -ConfigPath C:\StarAgent\Config\StarAgent.config
#   .\register-agent.ps1 -AgentName RLinkerAgent2    # 同机多实例
#   .\register-agent.ps1 -Unregister              # 从星尘注销
#   .\register-agent.ps1 -WhatIf                  # 只打印将要执行的动作
#
# 注册后：星尘以 Shadow 模式（Mode=11）托管 → 升级 = 直接覆盖实际目录里的程序文件，自动重启，无需停服。

[CmdletBinding()]
param(
    [string]$Exe = "",
    [ValidateSet('agent', 'signal')]
    [string]$Which = 'agent',
    [string]$ConfigPath = "",
    [string]$AgentName = "",
    [switch]$Unregister,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'

$exeName = if ($Which -eq 'signal') { 'rlinker-signal.exe' } else { 'rlinker-agent.exe' }

function Fail([string]$message) {
    Write-Host "  [失败] $message" -ForegroundColor Red
    exit 1
}

# 1) 找程序：显式 -Exe > 脚本目录 > dist\win-x64 > 仓库根 > target\release > target\fast > target\debug
function Find-Exe([string]$explicit) {
    if ($explicit) {
        if (-not (Test-Path $explicit)) { Fail "指定的程序不存在：$explicit" }
        return (Resolve-Path $explicit).Path
    }
    $root = Split-Path -Parent $PSScriptRoot
    $candidates = @(
        (Join-Path $PSScriptRoot $exeName),
        (Join-Path $root "dist\win-x64\$exeName"),
        (Join-Path $root $exeName),
        (Join-Path $root "target\release\$exeName"),
        (Join-Path $root "target\fast\$exeName"),
        (Join-Path $root "target\debug\$exeName")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return (Resolve-Path $candidate).Path }
    }
    Fail "未找到 $exeName（先用 -Exe 指定；或 cargo build --profile fast --bins / .\tools\pack.ps1 生成）"
}

# 2) 找星尘配置：与 dhrust::staragent::locate_config 同序（环境变量 → Rust 版目录 → C# 版目录）
function Find-AgentConfig([string]$explicit) {
    if ($explicit) {
        if (-not (Test-Path $explicit)) { Fail "指定的星尘配置不存在：$explicit" }
        return (Resolve-Path $explicit).Path
    }
    if ($env:STARAGENT_CONFIG -and (Test-Path $env:STARAGENT_CONFIG)) {
        return (Resolve-Path $env:STARAGENT_CONFIG).Path
    }
    foreach ($dir in @('C:\StarAgent', 'C:\StarAgentRust')) {
        foreach ($name in @('StarAgent.config', 'Agent.config')) {
            $path = Join-Path $dir "Config\$name"
            if (Test-Path $path) { return (Resolve-Path $path).Path }
        }
    }
    return ""
}

$exePath = Find-Exe $Exe
$configFile = Find-AgentConfig $ConfigPath

Write-Host "== Pek.RLinker 注册到星尘 =="
Write-Host "  程序：$exePath"

# 影子目录里注册会把工作目录记成 shadow/（配置、日志、数据库都会跑偏）
if ($exePath -match '\\shadow\\') {
    Fail "当前程序位于影子目录（$exePath）。请在**实际目录**里执行：<实际目录>\$exeName -RegisterAgent"
}

if (-not $configFile) {
    Fail @"
未找到星尘配置（StarAgent.config）。
  1) 先安装 Pek.RAgent（星尘），或
  2) 设置环境变量 STARAGENT_CONFIG 指向配置文件，或
  3) 用 -ConfigPath 指定：.\register-agent.ps1 -ConfigPath C:\StarAgent\Config\StarAgent.config
"@
}
Write-Host "  星尘：$configFile"

# 3) 组装参数并调用（注册/注销都由程序内的 dhrust::staragent 完成）
$arguments = @()
if ($Unregister) {
    $arguments += '-UnregisterAgent'
} else {
    $arguments += '-RegisterAgent'
}
$arguments += $configFile
if ($AgentName) {
    $arguments += @('-AgentName', $AgentName)
}

Write-Host "  动作：$($arguments -join ' ')"
if ($WhatIf) {
    Write-Host "  （-WhatIf：未执行）"
    exit 0
}

& $exePath @arguments
$code = $LASTEXITCODE
if ($code -ne 0) {
    Fail "程序返回退出码 $code"
}

Write-Host ""
if ($Unregister) {
    Write-Host "已注销。如需恢复：.\register-agent.ps1"
} else {
    Write-Host "已完成。后续升级：把新程序覆盖到实际目录 $([System.IO.Path]::GetDirectoryName($exePath)) ，"
    Write-Host "星尘检测到文件变动会自动重建影子副本并重启（无需停服）。"
    Write-Host "面板查看：星尘（Pek.RAgent）面板 → 子服务。"
}
