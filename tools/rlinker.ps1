<#
.SYNOPSIS
    Pek.RLinker 启停器（rlinker-signal 服务端 + rlinker-agent 客户端 / 内嵌 Web 面板）。

.DESCRIPTION
    照生态写法（DH.IOT deploy\single\tools\single.ps1）：包内 启动.bat / 停止.bat / 状态.bat / 重启.bat
    双击等价于 tools\rlinker.ps1 start|stop|status|restart。

    首次启动自动生成 `rlinker-agent.config.json`（默认端口 61802 控制 / 61803 信标 / 61804 面板 +
    随机面板口令，打印到控制台；HTTPS 默认开，自签证书首次启动自动生成）。

    用法（包根目录 / 仓库根目录都一样）：
        powershell -NoProfile -ExecutionPolicy Bypass -File tools\rlinker.ps1 start
        powershell -NoProfile -ExecutionPolicy Bypass -File tools\rlinker.ps1 stop
        powershell -NoProfile -ExecutionPolicy Bypass -File tools\rlinker.ps1 restart
        powershell -NoProfile -ExecutionPolicy Bypass -File tools\rlinker.ps1 status

    可选参数（仅 start/restart 生效；给了就写回配置文件）：
        -MachineId <id>     机 ID（默认 本机计算机名）
        -Server <ip>        信令服务器地址（纯客户端包默认线上 120.79.187.148；整包/本机自带服务端默认 127.0.0.1）
        -ControlPort <p> / -BeaconPort <p> / -WebPort <p>
        -WebUser <u> / -WebPassword <p>
        -NoTls              关闭面板 HTTPS（只跑明文 HTTP）
        -NoSignal / -NoAgent 只起其中一个
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('start', 'stop', 'restart', 'status')]
    [string]$Action = 'start',
    [string]$MachineId = '',
    [string]$Server = '',
    [int]$ControlPort = 0,
    [int]$BeaconPort = 0,
    [int]$WebPort = 0,
    [string]$Group = '',
    [string]$GroupPassword = '',
    [string]$WebUser = '',
    [string]$WebPassword = '',
    [switch]$NoTls,
    [switch]$NoSignal,
    [switch]$NoAgent,
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'

$ScriptDir = $PSScriptRoot
$PackageRoot = Split-Path -Parent $ScriptDir

function Write-Step([string]$Text) { Write-Host "[*] $Text" -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "[+] $Text" -ForegroundColor Green }
function Write-Warn([string]$Text) { Write-Host "[!] $Text" -ForegroundColor Yellow }
function Write-Err([string]$Text) { Write-Host "[x] $Text" -ForegroundColor Red }

# ———————————————————————— 找程序目录 ————————————————————————
# 顺序：包根（exe 与 启动.bat 同目录）→ target\debug → target\fast → dist\win-x64
function Find-BinDir {
    $cands = @(
        $PackageRoot,
        (Join-Path $PackageRoot 'target\debug'),
        (Join-Path $PackageRoot 'target\fast'),
        (Join-Path $PackageRoot 'dist\win-x64')
    )
    foreach ($d in $cands) {
        if ((Test-Path (Join-Path $d 'rlinker-signal.exe')) -or (Test-Path (Join-Path $d 'rlinker-agent.exe'))) {
            return (Resolve-Path $d).Path
        }
    }
    return ''
}

$BinDir = Find-BinDir
if (-not $BinDir) {
    Write-Err '未找到 rlinker-signal.exe / rlinker-agent.exe（包不完整；或在仓库里先 cargo build --bins / tools\pack.ps1）'
    exit 1
}
$RunDir = Join-Path $BinDir 'run'
$LogDir = Join-Path $BinDir 'Log'
$PidFile = Join-Path $RunDir 'pids.json'
$ConfigFile = Join-Path $BinDir 'rlinker-agent.config.json'

# ———————————————————————— 小工具 ————————————————————————
function Write-Utf8NoBom([string]$Path, [string]$Text) {
    # 注意：PS 5.1 的 Set-Content -Encoding UTF8 会写 BOM，而 serde_json 不接受 BOM
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function New-RandomPassword {
    $b = New-Object byte[] 8
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    return (($b | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Test-Port([int]$Port, [int]$TimeoutMs = 500) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        try {
            $c = New-Object System.Net.Sockets.TcpClient
            $ar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
            $ok = $ar.AsyncWaitHandle.WaitOne(200)
            if ($ok -and $c.Connected) { $c.Close(); return $true }
            $c.Close()
        } catch { }
        Start-Sleep -Milliseconds 120
    }
    return $false
}

function Wait-Port([int]$Port, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Port $Port 300) { return $true }
    }
    return $false
}

function Get-PortOwner([int]$Port) {
    try {
        $c = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop | Select-Object -First 1
        if ($c) {
            $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
            if ($p) { return ("{0}（PID {1}）" -f $p.ProcessName, $p.Id) }
            return ("PID {0}" -f $c.OwningProcess)
        }
    } catch { }
    return '未知'
}

function Test-ProcessAlive([int]$ProcessId) {
    if ($ProcessId -le 0) { return $false }
    try { return [bool](Get-Process -Id $ProcessId -ErrorAction Stop) } catch { return $false }
}

function Get-ProcessPath([int]$ProcessId) {
    try { return (Get-Process -Id $ProcessId -ErrorAction Stop).Path } catch { return '' }
}

# 按「本目录下的 exe 路径」找进程：自升级交接重启后 PID 会变（pids.json 过期），
# 而且重启助手 `--restart-helper` 也是同一个 exe，一并覆盖。
function Find-ExePids([string]$ExeName) {
    $expected = Join-Path $BinDir $ExeName
    $out = @()
    try {
        Get-CimInstance Win32_Process -Filter ("Name='" + $ExeName + "'") -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -ieq $expected) } |
            ForEach-Object { $out += [int]$_.ProcessId }
    } catch { }
    return $out
}

function Read-PidMap {
    $map = @{}
    if (Test-Path $PidFile) {
        try {
            $j = Get-Content $PidFile -Encoding UTF8 -Raw | ConvertFrom-Json
            foreach ($p in $j.PSObject.Properties) { $map[$p.Name] = [int]$p.Value }
        } catch { }
    }
    return $map
}

function Save-PidMap([hashtable]$Map) {
    New-Item -ItemType Directory -Force $RunDir | Out-Null
    Write-Utf8NoBom $PidFile ($Map | ConvertTo-Json -Depth 3)
}

# ———————————————————————— 配置（rlinker-agent.config.json） ————————————————————————
function New-Config {
    $cfg = [ordered]@{
        machine_id     = $(if ($MachineId) { $MachineId } else { $env:COMPUTERNAME })
        machine_name   = ''
        group_id       = $(if ($Group) { $Group } else { 'default' })
        # 信令服务器：纯客户端包（无 rlinker-signal.exe）默认连线上 120.79.187.148；
        # 整包/本机自带服务端默认 127.0.0.1（-Server 仍可覆盖）
        server_host    = $(if ($Server) { $Server } elseif (Test-Path (Join-Path $BinDir 'rlinker-signal.exe')) { '127.0.0.1' } else { '120.79.187.148' })
        control_port   = $(if ($ControlPort -gt 0) { $ControlPort } else { 61802 })
        beacon_port    = $(if ($BeaconPort -gt 0) { $BeaconPort } else { 61803 })
        web_port       = $(if ($WebPort -gt 0) { $WebPort } else { 61804 })
        web_tls        = (-not $NoTls)
        web_tls_sans   = @()
        web_user       = $(if ($WebUser) { $WebUser } else { 'admin' })
        web_password   = $(if ($WebPassword) { $WebPassword } else { New-RandomPassword })
        kcp            = $false
        fec            = $false
        relay          = $false
        relay_only     = $false
        super_key      = 'snltty'
        super_password = 'snltty'
        group_password = $(if ($GroupPassword) { $GroupPassword } else { '' })
        userid         = ''
        avatar         = ''
    }
    Write-Utf8NoBom $ConfigFile ($cfg | ConvertTo-Json -Depth 5)
    Write-Ok "已生成配置文件：$ConfigFile"
    if (Test-Path (Join-Path $BinDir 'rlinker-agent.exe')) {
        Write-Ok ("面板账号：{0} / 密码：{1}" -f $cfg.web_user, $cfg.web_password)
    }
    return (Get-Content $ConfigFile -Encoding UTF8 -Raw | ConvertFrom-Json)
}

function Get-Config {
    if (-not (Test-Path $ConfigFile)) { return (New-Config) }
    $cfg = $null
    try { $cfg = Get-Content $ConfigFile -Encoding UTF8 -Raw | ConvertFrom-Json } catch {
        Write-Warn "配置文件解析失败，按默认重建：$ConfigFile"
        return (New-Config)
    }
    $changed = $false
    if ($MachineId -and ($cfg.machine_id -ne $MachineId)) { $cfg.machine_id = $MachineId; $changed = $true }
    if ($Server -and ($cfg.server_host -ne $Server)) { $cfg.server_host = $Server; $changed = $true }
    if ($Group -and ($cfg.group_id -ne $Group)) { $cfg.group_id = $Group; $changed = $true }
    if ($GroupPassword -and ($cfg.group_password -ne $GroupPassword)) { $cfg.group_password = $GroupPassword; $changed = $true }
    if ($ControlPort -gt 0 -and ($cfg.control_port -ne $ControlPort)) { $cfg.control_port = $ControlPort; $changed = $true }
    if ($BeaconPort -gt 0 -and ($cfg.beacon_port -ne $BeaconPort)) { $cfg.beacon_port = $BeaconPort; $changed = $true }
    if ($WebPort -gt 0 -and ($cfg.web_port -ne $WebPort)) { $cfg.web_port = $WebPort; $changed = $true }
    if ($WebUser -and ($cfg.web_user -ne $WebUser)) { $cfg.web_user = $WebUser; $changed = $true }
    if ($WebPassword -and ($cfg.web_password -ne $WebPassword)) { $cfg.web_password = $WebPassword; $changed = $true }
    if ($NoTls -and $cfg.web_tls) { $cfg.web_tls = $false; $changed = $true }
    if ($changed) {
        Write-Utf8NoBom $ConfigFile ($cfg | ConvertTo-Json -Depth 5)
        Write-Ok "配置已更新：$ConfigFile"
    }
    return $cfg
}
# ——————————————————— 服务端配置（rlinker-signal.config.json） ———————————————————
# 服务端自己读写 exe 同目录的 `rlinker-signal.config.json`（自生成/自愈；服务端面板「配置」页改它）。
# 脚本只**读**它取端口 / 服务端面板信息；同机全启时把服务端端口同步给 agent 配置（单一来源）。
$SignalConfigFile = Join-Path $BinDir 'rlinker-signal.config.json'

function Get-SignalConfig {
    $s = [ordered]@{
        host = '0.0.0.0'; control_port = 61802; beacon_port = 61803; relay_port = 0
        reverse_web_port = 0; web_port = 61805; web_tls = $true; web_user = 'admin'; web_password = ''
    }
    if (-not (Test-Path $SignalConfigFile)) { return [pscustomobject]$s }
    try {
        $j = Get-Content $SignalConfigFile -Encoding UTF8 -Raw | ConvertFrom-Json
        foreach ($k in @($s.Keys)) {
            if ($null -ne $j.PSObject.Properties[$k]) { $s[$k] = $j.$k }
        }
    } catch {
        Write-Warn "服务端配置解析失败（$SignalConfigFile），按默认值显示：$($_.Exception.Message)"
    }
    return [pscustomobject]$s
}
# ———————————————————————— 启停 ————————————————————————
function Start-One([string]$Name, [string]$ExeName, [string[]]$ArgList, [int]$Port) {
    $exe = Join-Path $BinDir $ExeName
    $oldPid = 0
    if ($script:Pids.ContainsKey($Name)) { $oldPid = [int]$script:Pids[$Name] }
    if ($oldPid -gt 0 -and (Test-ProcessAlive $oldPid)) {
        Write-Ok "$Name 已在运行（PID $oldPid）"
        return
    }
    $found = @(Find-ExePids $ExeName)
    if ($found.Count -gt 0) {
        $script:Pids[$Name] = $found[0]
        Save-PidMap $script:Pids
        Write-Ok ("$Name 已在运行（PID " + ($found -join ',') + "，pids.json 已校正）")
        return
    }
    if ($Port -gt 0 -and (Test-Port $Port)) {
        Write-Err ("{0} 无法启动：端口 {1} 已被占用（{2}）" -f $Name, $Port, (Get-PortOwner $Port))
        throw "端口冲突：$Port"
    }
    New-Item -ItemType Directory -Force $RunDir | Out-Null
    New-Item -ItemType Directory -Force $LogDir | Out-Null
    $outLog = Join-Path $LogDir ("{0}.out.log" -f $Name)
    $errLog = Join-Path $LogDir ("{0}.err.log" -f $Name)
    Write-Step "启动 $Name..."
    # 注意：PS 5.1 的 Start-Process 不接受空的 -ArgumentList（会报「参数为 Null、为空」）
    $sp = @{
        FilePath               = $exe
        WorkingDirectory       = $BinDir
        WindowStyle            = 'Hidden'
        PassThru               = $true
        RedirectStandardOutput = $outLog
        RedirectStandardError  = $errLog
    }
    if ($ArgList -and $ArgList.Count -gt 0) { $sp['ArgumentList'] = $ArgList }
    $proc = Start-Process @sp
    $script:Pids[$Name] = $proc.Id
    Save-PidMap $script:Pids
    if ($Port -gt 0) {
        if (-not (Wait-Port $Port 45)) {
            $tail = ''
            if (Test-Path $outLog) { $tail = (Get-Content $outLog -Tail 15 -ErrorAction SilentlyContinue) -join "`r`n" }
            throw ("$Name 启动超时（45 秒未监听 $Port）。PID $($proc.Id)；日志：$outLog`r`n$tail")
        }
    }
    Write-Ok "$Name 已启动（PID $($proc.Id)，端口 $Port）"
}

function Stop-One([string]$Name, [string]$ExeName) {
    $svcPid = 0
    if ($script:Pids.ContainsKey($Name)) { $svcPid = [int]$script:Pids[$Name] }
    $targets = @()
    if ($svcPid -gt 0 -and (Test-ProcessAlive $svcPid)) {
        $path = Get-ProcessPath $svcPid
        $expected = Join-Path $BinDir $ExeName
        if ($path -and ($path -ne $expected)) {
            Write-Warn "$Name 的 PID $svcPid 指向 $path（不是本目录程序），跳过以免误杀"
        } else { $targets += $svcPid }
    }
    foreach ($p in @(Find-ExePids $ExeName)) { if ($targets -notcontains $p) { $targets += $p } }
    if ($targets.Count -eq 0) { $script:Pids.Remove($Name); return }
    Write-Step ("停止 $Name（PID " + ($targets -join ',') + "）...")
    foreach ($p in $targets) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (@($targets | Where-Object { Test-ProcessAlive $_ }).Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    }
    $script:Pids.Remove($Name)
}

function Show-Summary($Cfg) {
    $sc = Get-SignalConfig
    $cp = $sc.control_port
    $bp = $sc.beacon_port
    $swp = $sc.web_port
    $wp = $Cfg.web_port
    $hasAgent = Test-Path (Join-Path $BinDir 'rlinker-agent.exe')
    $hasSignal = Test-Path (Join-Path $BinDir 'rlinker-signal.exe')
    $scheme = if ($Cfg.web_tls) { 'https' } else { 'http' }
    $sscheme = if ($sc.web_tls) { 'https' } else { 'http' }
    Write-Host ''
    Write-Host '========== Pek.RLinker 已就绪 ==========' -ForegroundColor Green
    Write-Host ("  目录      : {0}" -f $BinDir)
    Write-Host ("  信令      : 控制 TCP/UDP {0}  信标 UDP/TCP {1}" -f $cp, $bp)
    if ($hasSignal) {
        Write-Host ("  服务端面板: {0}://127.0.0.1:{1}/  （同端口也接受 {2}://）" -f $sscheme, $swp, $(if ($sc.web_tls) { 'http' } else { 'https' }))
        if ($sc.web_password) {
            Write-Host ("  服务端账号: {0} / {1}" -f $sc.web_user, $sc.web_password)
        } else {
            Write-Host ("  服务端账号: {0} /（首次启动随机生成，见 rlinker-signal.config.json）" -f $sc.web_user)
        }
    }
    if ($hasAgent) {
        Write-Host ("  客户端面板: {0}://127.0.0.1:{1}/  （同端口也接受 {2}://）" -f $scheme, $wp, $(if ($Cfg.web_tls) { 'http' } else { 'https' }))
        Write-Host ("  客户端账号: {0} / {1}" -f $Cfg.web_user, $Cfg.web_password)
        Write-Host ("  机 ID     : {0}    分组: {1}    服务端: {2}:{3}" -f $(if ($Cfg.machine_id) { $Cfg.machine_id } else { '（首次登录由服务端分配）' }), $Cfg.group_id, $Cfg.server_host, $cp)
        if ($Cfg.server_host -in @('127.0.0.1', 'localhost', '::1') -and -not $hasSignal) {
            Write-Host '  改服务端  : 本机包内没有 rlinker-signal；若服务端在其它机器，打开上面客户端面板 → 「配置」→ 填服务器地址/端口 → 保存（自动热重连，不用重启）' -ForegroundColor Yellow
        }
    } else {
        Write-Host '  角色      : 服务端 only（本目录未含 rlinker-agent.exe）'
    }
    Write-Host '  防火墙    : 服务端对外必开 TCP 61802、UDP+TCP 61803；面板（服务端 61805 / 客户端 61804）仅远程访问时才开（本机 127.0.0.1 不用）；客户端无需手开端口（详见 部署文档.md）'
    Write-Host  '  全部配置  : 面板「配置」页（服务端 25 项 / 客户端含地址端口、唯一 ID、分组与分组密码、超级口令、userid/avatar、kcp/fec/relay、TLS）'
    Write-Host  '  停止/查看 : 双击 停止.bat / 状态.bat（或 tools\rlinker.ps1 stop|status）'
    Write-Host ("  日志      : {0}\signal.out.log、{0}\agent.out.log" -f $LogDir)
    Write-Host '=========================================' -ForegroundColor Green
    Write-Host ''
}

function Invoke-Start {
    Write-Step "程序目录：$BinDir"
    $hasAgent = Test-Path (Join-Path $BinDir 'rlinker-agent.exe')
    # 服务端地址等全部在 Web 面板「配置」页改（首次启动自动打开面板）；命令行只作为可选覆盖。
    # 允许像 C# 一样直接填 `ip:port`（C# `Servers[0].Host`）：拆成 server_host + control_port
    if ($Server -and ($Server -match '^(?:https?://)?([^:/]+):(\d+)/?$')) {
        $Server = $Matches[1]
        if ($ControlPort -le 0) { $ControlPort = [int]$Matches[2] }
    }
    $cfg = Get-Config
    $wp = [int]$cfg.web_port
    $hasSignal = Test-Path (Join-Path $BinDir 'rlinker-signal.exe')
    $sc = Get-SignalConfig
    $scp = [int]$sc.control_port
    $sbp = [int]$sc.beacon_port
    if (-not $NoSignal -and $hasSignal) {
        # 服务端端口由 `rlinker-signal.config.json`（服务端面板）管理：默认不传 CLI（否则会覆盖面板保存的值）；
        # 只有显式传了 -ControlPort / -BeaconPort 才作为本次启动的临时覆盖。
        $sigArgs = @()
        if ($ControlPort -gt 0) { $sigArgs += @('--control-port', "$ControlPort"); $scp = $ControlPort }
        if ($BeaconPort -gt 0) { $sigArgs += @('--beacon-port', "$BeaconPort"); $sbp = $BeaconPort }
        Start-One 'signal' 'rlinker-signal.exe' $sigArgs $scp
    }
    if (-not $NoAgent -and $hasAgent) {
        # 同机全启（agent 的服务端地址是回环）：以服务端配置端口为准，写回 agent 配置，
        # 避免服务端面板改了控制/信标端口后 agent 还按旧端口连。
        if ($hasSignal -and ($cfg.server_host -in @('127.0.0.1', 'localhost', '::1'))) {
            $changed = $false
            if ([int]$cfg.control_port -ne $scp) { $cfg.control_port = $scp; $changed = $true }
            if ([int]$cfg.beacon_port -ne $sbp) { $cfg.beacon_port = $sbp; $changed = $true }
            if ($changed) {
                Write-Utf8NoBom $ConfigFile ($cfg | ConvertTo-Json -Depth 5)
                Write-Ok ("已按服务端配置同步客户端端口：控制 {0} / 信标 {1}" -f $cfg.control_port, $cfg.beacon_port)
            }
        }
        # agent 读同目录 rlinker-agent.config.json（端口/口令/HTTPS 都在里面），无需命令行参数
        Start-One 'agent' 'rlinker-agent.exe' @() $wp
    }
    if ($NoAgent -and -not $NoSignal -and -not $hasSignal) { Write-Err '本包无 rlinker-signal.exe，无法启动服务端'; throw '缺少服务端程序' }
    if ($NoSignal -and -not $NoAgent -and -not $hasAgent) { Write-Err '本包无 rlinker-agent.exe，无法启动客户端'; throw '缺少客户端程序' }
    Show-Summary $cfg
    # 小白友好：启动后自动打开浏览器面板（http，避开自签证书警告）；-NoBrowser 可关
    if (-not $NoBrowser) {
        try {
            if ($hasSignal -and (-not $NoSignal)) {
                $url = "http://127.0.0.1:$($sc.web_port)/"
                Start-Process $url | Out-Null
                Write-Host "[+] 已打开服务端面板：$url" -ForegroundColor Green
            }
            if ($hasAgent -and (-not $NoAgent)) {
                $url = "http://127.0.0.1:$wp/"
                Start-Process $url | Out-Null
                Write-Host "[+] 已打开客户端面板：$url" -ForegroundColor Green
            }
        } catch {
            Write-Warn "自动打开浏览器失败（不影响使用）：$($_.Exception.Message)"
        }
    }
}

function Invoke-Stop {
    $script:Pids = Read-PidMap
    Stop-One 'agent' 'rlinker-agent.exe'
    Stop-One 'signal' 'rlinker-signal.exe'
    Save-PidMap $script:Pids
    Write-Ok '已停止'
}

function Invoke-Status {
    $script:Pids = Read-PidMap
    $cfg = $null
    if (Test-Path $ConfigFile) {
        try { $cfg = Get-Content $ConfigFile -Encoding UTF8 -Raw | ConvertFrom-Json } catch { }
    }
    $sc = Get-SignalConfig
    $cp = [int]$sc.control_port
    $bp = [int]$sc.beacon_port
    $swp = [int]$sc.web_port
    $wp = if ($cfg) { [int]$cfg.web_port } else { 61804 }
    Write-Host ''
    Write-Host 'Pek.RLinker 服务状态' -ForegroundColor Cyan
    Write-Host ('  {0,-8} {1,-8} {2,-8} {3}' -f '服务', 'PID', '端口', '状态')
    $rows = @(
        @{ Name = 'signal'; Exe = 'rlinker-signal.exe'; Port = $cp; Ports = @($cp, $bp) },
        @{ Name = 'agent';  Exe = 'rlinker-agent.exe';  Port = $wp; Ports = @($wp) }
    )
    $hasAgent = Test-Path (Join-Path $BinDir 'rlinker-agent.exe')
    $hasSignal = Test-Path (Join-Path $BinDir 'rlinker-signal.exe')
    foreach ($r in $rows) {
        if (-not (Test-Path (Join-Path $BinDir $r.Exe))) {
            Write-Host ('  {0,-8} {1,-8} {2,-8} {3}' -f $r.Name, '-', $r.Port, '未包含')
            continue
        }
        $svcPid = 0
        if ($script:Pids.ContainsKey($r.Name)) { $svcPid = [int]$script:Pids[$r.Name] }
        if (-not (Test-ProcessAlive $svcPid)) {
            $found = @(Find-ExePids $r.Exe)
            if ($found.Count -gt 0) { $svcPid = $found[0] }
        }
        $alive = Test-ProcessAlive $svcPid
        $state = '已停止'
        if ($alive) {
            $state = '运行中'
            if (-not (Test-Port $r.Port 400)) { $state = '进程在、端口未监听' }
        }
        Write-Host ('  {0,-8} {1,-8} {2,-8} {3}' -f $r.Name, $(if ($svcPid -gt 0) { $svcPid } else { '-' }), $r.Port, $state)
    }
    $sscheme = if ($sc.web_tls) { 'https' } else { 'http' }
    Write-Host ''
    if ($hasSignal) { Write-Host ("  服务端面板 : {0}://127.0.0.1:{1}/  账号 {2}" -f $sscheme, $swp, $sc.web_user) }
    if ($cfg) {
        $scheme = if ($cfg.web_tls) { 'https' } else { 'http' }
        if ($hasAgent) {
            Write-Host ("  客户端面板 : {0}://127.0.0.1:{1}/  账号 {2}" -f $scheme, $wp, $cfg.web_user)
            Write-Host ("  机 ID: {0}  服务端 {1}:{2}" -f $cfg.machine_id, $cfg.server_host, $cp)
        }
    }
    Write-Host ''
}

try {
    $script:Pids = Read-PidMap
    switch ($Action) {
        'start'   { Invoke-Start }
        'stop'    { Invoke-Stop }
        'restart' { Invoke-Stop; Invoke-Start }
        'status'  { Invoke-Status }
    }
    exit 0
} catch {
    Write-Err ("失败：{0}" -f $_.Exception.Message)
    exit 1
}
