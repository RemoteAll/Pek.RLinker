# 系统 TUN 端到端冒烟（Windows wintun.dll，需要管理员）：
# A 用真实 wintun 网卡（10.240.0.1/24），B 用 loopback（10.240.0.2/24），A 打洞连 B。
# A 侧 ping 10.240.0.2 -> OS 把 ICMP 请求写进 wintun -> A 桥接经隧道发到 B -> B 的 loopback out 取到请求
# -> B 构造 ICMP 回包注入 -> 经隧道写回 A 的 wintun -> Windows 收到回包 -> ping 成功
# 用法：先设置 $env:RLINKER_WINTUN_DLL=<wintun.dll 路径>，再运行本脚本
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Start-Bg($exe, $argsArr, $outName, $errName) {
    $o = Join-Path $art $outName
    $e = Join-Path $art $errName
    return Start-Process -FilePath (Join-Path $bin $exe) -ArgumentList $argsArr `
        -RedirectStandardOutput $o -RedirectStandardError $e -PassThru -WindowStyle Hidden
}
function PostApi($port, $path, $body) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 30 -UseBasicParsing).Content
}
function GetApi($port, $path) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method GET -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
}
function HexToBytes([string]$hex) {
    $out = New-Object byte[] ($hex.Length / 2)
    for ($i = 0; $i -lt $out.Length; $i++) { $out[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    return ,$out
}
function BytesToHex([byte[]]$b) {
    return (($b | ForEach-Object { $_.ToString('x2') }) -join '')
}
function IcmpChecksum([byte[]]$d) {
    $sum = 0
    for ($i = 0; $i -lt $d.Length; $i += 2) {
        if ($i + 1 -lt $d.Length) { $sum += ([int]$d[$i] -shl 8) -bor [int]$d[$i + 1] }
        else { $sum += ([int]$d[$i] -shl 8) }
    }
    while ($sum -gt 0xffff) { $sum = ($sum -band 0xffff) + ($sum -shr 16) }
    return ((-bnot $sum) -band 0xffff)
}

$devName = 'rlinker-test'
# 等某 TCP 端口进入监听（debug 构建的 signal 从起到 control 端口监听实测 ~3.5s；
# 原先固定 `Start-Sleep -Milliseconds 800` 会让 agent 撞 `os error 10061`、10s 重试后冒烟已超时 → 假失败）
function Wait-Port([int]$port, [int]$timeoutMs = 15000) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        try {
            $hit = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
                Where-Object { $_.Port -eq $port } | Select-Object -First 1
            if ($hit) { return $true }
        } catch { }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18380','--beacon-port','18381') 'svos-sig.out.txt' 'svos-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18380 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18380','--beacon-port','18381','--web-port','18390','--token','test') 'svos-a.out.txt' 'svos-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18380','--beacon-port','18381','--web-port','18391','--token','test') 'svos-b.out.txt' 'svos-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18390, 18391)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$pingProc = $null
try {
    Write-Output ("CONNECT: " + (PostApi 18390 '/api/connect' '{"to":"B"}'))
    Write-Output ("VNET-A: " + (PostApi 18390 '/api/vnet' '{"vip":"10.240.0.1/24","peers":{"10.240.0.2":"B"}}'))
    Write-Output ("VNET-B: " + (PostApi 18391 '/api/vnet' '{"vip":"10.240.0.2/24","peers":{"10.240.0.1":"A"}}'))
    $devBody = '{"kind":"os","name":"' + $devName + '","auto_config":true}'
    Write-Output ("DEV-A: " + (PostApi 18390 '/api/vnet/device' $devBody))
    Write-Output ("DEV-B: " + (PostApi 18391 '/api/vnet/device' '{"kind":"loopback","name":"rl-b"}'))
    Start-Sleep -Milliseconds 800

    $pf = Join-Path $art 'svos-ping.txt'
    if (Test-Path $pf) { Remove-Item $pf -Force }
    # 新网卡默认是 Public 网络，Windows 防火墙会拦入站 ICMP；临时放行，跑完即删
    & netsh advfirewall firewall add rule 'name=rlinker-test-icmp' dir=in action=allow protocol=icmpv4 profile=any | Out-Null
    $pingProc = Start-Process -FilePath 'ping.exe' -ArgumentList @('-n','3','-w','1000','10.240.0.2') -RedirectStandardOutput $pf -PassThru -WindowStyle Hidden

    $replySent = $false
    $deadline = (Get-Date).AddSeconds(8)
    while ((Get-Date) -lt $deadline -and -not $replySent) {
        $o = GetApi 18391 '/api/vnet/dev/out'
        $j = $o | ConvertFrom-Json
        foreach ($p in $j.packets) {
            $hex = [string]$p.payload_hex
            if ($hex.Length -ge 16 -and $hex.Substring(0, 2) -eq '08' -and $hex.Substring(2, 2) -eq '00') {
                Write-Output ("B-GOT-ECHO-REQ: " + $hex)
                $req = HexToBytes $hex
                $reply = $req.Clone()
                $reply[0] = 0
                $reply[1] = 0
                $reply[2] = 0
                $reply[3] = 0
                $csum = IcmpChecksum $reply
                $reply[2] = [byte](($csum -shr 8) -band 0xff)
                $reply[3] = [byte]($csum -band 0xff)
                $hexReply = BytesToHex $reply
                $rb = '{"src":"10.240.0.2","dst":"10.240.0.1","protocol":1,"payload_hex":"' + $hexReply + '"}'
                Write-Output ("B-REPLY: " + (PostApi 18391 '/api/vnet/dev/os-inject' $rb))
                $replySent = $true
                break
            }
        }
        if (-not $replySent) { Start-Sleep -Milliseconds 200 }
    }

    # 观察：Windows 是否把 ICMP 回包写回 wintun（A 桥接读回并转发到 B 设备）
    $obs = ""
    $dl2 = (Get-Date).AddSeconds(3)
    while ((Get-Date) -lt $dl2) {
        $obs = GetApi 18391 '/api/vnet/dev/out'
        if ($obs -like '*"payload_hex":"00*') { break }
        Start-Sleep -Milliseconds 200
    }
    Write-Output ("B-GOT-REPLY: " + $obs)
    try { Write-Output ("A-RX: " + (GetApi 18390 '/api/vnet/rx')) } catch {}

    if ($pingProc) {
        $null = $pingProc.WaitForExit(8000)
        if (-not $pingProc.HasExited) { try { Stop-Process -Id $pingProc.Id -Force } catch {} }
    }
    $pingTxt = ''
    if (Test-Path $pf) { $pingTxt = (Get-Content $pf -ErrorAction SilentlyContinue | Out-String) }
    Write-Output ("PING-OUT: " + (($pingTxt -replace '\s+', ' ').Trim()))
    if ($replySent -and ($pingTxt -match 'TTL=')) { Write-Output 'VNET-OS-OK' } else { Write-Output 'VNET-OS-FAIL' }

    & netsh advfirewall firewall delete rule 'name=rlinker-test-icmp' | Out-Null
    Write-Output ("CLOSE-A: " + (PostApi 18390 '/api/vnet/device/close' '{}'))
    Start-Sleep -Milliseconds 1000
    $ad = Get-NetAdapter -Name $devName -ErrorAction SilentlyContinue
    if ($ad) { Write-Output 'ADAPTER-REMOVED: NO' } else { Write-Output 'ADAPTER-REMOVED: YES' }
} catch {
    Write-Output ("ERR: " + $_.Exception.Message)
    try { Write-Output ("A-ERR: " + ((Get-Content (Join-Path $art 'svos-a.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 5) -join ' | ')) } catch {}
    try { & netsh advfirewall firewall delete rule 'name=rlinker-test-icmp' | Out-Null } catch {}
}
foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
