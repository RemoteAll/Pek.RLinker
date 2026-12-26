# 系统 TUN 设备冒烟（Windows wintun.dll，需要管理员）：创建虚拟网卡 -> 配置 IP -> 查询 -> 关闭并删除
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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18280','--beacon-port','18281') 'svt-sig.out.txt' 'svt-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18280 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','T','--server','127.0.0.1','--control-port','18280','--beacon-port','18281','--web-port','18290','--token','test') 'svt-a.out.txt' 'svt-a.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18290)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

try {
    Write-Output ("VNET: " + (PostApi 18290 '/api/vnet' '{"vip":"10.240.0.1/24","peers":{"10.240.0.2":"X"},"routes":[{"cidr":"10.241.0.0/24","peer":"X"}]}'))
    $devBody = '{"kind":"os","name":"' + $devName + '","auto_config":true}'
    $r = PostApi 18290 '/api/vnet/device' $devBody
    Write-Output ("DEV: " + $r)
    Start-Sleep -Milliseconds 1500
    $ad = Get-NetAdapter -Name $devName -ErrorAction SilentlyContinue
    if ($ad) { Write-Output ("ADAPTER: " + $ad.Name + " status=" + $ad.Status + " ifIndex=" + $ad.ifIndex) } else { Write-Output 'ADAPTER: NOT-FOUND' }
    $ip = Get-NetIPAddress -InterfaceAlias $devName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($ip) { Write-Output ("IP: " + $ip.IPAddress + "/" + $ip.PrefixLength) } else { Write-Output 'IP: NOT-FOUND' }
    $rt = Get-NetRoute -InterfaceAlias $devName -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -like '10.241.*' }
    if ($rt) { Write-Output ("ROUTE: " + $rt.DestinationPrefix) } else { Write-Output 'ROUTE: NOT-FOUND' }
    Write-Output ("STATE: " + (Invoke-WebRequest -Uri 'http://127.0.0.1:18290/api/vnet' -Headers @{'X-Token'='test'} -TimeoutSec 10 -UseBasicParsing).Content)
    Write-Output ("CLOSE: " + (PostApi 18290 '/api/vnet/device/close' '{}'))
    Start-Sleep -Milliseconds 1200
    $ad2 = Get-NetAdapter -Name $devName -ErrorAction SilentlyContinue
    if ($ad2) { Write-Output 'ADAPTER-AFTER-CLOSE: STILL-EXISTS' } else { Write-Output 'ADAPTER-AFTER-CLOSE: REMOVED' }
} catch {
    Write-Output ("ERR: " + $_.Exception.Message)
    try { Write-Output ("AGENT-ERR: " + ((Get-Content (Join-Path $art 'svt-a.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 6) -join ' | ')) } catch {}
}
foreach ($p in @($a, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
