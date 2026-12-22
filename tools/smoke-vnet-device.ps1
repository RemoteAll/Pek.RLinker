# 虚拟网卡桥接端到端冒烟（loopback 设备）：直连 VIP / 点对网路由 / 网对网转发
# 起 signal + A/B/C -> A 连 B，B 连 C -> 三端设 vip/peers/routes -> 三端启动 loopback 设备
# -> A 注入直连包 -> B 设备收到；A 注入对端网段包 -> B rx 收到；
#    A 注入 10.0.9.0/24 包 -> 经 B 转发到 C 设备（TTL 63）；C 注入回 A 包 -> 经 B 转发到 A 设备（TTL 63）
$ErrorActionPreference = 'Continue'
$root = 'G:\Code\Rust\Pek.RLinker'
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
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 20 -UseBasicParsing).Content
}
function GetApi($port, $path) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method GET -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
}

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18180','--beacon-port','18181') 'svd-sig.out.txt' 'svd-sig.err.txt'
Start-Sleep -Milliseconds 800
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18180','--beacon-port','18181','--web-port','18190','--token','test') 'svd-a.out.txt' 'svd-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18180','--beacon-port','18181','--web-port','18191','--token','test') 'svd-b.out.txt' 'svd-b.err.txt'
$c = Start-Bg 'rlinker-agent.exe' @('--machine-id','C','--server','127.0.0.1','--control-port','18180','--beacon-port','18181','--web-port','18192','--token','test') 'svd-c.out.txt' 'svd-c.err.txt'
Start-Sleep -Milliseconds 1500

$ok = 0
try {
    Write-Output ("CONNECT-AB: " + (PostApi 18190 '/api/connect' '{"to":"B"}'))
    Write-Output ("CONNECT-BC: " + (PostApi 18191 '/api/connect' '{"to":"C"}'))
    Write-Output ("VNET-A: " + (PostApi 18190 '/api/vnet' '{"vip":"10.0.0.1/24","peers":{"10.0.0.2":"B"},"routes":[{"cidr":"10.0.1.0/24","peer":"B"},{"cidr":"10.0.9.0/24","peer":"B"}]}'))
    Write-Output ("VNET-B: " + (PostApi 18191 '/api/vnet' '{"vip":"10.0.0.2/24","peers":{"10.0.0.1":"A"},"routes":[{"cidr":"10.0.9.0/24","peer":"C"}]}'))
    Write-Output ("VNET-C: " + (PostApi 18192 '/api/vnet' '{"vip":"10.0.9.1/24","peers":{"10.0.0.2":"B"},"routes":[{"cidr":"10.0.0.0/24","peer":"B"}]}'))
    Write-Output ("DEV-A: " + (PostApi 18190 '/api/vnet/device' '{"kind":"loopback","name":"rl-a"}'))
    Write-Output ("DEV-B: " + (PostApi 18191 '/api/vnet/device' '{"kind":"loopback","name":"rl-b"}'))
    Write-Output ("DEV-C: " + (PostApi 18192 '/api/vnet/device' '{"kind":"loopback","name":"rl-c"}'))

    # T1 直连 VIP：A -> B（10.0.0.2）
    Write-Output ("T1-INJ: " + (PostApi 18190 '/api/vnet/dev/os-inject' '{"dst":"10.0.0.2","payload":"dev-ping"}'))
    Start-Sleep -Milliseconds 500
    $outB = GetApi 18191 '/api/vnet/dev/out'
    Write-Output ("T1-B-OUT: " + $outB)
    if ($outB -like '*6465762d70696e67*') { Write-Output 'T1-OK'; $ok++ } else { Write-Output 'T1-FAIL' }

    # T2 点对网：A -> 10.0.1.5（A 路由该网段到 B，B 无设备侧直连 -> 进 B 的 rx）
    $null = GetApi 18191 '/api/vnet/rx?clear=1'
    Write-Output ("T2-INJ: " + (PostApi 18190 '/api/vnet/dev/os-inject' '{"dst":"10.0.1.5","payload":"lan-ping"}'))
    Start-Sleep -Milliseconds 500
    $rxB = GetApi 18191 '/api/vnet/rx?clear=1'
    Write-Output ("T2-B-RX: " + $rxB)
    if ($rxB -like '*10.0.1.5*' -and $rxB -like '*6c616e2d70696e67*') { Write-Output 'T2-OK'; $ok++ } else { Write-Output 'T2-FAIL' }

    # T3 网对网转发：A -> 10.0.9.1（A->B，B 按路由转给 C，TTL 递减为 63）
    Write-Output ("T3-INJ: " + (PostApi 18190 '/api/vnet/dev/os-inject' '{"dst":"10.0.9.1","payload":"wan-ping"}'))
    Start-Sleep -Milliseconds 600
    $outC = GetApi 18192 '/api/vnet/dev/out'
    Write-Output ("T3-C-OUT: " + $outC)
    if ($outC -like '*77616e2d70696e67*' -and $outC -like '*"ttl":63*') { Write-Output 'T3-OK'; $ok++ } else { Write-Output 'T3-FAIL' }

    # T4 反向经中转：C -> 10.0.0.1（C->B，B 转给 A，TTL 63）
    Write-Output ("T4-INJ: " + (PostApi 18192 '/api/vnet/dev/os-inject' '{"dst":"10.0.0.1","payload":"back-ping"}'))
    Start-Sleep -Milliseconds 600
    $outA = GetApi 18190 '/api/vnet/dev/out'
    Write-Output ("T4-A-OUT: " + $outA)
    if ($outA -like '*6261636b2d70696e67*' -and $outA -like '*"ttl":63*') { Write-Output 'T4-OK'; $ok++ } else { Write-Output 'T4-FAIL' }

    Write-Output ("CLOSE: " + (PostApi 18190 '/api/vnet/device/close' '{}'))
    if ($ok -eq 4) { Write-Output 'VNET-DEVICE-OK' } else { Write-Output ("VNET-DEVICE-FAIL ok=$ok") }
} catch {
    Write-Output ("ERR: " + $_.Exception.Message)
}
foreach ($p in @($a, $b, $c, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
