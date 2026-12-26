# VLSM 包钩子端到端冒烟（C# `LinkerTunPacketHookVlsm`，本项目 `core::tuntap_vlsm`）：
#   起 signal + A/B -> A 取租约网段（带子网 → enable_sub=true，VlsmStatus=OneWay=2）；
#   T1 两边 /25 不同网段 → 对端来的包被拦下（A 设备写不进）；
#   T2 同网段（eq）→ 放行；
#   T3 本机网段更大（dst_range）→ 先由 A 出向包记 NAT，对端回包（五元组匹配）放行；
#      不匹配五元组的回包仍被拦下。
# 注入用 `/api/vnet/dev/os-inject` + 协议 17（UDP）：`/api/vnet/inject` 造的是协议号 253，判决分支走不到。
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
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method POST -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 20 -UseBasicParsing).Content
}
function GetApi($port, $path) {
    $hdr = @{'X-Token'='test'}
    return (Invoke-WebRequest -Uri ("http://127.0.0.1:$port$path") -Method GET -Headers $hdr -TimeoutSec 10 -UseBasicParsing).Content
}
# UDP 头（8 字节）：源端口/目的端口/长度/校验和
function UdpHex($sp, $dp) {
    return ('{0:x4}{1:x4}00080000' -f [int]$sp, [int]$dp)
}
function OutCount($port) {
    $o = GetApi $port '/api/vnet/dev/out'
    if ($o -match '"packets":\[\]') { return 0 }
    return ([regex]::Matches($o, '"payload_hex"')).Count
}
# 等对端设备写出包（有上限轮询）；返回 0/1
function WaitOut($port, $want, $tries) {
    for ($i = 0; $i -lt $tries; $i++) {
        $n = OutCount $port
        if ($n -ge $want) { return $n }
        Start-Sleep -Milliseconds 300
    }
    return (OutCount $port)
}
# 等本机 rx 收到包（证明包确实到了、只是被钩子拦下）
function WaitRx($port, $needle, $tries) {
    for ($i = 0; $i -lt $tries; $i++) {
        $rx = GetApi $port '/api/vnet/rx'
        if ($rx -like $needle) { return $true }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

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

$sig = Start-Bg 'rlinker-signal.exe' @('--host','127.0.0.1','--control-port','18280','--beacon-port','18281') 'sv-vlsm-sig.out.txt' 'sv-vlsm-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18280 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$a = Start-Bg 'rlinker-agent.exe' @('--machine-id','A','--server','127.0.0.1','--control-port','18280','--beacon-port','18281','--web-port','18290','--token','test') 'sv-vlsm-a.out.txt' 'sv-vlsm-a.err.txt'
$b = Start-Bg 'rlinker-agent.exe' @('--machine-id','B','--server','127.0.0.1','--control-port','18280','--beacon-port','18281','--web-port','18291','--token','test') 'sv-vlsm-b.out.txt' 'sv-vlsm-b.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18290, 18291)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$ok = $true

# ---- 准备：连接 + T1 网段（A 10.20.0.1/25，B 10.20.0.200/25）----
try {
    Write-Output ("CONNECT: " + (PostApi 18290 '/api/connect' '{"to":"B"}'))
    Write-Output ("VNET-A: " + (PostApi 18290 '/api/vnet' '{"vip":"10.20.0.1/25","peers":{"10.20.0.200":"B"}}'))
    Write-Output ("VNET-B: " + (PostApi 18291 '/api/vnet' '{"vip":"10.20.0.200/25","peers":{"10.20.0.1":"A"}}'))
    Write-Output ("DEV-A: " + (PostApi 18290 '/api/vnet/device' '{"kind":"loopback","name":"rl-a"}'))
    Write-Output ("DEV-B: " + (PostApi 18291 '/api/vnet/device' '{"kind":"loopback","name":"rl-b"}'))
} catch { Write-Output ("SETUP-ERR: " + $_.Exception.Message); $ok = $false }

# ---- 租约网段（带子网 → enable_sub = SubCount>0）----
try {
    Write-Output ("ADD-NET: " + (PostApi 18290 '/api/lease/network' '{"ip":"10.20.0.1","prefix":24,"name":"linker","vlsm_status":2,"subs":[{"ip":"10.20.0.128","prefix":25,"name":"sub1"}]}'))
    # A 取一次网段 → 本机 lease_info 落地 → 钩子 enable_sub=true / status=2
    Write-Output ("GET-NET: " + (GetApi 18290 '/api/lease/network'))
    $va = GetApi 18290 '/api/vnet'
    $vl = [regex]::Match($va, '"vlsm":\{[^}]*\}').Value
    Write-Output ("VLSM-A: " + $vl)
    if ($vl -notmatch '"enable_sub":true') { Write-Output 'ENABLE-SUB-FALSE'; $ok = $false }
    if ($vl -notmatch '"status":2') { Write-Output 'STATUS-NOT-ONEWAY'; $ok = $false }
    if ($vl -notmatch '"networks":1') { Write-Output 'NETWORKS-NOT-1'; $ok = $false }
} catch { Write-Output ("LEASE-ERR: " + $_.Exception.Message); $ok = $false }

# ---- T1：不同 /25 网段 → 拦包（A 收得到但写不进网卡）----
try {
    $h1 = UdpHex 4001 4002
    Write-Output ("T1-INJ: " + (PostApi 18291 '/api/vnet/dev/os-inject' ("{`"src`":`"10.20.0.200`",`"dst`":`"10.20.0.1`",`"protocol`":17,`"payload_hex`":`"$h1`"}")))
    $got = WaitRx 18290 "*$h1*" 25
    Write-Output ("T1-RX-A: " + $got)
    if (-not $got) { Write-Output 'T1-NOT-DELIVERED'; $ok = $false }
    $n = WaitOut 18290 1 6
    Write-Output ("T1-OUT-A: " + $n)
    if ($n -ne 0) { Write-Output 'T1-NOT-BLOCKED'; $ok = $false } else { Write-Output 'T1-BLOCK-OK' }
} catch { Write-Output ("T1-ERR: " + $_.Exception.Message); $ok = $false }

# ---- T2：同网段（eq）→ 放行（A 10.20.0.1/24，B 10.20.0.130/24）----
try {
    Write-Output ("VNET-A2: " + (PostApi 18290 '/api/vnet' '{"vip":"10.20.0.1/24","peers":{"10.20.0.130":"B"}}'))
    Write-Output ("VNET-B2: " + (PostApi 18291 '/api/vnet' '{"vip":"10.20.0.130/24","peers":{"10.20.0.1":"A"}}'))
    # 等 decenter 把 B 的 /24 前缀同步给 A（否则 A 还按上一阶段的 /25 判决，会落到 dst_range 分支被拦）
    Start-Sleep -Milliseconds 1500
    $h2 = UdpHex 4101 4102
    Write-Output ("T2-INJ: " + (PostApi 18291 '/api/vnet/dev/os-inject' ("{`"src`":`"10.20.0.130`",`"dst`":`"10.20.0.1`",`"protocol`":17,`"payload_hex`":`"$h2`"}")))
    $n = WaitOut 18290 1 25
    Write-Output ("T2-OUT-A: " + $n)
    if ($n -lt 1) { Write-Output 'T2-NOT-ALLOWED'; $ok = $false } else { Write-Output 'T2-EQ-OK' }
} catch { Write-Output ("T2-ERR: " + $_.Exception.Message); $ok = $false }

# ---- T3：本机网段更大（A /24 覆盖 B /25 → dst_range）→ 先出向记 NAT，再回包放行 ----
try {
    Write-Output ("VNET-B3: " + (PostApi 18291 '/api/vnet' '{"vip":"10.20.0.130/25","peers":{"10.20.0.1":"A"}}'))
    # 等 decenter 把 B 的 /25 前缀同步给 A（300ms 轮询，首次可能要 1~2s）
    Start-Sleep -Milliseconds 1500
    $va3 = GetApi 18290 '/api/vnet'
    Write-Output ("VNET-A3: " + $va3)
    $outHex = UdpHex 2001 2002
    Write-Output ("T3-OUT-INJ: " + (PostApi 18290 '/api/vnet/dev/os-inject' ("{`"src`":`"10.20.0.1`",`"dst`":`"10.20.0.130`",`"protocol`":17,`"payload_hex`":`"$outHex`"}")))
    # 让 A 的 read 钩子记下 {10.20.0.1:2001 -> 10.20.0.130:2002}，并排空上一阶段留在 out 里的包
    Start-Sleep -Milliseconds 600
    $na = GetApi 18290 '/api/vnet'
    Write-Output ("VLSM-A-NAT: " + [regex]::Match($na, '"vlsm":\{[^}]*\}').Value)
    $null = GetApi 18290 '/api/vnet/dev/out'
    $inHex = UdpHex 2002 2001
    Write-Output ("T3-IN-INJ: " + (PostApi 18291 '/api/vnet/dev/os-inject' ("{`"src`":`"10.20.0.130`",`"dst`":`"10.20.0.1`",`"protocol`":17,`"payload_hex`":`"$inHex`"}")))
    $n = WaitOut 18290 1 25
    Write-Output ("T3-OUT-A: " + $n)
    if ($n -lt 1) { Write-Output 'T3-NAT-NOT-ALLOWED'; $ok = $false } else { Write-Output 'T3-NAT-OK' }
    # 五元组不匹配的回包 → 仍被拦
    $null = GetApi 18290 '/api/vnet/dev/out'
    $badHex = UdpHex 9002 9001
    Write-Output ("T3-BAD-INJ: " + (PostApi 18291 '/api/vnet/dev/os-inject' ("{`"src`":`"10.20.0.130`",`"dst`":`"10.20.0.1`",`"protocol`":17,`"payload_hex`":`"$badHex`"}")))
    $n2 = WaitOut 18290 1 8
    Write-Output ("T3-BAD-OUT-A: " + $n2)
    if ($n2 -ne 0) { Write-Output 'T3-BAD-NOT-BLOCKED'; $ok = $false } else { Write-Output 'T3-BAD-BLOCK-OK' }
} catch { Write-Output ("T3-ERR: " + $_.Exception.Message); $ok = $false }

if ($ok) { Write-Output 'VLSM-OK' } else { Write-Output 'VLSM-FAIL' }

foreach ($p in @($a, $b, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
