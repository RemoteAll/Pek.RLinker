# Port mapping smoke test (UPnP IGD) with a mock IGD HTTP server (no real router needed).
# Ports: signal 18680/18681, agent web 18690, mock IGD 18123.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\debug'
$art = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Force -Path $art | Out-Null

function Start-Bg($file, $argsArr, $outName, $errName) {
    $o = Join-Path $art $outName
    $e = Join-Path $art $errName
    return Start-Process -FilePath $file -ArgumentList $argsArr `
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

$sig = Start-Bg (Join-Path $bin 'rlinker-signal.exe') @('--host','127.0.0.1','--control-port','18680','--beacon-port','18681') 'spm-sig.out.txt' 'spm-sig.err.txt'
# 等 signal 控制端口监听（debug 构建 ~3.5s；原先固定 sleep 800ms 会假失败）
if (-not (Wait-Port 18680 15000)) { Write-Output 'SIGNAL-PORT-NOT-LISTENING' }
$igd = Start-Bg 'python' @('tools\mock-igd.py','18123') 'spm-igd.out.txt' 'spm-igd.err.txt'
Start-Sleep -Milliseconds 800
$a = Start-Bg (Join-Path $bin 'rlinker-agent.exe') @('--machine-id','A','--server','127.0.0.1','--control-port','18680','--beacon-port','18681','--web-port','18690','--token','test') 'spm-a.out.txt' 'spm-a.err.txt'
# 等每个 agent 的 Web 端口起来（固定 sleep 在慢机上会假失败 —— 实测 agent 从起到 web 监听可到数秒）
foreach ($wp in @(18690)) { if (-not (Wait-Port $wp 30000)) { Write-Output ("AGENT-WEB-NOT-READY: $wp") } }

$ok = 0
try {
    # 1) discover via explicit location (mock IGD description URL)
    $d = PostApi 18690 '/api/portmap' '{"action":"discover","location":"http://127.0.0.1:18123/desc.xml","gateway":"127.0.0.1","local_ip":"127.0.0.1"}'
    Write-Output ("DISCOVER: " + $d)
    if (($d -like '*"ok":true*') -and ($d -like '*203.0.113.7*') -and ($d -like '*WANIPConnection*')) { Write-Output 'DISCOVER-OK'; $ok++ } else { Write-Output 'DISCOVER-FAIL' }

    # 2) add mapping
    $add = PostApi 18690 '/api/portmap' '{"action":"add","protocol":"udp","internal_port":20000,"external_port":20000}'
    Write-Output ("ADD: " + $add)
    if ($add -like '*"ok":true*') { Write-Output 'ADD-OK'; $ok++ } else { Write-Output 'ADD-FAIL' }

    # 3) mock IGD state shows the mapping
    $st = (Invoke-WebRequest -Uri 'http://127.0.0.1:18123/state' -TimeoutSec 10 -UseBasicParsing).Content
    Write-Output ("IGD-STATE: " + $st)
    if (($st -like '*"proto": "UDP"*') -and ($st -like '*"ext": 20000*') -and ($st -like '*"internal": 20000*')) { Write-Output 'IGD-STATE-OK'; $ok++ } else { Write-Output 'IGD-STATE-FAIL' }

    # 4) list mappings through agent
    $lst = PostApi 18690 '/api/portmap' '{"action":"list"}'
    Write-Output ("LIST: " + $lst)
    if (($lst -like '*"ok":true*') -and ($lst -like '*"mappings"*') -and ($lst -like '*20000*') -and ($lst -like '*rlinker tunnel udp*')) { Write-Output 'LIST-OK'; $ok++ } else { Write-Output 'LIST-FAIL' }

    # 5) status includes portmap block
    $stt = GetApi 18690 '/api/status'
    Write-Output ("STATUS: " + $stt)
    if ($stt -like '*"portmap"*') { Write-Output 'STATUS-OK'; $ok++ } else { Write-Output 'STATUS-FAIL' }

    # 6) delete mapping
    $del = PostApi 18690 '/api/portmap' '{"action":"delete","protocol":"udp","external_port":20000}'
    Write-Output ("DELETE: " + $del)
    $st2 = (Invoke-WebRequest -Uri 'http://127.0.0.1:18123/state' -TimeoutSec 10 -UseBasicParsing).Content
    Write-Output ("IGD-STATE2: " + $st2)
    if (($del -like '*"ok":true*') -and ($st2 -eq '[]')) { Write-Output 'DELETE-OK'; $ok++ } else { Write-Output 'DELETE-FAIL' }

    # 7) bad action / bad port error messages are informative
    $bad = PostApi 18690 '/api/portmap' '{"action":"add","protocol":"sctp","internal_port":1}'
    Write-Output ("BAD: " + $bad)
    if ($bad -like '*protocol*') { Write-Output 'BAD-REQ-OK'; $ok++ } else { Write-Output 'BAD-REQ-FAIL' }

    if ($ok -eq 7) { Write-Output 'PORTMAP-OK' } else { Write-Output ("PORTMAP-FAIL ok=$ok") }
} catch {
    Write-Output ("ERR: " + $_.Exception.Message)
    try { Write-Output ("A-ERR: " + ((Get-Content (Join-Path $art 'spm-a.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 6) -join ' | ')) } catch {}
    try { Write-Output ("IGD-ERR: " + ((Get-Content (Join-Path $art 'spm-igd.err.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 6) -join ' | ')) } catch {}
}
foreach ($p in @($a, $igd, $sig)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
}
