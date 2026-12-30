#!/usr/bin/env bash
# Linux 实机虚拟网卡冒烟：两端各起一个 tun 设备（--vnet-ip），看设备/地址是否配上、能否 ping 通对端 VIP。
# 需要 root（ip addr/route 配置）与 iproute2 / iputils-ping；WSL: wsl -u root -e bash tools/smoke-linux-vnet.sh
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != "" ]; then
  BIN="$1"
elif [ -x "$ROOT/target/x86_64-unknown-linux-gnu/debug/rlinker-agent" ]; then
  BIN="$ROOT/target/x86_64-unknown-linux-gnu/debug"
else
  BIN="$ROOT/dist/linux-x64"
fi
ART="$ROOT/artifacts"
LOG="$ART/linux-vnet"
mkdir -p "$LOG"
WORK="$LOG/bin"
rm -rf "$WORK"; mkdir -p "$WORK"
cp "$BIN/rlinker-agent" "$BIN/rlinker-signal" "$WORK/" || { echo "COPY-BIN-FAIL: $BIN"; exit 1; }
chmod +x "$WORK/rlinker-agent" "$WORK/rlinker-signal"
CPORT=18920; BPORT=18921; WA=18930; WB=18931

wait_port() { local p=$1 ms=$2 i=0 max=$(( $2 / 200 )); while [ $i -lt $max ]; do
  if (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; then exec 3<&- 2>/dev/null; exec 3>&- 2>/dev/null; return 0; fi
  sleep 0.2; i=$((i+1)); done; return 1; }
cleanup() { for pid in ${PIDS:-}; do kill -9 "$pid" 2>/dev/null; done; }
trap cleanup EXIT

echo "WHOAMI=$(id -u)"
which ip || { echo "NO-IP-CMD (需要 iproute2：apt-get install -y iproute2 iputils-ping)"; exit 1; }
which ping || echo "NO-PING-CMD (只影响最后一步 ping 断言)"

rm -f "$WORK/rlinker-agent.config.json"

"$WORK/rlinker-signal" --host 127.0.0.1 --control-port $CPORT --beacon-port $BPORT > "$LOG/sig.out" 2> "$LOG/sig.err" &
PIDS="$!"
wait_port $CPORT 20000 || echo SIGNAL-PORT-NOT-LISTENING

"$WORK/rlinker-agent" --machine-id A --server 127.0.0.1 --control-port $CPORT --beacon-port $BPORT \
  --web-port $WA --token test --web-password testpw --vnet-ip 10.9.0.1/24 --vnet-name lnka > "$LOG/a.out" 2> "$LOG/a.err" &
PIDS="$PIDS $!"
"$WORK/rlinker-agent" --machine-id B --server 127.0.0.1 --control-port $CPORT --beacon-port $BPORT \
  --web-port $WB --token test --web-password testpw --vnet-ip 10.9.0.2/24 --vnet-name lnkb > "$LOG/b.out" 2> "$LOG/b.err" &
PIDS="$PIDS $!"
wait_port $WA 40000 || echo AGENT-A-NOT-READY
wait_port $WB 40000 || echo AGENT-B-NOT-READY
sleep 3

ok=1
chk() { if [ "$2" = "1" ]; then echo "$1-OK"; else echo "$1-FAIL"; ok=0; fi }

if ip -o link show 2>/dev/null | grep -qE 'lnka|tun'; then chk TUN-DEVICE 1; else ip -o link show; chk TUN-DEVICE 0; fi
if ip -o -4 addr show 2>/dev/null | grep -q '10.9.0.1'; then chk VIP-A 1; else ip -o -4 addr show | head -10; chk VIP-A 0; fi
if ip -o -4 addr show 2>/dev/null | grep -q '10.9.0.2'; then chk VIP-B 1; else chk VIP-B 0; fi

r=$(curl -s -m 10 -H 'X-Token: test' http://127.0.0.1:$WA/api/status)
if echo "$r" | grep -q '"machine_id":"A"'; then chk HTTP-STATUS 1; else chk HTTP-STATUS 0; fi
r=$(curl -s -m 10 -H 'X-Token: test' http://127.0.0.1:$WA/api/vnet)
echo "VNET-A: $(echo "$r" | head -c 300)"
if echo "$r" | grep -q '"device"'; then chk VNET-API 1; else chk VNET-API 0; fi

# 先把打洞建起来（虚拟网卡走隧道）
c=$(curl -s -m 20 -X POST -H 'X-Token: test' -H 'Content-Type: application/json' -d '{"to":"B"}' http://127.0.0.1:$WA/api/connect)
echo "CONNECT: $c"
echo "$c" | grep -q '"ok":true' && chk CONNECT 1 || chk CONNECT 0

sleep 1
if which ping >/dev/null 2>&1; then
  if ping -c 2 -W 2 10.9.0.2 > "$LOG/ping.txt" 2>&1; then chk PING-PEER 1; else echo "PING-OUT: $(head -3 "$LOG/ping.txt")"; chk PING-PEER 0; fi
else
  echo "PING-PEER-SKIP (no ping)"
fi

if [ $ok = 1 ]; then echo LINUX-VNET-OK; else echo LINUX-VNET-FAIL; fi
exit $((1-ok))
