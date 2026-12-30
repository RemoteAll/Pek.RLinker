#!/usr/bin/env bash
# Linux 实机冒烟：信令 + 两 agent（环回）+ 打洞 + 面板同端口 HTTP/HTTPS + 面板账号登录。
# 用法（WSL）：bash tools/smoke-linux.sh [bin目录]
#   bin 目录缺省：target/x86_64-unknown-linux-gnu/debug（有则用）否则 dist/linux-x64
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
LOG="$ART/linux-smoke"
mkdir -p "$LOG"
# 产物复制到独立工作目录，配置/日志/证书都落在工作目录里，不污染 dist / target
WORK="$LOG/bin"
rm -rf "$WORK"; mkdir -p "$WORK"
cp "$BIN/rlinker-agent" "$BIN/rlinker-signal" "$WORK/" || { echo "COPY-BIN-FAIL: $BIN"; exit 1; }
chmod +x "$WORK/rlinker-agent" "$WORK/rlinker-signal"
echo "BIN=$BIN WORK=$WORK"
CPORT=18900; BPORT=18901; WA=18910; WB=18911

wait_port() { # port timeout_ms
  local p=$1 ms=$2 i=0 max=$(( $2 / 200 ))
  while [ $i -lt $max ]; do
    if (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; then exec 3<&- 2>/dev/null; exec 3>&- 2>/dev/null; return 0; fi
    sleep 0.2; i=$((i+1))
  done
  return 1
}

cleanup() { for pid in ${PIDS:-}; do kill -9 "$pid" 2>/dev/null; done; }
trap cleanup EXIT

rm -f "$WORK/rlinker-agent.config.json"
rm -rf "$WORK/Config/keys" "$WORK/Config/panel-sessions.json"

"$WORK/rlinker-signal" --host 127.0.0.1 --control-port $CPORT --beacon-port $BPORT > "$LOG/sig.out" 2> "$LOG/sig.err" &
PIDS="$!"
wait_port $CPORT 20000 || echo SIGNAL-PORT-NOT-LISTENING

"$WORK/rlinker-agent" --machine-id A --server 127.0.0.1 --control-port $CPORT --beacon-port $BPORT --web-port $WA --token test --web-password testpw --web-tls > "$LOG/a.out" 2> "$LOG/a.err" &
PIDS="$PIDS $!"
"$WORK/rlinker-agent" --machine-id B --server 127.0.0.1 --control-port $CPORT --beacon-port $BPORT --web-port $WB --token test --web-password testpw > "$LOG/b.out" 2> "$LOG/b.err" &
PIDS="$PIDS $!"
wait_port $WA 40000 || echo AGENT-A-NOT-READY
wait_port $WB 40000 || echo AGENT-B-NOT-READY
sleep 1

ok=1
chk() { if [ "$2" = "1" ]; then echo "$1-OK"; else echo "$1-FAIL"; ok=0; fi }

r=$(curl -s -m 10 -H 'X-Token: test' http://127.0.0.1:$WA/api/status)
if echo "$r" | grep -q '"machine_id":"A"'; then chk HTTP-STATUS 1; else echo "HTTP-STATUS-BODY: $r"; chk HTTP-STATUS 0; fi

r=$(curl -sk -m 10 -H 'X-Token: test' https://127.0.0.1:$WA/api/status)
if echo "$r" | grep -q '"machine_id":"A"'; then chk HTTPS-STATUS 1; else echo "HTTPS-STATUS-BODY: $r"; chk HTTPS-STATUS 0; fi

r=$(curl -sk -m 10 -H 'X-Token: test' https://127.0.0.1:$WA/api/tls)
if echo "$r" | grep -q '"active":true'; then chk TLS-STATUS 1; else echo "TLS-BODY: $r"; chk TLS-STATUS 0; fi

r=$(curl -s -m 10 -X POST -H 'Content-Type: application/json' -d '{"user":"admin","password":"testpw"}' http://127.0.0.1:$WA/api/panel/login)
if echo "$r" | grep -q '"code":0'; then chk PANEL-LOGIN 1; else echo "LOGIN-BODY: $r"; chk PANEL-LOGIN 0; fi

r=$(curl -s -m 10 -X POST -H 'Content-Type: application/json' -d '{"user":"admin","password":"bad"}' http://127.0.0.1:$WA/api/panel/login)
if echo "$r" | grep -q '"code":401'; then chk LOGIN-BAD 1; else echo "LOGIN-BAD-BODY: $r"; chk LOGIN-BAD 0; fi

r=$(curl -s -m 20 -X POST -H 'X-Token: test' -H 'Content-Type: application/json' -d '{"to":"B"}' http://127.0.0.1:$WA/api/connect)
echo "CONNECT: $r"
if echo "$r" | grep -q '"ok":true'; then chk CONNECT 1; else chk CONNECT 0; fi

if [ -e /dev/net/tun ]; then echo "TUN-DEVICE=yes"; else echo "TUN-DEVICE=no"; fi
# 部署根（配置/证书/日志落点）= exe 所在目录的上一级（dhrust::io::app_base_dir），两个位置都看看
if [ -d "$LOG/Config/keys" ] || [ -d "$WORK/Config/keys" ]; then echo "CERT-DIR-OK"; else echo "CERT-DIR-MISSING"; fi

if [ $ok = 1 ]; then echo LINUX-SMOKE-OK; else echo LINUX-SMOKE-FAIL; fi
exit $((1-ok))
