#!/usr/bin/env bash
# Linux 实机冒烟：信令 + 两 agent（环回）+ 打洞 + 面板同端口 HTTP/HTTPS + 面板账号登录。
# 用法（WSL）：bash /mnt/g/Code/Rust/Pek.RLinker/tools/smoke-linux.sh [bin目录]
set -u
BIN=${1:-/mnt/g/Code/Rust/Pek.RLinker/target/x86_64-unknown-linux-gnu/debug}
ART=/mnt/g/Code/Rust/Pek.RLinker/artifacts
LOG=$ART/linux-smoke
mkdir -p "$LOG"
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

rm -f "$BIN/rlinker-agent.config.json"
rm -rf "$BIN/Config/keys" "$BIN/Config/panel-sessions.json"

"$BIN/rlinker-signal" --host 127.0.0.1 --control-port $CPORT --beacon-port $BPORT > "$LOG/sig.out" 2> "$LOG/sig.err" &
PIDS="$!"
wait_port $CPORT 20000 || echo SIGNAL-PORT-NOT-LISTENING

"$BIN/rlinker-agent" --machine-id A --server 127.0.0.1 --control-port $CPORT --beacon-port $BPORT --web-port $WA --token test --web-password testpw --web-tls > "$LOG/a.out" 2> "$LOG/a.err" &
PIDS="$PIDS $!"
"$BIN/rlinker-agent" --machine-id B --server 127.0.0.1 --control-port $CPORT --beacon-port $BPORT --web-port $WB --token test --web-password testpw > "$LOG/b.out" 2> "$LOG/b.err" &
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
if [ -d "$BIN/Config/keys" ]; then echo "CERT-DIR-OK"; else echo "CERT-DIR-MISSING"; fi

if [ $ok = 1 ]; then echo LINUX-SMOKE-OK; else echo LINUX-SMOKE-FAIL; fi
exit $((1-ok))
