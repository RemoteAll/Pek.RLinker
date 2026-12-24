#!/usr/bin/env bash
# 把 Pek.RLinker（rlinker-agent / rlinker-signal）注册到星尘（Pek.RAgent / C# StarAgent）托管。
#
# 复制自 HaiLinXCom/tools/register-agent.sh，改动仅两处：
#   1) 程序名换成 rlinker-agent / rlinker-signal（本项目有两个可托管二进制 → 加 -w）；
#   2) 找程序的候选目录加上 dist/linux-x64 与 target/x86_64-unknown-linux-gnu/debug。
#
# 参考实现：Pek.RDbProxy/scripts/install.sh（第 5 步「注册到星尘」）、Pek.RPanlServer/install.sh。
# 注册/注销/定位配置全部由程序自己调 dhrust::staragent 完成，本脚本只负责「找程序 + 找星尘 + 调用」。
#
# 用法：
#   ./register-agent.sh                          # 默认注册 rlinker-agent（自动找程序与星尘配置）
#   ./register-agent.sh -w signal                # 注册 rlinker-signal（服务端）
#   ./register-agent.sh -e /opt/rlinker/rlinker-agent
#   ./register-agent.sh -c /www/Agent/Config/StarAgent.config
#   ./register-agent.sh -n RLinkerAgent2         # 同机多实例
#   ./register-agent.sh -u                       # 从星尘注销
#   ./register-agent.sh -d                       # 只打印将要执行的动作（dry-run）
#
# 注册后：星尘以 Shadow 模式（Mode=11）托管 → 升级 = 直接覆盖实际目录里的程序文件，自动重启，无需停服。

set -euo pipefail

EXE=""
CONFIG=""
AGENT_NAME=""
WHICH="agent"
UNREGISTER=0
DRY_RUN=0

while getopts "e:c:n:w:udh" opt; do
  case "$opt" in
    e) EXE="$OPTARG" ;;
    c) CONFIG="$OPTARG" ;;
    n) AGENT_NAME="$OPTARG" ;;
    w) WHICH="$OPTARG" ;;
    u) UNREGISTER=1 ;;
    d) DRY_RUN=1 ;;
    h) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "未知参数：-$OPTARG（-h 查看用法）" >&2; exit 2 ;;
  esac
done

case "$WHICH" in
  agent) EXE_NAME="rlinker-agent" ;;
  signal) EXE_NAME="rlinker-signal" ;;
  *) echo "未知 -w 取值：$WHICH（只能是 agent 或 signal）" >&2; exit 2 ;;
esac

fail() { echo "  [失败] $1" >&2; exit 1; }

# 1) 找程序：-e > 脚本目录 > dist/linux-x64 > 仓库根 > target/release > target/x86_64-unknown-linux-gnu/debug
if [ -z "$EXE" ]; then
  ROOT="$(cd "$(dirname "$0")/.." && pwd)"
  for candidate in "$(dirname "$0")/$EXE_NAME" "$ROOT/dist/linux-x64/$EXE_NAME" "$ROOT/$EXE_NAME" \
      "$ROOT/target/release/$EXE_NAME" "$ROOT/target/x86_64-unknown-linux-gnu/debug/$EXE_NAME" \
      "$ROOT/target/debug/$EXE_NAME"; do
    if [ -x "$candidate" ]; then EXE="$candidate"; break; fi
  done
fi
[ -n "$EXE" ] || fail "未找到 $EXE_NAME（用 -e 指定；或 cargo build --profile fast --bins / tools/pack.ps1 生成）"
[ -x "$EXE" ] || fail "程序不可执行：$EXE"
EXE="$(cd "$(dirname "$EXE")" && pwd)/$(basename "$EXE")"

echo "== Pek.RLinker 注册到星尘 =="
echo "  程序：$EXE"

case "$EXE" in
  */shadow/*) fail "当前程序位于影子目录（$EXE）。请在**实际目录**里执行：<实际目录>/$EXE_NAME -RegisterAgent" ;;
esac

# 2) 找星尘配置：-c > STARAGENT_CONFIG > 常见安装目录（与 dhrust::staragent::locate_config 同序）
if [ -z "$CONFIG" ]; then
  if [ -n "${STARAGENT_CONFIG:-}" ] && [ -f "$STARAGENT_CONFIG" ]; then
    CONFIG="$STARAGENT_CONFIG"
  else
    for dir in /www/Agent /opt/StarAgentRust /opt/StarAgent /opt/staragent; do
      for name in StarAgent.config Agent.config; do
        if [ -f "$dir/Config/$name" ]; then CONFIG="$dir/Config/$name"; break 2; fi
      done
    done
  fi
fi
[ -n "$CONFIG" ] || fail "未找到星尘配置（StarAgent.config）。先安装 Pek.RAgent，或用 -c 指定，或设置 STARAGENT_CONFIG。"
echo "  星尘：$CONFIG"

# 3) 调用程序（注册/注销都在程序内的 dhrust::staragent）
set -- "$EXE" $([ "$UNREGISTER" -eq 1 ] && echo "-UnregisterAgent" || echo "-RegisterAgent") "$CONFIG"
if [ -n "$AGENT_NAME" ]; then set -- "$@" -AgentName "$AGENT_NAME"; fi

echo "  动作：$*"
if [ "$DRY_RUN" -eq 1 ]; then echo "  （dry-run：未执行）"; exit 0; fi

set +e
"$@"
code=$?
set -e
[ "$code" -eq 0 ] || fail "程序返回退出码 $code"

echo ""
if [ "$UNREGISTER" -eq 1 ]; then
  echo "已注销。如需恢复：$0"
else
  echo "已完成。后续升级：把新程序覆盖到实际目录 $(dirname "$EXE") ，"
  echo "星尘检测到文件变动会自动重建影子副本并重启（无需停服）。"
  echo "面板查看：星尘（Pek.RAgent）面板 → 子服务。"
fi
