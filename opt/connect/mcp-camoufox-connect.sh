#!/usr/bin/env bash
# Start the Camoufox session if Marionette is not already listening, then
# hand this process to firefox-devtools-mcp in connect-existing mode.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${CAMOUFOX_SESSION_DIR:-$HERE/session}"
PY="${CAMOUFOX_PYTHON:-$(command -v python3 || true)}"
DAEMON="$HERE/camoufox-session.py"
PIDFILE="$ROOT/session.pid"
LOG="$ROOT/session.log"
PORT=2828
READY_WAIT=240

mkdir -p "$ROOT"

if [[ ! -x "$PY" ]]; then
  echo "mcp-camoufox-connect: camoufox python not found at $PY" >&2
  exit 1
fi
if [[ ! -f "$DAEMON" ]]; then
  echo "mcp-camoufox-connect: daemon not found at $DAEMON" >&2
  exit 1
fi
port_open() {
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/${PORT}" 2>/dev/null
}

read_pid() {
  [[ -f "$PIDFILE" ]] || return 1
  local pid
  pid=$(tr -d '[:space:]' < "$PIDFILE")
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$pid"
}

pid_alive() {
  local pid
  pid=$(read_pid) || return 1
  kill -0 "$pid" 2>/dev/null
}

kill_daemon() {
  local pid i
  pid=$(read_pid) || return 0
  if ! kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  kill -TERM "$pid" 2>/dev/null || true
  for ((i = 0; i < 100; i++)); do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL "$pid" 2>/dev/null || true
}

fail() {
  echo "mcp-camoufox-connect: $*" >&2
  if [[ -f "$LOG" ]]; then
    echo "mcp-camoufox-connect: last log lines:" >&2
    tail -n 80 "$LOG" >&2 || true
  fi
  kill_daemon
  exit 1
}

ready() {
  [[ -f "$LOG" ]] && grep -qx 'READY 2828' "$LOG"
}

start_daemon() {
  : > "$LOG"
  rm -f "$PIDFILE"
  "$PY" -u "$DAEMON" >>"$LOG" 2>&1 </dev/null &
  local starter=$! i
  for ((i = 0; i < 100; i++)); do
    if ! kill -0 "$starter" 2>/dev/null; then
      wait "$starter" || true
      break
    fi
    if [[ -s "$PIDFILE" ]]; then
      break
    fi
    sleep 0.1
  done
  if ! kill -0 "$starter" 2>/dev/null; then
    wait "$starter" || true
  fi
  for ((i = 0; i < 50; i++)); do
    [[ -s "$PIDFILE" ]] && return 0
    sleep 0.1
  done
  fail "daemon did not write a pidfile (see session.log)"
}

wait_ready() {
  local deadline=$((SECONDS + READY_WAIT)) pid
  while (( SECONDS < deadline )); do
    if ready; then
      return 0
    fi
    if [[ -s "$PIDFILE" ]]; then
      pid=$(read_pid || true)
      if [[ -n "${pid}" ]] && ! kill -0 "$pid" 2>/dev/null; then
        fail "daemon exited before READY"
      fi
    fi
    sleep 0.2
  done
  fail "timed out after ${READY_WAIT}s waiting for READY 2828"
}

if port_open; then
  echo "mcp-camoufox-connect: reusing Marionette listener on ${PORT}" >&2
else
  if pid_alive; then
    echo "mcp-camoufox-connect: daemon pid $(read_pid) is up; waiting for READY" >&2
  else
    echo "mcp-camoufox-connect: starting camoufox session" >&2
    start_daemon
  fi
  wait_ready
fi

if ! port_open; then
  fail "READY was seen but 127.0.0.1:${PORT} is not accepting"
fi

# A repeated --tool-preset is joined into "slim,slim" and the MCP falls back
# to basic. Keep the caller's flag; add slim only when they did not pass one.
preset_args=()
has_preset=0
for arg in "$@"; do
  case "$arg" in
    --tool-preset|--tool-preset=*) has_preset=1 ;;
  esac
done
if (( has_preset == 0 )); then
  preset_args=(--tool-preset slim)
fi
exec npx -y @mozilla/firefox-devtools-mcp@latest --connect-existing --marionette-port 2828 \
  --idle-timeout "${CAMOUFOX_MCP_IDLE:-15}" "${preset_args[@]}" "$@"
