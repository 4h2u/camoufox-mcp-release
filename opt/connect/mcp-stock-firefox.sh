#!/usr/bin/env bash
# Start a plain (non-Camoufox) Firefox with its own throwaway profile on
# Marionette 2841, then hand this process to firefox-devtools-mcp in
# connect-existing mode. Port 2828 belongs to Camoufox; do not use it here.
set -euo pipefail

PROFILE="${CAMOUFOX_STOCK_PROFILE:-${XDG_CACHE_HOME:-$HOME/.cache}/camoufox-mcp/stock-profile}"
FF=/usr/lib/firefox/firefox
LOG="${CAMOUFOX_STOCK_LOG:-${XDG_CACHE_HOME:-$HOME/.cache}/camoufox-mcp/stock-firefox.log}"
PORT=2841
RPORT=9224

port_open() {
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/${PORT}" 2>/dev/null
}

profile_running() {
  pgrep -f -- "-profile ${PROFILE}" >/dev/null 2>&1 || pgrep -f -- "--profile ${PROFILE}" >/dev/null 2>&1
}

if ! port_open; then
  if profile_running; then
    echo "stock firefox is running but Marionette ${PORT} is closed; restart it with --marionette" >&2
    exit 1
  fi
  wayland_env=()
  if [ -n "${WAYLAND_DISPLAY:-}" ]; then
    wayland_env=(WAYLAND_DISPLAY="$WAYLAND_DISPLAY" MOZ_ENABLE_WAYLAND=1)
  fi
  setsid nohup env "${wayland_env[@]}" \
    "$FF" --no-remote --marionette --remote-debugging-port="${RPORT}" \
    -profile "$PROFILE" about:blank >>"$LOG" 2>&1 &
  for _ in $(seq 1 80); do
    if port_open; then
      break
    fi
    sleep 0.25
  done
fi

if ! port_open; then
  echo "Marionette ${PORT} did not open; see ${LOG}" >&2
  exit 1
fi

preset_args=()
has_preset=0
for arg in "$@"; do
  if [[ "$arg" == --tool-preset || "$arg" == --toolPreset ]]; then
    has_preset=1
  fi
done
if (( has_preset == 0 )); then
  preset_args=(--tool-preset developer)
fi

exec npx -y @mozilla/firefox-devtools-mcp@latest \
  --connect-existing \
  --marionette-port "${PORT}" \
  --idle-timeout "${FIREFOX_MCP_IDLE:-1800}" \
  "${preset_args[@]}" \
  "$@"
