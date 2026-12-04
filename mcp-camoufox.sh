#!/usr/bin/env bash
# Launch @mozilla/firefox-devtools-mcp on top of the Camoufox browser build.
#
# The browser is Camoufox (a hardened Firefox fork): its fingerprint config is
# generated per launch by cf-env.py and applied through CAMOU_CONFIG_* env vars,
# which the build's autoconfig (camoufox.cfg) reads at startup. geckodriver
# launches the binary directly, so the MCP's whole tool surface keeps working.
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOME_DIR="${CAMOUFOX_HOME:-${CAMOUFOX_MCP_HOME:-$SELF_DIR}}"
PY="${CAMOUFOX_PYTHON:-$(command -v python3 || true)}"

if [ ! -x "$PY" ]; then
  echo "mcp-camoufox: camoufox python not found at $PY" >&2
  exit 1
fi
if [ ! -f "$HOME_DIR/cf-env.py" ]; then
  echo "mcp-camoufox: cf-env.py not found in $HOME_DIR" >&2
  exit 1
fi

CF_ENV="$("$PY" "$HOME_DIR/cf-env.py")" || {
  echo "mcp-camoufox: cf-env.py failed; Camoufox environment not applied" >&2
  exit 1
}
eval "$CF_ENV"

if [ ! -x "$CAMOUFOX_BIN" ]; then
  echo "mcp-camoufox: Camoufox binary not executable at $CAMOUFOX_BIN" >&2
  exit 1
fi

export PATH="$HOME/.local/bin:$PATH"
mkdir -p "$HOME_DIR/profile"

exec npx -y @mozilla/firefox-devtools-mcp@latest \
  --firefox-path "$CAMOUFOX_BIN" \
  --profile-path "$HOME_DIR/profile" \
  --viewport 1920x1080 \
  "$@"
