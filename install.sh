#!/usr/bin/env bash
# Install camoufox-mcp into $CAMOUFOX_HOME and optionally the systemd user units.
#
#   ./install.sh                 # copy the tree to ~/.local/share/camoufox-mcp
#   ./install.sh --units         # ... and install/enable the user units
#   ./install.sh --units --headed     # visible browser instead of headless
#   CAMOUFOX_HOME=/opt/camoufox ./install.sh --units
#
# The source checkout is never modified; the installed copy is the one the
# units, bin/camoufox-profile and the monitor run from.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${CAMOUFOX_HOME:-$HOME/.local/share/camoufox-mcp}"
UNITS_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
PYTHON="${CAMOUFOX_PYTHON:-$(command -v python3)}"
DO_UNITS=0
DO_ENABLE=1
HEADED=0
FORCE=0

usage() {
  cat >&2 <<'TXT'
usage: ./install.sh [--home DIR] [--python PATH] [--units] [--no-enable] [--headed] [--force]

  --home DIR      install root (default: $CAMOUFOX_HOME or ~/.local/share/camoufox-mcp)
  --python PATH   interpreter that has the `camoufox` package (default: python3)
  --units         install the systemd user units + drop-ins and enable them
  --no-enable     with --units: write the units but do not call systemctl
  --headed        install a drop-in that runs a visible browser (default: headless)
  --force         overwrite an existing install
TXT
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --home) DEST="${2:?--home needs a value}"; shift 2 ;;
    --home=*) DEST="${1#--home=}"; shift ;;
    --python) PYTHON="${2:?--python needs a value}"; shift 2 ;;
    --python=*) PYTHON="${1#--python=}"; shift ;;
    --units) DO_UNITS=1; shift ;;
    --no-enable) DO_ENABLE=0; shift ;;
    --headed) HEADED=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage ;;
    *) echo "install: unknown argument $1" >&2; usage ;;
  esac
done

DEST="${DEST%/}"
[ -n "$DEST" ] || usage

if [ -e "$DEST" ] && [ "$FORCE" = 0 ] && [ -n "$(ls -A "$DEST" 2>/dev/null || true)" ]; then
  if [ "$SRC" != "$DEST" ]; then
    echo "install: $DEST exists and is not empty; use --force to overwrite" >&2
    exit 1
  fi
fi

if [ "$SRC" = "$DEST" ]; then
  echo "install: source and target are the same directory ($DEST); nothing to copy"
else
  echo "install: copying $SRC -> $DEST"
  mkdir -p "$DEST"
  # Never install local credentials or runtime state, even if a checkout has it.
  # Case-insensitive on purpose: *.PEM / .ENV must not slip through.
  tar -C "$SRC" \
      --ignore-case \
      --exclude=.git \
      --exclude=__pycache__ \
      --exclude='*.pyc' \
      --exclude=session \
      --exclude=profiles \
      --exclude=logs \
      --exclude=snapshots \
      --exclude=secrets \
      --exclude='.env*' \
      --exclude='*.token' \
      --exclude='credentials.json' \
      --exclude='cookies.json' \
      --exclude='storage-state*.json' \
      --exclude='slots.json' \
      --exclude='*.pem' \
      --exclude='*.key' \
      --exclude='*.crt' \
      --exclude='*.p12' \
      --exclude='*.pfx' \
      --exclude='id_*' \
      --exclude='session-guard.db*' \
      --exclude='*.db' \
      --exclude='*.sqlite*' \
      -cf - . | tar -C "$DEST" -xf -
  # The template is documentation, not a secret: keep it after filtering .env*.
  if [ -f "$SRC/.env.example" ]; then
    cp "$SRC/.env.example" "$DEST/.env.example"
  fi
fi

# Runtime directories the units and the monitor expect.
mkdir -p "$DEST/logs" "$DEST/monitor/scripts" "$DEST/profiles"
chmod +x "$DEST"/bin/* "$DEST"/*.sh "$DEST"/opt/connect/*.sh 2>/dev/null || true

if [ "$DO_UNITS" = 0 ]; then
  cat <<TXT

installed to: $DEST
next:
  systemctl --user start camoufox-session      # only after './install.sh --units'
  "$PYTHON" "$DEST/opt/connect/camoufox-session.py"   # or run it in the foreground
  python3 "$DEST/opt/connect/camoufox-mcp.py"          # stdio MCP server
TXT
  exit 0
fi

echo "install: units -> $UNITS_DIR"
mkdir -p "$UNITS_DIR" "$UNITS_DIR/camoufox-session.service.d"

render() {
  # %h -> real home only where the unit means "this checkout"; tree path ->
  # $DEST; the interpreter placeholders -> the configured python.
  sed -e "s|%h/.local/share/camoufox-mcp|$DEST|g" \
      -e "s|/usr/bin/env python3|$PYTHON|g" \
      -e "s|/usr/bin/python3|$PYTHON|g" \
      -e "s|%h/.local/share/uv/tools/camoufox/bin/python|$PYTHON|g" \
      "$1"
}

for unit in "$SRC"/deploy/user/*.service "$SRC"/deploy/user/*.timer; do
  [ -e "$unit" ] || continue
  render "$unit" > "$UNITS_DIR/$(basename "$unit")"
done

for conf in 30-killmode.conf 50-logfile.conf; do
  render "$SRC/deploy/user/$conf" > "$UNITS_DIR/camoufox-session.service.d/$conf"
done
if [ "$HEADED" = 1 ]; then
  render "$SRC/deploy/user/20-headed.conf" > "$UNITS_DIR/camoufox-session.service.d/20-headed.conf"
else
  rm -f "$UNITS_DIR/camoufox-session.service.d/20-headed.conf"
fi

if [ "$DO_ENABLE" = 1 ] && command -v systemctl >/dev/null 2>&1; then
  systemctl --user daemon-reload || true
  systemctl --user enable --now camoufox-session.service
  systemctl --user enable --now camoufox-monitor.service || true
  echo "install: units enabled (camoufox-session, camoufox-monitor)"
else
  echo "install: units written to $UNITS_DIR (not enabled)"
fi

cat <<TXT

installed to: $DEST
check:        systemctl --user status camoufox-session
              bin/camoufox-profile session status   (from $DEST)
TXT
