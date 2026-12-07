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
#
# An install root with spaces or non-ASCII characters is supported: every unit
# value is rendered with the escaping its systemd setting actually uses.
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
MANIFEST="$DEST/.install-manifest"

# One list for the archive and the installed-file manifest.  Never install
# local credentials or runtime state, even if a checkout has it.
# Case-insensitive on purpose: *.PEM / .ENV must not slip through.
TAR_EXCLUDES=(
  --ignore-case
  --exclude=.git
  --exclude=__pycache__
  --exclude='*.pyc'
  --exclude=.install-manifest
  --exclude=session
  --exclude=profiles
  --exclude=logs
  --exclude=snapshots
  --exclude=secrets
  --exclude='.env*'
  --exclude='*.token'
  --exclude='credentials.json'
  --exclude='cookies.json'
  --exclude='storage-state*.json'
  --exclude='slots.json'
  --exclude='*.pem'
  --exclude='*.key'
  --exclude='*.crt'
  --exclude='*.p12'
  --exclude='*.pfx'
  --exclude='id_*'
  --exclude='session-guard.db*'
  --exclude='*.db'
  --exclude='*.sqlite*'
)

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
  archive="$(mktemp "${TMPDIR:-/tmp}/camoufox-install.XXXXXX")" || exit 1
  new_manifest="$(mktemp "${TMPDIR:-/tmp}/camoufox-manifest.XXXXXX")" || exit 1
  trap 'rm -f -- "$archive" "$new_manifest"' EXIT
  tar -C "$SRC" "${TAR_EXCLUDES[@]}" -cf "$archive" .
  # Manifest of the new tree.  --delete-style pruning below only ever touches
  # files that a previous install recorded, never user data.
  tar -tf "$archive" | sed -e 's#^\./##' | LC_ALL=C sort -u \
    | awk 'length($0) && $0 !~ /\/$/' > "$new_manifest"
  tar -C "$DEST" -xf "$archive"
  if [ -f "$MANIFEST" ]; then
    while IFS= read -r old; do
      [ -n "$old" ] || continue
      case "$old" in
        /*|*..*) continue ;;
      esac
      if ! grep -Fqx -- "$old" "$new_manifest"; then
        rm -f -- "$DEST/$old"
      fi
    done < "$MANIFEST"
  fi
  # The template is documentation, not a secret: keep it after filtering .env*.
  if [ -f "$SRC/.env.example" ]; then
    cp "$SRC/.env.example" "$DEST/.env.example"
    printf '%s\n' ".env.example" >> "$new_manifest"
  fi
  LC_ALL=C sort -u -o "$new_manifest" "$new_manifest"
  mv -- "$new_manifest" "$MANIFEST"
  chmod 0600 "$MANIFEST"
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

# systemd does not use shell quoting. Each setting has its own parser, so a
# single "quote the path" rule breaks either spaces, "%" specifiers, "$"
# expansion or the scalar settings. The helpers below emit the right form:
#
#   * WorkingDirectory= / StandardOutput=append: take the raw rest of the line,
#     so a space is fine and only "%" must be doubled (specifier expansion).
#   * ExecStart= is a command line: whitespace splits words, C escapes such as
#     "\x20" survive the split, "%" is a specifier and "$" starts a variable
#     expansion. Emit one C-escaped word per argument.
#   * Environment= is a whitespace-split list of assignments with C escapes:
#     escape spaces as "\x20" so the assignment stays one word; "$" is literal.
#   * Documentation= takes a URI: percent-encode, then double "%" because the
#     specifier pass runs before the URI parser.
#
# The default install path contains none of these characters, so its rendered
# units stay byte-for-byte the same.
sd_raw() {
  printf '%s' "${1//%/%%}"
}

sd_exec() {
  sd_escape "$1" exec
}

sd_env() {
  sd_escape "$1" env
}

# Single pass on purpose: chained ${x//a/b} replacements would re-escape the
# backslashes they just inserted ("\ " next to an escaped space came out as
# "\\x20", i.e. a literal backslash instead of a space).
sd_escape() {
  local v=$1 mode=$2 out= c i
  for ((i = 0; i < ${#v}; i++)); do
    c=${v:i:1}
    case "$c" in
      '\') out+='\\' ;;
      ' ') out+='\x20' ;;
      $'\t') out+='\t' ;;
      $'\n') out+='\n' ;;
      '"') out+='\x22' ;;
      "'") out+="\x27" ;;
      '%') out+='%%' ;;
      '$')
        if [ "$mode" = exec ]; then out+='$$'; else out+=$c; fi
        ;;
      *) out+=$c ;;
    esac
  done
  printf '%s' "$out"
}

sd_url() {
  local v=$1
  # A file:// URI may not contain spaces or non-ASCII bytes, so percent-encode
  # it first. The specifier pass runs before the URI parser, hence the second
  # round of "%" doubling.
  v=$("$PYTHON" -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe="/"))' "$v")
  printf '%s' "${v//%/%%}"
}

HOME_RAW="$(sd_raw "$DEST")"
HOME_ARG="$(sd_exec "$DEST")"
HOME_ENV="$(sd_env "$DEST")"
HOME_URL="$(sd_url "$DEST")"
PYTHON_ARG="$(sd_exec "$PYTHON")"
PYTHON_ENV="$(sd_env "$PYTHON")"

# ${haystack//pat/repl} rewrites backslashes in repl, which is fatal here
# because the escaped values are full of them. Splice the replacement in
# literally instead.
replace_literal() {
  local hay=$1 needle=$2 repl=$3 out=
  while [[ $hay == *"$needle"* ]]; do
    out+=${hay%%"$needle"*}
    out+=$repl
    hay=${hay#*"$needle"}
  done
  printf '%s%s' "$out" "$hay"
}

render() {
  # Substitute the install-root and interpreter placeholders.
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    line=$(replace_literal "$line" '@CAMOUFOX_HOME_ARG@' "$HOME_ARG")
    line=$(replace_literal "$line" '@CAMOUFOX_HOME_ENV@' "$HOME_ENV")
    line=$(replace_literal "$line" '@CAMOUFOX_HOME_RAW@' "$HOME_RAW")
    line=$(replace_literal "$line" '@CAMOUFOX_HOME_URL@' "$HOME_URL")
    line=$(replace_literal "$line" '@CAMOUFOX_PYTHON_ARG@' "$PYTHON_ARG")
    line=$(replace_literal "$line" '@CAMOUFOX_PYTHON_ENV@' "$PYTHON_ENV")
    case "$line" in
      *@CAMOUFOX_*)
        echo "install: unresolved placeholder in $(basename "$1"): $line" >&2
        exit 1
        ;;
    esac
    printf '%s\n' "$line"
  done < "$1"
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
