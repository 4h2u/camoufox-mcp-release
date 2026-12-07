#!/usr/bin/env bash
# Remove a camoufox-mcp installation.
#
#   ./uninstall.sh                # installed tree + systemd user units
#   ./uninstall.sh --purge        # ... and profiles, state, secrets, recipes, logs
#   ./uninstall.sh --dry-run      # print the plan, change nothing
#   CAMOUFOX_HOME=/opt/camoufox ./uninstall.sh
#
# The default is deliberately conservative: the code tree and the systemd user
# units go, while browser profiles, cookies, session state, secrets, logs,
# snapshots, artifacts, recipes and the browser build stay in place. Only
# --purge removes those, and it removes the whole install root. There is no
# interactive prompt: an unattended run never reads stdin.
#
# Every path is resolved and checked before anything is deleted: the root may
# not be "/", a system directory, $HOME or an ancestor of $HOME, may not be a
# symlink, and must look like a camoufox-mcp install (or like what a previous
# default uninstall left behind). Removal is idempotent; a second run is a
# no-op.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${CAMOUFOX_HOME:-$HOME/.local/share/camoufox-mcp}"
UNITS_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
PURGE=0
DRY_RUN=0
DO_SYSTEMCTL=1

usage() {
  cat >&2 <<'TXT'
usage: ./uninstall.sh [--home DIR] [--purge] [--dry-run] [--no-systemctl]

  --home DIR       install root to remove (default: $CAMOUFOX_HOME or
                   ~/.local/share/camoufox-mcp)
  --purge          also remove profiles, cookies, session state, secrets,
                   logs, recipes and the browser build (the whole root)
  --dry-run        print what would be removed; change nothing
  --no-systemctl   do not call systemctl; still remove the unit files
TXT
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --home) DEST="${2:?--home needs a value}"; shift 2 ;;
    --home=*) DEST="${1#--home=}"; shift ;;
    --purge) PURGE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-systemctl) DO_SYSTEMCTL=0; shift ;;
    -h|--help) usage ;;
    *) echo "uninstall: unknown argument $1" >&2; usage ;;
  esac
done

say() {
  printf 'uninstall: %s\n' "$*"
}

refuse() {
  printf 'uninstall: refusing: %s\n' "$*" >&2
  exit 1
}

case "$DEST" in
  /) refuse "install root resolves to /" ;;
esac
DEST="${DEST%/}"

# ---------------------------------------------------------------------------
# Path safety. The root is resolved once and only the resolved path is used
# below; a symlinked root is refused rather than followed.
# ---------------------------------------------------------------------------
[ -n "$DEST" ] || refuse "empty install root"
case "$DEST" in
  /*) ;;
  *) refuse "install root must be an absolute path: $DEST" ;;
esac

ROOT_REAL="$(realpath -m -- "$DEST")" || refuse "cannot resolve $DEST"
HOME_REAL="$(realpath -m -- "$HOME")"
SRC_REAL="$(realpath -m -- "$SRC")"

[ "$ROOT_REAL" != "/" ] || refuse "install root resolves to /"
[ "$ROOT_REAL" != "$HOME_REAL" ] || refuse "install root is \$HOME ($HOME_REAL)"
case "$HOME_REAL/" in
  "$ROOT_REAL"/*) refuse "install root contains \$HOME ($HOME_REAL)" ;;
esac
case "$SRC_REAL/" in
  "$ROOT_REAL"/*)
    [ "$SRC_REAL" = "$ROOT_REAL" ] ||
      refuse "uninstall script is below the install root ($SRC_REAL)"
    ;;
esac

for protected in / /home /root /usr /etc /var /opt /srv /tmp /mnt /media \
                 /boot /dev /proc /sys /run /bin /sbin /lib /lib64; do
  if [ "$ROOT_REAL" = "$protected" ]; then
    refuse "protected system path: $protected"
  fi
done

if [ -L "$DEST" ]; then
  refuse "install root is a symlink: $DEST"
fi
if [ -e "$ROOT_REAL" ] && [ ! -d "$ROOT_REAL" ]; then
  refuse "install root is not a directory: $ROOT_REAL"
fi
if [ -d "$ROOT_REAL/.git" ] || [ -f "$ROOT_REAL/.git" ]; then
  refuse "install root is a git checkout, not an install: $ROOT_REAL"
fi
if command -v mountpoint >/dev/null 2>&1 && [ -d "$ROOT_REAL" ] &&
   mountpoint -q -- "$ROOT_REAL"; then
  refuse "install root is a mountpoint: $ROOT_REAL"
fi

# Files the installer copied. A root without any of these is either already
# uninstalled or not ours.
TREE_TOP=(
  .github .gitignore .env.example .install-manifest
  ARCHITECTURE.md
  authgrab bin deploy docs extras tests
  cf-env.py CHANGELOG.md CONTRIBUTING.md install.sh uninstall.sh LICENSE
  Makefile mcp-camoufox.sh MONITOR.md MULTIAGENT.md pyproject.toml README.md
  RELEASE-CHECKLIST.md SCRIPTS.md SECURITY.md SESSION-GUARD.md
)

is_data_sidecar() {
  case "$1" in
    session-guard.db-*|session-guard.db.*|recipes.db-*|recipes.db.*) return 0 ;;
  esac
  return 1
}

is_known_top() {
  local name=$1
  case "$name" in
    .env|.env.*) [ "$name" = ".env.example" ] || return 0 ;;
    profiles|secrets|logs|snapshots|artifacts|browser|profile|cache|monitor-logs) return 0 ;;
    slots.json|session-guard.db|recipes.db) return 0 ;;
    .install-manifest) return 0 ;;
    opt)
      [ -d "$ROOT_REAL/opt/connect/session" ] ||
        [ -d "$ROOT_REAL/opt/connect/stock-profile" ] ||
        [ -d "$ROOT_REAL/opt/connect/live-feed" ]
      return
      ;;
    monitor)
      [ -d "$ROOT_REAL/monitor/scripts" ] ||
        [ -f "$ROOT_REAL/monitor/monitor.db" ]
      return
      ;;
    multiagent)
      [ -d "$ROOT_REAL/multiagent/agents" ] ||
        [ -f "$ROOT_REAL/multiagent/agents.json" ]
      return
      ;;
  esac
  is_data_sidecar "$name"
}

looks_like_install() {
  [ -f "$ROOT_REAL/opt/connect/camoufox-mcp.py" ] ||
    [ -f "$ROOT_REAL/deploy/user/camoufox-session.service" ]
}

# A root that a default uninstall already processed contains only kept data,
# plus opt/, monitor/ and multiagent/ when they still hold data. Refuse
# anything else, so a wrong --home cannot peel a directory apart entry by
# entry.
if [ -d "$ROOT_REAL" ] && ! looks_like_install; then
  for entry in "$ROOT_REAL"/* "$ROOT_REAL"/.[!.]* "$ROOT_REAL"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    base="${entry##*/}"
    if ! is_known_top "$base"; then
      refuse "$ROOT_REAL does not look like a camoufox-mcp install (found '$base')"
    fi
  done
fi

# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------
remove_entry() {
  local path=$1 label=$2
  [ -e "$path" ] || [ -L "$path" ] || return 0
  if [ "$DRY_RUN" = 1 ]; then
    say "would remove $label"
  else
    say "remove $label"
    rm -rf -- "$path"
  fi
}

prune_dir() {
  [ -d "$1" ] || return 0
  [ "$DRY_RUN" = 1 ] && return 0
  rmdir -- "$1" 2>/dev/null || true
}

# Stop the user units before the tree disappears: a running daemon would
# otherwise keep writing into a tree that is being removed.
if [ "$DO_SYSTEMCTL" = 1 ] && command -v systemctl >/dev/null 2>&1; then
  if [ "$DRY_RUN" = 1 ]; then
    say "would stop and disable camoufox-session, camoufox-monitor and camoufox-profile@*"
  else
    # list-unit-files covers enabled templates, list-units the running
    # profile instances; both are needed to stop everything cleanly.
    units="$(
      {
        systemctl --user list-unit-files 'camoufox-*.service' \
          'camoufox-*.timer' --no-legend --no-pager 2>/dev/null || true
        systemctl --user list-units --all 'camoufox-*' --no-legend \
          --no-pager 2>/dev/null || true
      } | awk '{print $1}' | sort -u
    )"
    for unit in $units; do
      say "systemctl --user disable --now $unit"
      systemctl --user disable --now "$unit" >/dev/null 2>&1 || true
    done
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
fi

if [ ! -e "$ROOT_REAL" ]; then
  say "nothing installed at $ROOT_REAL"
elif [ "$PURGE" = 1 ]; then
  remove_entry "$ROOT_REAL" "install root $ROOT_REAL (including data)"
else
  for name in "${TREE_TOP[@]}"; do
    remove_entry "$ROOT_REAL/$name" "tree/$name"
  done

  # opt/: the session directory (socket, profile, cookies, contexts) and any
  # legacy per-profile data stay; the Python tree goes.
  if [ -d "$ROOT_REAL/opt/connect" ]; then
    for entry in "$ROOT_REAL"/opt/connect/* "$ROOT_REAL"/opt/connect/.[!.]*; do
      [ -e "$entry" ] || [ -L "$entry" ] || continue
      base="${entry##*/}"
      case "$base" in
        session|stock-profile|live-feed|*.log) continue ;;
      esac
      remove_entry "$entry" "tree/opt/connect/$base"
    done
    prune_dir "$ROOT_REAL/opt/connect"
  fi
  prune_dir "$ROOT_REAL/opt"

  # monitor/: user scripts and the dashboard database stay; code and assets go.
  if [ -d "$ROOT_REAL/monitor" ]; then
    for entry in "$ROOT_REAL"/monitor/* "$ROOT_REAL"/monitor/.[!.]*; do
      [ -e "$entry" ] || [ -L "$entry" ] || continue
      base="${entry##*/}"
      case "$base" in
        scripts|monitor.db|monitor.db-*|monitor.db.*) continue ;;
      esac
      remove_entry "$entry" "tree/monitor/$base"
    done
  fi

  # multiagent/: the slot registry and guard state stay; the helper modules go.
  if [ -d "$ROOT_REAL/multiagent" ]; then
    for entry in "$ROOT_REAL"/multiagent/* "$ROOT_REAL"/multiagent/.[!.]*; do
      [ -e "$entry" ] || [ -L "$entry" ] || continue
      base="${entry##*/}"
      case "$base" in
        agents|agents.json|slots.json|.slots.lock|.orchestrator.json) continue ;;
      esac
      remove_entry "$entry" "tree/multiagent/$base"
    done
    prune_dir "$ROOT_REAL/multiagent"
  fi
fi

# Unit files and drop-ins. Even after `systemctl disable` a manually enabled
# symlink can survive, so the wants-directories are cleaned explicitly.
for name in camoufox-session.service camoufox-monitor.service \
            camoufox-profile@.service \
            camoufox-session.service.d camoufox-monitor.service.d \
            camoufox-profile@.service.d; do
  remove_entry "$UNITS_DIR/$name" "units/$name"
done
if [ -d "$UNITS_DIR" ]; then
  for wants in "$UNITS_DIR"/*.wants; do
    [ -d "$wants" ] || continue
    for link in "$wants"/camoufox-*; do
      [ -e "$link" ] || [ -L "$link" ] || continue
      remove_entry "$link" "units/${wants##*/}/${link##*/}"
    done
  done
fi

if [ "$DRY_RUN" = 1 ]; then
  say "dry-run complete; nothing changed"
elif [ "$PURGE" = 1 ]; then
  say "done (install root and data removed)"
elif [ ! -e "$ROOT_REAL" ]; then
  say "done (nothing installed)"
else
  say "done (code and units removed; profiles, cookies, secrets, state and logs kept)"
fi
