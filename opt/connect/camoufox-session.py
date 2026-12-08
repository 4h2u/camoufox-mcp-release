#!/usr/bin/env python3
"""Long-running Camoufox session with Marionette on CAMOUFOX_MARIONETTE_PORT (2828)
and BiDi on CAMOUFOX_BIDI_PORT (9222); a profile gets its own session dir and ports.

Launched by mcp-camoufox-connect.sh. Detaches so the MCP client's process-group
teardown does not take the browser down. Prints one stdout line, ``READY 2828``,
after Marionette's greeting is received and the remote-debugging port accepts
a connection. Anything else goes to stderr.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import os
import queue
import re
import signal
import subprocess
import select
import socket
import struct
import sys
import threading
from urllib.parse import unquote, urljoin, urlparse, urlsplit

import time
import traceback
import unicodedata
import warnings
from dataclasses import replace
from pathlib import Path
from collections import deque

try:  # Script-Run: opt/connect liegt auf sys.path
    from pathjail import PathJailError, assert_under, resolve_path
except ImportError:  # importlib-Tests
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parent))
    from pathjail import PathJailError, assert_under, resolve_path

from origin_policy import EGRESS_LIMITS, OriginPolicy, OriginPolicyError

try:  # Script-Run: opt/connect liegt auf sys.path
    import page_state
except ImportError:  # importlib-Tests
    import sys as _sys_page_state

    _sys_page_state.path.insert(0, str(Path(__file__).resolve().parent))
    import page_state

try:  # Script-Run: opt/connect liegt auf sys.path
    from redaction import (
        redact_headers,
        redact_obj,
        redact_text,
        redact_url as redact_url_public,
    )
except ImportError:  # importlib-Tests
    import sys as _sys_redaction
    _sys_redaction.path.insert(0, str(Path(__file__).resolve().parent))
    from redaction import (
        redact_headers,
        redact_obj,
        redact_text,
        redact_url as redact_url_public,
    )

try:  # Script-Run: opt/connect liegt auf sys.path
    from logsafe import strip_control_sequences, strip_control_sequences_obj
except ImportError:  # importlib-Tests
    import sys as _sys_logsafe

    _sys_logsafe.path.insert(0, str(Path(__file__).resolve().parent))
    from logsafe import strip_control_sequences, strip_control_sequences_obj

try:  # Script-Run: opt/connect liegt auf sys.path
    import challenge_mirror
except ImportError:  # importlib-Tests
    import sys as _sys_challenge_mirror

    _sys_challenge_mirror.path.insert(0, str(Path(__file__).resolve().parent))
    import challenge_mirror

# Mirror error paths reuse the module's text sanitizer.  Keeping the alias
# here (rather than duplicating the helper) also keeps redaction identical.
_clean_text = challenge_mirror._clean_text

try:  # Script-Run: opt/connect liegt auf sys.path
    import challenge_lease
except ImportError:  # importlib-Tests
    import sys as _sys_challenge_lease

    _sys_challenge_lease.path.insert(0, str(Path(__file__).resolve().parent))
    import challenge_lease

try:  # Script-Run: opt/connect liegt auf sys.path
    import mirror_host
except ImportError:  # importlib-Tests
    import sys as _sys_mirror_host

    _sys_mirror_host.path.insert(0, str(Path(__file__).resolve().parent))
    import mirror_host

try:  # Script-Run: opt/connect liegt auf sys.path
    import challenge_readiness
    import committed_wait
except ImportError:  # importlib-Tests
    import sys as _sys_committed_wait

    _sys_committed_wait.path.insert(0, str(Path(__file__).resolve().parent))
    import challenge_readiness
    import committed_wait

try:
    from artifacts import ArtifactError, UnsupportedArtifact, save_pdf, start_trace, stop_trace
except ImportError:  # importlib-Tests
    from artifacts import ArtifactError, UnsupportedArtifact, save_pdf, start_trace, stop_trace

try:
    import slots as slot_store
except ImportError:  # importlib-Tests
    import slots as slot_store

try:
    import registry_store
except ImportError:  # importlib-Tests
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parent))
    import registry_store

try:
    import version_pins
except ImportError:  # importlib-Tests
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parent))
    import version_pins

try:
    from capabilities import CapabilityError, CapabilityPolicy
except ImportError:  # importlib-Tests
    from capabilities import CapabilityError, CapabilityPolicy

ROOT = Path(os.environ.get("CAMOUFOX_SESSION_DIR") or (Path(__file__).resolve().parent / "session"))
PROFILE = ROOT / "profile"
PIDFILE = ROOT / "session.pid"
SOCK_PATH = ROOT / "session.sock"
CACHE = ROOT / "cache"
_MCP_HOME = Path(os.environ.get("CAMOUFOX_HOME") or Path.home() / ".local/share/camoufox-mcp")
BROWSER = Path(os.environ.get("CAMOUFOX_BIN") or _MCP_HOME / "browser/camoufox")
MARIONETTE_PORT = int(os.environ.get("CAMOUFOX_MARIONETTE_PORT", "2828"))
REMOTE_PORT = int(os.environ.get("CAMOUFOX_BIDI_PORT", "9222"))
PORT_TIMEOUT = 90.0
ARTIFACTS = ROOT / "artifacts"
ACTIVITY_FILE = ROOT / "last_activity"
# One navigation may retry, but never with a fresh 45 s budget each time:
# MCP clients give up at 45 s for open/goto and the watchdog must not see a
# 135 s silent worker. The whole navigation (all attempts) stays inside this.
NAV_BUDGET_S = 35.0
NAV_ATTEMPT_TIMEOUT_MS = 45_000


def navigation_budget() -> float:
    """Validated total navigation budget in seconds."""
    raw = os.environ.get("CAMOUFOX_NAV_BUDGET", "35")
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = NAV_BUDGET_S
    if value != value or value < 5 or value > 120:  # NaN or out of range
        return NAV_BUDGET_S
    return value


def touch_activity() -> None:
    try:
        tmp = ACTIVITY_FILE.with_suffix(".tmp")
        tmp.write_text(f"{time.time():.6f}\n")
        os.replace(tmp, ACTIVITY_FILE)
    except OSError:
        pass
# One capture deque per session, every entry carries its context_id and every
# reader filters on it (W5: the 200 slots are still shared, a very chatty
# context can evict a quiet one; accepted tradeoff for the small footprint).
NETWORK_CAP = 200
BODY_CAP = 262144
# Per-context init scripts are code for the page, not for this process. They
# are capped (bytes, UTF-8) and deliberately never persisted: contexts/index.json
# and <cid>.state.json stay free of consumer code and secrets.
INIT_SCRIPT_MAX_BYTES = 65536
INIT_SCRIPT_INVALID = "init_script must be a string up to 65536 bytes"
# Camoufox evaluates add_init_script in an isolated Xray world by default.
# Page-side instrumentations would be invisible there, so init scripts are only
# accepted when the operator opts into main-world mode. The "mw:" marker plus
# main_world_eval=True runs the script in the page's main world (all frames,
# before page JS); plain eval keeps the isolated world.
MAIN_WORLD_ENV = "CAMOUFOX_MAIN_WORLD"
MAIN_WORLD_PREFIX = "mw:"
INIT_SCRIPT_NO_MAIN_WORLD = (
    "init_script requires CAMOUFOX_MAIN_WORLD=1 "
    "(isolated world would not see page JS)"
)
# A max-size init script (65536 bytes) plus the JSON envelope does not fit into
# the old 64 KiB request line. 256 KiB leaves room for the command and id.
MAX_REQUEST_BYTES = 1 << 18

CONSOLE_CAP = 500
DIALOG_LOG_CAP = 50
DOWNLOAD_CAP = 50
CONSOLE_TEXT_CAP = 4000
DOWNLOAD_NAME_MAX = 120
STORAGE_VALUE_CAP = 4000
STORAGE_VALUE_MAX = 100000
STORAGE_KEY_MAX = 256


def main_world_enabled() -> bool:
    """True only for the explicit opt-in; the switch protects page JS."""
    return (os.environ.get(MAIN_WORLD_ENV) or "").strip() == "1"


CANVAS_PREF = "privacy.baselineFingerprintingProtection.overrides"
CANVAS_COVER = (
    "+CanvasImageExtractionPrompt,"
    "+CanvasExtractionBeforeUserInputIsBlocked,"
    "+CanvasExtractionFromThirdPartiesIsBlocked"
)

# pkgman.INSTALL_DIR is fixed at import from user_cache_dir(). Set this before
# importing camoufox so a missing compat flag cannot rmtree ~/.cache/camoufox.
os.environ["XDG_CACHE_HOME"] = str(CACHE)


def log(message: str) -> None:
    # No control sequences and no secrets in daemon logs. Both can arrive from
    # a page (title/console text) or from an exception that embeds a URL.
    text = redact_text(strip_control_sequences(message))
    sys.stderr.write(f"camoufox-session: {text}\n")
    sys.stderr.flush()

# Per-profile identity variants. Only used when CAMOUFOX_VARIANT is set (the
# profile wrapper does that), so the main daemon keeps its current fingerprint.
# GPU pairs must exist in Camoufox's recorded WebGL data (see webgl.py).
VARIANTS = (
    {"screen": (1920, 1080), "cores": 8, "gpu": ("Intel", "Intel(R) HD Graphics 400, or similar")},
    {"screen": (2560, 1440), "cores": 12, "gpu": ("NVIDIA Corporation", "GeForce GTX 980, or similar")},
    {"screen": (1366, 768), "cores": 4, "gpu": ("Intel", "Intel(R) HD Graphics, or similar")},
    {"screen": (1920, 1200), "cores": 16, "gpu": ("AMD", "Radeon R9 200 Series, or similar")},
)


def profile_variant() -> dict | None:
    name = (os.environ.get("CAMOUFOX_VARIANT") or "").strip()
    if not name:
        return None
    index = sum(ord(char) for char in name) % len(VARIANTS)
    return VARIANTS[index]


CANVAS_SEED_JS = r"""(function () {
  const seed = __SEED__;
  const jitter = (i) => ((Math.sin(seed + i * 0.0001) * 10000) % 1 + 1) % 1;
  const origGet = CanvasRenderingContext2D.prototype.getImageData;
  function perturbed(ctx, x, y, w, h) {
    const data = origGet.call(ctx, x, y, w, h);
    const px = data.data;
    for (let i = 0; i < px.length; i += 4 * 97) {
      px[i] = (px[i] + Math.floor(jitter(i) * 3)) & 255;
    }
    return data;
  }
  CanvasRenderingContext2D.prototype.getImageData = function (x, y, w, h) {
    return perturbed(this, x, y, w, h);
  };
  const origTo = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function (...args) {
    try {
      const ctx = this.getContext('2d');
      if (!ctx) return origTo.apply(this, args);
      const data = perturbed(ctx, 0, 0, this.width, this.height);
      const tmp = document.createElement('canvas');
      tmp.width = this.width; tmp.height = this.height;
      tmp.getContext('2d').putImageData(data, 0, 0);
      return origTo.apply(tmp, args);
    } catch (e) {
      return origTo.apply(this, args);
    }
  };
})();"""


def canvas_profile_script() -> str | None:
    """Stable per-profile canvas perturbation: same profile -> same hash."""
    name = (os.environ.get("CAMOUFOX_VARIANT") or "").strip()
    if not name:
        return None
    seed = sum(ord(char) * (index + 1) for index, char in enumerate(name)) % 100000
    return CANVAS_SEED_JS.replace("__SEED__", str(seed))


def canvas_mode() -> str:
    mode = os.environ.get("CAMOUFOX_CANVAS", "native")
    if mode not in ("native", "cover"):
        raise RuntimeError(f"invalid CAMOUFOX_CANVAS {mode!r}; expected native or cover")
    return mode

def headless_mode() -> bool:
    raw = os.environ.get("CAMOUFOX_HEADLESS", "1").strip().lower()
    if raw in ("1", "true", "yes", "headless"):
        return True
    if raw in ("0", "false", "no", "headed"):
        return False
    raise RuntimeError(f"invalid CAMOUFOX_HEADLESS {raw!r}; expected 1 or 0")



def _firefox_prefs() -> dict[str, object]:
    mode = canvas_mode()
    prefs: dict[str, object] = {
        "marionette.port": MARIONETTE_PORT,
        # The 2018 build ID is Firefox's resistFingerprinting spoof. Google
        # treats that as an automated browser and refuses the sign-in.
        "privacy.resistFingerprinting": False,
        "privacy.fingerprintingProtection": False,
    }
    if mode == "cover":
        prefs[CANVAS_PREF] = CANVAS_COVER
    # Headless browsers still open an audio stream on PulseAudio; mute them.
    if headless_mode():
        prefs["media.volume_scale"] = "0.0"
    log(f"canvas mode {mode}")
    return prefs


def screenshot_dest(path: str) -> Path:
    try:
        return reject_protected(resolve_path(path, [ROOT], base=ROOT))
    except (PathJailError, ValueError) as exc:
        raise ValueError("screenshot path is outside the session directory") from exc


def detach() -> None:
    """Double-fork into a new session. The starter process exits immediately."""
    if os.environ.get("CAMOUFOX_SESSION_FOREGROUND") == "1":
        PIDFILE.write_text(f"{os.getpid()}\n")
        return
    if os.fork() > 0:
        os._exit(0)
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    os.chdir(ROOT)
    os.umask(0o022)
    PIDFILE.write_text(f"{os.getpid()}\n")


def _ancestor_pids(pid: int) -> set[int]:
    skip = {pid}
    current = pid
    while current > 1:
        try:
            status = Path(f"/proc/{current}/status").read_text()
        except OSError:
            break
        ppid = 0
        for line in status.splitlines():
            if line.startswith("PPid:"):
                ppid = int(line.split()[1])
                break
        if ppid <= 0 or ppid in skip:
            break
        skip.add(ppid)
        current = ppid
    return skip


def profile_users(profile: Path) -> list[str]:
    """Browser processes whose cmdline names this profile."""
    needle = str(profile).encode()
    binary = str(BROWSER)
    skip = _ancestor_pids(os.getpid())
    found: list[str] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in skip:
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if b"-contentproc" in raw or needle not in raw:
            continue
        try:
            exe = os.readlink(entry / "exe")
        except OSError:
            exe = ""
        if exe != binary and binary.encode() not in raw:
            continue
        shown = raw.replace(b"\x00", b" ")[:180].decode("utf-8", "replace")
        found.append(f"pid {pid} exe={exe or '?'} cmd={shown}")
    return found


def profile_in_use(profile: Path) -> bool:
    return bool(profile_users(profile))


def clear_stale_locks(profile: Path) -> None:
    if profile_in_use(profile):
        return
    for name in ("lock", ".parentlock", "parent.lock"):
        path = profile / name
        if path.is_symlink() or path.exists():
            path.unlink()
            log(f"removed stale profile lock {path.name}")


def tcp_open(port: int, timeout: float = 1.0) -> str | None:
    for host in ("127.0.0.1", "::1"):
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except OSError:
            continue
        sock.close()
        return host
    return None


def marionette_greeting(timeout: float = 2.0) -> tuple[str, str]:
    """Match firefox-devtools-mcp's probe: any data is ready, close-after-connect is busy."""
    try:
        sock = socket.create_connection(("127.0.0.1", MARIONETTE_PORT), timeout=timeout)
    except OSError as exc:
        return "unreachable", str(exc)
    sock.settimeout(5.0)
    try:
        data = sock.recv(512)
    except TimeoutError:
        return "silent", "connected but no greeting within 5s"
    except OSError as exc:
        return "unreachable", str(exc)
    finally:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        sock.close()
    if data:
        return "ready", data.decode("utf-8", "replace").strip()
    return "busy", "connection closed without a greeting"


def listeners(port: int) -> list[str]:
    found: list[str] = []
    for name, ipv6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            lines = Path(name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or ":" not in parts[1]:
                continue
            ip_hex, port_hex = parts[1].split(":", 1)
            try:
                if int(port_hex, 16) != port:
                    continue
            except ValueError:
                continue
            if ipv6:
                addr = ip_hex
            else:
                raw = bytes.fromhex(ip_hex)
                addr = ".".join(str(b) for b in raw[::-1])
            found.append(f"{name} {addr} state={parts[3]}")
    return found


FINGERPRINT_JS = r"""() => {
  const out = {
    webdriver: navigator.webdriver,
    userAgent: navigator.userAgent,
    platform: navigator.platform,
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    hardwareConcurrency: navigator.hardwareConcurrency,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    locale: Intl.DateTimeFormat().resolvedOptions().locale,
    screen: {
      width: screen.width,
      height: screen.height,
      availWidth: screen.availWidth,
      availHeight: screen.availHeight,
      colorDepth: screen.colorDepth,
      pixelDepth: screen.pixelDepth,
    },
    url: String(location.href),
    title: String(document.title || ""),
    canvasDataURLs: [],
    canvasError: null,
    webglVendor: null,
    webglRenderer: null,
    webglError: null,
  };
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 240;
    canvas.height = 60;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      out.canvasError = "no 2d context";
    } else {
      const paint = () => {
        ctx.clearRect(0, 0, 240, 60);
        ctx.textBaseline = "top";
        ctx.font = "16px Arial";
        ctx.fillStyle = "#f60";
        ctx.fillRect(0, 0, 240, 60);
        ctx.fillStyle = "#069";
        ctx.fillText("camoufox-fp", 2, 2);
        ctx.strokeStyle = "rgba(120, 180, 30, 0.7)";
        ctx.beginPath();
        ctx.arc(120, 30, 20, 0, Math.PI * 2);
        ctx.stroke();
        return canvas.toDataURL();
      };
      out.canvasDataURLs.push(paint());
      out.canvasDataURLs.push(paint());
    }
    const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (!gl) {
      out.webglError = "no webgl context";
    } else {
      const ext = gl.getExtension("WEBGL_debug_renderer_info");
      if (!ext) {
        out.webglError = "WEBGL_debug_renderer_info unavailable";
      } else {
        out.webglVendor = String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL));
        out.webglRenderer = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
      }
    }
  } catch (err) {
    out.canvasError = String(err);
  }
  return out;
}"""


def hash_canvas(urls: object) -> tuple[str | None, str | None]:
    if not isinstance(urls, list):
        return None, None
    digests = []
    for item in urls[:2]:
        if not isinstance(item, str) or not item:
            digests.append(None)
            continue
        digests.append(hashlib.sha256(item.encode("utf-8")).hexdigest())
    while len(digests) < 2:
        digests.append(None)
    return digests[0], digests[1]


def _profile_pids(profile: Path) -> list[int]:
    """Pids of non-ancestor processes whose cmdline names this profile."""
    needle = str(profile).encode()
    skip = _ancestor_pids(os.getpid())
    pids: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in skip:
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if b"-contentproc" in raw or needle not in raw:
            continue
        try:
            if os.readlink(entry / "exe") != str(BROWSER):
                continue
        except OSError:
            continue
        pids.append(pid)
    return pids


def _socket_alive() -> bool:
    if not SOCK_PATH.exists():
        return False
    try:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(2.0)
        conn.connect(str(SOCK_PATH))
        conn.sendall(b'{"cmd":"probe"}\n')
        data = conn.recv(4096)
        conn.close()
        return b'"ok": true' in data or b'"ok":true' in data
    except OSError:
        return False


def reclaim_profile() -> None:
    """Take the profile back from a crashed or orphaned owner."""
    pids = _profile_pids(PROFILE)
    if not pids:
        return
    if _socket_alive():
        log("another daemon already answers on the socket; exiting")
        raise SystemExit(0)
    log(f"reclaiming profile from pids {pids}")
    for pid in pids:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGTERM)
    deadline = time.time() + 5
    while time.time() < deadline and _profile_pids():
        time.sleep(0.2)
    for pid in _profile_pids():
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
    for name in ("lock", ".parentlock", "parent.lock"):
        path = PROFILE / name
        with contextlib.suppress(OSError):
            if path.is_symlink() or path.exists():
                path.unlink()


def notify_systemd(state: str) -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.connect(address)
        sock.sendall(state.encode())
        sock.close()
    except OSError:
        pass

IDLE_TIMEOUT_MAX = 86400
DEFAULT_GUARD_DB = Path(os.environ.get("CAMOUFOX_GUARD_DB")
                         or _MCP_HOME / "session-guard.db")


def parse_idle_timeout(raw: str | None) -> float:
    """CAMOUFOX_IDLE_TIMEOUT in seconds. 0 disables. Invalid values become 0."""
    if raw is None:
        return 0.0
    text = raw.strip()
    if not text:
        return 0.0
    try:
        value = int(text, 10)
    except (TypeError, ValueError):
        log(f"CAMOUFOX_IDLE_TIMEOUT {raw!r} invalid; using 0")
        return 0.0
    if value < 0 or value > IDLE_TIMEOUT_MAX:
        log(f"CAMOUFOX_IDLE_TIMEOUT {raw!r} outside 0..{IDLE_TIMEOUT_MAX}; using 0")
        return 0.0
    return float(value)


def idle_due(last_activity: float, now: float, timeout: float) -> bool:
    if timeout <= 0:
        return False
    return now - last_activity >= timeout


MAX_CONTEXTS_DEFAULT = 16
MAX_CONTEXTS_LIMIT = 256
CONTEXT_IDLE_DEFAULT = 1800.0
CONTEXT_IDLE_MAX = 86400


def parse_max_contexts(raw: str | None) -> int:
    """CAMOUFOX_MAX_CONTEXTS. Invalid values fall back to the default 16."""
    if raw is None or not str(raw).strip():
        return MAX_CONTEXTS_DEFAULT
    try:
        value = int(str(raw).strip(), 10)
    except (TypeError, ValueError):
        log(f"CAMOUFOX_MAX_CONTEXTS {raw!r} invalid; using {MAX_CONTEXTS_DEFAULT}")
        return MAX_CONTEXTS_DEFAULT
    if value < 1 or value > MAX_CONTEXTS_LIMIT:
        log(
            f"CAMOUFOX_MAX_CONTEXTS {raw!r} outside 1..{MAX_CONTEXTS_LIMIT}; "
            f"using {MAX_CONTEXTS_DEFAULT}"
        )
        return MAX_CONTEXTS_DEFAULT
    return value


def parse_context_idle(raw: str | None) -> float:
    """CAMOUFOX_CONTEXT_IDLE_S. 0 disables; invalid values disable too."""
    if raw is None or not str(raw).strip():
        return CONTEXT_IDLE_DEFAULT
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        log(f"CAMOUFOX_CONTEXT_IDLE_S {raw!r} invalid; reaper disabled")
        return 0.0
    if value != value or value < 0 or value > CONTEXT_IDLE_MAX:  # NaN or out of range
        log(
            f"CAMOUFOX_CONTEXT_IDLE_S {raw!r} outside 0..{CONTEXT_IDLE_MAX}; "
            "reaper disabled"
        )
        return 0.0
    return value


def profile_name_from_env() -> str:
    name = (os.environ.get("CAMOUFOX_PROFILE") or "").strip()
    if name:
        return name
    # Profile-Daemons setzen nur CAMOUFOX_SESSION_DIR; der Verzeichnisname ist das Profil.
    if ROOT.parent.name == "profiles":
        return ROOT.name
    return "session"

DAEMON_VERSION = "1"
_REGISTRY_NAME_MAX = 64
_REGISTRY_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]")


def registry_filename(name: object) -> str:
    """Ein Dateiname unter registry/: nur [A-Za-z0-9_.-], höchstens 64 Zeichen."""
    text = name.strip() if isinstance(name, str) else ""
    cleaned = _REGISTRY_UNSAFE.sub("_", text)
    if cleaned in {"", ".", ".."}:
        cleaned = "session"
    room = _REGISTRY_NAME_MAX - len(".json")
    if len(cleaned) > room:
        cleaned = cleaned[:room]
    if cleaned in {"", ".", ".."}:
        cleaned = "session"
    return cleaned + ".json"


def registry_file(name: str, profile: str | None = None) -> Path:
    return registry_store.entry_path(profile or profile_name_from_env(), name)


def socket_present(socket: object) -> bool:
    """Nur Existenz der Socket-Datei. Kein Connect, kein PID-Check."""
    if not isinstance(socket, str) or not socket.strip():
        return False
    try:
        return Path(socket).exists()
    except OSError:
        return False


def _registry_paths() -> list[Path]:
    directory = ROOT / "registry"
    try:
        if not directory.is_dir():
            return []
        return sorted(path for path in directory.glob("*.json") if path.is_file())
    except OSError as exc:
        log(f"registry list failed: {exc}")
        return []


def _load_registry_file(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        log(f"registry skip {path.name}: {exc}")
        return None
    if not isinstance(data, dict):
        log(f"registry skip {path.name}: not an object")
        return None
    return data


def _annotate_registry(data: dict) -> dict:
    item = dict(data)
    present = socket_present(item.get("socket"))
    item["socket_present"] = present
    # PID ist nur informativ. stale heisst: die Socket-Datei fehlt.
    item["stale"] = not present
    return item


def _started_sort_key(entry: dict) -> tuple:
    value = entry.get("started_at")
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return (2, 0.0, "")
    if isinstance(value, (int, float)):
        return (0, float(value), "")
    return (1, 0.0, value)


def read_registry() -> list[dict]:
    try:
        entries = [_annotate_registry(entry) for entry in registry_store.read_entries()]
    except Exception as exc:
        log(f"registry read failed: {exc}")
        return []
    entries.sort(key=_started_sort_key)
    return entries


def _write_registry_file(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    os.close(fd)
    try:
        os.replace(tmp, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def write_registry(session: "Session | None" = None) -> Path | None:
    try:
        name = profile_name_from_env()
        idle = parse_idle_timeout(os.environ.get("CAMOUFOX_IDLE_TIMEOUT"))
        started = time.time()
        if session is not None:
            name = session.profile_name or name
            idle = session.idle_timeout
            started = session.started_at
        profile = name
        legacy = ROOT / "registry"
        try:
            registry_store.migrate_from(legacy, profile)
            if legacy.is_dir():
                legacy.rename(ROOT / "registry.legacy")
                log(f"registry legacy moved to {legacy}.legacy")
        except Exception as exc:
            log(f"registry migrate failed: {exc}")
        payload = {
            "name": name,
            "socket": str(SOCK_PATH),
            "pid": os.getpid(),
            "version": DAEMON_VERSION,
            "started_at": started,
            "idle_timeout": idle,
            "headless": headless_mode(),
        }
        path = registry_store.write_entry(profile, payload)
        if session is not None:
            session.registry_file = path
        return path
    except Exception as exc:
        log(f"registry write failed: {exc}")
        return None


def remove_registry(session: "Session | None" = None) -> None:
    path = getattr(session, "registry_file", None) if session is not None else None
    if path is None:
        name = session.profile_name if session is not None else profile_name_from_env()
        path = registry_file(name)
    try:
        if path.is_symlink() or path.exists():
            path.unlink()
    except OSError as exc:
        log(f"registry cleanup failed: {exc}")


def registry_prune() -> list[str]:
    try:
        return registry_store.prune()
    except Exception as exc:
        log(f"registry prune failed: {exc}")
        return []


def cmd_registry(_session: "Session", _msg: dict) -> dict:
    return {"ok": True, "entries": read_registry()}


def cmd_registry_prune(_session: "Session", _msg: dict) -> dict:
    return {"ok": True, "removed": registry_prune()}



def guard_db_from_env() -> Path:
    raw = (os.environ.get("CAMOUFOX_GUARD_DB") or "").strip()
    return Path(raw) if raw else DEFAULT_GUARD_DB


def profile_leased(profile: str, db_path: Path | None) -> bool:
    """True when an active lease belongs to an account on this profile.

    A missing database is not leased. A read error is treated as leased so a
    locked guard DB cannot evict a live lease. No exception leaves this function.
    """
    if db_path is None:
        return False
    try:
        if not db_path.is_file():
            return False
    except OSError:
        return False
    try:
        import sqlite3

        uri = db_path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=0.3)
        try:
            conn.execute("PRAGMA query_only = ON")
            row = conn.execute(
                """
                SELECT 1
                  FROM guard_lease AS lease
                  JOIN guard_account AS account
                    ON account.account = lease.account
                 WHERE lease.active = 1
                   AND account.profile = ?
                 LIMIT 1
                """,
                (profile,),
            ).fetchone()
        finally:
            conn.close()
    except Exception:
        return True
    return row is not None


def idle_evict_blocked(session: "Session", now: float) -> str | None:
    with session.state_lock:
        timeout = session.idle_timeout
        last = session.last_activity
        ready = session.ready
        starting = session.starting
        current = session.current_cmd
    if not ready or starting:
        return "not-ready"
    if current is not None:
        return "busy"
    if session.pending_dialog is not None:
        return "dialog"
    if not idle_due(last, now, timeout):
        return "active"
    if profile_leased(session.profile_name, session.guard_db):
        return "leased"
    return None


def request_idle_eviction(session: "Session") -> None:
    """Watchdog side: decide only. The worker thread performs the save."""
    if idle_evict_blocked(session, time.time()) is not None:
        return
    session.idle_evict.set()


def perform_idle_eviction(session: "Session") -> None:
    """Worker side: re-check, persist, then let the existing shutdown path run."""
    session.idle_evict.clear()
    now = time.time()
    if idle_evict_blocked(session, now) is not None:
        return
    with session.state_lock:
        last = session.last_activity
        timeout = session.idle_timeout
        profile = session.profile_name
    log(
        f"idle eviction: profile={profile} "
        f"idle={now - last:.0f}s timeout={timeout:.0f}s"
    )
    try:
        for state in list(getattr(session, "contexts", {}).values()):
            save_context_state(state, "idle")
        save_cookies(session, "shutdown")
    finally:
        session.stop.set()


def context_reap_due(state: "ContextState", now: float, idle_s: float) -> bool:
    """Whether one context is empty and idle enough to close.

    Only empty contexts are eligible: a context with an open page may be in
    the middle of a user flow even when no command arrived recently.
    """
    if idle_s <= 0 or state.id == "default":
        return False
    if getattr(state, "trace_active", False):
        return False
    # Use the live context, not the cached page list: a stale cache can either
    # hide a real page (reaping a live slot) or keep a dead one alive.
    try:
        live_pages = list(state.context.pages)  # type: ignore[attr-defined]
    except Exception:
        # Cannot prove the context is empty: do not reap.
        return False
    if live_pages:
        return False
    last = getattr(state, "last_activity", state.created_at)
    return idle_due(last, now, idle_s)


def reap_contexts(session: "Session", now: float | None = None) -> list[str]:
    """Ids that the worker may close now (decision only, no Playwright)."""
    idle_s = float(getattr(session, "context_idle_s", 0.0) or 0.0)
    if idle_s <= 0 or session.pending_dialog is not None:
        return []
    moment = time.time() if now is None else now
    current = session.current_context_id
    with session.context_lock:
        candidates = [
            cid for cid, state in session.contexts.items()
            if cid != current and cid not in session.closing
            and context_reap_due(state, moment, idle_s)
        ]
    return sorted(candidates)


def perform_context_reap(session: "Session") -> dict[str, object] | None:
    """Worker side: close at most one idle context per call."""
    due = reap_contexts(session)
    if not due:
        return None
    cid = due[0]
    try:
        reply = cmd_session_close(session, {"cmd": "session-close", "session_id": cid})
    except Exception as exc:
        log(f"idle context reap failed for {cid}: {type(exc).__name__}: {exc}")
        return None
    if reply.get("ok"):
        session.reaped_contexts += 1
        log(f"idle context reaped: {cid} ({session.context_idle_s:.0f}s)")
    return reply


def watchdog_loop(session: "Session") -> None:
    """Feed systemd while the worker is responsive.

    During startup the browser launch can take longer than the watchdog window,
    so ping unconditionally until READY. Afterwards the worker refreshes the
    heartbeat on every idle iteration; a command stuck inside Playwright stops
    refreshing it, which is exactly when systemd should restart us.
    """
    while not session.stop.wait(10):
        if session.starting:
            notify_systemd("WATCHDOG=1")
            continue
        with session.state_lock:
            age = time.time() - session.heartbeat
            current = session.current_cmd
            started = session.current_started
            now = time.time()
        # goto/open block inside Playwright but have their own total budget.
        # Keep the heartbeat fresh for that bounded window so the watchdog
        # distinguishes "slow bounded navigation" from "worker stopped".
        if (
            current in ("goto", "open")
            and started
            and now - started < navigation_budget() + phase_wait_grace_s() + 5.0
        ):
            with session.state_lock:
                session.heartbeat = now
            age = 0.0
        limit = float(os.environ.get("CAMOUFOX_WATCHDOG_AGE", "30"))
        if age < limit:
            with session.state_lock:
                session.stalled = False
                session.stall_logged = False
            notify_systemd("WATCHDOG=1")
        else:
            with session.state_lock:
                session.stalled = True
                should_log = not session.stall_logged
                session.stall_logged = True
            if should_log:
                log(
                    f"worker stalled: heartbeat {age:.0f}s old "
                    f"(limit {limit:.0f}s); not feeding the watchdog"
                )
        # Playwright objects are thread-bound; the worker applies the flag.
        request_idle_eviction(session)


def _active_phase_snapshot(session: "Session") -> dict:
    """Last observed phase of the active tab, without touching Playwright.

    Called by ``health`` (also from the socket fast path), so it must only
    read plain session state.  An observation is refreshed by ``probe
    op=phase``, ``wait``, ``solve`` and actions, never here.
    """
    try:
        page = session.pages.get(session.active_id)
        if page is None:
            return {}
        row = (getattr(session, "page_phases", {}) or {}).get(_page_key(page))
        return row if isinstance(row, dict) else {}
    except Exception:
        return {}


def health(session: "Session") -> dict:
    now = time.time()
    with session.state_lock:
        age = now - session.heartbeat
        current = session.current_cmd
        started = session.current_started
        ready = session.ready
        pages = list(session.page_cache)
        last_activity = session.last_activity
        idle_timeout = session.idle_timeout
        cooldowns = dict(session.host_cooldown)
        soft_403 = list(getattr(session, "soft_403", ()))
        last_burn_clear = getattr(session, "last_burn_clear", None)
    burned = sorted(host for host, until in cooldowns.items() if until > now)
    # An agent that sees only a host name cannot tell whether waiting 20 s is
    # enough or whether the egress is burned for half an hour.
    burned_hosts = [
        {"host": host, "retry_after_s": round(cooldowns[host] - now, 1)}
        for host in burned
    ]
    browser_version = None
    try:
        browser = getattr(session.context, "browser", None)
        if browser is not None:
            browser_version = browser.version
    except Exception:
        browser_version = None
    if not browser_version:
        browser_version = profile_browser_version()
    phase_row = _active_phase_snapshot(session)
    return {
        "ok": True,
        "browser_version": browser_version,
        "ready": ready,
        "burned": burned,
        "burned_hosts": burned_hosts,
        "soft_403": soft_403,
        "phase_transitions": list(getattr(session, "phase_transitions", ())),
        "last_burn_clear": last_burn_clear,
        "heartbeat_age_ms": int(age * 1000),
        "current_cmd": current,
        "cmd_age_ms": int((now - started) * 1000) if started else None,
        "pages": pages,
        "active": session.active_id,
        "bidi": session.bidi_state,
        "headless": headless_mode(),
        "features": list(DAEMON_FEATURES),
        "challenge": getattr(session, "challenge", None),
        "phase": phase_row.get("phase"),
        "phase_reason": phase_row.get("reason"),
        "phase_committed": phase_row.get("committed"),
        "phase_quiet_ms": phase_row.get("quiet_ms"),
        "phase_generation": phase_row.get("generation"),
        "context_count": len(getattr(session, "contexts", {})),
        "max_contexts": getattr(session, "max_contexts", MAX_CONTEXTS_DEFAULT),
        "context_idle_s": getattr(session, "context_idle_s", 0.0),
        "contexts_reaped": getattr(session, "reaped_contexts", 0),
        "stalled": getattr(session, "stalled", False),
        "egress_limits": list(EGRESS_LIMITS),
        "pins": version_pins.pin_report(),
        "doctor": version_pins.doctor(
            browser_version=browser_version,
            binary=str(BROWSER),
            binary_present=BROWSER.is_file(),
            telemetry_supported=getattr(session, "telemetry_supported", None),
        ),
        "contexts": [
            {
                "id": state.id,
                "name": state.name,
                "pages": len(state.page_cache),
                "idle_s": round(now - getattr(state, "last_activity", now), 1),
            }
            for state in getattr(session, "contexts", {}).values()
        ],
        "idle_timeout": idle_timeout,
        "idle_since_s": now - last_activity,
        "leased": profile_leased(session.profile_name, session.guard_db),
        **_dialog_status(session),
    }


class Session:
    def __init__(self) -> None:
        self.stop = threading.Event()
        self.requests: queue.Queue = queue.Queue()
        self.context = None
        self.cm = None
        # True: telemetry=False accepted. False: older Camoufox fell back with
        # a warning. None: launch() has not completed yet.
        self.telemetry_supported: bool | None = None
        self.page_events: list[dict] = []
        self.page_lock = threading.Lock()
        self.pages: dict[int, object] = {}
        # Pages whose final document was denied (or could not be closed):
        # `_sync_pages` must not re-register them under a fresh id.
        self.denied_pages: set[str] = set()
        self.next_page_id = 1
        self.active_id: int | None = None
        self.served = threading.Event()
        # One deque for the whole session; every entry is tagged with its
        # context_id and `network` filters on it. Before, the deque was swapped
        # per context, so entries disappeared while another context was active,
        # and contexts created by session-create were never captured at all.
        self.network: deque = deque(maxlen=NETWORK_CAP)
        self.network_seq = 0
        # S9: written and pruned only, nothing reads this yet. Do not build
        # wait/settle logic on it before it has a reader.
        self.net_activity: dict[str, float] = {}
        self.console: dict[str, list[dict[str, object]]] = {}
        self.console_attached: set[str] = set()
        self.heartbeat = time.time()
        self.current_cmd: str | None = None
        self.current_started = 0.0
        self.last_activity = time.time()
        self.idle_timeout = parse_idle_timeout(os.environ.get("CAMOUFOX_IDLE_TIMEOUT"))
        self.max_contexts = parse_max_contexts(os.environ.get("CAMOUFOX_MAX_CONTEXTS"))
        self.context_idle_s = parse_context_idle(
            os.environ.get("CAMOUFOX_CONTEXT_IDLE_S")
        )
        self.capabilities = CapabilityPolicy.from_env()
        self.profile_name = profile_name_from_env()
        self.started_at = time.time()
        self.registry_file: Path | None = None
        self.guard_db = guard_db_from_env()
        self.idle_evict = threading.Event()
        # Contexts currently being closed. Concurrent close calls must not
        # both tear down a context.
        self.closing: set[str] = set()
        self.context_lock = threading.Lock()
        self.reaped_contexts = 0
        self.stalled = False
        self.stall_logged = False
        self.ready = False
        self.starting = True
        self.state_lock = threading.Lock()
        self.page_cache: list[dict[str, object]] = []
        self.bidi_state = "unknown"
        self.host_last: dict[str, float] = {}
        self.host_cooldown: dict[str, float] = {}
        # Audit trail for burn-clear: probe shows the last one so an agent can
        # see that a cooldown was lifted and by whom, not just that it is gone.
        self.last_burn_clear: dict[str, object] | None = None
        self.host_failed_at: dict[str, float] = {}
        # A 403 can be a rendered SPA document, not a ban. These entries are
        # what `probe.soft_403` shows so an agent can tell the two apart.
        self.soft_403: deque = deque(maxlen=SOFT_403_HISTORY)
        self.sock_ino: int | None = None
        # No session-wide bearer: auth caches live on ContextState only, so one
        # agent's Authorization header cannot reach another agent's `token`.
        self.cookies_dirty = False
        self.cookie_lock = threading.Lock()
        self.cookie_event = threading.Event()
        self.cookie_pending: tuple[bytes, str] | None = None
        self.cookie_writer: threading.Thread | None = None
        self.cookies_saved_at = 0.0
        self.contexts: dict[str, ContextState] = {}
        self.challenge: dict | None = None
        # Loopback mirror host: starts one server per surfaced challenge and
        # forwards input through ``mirror_bridge`` (owner thread only).
        self.mirror_host = mirror_host.MirrorHost.from_env()
        # Lease capability per running mirror key.  Values never leave this
        # process and are not logged; the mirror URL is the human capability.
        self.mirror_leases: dict[tuple[str, int, str], dict[str, Any]] = {}
        # New pages/popups reported by Playwright listeners.  Appends happen on
        # the browser event thread; the dispatcher drains the deque on its own
        # thread and only then touches the challenge watcher (Playwright objects
        # stay thread-affine to the dispatcher).
        self.challenge_events: deque = deque(maxlen=64)
        self.challenge_listeners: set[str] = set()
        # Pages the agent opened explicitly.  They are bound for lineage but do
        # not get a ticket of their own: the caller already owns that tab.
        self.challenge_owned: set[str] = set()
        # Public phase snapshot per page key and a bounded cross-page log for
        # `probe`/monitoring.  Bodies never enter either structure.
        self.page_phases: dict[str, dict] = {}
        # Continuous per-page observer (response tracker + state machine), so a
        # phase can change after an action without another navigation.
        self.page_observers: dict[str, object] = {}
        # One generation per page navigation.  A late response/probe of an old
        # generation is dropped instead of updating the current phase.
        self.phase_generations: dict[str, int] = {}
        self.phase_transitions: deque = deque(maxlen=50)
        self.current_context_id = "default"
        self.cookie_jar: Path | None = None
        raw_policy = (os.environ.get("CAMOUFOX_DIALOG_POLICY") or "auto").strip().lower()
        self.dialog_policy = raw_policy or "auto"
        self.pending_dialog: dict | None = None
        self.dialog_log: list[dict] = []
        self.dialog_attached: set[str] = set()
        self.ref_epoch = 0
        self.downloads: list[dict[str, object]] = []
        self.download_attached: set[str] = set()


def browser_alive(session: Session) -> tuple[bool, str]:
    context = session.context
    if context is None:
        return False, "no browser context"
    try:
        browser = context.browser
        if browser is not None and not browser.is_connected():
            return False, "playwright browser disconnected"
    except Exception as exc:
        return False, f"playwright browser check failed: {exc}"
    # launch_persistent_context leaves context.browser as None, and the
    # Playwright driver stays connected after the browser process exits.
    # Without this check the daemon pid stays up and the wrapper waits
    # forever for a READY line that will never come.
    if not profile_users(PROFILE):
        return False, "camoufox process exited"
    return True, "ok"


def profile_browser_version() -> str | None:
    """Firefox build version from the persistent profile, if documented.

    ``launch_persistent_context`` leaves ``context.browser`` as ``None`` in
    this Camoufox build, so ``browser.version`` is not available for the main
    daemon. Firefox writes ``LastVersion`` into the profile's
    ``compatibility.ini``; that is enough to compare the browser major with
    the pin in ``version_pins``.
    """
    try:
        text = (PROFILE / "compatibility.ini").read_text(errors="replace")
    except OSError:
        return None
    match = re.search(r"^LastVersion=([0-9][0-9A-Za-z._-]*)", text, re.MULTILINE)
    if match is None:
        return None
    return match.group(1).split("_", 1)[0]


class ContextState:
    """Ein Browser-Kontext mit eigenem Cookie-Jar, Pages und Cookie-Datei."""

    def __init__(self, cid: str, name: str, context: object) -> None:
        self.id = cid
        self.name = name
        self.context = context
        self.pages: dict[int, object] = {}
        self.next_page_id = 1
        self.active_id: int | None = None
        self.page_cache: list[dict[str, object]] = []
        self.page_events: list[dict] = []
        self.console: dict[str, list[dict[str, object]]] = {}
        self.console_attached: set[str] = set()
        self.download_attached: set[str] = set()
        self.cookies_dirty = False
        self.cookies_saved_at = 0.0
        self.cookie_jar: Path | None = None
        self.bidi_state = "unknown"
        self.created_at = time.time()
        self.net_policy: dict[str, list[str]] = {
            "allowed_origins": [],
            "blocked_origins": [],
            "block_resources": [],
        }
        self.net_policy_routed = False
        # Compiled lazily and invalidated by a signature of the policy. The
        # request route runs for every subresource, so rebuilding the pattern
        # list per request would be wasteful.
        self.egress_cache: tuple[str, OriginPolicy] | None = None
        self.nav_guarded = False
        self.last_activity = time.time()
        self.trace_active = False
        # Proxy of this context (explicit or CAMOUFOX_PROXY default), persisted
        # in the context index so restore_context can reapply it (S10).
        self.proxy: dict | None = None
        # Init scripts live only in Playwright: count/bytes for replies and
        # logs, never the source. A daemon restart loses them on purpose.
        self.init_scripts = 0
        self.init_script_bytes = 0
        # One ticket registry/gate per context: a challenge popup in context A
        # must never pause an agent in context B.
        self.challenge_watcher = challenge_lease.ContextChallengeWatcher(cid)


class InitScriptError(RuntimeError):
    """An init script could not be attached; the message is safe to return."""


def bind_default_context(session: "Session") -> None:
    """Default-Kontext an die bestehenden Session-Felder haengen."""
    state = ContextState("default", "default", session.context)
    state.pages = session.pages
    state.next_page_id = session.next_page_id
    state.active_id = session.active_id
    state.page_cache = session.page_cache
    state.page_events = session.page_events
    state.console = session.console
    state.console_attached = session.console_attached
    state.download_attached = session.download_attached
    state.cookies_dirty = session.cookies_dirty
    state.cookies_saved_at = session.cookies_saved_at
    state.cookie_jar = getattr(session, "cookie_jar", None) or COOKIE_JAR
    session.cookie_jar = state.cookie_jar
    state.bidi_state = session.bidi_state
    session.contexts["default"] = state
    session.current_context_id = "default"
    load_persisted_net_policy(state)
    _install_challenge_events(session, state)


def _capture_context(session: "Session") -> None:
    state = session.contexts.get(session.current_context_id)
    if state is None:
        return
    state.context = session.context
    state.pages = session.pages
    state.next_page_id = session.next_page_id
    state.active_id = session.active_id
    state.page_cache = session.page_cache
    state.page_events = session.page_events
    state.console = session.console
    state.console_attached = session.console_attached
    state.download_attached = session.download_attached
    state.cookies_dirty = session.cookies_dirty
    state.cookies_saved_at = session.cookies_saved_at
    state.cookie_jar = session.cookie_jar
    state.bidi_state = session.bidi_state


def _apply_context(session: "Session", state: ContextState) -> None:
    previous = str(getattr(session, "current_context_id", "default") or "default")
    if previous != str(state.id):
        # Page ids and the lease store are context-local.  A mirror of the
        # context we leave behind must not keep a loopback server (and its
        # capability) alive until the idle TTL.
        _stop_context_mirrors(session, previous, reason="context-switch")
    session.context = state.context
    session.pages = state.pages
    session.next_page_id = state.next_page_id
    session.active_id = state.active_id
    session.page_cache = state.page_cache
    session.page_events = state.page_events
    # network/network_seq/net_activity stay session-wide; swapping them hid
    # the other contexts' entries and reset the sequence counter.
    session.console = state.console
    session.console_attached = state.console_attached
    session.download_attached = state.download_attached
    session.cookies_dirty = state.cookies_dirty
    session.cookies_saved_at = state.cookies_saved_at
    session.cookie_jar = state.cookie_jar
    session.bidi_state = state.bidi_state


def activate_context(session: "Session", cid: str) -> ContextState:
    if cid not in session.contexts:
        restored = restore_context(session, cid)
        if restored is None:
            raise RuntimeError(f"unknown session {cid!r}")
        return restored
    if cid == session.current_context_id:
        return session.contexts[cid]
    _capture_context(session)
    state = session.contexts[cid]
    _apply_context(session, state)
    session.current_context_id = cid
    return state


def pick_page(context, wait_s: float = 8.0):
    deadline = time.monotonic() + wait_s
    last = []
    while True:
        try:
            pages = list(context.pages)
        except Exception as exc:
            raise RuntimeError(f"context.pages failed: {exc}") from exc
        last = pages
        for page in pages:
            if "example.com" in (page.url or ""):
                return page, pages
        if time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    for page in reversed(last):
        url = page.url or ""
        if url and url != "about:blank":
            return page, last
    if last:
        return last[-1], last
    return None, last


MARIONETTE_JS = r"""
return (function () {
  const out = {
    webdriver: navigator.webdriver,
    userAgent: navigator.userAgent,
    platform: navigator.platform,
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    hardwareConcurrency: navigator.hardwareConcurrency,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    locale: Intl.DateTimeFormat().resolvedOptions().locale,
    screen: {
      width: screen.width,
      height: screen.height,
      availWidth: screen.availWidth,
      availHeight: screen.availHeight,
      colorDepth: screen.colorDepth,
      pixelDepth: screen.pixelDepth,
    },
    url: String(location.href),
    title: String(document.title || ""),
    canvasDataURLs: [],
    canvasError: null,
    webglVendor: null,
    webglRenderer: null,
    webglError: null,
  };
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 240;
    canvas.height = 60;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      out.canvasError = "no 2d context";
    } else {
      const paint = () => {
        ctx.clearRect(0, 0, 240, 60);
        ctx.textBaseline = "top";
        ctx.font = "16px Arial";
        ctx.fillStyle = "#f60";
        ctx.fillRect(0, 0, 240, 60);
        ctx.fillStyle = "#069";
        ctx.fillText("camoufox-fp", 2, 2);
        ctx.strokeStyle = "rgba(120, 180, 30, 0.7)";
        ctx.beginPath();
        ctx.arc(120, 30, 20, 0, Math.PI * 2);
        ctx.stroke();
        return canvas.toDataURL();
      };
      out.canvasDataURLs.push(paint());
      out.canvasDataURLs.push(paint());
    }
    const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (!gl) {
      out.webglError = "no webgl context";
    } else {
      const ext = gl.getExtension("WEBGL_debug_renderer_info");
      if (!ext) {
        out.webglError = "WEBGL_debug_renderer_info unavailable";
      } else {
        out.webglVendor = String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL));
        out.webglRenderer = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
      }
    }
  } catch (err) {
    out.canvasError = String(err);
  }
  return out;
})();
"""


def _marionette_recv(sock: socket.socket) -> object:
    buf = b""
    while b":" not in buf:
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("marionette closed before a length")
        buf += chunk
        if len(buf) > 20:
            raise RuntimeError("marionette length missing")
    length = int(buf[:-1])
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise RuntimeError("marionette closed mid-message")
        data += chunk
    try:
        return json.loads(data)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"marionette payload was not JSON: {exc}") from exc


def _marionette_cmd(sock: socket.socket, mid: int, name: str, params: dict) -> object:
    payload = json.dumps([0, mid, name, params]).encode()
    sock.sendall(b"%d:%s" % (len(payload), payload))
    reply = _marionette_recv(sock)
    if not isinstance(reply, list) or len(reply) < 4:
        raise RuntimeError(f"bad marionette reply for {name}: {reply!r}")
    if reply[2]:
        raise RuntimeError(f"{name} failed: {reply[2]}")
    return reply[3]


def _pack_fingerprint(raw: dict, pages: list, source: str) -> dict:
    first, second = hash_canvas(raw.get("canvasDataURLs"))
    screen = raw.get("screen") if isinstance(raw.get("screen"), dict) else {}
    return {
        "ok": True,
        "source": source,
        "pageUrl": raw.get("url"),
        "title": raw.get("title"),
        "pages": pages,
        "webdriver": raw.get("webdriver"),
        "userAgent": raw.get("userAgent"),
        "platform": raw.get("platform"),
        "language": raw.get("language"),
        "languages": raw.get("languages"),
        "timezone": raw.get("timezone"),
        "locale": raw.get("locale"),
        "hardwareConcurrency": raw.get("hardwareConcurrency"),
        "screen": screen,
        "canvasSha256": first,
        "canvasSha256Repeat": second,
        "canvasStable": first is not None and first == second,
        "canvasError": raw.get("canvasError"),
        "webglVendor": raw.get("webglVendor"),
        "webglRenderer": raw.get("webglRenderer"),
        "webglError": raw.get("webglError"),
    }


def marionette_fingerprint() -> dict:
    sock = socket.create_connection(("127.0.0.1", MARIONETTE_PORT), timeout=5)
    sock.settimeout(30)
    session_up = False
    pages: list[str] = []
    try:
        _marionette_recv(sock)
        _marionette_cmd(sock, 1, "WebDriver:NewSession", {"capabilities": {}})
        session_up = True
        handles = _marionette_cmd(sock, 2, "WebDriver:GetWindowHandles", {})
        if isinstance(handles, dict):
            handles = handles.get("value") or []
        if not isinstance(handles, list):
            raise RuntimeError(f"window handles were {type(handles).__name__}")
        for index, handle in enumerate(handles):
            _marionette_cmd(sock, 10 + index, "WebDriver:SwitchToWindow", {"handle": handle})
            url_obj = _marionette_cmd(sock, 100 + index, "WebDriver:GetCurrentURL", {})
            url = url_obj.get("value") if isinstance(url_obj, dict) else url_obj
            if not isinstance(url, str):
                url = "" if url is None else str(url)
            pages.append(url)
            if "example.com" in url:
                break
        raw_obj = _marionette_cmd(
            sock,
            200,
            "WebDriver:ExecuteScript",
            {"script": MARIONETTE_JS, "args": []},
        )
    finally:
        if session_up:
            with contextlib.suppress(Exception):
                _marionette_cmd(sock, 999, "WebDriver:DeleteSession", {})
        sock.close()
    raw = raw_obj.get("value") if isinstance(raw_obj, dict) else raw_obj
    if not isinstance(raw, dict):
        return {
            "ok": False,
            "error": f"marionette script returned {type(raw).__name__}",
            "pages": pages,
        }
    return _pack_fingerprint(raw, pages, "marionette")


def fingerprint(session: Session) -> dict:
    context = session.context
    playwright_error = None
    urls: list[str] = []
    if context is not None:
        try:
            page, pages = pick_page(context, wait_s=1.0)
            for item in pages:
                try:
                    urls.append(item.url)
                except Exception as exc:
                    urls.append(f"<url failed: {exc}>")
            if page is not None and any("example.com" in url for url in urls):
                raw = page.evaluate(FINGERPRINT_JS)
                if isinstance(raw, dict):
                    return _pack_fingerprint(raw, urls, "playwright")
                playwright_error = f"evaluate returned {type(raw).__name__}"
            else:
                playwright_error = "example.com tab not in the Playwright page list"
        except Exception as exc:
            playwright_error = f"{type(exc).__name__}: {exc}"
    try:
        result = marionette_fingerprint()
    except Exception as exc:
        return {
            "ok": False,
            "error": f"marionette: {type(exc).__name__}: {exc}",
            "playwrightError": playwright_error,
            "pages": urls,
        }
    if playwright_error:
        result["playwrightError"] = playwright_error
    if urls:
        result["playwrightPages"] = urls
    return result


def _probe_err(exc: BaseException) -> str:
    return strip_control_sequences(redact_text(f"{type(exc).__name__}: {exc}"))


def _probe_url(page) -> str:
    try:
        return strip_control_sequences(page.url or "")
    except Exception as exc:
        return strip_control_sequences(f"<url error: {_probe_err(exc)}>")


def _probe_try(label: str, fn) -> dict:
    try:
        return {"op": label, "ok": True, "value": fn()}
    except Exception as exc:
        return {"op": label, "ok": False, "error": _probe_err(exc)}


def _probe_inventory(session: Session) -> dict:
    context = session.context
    if context is None:
        return {"ok": False, "error": "no browser context", "pages": [], "events": []}
    pages = []
    pages_error = None
    try:
        for index, page in enumerate(list(context.pages)):
            title = _probe_try("title", page.title)
            pages.append({"index": index, "url": _probe_url(page), "title": title})
    except Exception as exc:
        pages_error = _probe_err(exc)
    with session.page_lock:
        events = list(session.page_events)
    contexts = None
    browser_error = None
    try:
        browser = context.browser
        if browser is None:
            contexts = None
            browser_error = "browser is None"
        else:
            contexts = []
            for index, ctx in enumerate(browser.contexts):
                contexts.append(
                    {
                        "index": index,
                        "same": ctx == context,
                        "urls": [_probe_url(page) for page in ctx.pages],
                    }
                )
    except Exception as exc:
        browser_error = _probe_err(exc)
    return {
        "ok": True,
        "pages": pages,
        "pagesError": pages_error,
        "events": events,
        "contexts": contexts,
        "browserError": browser_error,
    }


def probe(session: Session, msg: dict) -> dict:
    """Read-only liveness and metadata probe.

    No operation evaluates caller-supplied JavaScript, reads page text or
    touches storage. A bare ``probe`` answers ``health``; the socket fast path
    relies on that.
    """
    context = session.context
    if context is None:
        return {"ok": False, "error": "no browser context"}
    op = msg.get("op")
    if not op:
        # The socket fast path answers a bare probe with `health`; keep both
        # entry points identical so a probe without op is never an error.
        return health(session)
    if op == "doctor":
        # Explicit doctor alias: same read-only payload, with pins and the
        # actual browser/driver version in `doctor`.
        return health(session)
    if op in ("phase", "observe"):
        # Worker-side refresh of the continuous page observation.  A bare
        # `probe` (health) is answered by the socket thread and cannot touch
        # Playwright; this op evaluates the DOM on the worker thread.
        return _probe_phase(session, msg)
    if op == "frames":
        out = []
        for page in context.pages:
            frames = []
            try:
                frames = [
                    {"url": strip_control_sequences(f.url),
                     "name": normalize_name(f.name)}
                    for f in page.frames
                ]
            except Exception as exc:  # noqa: BLE001
                frames = [{"error": strip_control_sequences(str(exc))[:120]}]
            out.append({"url": _probe_url(page), "frames": frames})
        return {"ok": True, "pages": out}
    if op == "workers":
        pages_out = []
        for page in context.pages:
            workers = []
            try:
                workers = [
                    {"url": strip_control_sequences(str(getattr(w, "url", "") or ""))}
                    for w in page.workers
                ]
            except Exception as exc:  # noqa: BLE001
                workers = [{"error": strip_control_sequences(str(exc))[:120]}]
            frames = []
            try:
                frames = [
                    {"url": strip_control_sequences(f.url),
                     "name": normalize_name(f.name)}
                    for f in page.frames
                ]
            except Exception as exc:  # noqa: BLE001
                frames = [{"error": strip_control_sequences(str(exc))[:120]}]
            pages_out.append({"url": _probe_url(page), "workers": workers, "frames": frames})
        return {"ok": True, "pages": pages_out}
    if op == "inventory":
        return _probe_inventory(session)
    return {"ok": False, "error": f"unknown probe op {op!r}"}


UTILITY_LIMIT = (
    "utilityScript is undefined: Playwright cannot evaluate this page; "
    "page.goto does not re-initialize the utility world"
)


def _page_url(page: object) -> str:
    try:
        url = page.url  # type: ignore[attr-defined]
    except Exception:
        return ""
    return strip_control_sequences(url if isinstance(url, str) else "")


def _page_title(page: object) -> str:
    try:
        title = page.title()  # type: ignore[attr-defined]
    except Exception:
        return ""
    return strip_control_sequences(title if isinstance(title, str) else "")


def _page_key(page: object) -> str:
    impl = getattr(page, "_impl_obj", None)
    guid = getattr(impl, "_guid", None)
    if isinstance(guid, str) and guid:
        return guid
    return f"py:{id(page)}"


def _challenge_context_state(session: "Session") -> "ContextState | None":
    contexts = getattr(session, "contexts", None) or {}
    return contexts.get(getattr(session, "current_context_id", "default"))


def _challenge_watcher(session: "Session"):
    state = _challenge_context_state(session)
    return getattr(state, "challenge_watcher", None)


def _page_is_closed(page: object) -> bool:
    try:
        closed = getattr(page, "is_closed", None)
        if callable(closed):
            return bool(closed())
    except Exception:
        return True
    return False


# ---------------------------------------------------------------------------
# Automatic loopback mirror host
# ---------------------------------------------------------------------------

#: Neutral fields for a surface whose mirror could not be started.  The caller
#: still gets the surface; only the human view is missing.
_NO_MIRROR: dict[str, object] = {
    "mirror_url": None,
    "mirror_opened": False,
    "mirror_port": None,
    "mirror_token_required": True,
    "mirror_texture_fps": None,
}


def _mirror_host(session: object):
    """The session's mirror host, or ``None`` in a browser-free test fake."""
    return getattr(session, "mirror_host", None)


def _mirror_context_id(session: object) -> str:
    return str(getattr(session, "current_context_id", "default") or "default")


def _mirror_context_mismatch(
    session: "Session", payload: dict
) -> dict[str, object] | None:
    """Fail closed when a mirror from an inactive context is addressed.

    Page ids, the watcher and the lease store belong to the *active* context.
    A queued request must not silently hit a page with the same numeric id in
    another context.
    """
    expected = payload.get("context_id")
    if expected is None:
        return None
    current = _mirror_context_id(session)
    if str(expected) == current:
        return None
    return {
        "ok": False,
        "error_code": "mirror_context_mismatch",
        "error": "the mirror belongs to an inactive browser context",
        "human_required": True,
    }


def _mirror_lease_store(session: object) -> dict:
    store = getattr(session, "mirror_leases", None)
    if store is None:
        store = {}
        session.mirror_leases = store
    return store


def _start_mirror(
    session: "Session",
    page_id: object,
    frame_id: object,
    surface: dict[str, object],
    *,
    lease_token: object,
    challenge_id: object = None,
    lease_scope: str = "surface",
) -> dict[str, object]:
    """Start/reuse the loopback mirror for one surfaced frame.

    The reply is shaped for ``challenge-surface``/``attach-challenge`` and is
    added even when the server cannot start, so a mirror failure never turns a
    ready surface into a failed call.  The token is never logged.
    """
    host = _mirror_host(session)
    if host is None or not isinstance(lease_token, str) or not lease_token:
        return dict(_NO_MIRROR)
    if not isinstance(frame_id, str) or not frame_id:
        return dict(_NO_MIRROR)
    try:
        page_int = int(page_id)
    except (TypeError, ValueError):
        return dict(_NO_MIRROR)
    context_id = _mirror_context_id(session)
    key = host.key(context_id, page_int, frame_id)
    _mirror_lease_store(session)[key] = {
        "lease_token": lease_token,
        "challenge_id": challenge_id,
        "scope": lease_scope,
        "page_id": page_int,
        "frame_id": frame_id,
        "surface_id": surface.get("surface_id"),
    }
    try:
        fields = host.open(
            page_int,
            frame_id,
            surface=surface,
            context_id=context_id,
            lease_scope=lease_scope,
        )
    except Exception as exc:  # noqa: BLE001 - the surface stays usable
        _mirror_lease_store(session).pop(key, None)
        log(f"challenge mirror failed page={page_id} frame={frame_id}: "
            f"{type(exc).__name__}")
        return dict(_NO_MIRROR)
    # A port/flag is enough for the log; the URL path carries the capability.
    log(
        f"challenge mirror page={page_id} frame={frame_id} "
        f"port={fields.get('mirror_port')} "
        f"opened={fields.get('mirror_opened')} scope={lease_scope}"
    )
    return fields


def _stop_mirrors(session: "Session", page_id: object, *, reason: str = "") -> int:
    """Stop every mirror of one page (solved/cancel/dismiss/close)."""
    host = _mirror_host(session)
    if host is None:
        return 0
    try:
        count = host.close(page_id, context_id=_mirror_context_id(session),
                           reason=reason)
    except Exception as exc:  # noqa: BLE001
        log(f"challenge mirror stop failed page={page_id}: "
            f"{type(exc).__name__}")
        return 0
    store = _mirror_lease_store(session)
    pid = int(page_id)
    context_id = _mirror_context_id(session)
    for key in list(store):
        if key[0] == context_id and key[1] == pid:
            del store[key]
    if count:
        log(f"challenge mirror stopped page={page_id} count={count} "
            f"reason={reason or 'closed'}")
    return count


def _stop_context_mirrors(
    session: "Session", context_id: object, *, reason: str = ""
) -> int:
    """Stop every mirror of one context (switch/close), never another's."""
    host = _mirror_host(session)
    cid = str(context_id or "default")
    count = 0
    if host is not None:
        try:
            count = host.close_context(cid, reason=reason)
        except Exception as exc:  # noqa: BLE001
            log(f"challenge mirror context stop failed ctx={cid}: "
                f"{type(exc).__name__}")
    store = _mirror_lease_store(session)
    for key in list(store):
        if key[0] == cid:
            del store[key]
    if count:
        log(f"challenge mirror stopped ctx={cid} count={count} "
            f"reason={reason or 'context'}")
    return count


def _stop_ticket_mirrors(
    session: "Session", ticket: object, *, reason: str = ""
) -> int:
    """Stop the challenge target and its opener, including same-tab mirrors."""
    page_ids: set[int] = set()
    for value in (
        getattr(ticket, "page_id", None),
        getattr(ticket, "opener_page_id", None),
    ):
        try:
            if value is not None:
                page_ids.add(int(value))
        except (TypeError, ValueError):
            continue
    total = 0
    for page_id in page_ids:
        total += _stop_mirrors(session, page_id, reason=reason)
    return total


def _reap_mirrors(session: "Session", live_page_ids: object) -> int:
    """Stop mirrors of pages that vanished from ``session.pages``."""
    host = _mirror_host(session)
    if host is None:
        return 0
    try:
        live = {int(item) for item in live_page_ids}  # type: ignore[union-attr]
    except (TypeError, ValueError):
        return 0
    try:
        count = host.reap(live, context_id=_mirror_context_id(session))
    except Exception:  # noqa: BLE001
        return 0
    store = _mirror_lease_store(session)
    for key in list(store):
        if key[0] == _mirror_context_id(session) and key[1] not in live:
            del store[key]
    return count


def _pump_mirrors(session: "Session") -> None:
    """Let the owner thread execute queued mirror work; expire idle servers."""
    host = _mirror_host(session)
    if host is None:
        return
    try:
        host.bridge.drain(
            lambda kind, payload: _mirror_bridge_handler(session, kind, payload)
        )
    except Exception as exc:  # noqa: BLE001 - never kill the dispatcher
        log(f"challenge mirror bridge failed: {type(exc).__name__}")
    try:
        host.pump()
    except Exception:  # noqa: BLE001
        pass


def _mirror_bridge_handler(
    session: "Session", kind: str, payload: dict
) -> object:
    """Execute one mirror request on the daemon owner thread.

    This is the only place where mirror input touches Playwright.  The HTTP
    thread blocks in :class:`mirror_host.DaemonBridge`; the owner thread runs
    this handler with the same rules as ``challenge-input``.
    """
    if kind == "surface":
        return _mirror_current_surface(session, payload)
    if kind == "input":
        return _mirror_apply_input(session, payload)
    if kind == "texture":
        return _mirror_texture(session, payload)
    raise ValueError(f"unknown mirror bridge request {kind!r}")


def _mirror_current_surface(
    session: "Session", payload: dict
) -> dict[str, object]:
    """Re-serialize one mirror frame on the owner thread.

    A surface-scoped lease is bound to the rendered ``surface_id``.  If the
    fresh DOM has a different id (focus ring, new step), the lease is reissued
    so the next input remains authorized.  A popup lease is page-bound and
    needs no reissue.
    """
    page_id, frame_id, page = _mirror_resolve_page(session, payload)
    surface = _mirror_capture(
        session, page_id, frame_id, page, textures=True
    )
    key = (_mirror_context_id(session), page_id, frame_id)
    state = _mirror_lease_store(session).get(key)
    new_surface_id = surface.get("surface_id")
    if (
        state is not None
        and state.get("scope") == "surface"
        and isinstance(new_surface_id, str)
        and state.get("surface_id") != new_surface_id
    ):
        watcher = _challenge_watcher(session)
        if watcher is not None:
            try:
                renewed = watcher.issue_surface_lease(
                    page_id, new_surface_id, frame_id=frame_id
                )
            except Exception:  # noqa: BLE001
                renewed = None
            if renewed:
                state["lease_token"] = renewed
                state["surface_id"] = new_surface_id
    return surface


def _mirror_resolve_page(
    session: "Session", payload: dict
) -> tuple[int, str, object]:
    mismatch = _mirror_context_mismatch(session, payload)
    if mismatch is not None:
        raise RuntimeError(str(mismatch["error"]))
    page_id = int(payload.get("page_id"))
    frame_id = str(payload.get("frame_id") or "")
    page = session.pages.get(page_id)
    if page is None or _page_is_closed(page):
        raise RuntimeError("the mirrored page is gone")
    if not frame_id:
        raise RuntimeError("the mirror has no frame_id")
    return page_id, frame_id, page


def _mirror_capture(
    session: "Session",
    page_id: int,
    frame_id: str,
    page: object,
    *,
    textures: bool = False,
) -> dict:
    """Re-serialise one mirrored frame.

    Textures are opt-in: the initial mirror GET asks for them, while an input
    re-capture stays DOM-only so a click never waits for up to ``max_nodes``
    clipped screenshots.  The client carries the textures it already has onto
    an unchanged node after an input reply.
    """
    frame, index = challenge_mirror.resolve_frame(page, frame_id=frame_id)
    surface = challenge_mirror.capture_surface(
        page,
        frame,
        frame_id=frame_id,
        frame_index=index,
        textures=textures,
    )
    if not textures:
        # The texture refresh compares against this bind; keep it on every
        # mirror surface, including DOM-only input replies.
        challenge_mirror.attach_frame_bind(page, frame, surface)
    return surface


def _event_has_frame_rel(event: dict) -> bool:
    """Whether a mirror event carries a finite frame-relative point."""
    for key in ("frame_rel_x", "frame_rel_y"):
        value = event.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        if not math.isfinite(float(value)):
            return False
    return True


def _mirror_apply_input(
    session: "Session", payload: dict
) -> dict[str, object]:
    """Lease-check, re-capture and deliver one trusted human mirror input.

    This is the human-lease path: the loopback mirror is rendered for a
    person, so a covered/disabled target is only diagnosed (the person can
    see the real widget and may click a canvas/overlay a DOM hit test cannot
    resolve).  The hard guards stay the committed frame box and the
    parent-document hit test inside ``challenge_mirror.apply_input``.  A
    detached node may fall back to the client's frame-relative point; a
    surface change is re-leased and returned for the client's keyed patch.
    The direct MCP ``challenge-input`` command keeps the strict agent guard.
    """
    mismatch = _mirror_context_mismatch(session, payload)
    if mismatch is not None:
        return mismatch
    page_id, frame_id, page = _mirror_resolve_page(session, payload)
    event = payload.get("event")
    if not isinstance(event, dict):
        return {"ok": False, "error_code": "bad_event",
                "error": "event must be an object"}
    # A human pointer event carries the mirror stage's frame-relative point.
    # That point is authoritative even when the client's surface_id happens to
    # match: the DOM can change between the provider snapshot and this capture
    # (or inside the capture itself), and a reused node path would then map to
    # a different control.  The node id is always discarded for these events;
    # only frame_box + frame_rel is used.  `challenge-input` never carries the
    # fields, so the agent path is unchanged.
    human_point = (
        _event_has_frame_rel(event)
        and str(event.get("kind") or "").strip().lower()
        in challenge_mirror.HUMAN_POINTER_KINDS
    )
    stale_node = human_point
    key = (_mirror_context_id(session), page_id, frame_id)
    state = _mirror_lease_store(session).get(key) or {}
    lease_token = state.get("lease_token")
    watcher = _challenge_watcher(session)
    try:
        surface = _mirror_capture(session, page_id, frame_id, page)
    except challenge_mirror.FrameResolutionError as exc:
        return {"ok": False, "error_code": exc.code,
                "error": _clean_text(str(exc), 200), "human_required": True}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error_code": "surface_failed",
                "error": _clean_text(str(exc), 200), "human_required": True}
    current_surface_id = surface.get("surface_id")
    requested = payload.get("surface_id")
    stale_event = requested != current_surface_id
    if stale_event and not human_point:
        # A legacy/unknown event without a frame-relative point stays fail
        # closed: it cannot prove that the human clicked inside the committed
        # frame after the DOM changed.
        return {
            "ok": False,
            "error_code": "stale_surface",
            "error": "surface_id does not match the current challenge surface",
            "human_required": True,
            "surface_id": current_surface_id,
            # Let the client replace its stale DOM instead of clicking the old
            # node ids against a changed tree.
            "surface": surface,
            "surface_changed": True,
            "_surface": surface,
        }
    # A surface-scoped lease is bound to the rendered surface_id.  The client
    # updated its DOM from the previous reply; only now, on the first event
    # against the new surface, is the lease reissued.  A stale event was
    # rejected above before this point.
    if (
        watcher is not None
        and state.get("scope") == "surface"
        and state.get("surface_id") != current_surface_id
    ):
        try:
            renewed = watcher.issue_surface_lease(
                page_id, current_surface_id, frame_id=frame_id
            )
        except Exception:  # noqa: BLE001
            renewed = None
        if renewed:
            state["lease_token"] = renewed
            state["surface_id"] = current_surface_id
            lease_token = renewed
    if watcher is not None:
        denied = watcher.check_input(
            page_id, lease_token, state.get("challenge_id"), current_surface_id
        )
        if denied is not None:
            return {
                **denied,
                "error_code": denied.get("error"),
                "human_required": True,
            }
    prepared = dict(event)
    prepared["surface_id"] = current_surface_id
    prepared["frame_id"] = frame_id
    frame_index = surface.get("frame_index")
    if isinstance(frame_index, int):
        prepared["frame_index"] = frame_index
    try:
        reply = challenge_mirror.apply_input_from_page(
            page, prepared, human=True, stale_node=stale_node
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error_code": "input_failed",
                "error": _clean_text(str(exc), 200), "human_required": True}
    if not isinstance(reply, dict):
        return {"ok": False, "error_code": "input_failed",
                "error": "input handler returned no object"}
    if reply.get("ok") and watcher is not None:
        watcher.note_input(page_id)
    try:
        new_surface = _mirror_capture(session, page_id, frame_id, page)
    except Exception:  # noqa: BLE001 - the input itself already succeeded
        new_surface = surface
    new_surface_id = new_surface.get("surface_id")
    surface_changed = new_surface_id != current_surface_id
    # Deliberately do not reissue here: the reply carries the new surface and
    # the next event reissues against it after the client has rendered it.
    reply = dict(reply)
    if isinstance(new_surface_id, str):
        reply["surface_id"] = new_surface_id
    # Always return the fresh DOM.  A label-only change (Skip -> Weiter) keeps
    # the same surface_id, but the client has to keyed-patch the new text and
    # controls instead of keeping a stale button.
    reply["surface"] = new_surface
    reply["surface_changed"] = surface_changed
    reply["human_lease"] = True
    if stale_event:
        reply["stale_surface_tolerated"] = True
    reply["_surface"] = new_surface
    return reply


def _mirror_texture(
    session: "Session", payload: dict
) -> dict[str, object]:
    """Capture one opaque node as a compositor texture on the owner thread.

    The clip comes from the surface the mirror client rendered (the host sends
    its cached copy, which is in-process data, not client input).  This runs
    only after a cheap liveness check that the addressed frame is still a
    challenge vendor frame; a navigated page fails closed instead of
    screenshotting unrelated content.  There is no DOM readback: one
    ``page.screenshot(clip=...)`` of the node box, nothing more.
    """
    mismatch = _mirror_context_mismatch(session, payload)
    if mismatch is not None:
        return mismatch
    try:
        page_id, frame_id, page = _mirror_resolve_page(session, payload)
    except Exception as exc:  # noqa: BLE001 - the page may be gone
        return {"ok": False, "error_code": "mirror_page_gone",
                "error": _clean_text(str(exc), 200), "human_required": True}
    surface = payload.get("surface")
    node_id = payload.get("node_id")
    if not isinstance(surface, dict) or not isinstance(node_id, str):
        return {"ok": False, "error_code": "texture_invalid",
                "error": "texture request has no surface/node",
                "human_required": True}
    surface_id = payload.get("surface_id")
    if (
        isinstance(surface_id, str)
        and surface.get("surface_id") != surface_id
    ):
        return {"ok": False, "error_code": "stale_surface",
                "error": "surface_id does not match the cached surface",
                "human_required": True}
    if surface.get("frame_id") not in (None, frame_id):
        return {"ok": False, "error_code": "stale_surface",
                "error": "surface belongs to another frame",
                "human_required": True}
    node = challenge_mirror.find_node(surface.get("nodes"), node_id)
    if node is None or not isinstance(node.get("opaque"), str):
        return {"ok": False, "error_code": "texture_invalid",
                "error": "node is not an opaque node of this surface",
                "texture_error": "node_not_found", "human_required": True}
    changed = challenge_mirror.frame_matches_surface(page, surface)
    if changed is not None:
        return {"ok": False, "error_code": changed,
                "error": "the mirrored challenge frame is no longer current "
                         "(URL or visible box changed); reload the surface",
                "texture_error": changed, "human_required": True}
    result = challenge_mirror.capture_texture(page, surface, node)
    texture = result.get("texture")
    if isinstance(texture, dict):
        return {
            "ok": True,
            "node_id": node_id,
            "surface_id": surface.get("surface_id"),
            "texture": texture,
        }
    texture_error = str(result.get("texture_error") or "screenshot_failed")
    return {
        "ok": False,
        "error_code": "texture_unavailable",
        "error": f"texture capture failed for {node_id} ({texture_error})",
        "texture_error": texture_error,
        "human_required": True,
    }


def _watch_challenge_page(session: "Session", cid: str, page: object) -> None:
    """Attach one ``page.on('popup')`` listener (idempotent per page)."""
    listeners = getattr(session, "challenge_listeners", None)
    if listeners is None:
        listeners = set()
        session.challenge_listeners = listeners
    key = _page_key(page)
    if key in listeners:
        return
    events = getattr(session, "challenge_events", None)
    if events is None:
        return

    def on_popup(popup: object) -> None:
        # Runs on the browser event thread: only a thread-safe deque append.
        events.append((cid, popup))

    try:
        page.on("popup", on_popup)  # type: ignore[attr-defined]
    except Exception as exc:
        log(f"challenge popup listener failed ({cid}): {type(exc).__name__}")
        return
    listeners.add(key)


def _install_challenge_events(session: "Session", state: "ContextState") -> None:
    """Register ``context.on('page')`` plus a popup listener for every page."""
    events = getattr(session, "challenge_events", None)
    if events is None:
        return

    def on_page(page: object) -> None:
        events.append((state.id, page))

    try:
        for page in list(getattr(state.context, "pages", []) or []):
            _watch_challenge_page(session, state.id, page)
        state.context.on("page", on_page)  # type: ignore[attr-defined]
    except Exception as exc:
        # The challenge watcher is additive; without listeners it reports no
        # popups but must not make an otherwise guarded context unusable.
        log(f"challenge page listener failed ({state.id}): {type(exc).__name__}")


def _bind_challenge_pages(session: "Session", watcher: object) -> None:
    _sync_pages(session)
    state = _challenge_context_state(session)
    cid = state.id if state is not None else "default"
    for pid, page in list(session.pages.items()):
        watcher.bind_page(pid, page)
        _watch_challenge_page(session, cid, page)


def _drain_challenge_events(session: "Session") -> None:
    """Turn queued Playwright page/popup events into tickets (dispatcher only)."""
    state = _challenge_context_state(session)
    watcher = getattr(state, "challenge_watcher", None) if state else None
    events = getattr(session, "challenge_events", None)
    if watcher is None or not events:
        return
    _sync_pages(session)
    by_key = {_page_key(page): pid for pid, page in session.pages.items()}
    deferred: list[tuple[str, object]] = []
    opened: list[tuple[int, object]] = []
    while events:
        cid, page = events.popleft()
        if cid != state.id:
            deferred.append((cid, page))
            continue
        pid = by_key.get(_page_key(page))
        if pid is None:
            # The page vanished (closed between event and drain) or belongs to
            # another tab set; there is nothing to lease.
            continue
        if watcher.bind_page(pid, page) and _page_key(page) not in getattr(
            session, "challenge_owned", set()
        ):
            opened.append((pid, page))
        _watch_challenge_page(session, state.id, page)
    for item in deferred:
        events.append(item)
    for pid, _page in opened:
        ticket = watcher.page_opened(pid)
        log(
            f"challenge ticket {ticket.id} page={pid} "
            f"opener={ticket.opener_page_id} confidence={ticket.confidence}"
        )


def _challenge_frame_evidence(page: object) -> list[dict[str, object]]:
    try:
        listing = challenge_mirror.discover_frames(
            page, include_hidden=True, max_frames=10
        )
    except Exception:
        return []
    frames: list[dict[str, object]] = []
    for item in listing.get("frames") or []:
        frame_id = item.get("frame_id")
        if not isinstance(frame_id, str):
            continue
        frames.append(
            {
                "frame_id": frame_id,
                "url": item.get("url") or "",
                "visible": bool(item.get("visible")),
                "in_viewport": bool(item.get("in_viewport")),
            }
        )
    return frames


def _refresh_challenge_observations(
    session: "Session",
    *,
    opener_id: int | None = None,
    include_opener: bool = False,
) -> None:
    """Re-observe ticket pages (and optionally the opener) once per call."""
    state = _challenge_context_state(session)
    watcher = getattr(state, "challenge_watcher", None) if state else None
    if watcher is None:
        return
    _sync_pages(session)
    if include_opener and opener_id is not None:
        page = session.pages.get(int(opener_id))
        if page is not None and not _page_is_closed(page):
            snapshot = _observe_page(session, page, reason="challenge-wait")
            if snapshot:
                watcher.observe_page(
                    int(opener_id),
                    phase=snapshot.get("phase"),
                    committed=snapshot.get("committed"),
                    generation=snapshot.get("generation"),
                    tab_epoch=watcher.page_epoch(int(opener_id)),
                )
    for ticket in watcher.tickets():
        if ticket.final:
            continue
        page = session.pages.get(ticket.page_id)
        if page is None or _page_is_closed(page):
            watcher.page_closed(ticket.page_id)
            continue
        observer = _observer_for(session, page)
        if observer is None:
            continue
        snapshot = observer.refresh(reason="challenge-watch")
        token = None
        if ticket.state in ("leased", "verifying"):
            token = challenge_mirror.token_present(page)
        watcher.observe_page(
            ticket.page_id,
            phase=snapshot.get("phase"),
            committed=snapshot.get("committed"),
            generation=snapshot.get("generation"),
            tab_epoch=watcher.page_epoch(ticket.page_id),
            frames=_challenge_frame_evidence(page),
            token_present=token,
        )


def _challenge_target_id(session: "Session", msg: dict) -> int | None:
    try:
        if msg.get("id") is None:
            return session.active_id
        return _require_id(session, msg)
    except (AttributeError, ValueError):
        return None


def _challenge_gate(session: "Session", cmd: object, msg: dict) -> dict | None:
    """Block mutating commands while an opener/target ticket is active."""
    watcher = _challenge_watcher(session)
    if watcher is None:
        return None
    try:
        _drain_challenge_events(session)
    except Exception as exc:  # never turn an observation gap into a crash
        log(f"challenge event drain failed: {type(exc).__name__}")
    try:
        watcher.expire_due()
    except Exception as exc:
        log(f"challenge expiry failed: {type(exc).__name__}")
    if cmd in (
        "challenge-solved",
        "attach-challenge",
        "list-challenges",
        "wait-session",
    ) or cmd in challenge_lease.GATED_COMMANDS:
        try:
            _bind_challenge_pages(session, watcher)
        except Exception as exc:
            log(f"challenge page binding failed: {type(exc).__name__}")
    if isinstance(cmd, str) and cmd in challenge_lease.GATED_COMMANDS:
        pid = _challenge_target_id(session, msg)
        if watcher.has_unopened():
            try:
                _refresh_challenge_observations(
                    session, opener_id=pid, include_opener=True
                )
            except Exception as exc:
                log(f"challenge refresh failed: {type(exc).__name__}")
        blocked = watcher.gate(cmd, pid)
        if blocked is not None:
            return blocked
        return None
    if cmd == "challenge-input":
        return watcher.check_input(
            msg.get("id"), msg.get("lease_token"), msg.get("challenge_id"),
            msg.get("surface_id"),
        )
    return None


def _note_challenge_action(session: "Session", cmd: object, msg: dict) -> None:
    watcher = _challenge_watcher(session)
    if watcher is None:
        return
    try:
        pid = _challenge_target_id(session, msg)
        if pid is None:
            return
        if cmd in ("click", "type", "key", "act", "frame-click"):
            watcher.note_action(pid, str(cmd))
    except Exception as exc:
        log(f"challenge action note failed: {type(exc).__name__}")


def _note_challenge_goto_success(
    session: "Session", page_id: int, snapshot: dict | None
) -> None:
    """Advance the watcher epoch only after ``goto`` really navigated.

    The phase observer gets its generation in ``_resolve_navigation_phase``;
    this call adopts that generation instead of inventing a second one, so a
    later real observation can never be rejected as stale.
    """
    watcher = _challenge_watcher(session)
    if watcher is None:
        return
    try:
        generation = None
        if isinstance(snapshot, dict):
            raw = snapshot.get("generation")
            if isinstance(raw, int) and not isinstance(raw, bool):
                generation = raw
        watcher.note_navigation(page_id, generation=generation)
        watcher.note_action(page_id, "goto")
    except Exception as exc:
        log(f"challenge goto note failed: {type(exc).__name__}")


def _live_pages(session: Session) -> list[object]:
    """Pages of the active context that ``_sync_pages`` would register.

    Denied pages are quarantined and deliberately not part of the session map;
    they must not count as the tab that keeps the context alive.
    """
    context = session.context
    if context is None:
        return []
    denied = getattr(session, "denied_pages", set())
    pages = list(context.pages)  # type: ignore[attr-defined]
    return [page for page in pages if _page_key(page) not in denied]


def _sync_pages(session: Session) -> list[dict[str, object]]:
    context = session.context
    if context is None:
        raise RuntimeError("no browser context")
    live = _live_pages(session)
    for page in live:
        _page_title(page)
    live = _live_pages(session)
    for page in live:
        _attach_dialog(session, page)
    by_key: dict[str, int] = {}
    for pid, page in session.pages.items():
        by_key.setdefault(_page_key(page), pid)
    seen: set[int] = set()
    ordered: list[int] = []
    for page in live:
        key = _page_key(page)
        pid = by_key.get(key)
        if pid is None:
            pid = session.next_page_id
            session.next_page_id += 1
        session.pages[pid] = page
        by_key[key] = pid
        seen.add(pid)
        ordered.append(pid)
    for pid in list(session.pages):
        if pid not in seen:
            del session.pages[pid]
    # A page close (human closes the popup, last-tab handling) must stop the
    # loopback mirror with it; otherwise the server would outlive its frame.
    try:
        _reap_mirrors(session, seen)
    except Exception as exc:  # noqa: BLE001 - reaping is best effort
        log(f"challenge mirror reap failed: {type(exc).__name__}")
    live_keys = {_page_key(page) for page in live}
    phases = getattr(session, "page_phases", None)
    if phases is not None:
        for key in list(phases):
            if key not in live_keys:
                del phases[key]
    observers = getattr(session, "page_observers", None)
    if observers is not None:
        for key in list(observers):
            if key not in live_keys:
                observer = observers.pop(key)
                with contextlib.suppress(Exception):
                    observer.detach()
    generations = getattr(session, "phase_generations", None)
    if generations is not None:
        for key in list(generations):
            if key not in live_keys:
                del generations[key]
    # A new tab (popup) gets its own observer/generation; it never inherits the
    # opener's phase.  Creating the observer here only attaches the response
    # tracker, it does not read the DOM.
    if observers is not None:
        for page in live:
            key = _page_key(page)
            if key not in observers:
                observers[key] = _PagePhaseObserver(
                    session, page, generation=_next_phase_generation(session, page)
                )
    _prune_console(session, ordered)
    if session.active_id not in session.pages:
        session.active_id = ordered[-1] if ordered else None
    rows: list[dict[str, object]] = []
    for pid in ordered:
        page = session.pages[pid]
        try:
            phase = (getattr(session, "page_phases", {}) or {}).get(_page_key(page), {})
        except Exception:
            phase = {}
        row: dict[str, object] = {
            "id": pid,
            "url": _page_url(page),
            "title": _page_title(page),
        }
        phase_name = phase.get("phase") if isinstance(phase, dict) else None
        if phase_name:
            row["phase"] = phase_name
            for field in ("committed", "quiet_ms", "generation"):
                if field in phase:
                    row[field] = phase[field]
        rows.append(row)
    session.page_cache = rows
    state = session.contexts.get(session.current_context_id)
    if state is not None:
        state.page_cache = rows
        state.active_id = session.active_id
    return rows


_PAGE_ID_RE = re.compile(r"\A[0-9]+\Z")


def _require_id(session: "Session", msg: dict) -> int:
    """Page id, tolerant of how agents quote it.

    Agents copy the id out of a JSON answer and send it back as a string far
    too often, so a numeric string is accepted. A missing id means the active
    page: that is the page the agent last opened or used, and failing there
    forced another round trip without adding safety.
    """
    value = msg.get("id")
    if value is None:
        active = session.active_id
        if active is None or active not in session.pages:
            raise ValueError("no page id and no active page: pass id or open a page first")
        return active
    if isinstance(value, bool):
        raise ValueError("id must be an integer or a numeric string, got a boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if _PAGE_ID_RE.match(text):
            return int(text)
    raise ValueError(f"id must be an integer or a numeric string, got {value!r}")


def _page_for(session: Session, msg: dict) -> tuple[int, object]:
    _sync_pages(session)
    pid = _require_id(session, msg)
    page = session.pages.get(pid)
    if page is None:
        raise ValueError(f"unknown page id {pid}")
    session.active_id = pid
    return pid, page


def cmd_list(session: Session) -> dict[str, object]:
    pages = _sync_pages(session)
    return {"ok": True, "pages": pages, "active": session.active_id}


def _deny_navigation(session: Session, msg: dict, url: str) -> dict[str, object] | None:
    """Origin-Allowlist fuer goto/open; about:blank bleibt intern erlaubt."""
    if url in ("about:blank", ""):
        return None
    state = session.contexts.get(_session_id(msg)) or session.contexts.get(session.current_context_id)
    if state is None:
        return {"ok": False, "error": "origin policy: unknown context"}
    try:
        egress_policy(state).check(url)
    except OriginPolicyError as exc:
        log(f"navigation denied: {exc}")
        return {"ok": False, "error": f"origin policy: {exc}"}
    return None


def _deny_redirect_hops(session: Session, msg: dict, response: object) -> dict[str, object] | None:
    """Check every hop of the response chain, including the final document.

    The context route already aborts denied requests; this is the second layer
    for a route that could not be installed and for the redirect chain that
    ``page.goto`` reports after the fact.
    """
    urls: list[str] = []
    request = getattr(response, "request", None)
    while request is not None:
        url = getattr(request, "url", "")
        if isinstance(url, str) and url:
            urls.append(url)
        request = getattr(request, "redirected_from", None)
    for index, url in reversed(list(enumerate(urls))):
        denied = _deny_navigation(session, msg, url)
        if denied is not None:
            return {**denied, "redirect_hop": index,
                    "error": f"redirect hop {index}: {denied.get('error')}"}
    return None


def _discard_denied_page(session: Session, page: object) -> None:
    """Remove a page whose final document must not stay open.

    Closing (not just leaving the previous document) also drops the page id
    from the session map, so a follow-up ``eval``/``screenshot`` on that id
    fails instead of reading a page that was navigated to a forbidden URL.
    """
    key = _page_key(page)
    # Quarantine first: even if Playwright refuses to close the page, it must
    # never come back under a new id through _sync_pages.
    session.denied_pages.add(key)
    try:
        page.close()  # type: ignore[attr-defined]
    except Exception as exc:
        log(f"denied page close failed: {type(exc).__name__}: {exc}")
        with contextlib.suppress(Exception):
            page.goto("about:blank", timeout=1000)  # type: ignore[attr-defined]
    with contextlib.suppress(Exception):
        _sync_pages(session)


def cmd_open(session: Session, msg: dict) -> dict[str, object]:
    context = session.context
    if context is None:
        return {"ok": False, "error": "no browser context"}
    url = msg.get("url")
    if not isinstance(url, str) or not url:
        return {"ok": False, "error": "open requires url"}
    try:
        challenge_phase_wait_ms(msg)
        phase_until(msg)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    denied = _deny_navigation(session, msg, url)
    if denied is not None:
        return denied
    paced = _pace_host(session, url)
    if paced:
        return paced
    bump_ref_epoch(session)
    page = context.new_page()
    _attach_console(session, page)
    wait_until = msg.get("wait") or "domcontentloaded"
    if wait_until not in ("commit", "domcontentloaded", "load"):
        return {"ok": False, "error": f"unsupported wait mode {wait_until!r}"}
    bump_ref_epoch(session)
    last_text = ""
    response = None
    note: dict[str, object] | None = None
    nav_deadline = time.monotonic() + navigation_budget()
    _clear_phase_observer(session, page)
    tracker = _DocumentResponseTracker()
    tracker.attach(page)
    adopted = False
    try:
        for attempt in range(3):
            remaining = nav_deadline - time.monotonic()
            if remaining <= 0:
                return _navigation_timeout_reply(
                    session,
                    page,
                    detail=f"navigation budget {navigation_budget():.0f}s exhausted",
                )
            if attempt:
                time.sleep(min(0.2 if attempt == 1 else 0.4, remaining))
                _refresh_heartbeat(session)
            try:
                timeout_ms = max(1000, int(min(NAV_ATTEMPT_TIMEOUT_MS, remaining * 1000)))
                response = page.goto(url, wait_until=wait_until, timeout=timeout_ms)
                break
            except Exception as exc:
                text = _probe_err(exc)
                last_text = text
                if is_egress_block(text):
                    _discard_denied_page(session, page)
                    return {"ok": False, "error": "egress_blocked", "detail": text[:200]}
                if _is_timeout(exc):
                    return _navigation_timeout_reply(
                        session, page, detail=text[:200]
                    )
                if is_nav_aborted(text) and attempt < 2:
                    continue
                if is_nav_aborted(text):
                    _discard_denied_page(session, page)
                    return _nav_aborted_reply(text)
                # The page was created by this command; never leave it behind on
                # an unexpected error.
                _discard_denied_page(session, page)
                raise
        else:
            _discard_denied_page(session, page)
            return _nav_aborted_reply(last_text)
        first_status = None if response is None else response.status
        first_headers = {} if response is None else getattr(response, "headers", {})
        hop_denied = _deny_redirect_hops(session, msg, response)
        if hop_denied is not None:
            _discard_denied_page(session, page)
            return hop_denied
        phase_snapshot = _resolve_navigation_phase(
            session,
            page,
            first_status=first_status,
            first_headers=first_headers,
            tracker=tracker,
            msg=msg,
        )
        adopted = True
    finally:
        if not adopted:
            # The observer owns the tracker once the navigation was resolved.
            tracker.detach()
    _sync_pages(session)
    pid = None
    for candidate, item in session.pages.items():
        if item is page or _page_key(item) == _page_key(page):
            pid = candidate
            break
    if pid is None:
        return {"ok": False, "error": "opened page did not appear in the Playwright page list"}
    session.active_id = pid
    owned = getattr(session, "challenge_owned", None)
    if owned is None:
        owned = set()
        session.challenge_owned = owned
    owned.add(_page_key(page))
    final_status = phase_snapshot.get("status")
    note = _note_status(session, url, final_status, phase=phase_snapshot)
    if note and note.get("burned"):
        machine = phase_snapshot.get("machine")
        if machine is not None:
            machine.mark_burned()
            phase_snapshot["transitions"] = machine.snapshot()["transitions"]
        phase_snapshot["burned"] = True
    reply: dict[str, object] = {
        "ok": True,
        "id": pid,
        "url": _page_url(page),
        "title": _page_title(page),
        "status": final_status,
    }
    reply.update(phase_reply_fields(phase_snapshot))
    if note:
        reply.update(note)
    if phase_snapshot.get("challenge"):
        reply["challenge"] = phase_snapshot["challenge"]
    return reply



def _expect_failure(
    pid: int,
    code: str,
    detail: str,
    expected: dict[str, object],
    actual: dict[str, object],
) -> dict[str, object]:
    """Refusal before an action; carries expected/actual for the caller."""
    return {
        "ok": False,
        "id": pid,
        "error": code,
        "detail": strip_control_sequences(detail),
        "expected": expected,
        "actual": actual,
    }


def _parse_expect_url(raw: object) -> tuple[dict[str, object] | None, str | None]:
    """Parse ``expect_url`` as an exact URL or an explicit substring spec.

    A plain string is the safe default: it is compared as a normalized
    origin+path identity, not as a substring.  Substring matching must be
    requested explicitly with ``{"value": "...", "mode": "substring"}`` (the
    historical ``mode: "contains"`` and ``exact: false`` spellings are still
    accepted).  The old default made
    ``https://evil.test/?q=https://bank.test/pay`` satisfy a check for
    ``https://bank.test/pay``.
    """
    if isinstance(raw, str):
        value = raw.strip()
        if not value:
            return None, "expect_url must be a non-empty string"
        return {"value": strip_control_sequences(value), "mode": "exact"}, None
    if isinstance(raw, dict):
        value = raw.get("value")
        if not isinstance(value, str) or not value.strip():
            return None, "expect_url.value must be a non-empty string"
        mode = raw.get("mode")
        exact = raw.get("exact")
        if mode is not None:
            if mode not in ("exact", "substring", "contains"):
                return None, "expect_url.mode must be 'exact' or 'substring'"
            wanted_mode = "substring" if mode == "contains" else mode
        else:
            wanted_mode = "exact"
        if exact is not None:
            if not isinstance(exact, bool):
                return None, "expect_url.exact must be a boolean"
            by_exact = "exact" if exact else "substring"
            if mode is not None and by_exact != wanted_mode:
                return None, "expect_url.mode and expect_url.exact disagree"
            wanted_mode = by_exact
        return {
            "value": strip_control_sequences(value.strip()),
            "mode": wanted_mode,
        }, None
    return None, "expect_url must be a string or an object with value/mode"


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _url_identity(
    raw: object, base: str = ""
) -> tuple[str, str, int | None, str, str] | None:
    """Return ``(scheme, host, port, path, query)`` for an exact check.

    The fragment is deliberately ignored.  An expected value without a query
    is matched as origin+path, so tracking parameters do not break the check;
    an expected value that carries a query must match the query as well.  A
    relative expected value is bound to the scheme/host/port of the actual
    page.  Origin+path is what stops the
    ``evil.test/?q=https://bank.test/pay`` spoof.
    """
    try:
        parts = urlsplit(str(raw or "").strip())
        base_parts = urlsplit(base)
        scheme = (parts.scheme or base_parts.scheme).lower()
        if parts.netloc:
            host = (parts.hostname or "").lower()
            port = parts.port
        else:
            host = (base_parts.hostname or "").lower()
            port = base_parts.port
        if port is None:
            port = _DEFAULT_PORTS.get(scheme)
        path = parts.path or "/"
        query = parts.query
    except ValueError:
        return None
    return scheme, host, port, path, query


def _expect_epoch(raw: object) -> tuple[int | None, str | None]:
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None, "expect_epoch must be an integer"
    if raw < 0:
        return None, "expect_epoch must be >= 0"
    return raw, None


def _check_action_expectations(
    session: Session,
    page: object,
    pid: int,
    msg: dict,
    *,
    target_ref: object = None,
) -> tuple[dict[str, object] | None, bool]:
    """Validate optional freshness expectations before an action runs.

    Returns ``(error_reply, checked)``. ``error_reply`` is set and the caller
    must not perform the action; ``checked`` is true when at least one
    expectation was supplied *and* bound to this action (used for
    ``verified`` on success).  ``target_ref`` is the ref the action will
    actually use; an ``expect_ref`` that names a different ref (or an action
    with no ref, such as a selector-only ``act``) is rejected instead of
    merely proving that some unrelated ref exists.
    """
    checked = False

    raw_url = msg.get("expect_url")
    if raw_url is not None:
        checked = True
        spec, error = _parse_expect_url(raw_url)
        if error is not None:
            return _expect_failure(pid, "invalid_expectation", error, {}, {}), checked
        assert spec is not None
        actual_url = _page_url(page)
        wanted = str(spec["value"])
        mode = str(spec["mode"])
        if mode == "exact":
            wanted_id = _url_identity(wanted, actual_url)
            actual_id = _url_identity(actual_url)
            if wanted_id is None or actual_id is None:
                matched = False
            elif wanted_id[4]:
                # The caller asked for a specific query; it must match.
                matched = wanted_id == actual_id
            else:
                # Origin+path only: ignore tracking parameters.
                matched = wanted_id[:4] == actual_id[:4]
        else:
            matched = wanted in actual_url
        if not matched:
            wanted_out = strip_control_sequences(redact_url_public(wanted))
            actual_out = strip_control_sequences(redact_url_public(actual_url))
            return (
                _expect_failure(
                    pid,
                    "url_mismatch",
                    f"expected URL {mode} {wanted_out!r}, current URL is {actual_out!r}",
                    {"url": wanted_out, "mode": mode},
                    {"url": actual_out},
                ),
                checked,
            )

    epoch_expected: int | None = None
    raw_epoch = msg.get("expect_epoch")
    if raw_epoch is not None:
        checked = True
        epoch_expected, error = _expect_epoch(raw_epoch)
        if error is not None:
            return _expect_failure(pid, "invalid_expectation", error, {}, {}), checked

    ref: object = None
    raw_ref = msg.get("expect_ref")
    if raw_ref is not None:
        checked = True
        if isinstance(raw_ref, str):
            ref = raw_ref
        elif isinstance(raw_ref, dict):
            ref = raw_ref.get("ref")
            raw_epoch = raw_ref.get("epoch")
            if raw_epoch is not None:
                ref_epoch, error = _expect_epoch(raw_epoch)
                if error is not None:
                    return _expect_failure(pid, "invalid_expectation", error, {}, {}), checked
                if epoch_expected is not None and epoch_expected != ref_epoch:
                    return (
                        _expect_failure(
                            pid,
                            "invalid_expectation",
                            "expect_epoch and expect_ref.epoch disagree",
                            {}, {},
                        ),
                        checked,
                    )
                epoch_expected = ref_epoch
            if ref is None and epoch_expected is None:
                return (
                    _expect_failure(
                        pid,
                        "invalid_expectation",
                        "expect_ref needs a ref and/or an epoch",
                        {}, {},
                    ),
                    checked,
                )
        else:
            return (
                _expect_failure(
                    pid,
                    "invalid_expectation",
                    "expect_ref must be a ref string or an object with ref/epoch",
                    {}, {},
                ),
                checked,
            )
        if ref is not None and not valid_ref(ref):
            return (
                _expect_failure(
                    pid, "invalid_expectation", "expect_ref.ref must look like e12", {}, {}
                ),
                checked,
            )
        if ref is not None:
            if not isinstance(target_ref, str) or not valid_ref(target_ref):
                return (
                    _expect_failure(
                        pid,
                        "invalid_expectation",
                        "expect_ref requires the action to target a ref; "
                        "a selector or coordinate action cannot be bound to it",
                        {"ref": ref},
                        {"action_ref": target_ref},
                    ),
                    checked,
                )
            if target_ref != ref:
                return (
                    _expect_failure(
                        pid,
                        "invalid_expectation",
                        f"expect_ref {ref!r} does not match the action ref "
                        f"{target_ref!r}",
                        {"ref": ref},
                        {"action_ref": target_ref},
                    ),
                    checked,
                )

    if epoch_expected is not None and session.ref_epoch != epoch_expected:
        return (
            _expect_failure(
                pid,
                "stale_ref",
                f"ref epoch changed: expected {epoch_expected}, current {session.ref_epoch}; "
                "take a new snapshot",
                {"ref": ref, "epoch": epoch_expected},
                {"epoch": session.ref_epoch},
            ),
            checked,
        )
    if ref is not None:
        selector, error = resolve_ref(page, ref)
        if error is not None:
            return (
                _expect_failure(
                    pid,
                    "stale_ref",
                    f"ref {ref!r} is no longer in the DOM; take a new snapshot",
                    {"ref": ref, "epoch": epoch_expected},
                    {"epoch": session.ref_epoch, "ref_found": False},
                ),
                checked,
            )
        assert selector is not None

    return None, checked


def _click_flag(msg: dict, name: str, default: bool) -> bool:
    """Read an optional boolean click flag without accepting 0/1 or strings."""
    raw = msg.get(name, default)
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    raise ValueError(f"{name} must be a boolean")


def _finite_click_number(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    number = float(value)
    return number == number and number not in (float("inf"), float("-inf"))


def _click_number_text(value: object) -> str:
    number = float(value)  # type: ignore[arg-type]
    if number == int(number):
        return str(int(number))
    return f"{number:.3f}".rstrip("0").rstrip(".")


def _click_target(probe: dict) -> dict[str, str]:
    """Public description of the element under the click point."""
    return {
        "tag": strip_control_sequences(str(probe.get("tag") or ""))[:32],
        "role": strip_control_sequences(str(probe.get("role") or ""))[:32],
        "id": strip_control_sequences(str(probe.get("id") or ""))[:128],
        "text": strip_control_sequences(str(probe.get("text") or ""))[:80],
    }


def _click_center(page: object, selector: str) -> tuple[dict | None, str | None]:
    """Scroll a selector into view and return its viewport centre.

    Playwright's ``scroll_into_view_if_needed`` handles nested scroll
    containers; the JavaScript fallback keeps the old fake-page/probe path.
    ``(None, None)`` means the element exists but has no box (not visible).
    """
    locator_factory = getattr(page, "locator", None)
    if callable(locator_factory):
        try:
            locator = locator_factory(selector).first
            scroll = getattr(locator, "scroll_into_view_if_needed", None)
            if callable(scroll):
                scroll(timeout=5000)
            box = locator.bounding_box()
        except Exception as exc:  # noqa: BLE001
            return None, f"scroll into view failed: {_probe_err(exc)}"
        if not isinstance(box, dict):
            return None, None
        left = box.get("x")
        top = box.get("y")
        width = box.get("width")
        height = box.get("height")
        if not all(_finite_click_number(value) for value in (left, top, width, height)):
            return None, None
        return {"x": float(left) + float(width) / 2,
                "y": float(top) + float(height) / 2}, None
    try:
        box = page.evaluate(CENTER_JS, selector)  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        return None, f"scroll into view failed: {_probe_err(exc)}"
    if not isinstance(box, dict):
        return None, None
    if not _finite_click_number(box.get("x")) or not _finite_click_number(box.get("y")):
        return None, None
    return {"x": float(box["x"]), "y": float(box["y"])}, None


def cmd_click(session: Session, msg: dict) -> dict[str, object]:
    """Real mouse click whose target is verified before the trusted event.

    Accepts ``selector`` (Playwright scroll + bounding box), ``ref`` (snapshot
    ref, same path) or numeric ``x``/``y``.  A coordinate outside the viewport
    or a point whose ``elementFromPoint`` is the document background, an
    invisible/disabled element or an embedded canvas/iframe/svg surface is an
    error, not ``ok: true``.  ``force=true`` or ``require_target=false``
    overrides that check for a deliberate neutral-surface click; the reply is
    then explicitly unverified.
    """
    pid, page = _page_for(session, msg)
    try:
        observe_window = observe_ms(msg, action_watch_ms())
        force = _click_flag(msg, "force", False)
        require_target = _click_flag(msg, "require_target", True)
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    x, y = msg.get("x"), msg.get("y")
    coordinates = _finite_click_number(x) and _finite_click_number(y)
    selector = msg.get("selector")
    if selector is not None and (not isinstance(selector, str) or not selector.strip()):
        return {"ok": False, "id": pid,
                "error": "click selector must be a non-empty string"}
    if isinstance(selector, str):
        selector = selector.strip()
    if selector is not None and msg.get("ref") is not None and not coordinates:
        return {"ok": False, "id": pid,
                "error": "click accepts selector or ref, not both"}
    ref_targets_click = (
        msg.get("ref") is not None and not coordinates and selector is None
    )
    problem, _checked = _check_action_expectations(
        session, page, pid, msg,
        target_ref=msg.get("ref") if ref_targets_click else None,
    )
    if problem is not None:
        return problem
    if not coordinates:
        if msg.get("ref") is not None and selector is None:
            selector, err = resolve_ref(page, msg.get("ref"))
            if err:
                return {**err, "id": pid}
        if not isinstance(selector, str) or not selector:
            return {"ok": False, "id": pid,
                    "error": "click requires selector, ref or numeric x and y"}
        center, center_error = _click_center(page, selector)
        if center_error is not None:
            return {"ok": False, "id": pid, "error": center_error}
        if center is None:
            if msg.get("ref") is not None and selector == ref_selector(msg.get("ref")):
                return {"ok": False, "id": pid,
                        "error": "stale ref: take a new snapshot"}
            return {"ok": False, "id": pid,
                    "error": f"click target is not visible: {selector!r}"}
        x, y = center["x"], center["y"]
    try:
        probe = page.evaluate(CLICK_TARGET_JS, {"x": float(x), "y": float(y)})  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "id": pid,
                "error": f"click target check failed: {_probe_err(exc)}"}
    if not isinstance(probe, dict):
        return {"ok": False, "id": pid,
                "error": "click target check failed: no result"}
    viewport_w = probe.get("vw")
    viewport_h = probe.get("vh")
    if not probe.get("inside", False):
        return {
            "ok": False,
            "id": pid,
            "error": (
                "click coordinates outside viewport "
                f"({_click_number_text(x)},{_click_number_text(y)} viewport "
                f"{_click_number_text(viewport_w or 0)}x{_click_number_text(viewport_h or 0)}); "
                "target not clicked"
            ),
            "code": "target_outside_viewport",
            "x": x,
            "y": y,
            "viewport": {"w": viewport_w, "h": viewport_h},
        }
    target = _click_target(probe)
    actionable = probe.get("actionable") is True
    if not actionable and require_target and not force:
        tag = target["tag"] or "none"
        detail = strip_control_sequences(str(probe.get("reason") or ""))[:120]
        failure: dict[str, object] = {
            "ok": False,
            "id": pid,
            "error": f"click target is not actionable: {tag}",
            "code": "target_not_actionable",
            "x": x,
            "y": y,
            "target": target,
        }
        if detail:
            failure["detail"] = detail
        return failure
    verified = actionable
    steps = msg.get("steps")
    delay = msg.get("delay")
    hover_ms = msg.get("hover_ms")
    if isinstance(steps, int) and not isinstance(steps, bool) and 1 <= steps <= 100:
        # Menschliche Trajektorie: Turnstile & Co. ignorieren Teleport-Klicks.
        page.mouse.move(float(x), float(y), steps=steps)  # type: ignore[attr-defined]
        if isinstance(hover_ms, (int, float)) and 0 < hover_ms <= 2000:
            time.sleep(float(hover_ms) / 1000.0)
        page.mouse.down()  # type: ignore[attr-defined]
        if isinstance(delay, (int, float)) and 0 < delay <= 2000:
            time.sleep(float(delay) / 1000.0)
        page.mouse.up()  # type: ignore[attr-defined]
        reply: dict[str, object] = {"ok": True, "id": pid, "x": x, "y": y, "human": True,
                                    "steps": steps, "delay_ms": delay or 0}
    else:
        page.mouse.click(float(x), float(y))  # type: ignore[attr-defined]
        reply = {"ok": True, "id": pid, "x": x, "y": y}
    reply["verified"] = verified
    reply["target"] = target
    if force:
        reply["force"] = True
    if not verified:
        reply["unverified_reason"] = (
            "force" if force else "require_target=false"
        )
    snapshot = _observe_after_action(
        session, page, reason="click", window_ms=observe_window
    )
    return _reply_phase_fields(reply, snapshot)


def cmd_type(session: Session, msg: dict) -> dict[str, object]:
    """Type text through the keyboard, not by setting input.value."""
    pid, page = _page_for(session, msg)
    try:
        observe_window = observe_ms(msg, action_watch_ms())
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    problem, checked = _check_action_expectations(
        session, page, pid, msg, target_ref=msg.get("ref")
    )
    if problem is not None:
        return problem
    text = msg.get("text")
    if not isinstance(text, str):
        return {"ok": False, "id": pid, "error": "type requires text"}
    if msg.get("ref") is not None:
        selector, err = resolve_ref(page, msg.get("ref"))
        if err:
            return {**err, "id": pid}
        focused = page.evaluate(
            "(sel) => { const el = document.querySelector(sel); if (!el) return false;"
            " el.focus(); return true; }", selector)
        if not focused:
            return {"ok": False, "id": pid, "error": "stale ref: take a new snapshot"}
    delay = msg.get("delay")
    page.keyboard.type(text, delay=float(delay) if isinstance(delay, (int, float)) else 40.0)  # type: ignore[attr-defined]
    reply: dict[str, object] = {"ok": True, "id": pid, "chars": len(text)}
    if checked:
        reply["verified"] = True
    snapshot = _observe_after_action(
        session, page, reason="type", window_ms=observe_window
    )
    return _reply_phase_fields(reply, snapshot)


def cmd_key(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    try:
        observe_window = observe_ms(msg, action_watch_ms())
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    key = msg.get("key")
    if not isinstance(key, str) or not key:
        return {"ok": False, "id": pid, "error": "key requires key"}
    page.keyboard.press(key)  # type: ignore[attr-defined]
    reply: dict[str, object] = {"ok": True, "id": pid, "key": key}
    snapshot = _observe_after_action(
        session, page, reason="key", window_ms=observe_window
    )
    return _reply_phase_fields(reply, snapshot)


def cmd_center(session: Session, msg: dict) -> dict[str, object]:
    """Viewport centre of the first element matching a selector, for cmd_click."""
    pid, page = _page_for(session, msg)
    sel = msg.get("selector")
    if not isinstance(sel, str) or not sel:
        if msg.get("ref") is not None:
            sel, err = resolve_ref(page, msg.get("ref"))
            if err:
                return {**err, "id": pid}
        else:
            return {"ok": False, "error": "center requires selector"}
    box = page.evaluate(CENTER_JS, sel)
    if not box:
        return {"ok": False, "id": pid, "error": f"no element for {sel!r}"}
    return {"ok": True, "id": pid, **box}



REF_RE = re.compile(r"\Ae[0-9]{1,5}\Z")
_TAG_ROLES = {
    "a": "link", "button": "button", "input": "textbox", "select": "combobox",
    "textarea": "textbox", "summary": "button", "details": "group",
}
SNAPSHOT_NODES_DEFAULT = 300
SNAPSHOT_NODES_MAX = 800
SNAPSHOT_DEPTH_DEFAULT = 32
SNAPSHOT_DEPTH_MAX = 256

CENTER_JS = (
    "(sel) => { const el = document.querySelector(sel); if (!el) return null;"
    " el.scrollIntoView({block: 'center'}); const r = el.getBoundingClientRect();"
    " if (r.width <= 0 || r.height <= 0) return null;"
    " return {x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height,"
    " text: (el.innerText || '').trim().slice(0, 80)}; }"
)

#: Pre-click target check. ``elementFromPoint`` is the browser's own hit test:
#: it sees overlays, fixed headers and the real element under the coordinate.
#: The document background, an invisible/disabled element and an embedded
#: canvas/iframe/svg surface are not actionable unless the caller forces it.
CLICK_TARGET_JS = r"""(spec) => {
  const x = Number(spec.x), y = Number(spec.y);
  const vw = window.innerWidth, vh = window.innerHeight;
  if (!isFinite(x) || !isFinite(y) || x < 0 || y < 0 || x >= vw || y >= vh) {
    return {inside: false, vw: vw, vh: vh};
  }
  const el = document.elementFromPoint(x, y);
  if (!el) {
    return {inside: true, vw: vw, vh: vh, found: false, tag: '', role: '',
            id: '', text: '', actionable: false, reason: 'no element'};
  }
  const tag = String(el.tagName || '').toLowerCase();
  const roleAttr = el.getAttribute ? (el.getAttribute('role') || '') : '';
  const type = String(el.type || '').toLowerCase();
  const derived = tag === 'a' ? 'link'
    : tag === 'button' ? 'button'
    : tag === 'input' ? (type === 'checkbox' ? 'checkbox'
        : type === 'radio' ? 'radio' : 'textbox')
    : tag === 'select' ? 'combobox'
    : tag === 'textarea' ? 'textbox'
    : tag === 'summary' ? 'button' : '';
  const text = String(el.innerText || el.textContent || '')
    .replace(/\s+/g, ' ').trim().slice(0, 80);
  const rect = el.getBoundingClientRect();
  const style = window.getComputedStyle(el);
  const disabled = el.disabled === true
    || (el.getAttribute && el.getAttribute('aria-disabled') === 'true');
  const visible = rect.width > 0 && rect.height > 0
    && style.visibility !== 'hidden' && style.display !== 'none'
    && style.pointerEvents !== 'none' && !(parseFloat(style.opacity) === 0);
  const neutral = tag === 'html' || tag === 'body';
  // A path/text node inside an SVG belongs to that embedded surface too.
  const embeddedHost = el.closest ? el.closest('canvas,iframe,svg') : null;
  const embedded = !!embeddedHost;
  let reason = '';
  if (neutral) reason = 'document background';
  else if (!visible) reason = 'not visible';
  else if (disabled) reason = 'disabled';
  else if (embedded) reason = 'embedded surface (canvas/iframe/svg)';
  return {inside: true, vw: vw, vh: vh, found: true, tag: tag,
          role: roleAttr || derived, id: String(el.id || ''), text: text,
          actionable: !neutral && visible && !disabled && !embedded,
          reason: reason};
}"""

REF_LOOKUP_JS = "(sel) => !!document.querySelector(sel)"

SNAPSHOT_JS = r"""(spec) => {
  const maxNodes = spec.max_nodes | 0;
  const maxDepth = spec.max_depth | 0;
  const SEL = 'a,button,input,select,textarea,[role],[contenteditable="true"],[tabindex],summary,details';
  document.querySelectorAll('[data-camoufox-ref]').forEach((el) => el.removeAttribute('data-camoufox-ref'));
  const tagRole = {a: 'link', button: 'button', input: 'textbox', select: 'combobox',
                   textarea: 'textbox', summary: 'button', details: 'group'};
  const ACTIONABLE = new Set(['button', 'link', 'textbox', 'combobox', 'checkbox', 'radio',
    'menuitem', 'menuitemcheckbox', 'menuitemradio', 'tab', 'treeitem', 'option',
    'searchbox', 'switch', 'slider', 'spinbutton']);
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const st = getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none' && st.opacity !== '0';
  };
  const canEdit = (el) => el.isContentEditable === true
    || el.getAttribute('contenteditable') === 'true';
  const nameOf = (el) => {
    const cand = el.getAttribute('aria-label') || el.getAttribute('alt')
      || el.getAttribute('placeholder') || el.getAttribute('title');
    if (cand && cand.trim()) return {label: cand, source: 'attribute'};
    const tag = el.tagName.toLowerCase();
    // select/textarea text and contenteditable content are user data, not an
    // accessible name. Never turn them into `name`.
    if (tag === 'select' || tag === 'textarea' || canEdit(el)) {
      return {label: '', source: 'none'};
    }
    return {label: (el.innerText || el.textContent || '').trim(), source: 'text'};
  };
  const depthOf = (el) => {
    let d = 0, n = el;
    while (n && n !== document.body && n.parentElement) { d++; n = n.parentElement; }
    return d;
  };
  const out = [];
  let truncated = false;
  for (const el of document.querySelectorAll(SEL)) {
    if (out.length >= maxNodes) { truncated = true; break; }
    if (depthOf(el) > maxDepth) continue;
    if (!visible(el)) continue;
    const tag = el.tagName.toLowerCase();
    if (tag === 'svg') continue;
    const role = (el.getAttribute('role') || tagRole[tag] || '').toLowerCase();
    if (!ACTIONABLE.has(role)) continue;
    const named = nameOf(el);
    const label = named.label;
    if (!label && !['textbox', 'combobox', 'searchbox'].includes(role)) continue;
    const ref = 'e' + (out.length + 1);
    el.setAttribute('data-camoufox-ref', ref);
    const r = el.getBoundingClientRect();
    // Never return a form value. Password and hidden inputs (CSRF/session
    // tokens) get no value information at all; other fields only presence and
    // length. The caller never needs the raw text.
    const formField = ['input', 'select', 'textarea'].includes(tag);
    const fieldType = String(el.type || '').toLowerCase();
    const secretField = tag === 'input' && (fieldType === 'password' || fieldType === 'hidden');
    let valuePresent = null, valueLen = null;
    if (formField && !secretField) {
      const raw = String(el.value || '');
      valuePresent = raw.length > 0;
      valueLen = raw.length;
    }
    out.push({ref, tag, role, name: label, name_source: named.source,
      editable: canEdit(el),
      field: formField, secret: secretField,
      value_present: valuePresent, value_len: valueLen,
      disabled: !!el.disabled,
      bbox: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)]});
  }
  return {nodes: out, truncated};
}"""


def normalize_name(text: object) -> str:
    if text is None:
        return ""
    return " ".join(strip_control_sequences(text).split())[:80]


def role_for_tag(tag: object) -> str:
    if not isinstance(tag, str):
        return ""
    return _TAG_ROLES.get(tag.strip().lower(), "")


def valid_ref(ref: object) -> bool:
    return isinstance(ref, str) and REF_RE.match(ref) is not None


def ref_selector(ref: object) -> str:
    if not valid_ref(ref):
        raise ValueError("invalid ref")
    return f'[data-camoufox-ref="{ref}"]'


def resolve_ref(page: object, ref: object) -> tuple[str | None, dict | None]:
    if not valid_ref(ref):
        return None, {"ok": False, "error": "invalid ref"}
    selector = ref_selector(ref)
    try:
        found = page.evaluate(REF_LOOKUP_JS, selector)  # type: ignore[attr-defined]
    except Exception as exc:
        return None, {"ok": False, "error": f"ref lookup failed: {_probe_err(exc)}"}
    if not found:
        return None, {"ok": False, "error": "stale ref: take a new snapshot"}
    return selector, None


def snapshot_limits(msg: dict) -> tuple[int, int] | dict:
    def _int(name: str, default: int, low: int, high: int) -> int | dict:
        raw = msg.get(name, default)
        if raw is None:
            raw = default
        if isinstance(raw, bool) or not isinstance(raw, int):
            return {"ok": False, "error": f"{name} must be an integer"}
        if raw < low:
            return {"ok": False, "error": f"{name} must be >= {low}"}
        return min(raw, high)

    nodes = _int("max_nodes", SNAPSHOT_NODES_DEFAULT, 1, SNAPSHOT_NODES_MAX)
    if isinstance(nodes, dict):
        return nodes
    depth = _int("max_depth", SNAPSHOT_DEPTH_DEFAULT, 1, SNAPSHOT_DEPTH_MAX)
    if isinstance(depth, dict):
        return depth
    return nodes, depth


def _public_node(raw: object, epoch: int) -> dict | None:
    if not isinstance(raw, dict):
        return None
    ref = raw.get("ref")
    if not valid_ref(ref):
        return None
    tag = str(raw.get("tag") or "").strip().lower()
    role = str(raw.get("role") or "").strip().lower() or role_for_tag(tag)
    bbox = raw.get("bbox")
    box: list[int] = []
    if isinstance(bbox, list) and len(bbox) == 4 and all(isinstance(v, (int, float)) for v in bbox):
        box = [int(round(v)) for v in bbox]
    node: dict = {
        "ref": ref,
        "tag": tag,
        "role": role,
        "name": normalize_name(raw.get("name")),
        "name_source": str(raw.get("name_source") or "").strip().lower()[:16],
        "editable": bool(raw.get("editable")),
        "bbox": box,
        "epoch": epoch,
        "disabled": bool(raw.get("disabled")),
    }
    if tag in ("input", "select", "textarea"):
        # Never a raw value: a snapshot must not carry passwords, CSRF tokens
        # or typed text back to the caller.
        if raw.get("secret"):
            node["sensitive"] = True
        else:
            length = raw.get("value_len")
            if isinstance(length, bool) or not isinstance(length, int) or length < 0:
                length = 0
            node["value_present"] = bool(raw.get("value_present")) and length > 0
            node["value_len"] = length
    return node


def bump_ref_epoch(session: "Session") -> int:
    session.ref_epoch = int(getattr(session, "ref_epoch", 0)) + 1
    return session.ref_epoch


def cmd_snapshot(session: "Session", msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    limits = snapshot_limits(msg)
    if isinstance(limits, dict):
        return {**limits, "id": pid}
    max_nodes, max_depth = limits
    epoch = bump_ref_epoch(session)
    try:
        raw = page.evaluate(SNAPSHOT_JS, {"max_nodes": max_nodes, "max_depth": max_depth})  # type: ignore[attr-defined]
    except Exception as exc:
        return {"ok": False, "id": pid, "error": _probe_err(exc)}
    if not isinstance(raw, dict):
        return {"ok": False, "id": pid, "error": "snapshot returned no object"}
    nodes = [node for node in (_public_node(item, epoch) for item in raw.get("nodes") or []) if node]
    title = ""
    try:
        title = page.title()  # type: ignore[attr-defined]
    except Exception:
        title = ""
    return redact_obj(
        {
            "ok": True,
            "id": pid,
            "url": redact_url_public(_page_url(page)),
            "title": normalize_name(title),
            "count": len(nodes),
            "epoch": epoch,
            "truncated": bool(raw.get("truncated")),
            "nodes": nodes,
        }
    )



def cmd_cookies_clear(session: Session, msg: dict) -> dict[str, object]:
    """Clear cookies, optionally filtered by domain and/or name."""
    context = session.context
    if context is None:
        return {"ok": False, "error": "no browser context"}
    kwargs: dict[str, object] = {}
    domain = msg.get("domain")
    name = msg.get("name")
    if isinstance(domain, str) and domain:
        kwargs["domain"] = domain
    if isinstance(name, str) and name:
        kwargs["name"] = name
    try:
        before = len(context.cookies())
        context.clear_cookies(**kwargs)
        after = len(context.cookies())
    except Exception as exc:
        return {"ok": False, "error": _probe_err(exc)}
    return {"ok": True, "before": before, "after": after, "cleared": before - after}



def _match_frames(page: object, msg: dict) -> list:
    frames = list(page.frames)  # type: ignore[attr-defined]
    idx = msg.get("frame_index")
    if isinstance(idx, int) and not isinstance(idx, bool) and 0 <= idx < len(frames):
        return [frames[idx]]
    needle = str(msg.get("frame_url") or "")
    if needle:
        return [f for f in frames if needle in (f.url or "")]
    return frames


#: Only these keys may leave the daemon for a frame element. Everything else is
#: dropped, so a changed/compromised page script cannot smuggle a value through
#: under a different key.
FRAME_ELEMENT_KEYS: Final[frozenset[str]] = frozenset(
    {
        "ref", "tag", "type", "name", "id", "class", "role",
        "aria_label", "href", "value_present", "value_len",
        "secret", "sensitive",
        # coordinates for frame_click / UI overlays
        "x", "y", "w", "h",
    }
)


def _public_frame_element(raw: object) -> dict | None:
    """Form element from a frame, structurally reduced to a safe key set.

    Unknown keys are dropped (never copied), a ``value`` is never returned, and
    a secret field keeps no length. The JS already sends presence/length only;
    this whitelist is the guarantee even if that script changes.
    """
    if not isinstance(raw, dict):
        return None
    tag = str(raw.get("tag") or "").strip().lower()
    item = {key: value for key, value in raw.items() if key in FRAME_ELEMENT_KEYS}
    item["tag"] = tag
    for key in ("name", "id", "class", "role", "aria_label", "href"):
        if key in item:
            item[key] = normalize_name(item[key])
    for key in ("x", "y", "w", "h"):
        if key in item:
            value = item[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                item.pop(key, None)
            else:
                item[key] = int(round(value))
    secret = bool(raw.get("secret")) or (
        tag == "input"
        and str(raw.get("type") or "").strip().lower() in ("password", "hidden")
    )
    if secret:
        item["secret"] = True
        item["sensitive"] = True
        item.pop("value_present", None)
        item.pop("value_len", None)
    elif tag in ("input", "textarea", "select"):
        item["secret"] = False
        length = raw.get("value_len")
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            length = 0
        item["value_present"] = bool(raw.get("value_present")) and length > 0
        item["value_len"] = length
    else:
        item.pop("value_present", None)
        item.pop("value_len", None)
        item.pop("secret", None)
    return item


def cmd_frames_dom(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    out = []
    for frame in _match_frames(page, msg):
        items = []
        try:
            items = frame.evaluate(
                """() => {
                  const out=[];
                  for (const el of document.querySelectorAll('input,button,[role=button],a')) {
                    const r=el.getBoundingClientRect();
                    if (!(r.width>0 && r.height>0)) continue;
                    const tag=el.tagName.toLowerCase();
                    const type=String(el.type||'').toLowerCase();
                    // Never el.value in the label: it would leak typed text and
                    // passwords into a field called "name".
                    const secret = tag==='input' && (type==='password' || type==='hidden');
                    const raw = (tag==='input' && !secret) ? String(el.value||'') : '';
                    out.push({tag:tag, type:type, secret:secret,
                      name:(el.innerText||el.getAttribute('aria-label')||el.getAttribute('title')
                            ||el.getAttribute('placeholder')||'').trim().slice(0,60),
                      value_present: (tag==='input' && !secret) ? raw.length>0 : null,
                      value_len: (tag==='input' && !secret) ? raw.length : null,
                      x:Math.round(r.left+r.width/2), y:Math.round(r.top+r.height/2),
                      w:Math.round(r.width), h:Math.round(r.height)});
                  }
                  return out.slice(0,30);
                }"""
            )
        except Exception as exc:  # noqa: BLE001
            items = [{"error": _probe_err(exc)}]
        if isinstance(items, list):
            items = [
                element
                for element in (_public_frame_element(item) for item in items)
                if element is not None
            ]
        out.append(
            {
                "url": strip_control_sequences(redact_url_public(str(frame.url or ""))),
                "name": normalize_name(frame.name),
                "elements": items,
            }
        )
    return redact_obj({"ok": True, "id": pid, "frames": out})


def cmd_frame_click(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    selector = msg.get("selector")
    if not isinstance(selector, str) or not selector:
        return {"ok": False, "id": pid, "error": "frame-click requires selector"}
    frames = _match_frames(page, msg)
    if not frames:
        return {"ok": False, "id": pid, "error": "frame not found"}
    errors = []
    for frame in frames:
        try:
            locator = frame.locator(selector).first
            locator.click(timeout=5000)
            return {"ok": True, "id": pid,
                    "frame": strip_control_sequences(str(frame.url or "")),
                    "selector": strip_control_sequences(selector)}
        except Exception as exc:  # noqa: BLE001
            errors.append(
                strip_control_sequences(f"{frame.url}: {_probe_err(exc)}")[:200]
            )
    return {"ok": False, "id": pid, "error": "; ".join(errors)[:400]}



def cmd_challenge_frames(session: Session, msg: dict) -> dict[str, object]:
    """Discover challenge vendor frames on the committed readiness model.

    A marker or a 0x0/offscreen vendor frame is L1/L2 evidence, not an answer:
    ``challenge-frames`` waits for a stable visible viewport clip (L3) and
    otherwise returns ``stage_incomplete`` with the level and blocker.  It
    never reports ``ok: true`` with an empty frame list for a hidden-only
    challenge.
    """
    pid, page = _page_for(session, msg)
    frame_url = msg.get("frame_url")
    if frame_url is not None and not isinstance(frame_url, str):
        return {"ok": False, "id": pid, "error": "frame_url must be a string"}
    try:
        timeout_ms = _readiness_timeout_ms(
            msg,
            CHALLENGE_FRAMES_TIMEOUT_DEFAULT_MS,
            CHALLENGE_FRAMES_TIMEOUT_MAX_MS,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "id": pid, "error": str(exc)}
    try:
        result, sampler = _readiness_wait(
            session, page, pid,
            target=committed_wait.ReadinessStage.GEOMETRY_READY,
            timeout_ms=timeout_ms,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "id": pid, "error": _probe_err(exc),
                "error_code": "readiness_failed", "retryable": True,
                "human_required": True}
    last = sampler.last
    rows = [] if last is None else [dict(row) for row in last.frame_rows]
    if frame_url:
        rows = [row for row in rows if frame_url in str(row.get("url") or "")]
    if msg.get("include_hidden") is not True:
        rows = [row for row in rows if row.get("visible")]
    viewport = {} if last is None else dict(last.viewport)
    extra: dict[str, object] = {
        "frames": rows,
        "viewport": viewport,
        "detected": [] if last is None else list(last.markers),
    }
    if last is not None and last.frame_error:
        extra["frame_error"] = last.frame_error
    if result.ok and result.committed:
        return redact_obj(
            {
                "ok": True,
                "id": pid,
                "human_required": True,
                **_readiness_fields(result),
                **extra,
            }
        )
    reply = _stage_incomplete_reply(pid, result, extra=extra)
    reply["human_required"] = True
    return redact_obj(reply)


def _explicit_challenge_index(
    page: object, msg: dict
) -> tuple[int | None, str | None]:
    """Resolve an explicit frame id/index to a challenge frame index.

    It deliberately checks only caller errors (unknown index, ordinary frame);
    geometry/visibility is the readiness wait's job, so an early 0x0 frame is
    reported as ``stage_incomplete`` rather than an immediate hard error.
    """
    raw_index = msg.get("frame_index")
    raw_id = msg.get("frame_id")
    index: int | None = None
    if raw_index is not None:
        if isinstance(raw_index, bool) or not isinstance(raw_index, int):
            return None, "bad_frame_index"
        index = int(raw_index)
    elif raw_id is not None:
        if not isinstance(raw_id, str) or not raw_id.strip():
            return None, "frame_not_found"
        text = raw_id.strip()
        match = challenge_mirror.FRAME_ID_RE.fullmatch(text)
        if match is not None:
            index = int(match.group(1))
        elif text.isdigit():
            index = int(text)
        else:
            return None, "frame_not_found"
    if index is None:
        return None, None
    try:
        frames = list(page.frames)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        frames = []
    if not 0 <= index < len(frames):
        return None, "frame_not_found"
    try:
        url = str(frames[index].url or "")
    except Exception:  # noqa: BLE001
        url = ""
    if not challenge_mirror.is_challenge_url(url):
        return None, "not_a_challenge_frame"
    return index, None


def cmd_challenge_surface(session: Session, msg: dict) -> dict[str, object]:
    """Serialize one challenge frame after it reached committed L4 readiness.

    A visible frame is not enough: the surface must be hydrated (node count,
    at least one interactive target, serialisation/styles) before it is
    returned and before a surface lease is issued.  An early 0x0/animating
    frame yields ``stage_incomplete`` with no surface and no lease.
    """
    pid, page = _page_for(session, msg)
    watcher = _challenge_watcher(session)
    if watcher is not None:
        active = watcher.active_ticket_for_page(pid)
        if active is not None:
            # A popup challenge must go through attach-challenge: a surface
            # lease would be a second, ticketless input path around the gate.
            return {
                "ok": False,
                "id": pid,
                "error": "challenge_active",
                "challenge_id": active.id,
                "challenge_state": active.state,
                "human_required": True,
                "detail": "this page has an active challenge ticket; use "
                          "attach-challenge and its lease",
            }
    max_nodes = msg.get("max_nodes", challenge_mirror.MAX_NODES)
    if (
        isinstance(max_nodes, bool)
        or not isinstance(max_nodes, int)
        or not 1 <= max_nodes <= 800
    ):
        return {"ok": False, "id": pid,
                "error": "max_nodes must be an integer 1..800"}
    try:
        timeout_ms = _readiness_timeout_ms(
            msg, CHALLENGE_SURFACE_TIMEOUT_DEFAULT_MS
        )
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    explicit_index, explicit_error = _explicit_challenge_index(page, msg)
    if explicit_error is not None:
        return {
            "ok": False,
            "id": pid,
            "error": explicit_error,
            "error_code": explicit_error,
            "human_required": True,
        }
    try:
        result, sampler = _readiness_wait(
            session, page, pid,
            target=committed_wait.ReadinessStage.SURFACE_READY,
            timeout_ms=timeout_ms,
            frame_index=explicit_index,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "id": pid, "error": _probe_err(exc),
                "error_code": "readiness_failed", "retryable": True,
                "human_required": True}
    if not (result.ok and result.committed):
        reply = _stage_incomplete_reply(pid, result)
        reply["human_required"] = True
        return redact_obj(reply)
    last = sampler.last
    row = None if last is None else last.selected_row
    index = None if row is None else row.get("frame_index")
    if not isinstance(index, int):
        return {
            "ok": False,
            "id": pid,
            "error": "stage_incomplete",
            "code": "stage_incomplete",
            "error_code": "stage_incomplete",
            "stage": committed_wait.ReadinessStage.GEOMETRY_READY.value,
            "blocker": "frame_not_visible",
            "ready": False,
            "committed": False,
            "retryable": True,
            "human_required": True,
        }
    try:
        frames = list(page.frames)  # type: ignore[attr-defined]
        frame = frames[index]
    except Exception:  # noqa: BLE001
        return {
            "ok": False,
            "id": pid,
            "error": "stage_incomplete",
            "code": "stage_incomplete",
            "error_code": "stage_incomplete",
            "stage": committed_wait.ReadinessStage.GEOMETRY_READY.value,
            "blocker": "frame_not_visible",
            "ready": False,
            "committed": False,
            "retryable": True,
            "human_required": True,
        }
    try:
        surface = challenge_mirror.capture_surface(
            page,
            frame,
            frame_id=f"frame-{index}",
            frame_index=index,
            max_nodes=max_nodes,
        )
    except challenge_mirror.FrameResolutionError as exc:
        return {"ok": False, "id": pid, "error": str(exc),
                "error_code": exc.code, "human_required": True}
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc),
                "error_code": "surface_failed", "human_required": True}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "id": pid, "error": _probe_err(exc),
                "error_code": "surface_failed", "human_required": True}
    stats = challenge_mirror.surface_stats(surface)
    serialised = (
        surface.get("schema") == challenge_mirror.SURFACE_SCHEMA
        and surface.get("node_count") == stats["nodes"]
    )
    if (
        not serialised
        or stats["nodes"] < challenge_readiness.MIN_SURFACE_NODES
        or stats["interactive"] < challenge_readiness.MIN_INTERACTIVE_NODES
    ):
        reply = _stage_incomplete_reply(pid, result)
        reply["stage"] = committed_wait.ReadinessStage.GEOMETRY_READY.value
        reply["blocker"] = (
            "surface_serialization_invalid"
            if not serialised
            else "surface_hydrating"
        )
        reply["ready"] = False
        reply["committed"] = False
        reply["human_required"] = True
        return redact_obj(reply)
    grant = None
    if watcher is not None:
        grant = watcher.issue_surface_lease(
            pid, surface.get("surface_id"), frame_id=surface.get("frame_id")
        )
    # Start the loopback mirror only after the committed L4 gate and only with
    # the surface-scoped lease.  An opener failure never fails the surface.
    mirror_fields = _start_mirror(
        session,
        pid,
        surface.get("frame_id"),
        surface,
        lease_token=grant,
        lease_scope="surface",
    )
    return redact_obj(
        {
            "ok": True,
            "id": pid,
            "human_required": True,
            "surface": surface,
            **_readiness_fields(result),
            # A visible iframe in the current tab has no popup ticket; the
            # surface itself is the lease. Pass this back as lease_token.
            "lease_scope": "surface" if grant else None,
            "lease_grant": grant,
            **mirror_fields,
        }
    )


CHALLENGE_INPUT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "frame_id",
        "frame_index",
        "node_id",
        "kind",
        "rel_x",
        "rel_y",
        "key",
        "text",
        "surface_id",
    }
)


def cmd_challenge_input(session: Session, msg: dict) -> dict[str, object]:
    """Map one mirror event to trusted ``page.mouse``/``keyboard`` input."""
    if msg.get("id") is None:
        return {
            "ok": False,
            "error": "page_id_required",
            "error_code": "page_id_required",
            "human_required": True,
            "detail": "challenge-input requires the leased page id",
        }
    watcher = _challenge_watcher(session)
    if watcher is not None:
        denied = watcher.check_input(
            msg.get("id"), msg.get("lease_token"), msg.get("challenge_id"),
            msg.get("surface_id"),
        )
        if denied is not None:
            return {**denied, "error_code": denied.get("error"),
                    "human_required": True}
    pid, page = _page_for(session, msg)
    event = {
        key: msg[key] for key in CHALLENGE_INPUT_FIELDS if key in msg
    }
    try:
        reply = challenge_mirror.apply_input_from_page(page, event)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "id": pid, "error": _probe_err(exc),
                "error_code": "input_failed", "human_required": True}
    if reply.get("ok") and watcher is not None:
        watcher.note_input(pid)
    return redact_obj({**reply, "id": pid})


CHALLENGE_TARGET_FIELDS: Final[frozenset[str]] = frozenset(
    {"frame_id", "frame_index", "node_id", "rel_x", "rel_y", "surface_id"}
)


def cmd_challenge_target(session: Session, msg: dict) -> dict[str, object]:
    """Describe the real target/overlay state of one challenge node.

    Read-only: the frame is re-resolved and a fresh surface is captured, the
    browser hit test and the target's disabled state are reported, and no
    mouse/key event or lease is touched.
    """
    if msg.get("id") is None:
        return {
            "ok": False,
            "error": "page_id_required",
            "error_code": "page_id_required",
            "human_required": True,
            "detail": "challenge-target requires the page id",
        }
    pid, page = _page_for(session, msg)
    event = {
        key: msg[key] for key in CHALLENGE_TARGET_FIELDS if key in msg
    }
    try:
        reply = challenge_mirror.inspect_target_from_page(page, event)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "id": pid, "error": _probe_err(exc),
                "error_code": "target_check_failed"}
    return redact_obj({**reply, "id": pid})


def cmd_wait_session(session: Session, msg: dict) -> dict[str, object]:
    """Wait for a context-wide challenge, for ready or for a settled opener."""
    state = _challenge_context_state(session)
    watcher = getattr(state, "challenge_watcher", None) if state else None
    if watcher is None:
        return {"ok": False, "error": "no browser context"}
    for_ = msg.get("for") or "challenge"
    if for_ not in ("challenge", "ready", "settled"):
        return {"ok": False, "error": "for must be challenge, ready or settled"}
    try:
        timeout_ms = challenge_phase_wait_ms(msg)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    opener_raw = msg.get("opener_id")
    if opener_raw is not None:
        try:
            opener_id: int | None = _require_id(session, {"id": opener_raw})
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
    else:
        opener_id = session.active_id

    def observe() -> None:
        # A human may be clicking in the mirror while the agent waits for the
        # challenge; serve queued mirror work from inside this poll loop so
        # the HTTP side does not time out for the whole wait deadline.
        _pump_mirrors(session)
        try:
            _drain_challenge_events(session)
            _refresh_challenge_observations(
                session, opener_id=opener_id, include_opener=True
            )
        except Exception as exc:
            # A deadline is still a valid answer; never crash the wait.
            log(f"challenge wait observation failed: {type(exc).__name__}")

    reply = challenge_lease.wait_session(
        watcher,
        for_=for_,
        opener_id=opener_id,
        timeout_ms=int(timeout_ms),
        poll_ms=max(20, int(CHALLENGE_PHASE_POLL_S * 1000)),
        observe=observe,
    )
    return {**reply, "session_id": state.id}


def cmd_list_challenges(session: Session, msg: dict) -> dict[str, object]:
    """List context-wide challenge tickets; never returns a lease token."""
    state = _challenge_context_state(session)
    watcher = getattr(state, "challenge_watcher", None) if state else None
    if watcher is None:
        return {"ok": False, "error": "no browser context"}
    try:
        _drain_challenge_events(session)
    except Exception as exc:
        log(f"challenge event drain failed: {type(exc).__name__}")
    if any(not ticket.final for ticket in watcher.tickets()):
        try:
            _refresh_challenge_observations(session)
        except Exception as exc:
            log(f"challenge list refresh failed: {type(exc).__name__}")
    watcher.expire_due()
    opener_id = None
    if msg.get("opener_id") is not None:
        try:
            opener_id = _require_id(session, {"id": msg.get("opener_id")})
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
    include_final = bool(
        msg.get("include_resolved") is True or msg.get("include_final") is True
    )
    tickets = watcher.public_tickets(
        include_final=include_final, opener_id=opener_id
    )
    active = watcher.active_tickets(opener_id=opener_id)
    return {
        "ok": True,
        "session_id": state.id,
        "tickets": tickets,
        "challenge_pending": bool(active),
        "challenge_ids": [ticket.id for ticket in active],
        "leased": [
            ticket.id for ticket in active if ticket.state in ("leased", "verifying")
        ],
        "surface_leases": watcher.surface_leases(),
        "resumed": watcher.last_resumed,
        "human_required": True,
    }


def _challenge_ticket_for_attach(session: Session, watcher: object, msg: dict):
    ticket_id = msg.get("challenge_id")
    ticket = watcher.get(ticket_id)
    if ticket is None:
        candidates = [
            item for item in watcher.tickets() if item.state == "open"
        ]
        ticket = candidates[0] if candidates else None
    if ticket is not None and ticket.frame is None:
        page = session.pages.get(ticket.page_id)
        if page is not None and not _page_is_closed(page):
            _refresh_challenge_observations(session)
            ticket = watcher.get(ticket.id)
    return ticket


def cmd_attach_challenge(session: Session, msg: dict) -> dict[str, object]:
    """Bind one open challenge ticket to a lease and the phase-1 mirror."""
    state = _challenge_context_state(session)
    watcher = getattr(state, "challenge_watcher", None) if state else None
    if watcher is None:
        return {"ok": False, "error": "no browser context"}
    try:
        _drain_challenge_events(session)
    except Exception as exc:
        log(f"challenge event drain failed: {type(exc).__name__}")
    ticket = _challenge_ticket_for_attach(session, watcher, msg)
    if ticket is None:
        return {"ok": False, "error": "challenge_not_found",
                "detail": "no open challenge ticket"}
    page_id = None
    if msg.get("page_id") is not None:
        try:
            page_id = _require_id(session, {"id": msg.get("page_id")})
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
    gate_page = session.pages.get(ticket.page_id)
    if gate_page is None or _page_is_closed(gate_page):
        # No target, no lease.  The page must be validated before
        # ``watcher.attach`` can make a temporary lease visible to other
        # dispatch paths.
        return {
            "ok": False,
            "id": ticket.page_id,
            "error": "challenge_page_gone",
            "error_code": "challenge_page_gone",
            "challenge_id": ticket.id,
            "ready": False,
            "committed": False,
            "retryable": False,
            "human_required": True,
        }
    gate = None
    # A lease is an input handle.  It is issued only for a target that
    # already reached input-ready (L5), never for a frame that is still
    # 0x0, offscreen or missing its hydrated surface.
    try:
        gate, _gate_sampler = _attach_readiness(
            session, gate_page, ticket.page_id, msg
        )
    except Exception as exc:  # noqa: BLE001
        log(f"attach readiness failed: {type(exc).__name__}")
        return {
            "ok": False,
            "id": ticket.page_id,
            "error": "stage_incomplete",
            "code": "stage_incomplete",
            "error_code": "stage_incomplete",
            "stage": committed_wait.ReadinessStage.NONE.value,
            "blocker": "readiness_failed",
            "ready": False,
            "committed": False,
            "retryable": True,
            "challenge_id": ticket.id,
            "human_required": True,
        }
    if gate is not None and not (gate.ok and gate.committed):
        reply = _stage_incomplete_reply(
            ticket.page_id,
            gate,
            extra={"challenge_id": ticket.id},
        )
        reply["human_required"] = True
        return redact_obj(reply)
    reply = watcher.attach(
        ticket.id,
        page_id=page_id,
        lease_token=msg.get("lease_token"),
        mirror_url=msg.get("mirror_url"),
        mirror_token=msg.get("mirror_token"),
        viewport=msg.get("viewport"),
    )
    if not reply.get("ok"):
        return reply
    reply["lease_scope"] = "popup"
    page = session.pages.get(reply["page_id"])
    if page is None or _page_is_closed(page):
        watcher.unlease(ticket.id, reason="page closed during attach")
        return {"ok": False, "error": "challenge_page_gone",
                "challenge_id": ticket.id}
    frame_payload = reply.get("frame") or {}
    frame_id = frame_payload.get("frame_id")
    try:
        frame, index = challenge_mirror.resolve_frame(page, frame_id=frame_id)
        surface = challenge_mirror.capture_surface(
            page, frame, frame_id=frame_id, frame_index=index
        )
    except challenge_mirror.FrameResolutionError as exc:
        watcher.unlease(ticket.id, reason=str(exc)[:80])
        return {"ok": False, "error": str(exc),
                "error_code": exc.code, "challenge_id": ticket.id,
                "human_required": True}
    except Exception as exc:  # noqa: BLE001
        watcher.unlease(ticket.id, reason=_probe_err(exc)[:80])
        return {"ok": False, "error": _probe_err(exc),
                "error_code": "surface_failed", "challenge_id": ticket.id,
                "human_required": True}
    # Auto-open the human mirror only after the committed L5 gate and with the
    # popup ticket lease.  The opener is best effort and never fails attach.
    mirror_fields = _start_mirror(
        session,
        reply.get("page_id"),
        surface.get("frame_id") or frame_id,
        surface,
        lease_token=reply.get("lease_grant"),
        challenge_id=ticket.id,
        lease_scope="popup",
    )
    return redact_obj(
        {
            **reply,
            "id": reply.get("page_id"),
            **(
                {}
                if gate is None or not gate.ok
                else _readiness_fields(gate)
            ),
            "surface": surface,
            "surface_id": surface.get("surface_id"),
            **mirror_fields,
            "human_required": True,
        }
    )


def cmd_challenge_solved(session: Session, msg: dict) -> dict[str, object]:
    """Resolve a lease only on fresh target *and* opener evidence."""
    state = _challenge_context_state(session)
    watcher = getattr(state, "challenge_watcher", None) if state else None
    if watcher is None:
        return {"ok": False, "error": "no browser context"}
    ticket = watcher.get(msg.get("challenge_id"))
    if ticket is None:
        return {"ok": False, "error": "challenge_not_found"}
    try:
        _drain_challenge_events(session)
    except Exception as exc:
        log(f"challenge event drain failed: {type(exc).__name__}")
    _sync_pages(session)
    target = session.pages.get(ticket.page_id)
    popup_closed = target is None or _page_is_closed(target)
    if popup_closed:
        watcher.page_closed(ticket.page_id)
    target_phase = ticket.phase
    target_committed = bool(ticket.committed)
    token_present = bool(ticket.token_present)
    if target is not None and not popup_closed:
        snapshot = _observe_page(session, target, reason="challenge-solved")
        if snapshot:
            target_phase = snapshot.get("phase")
            target_committed = bool(snapshot.get("committed"))
        token_present = challenge_mirror.token_present(target)
    opener_phase = None
    opener_committed = False
    opener = (
        session.pages.get(ticket.opener_page_id)
        if ticket.opener_page_id is not None
        else None
    )
    if opener is not None and not _page_is_closed(opener):
        snapshot = _observe_page(session, opener, reason="challenge-resume")
        if snapshot:
            opener_phase = snapshot.get("phase")
            opener_committed = bool(snapshot.get("committed"))
    reply = watcher.solve(
        ticket.id,
        lease_token=msg.get("lease_token"),
        target_phase=target_phase,
        target_committed=target_committed,
        token_present=token_present,
        popup_closed=popup_closed,
        opener_phase=opener_phase,
        opener_committed=opener_committed,
        allow_login_wall=msg.get("allow_login_wall") is True,
    )
    if reply.get("ok") and reply.get("resolved"):
        _stop_ticket_mirrors(session, ticket, reason="solved")
    return {**reply, "session_id": state.id}


def cmd_cancel_challenge(session: Session, msg: dict) -> dict[str, object]:
    """Dismiss a ticket without closing its popup and without burning a host."""
    state = _challenge_context_state(session)
    watcher = getattr(state, "challenge_watcher", None) if state else None
    if watcher is None:
        return {"ok": False, "error": "no browser context"}
    ticket_id = msg.get("challenge_id")
    if not isinstance(ticket_id, str) or not ticket_id:
        return {"ok": False, "error": "challenge_id is required"}
    ticket = watcher.get(ticket_id)
    dismiss = msg.get("dismiss") is True
    if dismiss:
        reply = watcher.dismiss(
            ticket_id,
            reason=str(msg.get("reason") or "dismissed"),
            lease_token=msg.get("lease_token"),
        )
    else:
        reply = watcher.cancel(
            ticket_id,
            reason=str(msg.get("reason") or ""),
            lease_token=msg.get("lease_token"),
        )
    if reply.get("ok") and ticket is not None:
        _stop_ticket_mirrors(
            session, ticket,
            reason="dismissed" if dismiss else "cancelled",
        )
    reply["session_id"] = state.id
    reply["dismissed"] = dismiss
    return reply


def cmd_solve_turnstile(session: Session, msg: dict) -> dict[str, object]:
    """Click the Turnstile checkbox inside its frame and report token/latency."""
    pid, page = _page_for(session, msg)
    deadline_s = msg.get("timeout_s", 10)
    if not isinstance(deadline_s, (int, float)) or not 1 <= float(deadline_s) <= 60:
        return {"ok": False, "id": pid, "error": "timeout_s must be 1..60"}
    started = time.monotonic()
    clicked = False
    errors: list[str] = []
    while time.monotonic() - started < float(deadline_s):
        try:
            frames = [f for f in page.frames if "challenges.cloudflare.com" in (f.url or "")]
        except Exception as exc:  # noqa: BLE001
            frames = []
            errors.append(_probe_err(exc))
        for frame in frames:
            try:
                frame.locator("body").first.click(timeout=1200)
                clicked = True
            except Exception as exc:  # noqa: BLE001
                errors.append(_probe_err(exc)[:80])
        try:
            token = page.evaluate(
                "() => { const e = document.querySelector('input[name=cf-turnstile-response]');"
                " return e ? String(e.value || '') : ''; }"
            )
        except Exception:
            token = ""
        if isinstance(token, str) and token:
            return {"ok": True, "id": pid, "clicked": clicked, "frame": True,
                    "token_len": len(token), "ms": round((time.monotonic() - started) * 1000)}
        time.sleep(0.15)
    return {"ok": False, "id": pid, "clicked": clicked,
            "error": "no turnstile token", "human_required": True,
            "ms": round((time.monotonic() - started) * 1000),
            "details": errors[-2:]}



def cmd_http_get(session: Session, msg: dict) -> dict[str, object]:
    """Server-level GET through the context cookie jar (no page, no JS)."""
    context = session.context
    url = msg.get("url")
    if context is None:
        return {"ok": False, "error": "no browser context"}
    if not isinstance(url, str) or not url:
        return {"ok": False, "error": "http-get requires url"}
    denied = _deny_navigation(session, msg, url)
    if denied is not None:
        return denied
    max_redirects = msg.get("max_redirects", 0)
    if not isinstance(max_redirects, int) or isinstance(max_redirects, bool) or not 0 <= max_redirects <= 20:
        return {"ok": False, "error": "max_redirects must be 0..20"}
    try:
        # Follow redirects here instead of letting Playwright do it: a hop to a
        # private/IP target must be checked before it is fetched, and
        # context.request bypasses the context route by design.
        current = url
        remaining = max_redirects
        while True:
            response = context.request.get(current, max_redirects=0, timeout=30_000)
            if response.status in (301, 302, 303, 307, 308) and remaining > 0:
                location = str(response.headers.get("location") or "")
                if location:
                    target = urljoin(current, location)
                    denied_hop = _deny_navigation(session, msg, target)
                    if denied_hop is not None:
                        return denied_hop
                    current = target
                    remaining -= 1
                    continue
            break
        body = response.body()
        return {"ok": True, "status": response.status,
                "url": strip_control_sequences(redact_url_public(str(response.url or ""))),
                "location": strip_control_sequences(
                    redact_url_public(str(response.headers.get("location") or ""))
                ),
                "content_type": strip_control_sequences(str(response.headers.get("content-type") or "")),
                "body_len": len(body or b"")}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": _probe_err(exc)}


def cmd_goto(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    url = msg.get("url")
    if not isinstance(url, str) or not url:
        return {"ok": False, "id": pid, "error": "goto requires url"}
    wait_until = msg.get("wait") or "domcontentloaded"
    if wait_until not in ("commit", "domcontentloaded", "load"):
        return {"ok": False, "error": f"unsupported wait mode {wait_until!r}"}
    try:
        challenge_phase_wait_ms(msg)
        phase_until(msg)
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    denied = _deny_navigation(session, msg, url)
    if denied is not None:
        _discard_denied_page(session, page)
        return denied
    paced = _pace_host(session, url)
    if paced:
        return paced
    request_cookies: dict[str, list[str]] = {}

    def _capture_request(req) -> None:
        if request_cookies:
            return
        try:
            if getattr(req, "resource_type", "") != "document":
                return
            header = str(req.headers.get("cookie") or "")
            if not header:
                try:
                    header = str(req.all_headers().get("cookie") or "")
                except Exception:
                    header = ""
            request_cookies["names"] = sorted(
                {part.split("=", 1)[0].strip() for part in header.split(";") if "=" in part})
        except Exception:
            return

    page.on("request", _capture_request)  # type: ignore[attr-defined]
    last_text = ""
    response = None
    no_retry = bool(msg.get("no_retry"))
    tries = 0
    max_tries = 1 if no_retry else 3
    nav_deadline = time.monotonic() + navigation_budget()
    # A re-navigation replaces the page's observation, including its tracker.
    _clear_phase_observer(session, page)
    tracker = _DocumentResponseTracker()
    tracker.attach(page)
    adopted = False
    try:
        for attempt in range(max_tries):
            tries += 1
            remaining = nav_deadline - time.monotonic()
            if remaining <= 0:
                return _navigation_timeout_reply(
                    session,
                    page,
                    pid=pid,
                    detail=f"navigation budget {navigation_budget():.0f}s exhausted",
                )
            if attempt:
                time.sleep(min(0.2 if attempt == 1 else 0.4, remaining))
                _refresh_heartbeat(session)
            try:
                timeout_ms = max(1000, int(min(NAV_ATTEMPT_TIMEOUT_MS, remaining * 1000)))
                response = page.goto(url, wait_until=wait_until, timeout=timeout_ms)
                break
            except Exception as exc:
                text = _probe_err(exc)
                last_text = text
                if is_egress_block(text):
                    _discard_denied_page(session, page)
                    return {"ok": False, "error": "egress_blocked", "detail": text[:200]}
                if _is_timeout(exc):
                    return _navigation_timeout_reply(
                        session, page, pid=pid, detail=text[:200]
                    )
                if is_nav_aborted(text) and attempt < 2:
                    continue
                if is_nav_aborted(text):
                    _discard_denied_page(session, page)
                    return _nav_aborted_reply(text)
                raise
        else:
            _discard_denied_page(session, page)
            return _nav_aborted_reply(last_text)
        first_status = None if response is None else response.status
        first_headers = {} if response is None else getattr(response, "headers", {})
        hop_denied = _deny_redirect_hops(session, msg, response)
        if hop_denied is not None:
            _discard_denied_page(session, page)
            return hop_denied
        phase_snapshot = _resolve_navigation_phase(
            session,
            page,
            first_status=first_status,
            first_headers=first_headers,
            tracker=tracker,
            msg=msg,
        )
        adopted = True
    finally:
        if not adopted:
            # The observer owns the tracker once the navigation was resolved.
            tracker.detach()
    _sync_pages(session)
    # A full navigation drops every data-camoufox-ref attribute; a snapshot
    # taken before goto must not stay "current" for later actions.
    bump_ref_epoch(session)
    _note_challenge_goto_success(session, pid, phase_snapshot)
    final_status = phase_snapshot.get("status")
    note = _note_status(session, url, final_status, phase=phase_snapshot)
    if note and note.get("burned"):
        machine = phase_snapshot.get("machine")
        if machine is not None:
            machine.mark_burned()
            phase_snapshot["transitions"] = machine.snapshot()["transitions"]
        phase_snapshot["burned"] = True
    chain = []
    request = None if response is None else response.request
    while request is not None:
        redirect_response = request.response()
        chain.append({
            "url": strip_control_sequences(
                redact_url_public(str(request.url or ""))
            ),
            "path": strip_control_sequences(urlsplit(request.url).path[:120]),
            "status": None if redirect_response is None else redirect_response.status,
        })
        request = getattr(request, "redirected_from", None)
    chain.reverse()
    try:
        page.remove_listener("request", _capture_request)  # type: ignore[attr-defined]
    except Exception:
        pass
    reply: dict[str, object] = {"ok": True, "id": pid, "url": _page_url(page),
                                "status": final_status, "redirect_chain": chain,
                                "request_cookie_names": [
                                    strip_control_sequences(name)
                                    for name in request_cookies.get("names", [])
                                ],
                                "attempts": tries}
    reply.update(phase_reply_fields(phase_snapshot))
    if note:
        reply.update(note)
    if phase_snapshot.get("challenge"):
        reply["challenge"] = phase_snapshot["challenge"]
    return reply


def cmd_close(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    try:
        live = _live_pages(session)
    except Exception as exc:
        return {
            "ok": False,
            "error": f"close failed: could not list pages: {_probe_err(exc)}"[:500],
        }
    replacement = None
    if len(live) == 1 and live[0] is page:
        # This is the last page of the active context. In this Camoufox build
        # closing it also ends the context/browser behind the daemon ("last
        # tab" bug). Create the successor first, so the context never reaches
        # zero pages; Playwright opens a fresh page at about:blank.
        context = session.context
        try:
            replacement = context.new_page() if context is not None else None
        except Exception as exc:
            log(f"close {pid}: could not keep a page open: {type(exc).__name__}: {exc}")
            return {
                "ok": False,
                "error": (
                    "cannot close the last tab: keeping a page open failed: "
                    f"{_probe_err(exc)}"
                )[:500],
            }
        if replacement is None:
            return {
                "ok": False,
                "error": "cannot close the last tab: no browser context",
            }
    try:
        page.close()  # type: ignore[attr-defined]
    except Exception as exc:
        log(f"close {pid} failed: {type(exc).__name__}: {exc}")
        if replacement is not None:
            # The target is still open, so the replacement is not needed. Drop
            # it again; a failure here must not hide the real close error.
            try:
                replacement.close()  # type: ignore[attr-defined]
            except Exception as cleanup_exc:
                log(
                    f"close {pid}: replacement cleanup failed: "
                    f"{type(cleanup_exc).__name__}: {cleanup_exc}"
                )
        with contextlib.suppress(Exception):
            _sync_pages(session)
        return {"ok": False, "error": f"close failed: {_probe_err(exc)}"[:500]}
    _sync_pages(session)
    return {"ok": True, "id": pid}


def _ws_send(sock: socket.socket, text: str) -> None:
    payload = text.encode()
    mask = os.urandom(4)
    length = len(payload)
    header = bytearray([0x81])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack(">H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack(">Q", length))
    header.extend(mask)
    sock.sendall(bytes(header) + bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload)))


def _ws_pong(sock: socket.socket, payload: bytes) -> None:
    mask = os.urandom(4)
    header = bytearray([0x8A, 0x80 | len(payload)])
    header.extend(mask)
    sock.sendall(bytes(header) + bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload)))


def _ws_recv(sock: socket.socket) -> tuple[int, bytes]:
    def exact(count: int) -> bytes:
        buf = b""
        while len(buf) < count:
            chunk = sock.recv(count - len(buf))
            if not chunk:
                raise RuntimeError("BiDi websocket closed")
            buf += chunk
        return buf

    parts: list[bytes] = []
    opcode = 0
    while True:
        head = exact(2)
        frame_opcode = head[0] & 0x0F
        masked = head[1] & 0x80
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack(">H", exact(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", exact(8))[0]
        mask = exact(4) if masked else b""
        data = exact(length)
        if mask:
            data = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
        if frame_opcode == 8:
            raise RuntimeError("BiDi websocket closed by peer")
        if frame_opcode == 9:
            _ws_pong(sock, data)
            continue
        if frame_opcode == 1:
            opcode = 1
            parts = [data]
        elif frame_opcode == 0:
            parts.append(data)
        if frame_opcode in (0, 1) and head[0] & 0x80:
            return opcode, b"".join(parts)


def _ws_recv_json(sock: socket.socket) -> dict[str, object]:
    opcode, data = _ws_recv(sock)
    if opcode != 1:
        raise RuntimeError(f"BiDi frame opcode {opcode}")
    try:
        msg = json.loads(data.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"BiDi payload was not JSON: {exc}") from exc
    if not isinstance(msg, dict):
        raise RuntimeError("BiDi payload was not an object")
    return msg


def _bidi_connect() -> socket.socket:
    key = base64.b64encode(os.urandom(16)).decode()
    sock = socket.create_connection(("127.0.0.1", REMOTE_PORT), 5)
    sock.settimeout(20)
    request = (
        "GET /session HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{REMOTE_PORT}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    sock.sendall(request.encode())
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 8192:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
    status = head.split("\r\n", 1)[0] if head else ""
    if "101" not in status:
        sock.close()
        raise RuntimeError(f"BiDi handshake failed: {status or 'empty response'}")
    return sock


def _bidi_cmd(sock: socket.socket, mid: int, method: str, params: dict[str, object]) -> dict[str, object]:
    _ws_send(sock, json.dumps({"id": mid, "method": method, "params": params}))
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        sock.settimeout(max(0.2, deadline - time.monotonic()))
        msg = _ws_recv_json(sock)
        if msg.get("id") != mid:
            continue
        if msg.get("type") == "error":
            detail = msg.get("message") or msg.get("error") or msg
            raise RuntimeError(f"{method} failed: {detail}")
        result = msg.get("result")
        return result if isinstance(result, dict) else {"value": result}
    raise RuntimeError(f"{method} timed out")


def _flatten_contexts(nodes: object) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    if not isinstance(nodes, list):
        return found
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if isinstance(node.get("context"), str):
            found.append(node)
        found.extend(_flatten_contexts(node.get("children")))
    return found


def _same_document(raw: object, url: str) -> bool:
    if not isinstance(raw, str):
        return False
    if raw == url:
        return True
    return raw.rstrip("/") == url.rstrip("/")


def _context_id_for_url(contexts: list[dict[str, object]], url: str) -> str | None:
    exact = [item for item in contexts if item.get("url") == url]
    pool = exact or [item for item in contexts if _same_document(item.get("url"), url)]
    for item in reversed(pool):
        context_id = item.get("context")
        if isinstance(context_id, str):
            return context_id
    return None


def _remote_json(value: object) -> object:
    if not isinstance(value, dict) or not isinstance(value.get("type"), str):
        return value
    kind = value["type"]
    if kind in ("undefined", "null"):
        return None
    if kind in ("string", "number", "boolean", "bigint"):
        return value.get("value")
    if kind == "array" and isinstance(value.get("value"), list):
        return [_remote_json(item) for item in value["value"]]
    if kind == "object" and isinstance(value.get("value"), list):
        out: dict[str, object] = {}
        for pair in value["value"]:
            if isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str):
                out[pair[0]] = _remote_json(pair[1])
        return out
    if kind in ("error", "exception"):
        raise RuntimeError(str(value.get("message") or value.get("text") or value))
    return value.get("value", value)


def _bidi_tree(sock: socket.socket) -> dict[str, object]:
    _bidi_cmd(sock, 1, "session.new", {"capabilities": {}})
    return _bidi_cmd(sock, 2, "browsingContext.getTree", {})


def _unowned(text: str) -> bool:
    return "utilityScript" in text or "h is undefined" in text



NAV_ABORT_MARKERS: tuple[str, ...] = (
    "NS_BINDING_ABORTED",
    "ERR_ABORTED",
    "Navigation interrupted",
    "Execution context was destroyed",
    "frame was detached",
    "Inspected target navigated or closed",
    "Most likely the page has been closed",
)


def is_nav_aborted(text: str) -> bool:
    return any(marker in text for marker in NAV_ABORT_MARKERS)


def is_egress_block(text: str) -> bool:
    lowered = text.lower()
    return "blockedbyclient" in lowered or "blocked_by_client" in lowered


def _nav_aborted_reply(text: str) -> dict[str, object]:
    return {
        "ok": False,
        "error": "nav_aborted",
        "phase": "nav_error",
        "committed": False,
        "retry_after_ms": 300,
        "detail": text[:200],
    }


def _navigation_timeout_reply(
    session: "Session",
    page: object,
    *,
    detail: str,
    pid: int | None = None,
    first_status: int | None = None,
) -> dict[str, object]:
    """Budget/Playwright timeout: a provisional ``navigating``, not a verdict.

    A missing future is not evidence, so this never mints ``nav_error`` and
    never sets ``committed``.  The tab is deliberately left open (a timeout is
    not a close event: the document may still finish loading) and no host
    cooldown is derived from it.
    """
    try:
        _sync_pages(session)
    except Exception:
        pass
    resolved = pid
    if resolved is None:
        try:
            resolved = _page_id_of(session, page, _page_key(page))
        except Exception:
            resolved = None
    generation = None
    try:
        generation = (getattr(session, "phase_generations", {}) or {}).get(
            _page_key(page)
        )
    except Exception:
        pass
    reply: dict[str, object] = {
        "ok": False,
        "id": resolved,
        "error": "navigation_timeout",
        "phase": "navigating",
        "committed": False,
        "quiet_ms": 0,
        "generation": generation,
        "deadline_exceeded": True,
        "detail": strip_control_sequences(detail)[:200],
    }
    if first_status is not None:
        reply["first_status"] = first_status
    return reply


def _refresh_heartbeat(session: Session) -> None:
    with session.state_lock:
        session.heartbeat = time.time()


COOKIE_SAVE_INTERVAL_S = 30.0


def cookie_save_due(last_saved: float, now: float, dirty: bool, force: bool = False) -> bool:
    if force:
        return True
    if not dirty:
        return False
    return now - last_saved >= COOKIE_SAVE_INTERVAL_S


DEFAULT_IDLE_IGNORE: tuple[str, ...] = (
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "hotjar.com",
    "segment.io",
    "sentry.io",
    "facebook.com/tr",
)


DAEMON_FEATURES = (
    "act",
    "history-nav",
    "selector-change",
    "list-fast",
    "cookie-writer",
    "settle-dedupe",
)

IDLE_NOISE_TYPES = frozenset({
    "image",
    "stylesheet",
    "font",
    "media",
    "ping",
    "beacon",
    "websocket",
    "eventsource",
    "manifest",
    "texttrack",
})


def response_path(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def idle_resource_ignored(kind: object) -> bool:
    return isinstance(kind, str) and kind in IDLE_NOISE_TYPES


def settle_relevant(entry: dict, extra: object, seen_paths: set[str]) -> bool:
    """A response restarts the quiet clock only when it is new work.

    Documents always count. A repeated poll path, a websocket, or an analytics
    host does not. seen_paths is updated for the non-document case.
    """
    url = entry.get("url")
    if not isinstance(url, str) or not url or idle_url_ignored(url, extra):
        return False
    if idle_resource_ignored(entry.get("resource_type")):
        return False
    if entry.get("resource_type") == "document":
        return True
    path = response_path(url)
    if path in seen_paths:
        return False
    seen_paths.add(path)
    return True


def nav_signal(
    before_url: object,
    before_n: object,
    now_url: object,
    now_n: object,
    now_kind: object,
    frame_url: object,
) -> str | None:
    """commit wins, then a history/hash change, then a bare URL change."""
    if isinstance(frame_url, str) and frame_url and frame_url != before_url:
        return "commit"
    if isinstance(now_url, str) and now_url and now_url != before_url:
        if now_kind == "hash":
            return "hash"
        if now_kind in ("pushState", "replaceState", "popstate"):
            return "history"
        return "url"
    if before_n is not None and now_n is not None and now_n != before_n:
        return "hash" if now_kind == "hash" else "history"
    return None


def selector_advanced(before_token: object, token: object, url_changed: bool, state: str = "visible") -> bool:
    """An already-present selector is not a successful wait unless it changed."""
    if state == "hidden":
        return (token is None and before_token is not None) or url_changed
    if not isinstance(token, str):
        return False
    return token != before_token or url_changed


def idle_url_ignored(url: str, extra: object = None) -> bool:
    if any(token in url for token in DEFAULT_IDLE_IGNORE):
        return True
    tokens: list[str] = []
    if isinstance(extra, str):
        tokens = [extra]
    elif isinstance(extra, list):
        tokens = [item for item in extra if isinstance(item, str)]
    return any(token and token in url for token in tokens)

def _bidi_context(sock: socket.socket, url: str) -> str:
    tree = _bidi_tree(sock)
    nodes = tree.get("contexts")
    if nodes is None:
        nodes = tree.get("value")
    contexts = _flatten_contexts(nodes)
    context_id = _context_id_for_url(contexts, url)
    if context_id is None:
        seen = [item.get("url") for item in contexts]
        raise RuntimeError(f"no BiDi browsing context for {url!r}; contexts={seen}")
    return context_id


def _bidi_end(sock: socket.socket) -> None:
    with contextlib.suppress(Exception):
        _bidi_cmd(sock, 9, "session.end", {})


def _bidi_eval(url: str, expr: str) -> object:
    # BiDi's default realm is the page's main world, so a "mw:" marker (which
    # the browser only understands on the Playwright path) is just dropped.
    if expr.startswith(MAIN_WORLD_PREFIX):
        expr = expr[len(MAIN_WORLD_PREFIX):]
    source = (
        "(() => {"
        f" let value = (0, eval)({json.dumps(expr)});"
        " if (typeof value === 'function') value = value();"
        " if (value === undefined) return 'null';"
        " const encoded = JSON.stringify(value);"
        " if (typeof encoded !== 'string') throw new Error('result is not JSON-serializable');"
        " return encoded;"
        "})()"
    )
    sock = _bidi_connect()
    try:
        context_id = _bidi_context(sock, url)
        evaluated = _bidi_cmd(
            sock,
            4,
            "script.evaluate",
            {
                "expression": source,
                "target": {"context": context_id},
                "awaitPromise": True,
                "resultOwnership": "none",
            },
        )
        if evaluated.get("exceptionDetails"):
            raise RuntimeError(f"script exception: {evaluated['exceptionDetails']}")
        encoded = _remote_json(evaluated.get("result"))
        if not isinstance(encoded, str):
            raise RuntimeError(f"BiDi result was {type(encoded).__name__}")
        try:
            return json.loads(encoded)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"BiDi result was not JSON: {exc}") from exc
    finally:
        _bidi_end(sock)
        sock.close()


def _mark_owned(session: "Session") -> None:
    if session.bidi_state != "owned":
        session.bidi_state = "owned"


EVAL_WRAPPER = """(expr) => {
  let value = (0, eval)(expr);
  if (typeof value === "function") value = value();
  return value;
}"""


def _playwright_eval(page: object, expr: str) -> object:
    # Camoufox only honours the main-world marker when it starts the expression
    # sent to Playwright. Passing `expr` as an argument to the wrapper (as the
    # normal path does) would reduce "mw: ..." to a JS label, so strip it here
    # and prefix the wrapper instead: the indirect eval then runs in the main
    # world, which is what a caller asking for "mw:" wants.
    if expr.startswith(MAIN_WORLD_PREFIX):
        return page.evaluate(  # type: ignore[attr-defined]
            MAIN_WORLD_PREFIX + EVAL_WRAPPER, expr[len(MAIN_WORLD_PREFIX):]
        )
    return page.evaluate(EVAL_WRAPPER, expr)  # type: ignore[attr-defined]



HANDOFF_TIMEOUT = float(os.environ.get("CAMOUFOX_HANDOFF_TIMEOUT", "25"))

# The MCP holds Firefox's only WebDriver session while it works; Playwright's
# utility world is displaced for that time. It comes back after the MCP's
# --idle-timeout releases the session, so wait for that instead of failing.
def _handoff(play_fn, bidi_fn) -> tuple[object, str]:
    deadline = time.monotonic() + HANDOFF_TIMEOUT
    last = "unknown"
    while True:
        try:
            return play_fn(), "playwright"
        except Exception as exc:
            text = _probe_err(exc)
            last = text
            if not _unowned(text):
                raise
        try:
            return bidi_fn(), "bidi"
        except Exception as bidi_exc:
            last = f"{last} | bidi: {_probe_err(bidi_exc)}"
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"{UTILITY_LIMIT}; waited {HANDOFF_TIMEOUT:.0f}s for the MCP to release the "
                f"session (raise --idle-timeout / CAMOUFOX_MCP_IDLE). Last: {last}"
            )
        time.sleep(1.0)


def _handoff_eval(page, expr: str) -> tuple[object, str]:
    return _handoff(
        lambda: _playwright_eval(page, expr),
        lambda: _bidi_eval(_page_url(page), expr),
    )


def cmd_eval(session: Session, msg: dict) -> dict[str, object]:
    def once() -> dict[str, object]:
        pid, page = _page_for(session, msg)
        try:
            observe_window = observe_ms(msg)
        except ValueError as exc:
            return {"ok": False, "id": pid, "error": str(exc)}
        expr = msg.get("expr")
        if not isinstance(expr, str) or not expr:
            return {"ok": False, "id": pid, "error": "eval requires expr"}
        try:
            value, source = _handoff_eval(page, expr)
        except Exception as exc:
            return {"ok": False, "id": pid, "error": _probe_err(exc)}
        reply: dict[str, object] = {
            "ok": True,
            "id": pid,
            "result": strip_control_sequences_obj(value),
            "source": source,
        }
        snapshot = _observe_after_action(
            session, page, reason="eval", window_ms=observe_window
        )
        return _reply_phase_fields(reply, snapshot)

    result = once()
    err = str(result.get("error") or "")
    if result.get("ok") or not is_nav_aborted(err):
        return result
    time.sleep(0.3)
    _refresh_heartbeat(session)
    result = once()
    err = str(result.get("error") or "")
    if not result.get("ok") and is_nav_aborted(err):
        return _nav_aborted_reply(err)
    return result


def _bidi_screenshot(url: str) -> bytes:
    sock = _bidi_connect()
    try:
        context_id = _bidi_context(sock, url)
        shot = _bidi_cmd(sock, 4, "browsingContext.captureScreenshot", {"context": context_id})
        data = shot.get("data")
        if not isinstance(data, str) or not data:
            raise RuntimeError("BiDi screenshot missing data")
        try:
            return base64.b64decode(data)
        except Exception as exc:
            raise RuntimeError(f"BiDi screenshot was not base64: {exc}") from exc
    finally:
        _bidi_end(sock)
        sock.close()


def cmd_screenshot(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    path = msg.get("path")
    if not isinstance(path, str) or not path:
        return {"ok": False, "id": pid, "error": "screenshot requires path"}
    try:
        resolved = screenshot_dest(path)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        resolved.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "error": f"cannot create screenshot directory: {exc}"}
    try:
        data, source = _handoff(
            lambda: page.screenshot(type="png"),  # type: ignore[attr-defined]
            lambda: _bidi_screenshot(_page_url(page)),
        )
    except Exception as exc:
        return {"ok": False, "error": _probe_err(exc)}
    if not isinstance(data, (bytes, bytearray)):
        return {"ok": False, "error": "screenshot returned no bytes"}
    try:
        resolved.write_bytes(bytes(data))
    except OSError as exc:
        return {"ok": False, "error": f"cannot write screenshot: {exc}"}
    return {"ok": True, "id": pid, "path": str(resolved), "bytes": len(data), "source": source}

CLIENT_READ_TIMEOUT_S = 10.0
CLIENT_WAIT_MAX_S = 320.0


def _client_wait_s(raw: bytes) -> float:
    """Hard upper bound for one request; a wait command may ask for longer."""
    wait_s = 120.0
    try:
        line = raw.split(b"\n", 1)[0].decode("utf-8", "replace").strip()
        msg = json.loads(line) if line else {}
    except Exception:
        return wait_s
    if not isinstance(msg, dict) or msg.get("cmd") != "wait":
        return wait_s
    timeout = msg.get("timeout", 15_000)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        return wait_s
    return min(CLIENT_WAIT_MAX_S, max(wait_s, float(timeout) / 1000.0 + 5.0))


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))


def _seconds_text(timeout_ms: float) -> str:
    return f"{timeout_ms / 1000.0:.3f}".rstrip("0").rstrip(".")


def _timeout_result(
    pid: int,
    started: float,
    timeout_ms: float,
    what: str,
    *,
    partial: bool = False,
) -> dict[str, object]:
    result: dict[str, object] = {
        "ok": False,
        "id": pid,
        "elapsed_ms": _elapsed_ms(started),
        "error": f"timeout after {_seconds_text(timeout_ms)}s waiting for {what}",
    }
    if partial:
        # The action itself ran (click/key). Only the observation window
        # expired, so a caller must not retry blindly.
        result["partial"] = True
        result["action_performed"] = True
    return result


def _ok_wait(pid: int, started: float, kind: str,
             phase: str | None = None) -> dict[str, object]:
    result: dict[str, object] = {
        "ok": True,
        "id": pid,
        "elapsed_ms": _elapsed_ms(started),
        "for": kind,
    }
    if phase is not None:
        result["phase"] = phase
    return result


def _is_timeout(exc: BaseException) -> bool:
    if type(exc).__name__ == "TimeoutError":
        return True
    text = str(exc).lower()
    return "timeout" in text and "exceeded" in text


def _timeout_ms(msg: dict) -> float:
    if "timeout_ms" in msg:
        raise ValueError(
            "unknown field timeout_ms: use timeout in milliseconds "
            "(timeout_ms is not a supported alias)"
        )
    raw = msg.get("timeout", 15_000)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("timeout must be a number of milliseconds")
    if raw <= 0 or raw > 300_000:
        raise ValueError("timeout must be between 1 and 300000 ms")
    return float(raw)


def _url_match(url: object, pattern: str) -> bool:
    text = url if isinstance(url, str) else str(url)
    if pattern in text:
        return True
    try:
        return re.search(pattern, text) is not None
    except re.error:
        return False


def _js_expr(expr: str) -> str:
    stripped = expr.strip()
    if stripped.startswith(("function", "async", "(")):
        return stripped
    return f"() => ({stripped})"


def _seed_paths(session: Session, page_key: str) -> set[str]:
    seen: set[str] = set()
    for entry in session.network:
        if entry.get("page_key") != page_key:
            continue
        url = entry.get("url")
        if isinstance(url, str) and url:
            seen.add(response_path(url))
    return seen


def _advance_quiet(
    session: Session,
    page_key: str,
    extra: object,
    seen_ts: float,
    seen_paths: set[str],
) -> float:
    latest = seen_ts
    for entry in session.network:
        if entry.get("page_key") != page_key:
            continue
        ts = entry.get("ts")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or ts <= seen_ts:
            continue
        if not settle_relevant(entry, extra, seen_paths):
            continue
        if ts > latest:
            latest = float(ts)
    return latest


def _latest_ts(session: Session, page_key: str) -> float:
    latest = 0.0
    for entry in session.network:
        if entry.get("page_key") != page_key:
            continue
        ts = entry.get("ts")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
            continue
        if ts > latest:
            latest = float(ts)
    return latest


def _wait_network_idle(
    session: Session,
    page: object,
    idle_ms: float,
    timeout_ms: float,
    extra: object = None,
) -> None:
    # Not Playwright networkidle (in-flight connections). Spec: no captured
    # response for this page for idle_ms, skipping idle_url_ignored URLs.
    # wait_for_timeout pumps the sync dispatcher so the recorder can append.
    key = _page_key(page)
    idle_s = idle_ms / 1000.0
    deadline = time.monotonic() + timeout_ms / 1000.0
    seen_ts = _latest_ts(session, key)
    seen_paths = _seed_paths(session, key)
    quiet_since = time.monotonic()
    while True:
        now = time.monotonic()
        last = _advance_quiet(session, key, extra, seen_ts, seen_paths)
        if last > seen_ts:
            seen_ts = last
            quiet_since = now
        if now - quiet_since >= idle_s:
            return
        if now >= deadline:
            raise TimeoutError(f"Timeout {timeout_ms:g}ms exceeded")
        chunk = min(
            50.0,
            (deadline - now) * 1000.0,
            max(1.0, (idle_s - (now - quiet_since)) * 1000.0),
        )
        page.wait_for_timeout(chunk)  # type: ignore[attr-defined]
        with session.state_lock:
            session.heartbeat = time.time()


def _wait_settle(
    session: Session,
    page: object,
    timeout_ms: float,
    idle_ms: float,
    extra: object,
    selector: str | None,
) -> None:
    """readyState is not loading, optional selector visible, network quiet."""
    key = _page_key(page)
    idle_s = idle_ms / 1000.0
    deadline = time.monotonic() + timeout_ms / 1000.0
    seen_ts = _latest_ts(session, key)
    seen_paths = _seed_paths(session, key)
    quiet_since = time.monotonic()
    while True:
        now = time.monotonic()
        if now >= deadline:
            raise TimeoutError(f"Timeout {timeout_ms:g}ms exceeded")
        last = _advance_quiet(session, key, extra, seen_ts, seen_paths)
        if last > seen_ts:
            seen_ts = last
            quiet_since = now
        ready = page.evaluate("document.readyState") != "loading"  # type: ignore[attr-defined]
        visible = True
        if selector:
            visible = bool(page.locator(selector).is_visible())  # type: ignore[attr-defined]
        if ready and visible and (now - quiet_since) >= idle_s:
            return
        remain = (deadline - time.monotonic()) * 1000.0
        if remain <= 0:
            raise TimeoutError(f"Timeout {timeout_ms:g}ms exceeded")
        page.wait_for_timeout(min(50.0, remain))  # type: ignore[attr-defined]
        with session.state_lock:
            session.heartbeat = time.time()


def _wait_chunked(session: Session, timeout_ms: float, fn) -> None:
    """Run a Playwright wait in <=10 s slices, refreshing the heartbeat between them."""
    deadline = time.monotonic() + timeout_ms / 1000.0
    while True:
        remaining = max(0.05, deadline - time.monotonic())
        chunk_ms = int(min(remaining, 10.0) * 1000)
        try:
            fn(chunk_ms)
            return
        except Exception as exc:
            with session.state_lock:
                session.heartbeat = time.time()
            text = _probe_err(exc)
            if "Timeout" not in text or time.monotonic() >= deadline:
                raise


def _wait_what(kind: str, msg: dict) -> str:
    if kind == "selector":
        return f"selector {msg.get('selector')!r}"
    if kind == "url":
        return f"url {msg.get('pattern')!r}"
    if kind == "js":
        return f"js {msg.get('expr')!r}"
    if kind == "phase":
        wanted = msg.get("phase", msg.get("phases"))
        return f"phase {wanted!r}"
    if kind == "challenge":
        wanted = msg.get("phase", msg.get("phases"))
        return "challenge" if wanted is None else f"challenge {wanted!r}"
    return kind


CHALLENGE_JS = r"""(() => {
  const title = document.title || '';
  const text = (document.body ? document.body.innerText : '').slice(0, 3000);
  const markers = [];
  // An embedded Turnstile widget stays in the DOM after success; the token is
  // the only parent-visible solved signal (the widget's shadow root is closed).
  const tokenEl = document.querySelector('input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"]');
  const turnstileSolved = !!(tokenEl && tokenEl.value);
  if (!turnstileSolved && document.querySelector('iframe[src*="challenges.cloudflare.com"]')) markers.push('turnstile-iframe');
  if (document.querySelector('#challenge-stage, #challenge-form, #cf-challenge-running')) markers.push('cloudflare');
  const widget = document.querySelector('.cf-turnstile');
  if (widget && !turnstileSolved) markers.push('cloudflare');
  if (document.querySelector('#aws-waf-token, #captcha-container, [data-testid="captcha"]')) markers.push('aws-waf');
  if (document.querySelector('iframe[src*="geo.captcha-delivery.com"], #datadome, .datadome-captcha')) markers.push('datadome');
  const hToken = document.querySelector('textarea[name="h-captcha-response"], input[name="h-captcha-response"]');
  const hSolved = !!(hToken && hToken.value);
  if (!hSolved && document.querySelector('iframe[src*="hcaptcha.com"], .h-captcha, #hcaptcha')) markers.push('hcaptcha');
  const rToken = document.querySelector('textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"], #g-recaptcha-response');
  const rSolved = !!(rToken && rToken.value);
  if (!rSolved && document.querySelector('iframe[src*="recaptcha"], .g-recaptcha, #g-recaptcha')) markers.push('recaptcha');
  if (document.querySelector('iframe[src*="arkoselabs"], #arkose, .funcaptcha')) markers.push('arkose');
  const geetest = document.querySelector('[class*="geetest_captcha"], [class*="geetest_panel"], [class*="geetest_slider"], [class*="geetest_btn"]');
  if (geetest && !document.querySelector('[class*="geetest_success"], [class*="geetest_valid"], [class*="lock_success"], [class*="success"]')) markers.push('geetest');
  if (document.querySelector('#nc_1_n1z, .nc_container, .nc_scale')) markers.push('netease-slider');
  if (document.querySelector('[class*="slide-verify"], [class*="slider-captcha"], [class*="puzzle-captcha"]')) markers.push('slider');
  if (/just a moment|attention required|checking your browser|verify you are human|sicherheitsüberprüfung|bitte bestätigen sie|are you a robot/i.test(title + ' ' + text)) markers.push('interstitial');
  // Origins only: a challenge frame's query string is never returned (it can
  // carry a sitekey or a session ticket).  The daemon reduces this to
  // scheme://host, so no path or query leaves the page.
  const iframes = [];
  try {
    for (const f of document.querySelectorAll('iframe')) {
      const src = String(f.src || '');
      if (src) iframes.push(src);
    }
  } catch (e) {}
  return {markers, title: title.slice(0, 100), iframes: iframes.slice(0, 20),
          solved_token: turnstileSolved || hSolved || rSolved, text: text.slice(0, 120)};
})()"""


_NOTIFY_LAST: dict[str, object] = {"key": "", "at": 0.0}


def _notify_human(reason: str, url: str) -> None:
    # Never sticky (-t 0 would keep the banner forever) and never spam: one
    # notification per reason per two minutes.
    now = time.time()
    if _NOTIFY_LAST.get("key") == reason and now - float(_NOTIFY_LAST.get("at") or 0) < 120:
        return
    _NOTIFY_LAST.update(key=reason, at=now)
    try:
        subprocess.run(
            ["notify-send", "-u", "normal", "-t", "60000",
             "Challenge lösen", f"{reason}\n{url}"],
            check=False, timeout=5,
            env={**os.environ, "DISPLAY": os.environ.get("DISPLAY", ":0")},
        )
    except Exception:  # noqa: BLE001
        pass
    for tool in (["wmctrl", "-a", "Firefox"], ["wmctrl", "-a", "Camoufox"]):
        try:
            subprocess.run(tool, check=False, timeout=3,
                           env={**os.environ, "DISPLAY": os.environ.get("DISPLAY", ":0")})
        except Exception:  # noqa: BLE001
            pass


def resolve_input_path(path: str, *, allow_dirs: list[Path]) -> Path:
    """Zentrales Path-Jail; bewahrt den historischen Fehlertext."""
    try:
        return resolve_path(path, allow_dirs, base=ROOT, must_exist=False)
    except PathJailError as exc:
        raise ValueError("path outside allowed input directories") from exc


PROTECTED_WRITE_PATHS = ("cookies.json", "session.sock", "session.pid", "contexts", "profile", "secrets")


def reject_protected(path: Path) -> Path:
    """Schreib-/Lesesperre fuer Session-Kontrollfiles."""
    resolved = path.resolve()
    for name in PROTECTED_WRITE_PATHS:
        target = (ROOT / name).resolve()
        if resolved == target or target in resolved.parents:
            raise ValueError(f"path is protected: {name}")
    return path


# Args travel as one JSON value. The function source never contains key or value.
STORAGE_JS = """(raw) => {
  const spec = JSON.parse(raw);
  const store = spec.kind === "session" ? sessionStorage : localStorage;
  const cap = spec.cap | 0;
  if (spec.op === "list") {
    const keys = [];
    for (let i = 0; i < store.length; i++) {
      const key = store.key(i);
      if (key == null) continue;
      const value = store.getItem(key);
      const text = value == null ? "" : String(value);
      if (spec.include) keys.push({key: key, value: text.slice(0, cap)});
      else keys.push({key: key, len: text.length});
    }
    return keys;
  }
  if (spec.op === "get") {
    const value = store.getItem(spec.key);
    if (value == null) return {missing: true};
    const text = String(value);
    return {value: text.slice(0, cap), len: text.length, truncated: text.length > cap};
  }
  if (spec.op === "set") {
    store.setItem(spec.key, spec.value);
    return true;
  }
  if (spec.op === "delete") {
    store.removeItem(spec.key);
    return true;
  }
  if (spec.op === "clear") {
    store.clear();
    return true;
  }
  return null;
}"""


def _storage_kind(msg: dict) -> str | dict[str, object]:
    kind = msg.get("kind", "local")
    if kind is None:
        kind = "local"
    if kind not in ("local", "session"):
        return {"ok": False, "error": "kind must be 'local' or 'session'"}
    return kind


def _storage_key(msg: dict) -> str | dict[str, object]:
    key = msg.get("key")
    if not isinstance(key, str) or not 1 <= len(key) <= STORAGE_KEY_MAX:
        return {"ok": False, "error": "key must be a string of 1..256 characters"}
    if any(unicodedata.category(ch) == "Cc" for ch in key):
        return {"ok": False, "error": "key must not contain control characters"}
    return key


def _storage_value(msg: dict) -> str | dict[str, object]:
    value = msg.get("value")
    if not isinstance(value, str):
        return {"ok": False, "error": "value must be a string"}
    if len(value) > STORAGE_VALUE_MAX:
        return {"ok": False, "error": "value exceeds 100000 characters"}
    return value


def _storage_origin(page: object) -> str:
    parsed = urlparse(_page_url(page))
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _storage_page(session: Session, msg: dict) -> tuple[int, object] | dict[str, object]:
    try:
        return _page_for(session, msg)
    except Exception as exc:
        return {"ok": False, "error": _probe_err(exc)}


def _storage_eval(page: object, spec: dict[str, object]) -> object:
    encoded = json.dumps(spec, ensure_ascii=False)
    return page.evaluate(STORAGE_JS, encoded)  # type: ignore[attr-defined]


def _clip_storage_value(value: object, length: object = None) -> tuple[str, int, bool]:
    text = value if isinstance(value, str) else ""
    if isinstance(length, bool) or not isinstance(length, int) or length < len(text):
        full = len(text)
    else:
        full = length
    return text[:STORAGE_VALUE_CAP], full, full > STORAGE_VALUE_CAP


def _storage_begin(
    session: Session,
    msg: dict,
    *,
    need_key: bool = False,
    need_value: bool = False,
) -> dict[str, object] | tuple[str, str | None, str | None, int, object]:
    kind = _storage_kind(msg)
    if isinstance(kind, dict):
        return kind
    key: str | None = None
    if need_key:
        parsed = _storage_key(msg)
        if isinstance(parsed, dict):
            return parsed
        key = parsed
    value: str | None = None
    if need_value:
        parsed_value = _storage_value(msg)
        if isinstance(parsed_value, dict):
            return parsed_value
        value = parsed_value
    located = _storage_page(session, msg)
    if isinstance(located, dict):
        return located
    pid, page = located
    return kind, key, value, pid, page


def _storage_ok(pid: int, page: object, kind: str, **extra: object) -> dict[str, object]:
    body: dict[str, object] = {
        "ok": True,
        "id": pid,
        "origin": _storage_origin(page),
        "kind": kind,
    }
    body.update(extra)
    return body


def cmd_storage_list(session: Session, msg: dict) -> dict[str, object]:
    """List storage keys and their lengths. Values never leave the page."""
    begun = _storage_begin(session, msg)
    if isinstance(begun, dict):
        return begun
    kind, _key, _value, pid, page = begun
    try:
        raw = _storage_eval(page, {
            "op": "list",
            "kind": kind,
            "include": False,
            "cap": STORAGE_VALUE_CAP,
        })
    except Exception as exc:
        return {"ok": False, "id": pid, "error": _probe_err(exc)}
    if not isinstance(raw, list):
        return {"ok": False, "id": pid, "error": "storage list returned a non-list"}
    keys: list[dict[str, object]] = []
    for item in raw:
        if not isinstance(item, dict) or not isinstance(item.get("key"), str):
            continue
        length = item.get("len")
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            length = 0
        keys.append({"key": item["key"], "len": length})
    return _storage_ok(pid, page, kind, count=len(keys), keys=keys)


def cmd_storage_set(session: Session, msg: dict) -> dict[str, object]:
    begun = _storage_begin(session, msg, need_key=True, need_value=True)
    if isinstance(begun, dict):
        return begun
    kind, key, value, pid, page = begun
    try:
        _storage_eval(page, {"op": "set", "kind": kind, "key": key, "value": value})
    except Exception as exc:
        return {"ok": False, "id": pid, "error": _probe_err(exc)}
    return _storage_ok(pid, page, kind, key=key)


def cmd_storage_delete(session: Session, msg: dict) -> dict[str, object]:
    begun = _storage_begin(session, msg, need_key=True)
    if isinstance(begun, dict):
        return begun
    kind, key, _value, pid, page = begun
    try:
        _storage_eval(page, {"op": "delete", "kind": kind, "key": key})
    except Exception as exc:
        return {"ok": False, "id": pid, "error": _probe_err(exc)}
    return _storage_ok(pid, page, kind, key=key)


def cmd_storage_clear(session: Session, msg: dict) -> dict[str, object]:
    begun = _storage_begin(session, msg)
    if isinstance(begun, dict):
        return begun
    kind, _key, _value, pid, page = begun
    try:
        _storage_eval(page, {"op": "clear", "kind": kind})
    except Exception as exc:
        return {"ok": False, "id": pid, "error": _probe_err(exc)}
    return _storage_ok(pid, page, kind)


def cmd_upload(session: Session, msg: dict) -> dict[str, object]:
    """Set files on an <input type=file> (portfolio, uploads)."""
    pid, page = _page_for(session, msg)
    selector = msg.get("selector") or "input[type=file]"
    paths = msg.get("paths") or []
    if isinstance(paths, str):
        paths = [paths]
    if not isinstance(selector, str) or not selector:
        return {"ok": False, "id": pid, "error": "upload requires selector"}
    if not paths or not all(isinstance(p, str) for p in paths):
        return {"ok": False, "id": pid, "error": "upload requires paths"}
    resolved: list[str] = []
    try:
        for raw in paths:
            resolved.append(str(resolve_input_path(raw, allow_dirs=[ROOT, ROOT / "inbox"])))
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    missing = [raw for raw, dest in zip(paths, resolved) if not Path(dest).is_file()]
    if missing:
        return {"ok": False, "id": pid, "error": f"missing file(s): {missing}"}
    page.set_input_files(selector, resolved)  # type: ignore[attr-defined]
    return {"ok": True, "id": pid, "files": paths}


def cmd_solve(session: Session, msg: dict) -> dict[str, object]:
    """Observe an interactive challenge and wait for a human to solve it.

    Every round refreshes the continuous page observation, so a popup that
    appears only after the form submit (a delayed hCaptcha iframe) updates the
    tracker and the reply instead of leaving the stale ``login_wall`` from
    ``open``.  This command never clicks and never solves a challenge itself.
    """
    pid, page = _page_for(session, msg)
    try:
        timeout_s = float(msg.get("timeout_s", 600))
    except (TypeError, ValueError):
        return {"ok": False, "id": pid, "error": "timeout_s must be a number"}
    if timeout_s <= 0 or timeout_s > 3600:
        return {"ok": False, "id": pid, "error": "timeout_s out of range (0, 3600]"}
    detect_only = bool(msg.get("detect"))
    started = time.monotonic()
    clock_started = _PHASE_CLOCK.now()
    wall_started = time.time()
    detected: list[str] = []
    notified = False
    url = ""
    try:
        url = page.url
    except Exception:  # noqa: BLE001
        pass
    while True:
        snapshot, markers, iframes, token = _challenge_observe(
            session, page, reason="solve"
        )
        phase = None if snapshot is None else snapshot.get("phase")
        reason = None if snapshot is None else snapshot.get("reason")
        title = "" if snapshot is None else str(snapshot.get("title") or "")
        human_required = bool(
            phase == "interactive_challenge"
            or token
            or any(marker in WIDGET_MARKERS for marker in markers)
        )
        session.challenge = (
            {
                "phase": phase,
                "committed": bool(
                    snapshot is not None and snapshot.get("committed")
                ),
                "markers": list(markers),
                "url": redact_url_public(url),
                "page_id": pid,
                "since": wall_started,
            }
            if markers
            or phase in ("managed_challenge", "interactive_challenge", "blocked")
            else None
        )
        if detect_only:
            return {
                "ok": True,
                "id": pid,
                "phase": phase,
                "committed": bool(
                    snapshot is not None and snapshot.get("committed")
                ),
                "quiet_ms": 0 if snapshot is None else snapshot.get("quiet_ms", 0),
                "generation": None if snapshot is None else snapshot.get("generation"),
                "reason": reason,
                "probe_ok": None if snapshot is None else snapshot.get("probe_ok"),
                "detected": list(markers),
                "iframes": list(iframes),
                "token": bool(token),
                "human_required": human_required,
                "title": title,
                "url": url,
                "headless": headless_mode(),
                "waited_s": round(time.monotonic() - started, 1),
            }
        if markers and headless_mode():
            _notify_human("headed required: " + ", ".join(markers), url)
            return {
                "ok": False,
                "error": "headed_required",
                "id": pid,
                "phase": phase,
                "detected": list(markers),
                "human_required": True,
                "url": url,
                "waited_s": round(time.monotonic() - started, 1),
            }
        if not markers and phase != "interactive_challenge":
            return {
                "ok": True,
                "id": pid,
                "solved": True,
                "phase": phase,
                "committed": bool(
                    snapshot is not None and snapshot.get("committed")
                ),
                "quiet_ms": 0 if snapshot is None else snapshot.get("quiet_ms", 0),
                "generation": None if snapshot is None else snapshot.get("generation"),
                "detected": detected,
                "human_required": False,
                "waited_s": round(time.monotonic() - started, 1),
                "title": title,
            }
        if not detected:
            detected = list(markers)
        if not notified:
            _notify_human(", ".join(markers or [phase or "challenge"]), url)
            notified = True
        session.heartbeat = time.time()
        if _PHASE_CLOCK.now() - clock_started >= timeout_s:
            return {
                "ok": False,
                "id": pid,
                "error": "challenge_unsolved",
                "phase": phase,
                "detected": detected,
                "human_required": True,
                "waited_s": round(time.monotonic() - started, 1),
                "title": title,
            }
        _PHASE_SLEEPER.sleep(2.0)


def cmd_drag(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    try:
        x1, y1 = float(msg["from_x"]), float(msg["from_y"])
        x2, y2 = float(msg["to_x"]), float(msg["to_y"])
        steps = int(msg.get("steps", 25))
    except (KeyError, TypeError, ValueError):
        return {"ok": False, "id": pid, "error": "drag needs from_x/from_y/to_x/to_y"}
    if steps < 1 or steps > 200:
        return {"ok": False, "id": pid, "error": "steps out of range (1, 200)"}
    page.mouse.move(x1, y1)
    page.mouse.down()
    for step in range(1, steps + 1):
        fraction = step / steps
        page.mouse.move(x1 + (x2 - x1) * fraction, y1 + (y2 - y1) * fraction)
        time.sleep(0.02)
    page.mouse.up()
    return {"ok": True, "id": pid, "from": [x1, y1], "to": [x2, y2], "steps": steps}


def cmd_wait(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    kind = msg.get("for")
    if not isinstance(kind, str) or not kind:
        return {"ok": False, "id": pid, "error": "wait requires for"}
    try:
        timeout_ms = _timeout_ms(msg)
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    if kind == "challenge" and (
        msg.get("phase") is not None or msg.get("phases") is not None
    ):
        # A phase label is not an L1-L5 readiness answer.  Mixing the two
        # models would let a caller bypass geometry/surface/input readiness.
        return {
            "ok": False,
            "id": pid,
            "error": (
                "for=challenge does not accept phase/phases; use "
                "until=detected|surface_ready|input_ready|none, or for=phase"
            ),
            "error_code": "invalid_phase_target",
        }
    readiness = (
        kind == "challenge"
        and msg.get("phase") is None
        and msg.get("phases") is None
    )
    phase_wanted: tuple[str, ...] | None = None
    if readiness:
        try:
            challenge_until(msg)
        except ValueError as exc:
            return {"ok": False, "id": pid, "error": str(exc)}
    elif kind in ("phase", "challenge", "settled"):
        try:
            phase_wanted = phase_targets(kind, msg)
        except ValueError as exc:
            return {"ok": False, "id": pid, "error": str(exc)}
    started = time.monotonic()

    def waited(kind: str) -> dict[str, object]:
        # Every wait refreshes the observation: the page may have changed while
        # the selector/URL/network condition was being awaited.
        snapshot = _observe_page(session, page, reason="wait")
        if snapshot is None:
            snapshot = page_phase_snapshot(session, page) or {}
        return _ok_wait(pid, started, kind, snapshot.get("phase"))

    for attempt in (1, 2):
        try:
            if readiness:
                return _wait_for_challenge_readiness(
                    session, page, pid, msg, kind, timeout_ms, started
                )
            if phase_wanted is not None:
                return _wait_for_phase(
                    session, page, pid, msg, kind, timeout_ms, started
                )
            if kind == "selector":
                selector = msg.get("selector")
                if not isinstance(selector, str) or not selector:
                    return {"ok": False, "id": pid, "error": "wait selector requires selector"}
                state = msg.get("state") or "visible"
                if state not in ("visible", "hidden", "attached"):
                    return {"ok": False, "id": pid, "error": f"unsupported selector state {state!r}"}
                # Do not enter the 25s utility-world handoff loop. The caller
                # timeout, including the 1.5s negative check, is the bound.
                _wait_chunked(session, timeout_ms,
                              lambda ms: page.wait_for_selector(selector, state=state, timeout=ms))
                return waited(kind)
            if kind == "url":
                pattern = msg.get("pattern")
                if not isinstance(pattern, str) or not pattern:
                    return {"ok": False, "id": pid, "error": "wait url requires pattern"}
                _wait_chunked(session, timeout_ms,
                              lambda ms: page.wait_for_url(  # type: ignore[attr-defined]
                                  lambda url: _url_match(url, pattern),
                                  timeout=ms, wait_until="commit"))
                return waited(kind)
            if kind == "network-idle":
                idle = msg.get("idle_ms", 500)
                if isinstance(idle, bool) or not isinstance(idle, (int, float)) or idle < 0:
                    return {"ok": False, "id": pid, "error": "idle_ms must be a non-negative number"}
                _wait_network_idle(session, page, float(idle), timeout_ms, msg.get("ignore_url"))
                return waited(kind)
            if kind == "settle":
                idle = msg.get("idle_ms", 500)
                if isinstance(idle, bool) or not isinstance(idle, (int, float)) or idle < 0:
                    return {"ok": False, "id": pid, "error": "idle_ms must be a non-negative number"}
                selector = msg.get("selector")
                if selector is not None and (not isinstance(selector, str) or not selector):
                    return {"ok": False, "id": pid, "error": "wait settle selector must be a string"}
                _wait_settle(
                    session,
                    page,
                    timeout_ms,
                    float(idle),
                    msg.get("ignore_url"),
                    selector if isinstance(selector, str) and selector else None,
                )
                return waited(kind)
            if kind == "js":
                expr = msg.get("expr")
                if not isinstance(expr, str) or not expr.strip():
                    return {"ok": False, "id": pid, "error": "wait js requires expr"}
                _wait_chunked(session, timeout_ms,
                              lambda ms: page.wait_for_function(_js_expr(expr), timeout=ms))
                return waited(kind)
            return {"ok": False, "id": pid, "error": f"unknown wait target {kind!r}"}
        except Exception as exc:
            text = _probe_err(exc)
            if is_nav_aborted(text) and attempt == 1:
                time.sleep(0.3)
                _refresh_heartbeat(session)
                continue
            if is_nav_aborted(text):
                return _nav_aborted_reply(text)
            if _is_timeout(exc):
                return _timeout_result(pid, started, timeout_ms, _wait_what(kind, msg))
            return {"ok": False, "id": pid, "elapsed_ms": _elapsed_ms(started), "error": text}
    return _nav_aborted_reply("navigation aborted")


def _page_id_of(
    session: Session,
    page: object,
    page_key: object,
    pages: dict | None = None,
) -> int | None:
    pool = session.pages if pages is None else pages
    if page is not None:
        for pid, item in pool.items():
            if item is page:
                return pid
    if isinstance(page_key, str) and page_key:
        for pid, item in pool.items():
            try:
                if _page_key(item) == page_key:
                    return pid
            except Exception:
                continue
    return None


def _body_eligible(content_type: object, size: object) -> bool:
    ctype = content_type.lower() if isinstance(content_type, str) else ""
    if not any(token in ctype for token in ("json", "text", "html")):
        return False
    if isinstance(size, bool) or not isinstance(size, int):
        return True
    return size <= BODY_CAP


def capture_bodies_enabled(msg: dict) -> bool:
    """Bodies only with an explicit opt-in, never by default.

    Two opt-ins exist and both are explicit:

    * ``bodies: true`` on the ``network`` call (the historical per-call
      switch), or
    * ``CAMOUFOX_CAPTURE_BODIES=1`` in the daemon environment for operators
      whose client cannot send the flag.

    Neither is set -> no body is read, so a normal capture stays metadata.
    An explicit ``bodies: false`` wins over the environment opt-in: a caller
    that asks for metadata only must not receive a body because an operator
    exported a default. Invalid non-boolean values fail closed.
    """
    raw = msg.get("bodies") if isinstance(msg, dict) else None
    if raw is True:
        return True
    if raw is False:
        return False
    if raw is not None:
        return False
    return (os.environ.get("CAMOUFOX_CAPTURE_BODIES") or "").strip() == "1"


def _refresh_headers(entry: dict) -> None:
    """Worker thread only. Fills content-type/length when the event payload omitted them."""
    if entry.get("content_type") and entry.get("size"):
        return
    response = entry.get("response")
    if response is None:
        return
    try:
        headers = response.all_headers()
    except Exception:
        return
    if not isinstance(headers, dict):
        return
    if not entry.get("content_type"):
        ctype = headers.get("content-type") or ""
        if isinstance(ctype, str):
            entry["content_type"] = ctype
    if not entry.get("size"):
        raw = headers.get("content-length")
        if isinstance(raw, str) and raw.isdigit():
            entry["size"] = int(raw)


def _read_body(response: object, size: object = None) -> dict[str, str]:
    """Typed body errors: evicted, body_too_large, or the transport detail."""
    if isinstance(size, int) and size > BODY_CAP:
        return {"body_error": "body_too_large"}
    if response is None:
        return {"body_error": "evicted"}
    try:
        text = response.text()  # type: ignore[attr-defined]
    except Exception as exc:
        text_err = _probe_err(exc)
        if "Target closed" in text_err or "has been disposed" in text_err or "unavailable" in text_err:
            return {"body_error": "evicted"}
        return {"body_error": text_err}
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    elif not isinstance(text, str):
        text = str(text)
    if len(text) > BODY_CAP:
        text = text[:BODY_CAP]
    return {"body": text}


def _redact_url(url: str) -> str:
    """Compatibility wrapper around the central URL redaction.

    The old local helper only masked query/fragment names and left userinfo
    untouched.  Every caller now gets the same userinfo + secret-parameter
    redaction as the MCP boundary; the name is kept because existing internal
    tests and scripts reference it.
    """
    return redact_url_public(url)


SENSITIVE_NET = (
    "/auth", "/login", "/signin", "/register", "/mfa", "/users/@me", "/verify",
    "/oauth", "/token", "/session",
)


def _sensitive_url(url: object) -> bool:
    text = str(url or "").lower()
    return any(part in text for part in SENSITIVE_NET)


def _public_network(
    session: Session,
    entry: dict,
    bodies: bool,
    pages: dict | None = None,
) -> dict[str, object]:
    if not entry.get("content_type") or (bodies and not entry.get("size")):
        _refresh_headers(entry)
    # Second defence: entries captured by an older daemon or written directly
    # into the deque still leave through redact_headers/strip_control_sequences.
    request_headers = _public_headers(entry.get("request_headers"))
    response_headers = _public_headers(entry.get("response_headers"))
    out: dict[str, object] = {
        "seq": entry.get("seq"),
        "ts": entry.get("ts"),
        "context_id": entry.get("context_id") or "default",
        # Page ids are local to a context, so resolve them against the pages
        # that own this entry, not against whichever context is active.
        "page_id": _page_id_of(session, entry.get("page"), entry.get("page_key"), pages),
        "method": entry.get("method") or "",
        "url": strip_control_sequences(redact_url_public(entry.get("url") or "")),
        "status": entry.get("status"),
        "content_type": strip_control_sequences(entry.get("content_type") or ""),
        "size": entry.get("size") if isinstance(entry.get("size"), int) else 0,
        "resource_type": entry.get("resource_type") or "",
        "auth_len": entry.get("auth_len") or 0,
        "frame_url": strip_control_sequences(redact_url_public(entry.get("frame_url") or "")),
        "request_headers": request_headers,
        "response_headers": response_headers,
    }
    if bodies:
        if _sensitive_url(out["url"]):
            # Auth responses carry tokens/session data. Never copy them into a
            # body that any agent can read.
            out["body"] = ""
            out["body_error"] = "redacted_sensitive"
        elif _body_eligible(out["content_type"], out["size"]):
            out.update(_read_body(entry.get("response"), out.get("size")))
        elif isinstance(out["size"], int) and out["size"] > BODY_CAP:
            out["body_error"] = "body_too_large"
    return out


def _public_headers(raw: object) -> dict[str, str]:
    """Redact and strip one stored header dict before it leaves the daemon."""
    return {
        strip_control_sequences(name): strip_control_sequences(value)
        for name, value in redact_headers(raw).items()
    }


def _record_response(session: Session, response: object, context_id: str = "default") -> None:
    # Owner-greenlet event handler. Read initializer fields only.
    # response.text() and all_headers() are protocol calls and deadlock here.
    try:
        url = response.url  # type: ignore[attr-defined]
        status = response.status  # type: ignore[attr-defined]
        method = response.request.method  # type: ignore[attr-defined]
        headers = response.headers or {}  # type: ignore[attr-defined]
    except Exception as exc:
        log(f"network capture dropped ({context_id}): {exc}")
        return
    if not isinstance(url, str):
        url = ""
    if isinstance(status, bool) or not isinstance(status, int):
        status = None
    if not isinstance(method, str):
        method = ""
    resource_type = ""
    try:
        resource_type = response.request.resource_type  # type: ignore[attr-defined]
    except Exception:
        resource_type = ""
    if not isinstance(resource_type, str):
        resource_type = ""
    ctype = ""
    size = 0
    response_headers: dict[str, str] = {}
    if isinstance(headers, dict):
        raw_type = headers.get("content-type") or headers.get("Content-Type") or ""
        ctype = raw_type if isinstance(raw_type, str) else str(raw_type)
        raw_len = headers.get("content-length") or headers.get("Content-Length")
        if isinstance(raw_len, str) and raw_len.isdigit():
            size = int(raw_len)
        # Redact at capture time: only the redacted copy is stored in the
        # entry, not even until the reply is built.
        response_headers = redact_headers(headers)
    page = None
    page_key = None
    try:
        page = response.frame.page  # type: ignore[attr-defined]
        page_key = _page_key(page)
    except Exception:
        page = None
        page_key = None
    session.network_seq += 1
    if isinstance(page_key, str) and page_key:
        session.net_activity[page_key] = time.monotonic()
    auth_header = ""
    request_headers: dict[str, str] = {}
    try:
        request = response.request  # type: ignore[attr-defined]
        headers = request.headers or {}
        if isinstance(headers, dict):
            request_headers = redact_headers(headers)
        auth_header = str(
            headers.get("authorization")
            or headers.get("Authorization")
            or ""
        )
    except Exception as exc:  # noqa: BLE001
        log(f"auth header capture failed: {type(exc).__name__}")
    frame_url = ""
    try:
        frame_url = str(response.frame.url or "")
    except Exception:
        frame_url = ""
    session.network.append(
        {
            "seq": session.network_seq,
            "ts": time.time(),
            "context_id": context_id,
            "page_key": page_key,
            "page": page,
            "method": method,
            # Redact at capture time, like the headers: the raw request and
            # iframe URLs (userinfo, code/access_token in query) must not even
            # sit in the deque, let alone reach network.json.
            "url": strip_control_sequences(redact_url_public(url)),
            "status": status,
            "content_type": ctype,
            "size": size,
            "resource_type": resource_type,
            "auth_len": len(auth_header),
            "frame_url": strip_control_sequences(redact_url_public(frame_url)),
            "request_headers": request_headers,
            "response_headers": response_headers,
            "response": response,
        }
    )


def dialog_action(policy: str, dialog_type: str) -> str:
    """accept, dismiss, or gate. Only gate leaves the dialog unanswered."""
    if policy == "gate":
        return "gate"
    if dialog_type in ("alert", "beforeunload"):
        return "accept"
    return "dismiss"


def answer_dialog(dialog: object, action: str, prompt_text: str | None = None) -> None:
    if action == "accept":
        accept = dialog.accept  # type: ignore[attr-defined]
        if prompt_text is None:
            accept()
        else:
            accept(prompt_text=prompt_text)
        return
    if action == "dismiss":
        dialog.dismiss()  # type: ignore[attr-defined]
        return
    raise ValueError(f"dialog action {action!r} is not answerable")


def _dialog_text(dialog: object, name: str) -> str:
    try:
        value = getattr(dialog, name, "")
        if callable(value):
            value = value()
    except Exception as exc:
        return f"<dialog {name} failed: {exc}>"
    return strip_control_sequences(value if isinstance(value, str) else str(value))


def _log_dialog(
    session: Session,
    page_id: int | None,
    dialog_type: str,
    message: str,
    action: str,
) -> None:
    session.dialog_log.append(
        {
            "ts": time.time(),
            "page_id": page_id,
            "type": dialog_type,
            "message": message,
            "action": action,
        }
    )
    extra = len(session.dialog_log) - DIALOG_LOG_CAP
    if extra > 0:
        del session.dialog_log[:extra]


def _dialog_status(session: Session) -> dict:
    pending = session.pending_dialog
    public = None
    if pending:
        public = {
            "type": pending.get("type"),
            "message": pending.get("message"),
            "page_id": pending.get("page_id"),
        }
    return {
        "dialog_policy": session.dialog_policy,
        "pending_dialog": public,
        "dialog_log": list(session.dialog_log[-5:]),
    }


def handle_page_dialog(session: Session, page: object, dialog: object) -> str:
    """Answer or park a JS dialog. Must return without waiting on the page."""
    dialog_type = _dialog_text(dialog, "type")
    message = _dialog_text(dialog, "message")
    try:
        page_key = _page_key(page)
    except Exception:
        page_key = None
    page_id = _page_id_of(session, page, page_key)
    action = dialog_action(session.dialog_policy, dialog_type)
    if action == "gate":
        if session.pending_dialog is not None:
            log("dialog gate: replacing unanswered pending dialog")
        session.pending_dialog = {
            "dialog": dialog,
            "page_id": page_id,
            "type": dialog_type,
            "message": message,
        }
        return action
    answer_dialog(dialog, action)
    _log_dialog(session, page_id, dialog_type, message, action)
    return action


def _attach_dialog(session: Session, page: object) -> None:
    try:
        key = _page_key(page)
    except Exception as exc:
        log(f"dialog attach skipped: {exc}")
        return
    if key in session.dialog_attached:
        return
    session.dialog_attached.add(key)

    def on_dialog(dialog: object) -> None:
        try:
            handle_page_dialog(session, page, dialog)
        except Exception as exc:
            log(f"dialog handler failed: {exc}")

    try:
        page.on("dialog", on_dialog)  # type: ignore[attr-defined]
    except Exception as exc:
        session.dialog_attached.discard(key)
        log(f"dialog listener failed: {exc}")


DIALOG_PASSTHROUGH = frozenset({
    "dialog-accept",
    "dialog-dismiss",
    "probe",
    "list",
    "health",
    "console",
    "console-clear",
    "downloads",
    "registry",
    "registry-prune",
})


def _dialog_block(session: Session, cmd: object) -> dict | None:
    pending = session.pending_dialog
    if not pending or cmd in DIALOG_PASSTHROUGH:
        return None
    return {
        "ok": False,
        "error": (
            f"dialog open: {pending.get('type') or ''}: {pending.get('message') or ''}; "
            "use dialog-accept/dialog-dismiss"
        ),
    }


def _finish_dialog(session: Session, pending: dict, action: str) -> dict:
    session.pending_dialog = None
    page_id = pending.get("page_id")
    _log_dialog(
        session,
        page_id if isinstance(page_id, int) else None,
        str(pending.get("type") or ""),
        str(pending.get("message") or ""),
        action,
    )
    return {
        "ok": True,
        "action": action,
        "type": pending.get("type"),
        "page_id": page_id,
    }


def cmd_dialog_accept(session: Session, msg: dict) -> dict:
    pending = session.pending_dialog
    if not pending:
        return {"ok": False, "error": "no dialog open"}
    if "prompt_text" in msg and not isinstance(msg.get("prompt_text"), str):
        return {"ok": False, "error": "prompt_text must be a string"}
    prompt_text = msg.get("prompt_text") if isinstance(msg.get("prompt_text"), str) else None
    try:
        answer_dialog(pending["dialog"], "accept", prompt_text)
    except Exception as exc:
        return {"ok": False, "error": f"dialog accept failed: {exc}"}
    return _finish_dialog(session, pending, "accept")


def cmd_dialog_dismiss(session: Session, msg: dict) -> dict:
    pending = session.pending_dialog
    if not pending:
        return {"ok": False, "error": "no dialog open"}
    try:
        answer_dialog(pending["dialog"], "dismiss")
    except Exception as exc:
        return {"ok": False, "error": f"dialog dismiss failed: {exc}"}
    return _finish_dialog(session, pending, "dismiss")


_CONSOLE_LEVELS = frozenset({"error", "warning", "info", "debug", "log"})
_AUTH_RE = re.compile(r"(?i)(Authorization:\s*)(?:(?:bearer|basic)\s+)?\S+")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)\S+")
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/=_-]{60,}")
_DOWNLOAD_FIELDS = ("ts", "page_id", "url", "filename", "path", "bytes", "ok", "error")


def console_levels(level: object) -> set[str]:
    """Validierte Console-Filter. Leer oder None heisst: kein Filter."""
    if level is None or level == "" or level == []:
        return set()
    if isinstance(level, str):
        items: list[object] = [level]
    elif isinstance(level, list):
        items = list(level)
    else:
        raise ValueError("level must be a string or list")
    found: set[str] = set()
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"unknown console level {item!r}")
        name = item.strip().lower()
        if name not in _CONSOLE_LEVELS:
            raise ValueError(f"unknown console level {name!r}")
        found.add(name)
    return found


def console_level(kind: object) -> str:
    name = kind.strip().lower() if isinstance(kind, str) else ""
    if name in _CONSOLE_LEVELS:
        return name
    return "log"


def redact_console_text(text: object) -> str:
    raw = strip_control_sequences(text if isinstance(text, str) else str(text))
    raw = _AUTH_RE.sub(r"\1<redacted>", raw)
    raw = _BEARER_RE.sub(r"\1<redacted>", raw)
    return _B64_RUN_RE.sub(lambda match: f"<redacted:{len(match.group(0))}>", raw)


def sanitize_download_name(name: object) -> str:
    text = strip_control_sequences(name if isinstance(name, str) else "")
    text = text.replace("\\", "/").replace("\x00", "")
    base = text.rsplit("/", 1)[-1].strip()
    if base in ("", ".", ".."):
        base = "download"
    return base[:DOWNLOAD_NAME_MAX]


def assert_artifact_path(path: Path) -> Path:
    try:
        return assert_under(path, [ARTIFACTS])
    except PathJailError as exc:
        raise ValueError("download path escaped the artifacts directory") from exc


def download_dest(name: object, stamp: str | None = None) -> Path:
    safe = sanitize_download_name(name)
    if stamp is None or not re.fullmatch(r"[0-9]{8}-[0-9]{6}", stamp):
        stamp = time.strftime("%Y%m%d-%H%M%S")
    root = ARTIFACTS / "downloads"
    dest = root / f"{stamp}_{safe}"
    n = 2
    while dest.exists():
        dest = root / f"{stamp}_{safe}-{n}"
        n += 1
        if n > 1000:
            raise RuntimeError("download name collision limit")
    assert_artifact_path(dest)
    root.mkdir(parents=True, exist_ok=True)
    return dest


def _download_attr(download: object, name: str) -> str:
    try:
        value = getattr(download, name, "")
        if not isinstance(value, str):
            value = "" if value is None else str(value)
        return strip_control_sequences(value)
    except Exception as exc:
        log(f"download {name} failed: {exc}")
        return ""


def _push_download(session: Session, entry: dict[str, object]) -> None:
    session.downloads.append(entry)
    extra = len(session.downloads) - DOWNLOAD_CAP
    if extra > 0:
        del session.downloads[:extra]


def _capture_download(session: Session, page: object, key: str, download: object) -> None:
    filename = sanitize_download_name(_download_attr(download, "suggested_filename"))
    entry: dict[str, object] = {
        "ts": time.time(),
        "page_id": _page_id_of(session, page, key),
        "url": _download_attr(download, "url"),
        "filename": filename,
        "path": "",
        "bytes": 0,
        "ok": False,
        "error": None,
    }
    try:
        dest = download_dest(filename)
        assert_artifact_path(dest)
        save = getattr(download, "save_as", None)
        if not callable(save):
            raise RuntimeError("download has no save_as")
        save(dest)
        saved = assert_artifact_path(dest)
        entry["path"] = str(saved)
        entry["bytes"] = saved.stat().st_size if saved.is_file() else 0
        entry["ok"] = True
    except Exception as exc:
        entry["error"] = _probe_err(exc)
        log(f"download save failed: {exc}")
    _push_download(session, entry)


def _attach_downloads(session: Session, page: object) -> None:
    try:
        key = _page_key(page)
    except Exception as exc:
        log(f"download attach skipped: {exc}")
        return
    if key in session.download_attached:
        return
    session.download_attached.add(key)

    def on_download(download: object) -> None:
        try:
            _capture_download(session, page, key, download)
        except Exception as exc:
            log(f"download capture failed: {exc}")

    try:
        page.on("download", on_download)  # type: ignore[attr-defined]
    except Exception as exc:
        session.download_attached.discard(key)
        log(f"download listener failed: {exc}")


def _public_console_text(text: object, redact: bool) -> str:
    raw = text if isinstance(text, str) else str(text if text is not None else "")
    if redact:
        raw = redact_console_text(raw[: CONSOLE_TEXT_CAP + 80])
    return strip_control_sequences(raw[:CONSOLE_TEXT_CAP])


def cmd_console(session: Session, msg: dict) -> dict[str, object]:
    try:
        levels = console_levels(msg.get("level"))
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    limit = msg.get("limit", 100)
    if limit is None:
        limit = 100
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= CONSOLE_CAP:
        return {"ok": False, "error": f"limit must be an integer from 1 to {CONSOLE_CAP}"}
    redact = msg.get("redact", True)
    if redact is None:
        redact = True
    if not isinstance(redact, bool):
        return {"ok": False, "error": "redact must be a boolean"}
    pid: int | None = None
    if msg.get("id") is not None:
        pid = _require_id(session, msg)
        _sync_pages(session)
        page = session.pages.get(pid)
        if page is None:
            return {"ok": False, "error": f"unknown page id {pid}"}
        keys = [_page_key(page)]
    else:
        keys = list(session.console)
    rows: list[dict[str, object]] = []
    for key in keys:
        for item in session.console.get(key, []):
            kind = console_level(item.get("type"))
            if levels and kind not in levels:
                continue
            rows.append({
                "ts": item.get("ts"),
                "type": kind,
                "text": _public_console_text(item.get("text"), redact),
            })
    rows.sort(key=lambda row: row["ts"] if isinstance(row.get("ts"), (int, float)) else 0)
    window = rows[-limit:]
    return {"ok": True, "id": pid, "count": len(window), "entries": window}


def cmd_console_clear(session: Session, msg: dict) -> dict[str, object]:
    if msg.get("id") is None:
        session.console.clear()
        return {"ok": True, "id": None}
    pid = _require_id(session, msg)
    _sync_pages(session)
    page = session.pages.get(pid)
    if page is None:
        return {"ok": False, "error": f"unknown page id {pid}"}
    session.console.pop(_page_key(page), None)
    return {"ok": True, "id": pid}


def cmd_downloads(session: Session, msg: dict) -> dict[str, object]:
    limit = msg.get("limit", 20)
    if limit is None:
        limit = 20
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= DOWNLOAD_CAP:
        return {"ok": False, "error": f"limit must be an integer from 1 to {DOWNLOAD_CAP}"}
    window = session.downloads[-limit:]
    return {
        "ok": True,
        "downloads": [{key: item.get(key) for key in _DOWNLOAD_FIELDS} for item in window],
    }


BURN_CLEAR_MIN_REASON = 10


def cmd_burn_clear(session: Session, msg: dict) -> dict[str, object]:
    """Lift a host cooldown, but only on the record.

    A bare `burn-clear` was used to keep going after two 403s, which is exactly
    what the burn is there to stop. Reason and actor are now required, the
    action is logged, and `probe` shows it as `last_burn_clear`.
    """
    host = msg.get("host")
    reason = msg.get("reason")
    actor = msg.get("actor")
    if not isinstance(host, (str, type(None))):
        return {"ok": False, "error": "burn-clear requires reason and actor",
                "detail": "host must be a string when given"}
    if isinstance(host, str):
        host = host.strip() or None
    if not isinstance(reason, str) or len(reason.strip()) < BURN_CLEAR_MIN_REASON:
        return {"ok": False, "error": "burn-clear requires reason and actor",
                "detail": f"reason must be a string of at least {BURN_CLEAR_MIN_REASON} characters"}
    if not isinstance(actor, str) or not actor.strip():
        return {"ok": False, "error": "burn-clear requires reason and actor",
                "detail": "actor must be a non-empty string"}
    reason = reason.strip()
    actor = actor.strip()
    target = host or "*"
    now = time.time()
    with session.state_lock:
        before = sorted(name for name, until in session.host_cooldown.items()
                        if until > now and (name == target or target == "*"))
        if host:
            session.host_cooldown.pop(host, None)
        else:
            session.host_cooldown.clear()
        session.last_burn_clear = {
            "host": target,
            "reason": reason,
            "actor": actor,
            "cleared": before,
            "at": round(now, 3),
        }
        remaining = sorted(session.host_cooldown)
    log(f"burn cleared: host={target} reason={reason} actor={actor}")
    return {"ok": True, "host": target, "cleared": before, "burned": remaining,
            "last_burn_clear": session.last_burn_clear}


def _attach_console(session: Session, page: object) -> None:
    _attach_dialog(session, page)
    _attach_downloads(session, page)
    try:
        key = _page_key(page)
    except Exception as exc:
        log(f"console attach skipped: {exc}")
        return
    if key in session.console_attached:
        return
    session.console_attached.add(key)

    def on_console(msg: object) -> None:
        try:
            kind = getattr(msg, "type", "")
            text = getattr(msg, "text", "")
            entry = {
                "ts": time.time(),
                "type": kind if isinstance(kind, str) else str(kind),
                "text": text if isinstance(text, str) else str(text),
            }
        except Exception as exc:
            entry = {"ts": time.time(), "type": "error", "text": f"console capture failed: {exc}"}
        bucket = session.console.setdefault(key, [])
        bucket.append(entry)
        if len(bucket) > CONSOLE_CAP:
            del bucket[:-CONSOLE_CAP]

    try:
        page.on("console", on_console)  # type: ignore[attr-defined]
    except Exception as exc:
        session.console_attached.discard(key)
        log(f"console listener failed: {exc}")


def _prune_console(session: Session, ordered: list[int]) -> None:
    live: set[str] = set()
    for pid in ordered:
        page = session.pages.get(pid)
        if page is None:
            continue
        try:
            live.add(_page_key(page))
        except Exception:
            continue
    for key in list(session.console):
        if key not in live:
            session.console.pop(key, None)
            session.console_attached.discard(key)
            session.dialog_attached.discard(key)
    for key in list(session.download_attached):
        if key not in live:
            session.download_attached.discard(key)
    for key in list(session.net_activity):
        if key not in live:
            session.net_activity.pop(key, None)


def _install_capture(
    session: Session,
    context: object = None,
    context_id: str | None = None,
) -> None:
    """Response-Listener fuer genau einen Kontext; Eintraege werden getaggt.

    Der Default-Kontext wird beim Launch installiert, jeder per session-create
    erzeugte Kontext bekommt seinen eigenen Listener. Ohne den expliziten
    context_id landen die Eintraege sonst unter "default" oder in gar keinem
    Kontext (bisher: session-create installierte nie einen Listener).
    """
    if context is None:
        context = session.context
    cid = context_id or "default"
    if context is None:
        return

    def on_response(response: object) -> None:
        try:
            _record_response(session, response, cid)
        except Exception as exc:
            log(f"network capture dropped ({cid}): {exc}")

    try:
        context.on("response", on_response)
    except Exception as exc:
        log(f"response listener failed ({cid}): {exc}")
    try:
        for page in list(context.pages):  # type: ignore[attr-defined]
            _attach_console(session, page)
    except Exception as exc:
        log(f"initial console attach failed ({cid}): {exc}")
    log("network capture on" if cid == "default" else f"network capture on ({cid})")


def cmd_network(session: Session, msg: dict) -> dict[str, object]:
    _sync_pages(session)
    pid = None
    if msg.get("id") is not None:
        pid = _require_id(session, msg)
        if pid not in session.pages:
            return {"ok": False, "error": f"unknown page id {pid}"}
    filt = msg.get("filter") or {}
    if not isinstance(filt, dict):
        return {"ok": False, "error": "filter must be an object"}
    url_sub = filt.get("url")
    if url_sub is not None and not isinstance(url_sub, str):
        return {"ok": False, "error": "filter.url must be a string"}
    status = filt.get("status")
    if status is not None and (isinstance(status, bool) or not isinstance(status, int)):
        return {"ok": False, "error": "filter.status must be an integer"}
    method = filt.get("method")
    if method is not None and not isinstance(method, str):
        return {"ok": False, "error": "filter.method must be a string"}
    limit = msg.get("limit", 50)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= NETWORK_CAP:
        return {"ok": False, "error": f"limit must be an integer from 1 to {NETWORK_CAP}"}
    raw_bodies = msg.get("bodies")
    if raw_bodies is not None and not isinstance(raw_bodies, bool):
        return {"ok": False, "error": "bodies must be a boolean"}
    bodies = capture_bodies_enabled(msg)
    # C1: a missing context id means "default", exactly like every other
    # command (handle_request/_session_id). Never answer unfiltered: URLs,
    # frame_url and bodies of another agent (even a closed one) stay private.
    context_filter = _session_id(msg)
    state = session.contexts.get(context_filter)
    if state is None:
        return {"ok": False, "error": f"unknown session {context_filter!r}"}
    pages = state.pages
    matched = []
    for entry in session.network:
        if str(entry.get("context_id") or "default") != context_filter:
            continue
        if pid is not None and _page_id_of(
            session, entry.get("page"), entry.get("page_key"), pages,
        ) != pid:
            continue
        if url_sub is not None and url_sub not in str(entry.get("url") or ""):
            continue
        if status is not None and entry.get("status") != status:
            continue
        if method is not None and str(entry.get("method") or "").upper() != method.upper():
            continue
        matched.append(entry)
    window = matched[-limit:]
    return {
        "ok": True,
        "entries": [_public_network(session, entry, bodies, pages) for entry in window],
    }


def _drop_context_network(session: Session, cid: str) -> int:
    """Alle Capture-Eintraege eines Contexts aus der Session-Deque entfernen."""
    keep = [e for e in session.network if str(e.get("context_id") or "default") != cid]
    removed = len(session.network) - len(keep)
    if removed:
        session.network.clear()
        session.network.extend(keep)
    return removed


def cmd_network_clear(session: Session, msg: dict) -> dict[str, object]:
    """Nur die Eintraege des aufgeloesten Contexts loeschen (W3)."""
    cid = _session_id(msg)
    if cid not in session.contexts:
        return {"ok": False, "error": f"unknown session {cid!r}"}
    removed = _drop_context_network(session, cid)
    return {"ok": True, "session_id": cid, "removed": removed}


def _safe_label(label: object, pid: int) -> str:
    if not isinstance(label, str) or not label.strip():
        return f"page{pid}"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", label.strip()).strip(".-")
    return (cleaned or f"page{pid}")[:64]


def _eval_once(page: object, expr: str) -> object:
    try:
        return _playwright_eval(page, expr)
    except Exception as exc:
        if not _unowned(_probe_err(exc)):
            raise
        return _bidi_eval(_page_url(page), expr)


def _artifact_screenshot(page: object) -> bytes:
    last = "screenshot failed"
    for full in (True, False):
        try:
            data = page.screenshot(type="png", full_page=full, timeout=15_000)  # type: ignore[attr-defined]
            if isinstance(data, (bytes, bytearray)) and data:
                return bytes(data)
            last = "screenshot returned no bytes"
        except Exception as exc:
            last = _probe_err(exc)
            if _unowned(last):
                break
    try:
        data = _bidi_screenshot(_page_url(page))
    except Exception as exc:
        raise RuntimeError(f"{last}; bidi: {_probe_err(exc)}") from exc
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise RuntimeError("screenshot returned no bytes")
    return bytes(data)


def _context_for_msg(session: Session, msg: dict):
    cid = _session_id(msg)
    state = session.contexts.get(cid)
    if state is not None:
        return cid, state, state.context
    return cid, None, session.context


def cmd_trace_start(session: Session, msg: dict) -> dict[str, object]:
    cid, state, context = _context_for_msg(session, msg)
    if context is None:
        return {"ok": False, "error": "no browser context"}
    if state is not None and state.trace_active:
        return {"ok": False, "error": "tracing already active"}
    try:
        start_trace(context)
    except ArtifactError as exc:
        return {"ok": False, "error": str(exc)}
    if state is not None:
        state.trace_active = True
    return {"ok": True, "session_id": cid}


def cmd_trace_stop(session: Session, msg: dict) -> dict[str, object]:
    cid, state, context = _context_for_msg(session, msg)
    if context is None:
        return {"ok": False, "error": "no browser context"}
    if state is None or not state.trace_active:
        return {"ok": False, "error": "tracing not active"}
    stamp = time.strftime("%Y%m%d-%H%M%S")
    raw = msg.get("path") or f"{stamp}_trace_{cid}.zip"
    try:
        dest = resolve_path(raw, [ARTIFACTS], base=ARTIFACTS)
    except PathJailError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        stop_trace(context, dest)
    except ArtifactError as exc:
        return {"ok": False, "error": str(exc)}
    with contextlib.suppress(OSError):
        os.chmod(dest, 0o600)
    state.trace_active = False
    return {"ok": True, "session_id": cid, "path": str(dest), "bytes": dest.stat().st_size}


def cmd_pdf(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    raw = msg.get("path") or f"{stamp}_page{pid}.pdf"
    try:
        dest = resolve_path(raw, [ARTIFACTS], base=ARTIFACTS)
    except PathJailError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    try:
        save_pdf(page, dest)
    except UnsupportedArtifact as exc:
        return {"ok": False, "id": pid, "error": str(exc), "unsupported": True}
    except ArtifactError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    with contextlib.suppress(OSError):
        os.chmod(dest, 0o600)
    return {"ok": True, "id": pid, "path": str(dest), "bytes": dest.stat().st_size}


def _artifact_console_line(item: object) -> str:
    """One sanitized console.log line for the artifact bundle.

    Console text is page-controlled.  The reply path already runs
    ``redact_console_text``; the artifact path is a second sink and must use
    the same strip+redact pair, including the timestamp/type fields.
    """
    data = item if isinstance(item, dict) else {}
    stamp = strip_control_sequences(data.get("ts"))
    kind = strip_control_sequences(data.get("type"))
    text = _public_console_text(data.get("text"), True)[:2000]
    return f"{stamp} {kind} {text}"


def cmd_artifacts(session: Session, msg: dict) -> dict[str, object]:
    pid, page = _page_for(session, msg)
    label = msg.get("label")
    name = _safe_label(label, pid)
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = ARTIFACTS / f"{stamp}_{name}"
    n = 2
    while dest.exists():
        dest = ARTIFACTS / f"{stamp}_{name}-{n}"
        n += 1
    if ARTIFACTS.resolve() not in dest.resolve().parents and dest.resolve() != ARTIFACTS.resolve():
        raise ValueError("artifacts path escaped the session directory")
    dest.mkdir(mode=0o700)
    files: list[str] = []
    errors: list[str] = []

    def write_bytes(filename: str, data: bytes) -> None:
        target = dest / filename
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
        files.append(filename)

    def write_text(filename: str, text: str) -> None:
        write_bytes(filename, text.encode("utf-8"))

    try:
        write_bytes("screenshot.png", _artifact_screenshot(page))
    except Exception as exc:
        errors.append(f"screenshot: {_probe_err(exc)}")
    try:
        html = page.content()  # type: ignore[attr-defined]
        if not isinstance(html, str):
            html = str(html)
        write_text("page.html", html)
    except Exception as exc:
        try:
            html = _eval_once(page, "() => document.documentElement ? document.documentElement.outerHTML : ''")
            write_text("page.html", html if isinstance(html, str) else str(html))
        except Exception as exc2:
            errors.append(f"page.html: {_probe_err(exc)}; {_probe_err(exc2)}")
    try:
        text = _eval_once(page, "() => (document.body && document.body.innerText) || ''")
        write_text("page.txt", text if isinstance(text, str) else str(text))
    except Exception as exc:
        errors.append(f"page.txt: {_probe_err(exc)}")
    try:
        # W4: network.json belongs to this context only, like `network`.
        cid = _session_id(msg)
        owner = session.contexts.get(cid)
        owner_pages = owner.pages if owner is not None else session.pages
        entries = []
        for entry in list(session.network):
            if str(entry.get("context_id") or "default") != cid:
                continue
            try:
                entries.append(_public_network(session, entry, False, owner_pages))
            except Exception as exc:
                entries.append({"seq": entry.get("seq"), "error": _probe_err(exc)})
        write_text("network.json", json.dumps(entries, ensure_ascii=False, indent=2))
    except Exception as exc:
        errors.append(f"network.json: {_probe_err(exc)}")
    try:
        key = _page_key(page)
        lines = []
        budget = 256 * 1024
        for item in session.console.get(key, []):
            line = _artifact_console_line(item)
            budget -= len(line) + 1
            if budget < 0:
                lines.append("... console truncated at 256 KiB")
                break
            lines.append(line)
        write_text("console.log", ("\n".join(lines) + "\n") if lines else "")
    except Exception as exc:
        errors.append(f"console.log: {_probe_err(exc)}")
    try:
        meta = {
            "url": strip_control_sequences(redact_url_public(_page_url(page))),
            "title": _page_title(page),
            "ts": time.time(),
            "label": label if isinstance(label, str) and label else None,
        }
        write_text("meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    except Exception as exc:
        errors.append(f"meta.json: {_probe_err(exc)}")
    result: dict[str, object] = {"ok": True, "dir": str(dest.resolve()), "files": files}
    if errors:
        result["errors"] = errors
    return result


def _act_perform(
    page: object,
    action: str,
    selector: object,
    key: object,
    state: dict[str, bool] | None = None,
) -> str | None:
    """Centre-path mouse.click, or keyboard.press. Error text, or None.

    ``state["performed"]`` is set immediately before the trusted mouse/keyboard
    call.  If that call raises (a navigation can abort the protocol call after
    the browser already received the input), the caller must not retry the
    action blindly.
    """
    if action == "click":
        if not isinstance(selector, str) or not selector:
            return "act click requires selector"
        box = page.evaluate(  # type: ignore[attr-defined]
            "(sel) => { const el = document.querySelector(sel); if (!el) return null;"
            " el.scrollIntoView({block: 'center'}); const r = el.getBoundingClientRect();"
            " return {x: r.left + r.width / 2, y: r.top + r.height / 2}; }",
            selector,
        )
        if not isinstance(box, dict):
            return f"no element for {selector!r}"
        if state is not None:
            state["performed"] = True
        page.mouse.click(float(box["x"]), float(box["y"]))  # type: ignore[attr-defined]
        return None
    if not isinstance(key, str) or not key:
        return "act key requires key"
    if isinstance(selector, str) and selector:
        # Focus via the centre path (scroll into view) before the key.
        found = page.evaluate(  # type: ignore[attr-defined]
            "(sel) => { const el = document.querySelector(sel); if (!el) return false;"
            " el.scrollIntoView({block: 'center'}); el.focus(); return true; }",
            selector,
        )
        if not found:
            return f"no element for {selector!r}"
    if state is not None:
        state["performed"] = True
    page.keyboard.press(key)  # type: ignore[attr-defined]
    return None


HISTORY_HOOK = """() => {
  const state = window.__cfxNav || (window.__cfxNav = {n: 0, kind: ''});
  if (state.armed) return state.n;
  state.armed = true;
  const bump = (kind) => { state.n += 1; state.kind = kind; };
  const wrap = (name, kind) => {
    const orig = history[name];
    if (typeof orig !== 'function' || orig.__cfx) return;
    const wrapped = function() {
      const result = orig.apply(this, arguments);
      bump(kind);
      return result;
    };
    wrapped.__cfx = true;
    history[name] = wrapped;
  };
  wrap('pushState', 'pushState');
  wrap('replaceState', 'replaceState');
  window.addEventListener('hashchange', () => bump('hash'));
  window.addEventListener('popstate', () => bump('popstate'));
  return state.n;
}"""

NAV_SNAP_JS = (
    "() => ({n: window.__cfxNav ? window.__cfxNav.n : null,"
    " kind: window.__cfxNav ? window.__cfxNav.kind : '', url: location.href})"
)

TOKEN_JS = (
    "(sel) => { const el = document.querySelector(sel); if (!el) return null;"
    " const text = (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 120);"
    " return el.tagName + '|' + text + '|' + String(el.className || '').slice(0, 80); }"
)


def _arm_history(page: object) -> dict:
    try:
        page.evaluate(HISTORY_HOOK)  # type: ignore[attr-defined]
        snap = page.evaluate(NAV_SNAP_JS)  # type: ignore[attr-defined]
    except Exception:
        return {"n": None, "kind": "", "url": _page_url(page)}
    if not isinstance(snap, dict):
        return {"n": None, "kind": "", "url": _page_url(page)}
    return snap


def _selector_token(page: object, selector: str) -> str | None:
    try:
        token = page.evaluate(TOKEN_JS, selector)  # type: ignore[attr-defined]
    except Exception:
        return None
    return token if isinstance(token, str) else None


def _pump(page: object, ms: float) -> None:
    try:
        page.wait_for_timeout(ms)  # type: ignore[attr-defined]
    except Exception:
        time.sleep(max(ms, 1.0) / 1000.0)


def _poll_act(
    session: Session,
    page: object,
    wait_for: str,
    pattern: str,
    selector: str,
    state: str,
    timeout_ms: float,
    before_url: str,
    before_n: object,
    before_token: object,
    seen: dict,
) -> str | None:
    deadline = time.monotonic() + timeout_ms / 1000.0
    while True:
        snap: dict = {}
        try:
            raw = page.evaluate(NAV_SNAP_JS)  # type: ignore[attr-defined]
            if isinstance(raw, dict):
                snap = raw
        except Exception:
            snap = {}
        now_url = snap.get("url") if isinstance(snap.get("url"), str) else ""
        if not now_url:
            now_url = seen.get("url") if isinstance(seen.get("url"), str) else ""
        if not now_url:
            with contextlib.suppress(Exception):
                now_url = _page_url(page)
        if wait_for in ("url", "nav"):
            signal = nav_signal(
                before_url, before_n, snap.get("url") or now_url, snap.get("n"), snap.get("kind"), seen.get("url"),
            )
            if signal and (wait_for == "nav" or _url_match(now_url, pattern)):
                return signal
        if wait_for == "selector" and selector_advanced(
            before_token,
            _selector_token(page, selector),
            bool(now_url) and now_url != before_url,
            state,
        ):
            return "selector"
        if time.monotonic() >= deadline:
            return None
        _pump(page, 50)
        _refresh_heartbeat(session)


def _act_armed(
    session: Session,
    page: object,
    pid: int,
    action: str,
    selector: object,
    key: object,
    wait_for: str,
    pattern: str,
    expr: object,
    state: str,
    timeout_ms: float,
    idle_ms: float,
    extra: object,
    started: float,
) -> dict[str, object]:
    before_url = _page_url(page)
    armed = _arm_history(page) if wait_for in ("url", "nav", "selector") else {"n": None}
    before_token = _selector_token(page, selector) if wait_for == "selector" and isinstance(selector, str) else None
    seen: dict = {"url": None}

    def on_frame(frame: object, box: dict = seen) -> None:
        try:
            if getattr(frame, "parent_frame", None) is not None:
                return
            box["url"] = frame.url  # type: ignore[attr-defined]
        except Exception:
            return

    if wait_for in ("url", "nav"):
        with contextlib.suppress(Exception):
            page.on("framenavigated", on_frame)  # type: ignore[attr-defined]
    perform_state: dict[str, bool] = {}
    try:
        err = _act_perform(page, action, selector, key, perform_state)
        if err and not (wait_for in ("url", "nav") and is_nav_aborted(err)):
            return {"ok": False, "id": pid, "error": err}
        signal: str | None = None
        if wait_for == "js":
            _wait_chunked(
                session, timeout_ms, lambda ms: page.wait_for_function(_js_expr(str(expr)), timeout=ms),  # type: ignore[attr-defined]
            )
        elif wait_for == "settle":
            _wait_settle(session, page, timeout_ms, idle_ms, extra, None)
            signal = "settle"
        elif wait_for == "none":
            try:
                _wait_settle(session, page, min(timeout_ms, 3000.0), 200.0, extra, None)
            except Exception as exc:
                if is_nav_aborted(_probe_err(exc)) or not _is_timeout(exc):
                    raise
        else:
            signal = _poll_act(
                session, page, wait_for, pattern,
                selector if isinstance(selector, str) else "",
                state, timeout_ms, before_url, armed.get("n"), before_token, seen,
            )
            if signal is None:
                return _timeout_result(pid, started, timeout_ms, wait_for, partial=True)
        after = _page_url(page)
        out: dict[str, object] = {
            "ok": True,
            "id": pid,
            "url": after,
            "navigated": after != before_url or signal in ("commit", "history", "hash", "url"),
            "elapsed_ms": _elapsed_ms(started),
        }
        if signal:
            out["signal"] = signal
        return out
    except TimeoutError:
        return _timeout_result(
            pid,
            started,
            timeout_ms,
            wait_for,
            partial=bool(perform_state.get("performed")),
        )
    except Exception as exc:
        text = _probe_err(exc)
        if is_nav_aborted(text) and perform_state.get("performed"):
            # The browser may already have received the click/key before the
            # protocol call was aborted. Returning an explicit marker lets
            # cmd_act skip the blind retry.
            reply = _nav_aborted_reply(text)
            reply["action_performed"] = True
            reply["partial"] = True
            return reply
        raise
    finally:
        if wait_for in ("url", "nav"):
            with contextlib.suppress(Exception):
                page.remove_listener("framenavigated", on_frame)  # type: ignore[attr-defined]


def cmd_act(session: Session, msg: dict) -> dict[str, object]:
    action = msg.get("action")
    if action not in ("click", "key"):
        return {"ok": False, "error": "act requires action click or key"}
    selector = msg.get("selector")
    key = msg.get("key")
    if action == "click" and (not isinstance(selector, str) or not selector):
        return {"ok": False, "error": "act click requires selector"}
    if action == "key" and (not isinstance(key, str) or not key):
        return {"ok": False, "error": "act key requires key"}
    wait_for = msg.get("for") or "none"
    if wait_for not in ("url", "selector", "js", "nav", "settle", "none"):
        return {"ok": False, "error": f"unsupported act target {wait_for!r}"}
    pattern = msg.get("pattern")
    if wait_for == "url" and (not isinstance(pattern, str) or not pattern):
        return {"ok": False, "error": "act url requires pattern"}
    expr = msg.get("expr")
    if wait_for == "js" and (not isinstance(expr, str) or not expr.strip()):
        return {"ok": False, "error": "act js requires expr"}
    if wait_for == "selector" and (not isinstance(selector, str) or not selector):
        return {"ok": False, "error": "act selector requires selector"}
    state = msg.get("state") or "visible"
    if wait_for == "selector" and state not in ("visible", "hidden", "attached"):
        return {"ok": False, "error": f"unsupported selector state {state!r}"}
    idle = msg.get("idle_ms", 500)
    if wait_for == "settle" and (isinstance(idle, bool) or not isinstance(idle, (int, float)) or idle < 0):
        return {"ok": False, "error": "idle_ms must be a non-negative number"}
    try:
        timeout_ms = min(_timeout_ms(msg), 60_000.0)
        observe_window = observe_ms(msg, action_watch_ms())
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    started = time.monotonic()
    last_text = ""
    pid = 0
    for attempt in (1, 2):
        try:
            pid, page = _page_for(session, msg)
            _refresh_heartbeat(session)
            problem, checked = _check_action_expectations(session, page, pid, msg)
            if problem is not None:
                return problem
            reply = _act_armed(
                session, page, pid, action, selector, key, wait_for,
                pattern if isinstance(pattern, str) else "",
                expr, state, timeout_ms,
                float(idle) if wait_for == "settle" else 500.0,
                msg.get("ignore_url"), started,
            )
            if reply.get("ok"):
                if checked:
                    reply["verified"] = True
                # Keep the continuous observation in sync even for the
                # combined click/key command; a key press gets the same
                # bounded watch as click/type.
                snapshot = _observe_after_action(
                    session, page, reason="act", window_ms=observe_window
                )
                return _reply_phase_fields(reply, snapshot)
            error = str(reply.get("error") or "")
            last_text = error
            if is_nav_aborted(error) and attempt == 1 and not reply.get("action_performed"):
                time.sleep(0.3)
                _refresh_heartbeat(session)
                continue
            return reply
        except Exception as exc:
            text = _probe_err(exc)
            last_text = text
            if is_nav_aborted(text) and attempt == 1:
                time.sleep(0.3)
                _refresh_heartbeat(session)
                continue
            if is_nav_aborted(text):
                return _nav_aborted_reply(text)
            raise
    return _nav_aborted_reply(last_text)


VERIFY_SELECTOR_JS = (
    "(sel) => { try { return document.querySelectorAll(sel).length; }"
    " catch (e) { return -1; } }"
)

VERIFY_TEXT_JS = (
    "(needle) => { const text = (document.body && document.body.innerText) || '';"
    " return String(text).includes(needle); }"
)

# The field value never leaves the page: the script reduces it to presence and
# length and returns only those. A password/secret field's length is dropped by
# the daemon before the reply is built.
VERIFY_FIELD_JS = r"""(spec) => {
  let el = null;
  try { el = document.querySelector(spec.selector); }
  catch (e) { return {invalid: true}; }
  if (!el) return {found: false};
  const tag = String(el.tagName || '').toLowerCase();
  const type = String(el.type || '').toLowerCase();
  const form = tag === 'input' || tag === 'textarea' || tag === 'select';
  const raw = form ? String(el.value == null ? '' : el.value) : '';
  const secret = form && (type === 'password' || type === 'hidden');
  return {
    found: true,
    tag: tag,
    type: type,
    name: (el.getAttribute('name') || el.id || el.getAttribute('aria-label') || '').slice(0, 80),
    secret: secret,
    value_present: form ? raw.length > 0 : null,
    value_len: form ? raw.length : null,
    disabled: !!el.disabled,
    checked: (type === 'checkbox' || type === 'radio') ? !!el.checked : null
  };
}"""


def _read_back_selector(item: object) -> tuple[str | None, str | None, str | None]:
    """Turn one ``read_back`` entry into ``(label, selector, error)``.

    Strings matching ``e12`` are snapshot refs; every other string is a CSS
    selector. Dicts name their target explicitly.
    """
    if isinstance(item, str):
        if not item:
            return None, None, "read_back entries must not be empty"
        if valid_ref(item):
            return item, ref_selector(item), None
        return strip_control_sequences(item), item, None
    if isinstance(item, dict):
        ref = item.get("ref")
        selector = item.get("selector")
        if ref is not None and selector is not None:
            return None, None, "read_back entry has both ref and selector"
        if ref is not None:
            if not valid_ref(ref):
                return None, None, "read_back.ref must look like e12"
            return str(ref), ref_selector(ref), None
        if selector is not None:
            if not isinstance(selector, str) or not selector:
                return None, None, "read_back.selector must be a non-empty string"
            return strip_control_sequences(selector), selector, None
        return None, None, "read_back entry needs ref or selector"
    return None, None, "read_back entries must be strings or objects"


def _public_read_back(label: str, raw: object) -> dict[str, object] | None:
    """Reduce a read-back result to metadata; never echo a field value."""
    if not isinstance(raw, dict):
        return None
    item: dict[str, object] = {"for": strip_control_sequences(label)}
    if raw.get("invalid"):
        item["found"] = False
        item["invalid_selector"] = True
        return item
    item["found"] = bool(raw.get("found"))
    if not item["found"]:
        return item
    tag = str(raw.get("tag") or "").strip().lower()
    field_type = str(raw.get("type") or "").strip().lower()
    item["tag"] = tag
    item["type"] = field_type
    item["name"] = normalize_name(raw.get("name"))
    item["disabled"] = bool(raw.get("disabled"))
    if raw.get("checked") is not None:
        item["checked"] = bool(raw.get("checked"))
    present = bool(raw.get("value_present"))
    secret_field = bool(raw.get("secret")) or (
        tag == "input" and field_type in ("password", "hidden")
    )
    item["value_present"] = present
    item["masked"] = "***" if present else ""
    if not secret_field:
        length = raw.get("value_len")
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            length = 0
        item["value_len"] = length
    else:
        item["sensitive"] = True
    return item


def cmd_verify(session: Session, msg: dict) -> dict[str, object]:
    """Post-run verification: URL, selector, visible text and masked read-back.

    Every supplied check is evaluated and reported in ``checks``; the reply
    carries the required ``ok``/``matched``/``expected``/``actual`` fields.
    ``ok`` is true only when all supplied checks match. A mismatch is a normal
    verification result, not a daemon error; ``error`` is reserved for invalid
    arguments. Read-back values are never returned, only presence, length and
    a fixed mask.
    """
    pid, page = _page_for(session, msg)
    url_substr = msg.get("url_substr")
    selector = msg.get("selector")
    text = msg.get("text")
    read_back = msg.get("read_back")

    if url_substr is not None and (not isinstance(url_substr, str) or not url_substr):
        return {"ok": False, "id": pid, "error": "url_substr must be a non-empty string"}
    if selector is not None and (not isinstance(selector, str) or not selector):
        return {"ok": False, "id": pid, "error": "selector must be a non-empty string"}
    if text is not None and (not isinstance(text, str) or not text):
        return {"ok": False, "id": pid, "error": "text must be a non-empty string"}
    if read_back is not None:
        if not isinstance(read_back, list) or not read_back:
            return {"ok": False, "id": pid, "error": "read_back must be a non-empty list"}
        if len(read_back) > 32:
            return {"ok": False, "id": pid, "error": "read_back supports at most 32 entries"}
    if url_substr is None and selector is None and text is None and not read_back:
        return {
            "ok": False,
            "id": pid,
            "error": "verify requires url_substr, selector, text or read_back",
        }

    expected: dict[str, object] = {}
    actual: dict[str, object] = {}
    checks: dict[str, object] = {}
    matched = True

    actual_url = _page_url(page)
    actual["url"] = strip_control_sequences(redact_url_public(actual_url))
    if url_substr is not None:
        # Match on the raw substring, but never echo a token from the caller's
        # expectation back into a reply that may end up in a log.
        expected["url_substr"] = strip_control_sequences(redact_text(url_substr))
        found = url_substr in actual_url
        matched = matched and found
        checks["url"] = {
            "matched": found,
            "expected": expected["url_substr"],
            "actual": actual["url"],
        }

    if selector is not None:
        expected["selector"] = strip_control_sequences(selector)
        try:
            count = page.evaluate(VERIFY_SELECTOR_JS, selector)  # type: ignore[attr-defined]
        except Exception as exc:
            return {
                "ok": False,
                "matched": False,
                "id": pid,
                "error": "invalid selector",
                "detail": strip_control_sequences(_probe_err(exc)),
                "expected": expected,
                "actual": actual,
            }
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            return {
                "ok": False,
                "matched": False,
                "id": pid,
                "error": "invalid selector",
                "detail": "the page rejected the selector",
                "expected": expected,
                "actual": actual,
            }
        found = count > 0
        matched = matched and found
        actual["selector_count"] = count
        checks["selector"] = {
            "matched": found,
            "expected": strip_control_sequences(selector),
            "actual": count,
        }

    if text is not None:
        expected["text"] = strip_control_sequences(text)[:500]
        try:
            found = bool(page.evaluate(VERIFY_TEXT_JS, text))  # type: ignore[attr-defined]
        except Exception as exc:
            return {
                "ok": False,
                "matched": False,
                "id": pid,
                "error": "text check failed",
                "detail": strip_control_sequences(_probe_err(exc)),
                "expected": expected,
                "actual": actual,
            }
        matched = matched and found
        actual["text_found"] = found
        checks["text"] = {
            "matched": found,
            "expected": expected["text"],
            "actual": found,
        }

    if read_back:
        fields: list[dict[str, object]] = []
        all_found = True
        for item in read_back:
            label, field_selector, error = _read_back_selector(item)
            if error is not None:
                return {
                    "ok": False,
                    "matched": False,
                    "id": pid,
                    "error": "invalid read_back",
                    "detail": error,
                    "expected": expected,
                    "actual": actual,
                }
            assert field_selector is not None
            assert label is not None
            raw = page.evaluate(VERIFY_FIELD_JS, {"selector": field_selector})  # type: ignore[attr-defined]
            field = _public_read_back(label, raw)
            if field is None:
                all_found = False
                fields.append({"for": label, "found": False})
                continue
            all_found = all_found and bool(field.get("found"))
            fields.append(field)
        matched = matched and all_found
        actual["read_back"] = fields
        checks["read_back"] = {
            "matched": all_found,
            "expected": [field.get("for") for field in fields],
            "actual": [bool(field.get("found")) for field in fields],
        }

    return {
        "ok": matched,
        "matched": matched,
        "id": pid,
        "expected": expected,
        "actual": actual,
        "checks": checks,
    }


def _session_id(msg: dict) -> str:
    raw = msg.get("session_id") or msg.get("session") or "default"
    return str(raw).strip()[:40] or "default"


def _session_name(raw: object, fallback: str) -> str:
    text = str(raw or fallback).strip()
    text = re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-")
    return (text or fallback)[:40]


def context_cap_error(session: "Session") -> dict[str, object] | None:
    """Hard admission cap: never create a context past CAMOUFOX_MAX_CONTEXTS."""
    limit = int(getattr(session, "max_contexts", MAX_CONTEXTS_DEFAULT))
    count = len(session.contexts)
    if count < limit:
        return None
    return {
        "ok": False,
        "error": "context_limit",
        "status": 409,
        "limit": limit,
        "count": count,
        "detail": (
            f"CAMOUFOX_MAX_CONTEXTS={limit} reached ({count} live contexts); "
            "close an idle context first"
        ),
    }


def context_tombstoned(cid: str) -> bool:
    """True when the id was explicitly closed and must not be resurrected."""
    meta = read_context_index().get(cid)
    return isinstance(meta, dict) and bool(meta.get("closed"))


def context_unknown_reply(cid: str) -> dict[str, object]:
    """404/410 for an id that has no live context."""
    if context_tombstoned(cid):
        return {
            "ok": False,
            "error": "session_closed",
            "status": 410,
            "detail": (
                f"session {cid!r} was closed; create it explicitly with "
                "session-create if you really want it back"
            ),
        }
    return {
        "ok": False,
        "error": f"unknown session {cid!r}",
        "status": 404,
        "detail": f"unknown session {cid!r}",
    }


def cmd_session_list(session: Session) -> dict:
    sessions = []
    for state in session.contexts.values():
        sessions.append(
            {
                "id": state.id,
                "name": state.name,
                "pages": len(state.page_cache),
                "active": state.active_id,
                "current": state.id == session.current_context_id,
                "created_at": state.created_at,
            }
        )
    return {"ok": True, "sessions": sessions, "current": session.current_context_id}


PROXY_SCHEMES = ("http", "https", "socks5")
PROXY_HINT = (
    "proxy must be http(s):// or socks5://host:port "
    "or an object {server, username?, password?}"
)


def _mask_proxy(server: object) -> str:
    """Proxy-URL fuer Logs: eingebettete Zugangsdaten niemals im Klartext."""
    text = str(server or "")
    parts = urlsplit(text)
    if "@" not in parts.netloc:
        return text
    host = parts.netloc.rsplit("@", 1)[1]
    return f"{parts.scheme}://***@{host}"


def _normalize_proxy(raw: object) -> dict:
    """Playwright-Proxy aus String oder Dict bauen, ValueError bei Unsinn.

    Erlaubt sind http, https und socks5 (Playwright-Schema). Zugangsdaten
    kommen entweder inline in der URL oder als username/password im Dict.
    """
    username = password = ""
    if isinstance(raw, str):
        server = raw.strip()
    elif isinstance(raw, dict):
        server = str(raw.get("server") or "").strip()
        user_raw = raw.get("username")
        pass_raw = raw.get("password")
        if user_raw is not None and not isinstance(user_raw, str):
            raise ValueError("proxy.username must be a string")
        if pass_raw is not None and not isinstance(pass_raw, str):
            raise ValueError("proxy.password must be a string")
        username = (user_raw or "").strip()
        password = pass_raw or ""
    else:
        raise ValueError(PROXY_HINT)
    if not server:
        raise ValueError(PROXY_HINT)
    parts = urlsplit(server)
    scheme = parts.scheme.lower()
    if scheme not in PROXY_SCHEMES or not parts.hostname:
        raise ValueError(PROXY_HINT)
    try:
        parts.port  # noqa: B018 - raises on a non-numeric port
    except ValueError:
        raise ValueError("proxy port must be a number") from None
    # W6: an unencoded '#'/'?' ends the authority in urlsplit, so
    # "http://user:123#x@real:8080" would silently become the host "user" on
    # port 123 without credentials. Credentials must be percent-encoded.
    if "#" in server or "?" in server:
        raise ValueError(
            "proxy URL must not contain '#' or '?'; percent-encode credentials"
        )
    hostport = parts.netloc.rsplit("@", 1)[-1]
    if parts.username is not None:
        # W6: userinfo in the URL is real auth, not decoration. Extract it and
        # strip it from the server, otherwise the proxy runs unauthenticated
        # while the masked log looks like auth is configured.
        username = username or unquote(parts.username)
        password = password or unquote(parts.password or "")
    if password and not username:
        raise ValueError("proxy password requires a username")
    if scheme == "socks5" and (username or password):
        # W7: Firefox aborts with "Browser does not support socks5 proxy
        # authentication" at context create; reject it here instead.
        raise ValueError("socks5 proxy authentication is not supported")
    proxy: dict = {"server": f"{scheme}://{hostport}"}
    if username:
        proxy["username"] = username
    if password:
        proxy["password"] = password
    return proxy


def _proxy_relaxes_tls(proxy: dict) -> bool:
    """Nur HTTP(S)-Proxies brauchen die TLS-Ausnahme (MITM-CA fehlt im Profil).

    Ein socks5-Tunnel terminiert kein TLS, dort bleibt die Pruefung an (W5).
    """
    scheme = str(proxy.get("server") or "").split("://", 1)[0].lower()
    return scheme in ("http", "https")


def _apply_proxy(kwargs: dict, proxy: dict) -> None:
    kwargs["proxy"] = proxy
    if _proxy_relaxes_tls(proxy):
        kwargs["ignore_https_errors"] = True


def _saved_context_proxy(cid: str) -> dict | None:
    """Persistierten Context-Proxy lesen und validieren.

    Liest den Index-Eintrag des Contexts, auch den Grabstein eines per
    session-close beendeten Slots. ValueError, wenn der Eintrag kaputt ist:
    dann darf session-create nicht still auf die Host-IP zurueckfallen (W3).
    """
    meta = read_context_index().get(cid)
    if not isinstance(meta, dict) or "proxy" not in meta:
        return None
    return _normalize_proxy(meta.get("proxy"))


def _env_default_proxy() -> dict | None:
    """Browserweiter Default aus CAMOUFOX_PROXY, validiert; None wenn leer."""
    raw = (os.environ.get("CAMOUFOX_PROXY") or "").strip()
    if not raw:
        return None
    try:
        return _normalize_proxy(raw)
    except ValueError as exc:
        # A broken env default must not take the daemon down.
        log(f"CAMOUFOX_PROXY ignored: {exc}")
        return None


def _init_script_size(raw: object) -> tuple[str, int]:
    """Validate one init script and return it with its UTF-8 byte count.

    An empty string is valid (Playwright accepts it and it simply does
    nothing). The limit counts bytes, not characters, because the protocol
    line is UTF-8 on the wire.
    """
    if not isinstance(raw, str):
        raise ValueError(INIT_SCRIPT_INVALID)
    try:
        size = len(raw.encode("utf-8"))
    except UnicodeEncodeError:
        # A lone surrogate from JSON is not representable as UTF-8.
        raise ValueError(INIT_SCRIPT_INVALID) from None
    if size > INIT_SCRIPT_MAX_BYTES:
        raise ValueError(INIT_SCRIPT_INVALID)
    return raw, size


def _attach_init_script(state: ContextState, script: str, size: int) -> None:
    """Register one init script on a live context via Playwright.

    The source is only ever passed to Playwright (with the main-world marker)
    and never logged, echoed in a reply, or written to disk. Error texts carry
    only the exception type, so no fragment can leak through a browser error.
    """
    if not main_world_enabled():
        # Defense in depth: never attach into the isolated world silently.
        raise InitScriptError(INIT_SCRIPT_NO_MAIN_WORLD)
    try:
        state.context.add_init_script(  # type: ignore[attr-defined]
            script=MAIN_WORLD_PREFIX + script
        )
    except Exception as exc:
        raise InitScriptError(f"init script failed: {type(exc).__name__}") from None
    state.init_scripts += 1
    state.init_script_bytes += size


def cmd_session_create(session: Session, msg: dict) -> dict:
    browser = getattr(session.context, "browser", None)
    if browser is None:
        return {"ok": False, "error": "browser contexts not available"}
    cid = _session_name(msg.get("id") or msg.get("session_id") or msg.get("name"), "agent")
    if cid == "default":
        return {"ok": False, "error": "default context already exists"}
    if cid in session.contexts:
        return {"ok": False, "error": f"session {cid!r} already exists"}
    cap = context_cap_error(session)
    if cap is not None:
        return cap
    name = _session_name(msg.get("name"), cid)
    # Validate before touching the browser or the disk: a rejected init script
    # must not leave a half-created context behind.
    init_script: str | None = None
    init_bytes = 0
    if "init_script" in msg:
        if not main_world_enabled():
            return {"ok": False, "error": INIT_SCRIPT_NO_MAIN_WORLD}
        try:
            init_script, init_bytes = _init_script_size(msg["init_script"])
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
    kwargs: dict = {"accept_downloads": True}
    proxy: dict | None = None
    proxy_source = ""
    raw_proxy = msg.get("proxy")
    if raw_proxy is not None and raw_proxy != "":
        try:
            proxy = _normalize_proxy(raw_proxy)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        proxy_source = "explicit"
    else:
        # C4: an existing context (live index entry, or the tombstone of a
        # closed slot) keeps its proxy. Explicit request beats it, the env
        # default is only the last resort.
        try:
            proxy = _saved_context_proxy(cid)
        except ValueError as exc:
            # W3: never silently come back on the host IP.
            log(f"context {cid}: stored proxy unusable: {exc}")
            return {"ok": False, "error": f"stored proxy unusable: {exc}"}
        if proxy is not None:
            proxy_source = "index"
        else:
            # W8: CAMOUFOX_PROXY is browser-wide, but ignore_https_errors is a
            # launch option that new contexts do not inherit. Without this an
            # agent context runs strict TLS against the MITM proxy and every
            # HTTPS request fails.
            proxy = _env_default_proxy()
            proxy_source = "CAMOUFOX_PROXY"
    if proxy is not None:
        _apply_proxy(kwargs, proxy)
    storage = msg.get("storage_state")
    if isinstance(storage, str) and storage:
        try:
            kwargs["storage_state"] = str(resolve_path(storage, [ROOT, ROOT / "inbox"], base=ROOT, must_exist=True))
        except PathJailError as exc:
            return {"ok": False, "error": str(exc)}
    elif context_state_path(cid).is_file():
        # a context that existed before this process started
        kwargs["storage_state"] = str(context_state_path(cid))
    try:
        context = browser.new_context(**kwargs)
    except Exception as exc:
        return {"ok": False, "error": f"context create failed: {exc}"}
    created = False
    try:
        try:
            context.set_default_timeout(15_000)
        except Exception:
            pass
        state = ContextState(cid, name, context)
        state.proxy = proxy
        state.cookie_jar = ROOT / "contexts" / f"{cid}.json"
        if init_script is not None:
            # Attached before the context is registered or navigated, so the
            # very first document already sees it (and every frame).
            try:
                _attach_init_script(state, init_script, init_bytes)
            except InitScriptError as exc:
                return {"ok": False, "error": str(exc)}
            log(f"context {cid}: init script attached ({init_bytes} bytes)")
        cookies = msg.get("cookies")
        if isinstance(cookies, list) and cookies:
            context.add_cookies(cookies)
        elif isinstance(msg.get("cookies_file"), str):
            try:
                seed_path = resolve_path(msg["cookies_file"], [ROOT, ROOT / "inbox"],
                                         base=ROOT, must_exist=True)
                payload = json.loads(seed_path.read_text())
                if isinstance(payload, list) and payload:
                    context.add_cookies(payload)
            except (OSError, json.JSONDecodeError) as exc:
                log(f"cookie seed failed for {cid}: {exc}")
        elif state.cookie_jar.exists():
            try:
                payload = json.loads(state.cookie_jar.read_text())
                if isinstance(payload, list) and payload:
                    context.add_cookies(payload)
            except (OSError, json.JSONDecodeError) as exc:
                log(f"context cookie jar unreadable for {cid}: {exc}")
        session.contexts[cid] = state
        created = True
        # A new context needs its own response listener, otherwise `network`
        # stays empty for every agent context created here.
        _install_capture(session, context, cid)
        # Egress gate: every request of this context (documents, redirects,
        # subresources) is checked even when the net policy is empty.
        try:
            install_net_policy_route(state)
            install_navigation_guard(state)
        except Exception as exc:
            # Fail closed: a context whose requests are not filtered must not
            # stay alive without the gate.
            session.contexts.pop(cid, None)
            created = False
            return {"ok": False, "error": f"egress route failed: {exc}"}
        _install_challenge_events(session, state)
        if context_tombstoned(cid):
            # Explicit recreate clears the tombstone now, not only after the
            # first open/goto/cookies-import. A crash before that would
            # otherwise leave a live context whose id still answers 410.
            index_context(cid, name, proxy)
        if proxy is not None:
            tls = "ignore_https_errors=True" if _proxy_relaxes_tls(proxy) else "tls strict"
            log(
                f"context {cid}: proxy {_mask_proxy(proxy['server'])} "
                f"({proxy_source}, {tls})"
            )
        return {"ok": True, "session_id": cid, "name": name, **(
            {"init_script_bytes": init_bytes} if init_script is not None else {}
        )}
    finally:
        if not created:
            # Same order as session-close: a half-created context is closed
            # through the page-safe path (normally it has no pages yet).
            _close_context_pages_first(cid, context)
            with contextlib.suppress(Exception):
                context.close()


def cmd_session_init_script(session: Session, msg: dict) -> dict:
    """Attach another init script to an existing context.

    Only future navigations (and future frames) are instrumented; pages that
    are already loaded keep the scripts they started with. The daemon never
    evaluates the source itself.
    """
    cid = _session_id(msg)
    state = session.contexts.get(cid)
    if state is None:
        return {"ok": False, "error": f"unknown session {cid!r}"}
    if not main_world_enabled():
        return {"ok": False, "error": INIT_SCRIPT_NO_MAIN_WORLD}
    try:
        script, size = _init_script_size(msg.get("script"))
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        _attach_init_script(state, script, size)
    except InitScriptError as exc:
        return {"ok": False, "error": str(exc)}
    log(
        f"context {cid}: init script attached ({size} bytes, "
        f"total {state.init_scripts})"
    )
    return {"ok": True, "session_id": cid, "init_scripts": state.init_scripts}


def _close_context_pages_first(cid: str, context: object) -> int:
    """Close a context's pages before the context itself, keeping the browser.

    In this Camoufox/Playwright build `context.close()` with open pages tears
    down the browser process ("playwright browser disconnected"), so every
    other session loses its browser too. Closing the pages one by one first,
    each failure contained, and giving Firefox a moment for the close events
    avoids that.

    A context without pages keeps the old behaviour exactly: no log line, no
    pause, just the unchanged `context.close()` by the caller. Returns the
    number of pages that were actually closed.
    """
    pages: list[object] = []
    with contextlib.suppress(Exception):
        pages = list(context.pages)  # type: ignore[attr-defined]
    closed = 0
    failed = 0
    for page in pages:
        # One bad page must not keep the remaining pages (or the context)
        # from being closed.
        try:
            page.close()  # type: ignore[attr-defined]
            closed += 1
        except Exception:
            failed += 1
    if pages:
        log(f"context close {cid}: closed {closed} page(s) first")
        if failed:
            log(f"context close {cid}: {failed} page(s) failed to close")
        # Firefox handles the close events asynchronously; tearing the context
        # down in the same tick is what used to kill the browser.
        time.sleep(0.05)
    return closed


def cmd_session_close(session: Session, msg: dict) -> dict:
    cid = _session_id(msg)
    if cid == "default":
        return {"ok": False, "error": "default context cannot be closed"}
    # Serialize close per id. The worker is single-threaded in production, but
    # helpers and tests may race and a double close must not tear down the
    # browser twice.
    with session.context_lock:
        if cid in session.closing:
            return {"ok": False, "error": "session_closing", "status": 409,
                    "detail": f"session {cid!r} is already being closed"}
        state = session.contexts.get(cid)
        if state is None:
            return context_unknown_reply(cid)
        session.closing.add(cid)
    try:
        if getattr(state, "trace_active", False):
            try:
                stop_trace(state.context, ARTIFACTS / f"{time.strftime('%Y%m%d-%H%M%S')}_trace_{cid}.zip")
            except Exception as exc:
                log(f"trace stop on close failed for {cid}: {exc}")
            state.trace_active = False
        try:
            save_context_state(state, "session-close")
        except Exception as exc:
            log(f"context state save failed for {cid}: {exc}")
        try:
            jar = state.context.cookies()
            if isinstance(jar, list):
                _write_cookie_payload(
                    json.dumps(jar).encode(),
                    "session-close",
                    state.cookie_jar or (ROOT / "contexts" / f"{cid}.json"),
                )
        except Exception as exc:
            log(f"context cookie save failed for {cid}: {exc}")
        _close_context_pages_first(cid, state.context)
        with contextlib.suppress(Exception):
            state.context.close()
    finally:
        _stop_context_mirrors(session, cid, reason="context-closed")
        session.contexts.pop(cid, None)
        session.closing.discard(cid)
        # C4: the proxy stays on the tombstone so a slot that reuses this name
        # gets it back on the next explicit session-create. Every closed id
        # now leaves a tombstone, so an implicit request cannot resurrect it.
        unindex_context(
            cid,
            getattr(state, "proxy", None),
            name=getattr(state, "name", None),
            reason="session-close",
        )
        # C3: entries of this context must not resurface when a slot reuses
        # the same id (session-close followed by session-create).
        dropped = _drop_context_network(session, cid)
        if dropped:
            log(f"network capture dropped for closed context {cid}: {dropped} entries")
    return {"ok": True, "session_id": cid}


def cmd_net_policy(session: Session, msg: dict) -> dict:
    """Policy des aktuellen Kontexts ersetzen. Fehlende Listen gelten als leer."""
    state = session.contexts.get(session.current_context_id)
    if state is None:
        return {"ok": False, "error": "no browser context"}
    try:
        policy = validate_net_policy(msg)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    state.net_policy = policy
    state.egress_cache = None
    try:
        install_net_policy_route(state)
    except Exception as exc:
        return {"ok": False, "error": f"net-policy route failed: {exc}"}
    write_net_policy(state)
    return {"ok": True, "policy": net_policy_blob(policy)}


def cmd_net_policy_get(session: Session, _msg: dict) -> dict:
    state = session.contexts.get(session.current_context_id)
    if state is None:
        return {"ok": False, "error": "no browser context"}
    return {"ok": True, "policy": net_policy_blob(state.net_policy)}


#: Commands that answer without a slot token even when CAMOUFOX_REQUIRE_SLOT=1.
#: They are health/discovery only: no page content, no storage, no mutation.
#: `probe` is the liveness ping used by camoufox-profile and the monitor;
#: `list` is the tab list, `sessions`/`session-list` enumerate context ids.
SLOT_FREE_COMMANDS: Final[frozenset[str]] = frozenset(
    {"probe", "list", "sessions", "session-list"}
)


def _slot_denied(session: Session, msg: dict) -> dict | None:
    """Server-seitige Slot-Bindung: Token -> Slot -> Profil/Kontexte.

    Health/discovery commands (see :data:`SLOT_FREE_COMMANDS`) are exempt so a
    monitor or `camoufox-profile list` cannot be locked out by REQUIRE_SLOT.
    """
    if msg.get("cmd") in SLOT_FREE_COMMANDS:
        return None
    token = msg.get("slot_token")
    require = os.environ.get("CAMOUFOX_REQUIRE_SLOT", "0") == "1"
    if not isinstance(token, str) or not token:
        if require:
            return {"ok": False, "error": "slot_token_required"}
        return None
    try:
        entry = slot_store.lookup(token)
    except slot_store.SlotsError:
        entry = None
    if entry is None:
        return {"ok": False, "error": "slot_token_invalid"}
    profile = entry.get("profile") or ""
    if profile and profile != session.profile_name:
        return {"ok": False, "error": "slot_profile_mismatch"}
    contexts = entry.get("contexts") or []
    sid = _session_id(msg)
    if msg.get("cmd") == "session-create":
        sid = _session_name(msg.get("id") or msg.get("session_id") or msg.get("name"), "agent")
    if sid not in contexts:
        return {"ok": False, "error": "slot_context_denied"}
    return None


def _dispatch(session: Session, raw: bytes) -> dict:
    line = raw.decode("utf-8", "replace").strip()
    try:
        msg = json.loads(line) if line else {}
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"bad request: {exc}"}
    if not isinstance(msg, dict):
        return {"ok": False, "error": "request must be a JSON object"}
    cmd = msg.get("cmd")
    denied = _slot_denied(session, msg)
    if denied is not None:
        return denied
    if isinstance(cmd, str) and cmd not in ("probe", "list"):
        touch_activity()
    policy = getattr(session, "capabilities", None)
    if policy is not None and isinstance(cmd, str):
        try:
            policy.check_message(msg, _session_id(msg))
        except CapabilityError as exc:
            return {"ok": False, "error": "capability_denied", "detail": str(exc),
                    "command": exc.command, "context": exc.context_id,
                    "profile": exc.profile, "reason": exc.reason}
    blocked = _dialog_block(session, cmd)
    if blocked is not None:
        return blocked
    challenge_blocked = _challenge_gate(session, cmd, msg)
    if challenge_blocked is not None:
        return challenge_blocked
    _note_challenge_action(session, cmd, msg)
    try:
        if cmd == "dialog-accept":
            return cmd_dialog_accept(session, msg)
        if cmd == "dialog-dismiss":
            return cmd_dialog_dismiss(session, msg)
        if cmd in ("sessions", "session-list"):
            return cmd_session_list(session)
        if cmd == "session-create":
            return cmd_session_create(session, msg)
        if cmd == "session-init-script":
            return cmd_session_init_script(session, msg)
        if cmd == "session-close":
            return cmd_session_close(session, msg)
        if cmd == "list":
            return cmd_list(session)
        if cmd == "open":
            return cmd_open(session, msg)
        if cmd == "solve-turnstile":
            return cmd_solve_turnstile(session, msg)
        if cmd == "frames-dom":
            return cmd_frames_dom(session, msg)
        if cmd == "frame-click":
            return cmd_frame_click(session, msg)
        if cmd == "challenge-frames":
            return cmd_challenge_frames(session, msg)
        if cmd == "challenge-surface":
            return cmd_challenge_surface(session, msg)
        if cmd == "challenge-input":
            return cmd_challenge_input(session, msg)
        if cmd == "challenge-target":
            return cmd_challenge_target(session, msg)
        if cmd == "wait-session":
            return cmd_wait_session(session, msg)
        if cmd == "list-challenges":
            return cmd_list_challenges(session, msg)
        if cmd == "attach-challenge":
            return cmd_attach_challenge(session, msg)
        if cmd == "challenge-solved":
            return cmd_challenge_solved(session, msg)
        if cmd == "cancel-challenge":
            return cmd_cancel_challenge(session, msg)
        if cmd == "snapshot":
            return cmd_snapshot(session, msg)
        if cmd == "http-get":
            return cmd_http_get(session, msg)
        if cmd == "goto":
            return cmd_goto(session, msg)
        if cmd == "click":
            return cmd_click(session, msg)
        if cmd == "center":
            return cmd_center(session, msg)
        if cmd == "type":
            return cmd_type(session, msg)
        if cmd == "key":
            return cmd_key(session, msg)
        if cmd == "cookies-save":
            count = save_cookies(session, "request")
            session.cookies_dirty = False
            session.cookies_saved_at = time.time()
            return {"ok": True, "count": count}
        if cmd == "cookies-load":
            return {"ok": True, "count": load_cookies(session)}
        if cmd == "cookies-clear":
            return cmd_cookies_clear(session, msg)
        if cmd == "cookies-import":
            return cmd_cookies_import(session, msg)
        if cmd == "eval":
            return cmd_eval(session, msg)
        if cmd == "screenshot":
            return cmd_screenshot(session, msg)
        if cmd == "close":
            return cmd_close(session, msg)
        if cmd == "wait":
            return cmd_wait(session, msg)
        if cmd == "solve":
            return cmd_solve(session, msg)
        if cmd == "upload":
            return cmd_upload(session, msg)
        if cmd == "storage-list":
            return cmd_storage_list(session, msg)
        if cmd == "storage-set":
            return cmd_storage_set(session, msg)
        if cmd == "storage-delete":
            return cmd_storage_delete(session, msg)
        if cmd == "storage-clear":
            return cmd_storage_clear(session, msg)
        if cmd == "drag":
            return cmd_drag(session, msg)
        if cmd == "network":
            return cmd_network(session, msg)
        if cmd == "network-clear":
            return cmd_network_clear(session, msg)
        if cmd == "console":
            return cmd_console(session, msg)
        if cmd == "console-clear":
            return cmd_console_clear(session, msg)
        if cmd == "downloads":
            return cmd_downloads(session, msg)
        if cmd == "trace-start":
            return cmd_trace_start(session, msg)
        if cmd == "trace-stop":
            return cmd_trace_stop(session, msg)
        if cmd == "pdf":
            return cmd_pdf(session, msg)
        if cmd == "artifacts":
            return cmd_artifacts(session, msg)
        if cmd == "burn-clear":
            return cmd_burn_clear(session, msg)
        if cmd == "net-policy":
            return cmd_net_policy(session, msg)
        if cmd == "net-policy-get":
            return cmd_net_policy_get(session, msg)
        if cmd == "registry":
            return cmd_registry(session, msg)
        if cmd == "registry-prune":
            return cmd_registry_prune(session, msg)
        if cmd == "probe":
            return probe(session, msg)
        if cmd == "fingerprint":
            return fingerprint(session)
        if cmd == "act":
            return cmd_act(session, msg)
        if cmd == "verify":
            return cmd_verify(session, msg)
    except Exception as exc:
        text = _probe_err(exc)
        if is_egress_block(text):
            # The context route aborted the request (egress gate). Do not
            # retry: the same URL would be blocked again.
            return {"ok": False, "error": "egress_blocked",
                    "detail": text[:200]}
        if is_nav_aborted(text):
            return _nav_aborted_reply(text)
        if _unowned(text):
            session.bidi_state = "displaced"
            return {"ok": False, "error": "bidi_displaced", "retry_after_ms": 500,
                    "detail": text[:200]}
        return {"ok": False, "error": text}
    return {"ok": False, "error": strip_control_sequences(f"unknown cmd {cmd!r}")}


def handle_request(session: Session, raw: bytes) -> dict:
    try:
        parsed = json.loads(raw.decode("utf-8", "replace").strip() or "{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        parsed = {}
    if isinstance(parsed, dict) and parsed.get("cmd") in (
        "sessions", "session-list", "session-create", "session-close",
        "registry", "registry-prune",
    ):
        return _dispatch(session, raw)
    sid = _session_id(parsed) if isinstance(parsed, dict) else "default"
    if sid not in session.contexts:
        cap = context_cap_error(session)
        if cap is not None:
            return cap
        if context_tombstoned(sid):
            return context_unknown_reply(sid)
        if restore_context(session, sid) is None:
            return context_unknown_reply(sid)
    state = session.contexts.get(sid)
    if state is not None:
        state.last_activity = time.time()
    previous = session.current_context_id
    if sid != previous:
        activate_context(session, sid)
    reply = None
    try:
        reply = _dispatch(session, raw)
    finally:
        if sid != previous:
            cmd = parsed.get("cmd") if isinstance(parsed, dict) else None
            if (
                isinstance(reply, dict)
                and reply.get("ok")
                and cmd in (
                    "open", "goto", "click", "type", "key", "cookies-import", "act"
                )
            ):
                with contextlib.suppress(Exception):
                    save_context_cookies(session.contexts[sid])
                # Login-Tokens rotieren beim Laden. Ein Snapshot nur beim
                # Shutdown reicht nicht: systemd killt die ganze Cgroup, dann
                # ist der Browser schon zu. Deshalb nach Navigation sichern.
                if cmd in ("open", "goto", "cookies-import") and sid != "default":
                    last = getattr(session, "state_saved_at", None) or {}
                    now_ts = time.time()
                    if now_ts - float(last.get(sid) or 0) >= 2.0:
                        with contextlib.suppress(Exception):
                            save_context_state(session.contexts[sid], "request")
                        last[sid] = now_ts
                        session.state_saved_at = last
            activate_context(session, previous)
    if isinstance(reply, dict) and not reply.get("ok"):
        error = str(reply.get("error") or "")
        detail = str(reply.get("detail") or "")
        if error == "nav_aborted" or is_nav_aborted(error) or is_nav_aborted(detail):
            if error == "nav_aborted":
                return reply
            return _nav_aborted_reply(error or detail)
        if _unowned(error):
            session.bidi_state = "displaced"
            return {"ok": False, "error": "bidi_displaced", "retry_after_ms": 500,
                    "detail": error[:200]}
    return reply


def serve(session: Session) -> None:
    if SOCK_PATH.exists() or SOCK_PATH.is_symlink():
        SOCK_PATH.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.settimeout(0.5)
    try:
        server.bind(str(SOCK_PATH))
        server.listen(4)
        os.chmod(SOCK_PATH, 0o600)
        try:
            session.sock_ino = os.stat(SOCK_PATH).st_ino
        except OSError:
            session.sock_ino = None
        session.served.set()
        while not session.stop.is_set():
            try:
                conn, _addr = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=client_thread, args=(session, conn), daemon=True).start()
    finally:
        server.close()


HOST_PACE_S = float(os.environ.get("CAMOUFOX_HOST_PACE", "2.0"))
# One 403 is a rate limit, not a ban: short pause. A second one within ten
# minutes means the egress is the problem: long cooldown (or rotate).
HOST_COOLDOWN_S = float(os.environ.get("CAMOUFOX_HOST_COOLDOWN", "300"))
HOST_BURN_S = float(os.environ.get("CAMOUFOX_HOST_BURN", "1800"))
HOST_REPEAT_WINDOW_S = 600.0
# History for `probe.soft_403`: a rendered 403 document ("soft 403") is
# recorded here by the phase state machine, without a second probe and without
# a cooldown.  The threshold and markers live in page_state.py.
SOFT_403_HISTORY = 5

# Navigation phases.  A 403 is an observation, not a verdict: a managed
# challenge often answers the first document with 403 and navigates to the
# real page a few seconds later.  The state machine in page_state.py decides
# the phase; the daemon only feeds it page evidence.
CHALLENGE_PHASE_WAIT_DEFAULT_MS = 8000.0
CHALLENGE_PHASE_WAIT_MAX_MS = 30_000.0
CHALLENGE_PHASE_POLL_S = 0.2
PHASE_WAIT_ENV = "CAMOUFOX_CHALLENGE_WAIT_MS"
PHASE_UNTIL_VALUES = ("auto", "settled", "none", *page_state.PHASES)

#: Committed readiness targets for ``wait for=challenge``.  The default is
#: ``input_ready`` (L5): a challenge is an answer only when the mirror could
#: deliver input, not when a marker was merely seen.
READINESS_UNTIL_VALUES: tuple[str, ...] = (
    "detected",
    "surface_ready",
    "input_ready",
    "none",
)
READINESS_TARGETS: dict[str, committed_wait.ReadinessStage] = {
    "detected": committed_wait.ReadinessStage.PAGE_PHASE,
    "surface_ready": committed_wait.ReadinessStage.SURFACE_READY,
    "input_ready": committed_wait.ReadinessStage.INPUT_READY,
}

#: ``challenge-frames`` only needs a stable visible frame (L3); the read-only
#: diagnostic deadline stays short so a normal page does not block a caller.
CHALLENGE_FRAMES_TIMEOUT_DEFAULT_MS = 1500.0
CHALLENGE_FRAMES_TIMEOUT_MAX_MS = 15_000.0

#: ``challenge-surface`` waits for a hydrated DOM (L4) before it serialises and
#: issues the surface lease.
CHALLENGE_SURFACE_TIMEOUT_DEFAULT_MS = 4000.0

#: ``attach-challenge`` issues a lease only for an input-ready (L5) target.
ATTACH_READINESS_TIMEOUT_DEFAULT_MS = 5000.0
READINESS_TIMEOUT_MAX_MS = 30_000.0

#: Quiet window a phase hypothesis must survive before it is committed.
#: Configurable with ``CAMOUFOX_PHASE_QUIET_MS`` in [0, 5000], default 750.
PHASE_QUIET_ENV = "CAMOUFOX_PHASE_QUIET_MS"
PHASE_QUIET_DEFAULT_MS = 750.0
PHASE_QUIET_MAX_MS = 5000.0

#: Default bounded watch after a click/type: the same page generation keeps
#: being observed long enough to catch an immediate popup.  A delayed popup
#: beyond this window is caught by `wait for=challenge` (explicit deadline).
ACTION_WATCH_ENV = "CAMOUFOX_ACTION_WATCH_MS"
ACTION_WATCH_DEFAULT_MS = 1200.0

#: Longest observation window an ordinary action may request (milliseconds).
#: Actions must stay short: a caller that wants to wait out a delayed popup
#: uses `wait for=challenge` or this bounded window, never a 30 s click.
OBSERVE_MS_MAX = 5000.0

#: `wait for=challenge` target phases: a self-solving managed challenge is a
#: challenge too, but an interactive widget is the settled one.
CHALLENGE_PHASES: tuple[str, ...] = ("managed_challenge", "interactive_challenge")

#: `solve` markers that name an embedded widget rather than interstitial text.
#: `cloudflare` is the managed container and deliberately not here.
WIDGET_MARKERS: frozenset[str] = frozenset({
    "hcaptcha",
    "turnstile-iframe",
    "recaptcha",
    "aws-waf",
    "datadome",
    "arkose",
    "geetest",
    "netease-slider",
    "slider",
})

#: Frame URL hints per widget marker.  Used to promote an embedded widget the
#: DOM probe did not mark visible (for example a challenge frame that renders
#: after the probe); a marker alone never proves a visible widget.
WIDGET_FRAME_HINTS: dict[str, tuple[str, ...]] = {
    "hcaptcha": ("hcaptcha.com",),
    "turnstile-iframe": ("challenges.cloudflare.com",),
    "recaptcha": ("recaptcha",),
    "arkose": ("arkoselabs", "funcaptcha"),
    "geetest": ("geetest",),
    "datadome": ("captcha-delivery.com", "datadome"),
}



def phase_wait_grace_s() -> float:
    """Configured challenge wait in seconds; safe for the watchdog."""
    try:
        return challenge_phase_wait_ms() / 1000.0
    except ValueError:
        return CHALLENGE_PHASE_WAIT_DEFAULT_MS / 1000.0


class _MonotonicPhaseClock:
    def now(self) -> float:
        return time.monotonic()


class _TimePhaseSleeper:
    def sleep(self, seconds: float) -> None:
        delay = max(0.0, float(seconds))
        if delay:
            time.sleep(delay)


# Replaceable in tests; production uses the system clock/sleeper.
_PHASE_CLOCK = _MonotonicPhaseClock()
_PHASE_SLEEPER = _TimePhaseSleeper()


def challenge_phase_wait_ms(msg: dict | None = None) -> float:
    """Deadline for a self-solving challenge in milliseconds.

    ``timeout`` on the command wins; otherwise ``CAMOUFOX_CHALLENGE_WAIT_MS``
    (default 8000, hard cap 30000).  ``0`` disables waiting and returns the
    first observation (still ``managed_challenge``, never a premature
    ``blocked``).
    """
    if msg is not None and "timeout_ms" in msg:
        raise ValueError(
            "unknown field timeout_ms: use timeout in milliseconds "
            "(timeout_ms is not a supported alias)"
        )
    raw: object = None if msg is None else msg.get("timeout")
    if raw is None:
        env_raw = os.environ.get(PHASE_WAIT_ENV)
        if env_raw is None or not str(env_raw).strip():
            raw = CHALLENGE_PHASE_WAIT_DEFAULT_MS
        else:
            try:
                raw = float(str(env_raw).strip())
            except (TypeError, ValueError):
                raw = CHALLENGE_PHASE_WAIT_DEFAULT_MS
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("timeout must be a number of milliseconds")
    value = float(raw)
    if value < 0 or value > CHALLENGE_PHASE_WAIT_MAX_MS:
        raise ValueError(
            f"timeout must be between 0 and {int(CHALLENGE_PHASE_WAIT_MAX_MS)} ms"
        )
    return value


def phase_quiet_ms() -> float:
    """Configured quiet window in milliseconds (0 commits on first evidence)."""
    raw = os.environ.get(PHASE_QUIET_ENV)
    if raw is None or not str(raw).strip():
        return PHASE_QUIET_DEFAULT_MS
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return PHASE_QUIET_DEFAULT_MS
    return min(max(0.0, value), PHASE_QUIET_MAX_MS)


def action_watch_ms() -> float:
    """Default bounded watch after click/type."""
    raw = os.environ.get(ACTION_WATCH_ENV)
    if raw is None or not str(raw).strip():
        return ACTION_WATCH_DEFAULT_MS
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return ACTION_WATCH_DEFAULT_MS
    return min(max(0.0, value), OBSERVE_MS_MAX)


def phase_until(msg: dict) -> str:
    """``until`` for open/goto.  Default is ``settled`` (committed snapshot)."""
    raw = msg.get("until")
    if raw is None:
        return "settled"
    if not isinstance(raw, str) or raw not in PHASE_UNTIL_VALUES:
        raise ValueError(
            "until must be 'settled', 'auto', 'none' or one of "
            + ", ".join(page_state.PHASES)
        )
    return raw


def observe_ms(msg: dict, default: float = 0.0) -> float:
    """Short post-action observation window in milliseconds.

    ``observe_ms=0`` explicitly disables the default window; an absent field
    uses ``default`` (0 for probe/eval, the bounded action watch for
    click/type).
    """
    raw = msg.get("observe_ms", default)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("observe_ms must be a number of milliseconds")
    value = float(raw)
    if value < 0 or value > OBSERVE_MS_MAX:
        raise ValueError(f"observe_ms must be between 0 and {int(OBSERVE_MS_MAX)} ms")
    return value


def phase_targets(kind: str, msg: dict) -> tuple[str, ...]:
    """Target phases for ``wait for=phase`` / ``wait for=challenge``.

    ``phase`` is one name, ``phases`` a non-empty list; both are validated
    against :data:`page_state.PHASES`.  ``challenge`` is the short alias for
    an embedded or managed challenge.
    """
    if kind == "challenge":
        explicit = msg.get("phase", msg.get("phases"))
        if explicit is None:
            return CHALLENGE_PHASES
    if kind == "settled":
        explicit = msg.get("phase", msg.get("phases"))
        if explicit is None:
            return page_state.SETTLED_PHASES
    single = msg.get("phase")
    many = msg.get("phases")
    if single is not None and many is not None:
        raise ValueError("wait phase accepts phase or phases, not both")
    raw: object = single if single is not None else many
    if raw is None:
        raise ValueError(f"wait {kind} requires phase or phases")
    if isinstance(raw, str):
        wanted = [raw]
    elif isinstance(raw, (list, tuple)) and all(isinstance(item, str) for item in raw):
        wanted = list(raw)
    else:
        raise ValueError("phase must be a string and phases a list of strings")
    if not wanted:
        raise ValueError("phases must contain at least one phase")
    unknown = sorted({name for name in wanted if name not in page_state.PHASES})
    if unknown:
        raise ValueError(
            "unknown phase(s): "
            + ", ".join(unknown)
            + "; expected one of "
            + ", ".join(page_state.PHASES)
        )
    return tuple(dict.fromkeys(wanted))


def challenge_probe(page: object) -> tuple[list[str], list[str], bool]:
    """Challenge markers, sanitized iframe origins and token presence.

    Never returns a token value: only whether a widget response field is
    non-empty.  Iframe entries are reduced to ``scheme://host`` so a query
    parameter cannot leak into a reply.  A page that cannot be probed yields
    empty evidence, not an error: the caller still gets the phase.
    """
    try:
        raw = page.evaluate(CHALLENGE_JS)  # type: ignore[attr-defined]
    except Exception:
        return [], [], False
    if not isinstance(raw, dict):
        return [], [], False
    markers: list[str] = []
    for item in raw.get("markers") or ():
        if isinstance(item, str) and item:
            text = strip_control_sequences(item)[:60]
            if text and text not in markers:
                markers.append(text)
    iframes: list[str] = []
    for item in raw.get("iframes") or ():
        if not isinstance(item, str) or not item:
            continue
        text = strip_control_sequences(item)[:200]
        origin = _origin_only(text)
        if origin and origin not in iframes:
            iframes.append(origin)
    return markers, iframes[:10], bool(raw.get("solved_token"))


def _origin_only(url: str) -> str:
    text = (url or "").strip()
    if "://" not in text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}".lower()


def widget_frame_hint(evidence: page_state.Evidence, markers: list[str]) -> bool:
    """True when a widget marker has a matching challenge frame on the page.

    The DOM probe decides visibility; this only bridges the gap where the
    marker probe saw an iframe the visibility check missed (a challenge frame
    that is still animating in).  A text-only marker never qualifies.
    """
    if not evidence.probe_ok or not markers:
        return False
    urls = tuple(str(item).lower() for item in (*evidence.frames, *evidence.resources))
    if not urls:
        return False
    for marker in markers:
        for hint in WIDGET_FRAME_HINTS.get(marker, ()):
            if any(hint in url for url in urls):
                return True
    return False



# Cheap page-local evidence: visible text, title, URL, challenge widget/token
# and login fields.  No HTML dump, no body is logged, no network access.
PHASE_PROBE_JS = r"""() => {
  const clean = (v) => String(v == null ? '' : v);
  const text = document.body ? clean(document.body.innerText || '') : '';
  const title = clean(document.title || '');
  const url = clean(location.href || '');
  const resources = [];
  try {
    for (const f of document.querySelectorAll('iframe, frame')) {
      const src = clean(f.src || f.getAttribute('src') || '');
      if (src) resources.push(src);
    }
  } catch (e) {}
  try {
    for (const e of performance.getEntriesByType('resource')) {
      const name = clean(e.name || '');
      if (name) resources.push(name);
    }
  } catch (e) {}
  const visible = (el) => {
    try {
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return false;
      const s = getComputedStyle(el);
      return s.display !== 'none' && s.visibility !== 'hidden' &&
        Number(s.opacity || '1') > 0;
    } catch (e) { return false; }
  };
  let token = false;
  const tokenSelectors = [
    'input[name="cf-turnstile-response"]',
    'textarea[name="cf-turnstile-response"]',
    'input[name="h-captcha-response"]',
    'textarea[name="h-captcha-response"]',
    'input[name="g-recaptcha-response"]',
    'textarea[name="g-recaptcha-response"]',
    'input[name="fc-token"]',
    'textarea[name="fc-token"]'
  ];
  try {
    for (const sel of tokenSelectors) {
      const el = document.querySelector(sel);
      if (!el) continue;
      if (clean(el.value).trim()) token = true;
    }
  } catch (e) {}
  // An empty hidden token input is part of a managed interstitial, not a
  // widget.  A non-empty token does prove a real, actionable widget.
  let widget = token;
  const widgets = [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[src*="hcaptcha.com"]',
    'iframe[src*="recaptcha"]',
    'iframe[src*="arkoselabs"]',
    'iframe[src*="funcaptcha"]',
    'iframe[src*="geetest"]',
    'iframe[src*="captcha-delivery.com"]',
    'iframe[src*="datadome"]',
    '.cf-turnstile', '.h-captcha', '#hcaptcha', '#g-recaptcha',
    '#captcha-container', '[data-testid="captcha"]', '.g-recaptcha',
    '.datadome-captcha', '.funcaptcha'
  ];
  try {
    for (const sel of widgets) {
      const el = document.querySelector(sel);
      if (el && visible(el)) { widget = true; break; }
    }
  } catch (e) {}
  let managed = false;
  const managedContainers = [
    '#challenge-stage',
    '#challenge-form',
    '#cf-challenge-running',
    '#cf-please-wait',
    '.cf-browser-verification'
  ];
  try {
    for (const sel of managedContainers) {
      const el = document.querySelector(sel);
      if (el && visible(el)) { managed = true; break; }
    }
  } catch (e) {}
  // A login wall is either a visible password field, or a visible
  // e-mail/username field next to a sign-in control in the same form (a
  // magic-link login has no password field).  A bare e-mail field in a
  // newsletter form is not enough.
  const visibleList = (sel) => Array.from(document.querySelectorAll(sel)).filter(visible);
  let login = false;
  try {
    login = visibleList('input[type="password"]').length > 0;
  } catch (e) { login = false; }
  if (!login) {
    const loginWords = /(sign\s*in|log\s*in|login|anmelden|einloggen)/i;
    try {
      const fields = visibleList(
        'input[type="email"], input[autocomplete="username"], ' +
        'input[name="email"], input[name="username"]'
      );
      for (const field of fields) {
        const form = field.form || field.closest('form');
        if (!form) continue;
        const controls = Array.from(form.querySelectorAll(
          'button, input[type="submit"], input[type="image"]'
        ));
        for (const control of controls) {
          if (!visible(control)) continue;
          const label = clean(
            control.innerText || control.value || control.getAttribute('aria-label') || ''
          );
          if (loginWords.test(label)) { login = true; break; }
        }
        if (login) break;
      }
    } catch (e) {}
  }
  return {
    title: title,
    text: text.slice(0, 200000),
    url: url,
    resources: resources.slice(0, 120),
    widget: widget,
    token: token,
    managed: managed,
    login: login
  };
}"""


def _page_evidence(
    page: object,
    *,
    status: int | None = None,
    headers: object = None,
) -> page_state.Evidence:
    """One Playwright observation for the generic state machine."""
    data: object = None
    try:
        data = page.evaluate(PHASE_PROBE_JS)  # type: ignore[attr-defined]
    except Exception:
        data = None
    probe_ok = isinstance(data, dict)
    row = data if isinstance(data, dict) else {}
    title = row.get("title")
    text = row.get("text")
    url = row.get("url")
    resources = row.get("resources")
    widget = row.get("widget")
    token = row.get("token")
    managed = row.get("managed")
    login = row.get("login")
    frames: list[str] = []
    try:
        frames = [
            strip_control_sequences(str(getattr(frame, "url", "") or ""))
            for frame in page.frames  # type: ignore[attr-defined]
        ]
    except Exception:
        frames = []
    return page_state.Evidence(
        status=status if isinstance(status, int) and not isinstance(status, bool) else None,
        headers=headers if isinstance(headers, dict) else {},
        title=strip_control_sequences(title if isinstance(title, str) else _page_title(page)),
        text=text if isinstance(text, str) else "",
        url=strip_control_sequences(url if isinstance(url, str) else _page_url(page)),
        resources=tuple(
            strip_control_sequences(str(item))
            for item in resources
            if isinstance(item, str) and item
        ) if isinstance(resources, (list, tuple)) else (),
        frames=tuple(frames),
        widget_visible=widget if isinstance(widget, bool) else None,
        token_present=bool(token),
        managed_container=bool(managed),
        login_fields=bool(login),
        probe_ok=probe_ok,
    )


class _CallableEvidenceReader:
    """Adapt a closure to the ``EvidenceReader`` protocol."""

    def __init__(self, read: object) -> None:
        self._read = read

    def read(self) -> page_state.Evidence:
        return self._read()  # type: ignore[operator]


def _frame_identity(frame: object) -> tuple[str, str, bool] | None:
    """Stable identity for a Playwright Frame, or None when it is unknown.

    Playwright may hand back a fresh wrapper for the same frame, so identity
    uses the driver GUID when available.  A URL fallback is only accepted with
    the parent fact, so an iframe with the same URL as the document cannot pass
    as the main frame.  ``None`` means "cannot prove", and must never be
    treated as the main frame.
    """
    if frame is None:
        return None
    impl = getattr(frame, "_impl_obj", None)
    guid = getattr(impl, "_guid", None)
    if isinstance(guid, str) and guid:
        return ("guid", guid, False)
    url = getattr(frame, "url", None)
    if isinstance(url, str) and url:
        try:
            parent = getattr(frame, "parent_frame", None)
            is_main = parent is None
        except Exception:
            return None
        return ("url", url, is_main)
    return None


class _DocumentResponseTracker:
    """Remember the newest main-document status and headers for one page."""

    def __init__(self) -> None:
        self.latest: dict[str, object] | None = None
        self.history: list[dict[str, object]] = []
        # Iframe responses are a separate channel: a frame 403 must never
        # overwrite the main document status that drives the page phase.
        self.frame_history: list[dict[str, object]] = []
        self._page: object | None = None
        # A detached tracker is an old generation: late responses must not be
        # recorded at all (they would belong to the next navigation).
        self.active = False

    def attach(self, page: object) -> None:
        self._page = page
        self.active = True
        try:
            page.on("response", self._on_response)  # type: ignore[attr-defined]
        except Exception as exc:
            self._page = None
            self.active = False
            log(f"phase response listener failed: {type(exc).__name__}: {exc}")

    def detach(self) -> None:
        self.active = False
        page = self._page
        self._page = None
        if page is None:
            return
        try:
            page.remove_listener("response", self._on_response)  # type: ignore[attr-defined]
        except Exception:
            pass

    def _on_response(self, response: object) -> None:
        if not self.active:
            # Late event of an old generation: drop it.
            return
        try:
            request = getattr(response, "request", None)
            resource_type = getattr(request, "resource_type", None)
            if resource_type != "document":
                return
            status = getattr(response, "status", None)
            if not isinstance(status, int) or isinstance(status, bool):
                status = None
            url = strip_control_sequences(str(getattr(response, "url", "") or ""))
            main_frame = getattr(self._page, "main_frame", None)
            frame = getattr(response, "frame", None)
            if frame is None:
                frame = getattr(request, "frame", None)
            main_identity = _frame_identity(main_frame)
            frame_identity = _frame_identity(frame)
            if main_identity is None or frame_identity is None:
                # Cannot prove this is the main document.  Fail closed: record
                # it separately and never overwrite the main status.
                self.frame_history.append(
                    {"status": status, "url": url, "frame": "unknown"}
                )
                if len(self.frame_history) > 10:
                    del self.frame_history[:-10]
                if status is not None and status >= 400 and len(self.frame_history) <= 5:
                    log(
                        f"unknown-frame document status {status} ignored for page phase "
                        f"(url={redact_url_public(url)})"
                    )
                return
            if frame_identity != main_identity:
                self.frame_history.append(
                    {"status": status, "url": url, "frame": "sub"}
                )
                if len(self.frame_history) > 10:
                    del self.frame_history[:-10]
                if status is not None and status >= 400 and len(self.frame_history) <= 5:
                    log(
                        f"iframe document status {status} ignored for page phase "
                        f"(url={redact_url_public(url)})"
                    )
                return
            headers = getattr(response, "headers", {}) or {}
            if callable(headers):
                headers = headers()
            clean_headers: dict[str, str] = {}
            items = headers.items() if hasattr(headers, "items") else headers
            for key, value in items:
                clean_headers[str(key)] = str(value)
            entry = {
                "status": status,
                "url": url,
                "headers": clean_headers,
            }
            self.latest = entry
            self.history.append(entry)
            if len(self.history) > 10:
                del self.history[:-10]
        except Exception:
            return


def _phase_log_transition(session: "Session", page: object, transition: dict[str, object]) -> None:
    try:
        key = _page_key(page)[:48]
    except Exception:
        key = "?"
    redacted_url = redact_url_public(str(transition.get("url") or ""))
    title = strip_control_sequences(str(transition.get("title") or ""))[:100]
    log(
        "page phase "
        f"{transition.get('phase')} "
        f"committed={transition.get('committed')} "
        f"quiet={transition.get('quiet_ms')}ms "
        f"gen={transition.get('generation')} page={key} "
        f"t={transition.get('elapsed_ms')}ms "
        f"status={transition.get('first_status')}->{transition.get('final_status')} "
        f"reason={transition.get('reason')} title={title!r} url={redacted_url}"
    )
    history = getattr(session, "phase_transitions", None)
    if history is not None:
        history.append({**transition, "page": key})


def _remember_phase(session: "Session", snapshot: dict[str, object]) -> None:
    name = str(snapshot.get("phase") or "")
    if name in ("managed_challenge", "interactive_challenge", "blocked", "rate_limited"):
        marker = str(snapshot.get("challenge") or name)
        session.challenge = {
            "phase": name,
            "markers": [marker],
            "url": redact_url_public(str(snapshot.get("url") or "")),
            "committed": bool(snapshot.get("committed")),
            "generation": snapshot.get("generation"),
            "at": round(time.time(), 3),
        }
    elif name in ("ready", "login_wall", "nav_error", "unknown", "navigating"):
        session.challenge = None


class _PagePhaseObserver:
    """Continuous phase observation for one page.

    One response tracker and one state machine live for the page lifetime, so
    a DOM change after an action - a delayed popup, a challenge iframe that
    appears seconds after a form submit - updates the tracked phase instead of
    leaving the snapshot from ``open``.  There is no background thread: every
    caller that looks at the page refreshes the observation, and ``wait``
    polls it.
    """

    def __init__(
        self,
        session: "Session",
        page: object,
        *,
        tracker: "_DocumentResponseTracker | None" = None,
        first_status: int | None = None,
        first_headers: object = None,
        generation: int = 1,
    ) -> None:
        self.session = session
        self.page = page
        self.generation = int(generation)
        self.tracker = tracker if tracker is not None else _DocumentResponseTracker()
        if tracker is None:
            self.tracker.attach(page)
        self.first_status = first_status
        self.first_headers = (
            dict(first_headers) if isinstance(first_headers, dict) else {}
        )
        self.machine = page_state.PageStateMachine(
            _CallableEvidenceReader(self.read_evidence),
            clock=_PHASE_CLOCK,
            sleeper=_PHASE_SLEEPER,
            poll_s=CHALLENGE_PHASE_POLL_S,
            first_status=first_status,
            on_transition=lambda transition: _phase_log_transition(
                session, page, transition
            ),
            quiet_s=phase_quiet_ms() / 1000.0,
            generation=self.generation,
        )
        self.last_snapshot: dict[str, object] = {}
        self._soft_403_key: tuple[object, object] | None = None

    # -- evidence --------------------------------------------------------
    def read_evidence(self) -> page_state.Evidence:
        """One fresh Playwright observation, using the newest main-document
        status/headers the tracker saw (an iframe response never wins)."""
        latest = self.tracker.latest
        status = self.first_status
        headers: object = self.first_headers
        if latest is not None:
            latest_status = latest.get("status")
            if isinstance(latest_status, int) and not isinstance(latest_status, bool):
                status = latest_status
            headers = latest.get("headers") or headers
        return _page_evidence(self.page, status=status, headers=headers)

    # -- observation -----------------------------------------------------
    def is_current(self) -> bool:
        """False when a later navigation replaced this generation."""
        try:
            generations = getattr(self.session, "phase_generations", {}) or {}
            return int(
                generations.get(_page_key(self.page), self.generation)
            ) == self.generation
        except Exception:
            return True

    def refresh(
        self,
        *,
        evidence: page_state.Evidence | None = None,
        deadline_exceeded: bool = False,
        reason: str | None = None,
        widget_hint: bool = False,
    ) -> dict[str, object]:
        """Re-observe, update the tracker and publish the phase snapshot."""
        if not self.is_current():
            # Old generation: report what it last saw, never mix it into the
            # current page state.
            return self.last_snapshot
        if evidence is None:
            evidence = self.read_evidence()
        if widget_hint and evidence.probe_ok and not evidence.widget_visible:
            # A challenge frame the marker probe saw but the visibility check
            # missed (still animating in).  The frame URL is the evidence that
            # a widget is embedded; a text marker alone never gets here.
            evidence = replace(evidence, widget_visible=True)
        self.machine.observe(
            evidence, deadline_exceeded=deadline_exceeded, reason=reason
        )
        return self.publish()

    def observe(
        self,
        *,
        evidence: page_state.Evidence | None = None,
        deadline_exceeded: bool = False,
        reason: str | None = None,
        widget_hint: bool = False,
    ) -> dict[str, object]:
        """Alias of :meth:`refresh`; a page-aware observation."""
        return self.refresh(
            evidence=evidence,
            deadline_exceeded=deadline_exceeded,
            reason=reason,
            widget_hint=widget_hint,
        )

    def settle(
        self, deadline: float, *, until: str = "auto", cancel: object = None
    ) -> dict[str, object]:
        self.machine.settle(deadline, until=until, cancel=cancel)
        return self.publish()

    def detach(self) -> None:
        self.tracker.detach()

    # -- reporting -------------------------------------------------------
    def publish(self) -> dict[str, object]:
        snapshot = self.machine.snapshot()
        _publish_phase_snapshot(self.session, self.page, snapshot, observer=self)
        self.last_snapshot = snapshot
        return snapshot


def _publish_phase_snapshot(
    session: "Session",
    page: object,
    snapshot: dict[str, object],
    *,
    observer: "_PagePhaseObserver | None" = None,
) -> dict[str, object]:
    """Store the public snapshot, update ``session.challenge`` and soft-403.

    Never burns a host: pacing is derived from navigation replies only.
    """
    if snapshot.get("reason") == "soft-403":
        key = (snapshot.get("status"), snapshot.get("url"))
        if observer is None or observer._soft_403_key != key:
            try:
                host = urlparse(str(snapshot.get("url") or "")).hostname or ""
            except ValueError:
                host = ""
            if host:
                history = getattr(session, "soft_403", None)
                if history is None:
                    history = deque(maxlen=SOFT_403_HISTORY)
                    session.soft_403 = history
                chars = snapshot.get("text_len")
                chars = chars if isinstance(chars, int) else 0
                history.append({
                    "host": host,
                    "status": snapshot.get("status"),
                    "at": round(time.time(), 3),
                    "chars": chars,
                })
                log(f"soft 403 for {host} (rendered {chars} chars, no burn)")
                snapshot["soft_403"] = True
            if observer is not None:
                observer._soft_403_key = key
    _remember_phase(session, snapshot)
    public = {key: value for key, value in snapshot.items() if key != "machine"}
    try:
        session.page_phases[_page_key(page)] = public
    except Exception:
        pass
    return snapshot


def _next_phase_generation(session: "Session", page: object) -> int:
    """One generation per navigation of one page (late events never cross it)."""
    try:
        key = _page_key(page)
    except Exception:
        return 1
    generations = getattr(session, "phase_generations", None)
    if generations is None:
        generations = {}
        session.phase_generations = generations
    generation = int(generations.get(key, 0)) + 1
    generations[key] = generation
    return generation


def _clear_phase_observer(session: "Session", page: object) -> None:
    """Detach the observer of a page that is being replaced or closed."""
    observers = getattr(session, "page_observers", None)
    if not observers:
        return
    try:
        key = _page_key(page)
    except Exception:
        return
    observer = observers.pop(key, None)
    if observer is not None:
        with contextlib.suppress(Exception):
            observer.detach()


def _register_phase_observer(
    session: "Session", page: object, observer: "_PagePhaseObserver"
) -> None:
    _clear_phase_observer(session, page)
    try:
        observers = getattr(session, "page_observers", None)
        if observers is None:
            observers = {}
            session.page_observers = observers
        observers[_page_key(page)] = observer
    except Exception:
        pass


def _observer_for(
    session: "Session", page: object, *, create: bool = True
) -> "_PagePhaseObserver | None":
    """The page's continuous observer, created lazily for a foreign page."""
    try:
        key = _page_key(page)
    except Exception:
        return None
    observers = getattr(session, "page_observers", None)
    if observers is None:
        observers = {}
        session.page_observers = observers
    observer = observers.get(key)
    if observer is None and create:
        observer = _PagePhaseObserver(
            session, page, generation=_next_phase_generation(session, page)
        )
        observers[key] = observer
    return observer


def _observe_page(
    session: "Session",
    page: object,
    *,
    reason: str,
    deadline_exceeded: bool = False,
    evidence: page_state.Evidence | None = None,
    widget_hint: bool = False,
) -> dict[str, object] | None:
    """Observe once; never raises into an action that already happened."""
    observer = _observer_for(session, page)
    if observer is None:
        return None
    try:
        return observer.refresh(
            evidence=evidence,
            deadline_exceeded=deadline_exceeded,
            reason=reason,
            widget_hint=widget_hint,
        )
    except Exception as exc:
        log(f"phase observe ({reason}) failed: {type(exc).__name__}: {exc}")
        return None


def _challenge_observe(
    session: "Session", page: object, *, reason: str
) -> tuple[dict[str, object] | None, list[str], list[str], bool]:
    """Observe with the challenge probe, so a marker-seen widget is evidence.

    Returns ``(snapshot, markers, iframe_origins, token_present)``.  The
    snapshot is the published phase; the other members are diagnostics only
    and never contain a token value or a full iframe URL.
    """
    observer = _observer_for(session, page)
    markers, iframes, token = challenge_probe(page)
    if observer is None:
        return None, markers, iframes, token
    try:
        evidence = observer.read_evidence()
        hint = widget_frame_hint(evidence, markers)
        snapshot = observer.refresh(
            evidence=evidence, reason=reason, widget_hint=hint
        )
    except Exception as exc:
        log(f"challenge observe ({reason}) failed: {type(exc).__name__}: {exc}")
        return None, markers, iframes, token
    return snapshot, markers, iframes, token


def _action_watch_complete(snapshot: dict[str, object] | None) -> bool:
    """True only for a *committed* answer that ends the action watch.

    A provisional ``interactive_challenge`` sample must not stop the window:
    the hypothesis has to survive the quiet window first.  A committed
    ``interactive_challenge`` (human must act) and a committed ``nav_error``
    (irreversible) end it; every other settled phase keeps the bounded watch
    running so a popup that arrives after the first stable sample is caught.
    """
    if not snapshot or not snapshot.get("committed"):
        return False
    return snapshot.get("phase") in ("interactive_challenge", "nav_error")


def _observe_after_action(
    session: "Session",
    page: object,
    *,
    reason: str,
    window_ms: float = 0.0,
) -> dict[str, object] | None:
    """One observation after an action, plus an optional bounded poll.

    The poll never stops on a bare phase sample; it stops on a *committed*
    interactive challenge or hard navigation error and otherwise runs to the
    window end, so the reply always reflects either commitment or a deadline.
    """
    snapshot = _observe_page(session, page, reason=reason)
    window_ms = max(0.0, min(float(window_ms), OBSERVE_MS_MAX))
    if snapshot is None or window_ms <= 0:
        return snapshot
    if _action_watch_complete(snapshot):
        return snapshot
    deadline = _PHASE_CLOCK.now() + window_ms / 1000.0
    while _PHASE_CLOCK.now() < deadline:
        _PHASE_SLEEPER.sleep(
            min(CHALLENGE_PHASE_POLL_S, max(0.0, deadline - _PHASE_CLOCK.now()))
        )
        _refresh_heartbeat(session)
        snapshot = _observe_page(session, page, reason=reason) or snapshot
        if _action_watch_complete(snapshot):
            break
    return snapshot


def _reply_phase_fields(
    reply: dict[str, object], snapshot: dict[str, object] | None
) -> dict[str, object]:
    """Always carry the commitment contract on an action reply.

    A consumer never has to guess whether a phase is an answer: missing or
    provisional evidence is reported as ``committed=false``.  Bodies and
    tokens never enter the reply.
    """
    snapshot = snapshot or {}
    phase = snapshot.get("phase")
    if isinstance(phase, str) and phase:
        reply["phase"] = phase
    reply["committed"] = bool(snapshot.get("committed"))
    quiet = snapshot.get("quiet_ms")
    reply["quiet_ms"] = (
        int(quiet) if isinstance(quiet, int) and not isinstance(quiet, bool) else 0
    )
    reply["generation"] = snapshot.get("generation")
    reply["deadline_exceeded"] = bool(snapshot.get("deadline_exceeded"))
    if snapshot.get("challenge"):
        reply["challenge"] = snapshot["challenge"]
    return reply


def _phase_match(
    kind: str,
    snapshot: dict[str, object] | None,
    targets: tuple[str, ...],
    markers: list[str],
    token: bool,
) -> bool:
    phase = None if snapshot is None else snapshot.get("phase")
    committed = bool(snapshot is not None and snapshot.get("committed"))
    # A phase label is an answer only when the hypothesis was stable over the
    # quiet window.  `wait` polls until commitment or deadline.  A marker on a
    # committed *non*-challenge phase (e.g. an hCaptcha frame on a login wall)
    # is not a challenge answer: the phase itself must be a challenge phase.
    return bool(committed and phase in targets)


def challenge_until(msg: dict) -> str:
    """Readiness target for ``wait for=challenge`` (default ``input_ready``)."""
    raw = msg.get("until")
    if raw is None:
        return "input_ready"
    if not isinstance(raw, str) or raw not in READINESS_UNTIL_VALUES:
        raise ValueError(
            "until must be 'detected', 'surface_ready', 'input_ready' or "
            "'none'"
        )
    return raw


def _readiness_timeout_ms(
    msg: dict, default: float, maximum: float = READINESS_TIMEOUT_MAX_MS
) -> float:
    """Readiness deadline in milliseconds (0 means one observation)."""
    raw = msg.get("timeout", default)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("timeout must be a number of milliseconds")
    value = float(raw)
    if value < 0 or value > maximum:
        raise ValueError(
            f"timeout must be between 0 and {int(maximum)} ms"
        )
    return value


def _readiness_lineage(
    session: "Session", page: object, pid: int
) -> committed_wait.Lineage:
    """Tab and page generation for one readiness sample."""
    tab_epoch = 0
    watcher = _challenge_watcher(session)
    if watcher is not None:
        try:
            tab_epoch = int(watcher.page_epoch(pid))
        except Exception:  # noqa: BLE001
            tab_epoch = 0
    page_generation = 0
    try:
        generations = getattr(session, "phase_generations", {}) or {}
        page_generation = int(generations.get(_page_key(page), 0))
    except Exception:  # noqa: BLE001
        page_generation = 0
    return committed_wait.Lineage(
        tab_epoch=max(0, tab_epoch),
        page_generation=max(0, page_generation),
    )


def _challenge_readiness_sampler(
    session: "Session",
    page: object,
    pid: int,
    *,
    frame_index: int | None = None,
) -> challenge_readiness.ChallengeReadinessSampler:
    """The page sampler; tests replace this factory with a scripted timeline."""

    def read_phase() -> dict[str, object]:
        snapshot, markers, iframes, token = _challenge_observe(
            session, page, reason="readiness"
        )
        return {
            "phase": None if snapshot is None else snapshot.get("phase"),
            "committed": bool(snapshot is not None and snapshot.get("committed")),
            "markers": markers,
            "iframes": iframes,
            "token": bool(token),
        }

    def read_lineage() -> committed_wait.Lineage:
        return _readiness_lineage(session, page, pid)

    return challenge_readiness.ChallengeReadinessSampler(
        page,
        read_phase,
        lineage_reader=read_lineage,
        frame_index=frame_index,
    )


def _readiness_wait(
    session: "Session",
    page: object,
    pid: int,
    *,
    target: committed_wait.ReadinessStage,
    timeout_ms: float,
    frame_index: int | None = None,
    provisional: bool = False,
) -> tuple[committed_wait.WaitResult, "challenge_readiness.ChallengeReadinessSampler"]:
    """Run one CommittedWait over the page readiness sampler."""
    sampler = _challenge_readiness_sampler(
        session, page, pid, frame_index=frame_index
    )
    wait = committed_wait.CommittedWait(
        sampler.sample,
        challenge_readiness.evaluate,
        target=target,
        clock=_PHASE_CLOCK,
        sleeper=_PHASE_SLEEPER,
        quiet_s=phase_quiet_ms() / 1000.0,
        poll_s=CHALLENGE_PHASE_POLL_S,
    )
    if provisional:
        return wait.provisional(), sampler
    deadline = _PHASE_CLOCK.now() + max(0.0, float(timeout_ms)) / 1000.0
    return wait.run(deadline), sampler


def _readiness_fields(result: committed_wait.WaitResult) -> dict[str, object]:
    return {
        "ready": bool(result.ready),
        "committed": bool(result.committed),
        "stage": result.stage.value,
        "blocker": result.blocker,
        "quiet_ms": int(result.quiet_ms),
        "lineage": result.lineage.as_dict(),
        "target": result.target.value,
        "samples": int(result.samples),
        "fingerprint": result.fingerprint,
        "transitioning": bool(result.transitioning),
        "transitions": [row.as_dict() for row in result.transitions],
    }


def _stage_incomplete_reply(
    pid: int,
    result: committed_wait.WaitResult,
    *,
    extra: dict[str, object] | None = None,
) -> dict[str, object]:
    """A deadline is a diagnostic, never a partial ``ok``."""
    reply: dict[str, object] = {
        "ok": False,
        "id": pid,
        "error": "stage_incomplete",
        "code": "stage_incomplete",
        "error_code": "stage_incomplete",
        "retryable": True,
        "deadline_exceeded": bool(result.deadline_exceeded),
        "elapsed_ms": int(result.elapsed_ms),
        "detail": (
            f"readiness stopped at {result.stage.value}"
            + (f" ({result.blocker})" if result.blocker else "")
        ),
        **_readiness_fields(result),
    }
    if extra:
        reply.update(extra)
    return reply


def _wait_for_challenge_readiness(
    session: "Session",
    page: object,
    pid: int,
    msg: dict,
    kind: str,
    timeout_ms: float,
    started: float,
) -> dict[str, object]:
    """``wait for=challenge`` on the committed readiness model."""
    try:
        until = challenge_until(msg)
    except ValueError as exc:
        return {"ok": False, "id": pid, "error": str(exc)}
    target = READINESS_TARGETS.get(until)
    provisional = until == "none"
    try:
        if provisional:
            result, sampler = _readiness_wait(
                session, page, pid,
                target=committed_wait.ReadinessStage.INPUT_READY,
                timeout_ms=0.0,
                provisional=True,
            )
        else:
            assert target is not None
            result, sampler = _readiness_wait(
                session, page, pid,
                target=target,
                timeout_ms=timeout_ms,
            )
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "id": pid,
            "error": "readiness_failed",
            "error_code": "readiness_failed",
            "detail": _probe_err(exc)[:200],
            "retryable": True,
        }
    last = sampler.last
    diagnostics: dict[str, object] = {
        "detected": [] if last is None else list(last.markers),
        "iframes": [] if last is None else list(last.iframes),
        "token": bool(last.token) if last is not None else False,
        "until": until,
    }
    observed_phase = None if last is None else last.phase
    if observed_phase:
        diagnostics["phase"] = observed_phase
    if provisional:
        reply = _ok_wait(pid, started, kind, diagnostics.get("phase"))
        reply["elapsed_ms"] = result.elapsed_ms
        reply.update(_readiness_fields(result))
        reply.update(diagnostics)
        reply["provisional"] = True
        reply["committed"] = False
        reply["ready"] = False
        reply["human_required"] = True
        return redact_obj(reply)
    if result.ok and result.committed:
        reply = _ok_wait(pid, started, kind, diagnostics.get("phase"))
        reply["elapsed_ms"] = result.elapsed_ms
        reply.update(_readiness_fields(result))
        reply.update(diagnostics)
        reply["human_required"] = True
        return redact_obj(reply)
    reply = _stage_incomplete_reply(pid, result, extra=diagnostics)
    reply["human_required"] = True
    return redact_obj(reply)


def _attach_readiness(
    session: "Session",
    page: object,
    pid: int,
    msg: dict,
) -> tuple[committed_wait.WaitResult, "challenge_readiness.ChallengeReadinessSampler"]:
    """Popup attach gate: no lease before L5 (input-ready)."""
    timeout_ms = _readiness_timeout_ms(
        msg, ATTACH_READINESS_TIMEOUT_DEFAULT_MS
    )
    return _readiness_wait(
        session, page, pid,
        target=committed_wait.ReadinessStage.INPUT_READY,
        timeout_ms=timeout_ms,
    )


def _wait_for_phase(
    session: "Session",
    page: object,
    pid: int,
    msg: dict,
    kind: str,
    timeout_ms: float,
    started: float,
) -> dict[str, object]:
    """Poll the continuous observation until a phase (or challenge) appears."""
    targets = phase_targets(kind, msg)
    deadline = _PHASE_CLOCK.now() + timeout_ms / 1000.0
    snapshot, markers, iframes, token = _challenge_observe(
        session, page, reason="wait"
    )
    matched = _phase_match(kind, snapshot, targets, markers, token)
    while not matched:
        remaining = deadline - _PHASE_CLOCK.now()
        if remaining <= 0:
            result = _timeout_result(
                pid, started, timeout_ms, _wait_what(kind, msg)
            )
            result["phase"] = None if snapshot is None else snapshot.get("phase")
            result["reason"] = None if snapshot is None else snapshot.get("reason")
            result["detected"] = markers
            result["iframes"] = iframes
            result["token"] = bool(token)
            result["committed"] = False
            result["quiet_ms"] = 0 if snapshot is None else snapshot.get("quiet_ms", 0)
            result["generation"] = None if snapshot is None else snapshot.get("generation")
            return result
        _PHASE_SLEEPER.sleep(min(CHALLENGE_PHASE_POLL_S, remaining))
        _refresh_heartbeat(session)
        snapshot, markers, iframes, token = _challenge_observe(
            session, page, reason="wait"
        )
        matched = _phase_match(kind, snapshot, targets, markers, token)
    result = _ok_wait(
        pid, started, kind, None if snapshot is None else snapshot.get("phase")
    )
    result["detected"] = markers
    result["iframes"] = iframes
    result["token"] = bool(token)
    result["reason"] = None if snapshot is None else snapshot.get("reason")
    result["committed"] = bool(snapshot is not None and snapshot.get("committed"))
    result["quiet_ms"] = 0 if snapshot is None else snapshot.get("quiet_ms", 0)
    result["generation"] = None if snapshot is None else snapshot.get("generation")
    return result


def _probe_phase(session: "Session", msg: dict) -> dict[str, object]:
    """Worker-side ``probe op=phase``: observe the page and answer its phase."""
    try:
        pid, page = _page_for(session, msg)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    snapshot, markers, iframes, token = _challenge_observe(
        session, page, reason="probe"
    )
    if snapshot is None:
        return {"ok": False, "id": pid, "error": "phase observation unavailable"}
    reply: dict[str, object] = {"ok": True, "id": pid}
    reply.update(phase_reply_fields(snapshot))
    reply["observed_by"] = snapshot.get("observed_by")
    reply["probe_ok"] = snapshot.get("probe_ok")
    reply["detected"] = markers
    reply["iframes"] = iframes
    reply["token"] = bool(token)
    reply["human_required"] = snapshot.get("phase") == "interactive_challenge"
    return reply


def _resolve_navigation_phase(
    session: "Session",
    page: object,
    *,
    first_status: int | None,
    first_headers: object,
    tracker: _DocumentResponseTracker,
    msg: dict,
) -> dict[str, object]:
    """Wait per ``until``, publish the snapshot and keep the observer alive.

    The observer owns ``tracker`` after this returns; the caller must not
    detach it.  The reply snapshot keeps ``machine`` for the burn bookkeeping
    in ``open``/``goto``; the stored public snapshot does not.
    """
    wait_ms = challenge_phase_wait_ms(msg)
    until = phase_until(msg)
    observer = _PagePhaseObserver(
        session,
        page,
        tracker=tracker,
        first_status=first_status,
        first_headers=first_headers,
        generation=_next_phase_generation(session, page),
    )
    _register_phase_observer(session, page, observer)
    if wait_ms <= 0 or until == "none":
        snapshot = observer.settle(_PHASE_CLOCK.now(), until="none")
    else:
        snapshot = observer.settle(
            _PHASE_CLOCK.now() + wait_ms / 1000.0,
            until=until,
            cancel=session.stop.is_set,
        )
    snapshot["machine"] = observer.machine
    if snapshot.get("first_status") is None and first_status is not None:
        snapshot["first_status"] = first_status
    return snapshot


def phase_reply_fields(snapshot: dict[str, object]) -> dict[str, object]:
    """Reply members shared by open/goto, with no internal machine object."""
    fields: dict[str, object] = {
        "phase": snapshot.get("phase"),
        "committed": bool(snapshot.get("committed")),
        "quiet_ms": snapshot.get("quiet_ms", 0),
        "generation": snapshot.get("generation"),
        "first_status": snapshot.get("first_status"),
        "status": snapshot.get("status"),
        "waited_ms": snapshot.get("waited_ms", 0),
        "transitions": snapshot.get("transitions", []),
        "reason": snapshot.get("reason"),
    }
    if snapshot.get("challenge"):
        fields["challenge"] = snapshot["challenge"]
    if snapshot.get("cf_mitigated"):
        fields["cf_mitigated"] = snapshot["cf_mitigated"]
    if snapshot.get("deadline_exceeded"):
        fields["deadline_exceeded"] = True
    if snapshot.get("soft_403"):
        fields["soft_403"] = True
    return fields


def page_phase_snapshot(session: "Session", page: object) -> dict[str, object] | None:
    try:
        return getattr(session, "page_phases", {}).get(_page_key(page))
    except Exception:
        return None


def _pace_host(session: "Session", url: str) -> dict | None:
    """Per-host politeness: min interval between navigations, cooldown after 403/429."""
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return None
    if not host:
        return None
    now = time.time()
    until = session.host_cooldown.get(host, 0.0)
    if until > now:
        return {"ok": False, "error": "rate_limited", "host": host, "burned": True,
                "retry_after_s": round(until - now, 1)}
    last = session.host_last.get(host, 0.0)
    wait = HOST_PACE_S - (now - last)
    if wait > 0:
        time.sleep(wait)
    session.host_last[host] = time.time()
    return None


def _burn_host(session: "Session", host: str, reason: str) -> dict[str, object]:
    now = time.time()
    previous = session.host_failed_at.get(host, 0.0)
    repeat = now - previous < HOST_REPEAT_WINDOW_S
    session.host_failed_at[host] = now
    wait = HOST_BURN_S if repeat else HOST_COOLDOWN_S
    session.host_cooldown[host] = now + wait
    log(f"cooldown {wait:.0f}s for {host} after {reason} (repeat={repeat})")
    return {"burned": True, "cooldown_s": round(wait, 1)}


def _note_status(session: "Session", url: str, status: object, *,
                 phase: dict[str, object] | str | None = None) -> dict[str, object] | None:
    """Pacing after a response, derived only from the final phase.

    The page state machine has already decided.  There is no second probe and
    no soft-403 heuristic here: ``managed_challenge``, ``interactive_challenge``,
    ``login_wall``, ``ready``, ``unknown`` and ``navigating`` never burn.
    ``blocked`` (explicit block evidence or the deadline) and ``rate_limited``
    are the only phases that do.
    """
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return None
    if not host:
        return None
    phase_name = phase.get("phase") if isinstance(phase, dict) else phase
    # Side effects require a committed hypothesis.  A provisional phase (or a
    # bare phase name without commitment information) never burns, closes or
    # retries.  A deadline in particular is not evidence.
    if not isinstance(phase, dict) or not phase.get("committed"):
        return None
    if phase.get("deadline_exceeded"):
        # A deadline is not evidence; even a previously committed hypothesis
        # reported at the deadline must not trigger a side effect.
        return None
    if phase_name not in ("blocked", "rate_limited"):
        return None
    phase_marker = phase.get("challenge") if isinstance(phase, dict) else None
    deadline = bool(phase.get("deadline_exceeded")) if isinstance(phase, dict) else False
    reason = (
        "blocked challenge deadline" if deadline
        else "rate limited" if phase_name == "rate_limited"
        else f"blocked document (HTTP {status})"
    )
    note = _burn_host(session, host, reason)
    if phase_marker:
        note["challenge"] = phase_marker
    return note


def _peer_uid(conn: socket.socket) -> int | None:
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid
    except OSError:
        return -1


def _new_request_item(raw: bytes) -> dict:
    return {
        "raw": raw,
        "event": threading.Event(),
        "reply": None,
        "abandoned": False,
        "lock": threading.Lock(),
    }


def _request_lock(item: dict) -> threading.Lock:
    lock = item.get("lock")
    if lock is None or not hasattr(lock, "acquire"):
        lock = threading.Lock()
        item["lock"] = lock
    return lock


def _request_abandoned(item: dict) -> bool:
    with _request_lock(item):
        return bool(item.get("abandoned"))


def _abandon_request(item: dict, reason: str) -> None:
    with _request_lock(item):
        item["abandoned"] = True
        item["abandon_reason"] = reason


def _set_request_reply(item: dict, reply: dict) -> None:
    with _request_lock(item):
        item["reply"] = reply


def _request_reply(item: dict) -> dict:
    with _request_lock(item):
        reply = item.get("reply")
    return reply if isinstance(reply, dict) else {"ok": False, "error": "no reply"}


def _wait_for_request(item: dict, conn: socket.socket, wait_s: float) -> str:
    """Wait for the worker reply while also noticing a closed client socket.

    Returns ``"reply"``, ``"timeout"`` or ``"disconnect"``. A disconnect only
    abandons the queued item; it never kills work that is already running.
    """
    deadline = time.monotonic() + wait_s
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "timeout"
        if item["event"].wait(min(0.2, remaining)):
            return "reply"
        try:
            readable, _writable, _error = select.select([conn], [], [], 0)
        except (OSError, ValueError):
            return "disconnect"
        if not readable:
            continue
        try:
            peeked = conn.recv(1, socket.MSG_PEEK)
        except OSError:
            return "disconnect"
        if not peeked:
            return "disconnect"


def client_thread(session: Session, conn: socket.socket) -> None:
    try:
        conn.settimeout(30.0)
        uid = _peer_uid(conn)
        if uid != os.getuid():
            conn.sendall(b'{"ok": false, "error": "peer uid not allowed"}\n')
            return
        buf = b""
        read_deadline = time.monotonic() + CLIENT_READ_TIMEOUT_S
        while b"\n" not in buf and len(buf) < MAX_REQUEST_BYTES:
            remaining = read_deadline - time.monotonic()
            if remaining <= 0:
                conn.sendall(b'{"ok": false, "error": "request_read_timeout"}\n')
                return
            conn.settimeout(min(30.0, remaining))
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
        try:
            parsed = json.loads(buf.decode("utf-8", "replace").strip() or "{}")
        except json.JSONDecodeError:
            parsed = {}
        if isinstance(parsed, dict) and parsed.get("cmd") == "probe" and not parsed.get("op"):
            denied = _slot_denied(session, parsed)
            if denied is not None:
                conn.sendall((json.dumps(denied) + "\n").encode("utf-8"))
                return
            policy = getattr(session, "capabilities", None)
            if policy is not None:
                try:
                    policy.check_message(parsed, _session_id(parsed))
                except CapabilityError as exc:
                    conn.sendall((json.dumps({"ok": False, "error": "capability_denied",
                                              "detail": str(exc)}) + "\n").encode("utf-8"))
                    return
            conn.sendall((json.dumps(health(session)) + "\n").encode("utf-8"))
            return
        if isinstance(parsed, dict) and parsed.get("cmd") == "list" and session.ready:
            denied = _slot_denied(session, parsed)
            if denied is not None:
                conn.sendall((json.dumps(denied) + "\n").encode("utf-8"))
                return
            policy = getattr(session, "capabilities", None)
            if policy is not None:
                try:
                    policy.check_message(parsed, _session_id(parsed))
                except CapabilityError as exc:
                    conn.sendall((json.dumps({"ok": False, "error": "capability_denied",
                                              "detail": str(exc)}) + "\n").encode("utf-8"))
                    return
            sid = _session_id(parsed)
            state = session.contexts.get(sid)
            if state is not None:
                touch_activity()
                with session.state_lock:
                    pages = [dict(row) for row in state.page_cache]
                    active = state.active_id
                    current = session.current_cmd
                # Die gecachte URL kann nach einer SPA-Navigation veraltet sein.
                # page.url ist billig und immer aktuell.
                for row in pages:
                    page = state.pages.get(int(row.get("id") or 0))
                    if page is not None:
                        with contextlib.suppress(Exception):
                            row["url"] = page.url
                            observed = (
                                getattr(session, "page_phases", {}) or {}
                            ).get(_page_key(page))
                            if isinstance(observed, dict) and observed.get("phase"):
                                row["phase"] = observed["phase"]
                                for field in ("committed", "quiet_ms", "generation"):
                                    if field in observed:
                                        row[field] = observed[field]
                reply = {
                    "ok": True,
                    "pages": pages,
                    "active": active,
                    "busy": current,
                    "source": "cache",
                }
                conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
                return
            # Unknown session: fall through to the dispatch path. It restores
            # the context on the Playwright thread (new_context is thread-bound).
        if isinstance(parsed, dict) and parsed.get("cmd") not in (None, "probe") and not session.ready:
            conn.sendall(b'{"ok": false, "error": "not_ready", "state": "starting"}\n')
            return
        # `abandoned` is set by this socket thread when the client deadline
        # expires or the client disconnects. The worker skips the request if it
        # has not started yet; a long-running command is bounded by its own
        # command budget and is never killed from here.
        item = _new_request_item(buf)
        session.requests.put(item)
        wait_s = _client_wait_s(buf)
        outcome = _wait_for_request(item, conn, wait_s)
        if outcome == "disconnect":
            _abandon_request(item, "disconnect")
            log("client disconnected before the request was answered; abandoned")
            return
        if outcome == "timeout":
            _abandon_request(item, "timeout")
            log(f"request timed out after {wait_s:.0f}s; worker did not answer")
            reply = {
                "ok": False,
                "error": "request_timeout",
                "detail": f"daemon did not answer within {wait_s:.0f}s",
                "retryable": False,
            }
            _set_request_reply(item, reply)
        else:
            reply = _request_reply(item)
        conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
    except Exception as exc:
        with contextlib.suppress(OSError):
            conn.sendall((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode())
    finally:
        conn.close()


def wait_until_ready(session: Session) -> str | None:
    if os.environ.get("CAMOUFOX_REMOTE", "1") == "0":
        alive, why = browser_alive(session)
        if not alive:
            return f"browser died before READY: {why}"
        log("remote mode off; marionette and BiDi are not required")
        return None
    deadline = time.monotonic() + PORT_TIMEOUT
    marionette = "not tried"
    remote = False
    while time.monotonic() < deadline:
        if session.stop.is_set():
            return "interrupted before READY"
        alive, why = browser_alive(session)
        if not alive:
            return f"browser died before READY: {why}"
        if not marionette.startswith("ready"):
            status, detail = marionette_greeting()
            marionette = f"{status}: {detail}"
            if status == "ready":
                log(f"marionette greeting on 127.0.0.1:{MARIONETTE_PORT}: {detail}")
        if not remote:
            host = tcp_open(REMOTE_PORT)
            if host:
                remote = True
                log(f"remote debugging port {REMOTE_PORT} accepting on {host}")
        if marionette.startswith("ready") and remote:
            return None
        time.sleep(0.2)
    parts = []
    if not marionette.startswith("ready"):
        parts.append(f"marionette {MARIONETTE_PORT} ({marionette})")
    if not remote:
        parts.append(f"remote-debugging-port {REMOTE_PORT} not accepting")
    bound = listeners(MARIONETTE_PORT) + listeners(REMOTE_PORT)
    extra = f"; listeners: {bound}" if bound else "; no listeners in /proc/net/tcp"
    return "timed out after 90s waiting for " + ", ".join(parts) + extra



COOKIE_JAR = ROOT / "cookies.json"



def cmd_cookies_import(session: Session, msg: dict) -> dict[str, object]:
    """Import cookies from a Firefox cookies.sqlite (read-only), filtered by host."""
    import sqlite3  # noqa: PLC0415  only needed for this command

    path = msg.get("path")
    needle = str(msg.get("host_contains") or "").lower()
    if not isinstance(path, str) or not path:
        return {"ok": False, "error": "cookies-import requires path"}
    try:
        path = str(resolve_input_path(path, allow_dirs=[ROOT, ROOT / "inbox"]))
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    context = session.context
    if context is None:
        return {"ok": False, "error": "no browser context"}
    # A running Firefox keeps the database locked; read a copy with its WAL.
    import shutil  # noqa: PLC0415
    import tempfile  # noqa: PLC0415

    tmpdir = tempfile.mkdtemp(prefix="cookies-")
    copy_path = os.path.join(tmpdir, "cookies.sqlite")
    try:
        shutil.copy2(path, copy_path)
        for suffix in ("-wal", "-shm"):
            if os.path.exists(path + suffix):
                shutil.copy2(path + suffix, copy_path + suffix)
    except OSError as exc:
        shutil.rmtree(tmpdir, ignore_errors=True)
        return {"ok": False, "error": f"cannot copy {path}: {exc}"}
    try:
        conn = sqlite3.connect(copy_path)
        rows = conn.execute(
            "select host, name, value, path, expiry, isSecure, isHttpOnly, sameSite from moz_cookies"
        ).fetchall()
        conn.close()
    except Exception as exc:
        return {"ok": False, "error": f"cannot read {path}: {exc}"}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    now = time.time()
    same_site = {0: "None", 1: "Lax", 2: "Strict"}
    jar: dict[tuple[str, str, str], dict[str, object]] = {}
    for host, name, value, cpath, expiry, secure, http_only, ss in rows:
        if needle and needle not in str(host).lower():
            continue
        expires = -1.0 if not expiry else float(expiry) / 1000.0
        if expires != -1 and expires < now:
            continue
        entry = {
            "name": name,
            "value": value,
            "domain": host,
            "path": cpath or "/",
            "expires": expires,
            "secure": bool(secure),
            "httpOnly": bool(http_only),
        }
        mapped = same_site.get(int(ss) if ss is not None else 0)
        if mapped and (mapped != "None" or bool(secure)):
            entry["sameSite"] = mapped
        jar[(host, name, cpath or "/")] = entry
    if not jar:
        return {"ok": True, "count": 0, "hosts": []}
    try:
        context.add_cookies(list(jar.values()))  # type: ignore[attr-defined]
    except Exception as exc:
        return {"ok": False, "error": f"add_cookies failed: {exc}"}
    hosts = sorted({k[0] for k in jar})
    log(f"imported {len(jar)} cookies from {path} ({', '.join(hosts[:4])})")
    return {"ok": True, "count": len(jar), "hosts": hosts}


def cmd_cookies_load(session: Session, msg: dict) -> dict[str, object]:
    return {"ok": True, "count": load_cookies(session)}


def save_context_cookies(state: ContextState, why: str = "context") -> int:
    """Cookies eines Zusatz-Kontexts in die eigene Datei schreiben."""
    try:
        jar = state.context.cookies()
    except Exception as exc:
        log(f"context cookie read failed for {state.id}: {exc}")
        return 0
    if not isinstance(jar, list):
        return 0
    path = state.cookie_jar or (ROOT / "contexts" / f"{state.id}.json")
    return _write_cookie_payload(json.dumps(jar).encode(), why, path)


CONTEXT_INDEX = ROOT / "contexts" / "index.json"


def context_state_path(cid: str) -> Path:
    return ROOT / "contexts" / f"{cid}.state.json"


def read_context_index() -> dict:
    try:
        raw = CONTEXT_INDEX.read_text()
    except OSError:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        # W4: keep the broken file for recovery instead of letting the next
        # write replace it with a single-entry index (silent data loss).
        backup = CONTEXT_INDEX.with_name(
            f"{CONTEXT_INDEX.name}.corrupt-{int(time.time())}"
        )
        try:
            os.replace(CONTEXT_INDEX, backup)
            log(f"context index corrupt, kept as {backup.name}")
        except OSError as exc:
            log(f"context index corrupt and could not be moved: {exc}")
        return {}
    return data if isinstance(data, dict) else {}


def write_context_index(index: dict) -> None:
    payload = json.dumps(index, indent=1).encode("utf-8")
    tmp = CONTEXT_INDEX.with_name(f"{CONTEXT_INDEX.name}.tmp")
    try:
        CONTEXT_INDEX.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONTEXT_INDEX)
    except OSError as exc:
        log(f"context index write failed: {exc}")
        with contextlib.suppress(OSError):
            tmp.unlink()


def index_context(cid: str, name: str, proxy: dict | None = None) -> None:
    """Name und optional den Proxy im Context-Index ablegen.

    Der Proxy gehoert bewusst nicht in <cid>.state.json: diese Datei wird beim
    Restore als Playwright-storage_state uebergeben, fremde Keys riskieren
    Schema-Fehler im Protokoll. Der Index ist unsere Metadaten-Datei.
    """
    index = read_context_index()
    entry = index.get(cid)
    if not isinstance(entry, dict):
        entry = {}
    # The context is live again after a close/recreate cycle (C4).
    entry.pop("closed", None)
    entry["name"] = name
    if proxy is not None:
        entry["proxy"] = proxy
    else:
        # A proxy-less save must not leave the previous proxy behind.
        entry.pop("proxy", None)
    index[cid] = entry
    write_context_index(index)


def unindex_context(
    cid: str,
    proxy: dict | None = None,
    name: str | None = None,
    reason: str = "session-close",
) -> None:
    """Kontext aus dem Index nehmen und einen Grabstein hinterlassen.

    Jede geschlossene ID bleibt als ``{"closed": True, "closed_at": ...}``
    stehen. ``restore_context`` ignoriert ``closed``-Eintraege, und
    ``context_unknown_reply`` antwortet mit 410 statt still einen frischen
    Kontext zu liefern. Der Proxy bleibt erhalten, damit ein Slot mit gleichem
    Namen ihn beim naechsten expliziten ``session-create`` wiederbekommt.
    """
    index = read_context_index()
    entry: dict[str, object] = {"closed": True, "closed_at": time.time(),
                                "reason": reason}
    if name:
        entry["name"] = name
    if proxy:
        entry["proxy"] = proxy
    index[cid] = entry
    write_context_index(index)


NET_RESOURCE_TYPES = frozenset({
    "image",
    "media",
    "font",
    "stylesheet",
    "script",
    "xhr",
    "fetch",
    "document",
    "websocket",
})
_ORIGIN_HOST_LABEL = re.compile(r"\A(?:\*|[A-Za-z0-9_-]{1,63})\Z")


def empty_net_policy() -> dict[str, list[str]]:
    return {
        "allowed_origins": [],
        "blocked_origins": [],
        "block_resources": [],
    }


def net_policy_blob(policy: dict) -> dict[str, list[str]]:
    blob = empty_net_policy()
    if not isinstance(policy, dict):
        return blob
    for key in blob:
        raw = policy.get(key)
        if isinstance(raw, list):
            blob[key] = [item for item in raw if isinstance(item, str)]
    return blob


def _split_pattern_port(netloc: str, host: str) -> str | None:
    if netloc.startswith("["):
        end = netloc.find("]")
        rest = netloc[end + 1:] if end >= 0 else ""
    elif host and netloc.lower().startswith(host.lower()):
        rest = netloc[len(host):]
    else:
        rest = ""
    if not rest:
        return None
    if not rest.startswith(":"):
        return None
    return rest[1:]


def parse_origin_pattern(pattern: str) -> tuple | None:
    """'*' oder http(s)-Origin, optional Host-Glob und Port '*'."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
        return None
    if any(ch.isspace() for ch in pattern):
        return None
    if pattern == "*":
        return ("*",)
    try:
        parsed = urlparse(pattern)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.params:
        return None
    if parsed.path not in ("",):
        return None
    host = parsed.hostname
    if not host:
        return None
    port_text = _split_pattern_port(parsed.netloc, host)
    if port_text is not None and port_text != "*" and not (
        port_text.isdigit() and 1 <= int(port_text) <= 65535
    ):
        return None
    labels = host.split(".")
    if not labels or any(_ORIGIN_HOST_LABEL.fullmatch(label) is None for label in labels):
        return None
    return (scheme, host, port_text)


def _request_origin(url: str) -> tuple[str, str, int | None] | None:
    if not isinstance(url, str) or not url or len(url) > 8192:
        return None
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme == "ws":
        scheme = "http"
    elif scheme == "wss":
        scheme = "https"
    if scheme not in ("http", "https"):
        return None
    host = parsed.hostname
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return (scheme, host, port)


def _host_labels_match(pattern: list[str], host: list[str]) -> bool:
    np, nh = len(pattern), len(host)
    if np > 32 or nh > 32:
        return False
    dp = [[False] * (nh + 1) for _ in range(np + 1)]
    dp[np][nh] = True
    for i in range(np - 1, -1, -1):
        star = pattern[i] == "*"
        for j in range(nh, -1, -1):
            if star:
                matched = False
                for k in range(1, nh - j + 1):
                    if dp[i + 1][j + k]:
                        matched = True
                        break
                dp[i][j] = matched
            elif j < nh and pattern[i] == host[j] and dp[i + 1][j + 1]:
                dp[i][j] = True
    return dp[0][0]


def origin_match(pattern: str, url: str) -> bool:
    parsed = parse_origin_pattern(pattern)
    origin = _request_origin(url)
    if parsed is None or origin is None:
        return False
    if parsed == ("*",):
        return True
    scheme, host, port = origin
    p_scheme, p_host, p_port = parsed
    if scheme != p_scheme:
        return False
    default = 443 if scheme == "https" else 80
    actual = default if port is None else port
    if p_port is None:
        if actual != default:
            return False
    elif p_port != "*" and actual != int(p_port):
        return False
    return _host_labels_match(p_host.split("."), host.split("."))


def policy_decision(url: str, resource_type: str, policy: dict) -> str:
    """'block' oder 'allow'. Blocklist vor Allowlist, dann Ressourcentyp."""
    blob = net_policy_blob(policy)
    if any(origin_match(item, url) for item in blob["blocked_origins"]):
        return "block"
    allowed = blob["allowed_origins"]
    if allowed and not any(origin_match(item, url) for item in allowed):
        return "block"
    if resource_type in blob["block_resources"]:
        return "block"
    return "allow"


def validate_net_policy(spec: dict) -> dict[str, list[str]]:
    if not isinstance(spec, dict):
        raise ValueError("net-policy requires an object")
    policy = empty_net_policy()
    for key in ("allowed_origins", "blocked_origins"):
        raw = spec.get(key, [])
        if raw is None:
            raw = []
        if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
            raise ValueError(f"{key} must be a list of strings")
        for item in raw:
            if parse_origin_pattern(item) is None:
                raise ValueError(f"origin must be http(s) or '*': {item!r}")
        policy[key] = list(raw)
    raw_resources = spec.get("block_resources", [])
    if raw_resources is None:
        raw_resources = []
    if not isinstance(raw_resources, list):
        raise ValueError("block_resources must be a list of strings")
    resources: list[str] = []
    for item in raw_resources:
        if not isinstance(item, str) or item not in NET_RESOURCE_TYPES:
            raise ValueError(f"unknown resource_type {item!r}")
        resources.append(item)
    policy["block_resources"] = resources
    return policy


def net_policy_active(policy: dict) -> bool:
    blob = net_policy_blob(policy)
    return bool(blob["allowed_origins"] or blob["blocked_origins"] or blob["block_resources"])


def net_policy_path(cid: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(cid)).strip("-") or "default"
    return ROOT / "contexts" / f"{safe}.netpolicy.json"


def write_net_policy(state: "ContextState") -> None:
    path = net_policy_path(state.id)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(net_policy_blob(state.net_policy)))
        os.chmod(path, 0o600)
    except OSError as exc:
        log(f"net-policy write failed for {state.id}: {exc}")


def read_net_policy(cid: str) -> dict[str, list[str]] | None:
    path = net_policy_path(cid)
    try:
        raw = path.read_text()
    except OSError:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        log(f"net-policy unreadable for {cid}: {exc}")
        return None
    try:
        return validate_net_policy(data if isinstance(data, dict) else {})
    except ValueError as exc:
        log(f"net-policy unreadable for {cid}: {exc}")
        return None


def apply_net_policy_blob(state: "ContextState", blob: dict) -> None:
    state.net_policy = validate_net_policy(blob)
    state.egress_cache = None


def egress_allow_private() -> bool:
    """Global opt-out for the private-address block.

    Off by default; an exact ``allowed_origins`` entry is the per-target
    opt-in and does not need this switch.
    """
    return os.environ.get("CAMOUFOX_EGRESS_ALLOW_PRIVATE", "0") == "1"


def egress_policy(state: "ContextState") -> OriginPolicy:
    """Compiled policy for this context, cached until the net policy changes."""
    blob = net_policy_blob(state.net_policy)
    signature = json.dumps(blob, sort_keys=True, separators=(",", ":"))
    cache = getattr(state, "egress_cache", None)
    if cache is not None and cache[0] == signature:
        return cache[1]
    policy = OriginPolicy.from_net_policy(blob, block_private=not egress_allow_private())
    state.egress_cache = (signature, policy)
    return policy


def egress_decision(state: "ContextState", url: str, resource_type: str = "document") -> str:
    """'allow' or 'block' for one request, including private/IP targets."""
    # OriginPolicy speaks http(s); WebSocket URLs are the same origin decision
    # with the scheme mapped, otherwise every public websocket would be
    # rejected as an unsupported scheme.
    check_url = url
    lowered = url.lower() if isinstance(url, str) else ""
    if lowered.startswith("ws://"):
        check_url = "http://" + url[len("ws://"):]
    elif lowered.startswith("wss://"):
        check_url = "https://" + url[len("wss://"):]
    try:
        egress_policy(state).check(check_url)
    except OriginPolicyError as exc:
        log(f"egress blocked ({state.id}): {exc}")
        return "block"
    if policy_decision(url, resource_type, state.net_policy) == "block":
        return "block"
    return "allow"


def _net_policy_handler(state: "ContextState", route: object) -> None:
    try:
        request = route.request  # type: ignore[attr-defined]
        url = getattr(request, "url", "") or ""
        resource_type = getattr(request, "resource_type", "") or ""
        # The route sees every request, not just tool navigations: redirects,
        # page-initiated navigation, history.back(), window.open() documents
        # and all subresources. Aborting here is the enforcement point.
        if egress_decision(state, url, resource_type) == "block":
            route.abort("blockedbyclient")  # type: ignore[attr-defined]
            return
    except Exception as exc:
        # Fail closed. A policy that cannot decide must not let the request
        # through; fallback() here used to turn every handler bug into an
        # egress bypass.
        log(f"egress handler error, aborting request: {type(exc).__name__}: {exc}")
        with contextlib.suppress(Exception):
            route.abort("blockedbyclient")  # type: ignore[attr-defined]
        return
    try:
        route.fallback()  # type: ignore[attr-defined]
    except Exception as exc:
        # A failing fallback would leave the request in limbo; abort is the
        # only safe outcome.
        log(f"net-policy fallback failed, aborting: {type(exc).__name__}")
        with contextlib.suppress(Exception):
            route.abort("blockedbyclient")  # type: ignore[attr-defined]


def install_net_policy_route(state: "ContextState") -> None:
    """Eine Catch-all-Route pro Kontext. fallback(), damit speziellere Routen leben."""
    if state.net_policy_routed:
        return
    context = state.context
    route = getattr(context, "route", None)
    if not callable(route):
        raise RuntimeError(
            "context.route is unavailable; refusing to run without the egress gate"
        )

    def handler(incoming: object) -> None:
        _net_policy_handler(state, incoming)

    route("**/*", handler)
    state.net_policy_routed = True


def install_navigation_guard(state: "ContextState") -> None:
    """Second layer for page-initiated navigation.

    The request route is the primary gate. Firefox does not route every
    ``history.back``/``window.open`` document through it in every version, so
    a page-level ``framenavigated`` listener inspects the final main-frame URL
    and blanks/closes a page that ended up on a denied target. Subframe
    navigations stay the route's job.
    """
    if getattr(state, "nav_guarded", False):
        return
    context = state.context

    def guard_page(page: object) -> None:
        def on_framenavigated(frame: object) -> None:
            try:
                # Subframes are the request route's job; only the top-level
                # document decides whether the page itself must be blanked.
                if getattr(frame, "parent_frame", None) is not None:
                    return
                url = getattr(frame, "url", "") or ""
                if not url or url == "about:blank" or url.startswith("about:"):
                    return
                if egress_decision(state, url, "document") == "allow":
                    return
                log(f"page navigation blocked after the fact ({state.id}): {url[:120]}")
                try:
                    page.goto("about:blank", timeout=1000)  # type: ignore[attr-defined]
                except Exception:
                    page.close()  # type: ignore[attr-defined]
            except Exception as exc:
                # Cannot inspect the target: fail closed for this page.
                log(f"navigation guard error ({state.id}): {type(exc).__name__}")
                with contextlib.suppress(Exception):
                    page.close()  # type: ignore[attr-defined]

        try:
            page.on("framenavigated", on_framenavigated)  # type: ignore[attr-defined]
        except Exception as exc:
            # A page without the second layer must not stay open.
            log(f"navigation guard page listener failed ({state.id}): {type(exc).__name__}")
            try:
                page.close()  # type: ignore[attr-defined]
            except Exception:
                raise RuntimeError(
                    "navigation guard could not close an unguarded page"
                ) from exc
            return
        # A page that already points at a denied URL must not stay open.
        with contextlib.suppress(Exception):
            current = getattr(page, "url", "") or ""
            if current and not current.startswith("about:"):
                if egress_decision(state, current, "document") == "block":
                    page.close()  # type: ignore[attr-defined]

    try:
        for page in list(getattr(context, "pages", []) or []):
            guard_page(page)
    except Exception as exc:
        log(f"navigation guard initial pages failed ({state.id}): {type(exc).__name__}")
        raise RuntimeError(
            "navigation guard could not attach to an existing page"
        ) from exc
    try:
        context.on("page", guard_page)  # type: ignore[attr-defined]
    except Exception as exc:
        log(f"navigation guard page listener failed ({state.id}): {type(exc).__name__}")
        # Future pages would silently lack the second layer. Fail closed: the
        # caller closes/refuses the context.
        raise RuntimeError(
            "navigation guard could not register the context page listener"
        ) from exc
    state.nav_guarded = True


def load_persisted_net_policy(state: "ContextState") -> None:
    blob = read_net_policy(state.id)
    if blob is not None:
        state.net_policy = blob
        state.egress_cache = None
    # The route is the egress gate, not only the net-policy filter: install it
    # even with an empty policy so private/IP targets are still blocked.
    install_net_policy_route(state)
    install_navigation_guard(state)


def save_context_state(state: "ContextState", why: str = "context") -> int:
    """Cookie- und localStorage-Snapshot eines Kontexts auf Platte sichern.

    Cookies allein reichen nicht: viele SPAs halten ihre Session im
    localStorage. Ohne diesen Snapshot ist nach einem Daemon-Neustart jeder
    Zusatz-Kontext ausgeloggt, obwohl die Cookies noch da sind.

    Die Datei ist 0600 und enthaelt Cookies + localStorage, also Credentials.
    ``CAMOUFOX_PERSIST_CONTEXT_STATE=0`` schaltet das Speichern ab (dann ist
    jeder Kontext nach einem Neustart neu).
    """
    if os.environ.get("CAMOUFOX_PERSIST_CONTEXT_STATE", "1") == "0":
        return 0
    write_net_policy(state)
    try:
        snapshot = state.context.storage_state()
    except Exception as exc:
        log(f"context state read failed for {state.id}: {exc}")
        return 0
    if not isinstance(snapshot, dict):
        return 0
    path = context_state_path(state.id)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(snapshot))
        os.chmod(path, 0o600)
    except OSError as exc:
        log(f"context state write failed for {state.id}: {exc}")
        return 0
    index_context(state.id, state.name, getattr(state, "proxy", None))
    log(f"context state saved ({why}): {state.id}")
    return 1


def restore_context(session: "Session", cid: str) -> "ContextState | None":
    """Kontext nach einem Neustart aus dem gespeicherten Snapshot aufbauen."""
    if len(session.contexts) >= int(getattr(session, "max_contexts", MAX_CONTEXTS_DEFAULT)):
        log(f"context restore skip {cid}: context cap reached")
        return None
    index = read_context_index()
    meta = index.get(cid)
    path = context_state_path(cid)
    if not isinstance(meta, dict):
        log(f"context restore skip {cid}: no usable index entry")
        return None
    if meta.get("closed"):
        # Tombstone of a closed slot: the proxy is kept, the context is not
        # resurrected by a stray request.
        log(f"context restore skip {cid}: context was closed")
        return None
    if not path.is_file():
        log(f"context restore skip {cid}: state file missing ({path})")
        return None
    browser = getattr(session.context, "browser", None)
    if browser is None:
        log(f"context restore skip {cid}: no browser handle")
        return None
    kwargs: dict = {"storage_state": str(path)}
    restored_proxy: dict | None = None
    if "proxy" in meta:
        # S10: the context proxy has to survive a daemon restart, otherwise a
        # proxied agent silently comes back on the host IP.
        try:
            restored_proxy = _normalize_proxy(meta.get("proxy"))
        except ValueError as exc:
            # W3 fail closed: a broken proxy entry must not turn a proxied
            # context into a direct host-IP context.
            log(f"context proxy unusable for {cid}: {exc}")
            return None
    if restored_proxy is not None:
        _apply_proxy(kwargs, restored_proxy)
    try:
        context = browser.new_context(**kwargs)
    except Exception as exc:
        log(f"context restore failed for {cid}: {exc}")
        return None
    try:
        context.set_default_timeout(15_000)
    except Exception:
        pass
    state = ContextState(cid, str(meta.get("name") or cid), context)
    state.proxy = restored_proxy
    state.cookie_jar = ROOT / "contexts" / f"{cid}.json"
    session.contexts[cid] = state
    try:
        load_persisted_net_policy(state)
    except Exception as exc:
        # Fail closed: no resurrected context without the egress gate.
        log(f"context restore failed for {cid}: egress route: {exc}")
        session.contexts.pop(cid, None)
        _close_context_pages_first(cid, context)
        with contextlib.suppress(Exception):
            context.close()
        return None
    # Restored contexts are agent contexts too: without a listener their
    # responses never reach `network` (same gap as session-create).
    _install_capture(session, context, cid)
    _install_challenge_events(session, state)
    if restored_proxy is None:
        log(f"context restored: {cid}")
    else:
        tls = (
            "ignore_https_errors=True"
            if _proxy_relaxes_tls(restored_proxy)
            else "tls strict"
        )
        log(
            f"context restored: {cid} "
            f"(proxy {_mask_proxy(restored_proxy['server'])}, {tls})"
        )
    return state


def save_cookies(session: "Session", why: str = "") -> int:
    """Persist every cookie, session-scoped ones included.

    Session cookies never reach cookies.sqlite, so a JS-set auth token lives
    only in memory and dies with the process unless it is captured here.
    """
    context = session.context
    if context is None:
        return 0
    try:
        jar = context.cookies()  # type: ignore[attr-defined]
    except Exception as exc:
        log(f"cookie save failed: {exc}")
        return 0
    if not isinstance(jar, list):
        return 0
    payload = json.dumps(jar).encode()
    jar_path = getattr(session, "cookie_jar", None) or COOKIE_JAR
    if why == "shutdown" or session.cookie_writer is None or jar_path != COOKIE_JAR:
        return _write_cookie_payload(payload, why, jar_path)
    with session.cookie_lock:
        session.cookie_pending = (payload, why)
    session.cookie_event.set()
    return len(jar)


def _write_cookie_payload(payload: bytes, why: str, path: Path | None = None) -> int:
    target = path or COOKIE_JAR
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, target)
    except OSError as exc:
        log(f"cookie jar write failed: {exc}")
        with contextlib.suppress(OSError):
            tmp.unlink()
        return 0
    try:
        parsed = json.loads(payload)
        count = len(parsed) if isinstance(parsed, list) else 0
    except json.JSONDecodeError:
        count = 0
    log(f"saved {count} cookies{(' (' + why + ')') if why else ''}")
    return count


def _cookie_writer(session: Session) -> None:
    while True:
        session.cookie_event.wait(1.0)
        session.cookie_event.clear()
        with session.cookie_lock:
            item = session.cookie_pending
            session.cookie_pending = None
        if item is not None:
            _write_cookie_payload(item[0], item[1])
        if session.stop.is_set():
            with session.cookie_lock:
                leftover = session.cookie_pending
                session.cookie_pending = None
            if leftover is not None:
                _write_cookie_payload(leftover[0], leftover[1])
            return


def _debounce_cookies(session: Session) -> None:
    now = time.time()
    if not cookie_save_due(session.cookies_saved_at, now, session.cookies_dirty):
        return
    save_cookies(session, "debounce")
    session.cookies_dirty = False
    session.cookies_saved_at = time.time()


def load_cookies(session: "Session") -> int:
    context = session.context
    jar_path = getattr(session, "cookie_jar", None) or COOKIE_JAR
    if context is None or not jar_path.exists():
        return 0
    try:
        jar = json.loads(jar_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        aside = jar_path.with_suffix(jar_path.suffix + f".corrupt.{int(time.time())}")
        with contextlib.suppress(OSError):
            os.replace(jar_path, aside)
        log(f"cookie jar unreadable ({exc}); moved aside to {aside.name}, starting empty")
        return 0
    if not isinstance(jar, list) or not jar:
        return 0
    try:
        context.add_cookies(jar)  # type: ignore[attr-defined]
    except Exception as exc:
        log(f"cookie restore failed: {exc}")
        return 0
    log(f"restored {len(jar)} cookies from {jar_path.name}")
    return len(jar)


def shutdown(session: Session, code: int, message: str | None = None) -> None:
    session.stop.set()
    # Mirror servers hold loopback sockets and waiting HTTP threads; close
    # them before the browser context goes away.
    host = getattr(session, "mirror_host", None)
    if host is not None:
        try:
            host.close_all()
        except Exception as exc:  # noqa: BLE001
            log(f"challenge mirror shutdown failed: {type(exc).__name__}")
    session.cookie_event.set()
    writer = session.cookie_writer
    if writer is not None and writer.is_alive():
        writer.join(timeout=2.0)
    notify_systemd("STOPPING=1")
    if message:
        log(message)
    for state in list(getattr(session, "contexts", {}).values()):
        if state.id != "default":
            save_context_state(state, "shutdown")
            save_context_cookies(state, "shutdown")
    save_cookies(session, "shutdown")
    cm = session.cm
    session.cm = None
    session.context = None
    if cm is not None:
        try:
            cm.__exit__(None, None, None)
        except Exception as exc:
            log(f"browser close failed: {exc}")
    try:
        if PIDFILE.exists() and PIDFILE.read_text().strip() == str(os.getpid()):
            PIDFILE.unlink()
    except OSError as exc:
        log(f"pidfile cleanup failed: {exc}")
    try:
        if SOCK_PATH.exists() or SOCK_PATH.is_symlink():
            ino = os.stat(SOCK_PATH).st_ino
            if session.sock_ino in (None, ino):
                SOCK_PATH.unlink()
            else:
                log("socket inode changed (replacement daemon); not unlinking")
    except OSError as exc:
        log(f"socket cleanup failed: {exc}")
    remove_registry(session)
    raise SystemExit(code)


# Camoufox refreshes its GeoIP database inside Camoufox.__enter__ (get_geolocation
# -> download_mmdb) and the upstream URL answers 404. That failure kills the
# whole daemon, so one retry with the local database pinned to "just checked"
# is enough; a second failure is left to systemd (the next instance).
_GEOIP_ERROR_HINTS = ("geoip", "mmdb", "geoip-aio-all", "releases/latest/download")


def _is_geoip_refresh_error(exc: BaseException) -> bool:
    """Whether this launch failure came from the GeoIP refresh, not the browser."""
    text = f"{type(exc).__name__}: {exc}".lower()
    if any(hint in text for hint in _GEOIP_ERROR_HINTS):
        return True
    return "httperror" in text and "404" in text and "download" in text


def _geoip_mmdb_paths() -> list[Path]:
    """Existing databases camoufox may read: its import-time dir plus home cache.

    XDG_CACHE_HOME is pinned to the session cache before camoufox is imported,
    but a camoufox run outside this daemon uses ~/.cache; both are pinned so a
    retry cannot miss the database the failed refresh targeted.
    """
    dirs: list[Path] = []
    # Upstream moved MMDB_DIR from camoufox.geolocation to
    # camoucore.geolocation (2026-12). Try the new home first, keep the old
    # re-export as a fallback so an older launcher still works.
    for module_name in ("camoucore.geolocation", "camoufox.geolocation"):
        try:
            module = __import__(module_name, fromlist=["MMDB_DIR"])
            dirs.append(Path(module.MMDB_DIR))
            break
        except Exception:
            continue
    dirs.extend([
        Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache")) / "camoucore" / "geoip" / "mmdb",
        Path.home() / ".cache" / "camoucore" / "geoip" / "mmdb",
        CACHE / "camoucore" / "geoip" / "mmdb",
        Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache")) / "camoufox" / "geoip" / "mmdb",
        Path.home() / ".cache" / "camoufox" / "geoip" / "mmdb",
        CACHE / "camoufox" / "geoip" / "mmdb",
    ])
    paths: list[Path] = []
    for directory in dict.fromkeys(dirs):
        try:
            paths.extend(sorted(directory.glob("*.mmdb")))
        except OSError:
            continue
    return list(dict.fromkeys(paths))


def _pin_geoip_mmdb(pin_paths) -> int:
    """Set the mtime of existing databases to now; needs_update() throttles on it.

    Returns the number of pinned files. Missing files are not created: without
    a database there is nothing to pin.
    """
    now = time.time()
    pinned = 0
    for path in dict.fromkeys(Path(p) for p in pin_paths):
        try:
            if path.is_file():
                os.utime(path, (now, now))
                pinned += 1
        except OSError as exc:
            log(f"geoip pin failed for {path}: {exc}")
    return pinned


def _launch_with_geoip_retry(build, pin_paths):
    """Run build(), retrying once when a GeoIP refresh failed on a 404.

    build() must create and enter a fresh Camoufox; after a failed __enter__
    Playwright is already torn down, so the second attempt needs a new one.
    Only the launch is repeated -- profile reclaim and lock cleanup stay
    outside, where they run exactly once.
    """
    try:
        return build()
    except Exception as exc:
        if not _is_geoip_refresh_error(exc):
            raise
        if not _pin_geoip_mmdb(pin_paths):
            log("geoip database missing and download failed")
            raise RuntimeError(f"geoip database missing and download failed: {exc}") from exc
        status = "404" if "404" in str(exc) else "download error"
        log(f"geoip refresh failed ({status}), pinned local database and retrying")
        log(f"geoip refresh error: {exc}")
        result = build()
        log("geoip retry after pin succeeded")
        return result


TELEMETRY_UNSUPPORTED_WARNING = (
    "Camoufox version does not support telemetry=False; launched without"
)


def _telemetry_rejected(exc: BaseException) -> bool:
    """Whether a TypeError is the older launcher rejecting ``telemetry=``."""
    return isinstance(exc, TypeError) and "telemetry" in str(exc).lower()


def _enter_camoufox(create):
    """Build and enter one Camoufox, retrying once without ``telemetry=``.

    Camoufox ``0.5.10b2`` accepts ``telemetry=False``. Older releases
    (``0.5.9``) raise ``TypeError: ... unexpected keyword argument
    'telemetry'`` from ``__enter__`` before a browser exists. In that case a
    *fresh* instance is built without the keyword and entered exactly once;
    the failed instance is never entered again, so there is no second window
    and no retry loop. The caller gets the warning in its log.

    ``create(True)`` must return a Camoufox built with the telemetry keyword,
    ``create(False)`` one without it. Returns
    ``(cm, context, warnings, telemetry_supported)``.
    """
    caught: list = []

    def enter(with_telemetry: bool):
        cm = create(with_telemetry)
        with contextlib.redirect_stdout(sys.stderr), warnings.catch_warnings(record=True) as items:
            warnings.simplefilter("always")
            context = cm.__enter__()
        caught.extend(items)
        return cm, context

    try:
        cm, context = enter(True)
    except TypeError as exc:
        if not _telemetry_rejected(exc):
            raise
        log(TELEMETRY_UNSUPPORTED_WARNING)
        cm, context = enter(False)
        return cm, context, caught, False
    return cm, context, caught, True


def launch(session: Session):
    playwright_version = version_pins.pin_report()["playwright"]["current"]
    if version_pins.playwright_ok(playwright_version) is False:
        raise RuntimeError(
            f"Playwright {playwright_version} is outside the pinned range "
            f"({version_pins.PINS['playwright']}); install a supported version"
        )
    from camoufox.fingerprints import Screen  # pyright: ignore[reportMissingImports]
    from camoufox.sync_api import Camoufox  # pyright: ignore[reportMissingImports]

    if not BROWSER.is_file():
        raise RuntimeError(f"camoufox binary not found at {BROWSER}")
    PROFILE.mkdir(parents=True, exist_ok=True)
    reclaim_profile()
    clear_stale_locks(PROFILE)
    users = profile_users(PROFILE)
    if users:
        raise RuntimeError(
            f"{PROFILE} is already used by a camoufox browser: " + "; ".join(users)
        )
    main_world = main_world_enabled()
    log("launching Camoufox persistent context")
    log(f"main_world: {'on' if main_world else 'off'}")
    variant = profile_variant()
    width, height = variant["screen"] if variant else (1920, 1080)
    extra = {}
    if main_world:
        # Only *allow* the "mw:" marker used by per-context init scripts; plain
        # eval stays in the isolated world. Off by default (stealth).
        extra["main_world_eval"] = True
    if variant:
        extra["webgl_config"] = variant["gpu"]
        # Noise makes each read differ, which fingerprinters flag as unstable.
        # Default off: profiles differ by screen/GPU/cores instead.
        extra["canvas_noise"] = os.environ.get("CAMOUFOX_CANVAS_NOISE") == "1"
        extra["config"] = {"navigator.hardwareConcurrency": variant["cores"]}
        log(f"profile variant: {width}x{height}, cores {variant['cores']}, gpu {variant['gpu'][1]}")
    default_proxy = _env_default_proxy()
    if default_proxy is not None:
        # Proxy-CA is not in the profile; TLS stays strict without a proxy.
        # A per-context proxy (session-create) wins over this default.
        # socks5 does not terminate TLS, so its check stays on (W5).
        _apply_proxy(extra, default_proxy)
        log(
            f"proxy: {_mask_proxy(default_proxy['server'])} "
            f"(ignore_https_errors={_proxy_relaxes_tls(default_proxy)})"
        )
    pin_paths = _geoip_mmdb_paths()
    # Built once: the retry must not repeat any startup work.
    firefox_prefs = _firefox_prefs()
    headless = headless_mode()

    def create(with_telemetry: bool):
        # Older launchers reject the keyword while entering the context, so it
        # must be absent from their call -- not just falsy.
        telemetry_kwargs = {"telemetry": False} if with_telemetry else {}
        return Camoufox(
            persistent_context=True,
            user_data_dir=str(PROFILE),
            executable_path=str(BROWSER),
            os="linux",
            locale=["de-DE", "de"],
            screen=Screen(
                min_width=width,
                max_width=width,
                min_height=height,
                max_height=height,
            ),
            **extra,
            **telemetry_kwargs,
            headless=headless,
            humanize=False,
            geoip=False,  # geoip DB url 404s upstream (2026-11); fingerprint config is explicit
            firefox_user_prefs=firefox_prefs,
            args=(
                ["--marionette", f"--remote-debugging-port={REMOTE_PORT}"]
                if os.environ.get("CAMOUFOX_REMOTE", "1") != "0"
                else []
            ),
            i_know_what_im_doing=True,
            accept_downloads=True,
            timeout=120_000,
        )

    def build():
        # Upstream telemetry defaults to on (anti-bot outcomes, provider
        # domain). The project promises no telemetry of its own; the keyword
        # makes the launcher silent too where the installed version supports it.
        cm, context, caught, supported = _enter_camoufox(create)
        session.telemetry_supported = supported
        return cm, context, caught

    cm, context, caught = _launch_with_geoip_retry(build, pin_paths)
    for item in caught:
        log(f"warning: {item.category.__name__}: {item.message}")
    session.cm = cm
    session.context = context
    try:
        context.set_default_timeout(15_000)  # type: ignore[attr-defined]
    except Exception as exc:
        log(f"default timeout not applied: {exc}")
    load_cookies(session)
    script = canvas_profile_script()
    if script:
        try:
            context.add_init_script(script)  # type: ignore[attr-defined]
            log("per-profile canvas perturbation installed")
        except Exception as exc:
            log(f"canvas script failed: {exc}")
    try:
        count = len(context.pages)
    except Exception as exc:
        count = -1
        log(f"initial pages check failed: {exc}")
    log(f"browser up; pages={count}")
    def on_page(page) -> None:
        try:
            url = page.url or ""
        except Exception as exc:
            url = f"<url error: {type(exc).__name__}: {exc}>"
        event = {"url": strip_control_sequences(redact_url_public(url)), "at": time.time()}
        with session.page_lock:
            session.page_events.append(event)
        log(f"playwright page event url={url}")
        _attach_console(session, page)

    try:
        context.on("page", on_page)
    except Exception as exc:
        log(f"page listener failed: {exc}")
    _install_capture(session)
    bind_default_context(session)


def main() -> None:
    os.umask(0o077)
    if not version_pins.python_ok((sys.version_info.major, sys.version_info.minor)):
        message = (
            "camoufox-session requires Python >=3.11; running "
            f"{sys.version_info.major}.{sys.version_info.minor} is below the "
            "upstream-supported range"
        )
        log(message)
        raise SystemExit(message)
    ROOT.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(ROOT, 0o700)
    CACHE.mkdir(parents=True, exist_ok=True)
    detach()
    session = Session()
    session.cookie_writer = threading.Thread(
        target=_cookie_writer, args=(session,), name="cookie-writer", daemon=True,
    )
    session.cookie_writer.start()
    threading.Thread(target=watchdog_loop, args=(session,), daemon=True).start()

    def on_signal(signum, _frame):
        session.stop.set()
        log(f"received signal {signum}")

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)

    try:
        launch(session)
    except SystemExit:
        raise
    except Exception:
        log(traceback.format_exc().rstrip())
        shutdown(session, 1, "launch failed")
    threading.Thread(target=serve, args=(session,), daemon=True).start()
    if not session.served.wait(5):
        shutdown(session, 1, f"fingerprint socket did not bind at {SOCK_PATH}")
    reason = wait_until_ready(session)
    if reason:
        shutdown(session, 1, reason)
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    with session.state_lock:
        session.ready = True
        session.starting = False
        session.heartbeat = time.time()
    sys.stdout.write(f"READY {MARIONETTE_PORT}\n")
    sys.stdout.flush()
    log(f"READY {MARIONETTE_PORT}")
    notify_systemd("READY=1")
    write_registry(session)
    while not session.stop.is_set():
        with session.state_lock:
            session.heartbeat = time.time()
        alive, why = browser_alive(session)
        if not alive:
            shutdown(session, 1, f"browser exited while the session was running: {why}")
        # Mirror HTTP threads wait on this bridge; the dispatcher is the only
        # thread that may touch Playwright for a mirror input.
        _pump_mirrors(session)
        try:
            item = session.requests.get(timeout=0.2)
        except queue.Empty:
            if session.idle_evict.is_set():
                perform_idle_eviction(session)
                if session.stop.is_set():
                    break
            perform_context_reap(session)
            _debounce_cookies(session)
            continue
        if _request_abandoned(item):
            # The client already got its timeout reply; do not run a command
            # for a caller that is gone.
            _set_request_reply(item, {"ok": False, "error": "request_abandoned",
                                      "retryable": False})
            item["event"].set()
            continue
        try:
            name = (json.loads(item["raw"].decode("utf-8", "replace")).get("cmd")
                    if item["raw"].strip().startswith(b"{") else None)
        except (json.JSONDecodeError, UnicodeDecodeError):
            name = None
        with session.state_lock:
            now_cmd = time.time()
            session.current_cmd = name
            session.current_started = now_cmd
            session.heartbeat = now_cmd
            # Socket accept without a cmd is not activity. Idle starts when
            # the command finishes, so a long command is not evicted at once.
            if name:
                session.last_activity = now_cmd
        try:
            if _request_abandoned(item):
                _set_request_reply(item, {"ok": False, "error": "request_abandoned",
                                          "retryable": False})
            else:
                _set_request_reply(item, handle_request(session, item["raw"]))
        except Exception as exc:
            _set_request_reply(
                item, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        finally:
            with session.state_lock:
                now_done = time.time()
                session.heartbeat = now_done
                if name:
                    session.last_activity = now_done
                session.current_cmd = None
            reply = _request_reply(item)
            if (
                isinstance(reply, dict)
                and reply.get("ok")
                and name in ("goto", "click", "type", "key", "cookies-import", "act", "open")
            ):
                session.cookies_dirty = True
            if isinstance(reply, dict) and reply.get("ok") and name in (
                    "goto", "click", "type", "key", "center", "wait", "screenshot", "eval", "open", "act",
                    "storage-list", "storage-set", "storage-delete", "storage-clear"):
                session.bidi_state = "owned"
            perform_context_reap(session)
            # Work queued by a mirror while this command ran is served next.
            _pump_mirrors(session)
        item["event"].set()
        _debounce_cookies(session)
    shutdown(session, 0, "shutting down")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        log(traceback.format_exc().rstrip())
        raise SystemExit(1) from exc
