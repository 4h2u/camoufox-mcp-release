#!/usr/bin/env python3
"""Lokales Monitoring fuer den Camoufox-Session-Daemon.

Ein Prozess, keine Abhaengigkeiten ausser der Python-Standardbibliothek:
  * Tabs des Daemons anzeigen, oeffnen, schliessen, aufraeumen
  * Agenten-Registry (jeder Agent traegt sich ein, schickt Heartbeats, traegt sich aus)
  * Skripte je Agent, inklusive PID-Status und Stop-Knopf
  * Cookie-Profile mit Groesse, Cookie-Zahl und letzter Aenderung
  * Daemon-Zustand, Prozess, Version, Aktivitaetsprotokoll
"""

from __future__ import annotations

import argparse
import ast
import errno
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

try:  # installed tree: ../opt/connect
    from logsafe import strip_control_sequences
except ImportError:  # repo/test: monitor/ and opt/connect/ are siblings
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "opt" / "connect"))
    from logsafe import strip_control_sequences

BASE = Path(os.environ.get("CAMOUFOX_HOME") or Path.home() / ".local/share/camoufox-mcp")
SOCK = os.environ.get(
    "CF_SOCK", str(BASE / "opt/connect/session/session.sock")
)
STATIC = Path(__file__).resolve().parent / "static"
DB_PATH = os.environ.get(
    "MONITOR_DB", str(Path(__file__).resolve().parent / "monitor.db")
)
AGENT_TIMEOUT = float(os.environ.get("MONITOR_AGENT_TIMEOUT", "20"))
HB_HISTORY: dict[str, list[list[float]]] = {}
HB_MAX = 120
MAX_EVENTS = 500

_lock = threading.Lock()
_last_probe: dict = {"at": 0.0, "data": {}, "error": "noch nicht abgefragt"}
_profile_cache: dict = {"at": 0.0, "data": []}
_daemons_cache: dict = {"at": 0.0, "data": []}
_browser_profiles_cache: dict = {"at": 0.0, "data": {}}
PROFILE_CLI = os.environ.get("CAMOUFOX_PROFILE_CLI") or "camoufox-profile"
_process_cache: dict = {"at": 0.0, "data": {}}
_size_cache: dict[str, tuple[float, int]] = {}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def age_seconds(stamp: str | None) -> float | None:
    if not stamp:
        return None
    try:
        then = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        return max(0.0, (datetime.now(timezone.utc) - then).total_seconds())
    except (ValueError, TypeError):
        return None


def human_bytes(value: int | float | None) -> str:
    number = float(value or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if number < 1024 or unit == "GB":
            return f"{number:.1f} {unit}" if unit != "B" else f"{int(number)} B"
        number /= 1024
    return f"{number:.1f} GB"


# -- Host/Origin gate ----------------------------------------------------
#
# The monitor has no authentication. It is reachable from any process on the
# machine, so a malicious page must not be able to use a browser as a proxy
# (DNS rebinding / CSRF). Every request therefore needs a Host that matches
# the configured bind host or one of the loopback names; mutating requests
# additionally need either no Origin (curl, CLI, agents) or an Origin that
# matches an allowed host and the listening port.
#
# Nothing here trusts X-Forwarded-Host, and there are no wildcard defaults.

DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1")
ALLOWED_HOSTS_ENV = "CAMOUFOX_MONITOR_ALLOWED_HOSTS"
REMOTE_ENV = "CAMOUFOX_MONITOR_ALLOW_REMOTE"
PEERS_ENV = "CAMOUFOX_MONITOR_ALLOWED_PEERS"
PROXY_ENV = "CAMOUFOX_MONITOR_PROXY"
_WILDCARD_HOSTS = frozenset({"0.0.0.0", "::", "*"})
_HOST_FORBIDDEN = frozenset("/@?#\\ \t")
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})


def normalize_hostname(value: str) -> str:
    """Lowercase a hostname, strip IPv6 brackets and one trailing dot."""
    host = str(value or "").strip().lower()
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    return host.rstrip(".")


def env_flag(name: str) -> bool:
    """Read a boolean opt-in from the environment (only explicit values)."""
    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


def split_host_port(value: str) -> tuple[str, int | None]:
    """Split a Host header into ``(hostname, port | None)``.

    Accepts ``example.test``, ``example.test:8788``, ``[::1]`` and
    ``[::1]:8788``. Unbracketed IPv6 literals and invalid ports are rejected
    with ``("", None)``.
    """
    raw = str(value or "").strip()
    if not raw:
        return "", None
    port_text = ""
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return "", None
        host = normalize_hostname(raw[: end + 1])
        rest = raw[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                return "", None
            port_text = rest[1:]
    else:
        host, sep, tail = raw.partition(":")
        if sep:
            if ":" in tail:  # unbracketed IPv6 literal, not a valid Host
                return "", None
            port_text = tail
        host = normalize_hostname(host)
    if not host or any(char in _HOST_FORBIDDEN for char in host):
        return "", None
    port = None
    if port_text:
        if not port_text.isdigit():
            return "", None
        port = int(port_text)
        if not 1 <= port <= 65535:
            return "", None
    return host, port


def extra_allowed_hosts(value: str | None) -> list[str]:
    """Parse ``CAMOUFOX_MONITOR_ALLOWED_HOSTS`` (comma separated, exact).

    Entries are hostnames, optionally with a port (the host is what counts).
    Wildcards, schemes and paths are configuration errors, not silent no-ops.
    """
    hosts: list[str] = []
    for entry in str(value or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        host, _port = split_host_port(entry)
        if not host or "*" in host:
            raise ValueError(f"{ALLOWED_HOSTS_ENV}: ungueltiger Host {entry!r}")
        hosts.append(host)
    return hosts


def resolve_allowed_hosts(
    bind_host: str = "127.0.0.1", extra: str | None = None
) -> frozenset[str]:
    """Allowed Host names: loopback defaults plus bind host plus env entries."""
    hosts = set(DEFAULT_ALLOWED_HOSTS)
    bind = normalize_hostname(bind_host)
    if bind and bind not in _WILDCARD_HOSTS:
        hosts.add(bind)
    hosts.update(extra_allowed_hosts(extra))
    return frozenset(hosts)


def host_is_allowed(host_header: str, allowed: frozenset[str]) -> bool:
    host, _port = split_host_port(host_header)
    return bool(host) and host in allowed


def _as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    raw = str(value or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if "%" in raw:  # IPv6 zone identifier
        raw = raw.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_loopback_host(value: str) -> bool:
    """True for ``localhost`` and any loopback IP literal (127.0.0.0/8, ::1)."""
    host = normalize_hostname(value)
    if host == "localhost":
        return True
    address = _as_ip(host)
    return bool(address and address.is_loopback)


def bind_is_loopback(host: str) -> bool:
    """A bind address is local-only when it is a loopback name or IP."""
    return is_loopback_host(host)


def bind_refusal(host: str, allow_remote: bool) -> str | None:
    """Return a startup error for a public bind without the explicit opt-in."""
    if allow_remote or bind_is_loopback(host):
        return None
    return (
        f"--host {host} ist nicht Loopback; der Monitor hat keine "
        f"Authentifizierung. Oeffentlicher Bind nur mit {REMOTE_ENV}=1 "
        f"und Peer-Allowlist ({PEERS_ENV})."
    )


def parse_peer_networks(value: str | None) -> tuple[ipaddress._BaseNetwork, ...]:
    """Parse ``CAMOUFOX_MONITOR_ALLOWED_PEERS`` (comma separated IPs/CIDRs)."""
    networks: list[ipaddress._BaseNetwork] = []
    for entry in str(value or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            raise ValueError(f"{PEERS_ENV}: ungueltiges Netz {entry!r}") from exc
    return tuple(networks)


def resolve_allowed_peers(
    extra_hosts: str | None = None, extra_peers: str | None = None
) -> tuple[ipaddress._BaseNetwork, ...]:
    """Peer allowlist: IP literals from ALLOWED_HOSTS plus ALLOWED_PEERS CIDRs.

    Hostnames in ``CAMOUFOX_MONITOR_ALLOWED_HOSTS`` are Host names, not peers;
    only entries that parse as an IP address double as a peer allowlist.
    """
    networks: list[ipaddress._BaseNetwork] = []
    for entry in extra_allowed_hosts(extra_hosts):
        address = _as_ip(entry)
        if address is not None:
            networks.append(ipaddress.ip_network(address))
    networks.extend(parse_peer_networks(extra_peers))
    return tuple(networks)


def client_ip(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Normalize a TCP peer address; ``None`` when it is not an IP literal."""
    return _as_ip(str(value or ""))


def peer_is_allowed(
    peer: str | None,
    allow_remote: bool,
    allowed_peers: tuple[ipaddress._BaseNetwork, ...],
) -> bool:
    """Accept loopback peers always; remote peers only on explicit opt-in."""
    address = client_ip(peer)
    if address is None:
        return False
    if address.is_loopback:
        return True
    if not allow_remote:
        return False
    return any(address in network for network in allowed_peers)


def origin_is_allowed(
    origin: str,
    allowed: frozenset[str],
    server_port: int,
    *,
    allow_proxy_ports: bool = False,
) -> bool:
    """Check a browser ``Origin`` against the allowlist and listening port.

    A loopback origin must carry exactly the listening port. The default
    ports 80/443 are a reverse-proxy escape hatch and need ``allow_proxy_ports``
    (``CAMOUFOX_MONITOR_ALLOW_REMOTE=1`` or ``CAMOUFOX_MONITOR_PROXY=1``).
    An explicitly configured non-loopback host is proxy use by definition.
    """
    raw = str(origin or "").strip()
    if not raw or raw.lower() == "null":
        return False
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        return False
    host = normalize_hostname(parsed.hostname or "")
    if not host or host not in allowed:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if port == server_port:
        return True
    if port != (443 if parsed.scheme == "https" else 80):
        return False
    return allow_proxy_ports or not is_loopback_host(host)


def fetch_site_is_allowed(value: str | None) -> bool:
    """Reject requests a browser marks as cross-site; absent is fine."""
    return str(value or "").strip().lower() != "cross-site"


def daemon_call_at(path: Path | str, payload: dict, timeout: float = 3.0) -> dict:
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(timeout)
    try:
        conn.connect(str(path))
        conn.sendall((json.dumps(payload) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        conn.close()
    text = buf.split(b"\n", 1)[0].decode(errors="replace")
    if not text:
        raise RuntimeError("Daemon hat leer geantwortet")
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise RuntimeError("Daemon-Antwort ist kein Objekt")
    return parsed


def daemon_call(payload: dict, timeout: float = 3.0) -> dict:
    return daemon_call_at(SOCK, payload, timeout)


def daemon_sources() -> list[dict]:
    sources = [
        {"id": "main", "name": "Haupt-Daemon", "kind": "main", "socket": SOCK},
    ]
    root = BASE / "profiles"
    if root.is_dir():
        for child in sorted(root.iterdir()):
            socket_file = child / "session.sock"
            if not child.is_dir() or child.name.startswith("."):
                continue
            if not socket_file.exists():
                continue
            sources.append(
                {
                    "id": child.name,
                    "name": child.name,
                    "kind": "profile",
                    "socket": socket_file,
                }
            )
    return sources


def _pages_with_context(socket_file: str, probe: dict) -> list[dict]:
    """All tabs of a daemon, tagged with their browser context.

    `probe` only reports the active context. With several contexts (one per
    account) the other tabs would be invisible, so ask each context for its
    own page list.
    """
    contexts = [c for c in (probe.get("contexts") or []) if isinstance(c, dict)]
    if len(contexts) <= 1:
        current = str(contexts[0].get("id")) if contexts else ""
        return [
            {
                "id": int(page.get("id") or 0),
                "title": str(page.get("title") or "ohne Titel"),
                "url": str(page.get("url") or ""),
                "context": current,
                "phase": page.get("phase"),
            }
            for page in (probe.get("pages") or [])
            if isinstance(page, dict)
        ]
    pages: list[dict] = []
    for ctx in contexts:
        cid = str(ctx.get("id") or "")
        try:
            listing = daemon_call_at(socket_file, {"cmd": "list", "session_id": cid}, timeout=3.0)
        except Exception:  # noqa: BLE001
            continue
        for page in listing.get("pages") or []:
            if not isinstance(page, dict):
                continue
            pages.append(
                {
                    "id": int(page.get("id") or 0),
                    "title": str(page.get("title") or "ohne Titel"),
                    "url": str(page.get("url") or ""),
                    "context": cid,
                    "phase": page.get("phase"),
                }
            )
    return pages


def daemons_snapshot(force: bool = False) -> list[dict]:
    now = time.time()
    with _lock:
        if not force and now - float(_daemons_cache.get("at") or 0) < 1.2:
            return list(_daemons_cache.get("data") or [])
    result: list[dict] = []
    for source in daemon_sources():
        socket_file = source["socket"]
        entry = {
            **source,
            "socket": str(socket_file),
            "ok": False,
            "ready": False,
            "headless": None,
            "pages": [],
            "active": None,
            "challenge": None,
            "error": "",
        }
        if not Path(socket_file).exists():
            entry["error"] = "Socket fehlt"
            result.append(entry)
            continue
        try:
            probe = daemon_call_at(socket_file, {"cmd": "probe"}, timeout=2.0)
            entry.update(
                {
                    "ok": bool(probe.get("ok")),
                    "ready": bool(probe.get("ready")),
                    "headless": probe.get("headless"),
                    "pages": _pages_with_context(socket_file, probe),
                    "active": probe.get("active"),
                    "challenge": probe.get("challenge"),
                    "contexts": probe.get("contexts") or [],
                    "heartbeat_age_ms": probe.get("heartbeat_age_ms"),
                    "current_cmd": probe.get("current_cmd"),
                    "cmd_age_ms": probe.get("cmd_age_ms"),
                }
            )
        except Exception as exc:  # noqa: BLE001
            entry["error"] = f"{type(exc).__name__}: {exc}"
        result.append(entry)
    with _lock:
        _daemons_cache.update({"at": now, "data": result})
    return result


def daemon_snapshot(force: bool = False) -> tuple[dict, str, float]:
    """Probe mit kurzem Cache. Bei Fehler bleibt der letzte gute Stand sichtbar."""
    with _lock:
        fresh = time.time() - float(_last_probe.get("at") or 0) < 1.2
        if fresh and not force:
            return (
                dict(_last_probe.get("data") or {}),
                str(_last_probe.get("error") or ""),
                float(_last_probe.get("at") or 0),
            )
    error = ""
    try:
        data = daemon_call({"cmd": "probe"}, timeout=3.0)
        if not data.get("ok"):
            error = str(data.get("error") or "Daemon meldet einen Fehler")
    except Exception as exc:  # noqa: BLE001 - UI soll weiterleben
        error = f"{type(exc).__name__}: {exc}"
        with _lock:
            data = dict(_last_probe.get("data") or {})
            if data:
                error += " (letzter Stand)"
        data.setdefault("ok", False)
    with _lock:
        if not error:
            _last_probe.update({"at": time.time(), "data": data, "error": ""})
        elif not _last_probe.get("data"):
            _last_probe.update({"at": time.time(), "data": data, "error": error})
        else:
            _last_probe.update({"error": error})
        return (
            dict(_last_probe.get("data") or {}),
            error,
            float(_last_probe.get("at") or 0),
        )


def proc_cmdline(pid: int) -> list[str]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return []
    return [part.decode(errors="replace") for part in raw.split(b"\0") if part]


def pid_state(pid: int) -> str:
    try:
        raw = Path(f"/proc/{int(pid)}/stat").read_text()
    except (OSError, ValueError):
        return ""
    cut = raw.rfind(")")
    if cut < 0 or cut + 2 >= len(raw):
        return ""
    return raw[cut + 2]


def pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    return pid_state(int(pid)) not in ("", "Z")


def reap_children() -> None:
    while True:
        try:
            pid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def script_aliases(path: Path) -> list[Path]:
    """Paths under which a running process may announce a script.

    Override with ``CAMOUFOX_SCRIPT_ALIASES`` (``os.pathsep`` separated) when a
    script is launched from a copy outside the script roots.
    """
    aliases = [path]
    for extra in os.environ.get("CAMOUFOX_SCRIPT_ALIASES", "").split(os.pathsep):
        extra = extra.strip()
        if extra:
            aliases.append(Path(extra))
    return aliases


def pid_environ(pid: int) -> dict[str, str]:
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return {}
    env: dict[str, str] = {}
    for item in raw.split(b"\0"):
        if b"=" not in item:
            continue
        key, value = item.split(b"=", 1)
        env[key.decode(errors="replace")] = value.decode(errors="replace")
    return env


def detected_session(pid: int | None) -> dict[str, str]:
    """Aus CF_SOCK/CF_PROFILE/CF_SESSION ableiten, wo ein Prozess wirklich laeuft."""
    if not pid:
        return {}
    env = pid_environ(pid)
    sock = env.get("CF_SOCK", "")
    profile = env.get("CF_PROFILE", "")
    context = env.get("CF_SESSION", "")
    name = ""
    if sock:
        marker = "/profiles/"
        if marker in sock and sock.endswith("/session.sock"):
            name = sock.split(marker, 1)[1].split("/", 1)[0]
        elif sock == str(SOCK):
            name = f"ctx:{context}" if context else "main"
    if not name and profile:
        name = profile
    return {
        "session": name,
        "socket": sock,
        "profile": profile,
        "context": context,
        "target": env.get("MONITOR_TARGET", ""),
    }

SCRIPTS_DIR = Path(
    os.environ.get("CAMOUFOX_SCRIPTS_DIR")
    or (Path(__file__).resolve().parent / "scripts")
)
# Optional extra directories with automation scripts (os.pathsep separated).
EXTRA_SCRIPT_ROOTS = tuple(
    Path(part).expanduser().resolve()
    for part in os.environ.get("CAMOUFOX_EXTRA_SCRIPT_ROOTS", "").split(os.pathsep)
    if part.strip()
)
LOG_DIR = BASE / "monitor-logs"
CONTROL_NAME = "control"


def script_roots() -> tuple[Path, ...]:
    return tuple(root for root in (SCRIPTS_DIR.resolve(), *EXTRA_SCRIPT_ROOTS))


def allowed_script(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return any(resolved == root or root in resolved.parents for root in script_roots())


def script_session_flags(path: Path) -> tuple[bool, bool]:
    """(session_aware, uses_browser). Reine HTTP-/Build-Skripte brauchen keine Session."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False, False
    # "camoufox" im Pfad heisst nicht, dass das Skript einen Browser bedient.
    # Nur echte Session-Marker zaehlen (sonst werden reine Token-/REST-Skripte
    # faelschlich als "hardcoded" markiert).
    browser = any(
        marker in text
        for marker in ("session.sock", "CF_SOCK", "CF_SESSION", "CF_PROFILE",
                       "playwright", "camoufox-session.py")
    )
    if not browser:
        return True, False
    return ("CF_SOCK" in text or "CF_SESSION" in text), True


def catalog() -> list[dict]:
    """Discover automation scripts under the monitored script roots.

    Every ``*.py`` file with a ``__main__`` block is listed. Scripts start out
    unbound (``general``); binding one to an account/profile is an explicit API
    call, so the dashboard never guesses which browser a script belongs to.
    """
    items: list[dict] = []
    seen: set[str] = set()
    for root in script_roots():
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            try:
                resolved = str(path.resolve())
            except OSError:
                continue
            if resolved in seen:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "__name__" not in text:
                continue
            seen.add(resolved)
            items.append(
                {
                    "name": path.stem.replace("_", "-"),
                    "path": path,
                    "aliases": [],
                    "session": "",
                    "binding": "general",
                }
            )
    return items


def matching_pids(paths: list[Path]) -> list[int]:
    wanted: set[str] = set()
    for path in paths:
        try:
            wanted.add(str(path.resolve()))
        except OSError:
            continue
    if not wanted:
        return []
    try:
        entries = list(Path("/proc").iterdir())
    except OSError:
        return []
    found: list[int] = []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        for part in proc_cmdline(int(entry.name)):
            try:
                if str(Path(part).resolve()) in wanted:
                    found.append(int(entry.name))
                    break
            except OSError:
                continue
    return found


def matching_pid(paths: list[Path]) -> int | None:
    pids = matching_pids(paths)
    return pids[0] if pids else None


def script_live(path: Path, session: str | None = None) -> int | None:
    pids = matching_pids(script_aliases(path))
    if not pids:
        return None
    if session is None:
        return pids[0]
    wanted = session or "main"
    for pid in pids:
        detected = detected_session(pid)
        actual = detected.get("session") or "main"
        if actual == wanted:
            return pid
    return None


MAIN_SESSION_DIR = BASE / "opt/connect/session"


def session_dir_of(pid: int) -> str:
    """CAMOUFOX_SESSION_DIR eines Prozesses, falls gesetzt."""
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return ""
    for part in raw.split(b"\0"):
        if part.startswith(b"CAMOUFOX_SESSION_DIR="):
            return part.split(b"=", 1)[1].decode("utf-8", "replace")
    return ""


def daemon_process() -> dict:
    """Session-Daemon und Browser getrennt erkennen."""
    now = time.time()
    with _lock:
        if now - float(_process_cache.get("at") or 0) < 4.0:
            return dict(_process_cache.get("data") or {})
    browser: dict = {}
    session: dict = {}
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            argv = proc_cmdline(pid)
            if not argv:
                continue
            joined = " ".join(argv)
            is_session = "camoufox-session.py" in joined
            is_browser = (
                not is_session
                and "-contentproc" not in argv
                and "camoufox" in joined
                and ("/browser/camoufox" in (argv[0] if argv else "") or "-no-remote" in argv)
            )
            if not (is_session or is_browser):
                continue
            profile = ""
            if "-profile" in argv:
                try:
                    profile = argv[argv.index("-profile") + 1]
                except IndexError:
                    profile = ""
            info = {
                "pid": pid,
                "profile": profile,
                "headless": "-headless" in argv,
                "cmdline": joined[:300],
                "rss": 0,
                "uptime_s": 0,
            }
            try:
                stat = Path(f"/proc/{pid}/stat").read_text().split()
                start_ticks = int(stat[21])
                info["rss"] = int(stat[23]) * os.sysconf("SC_PAGE_SIZE")
                btime = 0
                for line in Path("/proc/stat").read_text().splitlines():
                    if line.startswith("btime "):
                        btime = int(line.split()[1])
                        break
                if btime:
                    info["uptime_s"] = max(
                        0,
                        int(time.time() - (btime + start_ticks / os.sysconf("SC_CLK_TCK"))),
                    )
            except (OSError, ValueError, IndexError):
                pass
            target_profile = str(MAIN_SESSION_DIR / "profile")
            if is_browser:
                if not browser or profile == target_profile:
                    browser = info
                    browser["preferred"] = profile == target_profile
            elif is_session:
                own_dir = session_dir_of(pid)
                preferred = os.path.realpath(own_dir) == os.path.realpath(str(MAIN_SESSION_DIR))
                if not session or preferred:
                    session = info
                    session["preferred"] = preferred
            if browser.get("preferred") and session.get("preferred"):
                break
    except OSError:
        pass
    main = browser or session
    found = {
        "pid": session.get("pid") or browser.get("pid"),
        "session_pid": session.get("pid"),
        "browser_pid": browser.get("pid"),
        "profile": browser.get("profile") or session.get("profile") or "",
        "headless": browser.get("headless", session.get("headless")),
        "rss": browser.get("rss") or session.get("rss") or 0,
        "uptime_s": browser.get("uptime_s") or session.get("uptime_s") or 0,
        "cmdline": (main or {}).get("cmdline", ""),
    }
    version = ""
    try:
        for line in (BASE / "browser/application.ini").read_text().splitlines():
            if line.startswith("Version="):
                version = line.split("=", 1)[1].strip()
                break
    except OSError:
        pass
    found["version"] = version
    with _lock:
        _process_cache.update({"at": now, "data": found})
    return dict(found)


def _dir_size(path: Path) -> int:
    key = str(path)
    now = time.time()
    cached = _size_cache.get(key)
    if cached and now - cached[0] < 60:
        return cached[1]
    total = 0
    try:
        for root, _dirs, files in os.walk(path):
            for name in files:
                try:
                    total += os.path.getsize(os.path.join(root, name))
                except OSError:
                    pass
    except OSError:
        pass
    _size_cache[key] = (now, total)
    return total


_cookie_cache: dict[str, tuple[tuple[int, int], float, int | None]] = {}


def _cookie_count(cookies: Path) -> int | None:
    if not cookies.exists():
        return None
    try:
        stat = cookies.stat()
        signature = (stat.st_mtime_ns, stat.st_size)
    except OSError:
        return None
    key = str(cookies)
    cached = _cookie_cache.get(key)
    if cached and cached[0] == signature and time.time() - cached[1] < 300:
        return cached[2]
    value: int | None = None
    for uri in (f"file:{cookies}?mode=ro", f"file:{cookies}?mode=ro&immutable=1"):
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=2)
            try:
                value = int(conn.execute("SELECT COUNT(*) FROM moz_cookies").fetchone()[0])
                break
            finally:
                conn.close()
        except (sqlite3.Error, OSError):
            continue
    _cookie_cache[key] = (signature, time.time(), value)
    return value


def profile_dirs() -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    profiles_root = BASE / "profiles"
    if profiles_root.is_dir():
        for child in sorted(profiles_root.iterdir()):
            candidate = child / "profile"
            if candidate.is_dir():
                found.append((child.name, candidate))
    session_profile = BASE / "opt/connect/session/profile"
    if session_profile.is_dir():
        found.append(("session", session_profile))
    devtools = BASE / "profile/firefox_devtools_mcp_profile"
    if devtools.is_dir():
        found.append(("devtools", devtools))
    seen: set[str] = set()
    unique: list[tuple[str, Path]] = []
    for name, path in found:
        real = str(path.resolve())
        if real in seen:
            continue
        seen.add(real)
        unique.append((name, path))
    return unique


def active_browser_profiles() -> dict[str, bool]:
    """Alle laufenden Camoufox-Browser: Profilpfad -> headless."""
    now = time.time()
    with _lock:
        if now - float(_browser_profiles_cache.get("at") or 0) < 3.0:
            return dict(_browser_profiles_cache.get("data") or {})
    found: dict[str, bool] = {}
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            argv = proc_cmdline(int(entry.name))
            if not argv:
                continue
            joined = " ".join(argv)
            if "-contentproc" in argv or "camoufox-session.py" in joined:
                continue
            if "camoufox" not in joined or "-profile" not in argv:
                continue
            try:
                profile = argv[argv.index("-profile") + 1]
            except IndexError:
                continue
            try:
                key = str(Path(profile).resolve())
            except OSError:
                key = profile
            found[key] = "-headless" in argv
    except OSError:
        pass
    with _lock:
        _browser_profiles_cache.update({"at": now, "data": found})
    return dict(found)


def _read_db_copy(path: Path) -> sqlite3.Connection | None:
    if not path.is_file():
        return None
    tmpdir = tempfile.mkdtemp(prefix="profile-db-")
    copy = Path(tmpdir) / path.name
    try:
        shutil.copy2(path, copy)
        for suffix in ("-wal", "-shm"):
            side = Path(str(path) + suffix)
            if side.is_file():
                shutil.copy2(side, Path(str(copy) + suffix))
        conn = sqlite3.connect(copy, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn
    except (OSError, sqlite3.Error):
        return None


def profile_detail(name: str) -> dict:
    match = next(((label, path) for label, path in profile_dirs() if label == name), None)
    if match is None:
        raise ValueError(f"Profil {name!r} fehlt")
    label, path = match
    active = active_browser_profiles()
    result = {
        "name": label,
        "path": str(path),
        "active": str(path.resolve()) in active,
        "headless": active.get(str(path.resolve())),
        "cookies": [],
        "cookie_total": 0,
    }
    conn = _read_db_copy(path / "cookies.sqlite")
    if conn is not None:
        try:
            rows = conn.execute(
                """
                SELECT LOWER(LTRIM(host, '.')) AS host, COUNT(*) AS n,
                       SUM(CASE WHEN isSecure THEN 1 ELSE 0 END) AS secure,
                       SUM(CASE WHEN expiry = 0 THEN 1 ELSE 0 END) AS session
                FROM moz_cookies
                GROUP BY LOWER(LTRIM(host, '.'))
                ORDER BY n DESC, host
                LIMIT 300
                """
            ).fetchall()
            result["cookies"] = [
                {
                    "host": str(row["host"]).lstrip("."),
                    "count": int(row["n"]),
                    "secure": int(row["secure"] or 0),
                    "session": int(row["session"] or 0),
                }
                for row in rows
            ]
            total = conn.execute("SELECT COUNT(*) FROM moz_cookies").fetchone()[0]
            result["cookie_total"] = int(total)
        except sqlite3.Error:
            pass
        finally:
            conn.close()
    return result


def profiles_snapshot() -> list[dict]:
    now = time.time()
    with _lock:
        if now - float(_profile_cache.get("at") or 0) < 10.0:
            return list(_profile_cache.get("data") or [])
    active = active_browser_profiles()
    rows: list[dict] = []
    for name, path in profile_dirs():
        if name.startswith("-"):
            # artifact of a mistyped CLI call ("camoufox-profile --help start")
            continue
        cookies = path / "cookies.sqlite"
        stamps = []
        for candidate in (cookies, path / "prefs.js", path / "session.log"):
            try:
                stamps.append(candidate.stat().st_mtime)
            except OSError:
                pass
        rows.append(
            {
                "id": name,
                "name": name,
                "path": str(path),
                "active": str(path.resolve()) in active,
                "headless": active.get(str(path.resolve())),
                "cookies": _cookie_count(cookies),
                "size": _dir_size(path),
                "size_human": human_bytes(_dir_size(path)),
                "modified": (
                    datetime.fromtimestamp(max(stamps), timezone.utc)
                    .replace(microsecond=0)
                    .isoformat()
                    if stamps
                    else ""
                ),
            }
        )
    rows.sort(key=lambda item: (not item["active"], item["name"]))
    with _lock:
        _profile_cache.update({"at": now, "data": rows})
    return rows


class Registry:
    def __init__(self, path: str) -> None:
        self.path = path
        self.lock = threading.Lock()
        self._init()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def _init(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS agents (
                  id TEXT PRIMARY KEY,
                  name TEXT NOT NULL,
                  kind TEXT NOT NULL DEFAULT 'agent',
                  pid INTEGER,
                  meta TEXT NOT NULL DEFAULT '{}',
                  token TEXT NOT NULL,
                  created_at TEXT NOT NULL,
                  last_seen TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scripts (
                  id TEXT PRIMARY KEY,
                  agent_id TEXT NOT NULL,
                  name TEXT NOT NULL,
                  pid INTEGER,
                  path TEXT NOT NULL DEFAULT '',
                  status TEXT NOT NULL DEFAULT 'running',
                  created_at TEXT NOT NULL,
                  last_seen TEXT NOT NULL,
                  cwd TEXT NOT NULL DEFAULT '',
                  log_path TEXT NOT NULL DEFAULT '',
                  session TEXT NOT NULL DEFAULT '',
                  binding TEXT NOT NULL DEFAULT 'bound',
                  UNIQUE(agent_id, name, session)
                );
                CREATE TABLE IF NOT EXISTS events (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  at TEXT NOT NULL,
                  kind TEXT NOT NULL,
                  text TEXT NOT NULL,
                  cid TEXT NOT NULL DEFAULT ''
                );
                """
            )
            cols = {row[1] for row in conn.execute("PRAGMA table_info(scripts)")}
            if "cwd" not in cols:
                conn.execute("ALTER TABLE scripts ADD COLUMN cwd TEXT NOT NULL DEFAULT ''")
            if "log_path" not in cols:
                conn.execute("ALTER TABLE scripts ADD COLUMN log_path TEXT NOT NULL DEFAULT ''")
            if "session" not in cols:
                conn.execute("ALTER TABLE scripts ADD COLUMN session TEXT NOT NULL DEFAULT ''")
            if "binding" not in cols:
                conn.execute("ALTER TABLE scripts ADD COLUMN binding TEXT NOT NULL DEFAULT 'bound'")
            try:
                conn.execute("ALTER TABLE scripts ADD COLUMN account TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE scripts ADD COLUMN description TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
            sql_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='scripts'"
            ).fetchone()
            if sql_row is not None and "UNIQUE(agent_id, name, session)" not in (sql_row[0] or ""):
                conn.executescript(
                    """
                    CREATE TABLE scripts_new (
                      id TEXT PRIMARY KEY,
                      agent_id TEXT NOT NULL,
                      name TEXT NOT NULL,
                      pid INTEGER,
                      path TEXT NOT NULL DEFAULT '',
                      status TEXT NOT NULL DEFAULT 'running',
                      created_at TEXT NOT NULL,
                      last_seen TEXT NOT NULL,
                      cwd TEXT NOT NULL DEFAULT '',
                      log_path TEXT NOT NULL DEFAULT '',
                      session TEXT NOT NULL DEFAULT '',
                      UNIQUE(agent_id, name, session)
                    );
                    INSERT OR IGNORE INTO scripts_new
                      (id, agent_id, name, pid, path, status, created_at, last_seen,
                       cwd, log_path, session)
                    SELECT id, agent_id, name, pid, path, status, created_at, last_seen,
                           cwd, log_path, session FROM scripts;
                    DROP TABLE scripts;
                    ALTER TABLE scripts_new RENAME TO scripts;
                    """
                )
            conn.execute(
                """
                DELETE FROM scripts
                WHERE session = ''
                  AND EXISTS (
                    SELECT 1 FROM scripts AS s2
                    WHERE s2.agent_id = scripts.agent_id
                      AND s2.name = scripts.name
                      AND s2.session = 'main'
                  )
                """
            )
            conn.execute("UPDATE scripts SET session = 'main' WHERE session = ''")
            agent_cols = {row[1] for row in conn.execute("PRAGMA table_info(agents)")}
            event_cols = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
            if event_cols and "cid" not in event_cols:
                conn.execute("ALTER TABLE events ADD COLUMN cid TEXT NOT NULL DEFAULT ''")
            if "task" not in agent_cols:
                conn.execute("ALTER TABLE agents ADD COLUMN task TEXT NOT NULL DEFAULT ''")

    def event(self, kind: str, text: str, cid: str = "") -> None:
        # Event text comes from agents, URLs and page titles; never write raw
        # control sequences to the dashboard/DB history.
        text = strip_control_sequences(text)
        cid = strip_control_sequences(cid)
        with self.lock, self._conn() as conn:
            conn.execute(
                "INSERT INTO events (at, kind, text, cid) VALUES (?, ?, ?, ?)",
                (utc_now(), kind, text[:500], cid[:12]),
            )
            conn.execute(
                "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?)",
                (MAX_EVENTS,),
            )

    def register(self, name: str, kind: str, pid: int | None, meta: dict, task: str = "") -> dict:
        agent_id = secrets.token_hex(8)
        token = secrets.token_hex(24)
        now = utc_now()
        with self.lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO agents (id, name, kind, pid, meta, token, created_at, last_seen, task)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (agent_id, name, kind, pid, json.dumps(meta)[:2000], token, now, now, task[:240]),
            )
        detail = f": {task[:80]}" if task else ""
        self.event("agent", f"{name} eingetragen ({kind}){detail}")
        return {"id": agent_id, "token": token}

    def agent(self, agent_id: str) -> sqlite3.Row | None:
        with self._conn() as conn:
            return conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()

    def check(self, agent_id: str, token: str) -> sqlite3.Row | None:
        row = self.agent(agent_id)
        if row is None:
            return None
        if not hmac.compare_digest(str(row["token"]), str(token or "")):
            return None
        return row

    def heartbeat(self, agent_id: str, status: str = "") -> None:
        with self.lock, self._conn() as conn:
            conn.execute(
                "UPDATE agents SET last_seen = ? WHERE id = ?", (utc_now(), agent_id)
            )
        if status:
            self.event("heartbeat", f"{agent_id}: {status}")

    def update_agent(self, agent_id: str, name: str | None = None, task: str | None = None) -> None:
        sets = ["last_seen = ?"]
        vals: list[object] = [utc_now()]
        if name:
            sets.append("name = ?")
            vals.append(name[:80])
        if task is not None:
            sets.append("task = ?")
            vals.append(task[:240])
        vals.append(agent_id)
        with self.lock, self._conn() as conn:
            conn.execute(f"UPDATE agents SET {', '.join(sets)} WHERE id = ?", vals)

    def deregister(self, agent_id: str) -> None:
        row = self.agent(agent_id)
        with self.lock, self._conn() as conn:
            conn.execute("DELETE FROM scripts WHERE agent_id = ?", (agent_id,))
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
        if row is not None:
            self.event("agent", f"{row['name']} ausgetragen")

    def ensure_agent(self, name: str, kind: str, pid: int | None, meta: dict, task: str = "") -> dict:
        with self.lock, self._conn() as conn:
            row = conn.execute(
                "SELECT id, token FROM agents WHERE name = ? ORDER BY created_at LIMIT 1",
                (name,),
            ).fetchone()
            if row is not None:
                conn.execute(
                    """
                    UPDATE agents
                    SET last_seen = ?, kind = ?, pid = ?, meta = ?, task = ?
                    WHERE id = ?
                    """,
                    (utc_now(), kind, pid, json.dumps(meta)[:2000], task[:240], row["id"]),
                )
                return {"id": str(row["id"]), "token": str(row["token"])}
        return self.register(name, kind, pid, meta, task)

    def add_script(
        self,
        agent_id: str,
        name: str,
        pid: int | None,
        path: str,
        status: str,
        cwd: str = "",
        log_path: str = "",
        session: str = "",
        binding: str = "",
        account: str = "",
        description: str = "",
    ) -> dict:
        session = (session or "main")[:80]
        description = (description or script_description(Path(path)))[:240]
        binding = binding or ("general" if session in ("", "*", "general") else "bound")
        now = utc_now()
        with self.lock, self._conn() as conn:
            existing = conn.execute(
                "SELECT id FROM scripts WHERE agent_id = ? AND name = ? AND session = ?",
                (agent_id, name, session),
            ).fetchone()
            script_id = str(existing["id"]) if existing else secrets.token_hex(8)
            conn.execute(
                """
                INSERT INTO scripts (
                  id, agent_id, name, pid, path, status, created_at, last_seen,
                  cwd, log_path, session, binding, account, description
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                  pid = excluded.pid,
                  path = excluded.path,
                  status = excluded.status,
                  last_seen = excluded.last_seen,
                  cwd = CASE WHEN excluded.cwd = '' THEN scripts.cwd ELSE excluded.cwd END,
                  log_path = CASE
                    WHEN excluded.log_path = '' THEN scripts.log_path ELSE excluded.log_path
                  END,
                  session = CASE
                    WHEN excluded.session = '' THEN scripts.session ELSE excluded.session
                  END,
                  description = CASE
                    WHEN excluded.description = '' THEN scripts.description
                    ELSE excluded.description
                  END,
                  binding = CASE
                    WHEN excluded.binding = '' THEN scripts.binding ELSE excluded.binding
                  END,
                  account = CASE
                    WHEN excluded.account = '' THEN scripts.account ELSE excluded.account
                  END
                """,
                (
                    script_id, agent_id, name, pid, path[:500], status, now, now,
                    cwd[:500], log_path[:500], session[:80], binding[:20],
                    account[:120], description,
                ),
            )
        self.event("script", f"{name} registriert")
        return {"id": script_id}

    def script(self, script_id: str) -> sqlite3.Row | None:
        with self._conn() as conn:
            return conn.execute("SELECT * FROM scripts WHERE id = ?", (script_id,)).fetchone()

    def bind_script(self, script_id: str, session: str,
                    account: str = "") -> tuple[bool, str]:
        session = (session or "main")[:80]
        row = self.script(script_id)
        if row is None:
            return False, "Skript fehlt"
        account = (account or "")[:120]
        with self.lock, self._conn() as conn:
            try:
                conn.execute(
                    "UPDATE scripts SET session = ?, binding = 'bound', "
                    "account = ?, last_seen = ? WHERE id = ?",
                    (session, account, utc_now(), script_id),
                )
            except sqlite3.IntegrityError:
                return False, f"An {session} ist bereits ein Skript mit diesem Namen gebunden"
        target = f"Konto {account}" if account else session
        self.event("script", f"{row['name']} an {target} gebunden")
        return True, session

    def unbind_script(self, script_id: str) -> tuple[bool, str]:
        row = self.script(script_id)
        if row is None:
            return False, "Skript fehlt"
        with self.lock, self._conn() as conn:
            conn.execute(
                "UPDATE scripts SET binding = 'general', session = 'main', "
                "account = '', last_seen = ? WHERE id = ?",
                (utc_now(), script_id),
            )
        self.event("script", f"{row['name']} ist jetzt general")
        return True, "general"

    def touch_script(self, script_id: str, status: str | None = None) -> None:
        with self.lock, self._conn() as conn:
            if status:
                conn.execute(
                    "UPDATE scripts SET last_seen = ?, status = ? WHERE id = ?",
                    (utc_now(), status, script_id),
                )
            else:
                conn.execute(
                    "UPDATE scripts SET last_seen = ? WHERE id = ?",
                    (utc_now(), script_id),
                )

    def drop_script(self, script_id: str) -> None:
        with self.lock, self._conn() as conn:
            conn.execute("DELETE FROM scripts WHERE id = ?", (script_id,))

    def agents(self) -> list[sqlite3.Row]:
        with self._conn() as conn:
            return conn.execute("SELECT * FROM agents ORDER BY created_at DESC").fetchall()

    def scripts(self) -> list[sqlite3.Row]:
        with self._conn() as conn:
            return conn.execute(
                """
                SELECT scripts.*, agents.name AS agent_name
                FROM scripts LEFT JOIN agents ON agents.id = scripts.agent_id
                ORDER BY scripts.created_at DESC
                """
            ).fetchall()

    def events(self, limit: int = 80) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT at, kind, text, cid FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]


def seed_control(registry: Registry) -> str:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    agent = registry.ensure_agent(
        CONTROL_NAME, "control", os.getpid(), {"role": "skripte"},
        task="Skripte starten und stoppen",
    )
    agent_id = str(agent["id"])
    for item in catalog():
        path = item["path"]
        if not path.is_file():
            continue
        pid = matching_pid([path, *item["aliases"]])
        registry.add_script(
            agent_id,
            item["name"],
            pid,
            str(path.resolve()),
            "running" if pid else "stopped",
            cwd=str(path.parent),
            log_path=str(LOG_DIR / f"{item['name']}.log"),
            session=str(item.get("session") or "main"),
            binding=str(item.get("binding") or "general"),
            account=str(item.get("account") or ""),
            description=str(item.get("description") or ""),
        )
    return agent_id


def target_env(target: str) -> dict:
    if not target or target == "main":
        return {"CF_SOCK": str(SOCK), "MONITOR_TARGET": "main"}
    if target.startswith("ctx:"):
        return {
            "CF_SOCK": str(SOCK),
            "CF_SESSION": target.split(":", 1)[1],
            "MONITOR_TARGET": target,
        }
    socket_file = BASE / "profiles" / target / "session.sock"
    if not socket_file.exists():
        raise ValueError(f"Profil-Session {target!r} läuft nicht")
    profile = BASE / "profiles" / target
    return {
        "CF_SOCK": str(socket_file),
        "CF_PROFILE": target,
        "CAMOUFOX_SESSION_DIR": str(profile),
        "MONITOR_TARGET": target,
    }


def account_target(account: str) -> str:
    """Session-Ziel eines Guard-Kontos: main, ctx:<id> oder Profilname."""
    for item in guard_accounts():
        if item.get("account") == account:
            if item.get("mode") == "context":
                return f"ctx:{item.get('context')}"
            profile = str(item.get("profile") or "")
            return "main" if profile == "session" else profile
    raise ValueError(f"Konto {account!r} ist im Guard nicht registriert")



USER_WRITE_MARKERS = (
    '"POST"', "'POST'", '"PATCH"', "'PATCH'", '"PUT"', "'PUT'",
    '"DELETE"', "'DELETE'", "requests.post", "requests.put",
    "requests.patch", "requests.delete",
)
# Empty by default: which API hosts count as "write at your own risk" is a
# policy decision, not something the monitor should guess. Set
# CAMOUFOX_USER_API_HOSTS (comma separated) to enable the gate, e.g.
# "api.example.com,/api/v2".
USER_API_HOSTS = tuple(
    part.strip()
    for part in os.environ.get("CAMOUFOX_USER_API_HOSTS", "").split(",")
    if part.strip()
)

# Markers that identify a script as using an official bot token. Empty by
# default; CAMOUFOX_BOT_TOKEN_MARKERS (comma separated) enables the exemption.
BOT_TOKEN_MARKERS = tuple(
    part.strip()
    for part in os.environ.get("CAMOUFOX_BOT_TOKEN_MARKERS", "").split(",")
    if part.strip()
)


def user_write_risk(path: Path, hosts: tuple[str, ...] | None = None) -> str:
    """Return a reason if a user-account script performs API write calls.

    A user token plus any POST/PATCH/PUT/DELETE against a configured API host
    is account suicide: it is the classic spam-ban pattern. Official bot
    accounts are exempt. Without ``CAMOUFOX_USER_API_HOSTS`` the gate is off.
    """
    markers = USER_API_HOSTS if hosts is None else hosts
    if not markers:
        return ""
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")[:600000]
    except OSError:
        return ""
    if not any(marker in source for marker in markers):
        return ""
    hits = sorted({m.strip("'\"") for m in USER_WRITE_MARKERS if m in source})
    if not hits:
        return ""
    return ("User-Konto mit API-Schreibzugriff: " + ", ".join(hits)
            + " -- Skripte fuer User-Konten duerfen nur lesen (GET)")


def script_uses_bot_token(path: Path, markers: tuple[str, ...] | None = None) -> bool:
    """True, wenn das Skript einen offiziellen Bot-Token nutzt (kein User-Token)."""
    wanted = BOT_TOKEN_MARKERS if markers is None else markers
    if not wanted:
        return False
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")[:600000]
    except OSError:
        return False
    return any(marker in source for marker in wanted)


def script_description(path: Path) -> str:
    """Kurztext aus dem Modul-Docstring (fuer die Skriptliste im Monitor)."""
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""
    doc = ""
    try:
        doc = ast.get_docstring(ast.parse(source)) or ""
    except SyntaxError:
        doc = ""
    if not doc:
        for line in source.splitlines():
            if line.startswith("#"):
                doc = line.lstrip("# ")
                break
    return " ".join(doc.split())[:240]


def start_registered(registry: Registry, script_id: str, target: str = "",
                     body_cid: str = "") -> dict:
    row = registry.script(script_id)
    if row is None:
        return {"ok": False, "status": 404, "error": "Skript fehlt"}
    path = Path(str(row["path"] or ""))
    if not allowed_script(path) or not path.is_file():
        return {"ok": False, "status": 403, "error": "Start nicht erlaubt"}
    bound = str(row["session"] or "main")
    binding = str(row["binding"] or "bound") if "binding" in row.keys() else "bound"
    account = str(row["account"] or "") if "account" in row.keys() else ""
    if account:
        try:
            bound = account_target(account)
        except ValueError as exc:
            return {"ok": False, "status": 409, "error": str(exc)}
        meta = next((a for a in guard_accounts() if a["account"] == account), {})
        # The guard state applies to every account, bot included: a blocked
        # account must not start a script just because it is a bot.
        if str(meta.get("state") or "ready") != "ready":
            return {
                "ok": False,
                "status": 409,
                "error": f"Konto {account} ist im Guard auf "
                         f"{meta.get('state')}; Skript bleibt gesperrt",
            }
        bot_path = script_uses_bot_token(path)
        if meta.get("kind") != "bot" and not bot_path:
            risk = user_write_risk(path)
            if risk:
                return {"ok": False, "status": 409, "error": risk}
    target = target or bound
    if binding == "bound" and target != bound:
        return {
            "ok": False,
            "status": 409,
            "error": f"Skript ist an {bound} gebunden; erst umbinden",
        }
    session_key = target
    try:
        extra_env = target_env(target)
        if body_cid: extra_env["CAMOUFOX_CID"] = body_cid
    except ValueError as exc:
        return {"ok": False, "status": 409, "error": str(exc)}
    live = script_live(path, target)
    keys = set(row.keys())
    cwd = str(row["cwd"]) if "cwd" in keys and row["cwd"] else str(path.parent)
    log_path = str(row["log_path"]) if "log_path" in keys and row["log_path"] else str(LOG_DIR / f"{row['name']}.log")
    if live:
        registry.add_script(
            str(row["agent_id"]), str(row["name"]), live, str(path), "running",
            cwd=cwd, log_path=log_path, session=session_key, binding=binding,
        )
        return {"ok": True, "pid": live, "already": True, "session": target}
    Path(log_path).parent.mkdir(parents=True, exist_ok=True)
    log_fh = open(log_path, "ab", buffering=0)
    try:
        env = os.environ.copy()
        env.update(extra_env)
        if account:
            env["SESSION_GUARD_ACCOUNT"] = account
            env["CF_ACCOUNT"] = account
        proc = subprocess.Popen(
            [sys.executable, "-u", str(path)],
            cwd=cwd,
            env=env,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        return {"ok": False, "status": 409, "error": f"Start fehlgeschlagen: {exc}"}
    finally:
        log_fh.close()
    registry.add_script(
        str(row["agent_id"]), str(row["name"]), proc.pid, str(path), "running",
        cwd=cwd, log_path=log_path, session=session_key, binding=binding,
    )
    registry.event("script", f"{row['name']} gestartet in {target} (PID {proc.pid})")
    return {"ok": True, "pid": proc.pid, "session": target}

def set_daemon_mode(daemon_id: str, headed: bool, restore: bool = True) -> dict:
    """Profil-Daemon im anderen Modus neu starten; offene URLs optional wieder öffnen."""
    if daemon_id == "main":
        return {"ok": False, "status": 409, "error": "Haupt-Daemon wird von systemd verwaltet"}
    profile = BASE / "profiles" / daemon_id
    if not (profile / "profile").is_dir():
        return {"ok": False, "status": 404, "error": f"Profil {daemon_id!r} fehlt"}
    socket_file = profile / "session.sock"
    urls: list[str] = []
    if socket_file.exists():
        try:
            probe = daemon_call_at(socket_file, {"cmd": "probe"}, timeout=2)
            urls = [
                str(page.get("url") or "")
                for page in probe.get("pages") or []
                if isinstance(page, dict)
                and str(page.get("url") or "").startswith(("http://", "https://"))
            ]
        except Exception:
            pass
    env = os.environ.copy()
    env["CAMOUFOX_HEADLESS"] = "0" if headed else "1"
    stop = subprocess.run([PROFILE_CLI, daemon_id, "stop"], capture_output=True, text=True, timeout=60)
    if stop.returncode != 0:
        return {"ok": False, "status": 409, "error": (stop.stderr or stop.stdout).strip()[:300]}
    deadline = time.time() + 20
    while socket_file.exists() and time.time() < deadline:
        time.sleep(0.2)
    start = subprocess.run(
        [PROFILE_CLI, daemon_id, "start"],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    if start.returncode != 0 or not socket_file.exists():
        return {
            "ok": False,
            "status": 502,
            "error": (start.stderr or start.stdout).strip()[:400] or "Start fehlgeschlagen",
        }
    ready = False
    for _ in range(60):
        try:
            probe = daemon_call_at(socket_file, {"cmd": "probe"}, timeout=2)
            if probe.get("ready"):
                ready = True
                break
        except Exception:
            pass
        time.sleep(0.5)
    restored = 0
    if ready and restore:
        for url in urls:
            try:
                result = daemon_call_at(
                    socket_file,
                    {"cmd": "open", "url": url, "wait": "domcontentloaded"},
                    timeout=50,
                )
                if result.get("ok"):
                    restored += 1
            except Exception:
                pass
    return {
        "ok": ready,
        "status": 200 if ready else 502,
        "mode": "headed" if headed else "headless",
        "restored": restored,
        "error": "" if ready else "Daemon nicht bereit",
    }


def daemon_socket(daemon_id: str) -> Path:
    for source in daemon_sources():
        if source["id"] == daemon_id:
            return Path(source["socket"])
    raise ValueError(f"unbekannte Session {daemon_id!r}")


GUARD_DB = Path(
    os.environ.get("CAMOUFOX_GUARD_DB", str(BASE / "session-guard.db"))
)


def guard_accounts() -> list[dict]:
    """Account <-> profile mapping and active leases, read from the session guard.

    The monitor lists profiles; only the guard knows which account owns a
    profile and whether another agent holds a lease on it. Without this an
    operator cannot tell the main session from a secondary profile and restarts
    the wrong browser.
    """
    if not GUARD_DB.is_file():
        return []
    try:
        conn = sqlite3.connect(f"file:{GUARD_DB}?mode=ro", uri=True, timeout=3.0)
        conn.row_factory = sqlite3.Row
        rows = [
            dict(row)
            for row in conn.execute(
                "SELECT account, profile, context, label, kind, state, "
                "auth_failures, note, updated_at FROM guard_account ORDER BY account"
            )
        ]
        leases = {
            row["account"]: dict(row)
            for row in conn.execute(
                "SELECT account, owner, purpose, created_at, expires_at "
                "FROM guard_lease WHERE active = 1"
            )
        }
        conn.close()
    except sqlite3.Error:
        return []
    for row in rows:
        row["mode"] = "context" if row.get("context") else "profile"
        lease = leases.get(row["account"])
        row["lease"] = (
            {
                "owner": lease["owner"],
                "purpose": lease["purpose"],
                "created_at": lease["created_at"],
                "expires_at": lease["expires_at"],
            }
            if lease
            else None
        )
    return rows


LOGIN_PATH_PARTS = frozenset({"login", "signin", "sign-in", "register", "auth"})
CHALLENGE_MARKERS = (
    "just a moment", "attention required", "checking your browser",
    "verify you are human", "captcha", "access denied",
    "cf-challenge", "challenge-platform", "ddos protection",
)


def _tab_health(url: str, title: str, phase: str | None = None) -> str:
    """Cheap visual state of a tab, preferring the daemon phase.

    ``blank``, ``loading``, ``login_wall``, ``challenge`` (a bot check),
    ``blocked``, ``rate_limited``, ``error``, or ``ok``.  Without a phase this
    falls back to URL/title only.  No JavaScript and no network call: this runs
    for every tab on every ``/api/state`` poll.
    """
    u = (url or "").strip()
    t = (title or "").strip().lower()
    if phase:
        return {
            "navigating": "loading",
            "unknown": "loading",
            "managed_challenge": "challenge",
            "interactive_challenge": "challenge",
            "blocked": "blocked",
            "rate_limited": "rate_limited",
            "login_wall": "login_wall",
            "ready": "ok",
            "nav_error": "error",
        }.get(str(phase), "ok")
    if not u or u in ("about:blank", "about:newtab", "about:home"):
        return "blank"
    if not t or t in ("loading", "lädt", "wird geladen", "bitte warten"):
        return "loading"
    if any(marker in t for marker in CHALLENGE_MARKERS):
        return "challenge"
    path = urlparse(u).path.lower() if "://" in u else u.lower()
    # Whole path segments only: /login is a wall, /login-help is a help page.
    if any(part in LOGIN_PATH_PARTS for part in path.split("/") if part):
        return "login_wall"
    if any(marker in u.lower() for marker in CHALLENGE_MARKERS):
        return "challenge"
    return "ok"


def _alerts(daemons: list[dict]) -> list[dict]:
    """Invarianten statt Log-Flut: nur Dinge, die nicht sein duerfen."""
    alerts: list[dict] = []
    for daemon in daemons:
        if daemon.get("ok") and isinstance(daemon.get("cmd_age_ms"), (int, float)):
            if daemon["cmd_age_ms"] > 5000 and daemon.get("current_cmd"):
                alerts.append({"level": "warn", "kind": "daemon_busy",
                               "text": f"{daemon['id']}: {daemon['current_cmd']} laeuft seit {int(daemon['cmd_age_ms'] / 1000)} s"})
    return alerts


def state(registry: Registry, force: bool = False) -> dict:
    probe, error, probe_at = daemon_snapshot(force=force)
    daemons = daemons_snapshot(force=force)
    tabs = []
    for daemon in daemons:
        # `active` is a per-context page id. The daemon-level one is only the
        # last context that was touched, so it must not mark a tab in another
        # context as active.
        active_by_context = {
            str(ctx.get("id")): ctx.get("active")
            for ctx in daemon.get("contexts") or []
            if isinstance(ctx, dict) and ctx.get("id") is not None
        }
        for page in daemon.get("pages") or []:
            if not isinstance(page, dict):
                continue
            context = str(page.get("context") or "default")
            active_id = active_by_context.get(context)
            if active_id is None:
                active_id = daemon.get("active")
            tabs.append(
                {
                    "id": int(page.get("id") or 0),
                    "title": str(page.get("title") or "ohne Titel"),
                    "url": str(page.get("url") or ""),
                    "active": int(page.get("id") or 0) == int(active_id or 0),
                    "daemon": daemon["id"],
                    "daemon_name": daemon["name"],
                    "kind": daemon["kind"],
                    "context": context,
                    "phase": page.get("phase"),
                }
            )
    challenges = [
        {"daemon": daemon["id"], "name": daemon["name"], **daemon["challenge"]}
        for daemon in daemons
        if isinstance(daemon.get("challenge"), dict)
        and daemon["challenge"].get("markers")
    ]
    proc = daemon_process()
    agent_rows = registry.agents()
    script_rows = registry.scripts()
    agents: list[dict] = []
    online_ids: set[str] = set()
    for row in agent_rows:
        age = age_seconds(row["last_seen"])
        online = age is not None and age <= AGENT_TIMEOUT
        if online:
            online_ids.add(str(row["id"]))
        try:
            meta = json.loads(row["meta"] or "{}")
        except ValueError:
            meta = {}
        agents.append(
            {
                "id": row["id"],
                "name": row["name"],
                "task": str(row["task"] or ""),
                "kind": row["kind"],
                "pid": row["pid"],
                "pid_alive": pid_alive(row["pid"]),
                "meta": meta if isinstance(meta, dict) else {},
                "created_at": row["created_at"],
                "last_seen": row["last_seen"],
                "age_s": round(age or 0, 1),
                "online": online,
                # Verwaist: laenger als eine Stunde offline, oder Prozess weg.
                "stale": (not online) and (age is None or age > 3600),
                "orphan": bool(online and row["pid"] and not pid_alive(row["pid"])),
            }
        )
    reap_children()
    scripts: list[dict] = []
    for row in script_rows:
        path = Path(str(row["path"] or ""))
        session_aware, uses_browser = script_session_flags(path)
        row_session = str(row["session"] or "") if "session" in row.keys() else ""
        live = None
        row_pid = int(row["pid"] or 0) if str(row["pid"] or "").strip().isdigit() else 0
        if row_pid and pid_alive(row_pid):
            argv = proc_cmdline(row_pid)
            joined = " ".join(argv)
            if str(path) in joined or (path.name and path.name in joined):
                live = row_pid
        if live is None:
            live = script_live(path, row_session or "main")
        alive = live is not None
        detected = detected_session(live) if alive else {}
        status = str(row["status"] or "")
        if not alive and status == "running":
            status = "exited"
        scripts.append(
            {
                "id": row["id"],
                "agent_id": row["agent_id"],
                "agent_name": row["agent_name"] or "unbekannt",
                "name": row["name"],
                "pid": live if alive else None,
                "path": row["path"],
                "description": str(row["description"]) if "description" in row.keys() else "",
                "status": status,
                "alive": alive,
                "startable": bool(row["path"]) and allowed_script(Path(str(row["path"]))),
                "log_path": str(row["log_path"]) if "log_path" in row.keys() else "",
                "session": str(row["session"]) if "session" in row.keys() else "",
                "detected_session": detected.get("session", ""),
                "session_aware": session_aware,
                "uses_browser": uses_browser,
                "binding": str(row["binding"]) if "binding" in row.keys() else "bound",
                "account": str(row["account"]) if "account" in row.keys() else "",
                "detected_socket": detected.get("socket", ""),
                "detected_profile": detected.get("profile", ""),
                "detected_context": detected.get("context", ""),
                "created_at": row["created_at"],
                "last_seen": row["last_seen"],
                "agent_online": str(row["agent_id"]) in online_ids,
            }
        )
    profiles = profiles_snapshot()
    # Guard state only: account -> profile/context, kind, state and lease.
    # No login status, no token file, no browser judgment.
    accounts = guard_accounts()
    for item in accounts:
        item["tabs"] = sum(
            1 for tab in tabs
            if (item.get("mode") == "context"
                and tab.get("context") == item.get("context"))
            or (item.get("mode") != "context"
                and tab.get("daemon") == ("main" if item.get("profile") == "session"
                                          else item.get("profile")))
        )
    by_profile_all: dict[str, list[dict]] = {}
    for item in accounts:
        by_profile_all.setdefault(str(item.get("profile")), []).append(item)

    def daemon_account(profile: str) -> dict | None:
        items = by_profile_all.get(profile) or []
        if not items:
            return None
        if len(items) == 1:
            return items[0]
        # Ein Browser-Profil kann mehrere Site-Logins halten. Nicht willkuerlich
        # das letzte zeigen, sondern alle.
        return {
            "account": " + ".join(str(i["account"]) for i in items),
            "label": " + ".join(str(i.get("label") or i["account"]) for i in items),
            "kind": "mixed",
            "state": "ready",
            "mode": "profile",
            "profile": profile,
            "context": "",
        }

    by_profile = {profile: daemon_account(profile) for profile in by_profile_all}
    # daemons/tabs come from a cache; copy before annotating so the cache stays clean
    daemons = [dict(item) for item in daemons]
    for daemon in daemons:
        hb = daemon.get("heartbeat_age_ms")
        if isinstance(hb, (int, float)) and not isinstance(hb, bool):
            hist = HB_HISTORY.setdefault(str(daemon.get("id")), [])
            hist.append([round(time.time(), 1), int(hb)])
            del hist[:-HB_MAX]
        hist = HB_HISTORY.get(str(daemon.get("id")), [])
        values = [value for _, value in hist]
        daemon["hb_history"] = hist[-60:]
        daemon["hb_stats"] = {
            "last": values[-1] if values else None,
            "min": min(values) if values else None,
            "max": max(values) if values else None,
            "avg": round(sum(values) / len(values), 1) if values else None,
        }
    by_context = {item["context"]: item for item in accounts if item.get("context")}
    for daemon in daemons:
        profile_id = "session" if daemon.get("kind") == "main" else daemon.get("id")
        daemon["account"] = by_profile.get(profile_id)
        daemon["contexts"] = [
            {
                **ctx,
                # the default context carries the account of the daemon's own profile
                "account": by_context.get(str(ctx.get("id"))) or daemon.get("account"),
            }
            for ctx in (daemon.get("contexts") or [])
        ]
        if daemon.get("kind") == "main":
            # Contexts are restored lazily. Indexed but not yet restored ones
            # must still be visible, otherwise an account looks lost after a
            # restart.
            known = {str(ctx.get("id")) for ctx in daemon["contexts"]}
            index_path = BASE / "opt/connect/session/contexts/index.json"
            try:
                index = json.loads(index_path.read_text())
            except (OSError, ValueError):
                index = {}
            for cid, meta in index.items():
                if cid in known:
                    continue
                daemon["contexts"].append({
                    "id": cid,
                    "name": (meta or {}).get("name") or cid,
                    "pages": 0,
                    "sleeping": True,
                    "account": by_context.get(cid),
                })
    for tab in tabs:
        tab["account"] = by_context.get(str(tab.get("context") or "")) or by_profile.get(
            "session" if tab.get("kind") == "main" else tab.get("daemon")
        )
        tab["health"] = _tab_health(
            str(tab.get("url") or ""),
            str(tab.get("title") or ""),
            str(tab.get("phase")) if tab.get("phase") else None,
        )
    heartbeat = probe.get("heartbeat_age_ms")
    return {
        "now": utc_now(),
        "daemon": {
            "ok": bool(probe.get("ok")) and not error,
            "ready": bool(probe.get("ready")),
            "error": error,
            "socket": SOCK,
            "heartbeat_age_ms": heartbeat,
            "probe_age_s": round(max(0.0, time.time() - probe_at), 1) if probe_at else None,
            "active": probe.get("active"),
            "bidi": probe.get("bidi") or "",
            "headless": probe.get("headless"),
            "features": probe.get("features") or [],
            "challenge": probe.get("challenge"),
            "burned": probe.get("burned") or [],
            "current_cmd": probe.get("current_cmd"),
            "cmd_age_ms": probe.get("cmd_age_ms"),
            "pid": proc.get("pid"),
            "session_pid": proc.get("session_pid"),
            "browser_pid": proc.get("browser_pid"),
            "profile": proc.get("profile"),
            "version": proc.get("version"),
            "uptime_s": proc.get("uptime_s"),
            "rss": proc.get("rss"),
            "rss_human": human_bytes(proc.get("rss")),
            "cmdline": proc.get("cmdline"),
        },
        "tabs": tabs,
        "daemons": daemons,
        "accounts": accounts,
        "challenges": challenges,
        "agents": agents,
        "scripts": scripts,
        "profiles": profiles,
        "events": registry.events(),
        "alerts": _alerts(daemons),
        "counts": {
            "tabs": len(tabs),
            "daemons": sum(1 for daemon in daemons if daemon.get("ok")),
            "agents_online": len(online_ids),
            "agents_total": len(agents),
            "scripts_running": sum(1 for item in scripts if item["alive"]),
            "scripts_total": len(scripts),
            "profiles": len(profiles),
            "accounts": len(accounts),
        },
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "CamoufoxMonitor/1.0"
    registry: Registry
    bind_host = "127.0.0.1"
    port = 8788
    allowed_hosts: frozenset[str] | None = None
    allow_remote: bool | None = None
    allowed_peers: tuple[ipaddress._BaseNetwork, ...] | None = None
    proxy_origins: bool | None = None

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        if os.environ.get("MONITOR_QUIET") == "1":
            return
        print(f"{self.address_string()} {fmt % args}", flush=True)

    # -- helpers ---------------------------------------------------------
    def _policy_hosts(self) -> frozenset[str]:
        allowed = type(self).allowed_hosts
        if allowed is None:
            allowed = resolve_allowed_hosts(
                type(self).bind_host, os.environ.get(ALLOWED_HOSTS_ENV)
            )
        return allowed

    def _client_ip(self) -> str:
        try:
            return str(self.client_address[0])
        except (AttributeError, IndexError, TypeError):
            return ""

    def _allow_remote(self) -> bool:
        value = type(self).allow_remote
        return env_flag(REMOTE_ENV) if value is None else bool(value)

    def _policy_peers(self) -> tuple[ipaddress._BaseNetwork, ...]:
        peers = type(self).allowed_peers
        if peers is not None:
            return peers
        return resolve_allowed_peers(
            os.environ.get(ALLOWED_HOSTS_ENV), os.environ.get(PEERS_ENV)
        )

    def _proxy_origins(self) -> bool:
        value = type(self).proxy_origins
        return env_flag(PROXY_ENV) if value is None else bool(value)

    def _listening_port(self) -> int:
        try:
            return int(self.server.server_address[1])
        except (AttributeError, IndexError, TypeError, ValueError):
            return int(type(self).port)

    def _guard(self, mutating: bool) -> bool:
        """Peer gate and Host gate for every request, Origin for mutations."""
        if not peer_is_allowed(
            self._client_ip(), self._allow_remote(), self._policy_peers()
        ):
            self._json(403, {"ok": False, "error": "Peer nicht erlaubt"})
            return False
        hosts = self._policy_hosts()
        if not host_is_allowed(self.headers.get("Host") or "", hosts):
            self._json(403, {"ok": False, "error": "Host nicht erlaubt"})
            return False
        if not mutating:
            return True
        if not fetch_site_is_allowed(self.headers.get("Sec-Fetch-Site")):
            self._json(403, {"ok": False, "error": "Cross-Site-Request abgelehnt"})
            return False
        origin = self.headers.get("Origin")
        if origin and not origin_is_allowed(
            origin,
            hosts,
            self._listening_port(),
            allow_proxy_ports=self._proxy_origins() or self._allow_remote(),
        ):
            self._json(403, {"ok": False, "error": "Origin nicht erlaubt"})
            return False
        return True

    def _json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 1_000_000:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode())
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def _agent(self, body: dict) -> sqlite3.Row | None:
        return self.registry.check(
            str(body.get("agent_id") or ""), str(body.get("token") or "")
        )

    def _static(self, path: str) -> None:
        rel = path.removeprefix("/static/")
        if not rel or ".." in Path(rel).parts:
            self._json(404, {"ok": False, "error": "nicht gefunden"})
            return
        target = (STATIC / rel).resolve()
        if not str(target).startswith(str(STATIC.resolve())) or not target.is_file():
            self._json(404, {"ok": False, "error": "nicht gefunden"})
            return
        raw = target.read_bytes()
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    # -- routes ----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        if not self._guard(False):
            return
        route = urlparse(self.path).path
        if route in ("/", "/index.html"):
            self._static("/static/index.html")
            return
        if route.startswith("/static/"):
            self._static(route)
            return
        if route.startswith("/api/profiles/"):
            name = unquote(route.removeprefix("/api/profiles/")).strip("/")
            try:
                self._json(200, {"ok": True, **profile_detail(name)})
            except ValueError as exc:
                self._json(404, {"ok": False, "error": str(exc)})
            return
        if route == "/api/state":
            self._json(200, state(self.registry))
            return
        if route == "/api/health":
            self._json(200, {"ok": True, "now": utc_now()})
            return
        self._json(404, {"ok": False, "error": "nicht gefunden"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._guard(True):
            return
        route = urlparse(self.path).path
        body = self._body()
        try:
            self._post(route, body)
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

    def _method_not_allowed(self) -> None:
        # No CORS: never answer preflight with an allow header. The dashboard
        # only issues same-origin GET/POST.
        self.send_response(405)
        self.send_header("Allow", "GET, POST")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None:  # noqa: N802
        if not self._guard(False):
            return
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:  # noqa: N802
        if not self._guard(False):
            return
        self._method_not_allowed()

    def do_PUT(self) -> None:  # noqa: N802
        if not self._guard(True):
            return
        self._method_not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802
        if not self._guard(True):
            return
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._guard(True):
            return
        self._method_not_allowed()

    def _post(self, route: str, body: dict) -> None:
        reg = self.registry
        if route == "/api/agents/register":
            name = str(body.get("name") or "").strip()
            if not name:
                self._json(400, {"ok": False, "error": "name fehlt"})
                return
            if name.lower() == "agent":
                self._json(400, {"ok": False, "error": "Name zu allgemein, z.B. scout-1"})
                return
            pid = body.get("pid")
            pid = int(pid) if isinstance(pid, int) and pid > 0 else None
            meta = body.get("meta") if isinstance(body.get("meta"), dict) else {}
            task = str(body.get("task") or meta.get("task") or "").strip()
            if not task:
                self._json(400, {"ok": False, "error": "Aufgabe fehlt"})
                return
            result = reg.register(
                name[:80], str(body.get("kind") or "agent")[:40], pid, meta, task
            )
            self._json(200, {"ok": True, **result})
            return

        if route == "/api/agents/heartbeat":
            row = self._agent(body)
            if row is None:
                self._json(401, {"ok": False, "error": "unbekannt oder Token falsch"})
                return
            name = str(body.get("name") or "").strip()
            if name.lower() == "agent":
                self._json(400, {"ok": False, "error": "Name zu allgemein, z.B. scout-1"})
                return
            task = str(body["task"]).strip() if "task" in body else None
            if task is not None and not task:
                self._json(400, {"ok": False, "error": "Aufgabe fehlt"})
                return
            reg.update_agent(str(row["id"]), name or None, task)
            reg.heartbeat(str(row["id"]), str(body.get("status") or ""))
            scripts = body.get("scripts")
            if isinstance(scripts, list):
                for item in scripts[:50]:
                    if not isinstance(item, dict) or not item.get("name"):
                        continue
                    pid = item.get("pid")
                    reg.add_script(
                        str(row["id"]),
                        str(item["name"])[:120],
                        int(pid) if isinstance(pid, int) and pid > 0 else None,
                        str(item.get("path") or ""),
                        str(item.get("status") or "running")[:20],
                    )
            self._json(200, {"ok": True})
            return

        if route == "/api/agents/deregister":
            row = self._agent(body)
            if row is None:
                self._json(401, {"ok": False, "error": "unbekannt oder Token falsch"})
                return
            reg.deregister(str(row["id"]))
            self._json(200, {"ok": True})
            return

        if route == "/api/daemons/restart":
            name = str(body.get("daemon") or "main")
            cid = str(body.get("cid") or "")
            if name == "main":
                proc = subprocess.run(["systemctl", "--user", "restart", "camoufox-session"],
                                      capture_output=True, text=True, timeout=90)
            elif re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
                cli = BASE / "bin" / "camoufox-profile"
                subprocess.run([str(cli), name, "stop"], capture_output=True, timeout=90)
                proc = subprocess.run([str(cli), name, "start"], capture_output=True, text=True, timeout=180)
            else:
                self._json(400, {"ok": False, "error": "ungueltiger Name"})
                return
            reg.event("daemon", f"{name} neu gestartet", cid=cid)
            self._json(200, {"ok": proc.returncode == 0, "daemon": name,
                             "error": (proc.stderr or "")[-300:] if proc.returncode else ""})
            return

        if route == "/api/agents/prune":
            removed = 0
            for row in reg.agents():
                age = age_seconds(row["last_seen"])
                online = age is not None and age <= AGENT_TIMEOUT
                if not online and (age is None or age > 3600):
                    reg.deregister(str(row["id"]))
                    removed += 1
            reg.event("agent", f"{removed} verwaiste Agenten entfernt", cid=str(body.get("cid") or ""))
            self._json(200, {"ok": True, "removed": removed})
            return

        if route == "/api/agents/remove":
            agent_id = str(body.get("id") or "")
            if not reg.agent(agent_id):
                self._json(404, {"ok": False, "error": "Agent fehlt"})
                return
            reg.deregister(agent_id)
            self._json(200, {"ok": True})
            return

        if route == "/api/scripts/register":
            row = self._agent(body)
            if row is None:
                self._json(401, {"ok": False, "error": "unbekannt oder Token falsch"})
                return
            name = str(body.get("name") or "").strip()
            if not name:
                self._json(400, {"ok": False, "error": "name fehlt"})
                return
            pid = body.get("pid")
            result = reg.add_script(
                str(row["id"]),
                name[:120],
                int(pid) if isinstance(pid, int) and pid > 0 else None,
                str(body.get("path") or ""),
                str(body.get("status") or "running")[:20],
                session=str(body.get("session") or "main"),
                binding=str(body.get("binding") or ""),
            )
            self._json(200, {"ok": True, **result})
            return

        if route == "/api/scripts/bind":
            script_id = str(body.get("id") or "")
            session = str(body.get("session") or "main")
            row = reg.script(script_id)
            if row is None:
                self._json(404, {"ok": False, "error": "Skript fehlt"})
                return
            live = script_live(Path(str(row["path"] or "")), str(row["session"] or "main"))
            if live:
                self._json(409, {"ok": False, "error": "Skript läuft; erst stoppen"})
                return
            account = str(body.get("account") or "")
            if account:
                try:
                    session = account_target(account)
                except ValueError as exc:
                    self._json(409, {"ok": False, "error": str(exc)})
                    return
            ok, message = reg.bind_script(script_id, session, account)
            self._json(200 if ok else 409, {"ok": ok, "session": message if ok else "", "error": "" if ok else message})
            return

        if route == "/api/scripts/unbind":
            script_id = str(body.get("id") or "")
            row = reg.script(script_id)
            if row is None:
                self._json(404, {"ok": False, "error": "Skript fehlt"})
                return
            live = script_live(Path(str(row["path"] or "")), str(row["session"] or "main"))
            if live:
                self._json(409, {"ok": False, "error": "Skript läuft; erst stoppen"})
                return
            ok, message = reg.unbind_script(script_id)
            self._json(200 if ok else 409, {"ok": ok, "binding": message, "error": "" if ok else message})
            return

        if route == "/api/scripts/start":
            result = start_registered(
                reg,
                str(body.get("id") or ""),
                str(body.get("session") or ""),
                str(body.get("cid") or ""),
            )
            status = int(result.pop("status", 200 if result.get("ok") else 409))
            self._json(status, result)
            return

        if route == "/api/scripts/stop":
            script_id = str(body.get("id") or "")
            row = reg.script(script_id)
            if row is None:
                self._json(404, {"ok": False, "error": "Skript fehlt"})
                return
            path = Path(str(row["path"] or ""))
            row_session = str(row["session"] or "") if "session" in row.keys() else ""
            live = script_live(path, row_session or "main")
            stored = int(row["pid"]) if row["pid"] else None
            pid = live or (stored if stored and pid_alive(stored) else None)
            if pid:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError as exc:
                    self._json(409, {"ok": False, "error": f"Stop fehlgeschlagen: {exc}"})
                    return
                deadline = time.time() + 1.5
                while time.time() < deadline and pid_alive(pid):
                    time.sleep(0.05)
            reap_children()
            reg.touch_script(script_id, "stopped")
            reg.event("script", f"{row['name']} gestoppt" + (f" (PID {pid})" if pid else ""))
            self._json(200, {"ok": True, "pid": pid})
            return

        if route == "/api/sessions/mode":
            daemon_id = str(body.get("daemon") or "")
            headed = bool(body.get("headed"))
            if not daemon_id:
                self._json(400, {"ok": False, "error": "daemon fehlt"})
                return
            result = set_daemon_mode(daemon_id, headed)
            status = int(result.pop("status", 200 if result.get("ok") else 409))
            if result.get("ok"):
                reg.event(
                    "session",
                    f"{daemon_id} -> {result.get('mode')} "
                    f"({result.get('restored', 0)} Tabs wieder geöffnet)",
                )
            self._json(status, result)
            return

        if route == "/api/tabs/close":
            tab_id = body.get("id")
            daemon_id = str(body.get("daemon") or "main")
            if not isinstance(tab_id, int):
                self._json(400, {"ok": False, "error": "id fehlt"})
                return
            try:
                socket_path = daemon_socket(daemon_id)
            except ValueError as exc:
                self._json(404, {"ok": False, "error": str(exc)})
                return
            payload: dict = {"cmd": "close", "id": tab_id}
            context = str(body.get("context") or "")
            if context:
                payload["session_id"] = context
            result = daemon_call_at(socket_path, payload, timeout=8)
            if not result.get("ok"):
                self._json(502, {"ok": False, "error": result.get("error") or "Daemon lehnt ab"})
                return
            reg.event("tab", f"Tab {tab_id} in {daemon_id} geschlossen")
            self._json(200, {"ok": True})
            return

        if route == "/api/tabs/open":
            url = str(body.get("url") or "").strip()
            if not re.match(r"^(https?://|about:blank)", url):
                self._json(400, {"ok": False, "error": "nur http(s) oder about:blank"})
                return
            daemon_id = str(body.get("daemon") or "main")
            try:
                socket_path = daemon_socket(daemon_id)
            except ValueError as exc:
                self._json(404, {"ok": False, "error": str(exc)})
                return
            result = daemon_call_at(
                socket_path,
                {"cmd": "open", "url": url, "wait": "domcontentloaded"},
                timeout=50,
            )
            if not result.get("ok"):
                self._json(502, {"ok": False, "error": result.get("error") or "Daemon lehnt ab"})
                return
            reg.event("tab", f"Tab in {daemon_id} geoeffnet: {url[:120]}")
            self._json(200, {"ok": True, "result": result})
            return

        if route == "/api/tabs/prune":
            probe = daemon_snapshot(force=True)[0]
            pages = [p for p in (probe.get("pages") or []) if isinstance(p, dict)]
            active = int(probe.get("active") or 0)
            keep = active
            if not keep and pages:
                keep = int(pages[-1].get("id") or 0)
            closed = 0
            for page in pages:
                pid = int(page.get("id") or 0)
                if pid and pid != keep:
                    try:
                        if daemon_call({"cmd": "close", "id": pid}, timeout=8).get("ok"):
                            closed += 1
                    except Exception:  # noqa: BLE001
                        pass
            if closed:
                reg.event("tab", f"{closed} Tab(s) aufgeraeumt")
            self._json(200, {"ok": True, "closed": closed, "kept": keep})
            return

        if route == "/api/refresh":
            self._json(200, {"ok": True})
            return

        self._json(404, {"ok": False, "error": "nicht gefunden"})


class Server(ThreadingHTTPServer):
    allow_reuse_address = True


def monitor_already_up(host: str, port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=2) as resp:
            return (resp.headers.get("Server") or "").startswith("CamoufoxMonitor")
    except (OSError, urllib.error.URLError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Camoufox-Monitor")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--db", default=DB_PATH)
    args = parser.parse_args(argv)
    allow_remote = env_flag(REMOTE_ENV)
    refusal = bind_refusal(args.host, allow_remote)
    if refusal:
        print(f"Camoufox-Monitor startet nicht: {refusal}", flush=True)
        return 2
    try:
        allowed_hosts = resolve_allowed_hosts(
            args.host, os.environ.get(ALLOWED_HOSTS_ENV)
        )
        allowed_peers = resolve_allowed_peers(
            os.environ.get(ALLOWED_HOSTS_ENV), os.environ.get(PEERS_ENV)
        )
    except ValueError as exc:
        print(f"Camoufox-Monitor startet nicht: {exc}", flush=True)
        return 2
    registry = Registry(args.db)
    Handler.registry = registry
    Handler.bind_host = args.host
    Handler.port = args.port
    Handler.allowed_hosts = allowed_hosts
    Handler.allow_remote = allow_remote
    Handler.allowed_peers = allowed_peers
    Handler.proxy_origins = env_flag(PROXY_ENV)
    try:
        server = Server((args.host, args.port), Handler)
    except OSError as exc:
        if exc.errno != errno.EADDRINUSE:
            raise
        url = f"http://{args.host}:{args.port}"
        if monitor_already_up(args.host, args.port):
            print(f"Camoufox-Monitor laeuft schon: {url}", flush=True)
            return 0
        print(f"Port {args.port} ist belegt, Monitor startet nicht: {url}", flush=True)
        return 1
    print(f"Camoufox-Monitor: http://{args.host}:{args.port}", flush=True)
    print(f"Erlaubte Hosts: {', '.join(sorted(allowed_hosts))}", flush=True)
    if allow_remote:
        peers = ", ".join(str(net) for net in allowed_peers) or "keine"
        print(f"Remote-Zugriff: an (Peers: {peers})", flush=True)
    if allow_remote and not allowed_peers:
        print(
            f"Hinweis: {REMOTE_ENV}=1 ohne {PEERS_ENV}; "
            "Remote-Peers bleiben ausgeschlossen.",
            flush=True,
        )
    print(f"Daemon-Socket: {SOCK}", flush=True)
    control_id = seed_control(registry)

    def beat() -> None:
        while True:
            try:
                reap_children()
                registry.heartbeat(control_id)
            except Exception:
                pass
            time.sleep(5)

    threading.Thread(target=beat, name="control-heartbeat", daemon=True).start()
    try:
        profiles_snapshot()
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
