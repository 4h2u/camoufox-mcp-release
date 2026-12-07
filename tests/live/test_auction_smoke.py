"""Opt-in live smoke test: release daemon against a local auction market.

The auction app is the *app under test*, not part of this repository. The test
is read-only and only talks to loopback. It is deliberately not collected by
``tests/run_all.sh`` (that suite stays browser-free) and it is not part of the
CI live workflow, because it needs a locally running app.

Run it explicitly::

    CAMOUFOX_AUCTION_LIVE=1 \
    CAMOUFOX_AUCTION_URL="http://127.0.0.1:8766" \
    CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \
    CAMOUFOX_BIN="$HOME/.local/share/camoufox-mcp/browser/camoufox" \
    python3 -m unittest discover -s tests/live -p 'test_*.py' -v

``CAMOUFOX_AUCTION_URL`` defaults to ``http://127.0.0.1:8766`` and
``CAMOUFOX_AUCTION_TITLE`` to ``Handwerksgilde``. Without
``CAMOUFOX_AUCTION_LIVE=1`` the class skips. Once the opt-in is set, a missing
app, browser or daemon is a failure, not a skip. The test picks free loopback
ports for its throwaway daemon and never uses the main daemon's 2828/9222.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
SESSION = REPO / "opt" / "connect" / "camoufox-session.py"

AUCTION_URL = (
    os.environ.get("CAMOUFOX_AUCTION_URL") or "http://127.0.0.1:8766"
).rstrip("/")
HEALTH_URL = AUCTION_URL + "/healthz"
AUCTION_TITLE = os.environ.get("CAMOUFOX_AUCTION_TITLE") or "Handwerksgilde"

READY_TIMEOUT_S = 180.0
REQUEST_TIMEOUT_S = 90.0

# The main daemon's defaults. The live smoke test must never collide with it.
MAIN_DAEMON_PORTS = frozenset({2828, 9222})


def _live_python() -> Path:
    for name in ("CAMOUFOX_PYTHON", "CAMOUFOX_LIVE_PYTHON"):
        value = os.environ.get(name)
        if value:
            return Path(value).expanduser()
    return Path(sys.executable)


def _browser_binary() -> Path:
    value = os.environ.get("CAMOUFOX_BIN")
    if value:
        return Path(value).expanduser()
    default = Path.home() / ".local/share/camoufox-mcp/browser/camoufox"
    for candidate in (REPO / "browser" / "camoufox", default):
        if candidate.is_file():
            return candidate
    return default


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _free_ports(count: int = 2) -> tuple[int, ...]:
    """Pick free loopback ports, excluding the main daemon's ports.

    The sockets stay bound while the other ports are chosen, so the returned
    ports are distinct. They are released immediately before the daemon starts;
    the small race is acceptable for an opt-in local test and is reported as a
    daemon-start failure, never as a skip.
    """
    reserved = set(MAIN_DAEMON_PORTS)
    for name in ("CAMOUFOX_MARIONETTE_PORT", "CAMOUFOX_BIDI_PORT"):
        raw = os.environ.get(name)
        if raw:
            with contextlib.suppress(ValueError):
                reserved.add(int(raw))
    chosen: list[int] = []
    sockets: list[socket.socket] = []
    try:
        while len(chosen) < count:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
                if port in reserved or port in chosen:
                    sock.close()
                    continue
            except OSError:
                sock.close()
                raise
            sockets.append(sock)
            chosen.append(port)
    finally:
        for sock in sockets:
            sock.close()
    return tuple(chosen)


def _same_app_url(url: str) -> bool:
    """True when *url* belongs to the app base (scheme, host and path)."""
    base = urllib.parse.urlsplit(AUCTION_URL)
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme, parsed.netloc) != (base.scheme, base.netloc):
        return False
    base_path = base.path.rstrip("/") or "/"
    if base_path != "/":
        base_path += "/"
    path = parsed.path or "/"
    return path == base_path.rstrip("/") or path.startswith(base_path)


def _is_base_document(url: str) -> bool:
    """True for the homepage URL, with or without a trailing slash."""
    base = urllib.parse.urlsplit(AUCTION_URL)
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme, parsed.netloc) != (base.scheme, base.netloc):
        return False
    return (parsed.path.rstrip("/") or "/") == (base.path.rstrip("/") or "/")


def _health_preflight() -> tuple[int | None, str]:
    """Cheap reachability check before a browser is started.

    Returns ``(None, reason)`` when nothing answers. The caller turns that into
    a failure with the URL; a reachable app that answers with an error status
    is asserted on by the browser part.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(
        HEALTH_URL, headers={"User-Agent": "camoufox-auction-live-smoke"}
    )
    try:
        with opener.open(request, timeout=3.0) as response:
            response.read(1024)
            return response.status, ""
    except urllib.error.HTTPError as exc:
        return exc.code, f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return None, str(getattr(exc, "reason", exc))


class DaemonClient:
    """One newline-JSON request per AF_UNIX connection, like the MCP wrapper."""

    def __init__(self, sock: Path) -> None:
        self.sock = sock

    def request(
        self, payload: dict[str, Any], timeout: float = REQUEST_TIMEOUT_S
    ) -> dict[str, Any]:
        raw = (json.dumps(payload) + "\n").encode("utf-8")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(str(self.sock))
            client.sendall(raw)
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = client.recv(65536)
                if not chunk:
                    break
                buf += chunk
        if not buf.strip():
            raise AssertionError(
                f"empty reply from daemon for {payload.get('cmd')!r}"
            )
        reply = json.loads(buf.decode("utf-8", "replace"))
        if not isinstance(reply, dict):
            raise AssertionError(f"daemon reply is not an object: {reply!r}")
        return reply


class LiveAuctionSmokeTests(unittest.TestCase):
    """One throwaway daemon, one browser, one read-only pass over the market."""

    daemon: DaemonClient
    proc: subprocess.Popen[bytes]
    pgid: int
    tmp: Path
    session_dir: Path
    proc_log: Path
    log_handle: Any
    marionette_port: int
    bidi_port: int

    @classmethod
    def setUpClass(cls) -> None:
        if os.environ.get("CAMOUFOX_AUCTION_LIVE", "0") != "1":
            raise unittest.SkipTest("CAMOUFOX_AUCTION_LIVE=1 not set")
        if not SESSION.is_file():
            raise AssertionError(f"daemon not found: {SESSION}")

        host = urllib.parse.urlsplit(AUCTION_URL).hostname or ""
        if not _is_loopback(host):
            # This test enables private egress for the app under test; keep
            # that switch scoped to loopback instead of an arbitrary target.
            raise AssertionError(
                f"live smoke is loopback-only; CAMOUFOX_AUCTION_URL is {AUCTION_URL}"
            )

        # Reachability first: with the opt-in set, a dead app fails the run and
        # names the URL even on a host where the browser is not configured.
        status, reason = _health_preflight()
        if status is None:
            raise AssertionError(
                f"auction server unreachable at {HEALTH_URL} ({reason}); "
                f"start the app at {AUCTION_URL}"
            )

        python = _live_python()
        if not python.is_file():
            raise AssertionError(
                f"camoufox python missing: {python} (set CAMOUFOX_PYTHON)"
            )
        probe = subprocess.run(
            [str(python), "-c", "import camoufox"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if probe.returncode != 0:
            tail = (probe.stderr or b"").decode("utf-8", "replace").strip()
            raise AssertionError(
                f"camoufox launcher not importable in {python}; set "
                f"CAMOUFOX_PYTHON ({tail[-300:]})"
            )

        browser = _browser_binary()
        if not browser.is_file():
            raise AssertionError(
                f"camoufox binary missing: {browser} (set CAMOUFOX_BIN)"
            )

        try:
            cls.marionette_port, cls.bidi_port = _free_ports()
        except OSError as exc:
            raise AssertionError(
                f"cannot allocate two free loopback ports: {exc}"
            ) from exc

        cls.tmp = Path(tempfile.mkdtemp(prefix="camoufox-auction-", dir="/tmp"))
        cls.session_dir = cls.tmp / "session"
        cls.session_dir.mkdir()
        home = cls.tmp / "home"
        home.mkdir()
        cf_home = cls.tmp / "camoufox-home"
        cf_home.mkdir()
        cls.proc_log = cls.tmp / "session.log"

        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(home),
            "XDG_CACHE_HOME": str(home / "cache"),
            "XDG_CONFIG_HOME": str(home / "config"),
            "PYTHONUNBUFFERED": "1",
            # Isolated release daemon: no real profile, registry or monitor
            # state is touched.
            "CAMOUFOX_HOME": str(cf_home),
            "CAMOUFOX_SESSION_DIR": str(cls.session_dir),
            "CAMOUFOX_SESSION_FOREGROUND": "1",
            "CAMOUFOX_HEADLESS": "1",
            "CAMOUFOX_HOST_PACE": "0",
            "CAMOUFOX_MARIONETTE_PORT": str(cls.marionette_port),
            "CAMOUFOX_BIDI_PORT": str(cls.bidi_port),
            "CAMOUFOX_CAPABILITIES": "",
            # Only for this loopback app under test; the daemon default stays 0.
            "CAMOUFOX_EGRESS_ALLOW_PRIVATE": "1",
            "CAMOUFOX_BIN": str(browser),
        }
        cls.log_handle = cls.proc_log.open("wb")
        try:
            cls.proc = subprocess.Popen(
                [str(python), str(SESSION)],
                cwd=str(cls.tmp),
                env=env,
                stdout=cls.log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except OSError as exc:
            cls.log_handle.close()
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise AssertionError(f"cannot start release daemon: {exc}") from exc
        cls.pgid = cls.proc.pid
        cls.daemon = DaemonClient(cls.session_dir / "session.sock")
        cls._wait_ready()

    @classmethod
    def _wait_ready(cls) -> None:
        deadline = time.monotonic() + READY_TIMEOUT_S
        last = "no reply"
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                last = f"daemon exited with {cls.proc.returncode}"
                break
            if cls.daemon.sock.exists():
                try:
                    reply = cls.daemon.request({"cmd": "list"}, timeout=5.0)
                except (OSError, ValueError) as exc:
                    last = f"{type(exc).__name__}: {exc}"
                else:
                    if reply.get("error") != "not_ready":
                        return
                    last = str(reply.get("error") or reply)
            time.sleep(0.25)
        tail = cls._log_tail()
        cls._stop()
        shutil.rmtree(getattr(cls, "tmp", Path("/nonexistent")), ignore_errors=True)
        raise AssertionError(
            f"release daemon not ready on "
            f"{cls.marionette_port}/{cls.bidi_port} ({last}); log tail:\n{tail}"
        )

    @classmethod
    def _log_tail(cls, limit: int = 4000) -> str:
        try:
            return cls.proc_log.read_text(encoding="utf-8", errors="replace")[-limit:]
        except OSError:
            return "<no daemon log>"

    @classmethod
    def _stop(cls) -> None:
        proc = getattr(cls, "proc", None)
        pgid = getattr(cls, "pgid", None)
        if pgid:
            # The daemon starts its own session, so the browser is in this
            # process group too. Signal the group, then make sure no browser
            # child survives a dead daemon.
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pgid, signal.SIGTERM)
            if proc is not None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=20)
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pgid, signal.SIGKILL)
            if proc is not None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=10)
        handle = getattr(cls, "log_handle", None)
        if handle is not None and not handle.closed:
            with contextlib.suppress(OSError):
                handle.close()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stop()
        shutil.rmtree(getattr(cls, "tmp", Path("/nonexistent")), ignore_errors=True)

    # -- helpers -----------------------------------------------------------

    def call(
        self,
        payload: dict[str, Any],
        timeout: float = REQUEST_TIMEOUT_S,
    ) -> dict[str, Any]:
        reply = self.daemon.request(payload, timeout=timeout)
        self.assertTrue(
            reply.get("ok"), f"{payload.get('cmd')} failed: {reply}"
        )
        return reply

    def eval_value(self, pid: int, expression: str, timeout: float = 60.0) -> Any:
        reply = self.call(
            {"cmd": "eval", "id": pid, "expr": expression}, timeout=timeout
        )
        return reply.get("result")

    def eval_json(self, pid: int, expression: str) -> Any:
        result = self.eval_value(pid, expression)
        self.assertIsInstance(result, str, f"eval returned {type(result).__name__}")
        try:
            return json.loads(result)
        except json.JSONDecodeError as exc:
            self.fail(f"eval did not return JSON: {exc}: {result[:400]!r}")

    def _health_payload(self, pid: int) -> Any:
        """Parse /healthz from the document, with an in-page GET as fallback.

        Firefox renders ``application/json`` in a ``<pre>`` on this build; a
        future JSON viewer with a shadow root could leave ``innerText`` empty.
        The synchronous same-origin XHR keeps the assertion on the real body.
        """
        body = self.eval_value(pid, "document.body.innerText")
        if isinstance(body, str):
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                pass
        text = self.eval_value(
            pid,
            "(() => { const x = new XMLHttpRequest();"
            " x.open('GET', '/healthz', false); x.send();"
            " return x.responseText; })()",
        )
        self.assertIsInstance(text, str, f"healthz body was not text: {body!r}")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            self.fail(f"healthz did not return JSON: {exc}: {text[:400]!r}")

    # -- the live pass -----------------------------------------------------

    def test_auction_market_smoke(self) -> None:
        # 1. /healthz through the release browser: status and JSON payload.
        health = self.call(
            {"cmd": "goto", "url": HEALTH_URL, "wait": "load"}, timeout=60
        )
        self.assertEqual(health.get("status"), 200, health)
        pid = health.get("id")
        self.assertIsInstance(pid, int, health)

        payload = self._health_payload(pid)
        self.assertIs(payload.get("ok"), True, payload)
        self.assertIs(payload.get("database"), True, payload)
        self.assertIsInstance(payload.get("pending_jobs"), int, payload)

        # 2. Homepage: German title and visible text name the market.
        home = self.call(
            {"cmd": "goto", "id": pid, "url": AUCTION_URL + "/", "wait": "load"},
            timeout=60,
        )
        self.assertEqual(home.get("status"), 200, home)
        page = self.eval_json(
            pid,
            "JSON.stringify({title: document.title,"
            " text: document.body.innerText,"
            " lang: document.documentElement.lang})",
        )
        self.assertIn(AUCTION_TITLE, str(page.get("title") or ""))
        self.assertIn(AUCTION_TITLE, str(page.get("text") or ""))
        self.assertTrue(str(page.get("lang") or "").lower().startswith("de"))

        # 3. DOM snapshot (read-only accessibility surface).
        snapshot = self.call(
            {"cmd": "snapshot", "id": pid, "max_nodes": 400}, timeout=60
        )
        self.assertGreaterEqual(int(snapshot.get("count") or 0), 1, snapshot)
        self.assertIn(AUCTION_TITLE, str(snapshot.get("title") or ""))
        names = [
            str(node.get("name") or "")
            for node in snapshot.get("nodes") or []
            if isinstance(node, dict)
        ]
        self.assertTrue(
            any(AUCTION_TITLE in name for name in names),
            f"snapshot has no {AUCTION_TITLE!r} node: {names[:10]}",
        )

        # 4. Screenshot into the throwaway session directory.
        shot_path = self.session_dir / "shots" / "auction-home.png"
        shot = self.call(
            {"cmd": "screenshot", "id": pid, "path": str(shot_path)}, timeout=90
        )
        self.assertTrue(str(shot.get("path") or "").startswith(str(self.session_dir)))
        data = shot_path.read_bytes()
        self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
        self.assertGreater(len(data), 1000)
        self.assertEqual(shot.get("bytes"), len(data))

        # 5. Captured network is loopback-only and read-only.
        host = urllib.parse.urlsplit(AUCTION_URL).netloc
        network = self.call(
            {"cmd": "network", "limit": 200, "filter": {"url": host}}, timeout=60
        )
        entries = [
            entry for entry in network.get("entries") or [] if isinstance(entry, dict)
        ]
        self.assertTrue(entries, "network capture is empty")
        urls = [str(entry.get("url") or "") for entry in entries]
        self.assertTrue(
            any(
                _is_base_document(url) and entry.get("status") == 200
                for url, entry in zip(urls, entries)
            ),
            "homepage document is missing from network capture",
        )
        self.assertFalse(
            {
                str(entry.get("method") or "").upper()
                for entry in entries
            }
            & {"POST", "PUT", "PATCH", "DELETE"},
            "the read-only smoke test observed a write request",
        )
        for url in urls:
            self.assertTrue(_same_app_url(url), url)

        # 6. Close every tab; the last close must leave a live browser.
        pages = self.call({"cmd": "list"}, timeout=30).get("pages") or []
        self.assertGreaterEqual(len(pages), 1, pages)
        for page in pages:
            self.call({"cmd": "close", "id": page["id"]}, timeout=60)

        after = self.call({"cmd": "list"}, timeout=30)
        remaining = after.get("pages") or []
        self.assertEqual(len(remaining), 1, after)
        replacement = remaining[0]
        self.assertEqual(replacement.get("url"), "about:blank", replacement)

        # The browser must still navigate after the last-tab close; this is
        # the regression guard, not just a socket liveness check.
        again = self.call(
            {
                "cmd": "goto",
                "id": replacement["id"],
                "url": AUCTION_URL + "/",
                "wait": "load",
            },
            timeout=60,
        )
        self.assertEqual(again.get("status"), 200, again)
        probe = self.call({"cmd": "probe"}, timeout=30)
        self.assertIs(probe.get("ready"), True, probe)
        self.assertIsNone(
            self.proc.poll(), "daemon exited after closing the last tab"
        )


if __name__ == "__main__":
    unittest.main()
