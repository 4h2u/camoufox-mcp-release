"""Per-context init scripts: validation, protocol, secrecy and persistence.

Offline (no browser):
  * with CAMOUFOX_MAIN_WORLD=1 session-create accepts init_script up to
    65536 UTF-8 bytes
  * too large / non-string / invalid surrogate -> the exact protocol error
  * empty string is valid and counts as 0 bytes
  * without CAMOUFOX_MAIN_WORLD=1 both commands refuse init scripts
  * session-init-script appends to an existing context and reports the count
  * unknown context -> "unknown session '<id>'"
  * a failing add_init_script yields "init script failed: <type>" only
  * neither the reply nor stderr ever carries the script source
  * the source is not written to contexts/index.json or <id>.state.json, so a
    restored context starts without init scripts (by design)

Live (only when a browser is startable):
  * own /tmp session dir, marionette 2833 / bidi 9227, CAMOUFOX_MAIN_WORLD=1
  * script runs in the top document and in an iframe, before page JS
  * a later session-init-script only affects future navigations
  * daemon log never contains the marker from the script
The live part runs only with CAMOUFOX_INIT_LIVE=1 (off by default). Its
browser binary comes from CAMOUFOX_BIN, falling back to <repo>/browser/camoufox.
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import http.server
from pathlib import Path
from types import SimpleNamespace
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"
INVALID = "init_script must be a string up to 65536 bytes"
MARKER = "__INIT_SCRIPT_MARKER_7f3c__"


def load_session() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_session_init", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()


@contextlib.contextmanager
def clean_env(main_world: str | None = "1"):
    """No inherited proxy/capability policy; both would change the code path.

    `main_world=None` unsets CAMOUFOX_MAIN_WORLD (the gate tests).
    """
    keys = ("CAMOUFOX_PROXY", "CAMOUFOX_CAPABILITIES", "CAMOUFOX_MAIN_WORLD")
    old = {key: os.environ.get(key) for key in keys}
    os.environ.pop("CAMOUFOX_PROXY", None)
    os.environ["CAMOUFOX_CAPABILITIES"] = ""  # empty means full access
    if main_world is None:
        os.environ.pop("CAMOUFOX_MAIN_WORLD", None)
    else:
        os.environ["CAMOUFOX_MAIN_WORLD"] = main_world
    try:
        yield
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class FakeContext:
    """Minimal Playwright context; records init scripts, can fail on demand."""

    def __init__(self, fail: BaseException | None = None) -> None:
        self.pages: list[object] = []
        self.handlers: dict[str, object] = {}
        self.closed = False
        self.init_calls: list[object] = []
        self.fail = fail

    def on(self, event: str, handler: object) -> None:
        self.handlers[event] = handler

    def route(self, _pattern: str, _handler: object) -> None:
        pass

    def set_default_timeout(self, _ms: int) -> None:
        pass

    def add_cookies(self, _cookies: object) -> None:
        pass

    def cookies(self) -> list[dict]:
        return []

    def storage_state(self) -> dict:
        return {"cookies": [], "origins": []}

    def add_init_script(self, script: object = None, path: object = None) -> None:
        if self.fail is not None:
            raise self.fail
        self.init_calls.append(script)

    def close(self) -> None:
        self.closed = True


class FakeBrowser:
    def __init__(self) -> None:
        self.kwargs: dict | None = None
        self.contexts: list[FakeContext] = []

    def new_context(self, **kwargs) -> FakeContext:
        self.kwargs = dict(kwargs)
        context = FakeContext()
        self.contexts.append(context)
        return context


def create_session(msg: dict) -> tuple[dict, FakeBrowser]:
    browser = FakeBrowser()
    session = MOD.Session()
    session.context = SimpleNamespace(browser=browser)
    reply = MOD.cmd_session_create(session, msg)
    return reply, browser


class OfflineBase(unittest.TestCase):
    def setUp(self) -> None:
        self._root, self._index = MOD.ROOT, MOD.CONTEXT_INDEX
        self.tmp = tempfile.TemporaryDirectory()
        MOD.ROOT = Path(self.tmp.name)
        MOD.CONTEXT_INDEX = MOD.ROOT / "contexts" / "index.json"
        self._touch = MOD.touch_activity
        MOD.touch_activity = lambda: None  # keep the repo clean
        self._env = clean_env()
        self._env.__enter__()

    def tearDown(self) -> None:
        self._env.__exit__(None, None, None)
        MOD.touch_activity = self._touch
        MOD.ROOT, MOD.CONTEXT_INDEX = self._root, self._index
        self.tmp.cleanup()

    def session_with(self, cid: str, context: FakeContext) -> Any:
        session = MOD.Session()
        session.context = context
        session.contexts[cid] = MOD.ContextState(cid, cid, context)
        # Already active: handle_request must not try to switch back to a
        # default context this offline session does not have.
        session.current_context_id = cid
        return session

    def request(self, session: Any, payload: dict) -> dict:
        raw = (json.dumps(payload) + "\n").encode()
        return MOD.handle_request(session, raw)


class SessionCreateValidationTests(OfflineBase):
    def test_exact_limit_is_accepted(self) -> None:
        script = "x" * 65536
        reply, browser = create_session({
            "cmd": "session-create", "id": "max", "init_script": script,
        })
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply["init_script_bytes"], 65536)
        # "mw:" puts the script into the page's main world (Camoufox).
        self.assertEqual(browser.contexts[0].init_calls, ["mw:" + script])

    def test_one_byte_over_the_limit_is_rejected(self) -> None:
        reply, browser = create_session({
            "cmd": "session-create", "id": "too-big", "init_script": "x" * 65537,
        })
        self.assertEqual(reply, {"ok": False, "error": INVALID})
        self.assertIsNone(browser.kwargs, "no context may be created")

    def test_limit_counts_utf8_bytes_not_characters(self) -> None:
        # 32768 * 2 bytes == 65536 -> ok; one more character -> 65538 -> fail
        ok, _ = create_session({
            "cmd": "session-create", "id": "umlaut-ok",
            "init_script": "\u00e4" * 32768,
        })
        self.assertTrue(ok.get("ok"), ok)
        self.assertEqual(ok["init_script_bytes"], 65536)
        too_big, browser = create_session({
            "cmd": "session-create", "id": "umlaut-big",
            "init_script": "\u00e4" * 32769,
        })
        self.assertEqual(too_big, {"ok": False, "error": INVALID})
        self.assertEqual(browser.contexts, [])

    def test_lone_surrogate_is_rejected(self) -> None:
        # JSON allows a lone surrogate; it has no UTF-8 representation.
        reply, browser = create_session({
            "cmd": "session-create", "id": "surrogate", "init_script": "\ud800",
        })
        self.assertEqual(reply, {"ok": False, "error": INVALID})
        self.assertIsNone(browser.kwargs)

    def test_non_strings_are_rejected(self) -> None:
        for bad in (12, None, [], {}, True):
            with self.subTest(bad=bad):
                reply, browser = create_session({
                    "cmd": "session-create", "id": "bad", "init_script": bad,
                })
                self.assertEqual(reply, {"ok": False, "error": INVALID})
                self.assertIsNone(browser.kwargs)

    def test_empty_script_is_valid_and_counts_zero_bytes(self) -> None:
        reply, browser = create_session({
            "cmd": "session-create", "id": "empty", "init_script": "",
        })
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply["init_script_bytes"], 0)
        self.assertEqual(browser.contexts[0].init_calls, ["mw:"])

    def test_absent_script_keeps_the_old_response_shape(self) -> None:
        reply, browser = create_session({"cmd": "session-create", "id": "plain"})
        self.assertEqual(set(reply), {"ok", "session_id", "name"})
        self.assertEqual(browser.contexts[0].init_calls, [])

    def test_failing_attach_reports_only_the_error_type(self) -> None:
        script = f"/*{MARKER}*/ window.__x = 1;"
        browser = FakeBrowser()
        session = MOD.Session()
        session.context = SimpleNamespace(browser=browser)

        def boom(**_kwargs):
            context = FakeContext(fail=RuntimeError(f"bad source {MARKER}"))
            browser.contexts.append(context)
            return context

        browser.new_context = boom  # type: ignore[method-assign]
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            reply = MOD.cmd_session_create(
                session, {"cmd": "session-create", "id": "fails", "init_script": script}
            )
        self.assertEqual(reply, {"ok": False, "error": "init script failed: RuntimeError"})
        self.assertNotIn(MARKER, json.dumps(reply))
        self.assertNotIn(MARKER, stderr.getvalue())
        self.assertTrue(browser.contexts[0].closed, "half-created context must close")
        self.assertNotIn("fails", session.contexts)


class SessionInitScriptCommandTests(OfflineBase):
    def test_appends_and_reports_the_count(self) -> None:
        context = FakeContext()
        session = self.session_with("ctx", context)
        first = self.request(session, {
            "cmd": "session-init-script", "session": "ctx", "script": "window.__a = 1;",
        })
        self.assertEqual(first, {"ok": True, "session_id": "ctx", "init_scripts": 1})
        second = self.request(session, {
            "cmd": "session-init-script", "session_id": "ctx", "script": "window.__b = 2;",
        })
        self.assertEqual(second, {"ok": True, "session_id": "ctx", "init_scripts": 2})
        self.assertEqual(
            context.init_calls, ["mw:window.__a = 1;", "mw:window.__b = 2;"]
        )

    def test_unknown_context_is_rejected(self) -> None:
        session = MOD.Session()
        session.context = FakeContext()
        reply = self.request(session, {
            "cmd": "session-init-script", "session": "ghost", "script": "1;",
        })
        self.assertEqual(reply.get("error"), "unknown session 'ghost'")
        self.assertEqual(reply.get("status"), 404)

    def test_missing_and_invalid_scripts_use_the_same_error(self) -> None:
        context = FakeContext()
        session = self.session_with("ctx", context)
        for bad in (None, 1, [], {}, "x" * 65537):
            with self.subTest(bad=type(bad).__name__):
                reply = self.request(session, {
                    "cmd": "session-init-script", "session": "ctx", "script": bad,
                })
                self.assertEqual(reply, {"ok": False, "error": INVALID})
        missing = self.request(session, {"cmd": "session-init-script", "session": "ctx"})
        self.assertEqual(missing, {"ok": False, "error": INVALID})
        self.assertEqual(context.init_calls, [])

    def test_empty_script_is_appended(self) -> None:
        context = FakeContext()
        session = self.session_with("ctx", context)
        reply = self.request(session, {
            "cmd": "session-init-script", "session": "ctx", "script": "",
        })
        self.assertEqual(reply, {"ok": True, "session_id": "ctx", "init_scripts": 1})
        self.assertEqual(context.init_calls, ["mw:"])

    def test_failure_returns_only_the_type_and_keeps_the_count(self) -> None:
        context = FakeContext(fail=ValueError(f"leak {MARKER}"))
        session = self.session_with("ctx", context)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            reply = self.request(session, {
                "cmd": "session-init-script", "session": "ctx",
                "script": f"/*{MARKER}*/ window.__x = 1;",
            })
        self.assertEqual(reply, {"ok": False, "error": "init script failed: ValueError"})
        self.assertNotIn(MARKER, json.dumps(reply))
        self.assertNotIn(MARKER, stderr.getvalue())
        self.assertEqual(session.contexts["ctx"].init_scripts, 0)

    def test_success_log_has_only_the_length(self) -> None:
        context = FakeContext()
        session = self.session_with("ctx", context)
        script = f"/*{MARKER}*/ window.__x = 1;"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            reply = self.request(session, {
                "cmd": "session-init-script", "session": "ctx", "script": script,
            })
        self.assertTrue(reply.get("ok"), reply)
        logged = stderr.getvalue()
        self.assertNotIn(MARKER, logged)
        self.assertIn(f"({len(script.encode())} bytes", logged)


class EvalMainWorldRoutingTests(unittest.TestCase):
    """`mw:` must reach Playwright as a prefix, not as an eval() argument."""

    class Page:
        def __init__(self) -> None:
            self.calls: list[tuple[str, object]] = []

        def evaluate(self, expression: str, arg: object = None) -> object:
            self.calls.append((expression, arg))
            return "ok"

    def test_plain_eval_uses_the_wrapper_argument(self) -> None:
        page = self.Page()
        self.assertEqual(MOD._playwright_eval(page, "1 + 1"), "ok")
        expression, arg = page.calls[0]
        self.assertEqual(expression, MOD.EVAL_WRAPPER)
        self.assertEqual(arg, "1 + 1")

    def test_mw_eval_prefixes_the_expression_not_the_argument(self) -> None:
        page = self.Page()
        MOD._playwright_eval(page, "mw: window.__x === 1")
        expression, arg = page.calls[0]
        self.assertEqual(expression, "mw:" + MOD.EVAL_WRAPPER)
        self.assertEqual(arg, " window.__x === 1")

    def test_main_world_switch_is_strict(self) -> None:
        with clean_env(main_world=None):
            self.assertFalse(MOD.main_world_enabled())
        with clean_env(main_world="1"):
            self.assertTrue(MOD.main_world_enabled())
        with clean_env(main_world="0"):
            self.assertFalse(MOD.main_world_enabled())


class PersistenceTests(OfflineBase):
    def test_init_script_is_not_written_to_the_context_index(self) -> None:
        script = f"/*{MARKER}*/ window.__x = 1;"
        browser = FakeBrowser()
        session = MOD.Session()
        session.context = SimpleNamespace(browser=browser)
        created = MOD.cmd_session_create(
            session, {"cmd": "session-create", "id": "persist", "init_script": script}
        )
        self.assertTrue(created.get("ok"), created)
        state = session.contexts["persist"]
        MOD.save_context_state(state, "test")

        index_text = MOD.CONTEXT_INDEX.read_text()
        state_text = MOD.context_state_path("persist").read_text()
        for text in (index_text, state_text):
            self.assertNotIn(MARKER, text)
            self.assertNotIn("init_script", text)

    def test_restored_context_has_no_init_scripts(self) -> None:
        browser = FakeBrowser()
        session = MOD.Session()
        session.context = SimpleNamespace(browser=browser)
        created = MOD.cmd_session_create(session, {
            "cmd": "session-create", "id": "restored",
            "init_script": f"/*{MARKER}*/ window.__x = 1;",
        })
        self.assertTrue(created.get("ok"), created)
        MOD.save_context_state(session.contexts["restored"], "test")

        restored_browser = FakeBrowser()
        other = MOD.Session()
        other.context = SimpleNamespace(browser=restored_browser)
        state = MOD.restore_context(other, "restored")
        self.assertIsNotNone(state)
        self.assertEqual(state.init_scripts, 0)
        self.assertEqual(restored_browser.contexts[0].init_calls, [])


class MainWorldGateTests(OfflineBase):
    """Without CAMOUFOX_MAIN_WORLD=1 init scripts are refused, not ignored."""

    def test_session_create_rejects_init_script(self) -> None:
        with clean_env(main_world=None):
            reply, browser = create_session({
                "cmd": "session-create", "id": "gate", "init_script": "window.__x = 1;",
            })
        self.assertEqual(reply, {"ok": False, "error": MOD.INIT_SCRIPT_NO_MAIN_WORLD})
        self.assertIsNone(browser.kwargs, "no isolated-world context may be created")

    def test_session_init_script_rejects_script(self) -> None:
        context = FakeContext()
        session = self.session_with("ctx", context)
        with clean_env(main_world=None):
            reply = self.request(session, {
                "cmd": "session-init-script", "session": "ctx",
                "script": "window.__x = 1;",
            })
        self.assertEqual(reply, {"ok": False, "error": MOD.INIT_SCRIPT_NO_MAIN_WORLD})
        self.assertEqual(context.init_calls, [])
        self.assertEqual(session.contexts["ctx"].init_scripts, 0)

    def test_session_create_without_init_script_still_works(self) -> None:
        with clean_env(main_world=None):
            reply, browser = create_session({"cmd": "session-create", "id": "plain"})
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(browser.contexts[0].init_calls, [])


# --- live browser -----------------------------------------------------------

LIVE_PY = Path(
    os.environ.get("CAMOUFOX_LIVE_PYTHON")
    or sys.executable
)
BROWSER = Path(
    os.environ.get("CAMOUFOX_BIN")
    or Path(__file__).resolve().parents[1] / "browser" / "camoufox"
)
LIVE_MARIONETTE = int(os.environ.get("CAMOUFOX_INIT_MARIONETTE_PORT", "2833"))
LIVE_BIDI = int(os.environ.get("CAMOUFOX_INIT_BIDI_PORT", "9227"))
INDEX_HTML = b"""<!doctype html><html><head><meta charset="utf-8"><title>init</title>
</head><body><iframe id="f" src="/frame.html"></iframe>
<script>window.__pageSaw = window.__x;
document.documentElement.dataset.saw = String(window.__x);
document.documentElement.dataset.sawY = String(window.__y);</script></body></html>"""
FRAME_HTML = b"""<!doctype html><html><body>frame
<script>window.__frameSaw = window.__x;
document.documentElement.dataset.frameSaw = String(window.__x);
document.documentElement.dataset.frameSawY = String(window.__y);</script></body></html>"""


class _LocalPage(http.server.BaseHTTPRequestHandler):
    """Serve the test page and its iframe; no external network involved."""

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        body = FRAME_HTML if self.path.startswith("/frame") else INDEX_HTML
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


class LiveDaemon:
    def __init__(self, sock: Path, proc: subprocess.Popen, log: Path) -> None:
        self.sock = sock
        self.proc = proc
        self.log = log

    def request(self, payload: dict, timeout: float = 90.0) -> dict:
        raw = (json.dumps(payload) + "\n").encode()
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
        return json.loads(buf.decode("utf-8", "replace")) if buf.strip() else {}


class LiveInitScriptTests(unittest.TestCase):
    daemon: LiveDaemon
    tmp: Path

    @classmethod
    def setUpClass(cls) -> None:
        if os.environ.get("CAMOUFOX_INIT_LIVE", "0") != "1":
            raise unittest.SkipTest("CAMOUFOX_INIT_LIVE=1 not set")
        if not LIVE_PY.is_file():
            raise unittest.SkipTest(f"camoufox python missing: {LIVE_PY}")
        if not BROWSER.is_file():
            raise unittest.SkipTest(f"camoufox binary missing: {BROWSER}")
        if not (_port_free(LIVE_MARIONETTE) and _port_free(LIVE_BIDI)):
            raise unittest.SkipTest(
                f"ports {LIVE_MARIONETTE}/{LIVE_BIDI} busy; live test needs its own"
            )

        cls.tmp = Path(tempfile.mkdtemp(prefix="camoufox-init-", dir="/tmp"))
        log_path = cls.tmp / "session.log"
        env = {
            "PATH": str(Path.home() / ".local/bin") + ":/usr/local/bin:/usr/bin:/bin",
            "HOME": str(cls.tmp),
            "XDG_CACHE_HOME": str(cls.tmp / "cache"),
            "XDG_CONFIG_HOME": str(cls.tmp / "config"),
            "CAMOUFOX_SESSION_DIR": str(cls.tmp),
            "CAMOUFOX_SESSION_FOREGROUND": "1",
            "CAMOUFOX_HEADLESS": "1",
            "CAMOUFOX_HOST_PACE": "0",
            "CAMOUFOX_MARIONETTE_PORT": str(LIVE_MARIONETTE),
            "CAMOUFOX_BIDI_PORT": str(LIVE_BIDI),
            "CAMOUFOX_CAPABILITIES": "",
            # The test page is served from 127.0.0.1; the egress gate blocks
            # private targets unless the operator opts out.
            "CAMOUFOX_EGRESS_ALLOW_PRIVATE": "1",
            "CAMOUFOX_MAIN_WORLD": "1",
        }
        # The daemon resolves CAMOUFOX_BIN at import time; pass the binary the
        # live test checked instead of its per-user default path.
        if os.environ.get("CAMOUFOX_BIN"):
            env["CAMOUFOX_BIN"] = os.environ["CAMOUFOX_BIN"]
        cls._log_handle = log_path.open("wb")
        cls._proc = subprocess.Popen(
            [str(LIVE_PY), str(SESSION)],
            cwd=str(cls.tmp),
            env=env,
            stdout=cls._log_handle,
            stderr=subprocess.STDOUT,
        )
        cls.daemon = LiveDaemon(cls.tmp / "session.sock", cls._proc, log_path)

        deadline = time.time() + 120
        ready = False
        while time.time() < deadline:
            if cls._proc.poll() is not None:
                break
            if cls.daemon.sock.exists():
                try:
                    # `probe` also answers while the browser is still starting;
                    # a dispatched command is the real readiness gate.
                    probe = cls.daemon.request({"cmd": "list"}, timeout=10)
                except (OSError, ValueError):
                    probe = {}
                if probe and probe.get("error") != "not_ready":
                    ready = True
                    break
            time.sleep(0.5)
        if not ready:
            tail = log_path.read_text(errors="replace")[-2000:]
            cls._stop(None)
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise unittest.SkipTest(f"browser not startable here; log tail:\n{tail}")

        cls._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LocalPage)
        cls._httpd.daemon_threads = True
        cls.base_url = f"http://127.0.0.1:{cls._httpd.server_address[1]}"
        threading.Thread(target=cls._httpd.serve_forever, daemon=True).start()

    @classmethod
    def _stop(cls, cid: str | None) -> None:
        if cid:
            with contextlib.suppress(Exception):
                cls.daemon.request({"cmd": "session-close", "session_id": cid}, timeout=30)
        with contextlib.suppress(Exception):
            cls._httpd.shutdown()
            cls._httpd.server_close()
        proc = cls._proc
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(10)
        with contextlib.suppress(Exception):
            cls._log_handle.close()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stop(getattr(cls, "cid", None))
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def eval(self, cid: str, pid: int, expr: str) -> Any:
        # "mw:" is Camoufox's main-world marker; plain eval stays isolated.
        reply = self.daemon.request({
            "cmd": "eval", "session_id": cid, "id": pid, "expr": "mw:" + expr,
        })
        self.assertTrue(reply.get("ok"), reply)
        return reply.get("result")

    def test_init_script_runs_before_page_js_in_top_and_iframe(self) -> None:
        script = f"/*{MARKER}*/ window.__x = 1;"
        created = self.daemon.request({
            "cmd": "session-create", "id": "domtest", "name": "domtest",
            "init_script": script,
        })
        self.assertTrue(created.get("ok"), created)
        self.assertEqual(created.get("init_script_bytes"), len(script.encode()))
        cid = created["session_id"]
        type(self).cid = cid

        opened = self.daemon.request({
            "cmd": "open", "session_id": cid, "url": self.base_url + "/", "wait": "load",
        }, timeout=60)
        self.assertTrue(opened.get("ok"), opened)
        pid = opened["id"]

        # Page JS saw the script BEFORE it ran (dataset written by inline JS).
        self.assertIs(self.eval(cid, pid, (
            "window.__x === 1 && window.__pageSaw === 1"
            " && document.documentElement.dataset.saw === '1'"
        )), True)
        self.assertIs(self.eval(cid, pid, (
            "document.getElementById('f').contentWindow.__x === 1"
            " && document.getElementById('f').contentWindow.__frameSaw === 1"
            " && document.getElementById('f').contentDocument.documentElement"
            ".dataset.frameSaw === '1'"
        )), True)

        # A later script must not touch the running document ...
        appended = self.daemon.request({
            "cmd": "session-init-script", "session": cid,
            "script": "window.__y = 2;",
        })
        self.assertEqual(appended, {"ok": True, "session_id": cid, "init_scripts": 2})
        self.assertIs(self.eval(cid, pid, (
            "typeof window.__y === 'undefined'"
            " && document.documentElement.dataset.sawY === 'undefined'"
        )), True)

        # ... but every future navigation sees both scripts, frames included.
        reloaded = self.daemon.request({
            "cmd": "goto", "session_id": cid, "id": pid,
            "url": self.base_url + "/", "wait": "load",
        }, timeout=60)
        self.assertTrue(reloaded.get("ok"), reloaded)
        self.assertIs(self.eval(cid, pid, (
            "window.__x === 1 && window.__pageSaw === 1 && window.__y === 2"
            " && document.documentElement.dataset.saw === '1'"
            " && document.documentElement.dataset.sawY === '2'"
        )), True)
        self.assertIs(self.eval(cid, pid, (
            "document.getElementById('f').contentWindow.__x === 1"
            " && document.getElementById('f').contentWindow.__frameSaw === 1"
            " && document.getElementById('f').contentWindow.__y === 2"
            " && document.getElementById('f').contentDocument.documentElement"
            ".dataset.frameSaw === '1'"
            " && document.getElementById('f').contentDocument.documentElement"
            ".dataset.frameSawY === '2'"
        )), True)

        # Protocol validation holds on the live socket too.
        too_big = self.daemon.request({
            "cmd": "session-init-script", "session": cid, "script": "x" * 65537,
        })
        self.assertEqual(too_big, {"ok": False, "error": INVALID})

        closed = self.daemon.request({"cmd": "session-close", "session_id": cid})
        self.assertTrue(closed.get("ok"), closed)
        type(self).cid = None

        log_text = self.daemon.log.read_text(errors="replace")
        self.assertNotIn(MARKER, log_text)
        self.assertIn("main_world: on", log_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
