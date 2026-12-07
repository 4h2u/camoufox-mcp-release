"""Opt-in live proof for the phase-2 popup challenge lease.

Two loopback origins are served by local ``ThreadingHTTPServer`` instances:

* the **opener** is a login wall with a normal submit-like button; a real
  Playwright click opens the popup through ``window.open``;
* the **popup** embeds an ``hcaptcha.com`` challenge iframe.  A route fulfils
  that vendor URL from the popup origin, so the browser sees a real challenge
  host while every packet stays on ``127.0.0.1``.  All non-loopback page
  requests are aborted and recorded.

The test drives the *real* daemon plumbing around
:class:`challenge_lease.ContextChallengeWatcher`: ``context.on("page")`` and
``page.on("popup")``, ``_drain_challenge_events``, the real phase observer,
``wait-session``, ``attach-challenge``, ``challenge-input`` and
``challenge-solved``.  Its interpreter has the ``camoufox`` package::

    CAMOUFOX_CHALLENGE_LEASE_LIVE=1 \\
    "$HOME/.local/share/uv/tools/camoufox/bin/python" -m unittest discover -s tests/live \\
        -p 'test_challenge_lease_live.py' -v

Without the environment variable the class skips.  The phase quiet window is
set to ``0`` for this process so a chain that already has its DOM evidence
does not spend wall time proving stability; every wait still has a deadline
and polls in small steps.  ``tests/run_all.sh`` does not collect this file.
"""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
CONNECT = ROOT / "opt" / "connect"
if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))


def load_path(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CL: Any = load_path("challenge_lease", CONNECT / "challenge_lease.py")
CM: Any = load_path("challenge_mirror", CONNECT / "challenge_mirror.py")
# The daemon pins ``XDG_CACHE_HOME`` to its session tree on import.  This
# test launches Camoufox itself, so it restores the operator's cache instead
# of downloading a browser into the checkout.
_XDG_CACHE_HOME = os.environ.get("XDG_CACHE_HOME")
SESSION: Any = load_path(
    "camoufox_session_lease_live", CONNECT / "camoufox-session.py"
)
if _XDG_CACHE_HOME is None:
    os.environ.pop("XDG_CACHE_HOME", None)
else:
    os.environ["XDG_CACHE_HOME"] = _XDG_CACHE_HOME

#: A real vendor host.  The request never leaves the machine: the route
#: fulfils it from the local popup origin.
VENDOR_URL = "https://newassets.hcaptcha.com/captcha/v1/local"
CAPTCHA_PATH = "/captcha"
POPUP_PATH = "/popup"
TOKEN_VALUE = "live-token-not-a-secret"

OPENER_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in</title></head>
<body style="margin:16px;font:14px sans-serif">
<h1>Sign in</h1>
<form id="login-form">
  <input name="username" autocomplete="username" placeholder="user">
  <input type="password" name="password" autocomplete="current-password">
  <button type="submit">Sign in</button>
</form>
<button id="open-popup" type="button">Continue to verification</button>
<script>
document.getElementById('open-popup').addEventListener('click', function () {
  var w = window.open('__POPUP_URL__', 'challenge-popup');
  var timer = setInterval(function () {
    if (!w || w.closed) {
      clearInterval(timer);
      // A real opener needs a moment to render its resumed document.  The
      // lease must not resolve while it is still the login wall.
      setTimeout(finished, 1200);
    }
  }, 100);
});
function finished() {
  var form = document.getElementById('login-form');
  if (form) { form.remove(); }
  document.title = 'Session ready';
  var done = document.createElement('div');
  done.id = 'done';
  done.textContent =
    'You are signed in. The security check is complete and the original ' +
    'session continues in this same tab.';
  document.body.appendChild(done);
}
</script>
</body></html>"""

POPUP_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Human check</title>
<style>
body { margin: 12px; font: 14px sans-serif; background: #fff; color: #111; }
#challenge { display: block; border: 2px solid #333; background: #fff; }
#close { display: block; margin-top: 10px; padding: 7px 14px; font-size: 14px; }
</style></head>
<body>
<h1>Verify</h1>
<iframe id="challenge" src="__VENDOR_URL__" width="460" height="320"></iframe>
<input type="hidden" id="h-captcha-response" name="h-captcha-response">
<button id="close" type="button">Close</button>
<script>
window.addEventListener('message', function (event) {
  if (!event.data || event.data.type !== 'challenge-token') { return; }
  document.getElementById('h-captcha-response').value =
    String(event.data.token || '');
  window.__token_set = true;
});
document.getElementById('close').addEventListener('click', function () {
  window.close();
});
</script>
</body></html>"""

FRAME_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Human check</title>
<style>
body { margin: 10px; font: 14px sans-serif; background: #fff; color: #111; }
#solve { display: block; margin: 6px 0 10px; padding: 9px 16px; font-size: 14px; }
#answer { display: block; margin: 8px 0; padding: 5px 7px; font-size: 14px; }
#cv { display: block; border: 1px solid #333; }
</style></head>
<body>
<h1>Are you human?</h1>
<button id="solve" type="button">I am human</button>
<input id="answer" type="text" placeholder="answer" autocomplete="off">
<canvas id="cv" width="80" height="40"></canvas>
<script>
document.getElementById('solve').addEventListener('click', function (event) {
  window.__clicked = (window.__clicked || 0) + 1;
  window.__trusted = event.isTrusted;
  window.__solved = true;
  try {
    window.parent.postMessage(
      {type: 'challenge-token', token: '__TOKEN_VALUE__'}, '*'
    );
  } catch (err) {}
});
document.getElementById('answer').addEventListener('input', function (event) {
  window.__typed_trusted = event.isTrusted;
});
var ctx = document.getElementById('cv').getContext('2d');
ctx.fillStyle = '#246'; ctx.fillRect(0, 0, 80, 40);
</script>
</body></html>"""


def opener_html(popup_url: str) -> str:
    return OPENER_HTML.replace("__POPUP_URL__", popup_url)


def popup_html() -> str:
    return POPUP_HTML.replace("__VENDOR_URL__", VENDOR_URL)


def frame_html() -> str:
    return FRAME_HTML.replace("__TOKEN_VALUE__", TOKEN_VALUE)


class _Handler(BaseHTTPRequestHandler):
    server_version = "LeaseLive/1.0"

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        owner: _Loopback = self.server.owner  # type: ignore[attr-defined]
        path = self.path.split("?", 1)[0]
        with owner.lock:
            owner.requests += 1
            owner.paths.append(path)
        status, headers, body = owner.route(path)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class _Loopback:
    """A loopback HTTP origin used by one browser test."""

    host = "127.0.0.1"

    def __init__(
        self, role: str, route: Callable[[str], tuple[int, dict[str, str], bytes]]
    ) -> None:
        self.role = role
        self.route = route
        self.requests = 0
        self.paths: list[str] = []
        self.lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.owner = self  # type: ignore[attr-defined]
        self.port = int(self._server.server_address[1])
        self._thread: threading.Thread | None = None

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def url(self, path: str = "/") -> str:
        return f"{self.base}{path}"

    def start(self) -> "_Loopback":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name=f"lease-live-{self.role}",
                daemon=True,
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join(timeout=2.0)
            self._thread = None
        self._server.server_close()


def _html(body: str, *, cookie: str | None = None) -> tuple[int, dict[str, str], bytes]:
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
    }
    if cookie:
        headers["Set-Cookie"] = cookie
    return 200, headers, body.encode("utf-8")


def _not_found() -> tuple[int, dict[str, str], bytes]:
    return 404, {"Content-Type": "text/plain; charset=utf-8"}, b"not found"


def _local_get(server: _Loopback, path: str) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(server.host, server.port, timeout=8)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def _page_value(frame: object, name: str) -> Any:
    """Read a page-main-world global through Firefox's wrappedJSObject."""
    return frame.evaluate(
        "(name) => { const w = window.wrappedJSObject || window;"
        " return w ? w[name] : undefined; }",
        name,
    )


def _wait_value(read: Callable[[], Any], timeout: float = 5.0,
                interval: float = 0.05) -> Any:
    """Poll *read* until truthy or the deadline; never sleeps unbounded."""
    deadline = time.monotonic() + timeout
    latest: Any = None
    while time.monotonic() < deadline:
        try:
            latest = read()
        except Exception:  # a frame/popup may still be navigating or closed
            latest = None
        if latest:
            return latest
        time.sleep(interval)
    return latest


class _Flow:
    """One real browser context plus the daemon-side session objects."""

    def __init__(
        self,
        *,
        session: Any,
        state: Any,
        context: Any,
        opener: Any,
        opener_id: int,
        external: list[str],
    ) -> None:
        self.session = session
        self.state = state
        self.context = context
        self.opener = opener
        self.opener_id = opener_id
        self.external = external

    @property
    def watcher(self) -> Any:
        return self.state.challenge_watcher


@unittest.skipUnless(
    os.environ.get("CAMOUFOX_CHALLENGE_LEASE_LIVE") == "1",
    "set CAMOUFOX_CHALLENGE_LEASE_LIVE=1 with a camoufox interpreter to run",
)
class ChallengeLeaseLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:  # pragma: no cover - opt-in only
            raise RuntimeError(
                f"camoufox is not importable in this interpreter: {exc}"
            ) from exc
        # The browser is shared; every test gets a fresh context and session.
        cls._camoufox = Camoufox(headless=True, canvas_noise=False)
        cls.browser = cls._camoufox.__enter__()
        cls.popup_server = _Loopback("popup", cls._popup_route).start()
        cls.opener_server = _Loopback(
            "opener", cls._opener_route
        ).start()
        cls.opener_url = cls.opener_server.url("/")
        cls.popup_url = cls.popup_server.url(POPUP_PATH)
        # A committed DOM phase after one observation keeps the chain bounded
        # to real browser latency; the quiet-window behaviour itself is
        # covered by the unit and phase-live tests.
        cls._quiet = mock.patch.dict(
            os.environ, {"CAMOUFOX_PHASE_QUIET_MS": "0"}
        )
        cls._quiet.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._quiet.stop()
        cls.opener_server.stop()
        cls.popup_server.stop()
        with contextlib.suppress(Exception):
            cls._camoufox.__exit__(None, None, None)

    @classmethod
    def _opener_route(cls, path: str) -> tuple[int, dict[str, str], bytes]:
        if path == "/":
            return _html(
                opener_html(cls.popup_url),
                cookie="opener_session=live-cookie-value; Path=/; HttpOnly",
            )
        return _not_found()

    @classmethod
    def _popup_route(cls, path: str) -> tuple[int, dict[str, str], bytes]:
        if path == POPUP_PATH:
            return _html(popup_html())
        if path == CAPTCHA_PATH:
            return _html(frame_html())
        return _not_found()

    # -- harness ---------------------------------------------------------
    def _guard(self, external: list[str]) -> Callable[[Any], None]:
        def route(request: Any) -> None:
            url = request.request.url
            if url == VENDOR_URL:
                # A real vendor URL fulfilled from the local popup origin:
                # the browser sees a challenge host, the wire sees loopback.
                status, body = _local_get(self.popup_server, CAPTCHA_PATH)
                if status == 200:
                    request.fulfill(
                        status=200,
                        content_type="text/html; charset=utf-8",
                        body=body,
                    )
                else:
                    request.abort()
                return
            if url.startswith(
                ("http://127.0.0.1:", "http://localhost:", "data:", "about:",
                 "blob:")
            ):
                request.continue_()
                return
            external.append(url)
            request.abort()

        return route

    def _new_flow(self) -> _Flow:
        external: list[str] = []
        context = self.browser.new_context(viewport={"width": 1280, "height": 800})
        self.addCleanup(context.close)
        context.route("**/*", self._guard(external))

        opener = context.new_page()
        opener.goto(self.opener_url, wait_until="domcontentloaded")

        session = SESSION.Session()
        session.context = context
        state = SESSION.ContextState("default", "default", context)
        state.pages = session.pages
        state.next_page_id = session.next_page_id
        state.active_id = session.active_id
        session.contexts["default"] = state
        session.current_context_id = "default"
        # Register the opener's popup listener and the context page listener
        # before any popup can exist.
        SESSION._install_challenge_events(session, state)
        SESSION._bind_challenge_pages(session, state.challenge_watcher)
        opener_id = next(
            pid for pid, page in session.pages.items() if page is opener
        )
        session.active_id = opener_id
        state.active_id = opener_id
        return _Flow(
            session=session,
            state=state,
            context=context,
            opener=opener,
            opener_id=opener_id,
            external=external,
        )

    def _dispatch(self, flow: _Flow, message: dict[str, Any]) -> dict[str, Any]:
        with mock.patch.object(SESSION, "touch_activity", lambda: None):
            return SESSION._dispatch(
                flow.session, json.dumps(message).encode("utf-8")
            )

    def _observe_opener_until(
        self, flow: _Flow, phase: str, timeout: float = 8.0
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        latest: dict[str, Any] = {}
        while time.monotonic() < deadline:
            SESSION._refresh_challenge_observations(
                flow.session,
                opener_id=flow.opener_id,
                include_opener=True,
            )
            latest = flow.watcher.page_state(flow.opener_id)
            if latest.get("committed") and latest.get("phase") == phase:
                return latest
            time.sleep(0.05)
        self.fail(f"opener never committed {phase!r}: {latest}")

    @staticmethod
    def _challenge_frame(popup: Any) -> Any:
        for frame in popup.frames:
            with contextlib.suppress(Exception):
                if "hcaptcha.com" in str(frame.url or ""):
                    return frame
        raise AssertionError("the popup has no vendor challenge frame")

    @staticmethod
    def _close_popup(popup: Any) -> bool:
        # The visible button is the human close path; a closed target during
        # the click is the expected result, so it is not an error.
        with contextlib.suppress(Exception):
            popup.click("#close", timeout=3000)
        if not _wait_value(lambda: popup.is_closed(), timeout=3.0):
            with contextlib.suppress(Exception):
                popup.evaluate(
                    "() => { const b = document.getElementById('close');"
                    " if (b) b.click(); }"
                )
        if not _wait_value(lambda: popup.is_closed(), timeout=3.0):
            popup.close()
            _wait_value(lambda: popup.is_closed(), timeout=2.0)
        return bool(popup.is_closed())

    # -- tests -----------------------------------------------------------
    def test_popup_lease_click_solve_and_same_context_resume(self) -> None:
        flow = self._new_flow()
        opener = flow.opener
        opener.evaluate(
            "() => localStorage.setItem('live-storage', 'keep-me')"
        )
        cookies = {
            item["name"]: item["value"]
            for item in flow.context.cookies()
        }
        self.assertEqual(cookies.get("opener_session"), "live-cookie-value")

        initial = self._observe_opener_until(flow, "login_wall")
        self.assertTrue(initial["committed"], initial)

        # A real agent gesture: the daemon notes the action before the click,
        # then Playwright's trusted click runs window.open.
        flow.watcher.note_action(flow.opener_id, "click")
        opener.click("#open-popup")

        waited = self._dispatch(
            flow,
            {
                "cmd": "wait-session",
                "for": "challenge",
                "opener_id": flow.opener_id,
                "timeout": 8000,
            },
        )
        self.assertTrue(waited["ok"], waited)
        self.assertFalse(waited["deadline_exceeded"], waited)
        self.assertTrue(waited["challenge_pending"], waited)
        self.assertEqual(waited["confidence"], "exact", waited)
        self.assertEqual(waited["state"], "open", waited)
        ticket_id = waited["challenge_id"]
        popup_id = waited["page_id"]
        self.assertNotEqual(popup_id, flow.opener_id)
        popup = flow.session.pages[popup_id]
        self.assertIs(popup.opener(), opener)
        self.assertFalse(popup.is_closed())

        # The opener is gated while the ticket is open, and the failed command
        # never reaches the page (so it cannot open another popup).
        blocked = self._dispatch(
            flow, {"cmd": "click", "id": flow.opener_id, "ref": "e1"}
        )
        self.assertFalse(blocked["ok"], blocked)
        self.assertEqual(blocked["error"], "challenge_active")
        self.assertEqual(blocked["challenge_id"], ticket_id)
        self.assertEqual(blocked["challenge_state"], "open")
        self.assertEqual(blocked["target_page_id"], popup_id)
        self.assertEqual(len(flow.context.pages), 2)

        attached = self._dispatch(
            flow,
            {
                "cmd": "attach-challenge",
                "challenge_id": ticket_id,
                "viewport": {"w": 1280, "h": 800},
            },
        )
        self.assertTrue(attached["ok"], attached)
        self.assertEqual(attached["lease_scope"], "popup")
        self.assertEqual(attached["confidence"], "exact")
        self.assertEqual(attached["page_id"], popup_id)
        self.assertTrue(attached["lease_grant"])
        self.assertEqual(attached["surface_id"],
                         attached["surface"]["surface_id"])
        surface = attached["surface"]
        surface_id = attached["surface_id"]
        lease = attached["lease_grant"]

        nodes = list(CM.iter_nodes(surface["nodes"]))
        button = next(n for n in nodes if n.get("text") == "I am human")
        canvas = next(n for n in nodes if n["tag"] == "canvas")
        answer = next(n for n in nodes if n["tag"] == "input")
        self.assertGreater(button["rect"]["w"], 0)
        self.assertGreater(button["rect"]["h"], 0)
        self.assertEqual(canvas["opaque"], "canvas")
        self.assertNotIn("children", canvas)
        self.assertNotIn("text", canvas)
        self.assertIsNotNone(answer["node_id"])

        frame = self._challenge_frame(popup)
        click_event = {
            "kind": "click",
            "node_id": button["node_id"],
            "rel_x": button["rect"]["w"] / 2,
            "rel_y": button["rect"]["h"] / 2,
        }

        # A wrong page and a wrong lease are rejected before any input.
        denied_page = self._dispatch(
            flow,
            {
                "cmd": "challenge-input",
                "id": flow.opener_id,
                "surface_id": surface_id,
                "lease_token": lease,
                "challenge_id": ticket_id,
                **click_event,
            },
        )
        self.assertFalse(denied_page["ok"], denied_page)
        self.assertEqual(denied_page["error"], "challenge_page_mismatch")
        denied_token = self._dispatch(
            flow,
            {
                "cmd": "challenge-input",
                "id": popup_id,
                "surface_id": surface_id,
                "lease_token": "wrong-lease-token",
                "challenge_id": ticket_id,
                **click_event,
            },
        )
        self.assertFalse(denied_token["ok"], denied_token)
        self.assertIn(
            denied_token["error"],
            ("challenge_lease_required", "challenge_lease_invalid"),
        )
        self.assertFalse(_page_value(frame, "__clicked") or 0)

        clicked = self._dispatch(
            flow,
            {
                "cmd": "challenge-input",
                "id": popup_id,
                "surface_id": surface_id,
                "lease_token": lease,
                "challenge_id": ticket_id,
                **click_event,
            },
        )
        self.assertTrue(clicked["ok"], clicked)
        self.assertEqual(clicked["mode"], "trusted")
        self.assertEqual(
            _wait_value(lambda: _page_value(frame, "__clicked")), 1
        )
        self.assertIs(_page_value(frame, "__trusted"), True)
        self.assertIs(_page_value(frame, "__solved"), True)
        token = _wait_value(
            lambda: popup.evaluate(
                "() => document.getElementById('h-captcha-response').value"
            )
        )
        self.assertTrue(token)

        # The ticket lease path refreshes token evidence while the popup is
        # still open; a closed popup alone is not enough for solve.
        listed = self._dispatch(flow, {"cmd": "list-challenges"})
        ticket = flow.watcher.get(ticket_id)
        self.assertTrue(ticket.token_present)
        self.assertEqual(ticket.state, "verifying")
        self.assertTrue(
            any(item["challenge_id"] == ticket_id
                for item in listed["tickets"] if item["token_present"])
        )

        self.assertTrue(self._close_popup(popup))
        # The real production path: the first challenge-solved call arrives
        # while the opener is still the login wall.  It must not resolve and
        # must keep the gate closed.
        rejected = self._dispatch(
            flow,
            {
                "cmd": "challenge-solved",
                "challenge_id": ticket_id,
                "lease_token": lease,
            },
        )
        self.assertFalse(rejected["ok"], rejected)
        self.assertFalse(rejected["resolved"])
        self.assertFalse(rejected["resumed"])
        self.assertEqual(rejected["error"], "challenge_not_resolved")
        self.assertEqual(rejected["reason"], "opener_not_resumed")
        self.assertIn("opener_not_resumed", rejected["missing"])
        self.assertEqual(rejected["opener_phase"], "login_wall")
        self.assertTrue(rejected["opener_committed"])
        self.assertEqual(rejected["state"], "verifying")
        self.assertGreater(rejected["retry_after_ms"], 0)
        self.assertFalse(flow.watcher.get(ticket_id).final)
        still_gated = flow.watcher.gate("click", flow.opener_id)
        self.assertIsNotNone(still_gated)
        self.assertEqual(still_gated["error"], "challenge_active")

        # A bounded retry; every call re-observes the opener, and as soon as
        # the resumed document is committed ready the ticket resolves.
        retry_s = rejected["retry_after_ms"] / 1000.0
        deadline = time.monotonic() + 8.0
        solved: dict[str, Any] = {}
        attempts = 0
        while time.monotonic() < deadline:
            time.sleep(retry_s)
            attempts += 1
            solved = self._dispatch(
                flow,
                {
                    "cmd": "challenge-solved",
                    "challenge_id": ticket_id,
                    "lease_token": lease,
                },
            )
            if solved.get("ok"):
                break
            self.assertFalse(solved.get("resumed"))
            self.assertEqual(solved.get("reason"), "opener_not_resumed")
        self.assertGreaterEqual(attempts, 1)
        self.assertTrue(solved.get("ok"), solved)
        self.assertEqual(solved["state"], "resolved")
        self.assertTrue(solved["resumed"])
        self.assertTrue(solved["gate_open"])
        self.assertFalse(solved["save_context_state_required"])
        self.assertEqual(solved["resume_mode"], "same_context")
        self.assertTrue(solved["token_present"])
        self.assertTrue(solved["popup_closed"])
        self.assertEqual(solved["opener_phase"], "ready")
        self.assertTrue(solved["opener_committed"])
        self.assertIsNotNone(flow.watcher.last_resumed)

        ready = self._dispatch(
            flow,
            {
                "cmd": "wait-session",
                "for": "ready",
                "opener_id": flow.opener_id,
                "timeout": 2000,
            },
        )
        self.assertTrue(ready["ok"], ready)
        self.assertTrue(ready["ready"], ready)
        self.assertTrue(ready["settled"], ready)
        self.assertTrue(ready["resumed"], ready)
        self.assertEqual(ready["challenge_id"], ticket_id)

        # The original tab is untouched: no close, no burn, cookie and
        # storage intact, and the gate is open again.
        self.assertFalse(opener.is_closed())
        self.assertTrue(popup.is_closed())
        self.assertEqual(opener.url, self.opener_url)
        self.assertTrue(opener.locator("#done").is_visible())
        self.assertEqual(opener.locator("#login-form").count(), 0)
        self.assertIsNone(flow.watcher.gate("click", flow.opener_id))
        self.assertFalse(flow.watcher.active_tickets())
        cookies = {
            item["name"]: item["value"]
            for item in flow.context.cookies()
        }
        self.assertEqual(cookies.get("opener_session"), "live-cookie-value")
        self.assertEqual(
            opener.evaluate("() => localStorage.getItem('live-storage')"),
            "keep-me",
        )
        self.assertEqual(flow.external, [])
        self.assertIn(CAPTCHA_PATH, self.popup_server.paths)

    def test_popup_without_opener_stays_unlinked(self) -> None:
        flow = self._new_flow()
        # context.new_page() has no opener() and no agent action recorded.
        popup = flow.context.new_page()
        popup.goto(self.popup_url, wait_until="domcontentloaded")
        self.assertIsNone(popup.opener())

        deadline = time.monotonic() + 8.0
        ticket: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            listed = self._dispatch(flow, {"cmd": "list-challenges"})
            self.assertTrue(listed["ok"], listed)
            rows = [
                item for item in listed["tickets"]
                if item["page_id"] != flow.opener_id
            ]
            if rows and rows[0]["state"] == "open":
                ticket = rows[0]
                break
            time.sleep(0.05)
        self.assertIsNotNone(ticket, "the unlinked popup challenge never opened")
        assert ticket is not None
        self.assertEqual(ticket["confidence"], "unlinked")
        self.assertEqual(ticket["opener_id"], None)

        attached = self._dispatch(
            flow, {"cmd": "attach-challenge", "challenge_id": ticket["challenge_id"]}
        )
        self.assertFalse(attached["ok"], attached)
        self.assertEqual(attached["error"], "challenge_unlinked")
        live = flow.watcher.get(ticket["challenge_id"])
        self.assertIsNotNone(live)
        self.assertNotIn(live.state, ("leased", "verifying", "resolved"))
        self.assertIsNone(live.lease_token)

        # An unlinked popup must not freeze the opener it does not belong to.
        self.assertIsNone(flow.watcher.gate("click", flow.opener_id))
        still_open = self._dispatch(
            flow, {"cmd": "click", "id": flow.opener_id, "ref": "e1"}
        )
        self.assertNotEqual(still_open.get("error"), "challenge_active")
        self.assertFalse(flow.opener.is_closed())
        self.assertFalse(popup.is_closed())
        self.assertEqual(flow.external, [])


if __name__ == "__main__":
    unittest.main()
