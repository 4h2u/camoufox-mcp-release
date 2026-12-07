"""Opt-in live proof for the challenge DOM mirror.

Three loopback origins (opener, auth, captcha body) are served by local
``ThreadingHTTPServer`` instances.  The captcha iframe has a vendor URL
(``newassets.hcaptcha.com``) and is fulfilled from the local captcha server by
a Playwright route; no external request is made (every non-loopback page
request is aborted and recorded).  It contains a DOM button, a covered button,
a canvas, an open shadow root and a closed shadow host.

The test builds a surface, renders the mirror HTML inside a real page, sends a
click through :class:`challenge_mirror.MirrorServer` and verifies the trusted
input landed in the real iframe (``window.__clicked`` and
``event.isTrusted``), not in a synthetic DOM event.  The covered button proves
the in-frame hit test, a text field proves the focus-gated keyboard path, and
the canvas/closed shadow root stay opaque.

It is deliberately not collected by ``tests/run_all.sh``.  Run it explicitly
with an interpreter that has the ``camoufox`` package::

    CAMOUFOX_CHALLENGE_MIRROR_LIVE=1 \\
    CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \\
    python3 -m unittest discover -s tests/live \\
        -p 'test_challenge_mirror_live.py' -v
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import queue
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
CONNECT = ROOT / "opt" / "connect"
CM_PATH = CONNECT / "challenge_mirror.py"
if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))


def load_cm() -> Any:
    spec = importlib.util.spec_from_file_location(
        "challenge_mirror_live", CM_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {CM_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CM: Any = load_cm()

CAPTCHA_URL = "https://newassets.hcaptcha.com/captcha/v1/local"
CAPTCHA_FETCH_PATH = "/captcha"


def opener_page(captcha_url: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Opener</title></head>
<body style="margin:8px;font:14px sans-serif">
<h1>Opener</h1>
<iframe id="challenge" src="{captcha_url}" width="460" height="430"
        style="border:2px solid #333;background:#fff"></iframe>
</body></html>"""


def auth_page() -> str:
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Auth</title></head>
<body style="margin:8px;font:14px sans-serif">
<h1>Auth</h1>
<form><input name="username" autocomplete="username">
<button type="button">Sign in</button></form>
</body></html>"""


def captcha_page() -> str:
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Human check</title>
<style>
body { margin: 8px; font: 14px sans-serif; background: #fff; color: #111; }
#solve { display: block; margin: 6px 0 10px; padding: 9px 16px; font-size: 14px; }
#answer { display: block; margin: 8px 0; padding: 5px 7px; font-size: 14px;
          border: 1px solid #444; }
#cv { display: block; border: 1px solid #333; }
#open-host, #closed-host { display: block; margin-top: 8px; }
</style></head>
<body>
<h1>Verify</h1>
<button id="solve">I am human</button>
<canvas id="cv" width="80" height="40"></canvas>
<input id="answer" type="text" placeholder="answer" autocomplete="off">
<div id="cover-wrap" style="position:relative;width:180px;height:36px;margin:8px 0">
  <button id="covered" style="position:absolute;inset:0">Covered</button>
  <div id="cover" style="position:absolute;inset:0;background:rgba(0,0,0,.04)"></div>
</div>
<div id="open-host"></div>
<x-closed-host id="closed-host"></x-closed-host>
<script>
document.getElementById('solve').addEventListener('click', function (event) {
  window.__clicked = (window.__clicked || 0) + 1;
  window.__trusted = event.isTrusted;
});
document.getElementById('covered').addEventListener('click', function () {
  window.__covered_clicked = (window.__covered_clicked || 0) + 1;
});
document.getElementById('answer').addEventListener('input', function (event) {
  window.__input_trusted = event.isTrusted;
});
var open = document.getElementById('open-host').attachShadow({mode: 'open'});
open.innerHTML = '<button id="shadow-btn">Shadow action</button>' +
                 '<span>shadow text</span>';
open.getElementById('shadow-btn').addEventListener('click', function (event) {
  window.__shadow_clicked = (window.__shadow_clicked || 0) + 1;
  window.__shadow_trusted = event.isTrusted;
});
var closed = document.getElementById('closed-host').attachShadow({mode: 'closed'});
closed.innerHTML = '<div>closed-secret-marker</div>';
var ctx = document.getElementById('cv').getContext('2d');
ctx.fillStyle = '#246'; ctx.fillRect(0, 0, 80, 40);
</script>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "MirrorLive/1.0"

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        owner: _LoopbackServer = self.server.owner  # type: ignore[attr-defined]
        with owner.lock:
            owner.requests += 1
            owner.paths.append(self.path)
        body = owner.body().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if owner.role == "auth":
            self.send_header(
                "Set-Cookie", "auth=secret-cookie-value; Path=/; HttpOnly"
            )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class _LoopbackServer:
    def __init__(self, role: str, body: Callable[[], str]) -> None:
        self.role = role
        self.body = body
        self.requests = 0
        self.paths: list[str] = []
        self.lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.owner = self  # type: ignore[attr-defined]
        self.port = int(self._server.server_address[1])
        self._thread: threading.Thread | None = None

    host = "127.0.0.1"

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def start(self) -> "_LoopbackServer":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name=f"mirror-live-{self.role}",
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

    @property
    def local_url(self) -> str:
        return f"http://127.0.0.1:{self.port}{CAPTCHA_FETCH_PATH}"


def _nodes_by_text(surface: dict[str, Any], text: str) -> list[dict[str, Any]]:
    return [
        node for node in CM.iter_nodes(surface.get("nodes"))
        if node.get("text") == text
    ]


def _page_value(frame: object, name: str) -> Any:
    """Read a page-main-world global through Firefox's wrappedJSObject.

    Playwright/Juggler evaluates in an isolated world in this browser build, so
    ``window.__clicked`` written by the captcha page is not visible directly;
    ``wrappedJSObject`` exposes the real page window.  Chromium has no
    wrappedJSObject, hence the fallback.
    """
    return frame.evaluate(
        "(name) => { const w = window.wrappedJSObject || window;"
        " return w ? w[name] : undefined; }",
        name,
    )


def _wait(page: object, predicate: Callable[[], Any], timeout: float = 8.0) -> Any:
    deadline = time.monotonic() + timeout
    latest = None
    while time.monotonic() < deadline:
        try:
            latest = predicate()
        except Exception:  # the frame may still be navigating
            latest = None
        if latest:
            return latest
        page.wait_for_timeout(100)  # type: ignore[attr-defined]
    return latest


def _capture(page: object, frame: object, frame_id: str,
             frame_index: int) -> dict[str, Any] | None:
    try:
        return CM.capture_surface(
            page, frame, frame_id=frame_id, frame_index=frame_index
        )
    except Exception:
        return None


def _local_get(server: Any, path: str) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(server.host, server.port, timeout=8)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def _http(server: Any, method: str, path: str,
          body: bytes | None = None) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(server.host, server.port, timeout=8)
    try:
        headers = {"Host": f"{server.host}:{server.port}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


class _BrowserBridge:
    """Run mirror callbacks on the thread that owns the Playwright page.

    Playwright's sync objects are thread-affine.  A real deployment forwards
    the mirror event to the daemon socket; this live test forwards it to the
    test thread through a queue while the HTTP worker waits.
    """

    def __init__(self, page: Any, frame: Any, frame_id: str, frame_index: int,
                 surface: dict[str, Any]) -> None:
        self.page = page
        self.frame = frame
        self.frame_id = frame_id
        self.frame_index = frame_index
        self.surface = surface
        self.jobs: queue.Queue[dict[str, Any]] = queue.Queue()
        self.events: list[dict[str, Any]] = []

    def provider(self) -> dict[str, Any]:
        return self.surface

    def handler(self, event: dict[str, Any]) -> dict[str, Any]:
        self.events.append(dict(event))
        job: dict[str, Any] = {
            "event": dict(event),
            "done": threading.Event(),
            "result": None,
        }
        self.jobs.put(job)
        if not job["done"].wait(12.0):
            return {"ok": False, "error": "browser thread timeout"}
        return job["result"] or {"ok": False, "error": "empty result"}

    def pump(self, timeout: float = 0.05) -> bool:
        try:
            job = self.jobs.get(timeout=timeout)
        except queue.Empty:
            return False
        try:
            result = CM.apply_input_from_page(self.page, job["event"])
            job["result"] = result
            if result.get("ok"):
                # Keep the next stale check fresh; this runs on the browser
                # thread, unlike the HTTP provider callback.
                try:
                    self.surface = CM.capture_surface(
                        self.page,
                        self.frame,
                        frame_id=self.frame_id,
                        frame_index=self.frame_index,
                    )
                except Exception:
                    pass
        except Exception as exc:  # noqa: BLE001
            job["result"] = {"ok": False, "error": str(exc)}
        finally:
            job["done"].set()
        return True

    def run(self, work: Callable[[], Any]) -> Any:
        result: dict[str, Any] = {}

        def worker() -> None:
            try:
                result["value"] = work()
            except Exception as exc:  # noqa: BLE001
                result["error"] = exc

        thread = threading.Thread(target=worker, name="mirror-http", daemon=True)
        thread.start()
        while thread.is_alive():
            self.pump(0.05)
        thread.join(timeout=1.0)
        if "error" in result:
            raise result["error"]
        return result.get("value")


@unittest.skipUnless(
    os.environ.get("CAMOUFOX_CHALLENGE_MIRROR_LIVE") == "1",
    "set CAMOUFOX_CHALLENGE_MIRROR_LIVE=1 with a camoufox interpreter to run",
)
class ChallengeMirrorLiveTests(unittest.TestCase):
    def test_click_and_text_land_in_the_real_cross_origin_frame(self) -> None:
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:  # pragma: no cover - opt-in only
            self.fail(f"camoufox is not importable in this interpreter: {exc}")

        captcha = _LoopbackServer("captcha", captcha_page).start()
        auth = _LoopbackServer("auth", auth_page).start()
        opener = _LoopbackServer(
            "opener", lambda: opener_page(CAPTCHA_URL)
        ).start()
        self.addCleanup(captcha.stop)
        self.addCleanup(auth.stop)
        self.addCleanup(opener.stop)

        external: list[str] = []

        with Camoufox(headless=True, canvas_noise=False) as browser:
            context = browser.new_context(viewport={"width": 1280, "height": 800})

            def guard(route: Any) -> None:
                url = route.request.url
                if url == CAPTCHA_URL:
                    # A real vendor URL, fulfilled from the local captcha
                    # server: the browser sees a challenge host, the network
                    # sees only 127.0.0.1.
                    status, body = _local_get(captcha, CAPTCHA_FETCH_PATH)
                    if status == 200:
                        route.fulfill(status=200,
                                      content_type="text/html; charset=utf-8",
                                      body=body)
                    else:
                        route.abort()
                    return
                if url.startswith("https://newassets.hcaptcha.com/"):
                    route.fulfill(status=404, content_type="text/plain",
                                  body=b"not found")
                    return
                if url.startswith(
                    ("http://127.0.0.1:", "http://localhost:", "data:",
                     "about:", "blob:")
                ):
                    route.continue_()
                else:
                    external.append(url)
                    route.abort()

            context.route("**/*", guard)
            page = context.new_page()
            page.goto(opener.url, wait_until="domcontentloaded")

            auth_tab = context.new_page()
            auth_tab.goto(auth.url, wait_until="domcontentloaded")
            auth_tab.evaluate(
                "() => localStorage.setItem('auth-secret', 'storage-secret-value')"
            )

            def wanted_surface() -> dict[str, Any] | None:
                found = CM.discover_frames(page)
                for row in found.get("frames", []):
                    if not row.get("visible"):
                        continue
                    frame, index = CM.resolve_frame(page, row["frame_id"])
                    if frame is None or index is None:
                        continue
                    surface = _capture(page, frame, row["frame_id"], index)
                    if surface and _nodes_by_text(surface, "Shadow action"):
                        return {"surface": surface, "frame": frame,
                                "frame_id": row["frame_id"], "index": index}
                return None

            ready = _wait(page, wanted_surface, timeout=10.0)
            self.assertIsNotNone(ready, "the captcha frame never became serialisable")
            assert ready is not None
            frame = ready["frame"]
            frame_id = ready["frame_id"]
            frame_index = ready["index"]

            def settled_surface() -> dict[str, Any] | None:
                first = _capture(page, frame, frame_id, frame_index)
                if not first:
                    return None
                page.wait_for_timeout(120)
                second = _capture(page, frame, frame_id, frame_index)
                if second and first["surface_id"] == second["surface_id"]:
                    return second
                return None

            settled = _wait(page, settled_surface, timeout=8.0)
            self.assertIsNotNone(settled, "the surface never became stable")
            surface = settled
            blob = json.dumps(surface, ensure_ascii=False)

            self.assertEqual(len(CM.discover_frames(page)["frames"]), 1)
            self.assertEqual(surface["frame_box"]["w"] > 0, True)
            self.assertIn("I am human", blob)
            self.assertIn("Shadow action", blob)
            self.assertIn("opaque", blob)
            self.assertNotIn("closed-secret-marker", blob)
            self.assertNotIn("secret-cookie-value", blob)
            self.assertNotIn("storage-secret-value", blob)
            canvas = next(
                node for node in CM.iter_nodes(surface["nodes"])
                if node["tag"] == "canvas"
            )
            self.assertEqual(canvas["opaque"], "canvas")
            self.assertNotIn("children", canvas)
            self.assertNotIn("text", canvas)
            closed_host = next(
                node for node in CM.iter_nodes(surface["nodes"])
                if node["tag"] == "x-closed-host"
            )
            self.assertEqual(closed_host["opaque"], "shadow")
            self.assertNotIn("children", closed_host)

            # Render the mirror HTML read-only in a real page and check the
            # shadow DOM.  The page text stays text; no script from the frame
            # is executed here.
            mirror = context.new_page()
            mirror.set_content(
                CM.render_mirror_html(surface, input_path=None),
                wait_until="domcontentloaded",
            )

            def mirrored_text() -> str:
                return mirror.evaluate(
                    "() => { const h = document.getElementById('mirror');"
                    " return h && h.shadowRoot ? h.shadowRoot.textContent : ''; }"
                ) or ""

            text = _wait(mirror, lambda: "I am human" in mirrored_text())
            self.assertTrue(text, mirrored_text()[:500])
            rendered = mirrored_text()
            self.assertIn("Shadow action", rendered)
            self.assertIn("opaque: canvas", rendered)
            self.assertNotIn("closed-secret-marker", rendered)

            bridge = _BrowserBridge(page, frame, frame_id, frame_index, surface)
            server = CM.MirrorServer(bridge.provider, bridge.handler)
            server.start()
            self.addCleanup(server.stop)

            button = _nodes_by_text(surface, "I am human")[0]
            click_event = {
                "kind": "click",
                "node_id": button["node_id"],
                "rel_x": button["rect"]["w"] / 2,
                "rel_y": button["rect"]["h"] / 2,
            }
            shadow_node = _nodes_by_text(surface, "Shadow action")[0]
            shadow_event = {
                "kind": "click",
                "node_id": shadow_node["node_id"],
                "rel_x": shadow_node["rect"]["w"] / 2,
                "rel_y": shadow_node["rect"]["h"] / 2,
            }
            covered = _nodes_by_text(surface, "Covered")[0]
            covered_event = {
                "kind": "click",
                "node_id": covered["node_id"],
                "rel_x": covered["rect"]["w"] / 2,
                "rel_y": covered["rect"]["h"] / 2,
            }
            answer = next(
                node for node in CM.iter_nodes(surface["nodes"])
                if node["tag"] == "input"
            )
            focus_event = {
                "kind": "click",
                "node_id": answer["node_id"],
                "rel_x": answer["rect"]["w"] / 2,
                "rel_y": answer["rect"]["h"] / 2,
            }
            text_event = {
                "kind": "text",
                "node_id": answer["node_id"],
                "text": "mirror-text",
            }
            frame.evaluate(
                "() => { const el = document.getElementById('answer');"
                " if (el) { el.value = ''; } }"
            )

            def post(payload: dict[str, Any]) -> tuple[int, bytes]:
                event = dict(payload)
                event["surface_id"] = bridge.surface["surface_id"]
                return _http(
                    server, "POST", server.app.prefix + "input",
                    json.dumps(event).encode("utf-8"),
                )

            def exercise() -> dict[str, tuple[int, bytes]]:
                responses: dict[str, tuple[int, bytes]] = {}
                responses["get"] = _http(server, "GET", server.app.prefix)
                stale_event = dict(click_event)
                stale_event["surface_id"] = "old"
                responses["stale"] = _http(
                    server, "POST", server.app.prefix + "input",
                    json.dumps(stale_event).encode("utf-8"),
                )
                responses["click"] = post(click_event)
                # Text before the real input has focus must not reach the
                # page-wide keyboard.
                responses["text_without_focus"] = post(text_event)
                # The browser hit test sees the covering div, not the button.
                responses["covered"] = post(covered_event)
                responses["focus"] = post(focus_event)
                responses["text"] = post(text_event)
                responses["shadow"] = post(shadow_event)
                return responses

            responses = bridge.run(exercise)
            for name in ("get", "click", "focus", "text", "shadow"):
                status, body = responses[name]
                with self.subTest(request=name):
                    self.assertEqual(status, 200, body[:500])
            status, body = responses["stale"]
            self.assertEqual(status, 409, body[:500])
            self.assertEqual(json.loads(body)["error_code"], "stale_surface")
            for name, code in (
                ("text_without_focus", "focus_required"),
                ("covered", "hit_test_failed"),
            ):
                status, body = responses[name]
                with self.subTest(request=name):
                    self.assertEqual(status, 400, body[:500])
                    self.assertEqual(json.loads(body)["error_code"], code)
            # A parent-page overlay must be caught by the top-level hit test;
            # the iframe's own elementFromPoint cannot see it.
            page.evaluate(
                "() => { const d = document.createElement('div');"
                " d.id = 'mirror-parent-overlay';"
                " d.style.cssText = 'position:fixed;inset:0;z-index:2147483647;"
                "background:rgba(0,0,0,0.01)';"
                " document.body.appendChild(d); }"
            )
            try:
                overlay_status, overlay_body = bridge.run(
                    lambda: post(click_event)
                )
            finally:
                page.evaluate(
                    "() => { const d = document.getElementById("
                    "'mirror-parent-overlay'); if (d) d.remove(); }"
                )
            self.assertEqual(overlay_status, 400, overlay_body[:500])
            self.assertEqual(
                json.loads(overlay_body)["error_code"],
                "page_hit_test_failed",
            )

            served = responses["get"][1].decode("utf-8")
            self.assertIn("surface-data", served)
            self.assertIn("I am human", served)
            self.assertNotIn("closed-secret-marker", served)
            reply = json.loads(responses["click"][1])
            self.assertTrue(reply["ok"], reply)
            self.assertEqual(reply["mode"], "trusted")
            self.assertTrue(bridge.events)
            self.assertEqual(bridge.events[0]["surface_id"], reply["surface_id"])

            clicked = _wait(
                page, lambda: _page_value(frame, "__clicked") or 0,
                timeout=4.0,
            )
            self.assertEqual(clicked, 1)
            trusted = _page_value(frame, "__trusted")
            self.assertIs(trusted, True)
            self.assertEqual(_page_value(frame, "__covered_clicked") or 0, 0)
            shadow_clicked = _wait(
                page, lambda: _page_value(frame, "__shadow_clicked") or 0,
                timeout=4.0,
            )
            self.assertEqual(shadow_clicked, 1)
            self.assertIs(_page_value(frame, "__shadow_trusted"), True)
            typed = _wait(
                page,
                lambda: frame.evaluate(
                    "() => document.getElementById('answer').value"
                ),
                timeout=4.0,
            )
            self.assertEqual(typed, "mirror-text")
            self.assertIs(_page_value(frame, "__input_trusted"), True)
            after = CM.capture_surface(
                page, frame, frame_id=frame_id, frame_index=frame_index
            )
            self.assertTrue(
                any(node["tag"] == "input"
                    for node in CM.iter_nodes(after["nodes"]))
            )

            self.assertEqual(external, [], f"external requests: {external}")
            for local in (opener, auth, captcha):
                self.assertGreater(local.requests, 0)
                self.assertTrue(all(path.startswith("/") for path in local.paths))
            self.assertIn(CAPTCHA_FETCH_PATH, captcha.paths)
            self.assertFalse(page.is_closed())


if __name__ == "__main__":
    unittest.main()
