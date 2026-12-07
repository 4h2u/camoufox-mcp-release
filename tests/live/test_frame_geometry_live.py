"""Opt-in live proof for the nested/closed-shadow frame geometry resolver.

The top-level loopback page defines a custom element with a **closed** shadow
root.  Inside that shadow root sits an outer iframe (4 px border, CSS
``transform: scale(.95)``); inside the outer iframe sits the vendor challenge
iframe, deliberately larger than the outer viewport so the resolver has to
clip it.  The top-level document also has a 0x0 vendor iframe sibling.  Both
vendor URLs are fulfilled from the local server, so no external request is
made.

The test proves, against a real Camoufox/Firefox:

* discovery finds the nested vendor frame and skips the 0x0 sibling;
* the frame box is the intersection of the projected ``:root`` box with the
  outer frame and the viewport, not the full child area;
* the mapped node point matches the browser's own ``locator.bounding_box()``
  ground truth within one pixel (scale and local root origin included);
* an overlay *inside the closed shadow root* is rejected by the parent hit
  test (the closed host alone is not accepted blindly);
* the **rendered mirror client** receives a real pointer event and lands the
  click exactly on the button inside the nested frame (``isTrusted``), with no
  external request.

It is deliberately not collected by ``tests/run_all.sh``.  Run it with::

    CAMOUFOX_FRAME_GEOMETRY_LIVE=1 \\
    CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \\
    python3 -m unittest -v tests.live.test_frame_geometry_live
"""

from __future__ import annotations

import importlib.util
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
if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))


def load_cm() -> Any:
    spec = importlib.util.spec_from_file_location(
        "challenge_mirror_frame_live", CONNECT / "challenge_mirror.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load challenge_mirror.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CM: Any = load_cm()

CAPTCHA_URL = "https://newassets.hcaptcha.com/captcha/v1/local"
VENDOR_PREFIX = "https://newassets.hcaptcha.com/"


def top_page() -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Closed host</title></head>
<body style="margin:8px;font:14px sans-serif">
<h1>Nested frame</h1>
<x-closed-host id="host"></x-closed-host>
<iframe id="zero" src="{CAPTCHA_URL}?zero=1"
        style="width:0;height:0;border:0;position:absolute"></iframe>
<script>
customElements.define('x-closed-host', class extends HTMLElement {{
  constructor() {{
    super();
    this.style.cssText =
      'position:relative;display:block;width:480px;height:420px';
    const root = this.attachShadow({{mode: 'closed'}});
    const frame = document.createElement('iframe');
    frame.id = 'outer';
    frame.src = '/outer';
    frame.style.cssText = 'width:480px;height:400px;border:4px solid #333;' +
      'background:#fff;transform:scale(.95);transform-origin:0 0;display:block';
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:absolute;inset:0;z-index:2;' +
      'background:rgba(0,0,0,0.01);display:none';
    root.appendChild(frame);
    root.appendChild(overlay);
    window.__setClosedOverlay = function (on) {{
      overlay.style.display = on ? 'block' : 'none';
    }};
  }}
}});
</script>
</body></html>"""


def outer_page() -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Outer</title>
<style>
html {{ margin: 40px; background: #eee; }}
body {{ margin: 0; font: 14px sans-serif; }}
iframe {{ width: 560px; height: 220px; border: 2px solid #666;
          display: block; }}
</style></head><body>
<iframe id="inner" src="{CAPTCHA_URL}?inner=1"></iframe>
</body></html>"""


def captcha_page() -> str:
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Human check</title>
<style>
html { margin: 30px; background: #fff; }
body { margin: 0; font: 14px sans-serif; color: #111; }
h1 { margin: 0 0 6px; font-size: 16px; }
#solve { display: block; margin: 6px 0 10px 120px; padding: 10px 18px;
         font-size: 14px; }
.tall { height: 700px; }
</style></head><body>
<h1>Verify</h1>
<button id="solve">I am human</button>
<div class="tall"></div>
<script>
document.getElementById('solve').addEventListener('click', function (event) {
  window.__clicked = (window.__clicked || 0) + 1;
  window.__trusted = event.isTrusted;
  const rect = event.currentTarget.getBoundingClientRect();
  window.__click_local = {
    x: event.clientX, y: event.clientY,
    cx: rect.x + rect.width / 2, cy: rect.y + rect.height / 2
  };
});
</script>
</body></html>"""


class _LoopbackServer:
    def __init__(self) -> None:
        self.requests: list[str] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._thread: threading.Thread | None = None

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = self.path
                owner.requests.append(path)
                if path.startswith("/captcha"):
                    body = captcha_page()
                elif path.startswith("/outer"):
                    body = outer_page()
                else:
                    body = top_page()
                encoded = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        return Handler

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def start(self) -> "_LoopbackServer":
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._server.server_close()


class _BrowserBridge:
    """Run mirror input callbacks on the thread that owns the Playwright page."""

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
        if not job["done"].wait(15.0):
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


def _wait(page: object, predicate: Callable[[], Any], timeout: float = 10.0) -> Any:
    deadline = time.monotonic() + timeout
    latest = None
    while time.monotonic() < deadline:
        try:
            latest = predicate()
        except Exception:
            latest = None
        if latest:
            return latest
        page.wait_for_timeout(100)  # type: ignore[attr-defined]
    return latest


def _page_value(frame: object, name: str) -> Any:
    """Read a page-main-world global through Firefox's wrappedJSObject."""
    return frame.evaluate(
        "(name) => { const w = window.wrappedJSObject || window;"
        " return w ? w[name] : undefined; }",
        name,
    )


def _nodes_by_text(surface: dict[str, Any], text: str) -> list[dict[str, Any]]:
    return [
        node for node in CM.iter_nodes(surface.get("nodes"))
        if node.get("text") == text
    ]


def _stage_rect(mirror: object) -> dict[str, float] | None:
    return mirror.evaluate(  # type: ignore[attr-defined]
        """() => {
          const host = document.getElementById('mirror');
          if (!host || !host.shadowRoot) return null;
          const stage = host.shadowRoot.querySelector('.stage');
          if (!stage) return null;
          const r = stage.getBoundingClientRect();
          return {x: r.x, y: r.y, w: r.width, h: r.height};
        }"""
    )


def _stage_point(surface: dict[str, Any], node: dict[str, Any]) -> tuple[float, float]:
    """Mirror-stage coordinates of the node centre, using the client formula."""
    frame = surface["frame_box"]
    origin = surface["frame_root_box"]
    scale = surface["frame_scale"]
    local = surface["frame_local_origin"]
    rect = node["rect"]
    shift_x = origin["x"] - frame["x"]
    shift_y = origin["y"] - frame["y"]
    x = shift_x + (rect["x"] - local["x"]) * scale["x"] + rect["w"] * scale["x"] / 2
    y = shift_y + (rect["y"] - local["y"]) * scale["y"] + rect["h"] * scale["y"] / 2
    return x, y


@unittest.skipUnless(
    os.environ.get("CAMOUFOX_FRAME_GEOMETRY_LIVE") == "1",
    "set CAMOUFOX_FRAME_GEOMETRY_LIVE=1 with a camoufox interpreter to run",
)
class FrameGeometryLiveTests(unittest.TestCase):
    def test_nested_closed_shadow_frame_is_found_and_clicked(self) -> None:
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:  # pragma: no cover - opt-in only
            self.fail(f"camoufox is not importable in this interpreter: {exc}")

        server = _LoopbackServer().start()
        self.addCleanup(server.stop)
        external: list[str] = []

        with Camoufox(headless=True, canvas_noise=False) as browser:
            context = browser.new_context(
                viewport={"width": 1280, "height": 900}
            )

            def guard(route: Any) -> None:
                url = route.request.url
                if url.startswith(VENDOR_PREFIX):
                    route.fulfill(
                        status=200,
                        content_type="text/html; charset=utf-8",
                        body=captcha_page().encode("utf-8"),
                    )
                    return
                if url.startswith(("http://127.0.0.1:", "data:", "about:")):
                    route.continue_()
                    return
                external.append(url)
                route.abort()

            context.route("**/*", guard)
            page = context.new_page()
            page.goto(server.url, wait_until="domcontentloaded")

            def vendor_frames() -> list[Any]:
                return [
                    frame for frame in page.frames
                    if (frame.url or "").startswith(VENDOR_PREFIX)
                ]

            self.assertIsNotNone(
                _wait(page, lambda: len(vendor_frames()) >= 2),
                "the nested and 0x0 vendor frames never appeared",
            )
            inner = next(
                frame for frame in vendor_frames() if "inner=1" in frame.url
            )
            zero = next(
                frame for frame in vendor_frames() if "zero=1" in frame.url
            )
            outer = inner.parent_frame
            self.assertIsNotNone(outer)
            self.assertIsNot(outer, page.main_frame)

            # Discovery: the visible nested frame is found although the 0x0
            # sibling comes first in page.frames; it is skipped, not fatal.
            rows = _wait(
                page,
                lambda: CM.discover_frames(page)["frames"] or None,
            )
            self.assertIsNotNone(rows, "no visible challenge frame discovered")
            assert rows is not None
            self.assertEqual(len(rows), 1, rows)
            row = rows[0]
            inner_index = list(page.frames).index(inner)
            self.assertEqual(row["frame_id"], f"frame-{inner_index}")
            self.assertEqual(row["depth"], 2)
            self.assertEqual(row["source"], ":root")
            self.assertTrue(row["stable"])
            self.assertEqual(row["stable_samples"], 2)
            self.assertEqual(len(row["owner_chain"]), 2)
            self.assertTrue(row["visible"])

            # Real ancestor clipping: the child iframe is larger than the
            # outer frame, so the reported box must be smaller than its root
            # box and equal to the projected intersection.
            outer_box = outer.locator(":root").bounding_box()
            self.assertIsNotNone(outer_box)
            assert outer_box is not None
            outer_element_box = outer.frame_element().bounding_box()
            self.assertIsNotNone(outer_element_box)
            assert outer_element_box is not None
            viewport = {"x": 0.0, "y": 0.0, "w": 1280.0, "h": 900.0}
            expected = CM._intersect_boxes(
                row["root_box"],
                CM._normalize_box(outer_box),
            )
            expected = CM._intersect_boxes(
                expected, CM._normalize_box(outer_element_box)
            )
            inner_element_box = inner.frame_element().bounding_box()
            self.assertIsNotNone(inner_element_box)
            assert inner_element_box is not None
            expected = CM._intersect_boxes(
                expected, CM._normalize_box(inner_element_box)
            )
            expected = CM._intersect_boxes(expected, viewport)
            assert expected is not None
            for key in ("x", "y", "w", "h"):
                self.assertAlmostEqual(
                    row["box"][key], expected[key], delta=1.0,
                    msg=f"frame_box {key}",
                )
            self.assertLess(row["box"]["w"], row["root_box"]["w"] - 5)
            self.assertLess(row["box"]["h"], row["root_box"]["h"] - 5)

            all_rows = CM.discover_frames(page, include_hidden=True)["frames"]
            zero_index = list(page.frames).index(zero)
            zero_rows = [
                item for item in all_rows
                if item["frame_id"] == f"frame-{zero_index}"
            ]
            self.assertEqual(len(zero_rows), 1, all_rows)
            self.assertFalse(zero_rows[0]["visible"])
            self.assertEqual(zero_rows[0]["error_code"], "frame_not_visible")
            visible_ids = [item["frame_id"] for item in all_rows
                           if item["visible"]]
            self.assertEqual(visible_ids, [row["frame_id"]])

            frame, index = CM.resolve_frame(page, row["frame_id"])
            self.assertIs(frame, inner)
            self.assertEqual(index, inner_index)

            def capturable() -> dict[str, Any] | None:
                try:
                    surface = CM.capture_surface(
                        page, inner, frame_id=row["frame_id"],
                        frame_index=inner_index,
                    )
                except Exception:
                    return None
                if _nodes_by_text(surface, "I am human"):
                    return surface
                return None

            surface = _wait(page, capturable)
            self.assertIsNotNone(surface, "the nested surface never serialised")
            assert surface is not None
            self.assertEqual(surface["depth"], 2)
            self.assertEqual(surface["source"], ":root")
            self.assertTrue(surface["stable"])
            self.assertAlmostEqual(
                surface["frame_scale"]["x"], 0.95, delta=0.02
            )
            self.assertAlmostEqual(
                surface["frame_scale"]["y"], 0.95, delta=0.02
            )
            self.assertNotEqual(surface["frame_local_origin"], {"x": 0.0, "y": 0.0})
            self.assertEqual(surface["content_offset"],
                             {"x": 0.0, "y": 0.0, "w": 0.0, "h": 0.0})
            self.assertEqual(surface["frame_box"], row["box"])

            button = _nodes_by_text(surface, "I am human")[0]
            rect = button["rect"]
            rel_x = rect["w"] / 2.0
            rel_y = rect["h"] / 2.0
            mapped, error = CM.map_point(surface, button["node_id"],
                                         rel_x, rel_y)
            self.assertIsNone(error)
            assert mapped is not None
            # Ground truth from the browser itself: the top-level box of the
            # real DOM node.  A missing scale, a missing local root origin or
            # any extra ancestor offset moves the mapped point by more than
            # the 1 px tolerance.
            truth = inner.locator("#solve").bounding_box()
            assert truth is not None
            self.assertAlmostEqual(
                mapped["x"], truth["x"] + truth["width"] / 2.0, delta=1.0
            )
            self.assertAlmostEqual(
                mapped["y"], truth["y"] + truth["height"] / 2.0, delta=1.0
            )

            # An overlay inside the *same closed shadow root* is invisible to
            # document.elementFromPoint (which reports the host).  The parent
            # hit test must descend through the frame's root and reject it.
            page.evaluate(
                "(on) => { const w = window.wrappedJSObject || window;"
                " w.__setClosedOverlay(!!on); }",
                True,
            )
            try:
                blocked = CM._page_hit_test(
                    page, surface, mapped["x"], mapped["y"]
                )
            finally:
                page.evaluate(
                    "(on) => { const w = window.wrappedJSObject || window;"
                    " w.__setClosedOverlay(!!on); }",
                    False,
                )
            self.assertIsNotNone(blocked, "closed-shadow overlay was accepted")
            assert blocked is not None
            self.assertEqual(blocked["error_code"], "page_hit_test_failed")

            # The real rendered mirror client: pointer events hit the overlay,
            # nodeAt inverts scale/shift, the HTTP handler maps the node once.
            bridge = _BrowserBridge(
                page, inner, row["frame_id"], inner_index, surface
            )
            mirror_server = CM.MirrorServer(
                bridge.provider, bridge.handler
            ).start()
            self.addCleanup(mirror_server.stop)
            mirror = context.new_page()
            mirror.goto(mirror_server.url, wait_until="domcontentloaded")
            stage = _wait(mirror, lambda: _stage_rect(mirror))
            self.assertIsNotNone(stage, "the mirror stage never rendered")
            assert stage is not None
            stage_x, stage_y = _stage_point(surface, button)
            mirror.mouse.click(stage["x"] + stage_x, stage["y"] + stage_y)

            clicked = 0
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                bridge.pump(0.05)
                clicked = _page_value(inner, "__clicked") or 0
                if clicked:
                    break
                mirror.wait_for_timeout(50)
            self.assertEqual(clicked, 1, "the mirror click never reached the frame")
            self.assertIs(_page_value(inner, "__trusted"), True)
            self.assertIs(_page_value(zero, "__clicked"), None)
            self.assertTrue(bridge.events)
            self.assertEqual(bridge.events[0]["kind"], "click")
            self.assertEqual(bridge.events[0]["surface_id"],
                             surface["surface_id"])
            local_click = _page_value(inner, "__click_local")
            self.assertIsInstance(local_click, dict, local_click)
            assert isinstance(local_click, dict)
            # The client sends local CSS pixels; the trusted click must land
            # on the button centre, not merely somewhere inside the frame.
            # Firefox rounds the final mouse coordinate to integer pixels, so
            # allow 2 px; the mapped point itself is within 0.01 px of the
            # browser's ground truth above.
            self.assertAlmostEqual(
                local_click["x"], local_click["cx"], delta=2.0
            )
            self.assertAlmostEqual(
                local_click["y"], local_click["cy"], delta=2.0
            )

            rendered = CM.render_mirror_html(surface, input_path=None)
            self.assertIn("I am human", rendered)
            self.assertIn("surface-data", rendered)

            self.assertEqual(external, [], f"external requests: {external}")
            self.assertTrue(any(path == "/" for path in server.requests))
            self.assertTrue(any(path.startswith("/outer")
                                for path in server.requests))
            self.assertFalse(page.is_closed())


if __name__ == "__main__":
    unittest.main()
