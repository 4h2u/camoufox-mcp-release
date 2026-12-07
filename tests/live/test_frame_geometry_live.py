"""Opt-in live proof for the nested/closed-shadow frame geometry resolver.

The top-level loopback page defines a custom element with a **closed** shadow
root.  Inside that shadow root sits an outer iframe (4 px border, CSS
``transform: scale(.95)``), and inside the outer iframe sits the vendor
challenge iframe.  A second vendor iframe with a 0x0 box is a sibling in the
top document.  Both vendor URLs are fulfilled from the local loopback server,
so no external request is made.

The test proves, against a real Camoufox/Firefox:

* discovery finds the nested vendor frame and skips the 0x0 sibling instead of
  stopping at it;
* the resolver reports depth 2, ``:root`` as the source and two stable samples;
* the frame box is the browser-projected ``:root`` box clipped by the ancestor
  box and the viewport, never an ancestor-offset sum;
* the mapped node point matches the browser's own ``locator.bounding_box()``
  ground truth within one pixel, which fails for a missing scale or a
  double offset;
* a trusted click through the mirror mapping lands inside the nested frame
  (``event.isTrusted``).

It is deliberately not collected by ``tests/run_all.sh``.  Run it with::

    CAMOUFOX_FRAME_GEOMETRY_LIVE=1 \\
    CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \\
    python3 -m unittest -v tests.live.test_frame_geometry_live
"""

from __future__ import annotations

import importlib.util
import os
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
    const root = this.attachShadow({{mode: 'closed'}});
    const frame = document.createElement('iframe');
    frame.id = 'outer';
    frame.src = '/outer';
    frame.style.cssText = 'width:640px;height:520px;border:4px solid #333;' +
      'background:#fff;transform:scale(.95);transform-origin:0 0;display:block';
    root.appendChild(frame);
  }}
}});
</script>
</body></html>"""


def outer_page() -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Outer</title>
<style>
body {{ margin: 16px; font: 14px sans-serif; }}
iframe {{ width: 460px; height: 380px; border: 2px solid #666;
          display: block; }}
</style></head><body>
<h2>Outer frame</h2>
<iframe id="inner" src="{CAPTCHA_URL}?inner=1"></iframe>
</body></html>"""


def captcha_page() -> str:
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Human check</title>
<style>
body { margin: 6px; font: 14px sans-serif; background: #fff; color: #111; }
#solve { display: block; margin: 100px 0 10px 120px; padding: 10px 18px;
         font-size: 14px; }
</style></head><body>
<h1>Verify</h1>
<button id="solve">I am human</button>
<script>
document.getElementById('solve').addEventListener('click', function (event) {
  window.__clicked = (window.__clicked || 0) + 1;
  window.__trusted = event.isTrusted;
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
            self.assertIsNotNone(inner.parent_frame)
            self.assertIsNot(inner.parent_frame, page.main_frame)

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
            self.assertGreater(row["box"]["w"], 100)
            self.assertGreater(row["box"]["h"], 100)
            self.assertTrue(row["visible"])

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
            self.assertEqual(surface["content_offset"],
                             {"x": 0.0, "y": 0.0, "w": 0.0, "h": 0.0})

            button = _nodes_by_text(surface, "I am human")[0]
            rect = button["rect"]
            rel_x = rect["w"] / 2.0
            rel_y = rect["h"] / 2.0
            mapped, error = CM.map_point(surface, button["node_id"],
                                         rel_x, rel_y)
            self.assertIsNone(error)
            assert mapped is not None
            # Ground truth from the browser itself: the top-level box of the
            # real DOM node.  A missing scale or any extra ancestor offset
            # moves the mapped point by more than the 1 px tolerance.
            truth = inner.locator("#solve").bounding_box()
            assert truth is not None
            self.assertAlmostEqual(
                mapped["x"], truth["x"] + truth["width"] / 2.0, delta=1.0
            )
            self.assertAlmostEqual(
                mapped["y"], truth["y"] + truth["height"] / 2.0, delta=1.0
            )
            # The mapped point really is inside the browser's own box.
            self.assertGreaterEqual(mapped["x"], truth["x"])
            self.assertLessEqual(mapped["x"], truth["x"] + truth["width"])
            self.assertGreaterEqual(mapped["y"], truth["y"])
            self.assertLessEqual(mapped["y"], truth["y"] + truth["height"])

            reply = CM.apply_input_from_page(
                page,
                {
                    "kind": "click",
                    "frame_id": row["frame_id"],
                    "frame_index": inner_index,
                    "surface_id": surface["surface_id"],
                    "node_id": button["node_id"],
                    "rel_x": rel_x,
                    "rel_y": rel_y,
                },
            )
            self.assertTrue(reply["ok"], reply)
            self.assertEqual(reply["mode"], "trusted")
            clicked = _wait(
                page, lambda: _page_value(inner, "__clicked") or 0, timeout=4.0
            )
            self.assertEqual(clicked, 1)
            self.assertIs(_page_value(inner, "__trusted"), True)
            self.assertIs(_page_value(zero, "__clicked"), None)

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
