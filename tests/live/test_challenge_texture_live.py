"""Opt-in live proof for compositor textures of opaque challenge nodes.

A loopback opener serves an iframe whose vendor URL
(``newassets.hcaptcha.com``) is fulfilled from memory by a Playwright route;
every non-loopback request is aborted and recorded, so the run makes no
external request.  The challenge page contains:

* a canvas with a fixed red/blue pattern plus a trusted click handler,
* an animated canvas whose colour changes continuously,
* a ``<video>`` fed by ``canvas.captureStream()`` (a real video element).

The test proves that

* ``capture_surface(textures=True)`` renders every opaque node through
  ``page.screenshot(clip=...)`` only (no full-page screenshot),
* the PNG bytes really contain the drawn pattern (decoded, not trusted),
* the mirror HTML embeds the textures and the shadow DOM shows images instead
  of an ``opaque`` placeholder,
* ``GET /texture`` refreshes a visible texture through the owner thread and is
  rate-limited,
* a click on the canvas texture is delivered as trusted input to the real
  canvas.

It is deliberately not collected by ``tests/run_all.sh``.  Run it explicitly
with an interpreter that has the ``camoufox`` package::

    CAMOUFOX_CHALLENGE_TEXTURE_LIVE=1 \\
    CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \\
    python3 -m unittest discover -s tests/live \\
        -p 'test_challenge_texture_live.py' -v
"""

from __future__ import annotations

import base64
import http.client
import importlib.util
import json
import os
import queue
import struct
import sys
import threading
import time
import unittest
import zlib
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
        "challenge_mirror_texture_live", CM_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {CM_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CM: Any = load_cm()

CAPTCHA_URL = "https://newassets.hcaptcha.com/captcha/v1/texture-local"


def opener_page(captcha_url: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Opener</title></head>
<body style="margin:8px;font:14px sans-serif">
<h1>Opener</h1>
<iframe id="challenge" src="{captcha_url}" width="420" height="360"
        style="border:2px solid #333;background:#fff"></iframe>
</body></html>"""


def scaled_opener_page(captcha_url: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Scaled opener</title></head>
<body style="margin:8px;font:14px sans-serif">
<h1>Opener (scaled iframe)</h1>
<div style="transform:scale(1.25);transform-origin:0 0;width:420px;height:360px">
<iframe id="challenge" src="{captcha_url}" width="420" height="360"
        style="border:2px solid #333;background:#fff"></iframe>
</div>
</body></html>"""


CAPTCHA_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Human check</title>
<style>
body { margin: 8px; font: 14px sans-serif; background: #fff; color: #111; }
canvas, video { display: block; border: 1px solid #333; margin: 4px 0; }
#edge { position: absolute; left: -20px; top: 0; }
</style></head>
<body>
<h1>Verify</h1>
<canvas id="cv" width="120" height="60"></canvas>
<canvas id="anim" width="40" height="20"></canvas>
<video id="vid" width="80" height="40" autoplay muted playsinline></video>
<canvas id="edge" width="120" height="60"></canvas>
<div style="height:400px"></div>
<script>
var cv = document.getElementById('cv');
var ctx = cv.getContext('2d');
ctx.fillStyle = '#ff0000';
ctx.fillRect(0, 0, 60, 60);
ctx.fillStyle = '#0000ff';
ctx.fillRect(60, 0, 60, 60);
cv.addEventListener('click', function (event) {
  window.__canvas_clicked = (window.__canvas_clicked || 0) + 1;
  window.__canvas_trusted = event.isTrusted;
});
document.getElementById('edge').addEventListener('click', function (event) {
  window.__edge_clicked = (window.__edge_clicked || 0) + 1;
  window.__edge_trusted = event.isTrusted;
});
var anim = document.getElementById('anim');
var actx = anim.getContext('2d');
function tick() {
  // Continuous hue ramp: two samples 500 ms apart always differ.
  var hue = Math.floor((performance.now() / 5) % 360);
  actx.fillStyle = 'hsl(' + hue + ',100%,50%)';
  actx.fillRect(0, 0, 40, 20);
  requestAnimationFrame(tick);
}
tick();
var vid = document.getElementById('vid');
try {
  vid.srcObject = anim.captureStream(10);
  vid.play();
  window.__video_stream = true;
} catch (e) {
  window.__video_stream = 'unsupported:' + e;
}
</script>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "TextureLive/1.0"

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        owner: _Loopback = self.server.owner  # type: ignore[attr-defined]
        with owner.lock:
            owner.requests += 1
            owner.paths.append(self.path)
        body = owner.body().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class _Loopback:
    def __init__(self, body: Callable[[], str]) -> None:
        self.body = body
        self.requests = 0
        self.paths: list[str] = []
        self.lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.owner = self  # type: ignore[attr-defined]
        self.port = int(self._server.server_address[1])
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def start(self) -> "_Loopback":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name="texture-live-opener",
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


def _png_rows(png: bytes) -> tuple[int, int, int, list[bytes]]:
    """Decode a non-interlaced, 8-bit PNG into rows of channel bytes.

    A tiny dependency-free decoder keeps the live test runnable with the
    packaged Camoufox interpreter; the pixels are the point of the test.
    """
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("not a PNG")
    pos = 8
    idat = b""
    width = height = depth = color = None
    while pos < len(png):
        length = struct.unpack(">I", png[pos:pos + 4])[0]
        kind = png[pos + 4:pos + 8]
        data = png[pos + 8:pos + 8 + length]
        if kind == b"IHDR":
            width, height, depth, color = struct.unpack(">IIBB", data[:10])
        elif kind == b"IDAT":
            idat += data
        elif kind == b"IEND":
            break
        pos += 12 + length
    if depth != 8 or color not in (0, 2, 4, 6):
        raise ValueError(f"unsupported PNG depth/color {depth}/{color}")
    channels = {0: 1, 2: 3, 4: 2, 6: 4}[color]
    raw = zlib.decompress(idat)
    stride = width * channels
    rows: list[bytes] = []
    previous = bytearray(stride)
    for y in range(height):
        offset = y * (stride + 1)
        filter_type = raw[offset]
        line = bytearray(raw[offset + 1:offset + 1 + stride])
        current = bytearray(stride)
        for i in range(stride):
            left = current[i - channels] if i >= channels else 0
            up = previous[i]
            up_left = previous[i - channels] if i >= channels else 0
            value = line[i]
            if filter_type == 0:
                out = value
            elif filter_type == 1:
                out = (value + left) & 0xFF
            elif filter_type == 2:
                out = (value + up) & 0xFF
            elif filter_type == 3:
                out = (value + ((left + up) >> 1)) & 0xFF
            else:
                estimate = left + up - up_left
                dist_a = abs(estimate - left)
                dist_b = abs(estimate - up)
                dist_c = abs(estimate - up_left)
                if dist_a <= dist_b and dist_a <= dist_c:
                    predictor = left
                elif dist_b <= dist_c:
                    predictor = up
                else:
                    predictor = up_left
                out = (value + predictor) & 0xFF
            current[i] = out
        rows.append(bytes(current))
        previous = current
    return width, height, channels, rows


def _pixel(
    decoded: tuple[int, int, int, list[bytes]], x: int, y: int
) -> tuple[int, int, int]:
    width, height, channels, rows = decoded
    if not (0 <= x < width and 0 <= y < height):
        raise IndexError((x, y, width, height))
    base = x * channels
    row = rows[y]
    return int(row[base]), int(row[base + 1]), int(row[base + 2])


def _http(server: Any, method: str, path: str,
          body: bytes | None = None) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(server.host, server.port, timeout=20)
    try:
        headers = {"Host": f"{server.host}:{server.port}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def _page_value(frame: object, name: str) -> Any:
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


class _BrowserBridge:
    """Run mirror callbacks on the thread that owns the Playwright page.

    The HTTP handler must never touch Playwright.  This is the live stand-in
    for the daemon's queue bridge: the handler enqueues, the test thread (the
    owner) drains, and the HTTP worker waits for the bounded result.
    """

    def __init__(self, page: Any, frame: Any, frame_id: str,
                 frame_index: int, surface: dict[str, Any]) -> None:
        self.page = page
        self.frame = frame
        self.frame_id = frame_id
        self.frame_index = frame_index
        self.surface = surface
        self.jobs: queue.Queue = queue.Queue()

    def provider(self) -> dict[str, Any]:
        return self.surface

    def handler(self, event: dict[str, Any]) -> dict[str, Any]:
        return self._submit(
            lambda: CM.apply_input_from_page(self.page, dict(event))
        )

    def texture(self, node_id: str, surface_id: object) -> dict[str, Any]:
        surface = self.surface
        current = surface.get("surface_id")
        if isinstance(surface_id, str) and surface_id and surface_id != current:
            return {"ok": False, "error_code": "stale_surface",
                    "error": "surface moved", "surface": surface,
                    "surface_changed": True}
        node = CM.find_node(surface.get("nodes"), node_id)
        if node is None or node.get("opaque") is None:
            return {"ok": False, "error_code": "texture_invalid",
                    "error": "not an opaque node", "texture_error":
                    "node_not_found"}

        def capture() -> dict[str, Any]:
            # Playwright is thread-affine: the liveness box sample and the
            # screenshot both run on the owner thread.
            changed = CM.frame_matches_surface(self.page, surface)
            if changed is not None:
                return {"ok": False, "error_code": changed,
                        "error": "frame changed", "texture_error": changed}
            result = CM.capture_texture(self.page, surface, node)
            if isinstance(result.get("texture"), dict):
                node["texture"] = result["texture"]
                return {"ok": True, "node_id": node_id,
                        "surface_id": current, "texture": result["texture"]}
            return {"ok": False, "error_code": "texture_unavailable",
                    "error": "capture failed",
                    "texture_error": result.get("texture_error")}

        return self._submit(capture)

    def _submit(self, work: Callable[[], Any]) -> Any:
        job: dict[str, Any] = {"work": work, "done": threading.Event(),
                               "result": None}
        self.jobs.put(job)
        if not job["done"].wait(20.0):
            return {"ok": False, "error": "browser thread timeout"}
        return job["result"]

    def pump(self, timeout: float = 0.05) -> bool:
        try:
            job = self.jobs.get(timeout=timeout)
        except queue.Empty:
            return False
        try:
            job["result"] = job["work"]()
        except Exception as exc:  # noqa: BLE001 - reported to the caller
            job["result"] = {"ok": False, "error": str(exc)}
        finally:
            job["done"].set()
        return True

    def run(self, work: Callable[[], Any]) -> Any:
        box: dict[str, Any] = {}

        def worker() -> None:
            try:
                box["value"] = work()
            except Exception as exc:  # noqa: BLE001
                box["error"] = exc

        thread = threading.Thread(target=worker, name="texture-http", daemon=True)
        thread.start()
        while thread.is_alive():
            self.pump(0.05)
        thread.join(timeout=1.0)
        if "error" in box:
            raise box["error"]
        return box.get("value")


@unittest.skipUnless(
    os.environ.get("CAMOUFOX_CHALLENGE_TEXTURE_LIVE") == "1",
    "set CAMOUFOX_CHALLENGE_TEXTURE_LIVE=1 with a camoufox interpreter",
)
class ChallengeTextureLiveTests(unittest.TestCase):
    def test_canvas_and_video_textures_are_composited_and_clickable(self) -> None:
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:  # pragma: no cover - opt-in only
            self.fail(f"camoufox is not importable in this interpreter: {exc}")

        opener = _Loopback(lambda: opener_page(CAPTCHA_URL)).start()
        self.addCleanup(opener.stop)
        external: list[str] = []

        with Camoufox(headless=True, canvas_noise=False) as browser:
            context = browser.new_context(
                viewport={"width": 900, "height": 700}
            )

            def guard(route: Any) -> None:
                url = route.request.url
                if url == CAPTCHA_URL:
                    route.fulfill(status=200,
                                  content_type="text/html; charset=utf-8",
                                  body=CAPTCHA_HTML)
                    return
                if url.startswith(("http://127.0.0.1:", "about:", "data:",
                                   "blob:")):
                    route.continue_()
                    return
                external.append(url)
                route.abort()

            context.route("**/*", guard)
            page = context.new_page()
            page.goto(opener.url, wait_until="domcontentloaded")

            def captcha_frame() -> Any:
                for candidate in page.frames:
                    if candidate is page.main_frame:
                        continue
                    if candidate.url == CAPTCHA_URL:
                        return candidate
                return None

            frame = _wait(page, captcha_frame, timeout=10.0)
            self.assertIsNotNone(frame, "the challenge iframe never loaded")
            assert frame is not None
            self.assertTrue(
                _wait(page, lambda: _page_value(frame, "__video_stream") is True,
                      timeout=5.0),
                "canvas.captureStream() is unavailable in this build",
            )

            # Record every screenshot the module takes, then delegate.
            shots: list[dict[str, Any]] = []
            original_screenshot = page.screenshot

            def recording_screenshot(**kwargs: Any) -> Any:
                shots.append(dict(kwargs))
                return original_screenshot(**kwargs)

            page.screenshot = recording_screenshot
            self.addCleanup(setattr, page, "screenshot", original_screenshot)

            def stable_surface() -> dict[str, Any] | None:
                try:
                    first = CM.capture_surface(
                        page, frame, frame_id="frame-1", frame_index=1,
                        textures=True,
                    )
                except Exception:
                    return None
                page.wait_for_timeout(120)
                try:
                    second = CM.capture_surface(
                        page, frame, frame_id="frame-1", frame_index=1,
                        textures=True,
                    )
                except Exception:
                    return None
                if first["surface_id"] != second["surface_id"]:
                    return None
                for node in CM.iter_nodes(second["nodes"]):
                    if node.get("opaque") and not node.get("texture"):
                        return None
                return second

            surface = _wait(page, stable_surface, timeout=10.0)
            self.assertIsNotNone(surface, "the surface never became textured")
            assert surface is not None
            # One clean, recorded capture of the settled frame: exactly one
            # clipped screenshot per opaque node.
            shots.clear()
            surface = CM.capture_surface(
                page, frame, frame_id="frame-1", frame_index=1, textures=True
            )

            nodes = list(CM.iter_nodes(surface["nodes"]))
            canvases = [node for node in nodes
                        if node.get("opaque") == "canvas"]
            videos = [node for node in nodes
                      if node.get("opaque") == "embedded"
                      and node.get("tag") == "video"]
            by_id = {
                (node.get("attrs") or {}).get("id"): node
                for node in canvases + videos
            }
            self.assertGreaterEqual(len(canvases), 3, nodes)
            self.assertEqual(len(videos), 1, nodes)
            self.assertEqual(surface["textured_count"], 4)
            self.assertTrue({"cv", "anim", "vid", "edge"} <= set(by_id))

            # Every screenshot is a node clip, never the page.
            self.assertEqual(len(shots), 4, shots)
            for call in shots:
                with self.subTest(call=call):
                    self.assertIn("clip", call)
                    self.assertNotIn("full_page", call)
                    self.assertNotIn("fullPage", call)
                    clip = call["clip"]
                    self.assertGreater(clip["width"], 0)
                    self.assertGreater(clip["height"], 0)
                    self.assertGreaterEqual(clip["x"], 0)
                    self.assertGreaterEqual(clip["y"], 0)
                    self.assertLessEqual(
                        clip["x"] + clip["width"], 900 + 1
                    )
                    self.assertLessEqual(
                        clip["y"] + clip["height"], 700 + 1
                    )
                    self.assertLess(
                        clip["width"] * clip["height"], 900 * 700
                    )
            self.assertEqual(
                {(int(call["clip"]["width"]), int(call["clip"]["height"]))
                 for call in shots},
                {(int(node["texture"]["w"]), int(node["texture"]["h"]))
                 for node in canvases + videos},
            )

            # The edge canvas sits at left:-20px, so the frame clips it: the
            # texture is only the visible 100x60 part at node offset (20,0).
            edge = by_id["edge"]
            edge_texture = edge["texture"]
            self.assertAlmostEqual(edge_texture["clip_offset"]["x"], 20.0,
                                   delta=1.0)
            self.assertAlmostEqual(edge_texture["clip_offset"]["y"], 0.0,
                                   delta=1.0)
            self.assertAlmostEqual(edge_texture["clip_size"]["w"], 102.0,
                                   delta=2.0)
            self.assertAlmostEqual(edge_texture["clip_size"]["h"], 62.0,
                                   delta=2.0)
            self.assertAlmostEqual(edge_texture["w"], 102.0, delta=2.0)
            self.assertAlmostEqual(edge_texture["h"], 62.0, delta=2.0)

            # Decode the canvas texture: the drawn pattern must be in it.
            big = by_id["cv"]
            png = _png_bytes(big["texture"]["data_url"])
            decoded = _png_rows(png)
            self.assertEqual(decoded[0], int(big["texture"]["w"]))
            self.assertEqual(decoded[1], int(big["texture"]["h"]))
            left = _pixel(decoded, 3, decoded[1] // 2)
            right = _pixel(decoded, decoded[0] - 4, decoded[1] // 2)
            self.assertGreater(left[0], 200, left)
            self.assertLess(left[2], 60, left)
            self.assertGreater(right[2], 200, right)
            self.assertLess(right[0], 60, right)
            for node in canvases + videos:
                self.assertIsNone(node.get("texture_error"), node)
                self.assertTrue(
                    node["texture"]["data_url"].startswith(
                        CM.TEXTURE_DATA_PREFIX
                    )
                )
                texture = node["texture"]
                # The image is the clip, not the node: its metadata must fit
                # inside the node rect and carry the clip size.
                self.assertGreaterEqual(texture["clip_offset"]["x"], 0.0)
                self.assertGreaterEqual(texture["clip_offset"]["y"], 0.0)
                self.assertLessEqual(
                    texture["clip_offset"]["x"] + texture["clip_size"]["w"],
                    float(node["rect"]["w"]) + 1.0,
                )
                self.assertLessEqual(
                    texture["clip_offset"]["y"] + texture["clip_size"]["h"],
                    float(node["rect"]["h"]) + 1.0,
                )
                self.assertLessEqual(
                    texture["clip_size"]["w"], float(node["rect"]["w"]) + 1.0
                )

            # The mirror renders images, not "opaque" placeholders.
            mirror_page = context.new_page()
            mirror_page.set_content(
                CM.render_mirror_html(
                    surface, input_path=None, texture_path="texture"
                ),
                wait_until="domcontentloaded",
            )

            def mirror_state() -> dict[str, Any] | None:
                state = mirror_page.evaluate(
                    "() => { const h = document.getElementById('mirror');"
                    " const sr = h && h.shadowRoot; if (!sr) return null;"
                    " const imgs = Array.from(sr.querySelectorAll('img.texture'));"
                    " return {images: imgs.length,"
                    " srcs: imgs.map(function (i) { return i.src.slice(0, 22); }),"
                    " text: sr.textContent || ''}; }"
                )
                if isinstance(state, dict) and state.get("images") == 4:
                    return state
                return None

            state = _wait(mirror_page, mirror_state, timeout=8.0)
            self.assertIsNotNone(state, "the mirror never rendered textures")
            assert state is not None
            for src in state["srcs"]:
                self.assertEqual(src, "data:image/png;base64,")
            self.assertNotIn("opaque: canvas", state["text"])
            self.assertNotIn("opaque: embedded", state["text"])
            mirror_page.close()

            bridge = _BrowserBridge(page, frame, "frame-1", 1, surface)
            server = CM.MirrorServer(
                bridge.provider, bridge.handler,
                texture_handler=bridge.texture, texture_fps=2.0,
            )
            server.start()
            self.addCleanup(server.stop)

            def get_page() -> tuple[int, bytes]:
                return _http(server, "GET", server.app.prefix)

            status, body = bridge.run(get_page)
            self.assertEqual(status, 200)
            served = body.decode("utf-8")
            self.assertIn("data-texture-path=\"texture\"", served)
            self.assertIn("data-texture-fps=\"2\"", served)
            self.assertIn("data:image/png;base64,", served)

            small = next(node for node in canvases
                         if node["texture"]["w"] < 100)
            texture_path = (
                server.app.prefix + "texture?node_id=" + small["node_id"]
                + "&surface_id=" + surface["surface_id"]
            )

            def refresh() -> tuple[int, bytes]:
                return _http(server, "GET", texture_path)

            status, first_body = bridge.run(refresh)
            self.assertEqual(status, 200, first_body[:400])
            first_reply = json.loads(first_body)
            self.assertTrue(first_reply["ok"], first_reply)
            self.assertEqual(first_reply["node_id"], small["node_id"])

            # A second immediate GET is rate-limited by the 2 fps cap.
            status, limited_body = bridge.run(refresh)
            self.assertEqual(status, 429, limited_body[:400])
            self.assertEqual(json.loads(limited_body)["error_code"],
                             "texture_rate_limited")

            time.sleep(0.6)
            status, second_body = bridge.run(refresh)
            self.assertEqual(status, 200, second_body[:400])
            second_reply = json.loads(second_body)
            self.assertNotEqual(second_reply["texture"]["data_url"],
                                first_reply["texture"]["data_url"])

            # Scrolling the challenge frame moves its :root box; the cached
            # clip is stale and must not produce a screenshot.
            frozen = len(shots)
            frame.evaluate("() => window.scrollTo(0, 40)")
            page.wait_for_timeout(250)
            time.sleep(0.55)  # leave the 2 fps window of the last refresh
            status, stale_body = bridge.run(refresh)
            self.assertEqual(status, 400, stale_body[:400])
            self.assertEqual(
                json.loads(stale_body)["texture_error"],
                "texture_surface_stale",
            )
            self.assertEqual(len(shots), frozen)
            frame.evaluate("() => window.scrollTo(0, 0)")
            page.wait_for_timeout(250)
            time.sleep(0.6)
            status, restored_body = bridge.run(refresh)
            self.assertEqual(status, 200, restored_body[:400])

            # A click on the canvas texture lands in the real canvas.
            event = {
                "kind": "click",
                "node_id": big["node_id"],
                "rel_x": big["rect"]["w"] / 2,
                "rel_y": big["rect"]["h"] / 2,
                "surface_id": surface["surface_id"],
                "frame_id": "frame-1",
            }

            def click() -> tuple[int, bytes]:
                return _http(server, "POST", server.app.prefix + "input",
                             json.dumps(event).encode("utf-8"))

            status, click_body = bridge.run(click)
            self.assertEqual(status, 200, click_body[:400])
            reply = json.loads(click_body)
            self.assertTrue(reply["ok"], reply)
            self.assertEqual(reply["mode"], "trusted")
            clicked = _wait(page, lambda: _page_value(frame, "__canvas_clicked")
                            or 0, timeout=4.0)
            self.assertEqual(clicked, 1)
            self.assertIs(_page_value(frame, "__canvas_trusted"), True)

            # The edge canvas is only 100 of its 120 px wide inside the frame.
            # A click on the visible part (node-local 70 = 20 offset + 50)
            # still reaches the real canvas; the texture keeps the offset.
            edge_event = {
                "kind": "click",
                "node_id": edge["node_id"],
                "rel_x": edge_texture["clip_offset"]["x"]
                         + edge_texture["clip_size"]["w"] / 2,
                "rel_y": edge_texture["clip_offset"]["y"]
                         + edge_texture["clip_size"]["h"] / 2,
                "surface_id": surface["surface_id"],
                "frame_id": "frame-1",
            }

            def click_edge() -> tuple[int, bytes]:
                return _http(server, "POST", server.app.prefix + "input",
                             json.dumps(edge_event).encode("utf-8"))

            status, edge_body = bridge.run(click_edge)
            self.assertEqual(status, 200, edge_body[:400])
            edge_reply = json.loads(edge_body)
            self.assertTrue(edge_reply["ok"], edge_reply)
            self.assertEqual(edge_reply["mode"], "trusted")
            edge_clicked = _wait(
                page, lambda: _page_value(frame, "__edge_clicked") or 0,
                timeout=4.0,
            )
            self.assertEqual(edge_clicked, 1)
            self.assertIs(_page_value(frame, "__edge_trusted"), True)

            self.assertEqual(external, [], f"external requests: {external}")
            self.assertGreater(opener.requests, 0)
            self.assertFalse(page.is_closed())


    def test_scaled_frame_keeps_the_clip_in_node_pixels(self) -> None:
        from camoufox.sync_api import Camoufox

        opener = _Loopback(
            lambda: scaled_opener_page(CAPTCHA_URL)
        ).start()
        self.addCleanup(opener.stop)
        external: list[str] = []

        with Camoufox(headless=True, canvas_noise=False) as browser:
            context = browser.new_context(
                viewport={"width": 1200, "height": 900}
            )

            def guard(route: Any) -> None:
                url = route.request.url
                if url == CAPTCHA_URL:
                    route.fulfill(status=200,
                                  content_type="text/html; charset=utf-8",
                                  body=CAPTCHA_HTML)
                    return
                if url.startswith(("http://127.0.0.1:", "about:", "data:",
                                   "blob:")):
                    route.continue_()
                    return
                external.append(url)
                route.abort()

            context.route("**/*", guard)
            page = context.new_page()
            page.goto(opener.url, wait_until="domcontentloaded")

            def captcha_frame() -> Any:
                for candidate in page.frames:
                    if candidate is page.main_frame:
                        continue
                    if candidate.url == CAPTCHA_URL:
                        return candidate
                return None

            frame = _wait(page, captcha_frame, timeout=10.0)
            self.assertIsNotNone(frame, "the challenge iframe never loaded")
            assert frame is not None

            def capture() -> dict[str, Any] | None:
                try:
                    surface = CM.capture_surface(
                        page, frame, frame_id="frame-1", frame_index=1,
                        textures=True,
                    )
                except Exception:
                    return None
                scale = surface["frame_scale"]["x"]
                if not (1.2 <= scale <= 1.3):
                    return None
                if not all(
                    node.get("texture")
                    for node in CM.iter_nodes(surface["nodes"])
                    if node.get("opaque")
                ):
                    return None
                return surface

            surface = _wait(page, capture, timeout=10.0)
            self.assertIsNotNone(surface, "the scaled surface never settled")
            assert surface is not None
            scale_x = surface["frame_scale"]["x"]
            scale_y = surface["frame_scale"]["y"]
            self.assertAlmostEqual(scale_x, 1.25, delta=0.05)
            self.assertAlmostEqual(scale_y, 1.25, delta=0.05)

            by_id = {
                (node.get("attrs") or {}).get("id"): node
                for node in CM.iter_nodes(surface["nodes"])
                if node.get("opaque")
            }
            cv = by_id["cv"]
            edge = by_id["edge"]
            # The frame scale converts the node's CSS pixels to the projected
            # viewport box; clip_offset/clip_size stay in node pixels.
            self.assertAlmostEqual(
                cv["texture"]["w"], cv["rect"]["w"] * scale_x, delta=2.0
            )
            self.assertAlmostEqual(
                cv["texture"]["clip_size"]["w"], cv["rect"]["w"], delta=1.0
            )
            self.assertAlmostEqual(cv["texture"]["clip_offset"]["x"], 0.0,
                                   delta=1.0)
            self.assertAlmostEqual(
                edge["texture"]["clip_size"]["w"], 102.0, delta=2.0
            )
            self.assertAlmostEqual(
                edge["texture"]["clip_offset"]["x"], 20.0, delta=1.0
            )
            self.assertAlmostEqual(
                edge["texture"]["w"], 102.0 * scale_x, delta=3.0
            )

            reply = CM.apply_input_from_page(
                page,
                {
                    "frame_id": "frame-1",
                    "surface_id": surface["surface_id"],
                    "kind": "click",
                    "node_id": cv["node_id"],
                    "rel_x": cv["rect"]["w"] / 2,
                    "rel_y": cv["rect"]["h"] / 2,
                },
            )
            self.assertTrue(reply["ok"], reply)
            self.assertEqual(reply["mode"], "trusted")
            clicked = _wait(
                page, lambda: _page_value(frame, "__canvas_clicked") or 0,
                timeout=4.0,
            )
            self.assertEqual(clicked, 1)
            self.assertIs(_page_value(frame, "__canvas_trusted"), True)
            # A scaled clip still maps to a real frame point.
            self.assertGreater(reply["x"], 0)
            self.assertLess(reply["x"], 1200)
            self.assertGreater(reply["y"], 0)
            self.assertLess(reply["y"], 900)
            self.assertEqual(external, [], f"external requests: {external}")

    def test_partial_texture_is_positioned_and_only_the_clip_clicks(
        self,
    ) -> None:
        from camoufox.sync_api import Camoufox

        png = _tiny_png(30, 20, (10, 200, 30))
        texture = {
            "data_url": "data:image/png;base64,"
                        + base64.b64encode(png).decode("ascii"),
            "mime": "image/png",
            "source": "compositor",
            "w": 30,
            "h": 20,
            "clip_offset": {"x": 10, "y": 5},
            "clip_size": {"w": 30, "h": 20},
            "updated_at": 1.0,
        }
        raw = {
            "root": {
                "node_id": "0",
                "tag": "html",
                # The root covers the same area as the canvas: an outside-clip
                # click must not fall through to it.
                "rect": {"x": 0, "y": 0, "w": 120, "h": 60},
                "attrs": {},
                "style": {"display": "block"},
                "children": [{
                    "node_id": "0.0",
                    "tag": "canvas",
                    "rect": {"x": 0, "y": 0, "w": 120, "h": 60},
                    "attrs": {},
                    "style": {"display": "block"},
                }],
            },
            "viewport": {"w": 400, "h": 300},
        }
        surface = CM.sanitize_surface(
            raw,
            frame_id="frame-1",
            frame_index=1,
            frame_url="https://newassets.hcaptcha.com/captcha/v1/x",
            frame_box={"x": 20, "y": 20, "w": 120, "h": 60},
            viewport={"w": 400, "h": 300},
        )
        canvas = CM.find_node(surface["nodes"], "0.0")
        assert canvas is not None
        canvas["texture"] = texture
        surface["textured_count"] = 1

        events: list[dict[str, Any]] = []
        texture_hits: list[str] = []
        lock = threading.Lock()

        def input_handler(event: dict[str, Any]) -> dict[str, Any]:
            with lock:
                events.append(dict(event))
            return {"ok": True, "x": 1, "y": 2,
                    "surface_id": event.get("surface_id")}

        def texture_handler(node_id: str, surface_id: object) -> dict[str, Any]:
            with lock:
                texture_hits.append(node_id)
            return {"ok": True, "node_id": node_id,
                    "surface_id": surface_id, "texture": texture}

        server = CM.MirrorServer(
            lambda: surface, input_handler,
            texture_handler=texture_handler, texture_fps=4.0,
        )
        server.start()
        self.addCleanup(server.stop)

        external: list[str] = []
        with Camoufox(headless=True, canvas_noise=False) as browser:
            context = browser.new_context(
                viewport={"width": 600, "height": 500}
            )

            def guard(route: Any) -> None:
                url = route.request.url
                if url.startswith(("http://127.0.0.1:", "about:", "data:",
                                   "blob:")):
                    route.continue_()
                    return
                external.append(url)
                route.abort()

            context.route("**/*", guard)
            page = context.new_page()
            page.goto(server.url, wait_until="domcontentloaded")

            def mirror_state() -> dict[str, Any] | None:
                state = page.evaluate(
                    "() => { const h = document.getElementById('mirror');"
                    " const sr = h && h.shadowRoot; if (!sr) return null;"
                    " const img = sr.querySelector('img.texture');"
                    " const node = sr.querySelector('[data-node-id=\"0.0\"]');"
                    " if (!img || !node) return null;"
                    " return {images: sr.querySelectorAll('img.texture').length,"
                    " img: {left: img.style.left, top: img.style.top,"
                    " width: img.style.width, height: img.style.height},"
                    " node: {width: node.style.width,"
                    " height: node.style.height}}; }"
                )
                return state if isinstance(state, dict) else None

            state = _wait(page, mirror_state, timeout=8.0)
            self.assertIsNotNone(state, "the mirror never rendered the clip")
            assert state is not None
            self.assertEqual(state["images"], 1)
            # The image sits at the clip offset and keeps the clip size; it is
            # not stretched over the 120x60 node.
            self.assertEqual(state["img"], {
                "left": "10px", "top": "5px",
                "width": "30px", "height": "20px",
            })
            self.assertEqual(state["node"]["width"], "120px")
            self.assertEqual(state["node"]["height"], "60px")

            # The client polls only because the texture endpoint is present.
            self.assertTrue(
                _wait(page, lambda: len(texture_hits) >= 1, timeout=5.0)
            )

            def tap(x: int, y: int) -> None:
                page.evaluate(
                    """([x, y]) => {
                      const host = document.getElementById('mirror');
                      const sr = host.shadowRoot;
                      const overlay = sr.querySelector('.overlay');
                      const r = overlay.getBoundingClientRect();
                      const opts = {bubbles: true, cancelable: true,
                                    clientX: r.left + x, clientY: r.top + y,
                                    pointerId: 1, button: 0};
                      overlay.dispatchEvent(new PointerEvent('pointerdown', opts));
                      overlay.dispatchEvent(new PointerEvent('pointerup', opts));
                    }""",
                    [x, y],
                )

            tap(15, 10)  # node-local (15,10): inside clip 10..40 / 5..25
            self.assertTrue(
                _wait(page, lambda: len(events) >= 1, timeout=5.0), events
            )
            with lock:
                inside = dict(events[0])
            self.assertEqual(inside["node_id"], "0.0")
            self.assertAlmostEqual(inside["rel_x"], 15.0, delta=0.5)
            self.assertAlmostEqual(inside["rel_y"], 10.0, delta=0.5)

            # (100,50) is inside the node but outside the visible clip: the
            # client must not turn it into input for the canvas.
            tap(100, 50)
            time.sleep(0.5)
            with lock:
                self.assertEqual(len(events), 1, events)

            # ``pagehide`` stops the bounded refresh: no new texture requests.
            # A real main-world pagehide (add_script_tag executes in the
            # page world, unlike an isolated-world evaluate).
            page.add_script_tag(
                content="window.dispatchEvent(new Event('pagehide'));"
            )
            time.sleep(0.8)
            with lock:
                stopped_at = len(texture_hits)
            time.sleep(0.8)
            with lock:
                self.assertEqual(len(texture_hits), stopped_at)

            self.assertEqual(external, [], f"external requests: {external}")


def _tiny_png(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def _png_bytes(data_url: str) -> bytes:
    prefix = "data:image/png;base64,"
    if not data_url.startswith(prefix):
        raise ValueError("not a PNG data URL")
    return base64.b64decode(data_url[len(prefix):])


if __name__ == "__main__":
    unittest.main()
