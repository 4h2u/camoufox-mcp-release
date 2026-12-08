"""Deterministic fake loopback challenge mirror for the mini MCP tests.

The real mirror serves a sanitised challenge snapshot as HTML plus a
``/texture`` PNG endpoint and a ``/input`` event endpoint.  This fake speaks
the same three endpoints, with no browser, no network and no vendor script.

State is guarded by one lock.  Tests rotate the prompt, rotate the structure
(which really changes ``surface_id``), or set ``commit_on_click`` to exercise
the MCP tools.
"""

from __future__ import annotations

import base64
import json
import struct
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TOKEN = "a1b2c3d4e5f60718"
TEXTURE_PREFIX = "data:image/png;base64,"


def _chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def encode_png(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    """Tiny RGB PNG encoder (filter 0 rows) for deterministic frames."""
    row = b"\x00" + bytes(rgb) * width
    raw = row * height
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", header)
        + _chunk(b"IDAT", zlib.compress(raw, 9))
        + _chunk(b"IEND", b"")
    )


def _json_for_html(value: object) -> str:
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


class FakeCaptchaMirror:
    def __init__(self, *, host: str = "127.0.0.1") -> None:
        self.host = host
        self.token = TOKEN
        self.lock = threading.RLock()
        self.surface_rev = 1
        self.structure_version = 1
        self.prompt = "Please click each image containing a bicycle"
        self.label = "Verify"
        self.committed = False
        self.commit_on_click = False
        self.texture_mode = "static"
        self.texture_counter = 0
        self.get_count = 0
        self.change_after_gets: int | None = None
        self.clicks = 0
        self.drags: list[list[float]] = []
        #: A real drag moves a tile, so the canvas texture changes once it is
        #: applied.  ``drag_effect = False`` models a no-op drag that still
        #: carries cell metadata but never changes the board.
        self.drag_effect = True
        self.drag_moves = 0
        self._drag_down: tuple[float, float] | None = None
        #: Optional board renderer for the CV solver tests.  When set, its
        #: bytes are served instead of the flat colour texture.
        self.texture_provider: object | None = None
        #: Optional hook called with ``(down_x, down_y, up_x, up_y)`` after an
        #: accepted drag ``up`` event (frame-relative coordinates).
        self.drag_hook: object | None = None
        #: Optional hook called with ``(kind, x, y)`` on move/down/up so a
        #: fixture can paint a grab highlight before the probe samples.
        self.pointer_hook: object | None = None
        self.texts: list[str] = []
        self.keys: list[str] = []
        self.events: list[dict] = []
        #: Multi-round challenge ("page 1 of 2").  ``None`` keeps the legacy
        #: single-round fake; tests opt in with ``enable_rounds``.
        self.page: int | None = None
        self.page_total: int | None = None
        self.next_label = "Nächste Herausforderung"
        self.verify_label = "Antworten überprüfen"
        self.commit_on_verify = False
        self.requests = 0
        self.fail_next_input = False
        #: Emulate the real human lease: a stale pointer with a frame-relative
        #: point is re-authorized against the current surface and returns 200.
        self.tolerate_stale_pointer = False
        #: Rotate the structure once, at the start of the next POST, to model a
        #: surface race between the MCP's pre-check GET and the POST.
        self.rotate_before_input = False
        #: Rotate the structure as the action's own effect, so the reply
        #: carries a different surface_id without any stale tolerance.
        self.change_surface_on_click = False
        self.input_count = 0
        #: Rotate the structure at the start of the Nth POST (1-based), e.g.
        #: between the down and move events of a drag.
        self.rotate_on_input_number: int | None = None
        #: Rotate the structure after the Nth texture reply, modelling a
        #: surface change between the pre-action samples and the POST.
        self.rotate_after_texture_number: int | None = None
        #: Number of texture requests that answer "frame hidden" immediately
        #: (200 with ok=false), modelling a re-render of the challenge frame.
        self.texture_fail_remaining = 0
        #: Every input sets ``texture_fail_remaining`` to this value, so the
        #: after-frame is hidden for a moment after an applied action.
        self.hide_textures_after_input = 0
        #: Post-input textures are numbered from 1; from this number on they
        #: always answer "hidden".  ``2`` keeps post1 and drops post2.
        self.hide_post_input_textures_from: int | None = None
        self.post_input_texture_count = 0
        self.input_occurred = False
        #: Geometry overrides, used by the CV solver tests to declare a
        #: 500x470 canvas whose frame coordinates equal image pixels.
        self.canvas_rect = {"x": 8, "y": 40, "w": 120, "h": 80}
        self.root_rect = {"x": 0, "y": 0, "w": 320, "h": 220}
        self.frame_box = {"x": 100, "y": 50, "w": 320, "h": 220}
        self.viewport = {"w": 800, "h": 600}
        #: Keep the legacy structure-dependent canvas y offset only while the
        #: default geometry is in use.
        self.frame_box_override = False
        self._server = ThreadingHTTPServer((host, 0), _Handler)
        self._server.owner = self  # type: ignore[attr-defined]
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self._thread: threading.Thread | None = None

    # -- lifecycle -------------------------------------------------------
    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/{self.token}/"

    def start(self) -> "FakeCaptchaMirror":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name="fake-captcha-mirror",
                daemon=True,
            )
            self._thread.start()
        return self

    def close(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join(timeout=2.0)
            self._thread = None
        self._server.server_close()

    # -- state -----------------------------------------------------------
    def surface_id(self) -> str:
        with self.lock:
            return f"{self.structure_version:016x}"

    def bump_rev(self) -> None:
        with self.lock:
            self.surface_rev += 1

    def rotate_prompt(self, prompt: str | None = None) -> None:
        with self.lock:
            self.prompt = prompt or (
                "Please click each image containing a bicycle (round "
                f"{self.surface_rev + 1})"
            )
            self.surface_rev += 1
            self.label = "Next"

    def rotate_structure(self) -> None:
        with self.lock:
            self.structure_version += 1
            self.surface_rev += 1

    def enable_rounds(
        self,
        *,
        pages: int = 2,
        prompt: str | None = None,
        next_label: str = "Nächste Herausforderung",
        verify_label: str = "Antworten überprüfen",
    ) -> None:
        """Model an hCaptcha-style "page 1 of 2" image challenge."""
        with self.lock:
            self.page_total = max(1, int(pages))
            self.page = 1
            if prompt:
                self.prompt = prompt
            self.next_label = next_label
            self.verify_label = verify_label
            self.label = verify_label
            self.structure_version += 1
            self.surface_rev += 1

    def fail_next_textures(self, count: int) -> None:
        """Answer the next *count* texture requests as a hidden frame."""
        with self.lock:
            self.texture_fail_remaining = max(0, int(count))

    def texture_rgb(self) -> tuple[int, int, int]:
        with self.lock:
            self.texture_counter += 1
            counter = self.texture_counter
            clicked = self.clicks + len(self.drags) + len(self.texts)
            if self.texture_mode == "changing":
                return (counter * 7 % 256, 80, 160)
            if self.texture_mode == "repeat":
                return (200, 40, 40) if counter % 2 else (40, 40, 200)
            if self.texture_mode == "after_click" and clicked:
                return (30, 200, 80)
            if self.texture_mode == "after_input" and self.input_count:
                # One stable step before/after an input, no control change:
                # both post frames are identical, the pre pair is different.
                return (30, 200, 80)
            if self.texture_mode == "static" and self.drag_moves:
                # An applied drag moved one tile: one stable, visible change.
                return (
                    60 + (self.drag_moves * 37) % 120,
                    40,
                    40 + (self.drag_moves * 23) % 120,
                )
            return (200, 40, 40)

    # -- protocol payloads ----------------------------------------------
    def _node(self, node_id: str, tag: str, rect: dict, **extra: object) -> dict:
        node = {
            "node_id": node_id,
            "tag": tag,
            "rect": rect,
            "attrs": {},
            "style": {},
        }
        node.update(extra)
        return node

    def surface(self) -> dict:
        with self.lock:
            canvas_y = 40 + (0 if self.structure_version % 2 else 5)
            prompt = self.prompt
            label = self.label
            if self.page_total is not None and self.page is not None:
                prompt = (
                    f"{self.prompt} (page {self.page} of {self.page_total})"
                )
                label = (
                    self.next_label
                    if self.page < self.page_total
                    else self.verify_label
                )
            canvas_rect = dict(self.canvas_rect)
            if not self.frame_box_override:
                canvas_rect["y"] = canvas_y
            nodes = [
                self._node(
                    "0",
                    "div",
                    dict(self.root_rect),
                    children=[
                        self._node(
                            "0.0",
                            "h2",
                            {"x": 8, "y": 6, "w": max(40, self.root_rect["w"] - 20), "h": 24},
                            text=prompt,
                        ),
                        self._node(
                            "0.1",
                            "canvas",
                            canvas_rect,
                            opaque="canvas",
                        ),
                        self._node(
                            "0.2",
                            "button",
                            {"x": 8, "y": 140, "w": 90, "h": 28},
                            attrs={
                                "role": "button",
                                "aria-disabled": "false",
                            },
                            text=label,
                        ),
                        self._node(
                            "0.3",
                            "input",
                            {"x": 8, "y": 178, "w": 160, "h": 24},
                            attrs={
                                "type": "text",
                                "role": "textbox",
                                "aria-label": "Answer",
                            },
                        ),
                    ],
                )
            ]
            surface = {
                "schema": "challenge-surface/1",
                "frame_id": "frame-0",
                "frame_index": 0,
                "frame_box": dict(self.frame_box),
                "frame_root_box": dict(self.frame_box),
                "frame_scale": {"x": 1.0, "y": 1.0},
                "frame_local_origin": {"x": 0, "y": 0},
                "frame_viewport": {
                    "w": self.frame_box["w"],
                    "h": self.frame_box["h"],
                },
                "viewport": dict(self.viewport),
                "nodes": nodes,
                "node_count": 5,
                "opaque_count": 1,
                "textured_count": 0,
                "truncated": False,
                "stable": True,
                "surface_rev": self.surface_rev,
                "surface_id": f"{self.structure_version:016x}",
            }
            if self.committed:
                surface["committed"] = True
            return surface

    def html(self) -> str:
        surface = self.surface()
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>fake mirror</title></head><body>"
            f'<script id="surface-data" type="application/json">'
            f"{_json_for_html(surface)}</script>"
            "<p>fake mirror</p></body></html>"
        )

    def texture(self, node_id: str, surface_id: str) -> tuple[int, dict]:
        with self.lock:
            if self.input_occurred:
                self.post_input_texture_count += 1
                threshold = self.hide_post_input_textures_from
                if (
                    threshold is not None
                    and self.post_input_texture_count >= threshold
                ):
                    return 200, {
                        "ok": False,
                        "error_code": "texture_unavailable",
                        "error": "challenge frame is hidden while it re-renders",
                        "texture_error": "texture_offscreen",
                    }
            if self.texture_fail_remaining > 0:
                self.texture_fail_remaining -= 1
                return 200, {
                    "ok": False,
                    "error_code": "texture_unavailable",
                    "error": "challenge frame is hidden while it re-renders",
                    "texture_error": "texture_offscreen",
                }
            if surface_id != f"{self.structure_version:016x}":
                return 409, {
                    "ok": False,
                    "error_code": "stale_surface",
                    "error": "surface_id does not match the current surface",
                    "surface_id": f"{self.structure_version:016x}",
                    "surface": self.surface(),
                }
            if node_id != "0.1":
                return 400, {
                    "ok": False,
                    "error_code": "node_not_found",
                    "error": "node_id is not a texture node",
                }
            provider = self.texture_provider
            if provider is not None:
                png = provider()  # type: ignore[operator]
            else:
                png = encode_png(120, 80, self.texture_rgb())
            encoded = base64.b64encode(png).decode("ascii")
            reply = {
                "ok": True,
                "node_id": node_id,
                "surface_id": surface_id,
                "surface_rev": self.surface_rev,
                "texture": {
                    "data_url": TEXTURE_PREFIX + encoded,
                    "mime": "image/png",
                    "source": "compositor",
                    "w": 120,
                    "h": 80,
                    "clip_offset": {"x": 0, "y": 0},
                    "clip_size": {"w": 120, "h": 80},
                    "updated_at": 1.0,
                },
            }
            if self.rotate_after_texture_number == self.texture_counter:
                self.rotate_after_texture_number = None
                self.structure_version += 1
                self.surface_rev += 1
        return 200, reply

    def _note_pointer(self, kind: str, event: dict) -> None:
        hook = self.pointer_hook
        if hook is None:
            return
        hook(  # type: ignore[operator]
            kind,
            float(event.get("frame_rel_x") or 0.0),
            float(event.get("frame_rel_y") or 0.0),
        )


    def input(self, event: dict) -> tuple[int, dict]:
        with self.lock:
            if self.fail_next_input:
                self.fail_next_input = False
                return 400, {
                    "ok": False,
                    "error_code": "input_failed",
                    "error": "synthetic input failure",
                }
            self.input_count += 1
            kind = event.get("kind")
            if self.rotate_on_input_number == self.input_count:
                self.rotate_on_input_number = None
                self.structure_version += 1
                self.surface_rev += 1
            if self.rotate_before_input:
                self.rotate_before_input = False
                self.structure_version += 1
                self.surface_rev += 1
            requested = event.get("surface_id")
            current = f"{self.structure_version:016x}"
            tolerated = False
            if requested != current:
                pointer = (
                    kind in ("click", "move", "down", "up")
                    and isinstance(event.get("frame_rel_x"), (int, float))
                    and not isinstance(event.get("frame_rel_x"), bool)
                    and isinstance(event.get("frame_rel_y"), (int, float))
                    and not isinstance(event.get("frame_rel_y"), bool)
                )
                if not (self.tolerate_stale_pointer and pointer):
                    return 409, {
                        "ok": False,
                        "error_code": "stale_surface",
                        "error": "surface_id does not match the current surface",
                        "surface_id": current,
                        "surface": self.surface(),
                    }
                tolerated = True
                event = dict(event)
                event["surface_id"] = current
            if kind not in ("click", "move", "down", "up", "text", "key"):
                return 400, {
                    "ok": False,
                    "error_code": "unsupported_kind",
                    "error": "unsupported kind",
                }
            if kind == "click":
                self.clicks += 1
                x = event.get("frame_rel_x")
                y = event.get("frame_rel_y")
                button_hit = (
                    isinstance(x, (int, float))
                    and not isinstance(x, bool)
                    and isinstance(y, (int, float))
                    and not isinstance(y, bool)
                    and 8.0 <= float(x) <= 98.0
                    and 140.0 <= float(y) <= 168.0
                )
                advanced = False
                if (
                    button_hit
                    and self.page_total is not None
                    and self.page is not None
                ):
                    if self.page < self.page_total:
                        self.page += 1
                        self.structure_version += 1
                        self.surface_rev += 1
                        advanced = True
                    elif self.commit_on_verify:
                        self.committed = True
                if not advanced:
                    if self.page_total is None:
                        self.label = "Next"
                    if self.commit_on_click:
                        self.committed = True
            elif kind == "down":
                self._note_pointer(kind, event)
                self.drags.append([float(event.get("frame_rel_x", 0.0))])
                self._drag_down = (
                    float(event.get("frame_rel_x", 0.0) or 0.0),
                    float(event.get("frame_rel_y", 0.0) or 0.0),
                )
            elif kind == "move":
                self._note_pointer(kind, event)
            elif kind == "up":
                self._note_pointer(kind, event)
                if self.drags:
                    self.drags[-1].append(float(event.get("frame_rel_x", 0.0)))
                up_x = float(event.get("frame_rel_x", 0.0) or 0.0)
                up_y = float(event.get("frame_rel_y", 0.0) or 0.0)
                down = self._drag_down
                moved = bool(
                    down is not None
                    and (
                        abs(up_x - down[0]) > 1.0
                        or abs(up_y - down[1]) > 1.0
                    )
                )
                if moved and self.drag_effect:
                    self.drag_moves += 1
                if down is not None and self.drag_hook is not None:
                    self.drag_hook(  # type: ignore[operator]
                        down[0], down[1], up_x, up_y
                    )
                self._drag_down = None
                self.label = "Next"
            elif kind == "text":
                text = event.get("text")
                if not isinstance(text, str):
                    return 400, {"ok": False, "error": "text required"}
                self.texts.append(text)
                self.prompt = "Enter the code shown in the image"
            elif kind == "key":
                self.keys.append(str(event.get("key") or ""))
            if kind == "click" and self.change_surface_on_click:
                self.structure_version += 1
            self.events.append(
                {
                    "kind": kind,
                    "node_id": event.get("node_id"),
                    "rel_x": event.get("frame_rel_x"),
                    "rel_y": event.get("frame_rel_y"),
                }
            )
            self.surface_rev += 1
            if self.hide_textures_after_input:
                self.texture_fail_remaining = self.hide_textures_after_input
            self.input_occurred = True
            self.post_input_texture_count = 0
            surface = self.surface()
        return 200, {
            "ok": True,
            "kind": kind,
            "mapping": "frame_rel",
            "surface_id": surface["surface_id"],
            "surface_rev": self.surface_rev,
            "surface_changed": True,
            "stale_surface_tolerated": tolerated,
            "surface": surface,
        }

    def maybe_auto_change(self) -> None:
        with self.lock:
            self.get_count += 1
            threshold = self.change_after_gets
            if threshold is not None and self.get_count == threshold:
                self.rotate_prompt_locked()

    def rotate_prompt_locked(self) -> None:
        self.prompt = f"Auto prompt {self.surface_rev + 1}"
        self.label = "Next"
        self.surface_rev += 1


class _Handler(BaseHTTPRequestHandler):
    server_version = "FakeCaptchaMirror/1.0"

    def do_GET(self) -> None:  # noqa: N802
        owner: FakeCaptchaMirror = self.server.owner  # type: ignore[attr-defined]
        with owner.lock:
            owner.requests += 1
        parts = urlsplit(self.path)
        prefix = f"/{owner.token}/"
        if parts.path == prefix:
            owner.maybe_auto_change()
            body = owner.html().encode("utf-8")
            self._send(200, "text/html; charset=utf-8", body)
            return
        if parts.path == prefix + "texture":
            params = parse_qs(parts.query)
            node_id = (params.get("node_id") or [""])[0]
            surface_id = (params.get("surface_id") or [""])[0]
            status, payload = owner.texture(node_id, surface_id)
            self._send_json(status, payload)
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        owner: FakeCaptchaMirror = self.server.owner  # type: ignore[attr-defined]
        with owner.lock:
            owner.requests += 1
        parts = urlsplit(self.path)
        if parts.path != f"/{owner.token}/input":
            self._send_json(404, {"ok": False, "error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(max(0, min(length, 65536)))
        try:
            event = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"ok": False, "error": "invalid JSON"})
            return
        if not isinstance(event, dict):
            self._send_json(400, {"ok": False, "error": "event must be an object"})
            return
        status, payload = owner.input(event)
        self._send_json(status, payload)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", body)

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return
