#!/usr/bin/env python3
"""Mini MCP server for testing a live loopback challenge mirror.

This server is deliberately small and human-in-the-loop.  It speaks MCP over
stdio (newline-delimited JSON-RPC; Content-Length framing is accepted too) and
drives exactly one thing: the *mirror HTTP* that the Camoufox challenge mirror
already exposes on ``127.0.0.1``.  It never imports the browser stack, never
opens a page, never executes challenge JavaScript and never auto-solves:
``captcha_solve_round`` performs one explicitly requested, analysed drag and
leaves verify/round advancement to the caller.

Tools
-----
``captcha_attach``   validate a mirror URL, load the surface, open a ticket
``captcha_state``    read prompt/controls/media from the live mirror
``captcha_capture``  poll ``/texture`` for PNG frames (single or burst)
``captcha_act``      click/drag/drag_cell/type/key through ``/input``
``captcha_grid``     read-only canvas box and 0-based cell overlay
``captcha_analyze``  read-only CV board/tile/external-tile analysis + overlay
``captcha_solve_round`` analyse one round, drag the move tile, prove the row
``captcha_round``    explicitly record a proven image round (next/status/reset)
``captcha_verify``   submit only after two proven rounds
``captcha_diff``     pixel diff + dHash + bbox for two saved frames
``captcha_wait``     poll state until a revision/prompt/control change
``captcha_release``  delete scratch frames and end the ticket

Safety boundaries
-----------------
* Only ``http://127.0.0.1:<port>/<token>/`` is accepted.  No redirects, no
  proxies, no cookies and no credentials are read or stored.
* Scratch frames live in ``/tmp/cf-captcha-<ticket>/`` (0700, files 0600) and
  are removed by an explicit release with ``purge=true``, ticket TTL expiry,
  retained-TTL expiry after a normal release, or server exit.
* The path token is a capability.  It is kept in memory and never echoed in a
  tool result, error message or log line.
* Frames are opaque challenge pixels and typed text is never journaled or
  echoed.  There is no auto-solve and no challenge script.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import math
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import threading
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import captcha_solver

try:  # The repository already depends on numpy for pixel work.
    import numpy as np
except Exception:  # pragma: no cover - exercised only on a numpy-less host
    np = None  # type: ignore[assignment]

__all__ = [
    "CaptchaError",
    "CaptchaMcp",
    "Ticket",
    "TicketStore",
    "main",
    "parse_mirror_url",
]

SERVER_NAME = "captcha-mcp"
SERVER_VERSION = "0.1.0"
SUPPORTED_PROTOCOLS = (
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2026-07-28",
)
DEFAULT_PROTOCOL = "2025-06-18"

DEFAULT_TTL_MS = 300_000
MIN_TTL_MS = 1_000
MAX_TTL_MS = 900_000

MAX_TICKETS = 8
MAX_FRAMES_PER_CAPTURE = 60
MAX_FRAMES_PER_TICKET = 300
MAX_CAPTURE_MS = 5_000
MAX_FPS = 12.0
MIN_FPS = 0.1
MAX_SETTLE_MS = 2_000
MAX_PROOF_TIMEOUT_MS = 10_000
DEFAULT_PROOF_TIMEOUT_MS = 6_000
#: Poll interval while a surface/frame is hidden after an applied event.
PROOF_POLL_MS = 120
#: How long released scratch frames are kept by default.  A release without
#: ``purge=true`` retains the evidence until the ticket TTL would have run
#: out (at least this long) so a human can still look at the before/after
#: proof.  The TTL reaper deletes it afterwards.
MIN_RETAIN_MS = 30_000
MAX_WAIT_MS = 60_000
MAX_QUIET_MS = 5_000
MAX_ACTION_TEXT = 2_000
MAX_ACTIONS_PER_SECOND = 8
MAX_DIFF_PIXELS = 4_000_000
MAX_IMAGE_BYTES = 8_000_000
MAX_FRAME_BYTES = 8_000_000
# A surface can embed several bounded compositor textures; the mirror caps
# each data URL near 8 MB, so the HTML envelope needs a larger bound than one
# frame.  The MCP itself never re-emits those embedded images.
MAX_HTML_BYTES = 32_000_000
MAX_JSON_BYTES = 12_000_000
MAX_CONTROLS = 200
MAX_MEDIA_NODES = 20
MAX_TEXT_LINES = 20
MAX_TRANSITIONS = 100
MAX_ROI_PCT = 100.0
DIFF_THRESHOLD = 8
DEFAULT_ROI_MIN_PCT = 0.5
DEFAULT_POLL_MS = 150
HTTP_TIMEOUT_S = 4.0
SAMPLE_GAP_S = 0.09

#: A human challenge can require more than one image round ("Seite 1 von 2"
#: / "page 1 of 2").  The MCP never advances a round on its own:
#: ``captcha_round next`` records a proven round after an explicit call.
ROUNDS_REQUIRED = 2
MAX_GRID_ROWS = 50
MAX_GRID_COLS = 50
MAX_GRID_CELLS = 2_500

SCRATCH_ROOT_ENV = "CAPTCHA_MCP_SCRATCH_ROOT"
ROI_MIN_PCT_ENV = "CAPTCHA_MCP_ROI_MIN_PCT"
DEFAULT_SCRATCH_ROOT = "/tmp"

#: A texture that is hidden, offscreen or momentarily unborn is not a reason
#: to give up on an after-frame; the mirror is polled again until the proof
#: deadline.  A bad node id is not in this set and fails immediately.
TRANSIENT_TEXTURE_ERRORS = frozenset(
    {
        "texture_unavailable",
        "texture_surface_stale",
        "texture_offscreen",
        "texture_timeout",
        "texture_invalid",
        "screenshot_failed",
        "frame_not_visible",
        "node_not_visible",
    }
)

#: Generic "check my answer" verbs, in several languages.  This is a verb
#: list, not a site selector: an explicit ``require_proof=true`` gates any
#: control on any surface, and the gate never guesses a label from a host.
VERIFY_LABEL_RE = re.compile(
    r"(?:^|[^0-9a-z])(?:"
    r"verify|check|confirm|submit|validate|"
    r"überprüfen|ueberpruefen|prüfen|pruefen|bestätigen|bestaetigen|"
    r"absenden|validieren|"
    r"vérifier|verifier|valider|contrôler|controler|"
    r"verificar|comprobar|confirmar|verifica|conferma|invia|controlla"
    r")(?:$|[^0-9a-z])",
    re.IGNORECASE,
)

#: Explicit "go to the next image round" controls.  This is a label list, not
#: a site selector, and a match only *allows* ``captcha_round next`` to press
#: it after an explicit, proven round.  Nothing here is ever clicked
#: automatically.
NEXT_ROUND_LABEL_RE = re.compile(
    r"(?:^|[^0-9a-z])(?:"
    r"next\s+(?:challenge|round)|"
    r"nächste\s+herausforderung|naechste\s+herausforderung|"
    r"nächste\s+runde|naechste\s+runde"
    r")(?:$|[^0-9a-z])",
    re.IGNORECASE,
)

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
NODE_ID_RE = re.compile(
    r"\A[0-9]{1,6}(?:\.(?:[0-9]{1,6}|s[0-9]{1,6})){0,24}\Z"
)
TICKET_RE = re.compile(r"\A[0-9a-f]{16}\Z")
SURFACE_ID_RE = re.compile(r"\A[0-9a-f]{8,64}\Z")
MAX_NAME = 200
MAX_VALUE = 400

INTERACTIVE_TAGS = frozenset(
    {"a", "button", "input", "select", "summary", "textarea"}
)
POINTER_TAGS = frozenset({"canvas", "video"})
INTERACTIVE_ROLES = frozenset(
    {
        "button",
        "checkbox",
        "combobox",
        "link",
        "menuitem",
        "radio",
        "slider",
        "spinbutton",
        "switch",
        "tab",
        "textbox",
    }
)
ROLE_BY_TAG = {
    "a": "link",
    "button": "button",
    "select": "combobox",
    "summary": "button",
    "textarea": "textbox",
    "canvas": "canvas",
    "video": "video",
}
ROLE_BY_INPUT = {
    "button": "button",
    "submit": "button",
    "reset": "button",
    "checkbox": "checkbox",
    "radio": "radio",
    "range": "slider",
    "number": "spinbutton",
    "search": "textbox",
    "text": "textbox",
    "email": "textbox",
    "tel": "textbox",
    "url": "textbox",
    "password": "textbox",
}


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class CaptchaError(Exception):
    """A tool-level failure with a stable machine-readable code."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        ticket: "Ticket | None" = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = str(message)
        self.details = details
        self.ticket = ticket
        self.extra = dict(extra or {})

    def payload(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            out["details"] = self.details
        return out


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _now() -> float:
    return time.monotonic()


def _clean(value: object, cap: int = 300) -> str:
    text = str(value if value is not None else "")
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    return text[:cap]


def _float(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _int_arg(
    args: dict[str, Any],
    name: str,
    default: int,
    low: int,
    high: int,
) -> int:
    raw = args.get(name, default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise CaptchaError("bad_argument", f"{name} must be an integer")
    if raw < low or raw > high:
        raise CaptchaError(
            "bad_argument", f"{name} must be between {low} and {high}"
        )
    return raw


def _float_arg(
    args: dict[str, Any],
    name: str,
    default: float,
    low: float,
    high: float,
) -> float:
    raw = args.get(name, default)
    number = _float(raw)
    if number is None:
        raise CaptchaError("bad_argument", f"{name} must be a finite number")
    if number < low or number > high:
        raise CaptchaError(
            "bad_argument", f"{name} must be between {low:g} and {high:g}"
        )
    return number


def _str_arg(
    args: dict[str, Any],
    name: str,
    *,
    required: bool = True,
    default: str = "",
    cap: int = MAX_VALUE,
) -> str:
    raw = args.get(name, default)
    if raw is None and not required:
        return default
    if not isinstance(raw, str):
        raise CaptchaError("bad_argument", f"{name} must be a string")
    value = raw.strip() if name != "text" else raw
    if required and not value:
        raise CaptchaError("bad_argument", f"{name} is required")
    if len(value) > cap:
        raise CaptchaError(
            "bad_argument", f"{name} is longer than {cap} characters"
        )
    return value


def _bool_arg(args: dict[str, Any], name: str, default: bool) -> bool:
    raw = args.get(name, default)
    if not isinstance(raw, bool):
        raise CaptchaError("bad_argument", f"{name} must be a boolean")
    return raw


def _roi_min_pct() -> float:
    try:
        value = float(os.environ.get(ROI_MIN_PCT_ENV) or DEFAULT_ROI_MIN_PCT)
    except (TypeError, ValueError):
        value = DEFAULT_ROI_MIN_PCT
    return max(0.01, min(MAX_ROI_PCT, value))


def _scratch_root() -> str:
    root = os.environ.get(SCRATCH_ROOT_ENV) or DEFAULT_SCRATCH_ROOT
    if not os.path.isabs(root):
        root = "/tmp"
    return root


def _scratch_dir(ticket_id: str) -> str:
    if not TICKET_RE.fullmatch(ticket_id):
        raise CaptchaError("bad_argument", "ticket_id is not a ticket")
    return os.path.join(_scratch_root(), f"cf-captcha-{ticket_id}")


def _remove_scratch(ticket_id: str) -> tuple[str, bool]:
    """Remove a ticket's scratch directory without following a symlink."""
    path = _scratch_dir(ticket_id)
    root = os.path.realpath(_scratch_root())
    real = os.path.realpath(path)
    if not (
        real == path
        or real.startswith(root + os.sep + "cf-captcha-")
    ):
        raise CaptchaError("release_failed", "scratch path escaped the root")
    if os.path.islink(path):
        try:
            os.unlink(path)
            return path, True
        except OSError as exc:
            raise CaptchaError(
                "release_failed", f"cannot remove scratch link: {_clean(exc)}"
            ) from exc
    if not os.path.exists(path):
        return path, False
    if not os.path.isdir(path):
        raise CaptchaError("release_failed", "scratch path is not a directory")
    try:
        shutil.rmtree(path)
        return path, True
    except OSError as exc:
        raise CaptchaError(
            "release_failed", f"cannot remove scratch frames: {_clean(exc)}"
        ) from exc


# ---------------------------------------------------------------------------
# Mirror URL validation
# ---------------------------------------------------------------------------


def parse_mirror_url(url: object) -> tuple[str, int, str]:
    """Return ``(host, port, token)`` for a strict loopback mirror URL.

    Accepted shape is exactly ``http://127.0.0.1:<port>/<token>/`` (the final
    slash is optional).  Anything else fails closed, including ``localhost``,
    ``::1``, userinfo, a query, a fragment, a second path segment or HTTPS.
    """
    if not isinstance(url, str):
        raise CaptchaError("bad_argument", "url must be a string")
    text = url.strip()
    if not text or len(text) > 512:
        raise CaptchaError("url_invalid", "url is empty or too long")
    if any(ch in text for ch in ("\x00", "\\", "\n", "\r", "\t", " ")):
        raise CaptchaError("url_invalid", "url contains whitespace or controls")
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise CaptchaError("url_invalid", f"url cannot be parsed: {_clean(exc)}")
    if parts.scheme != "http":
        raise CaptchaError(
            "url_not_loopback", "only http://127.0.0.1 mirror URLs are allowed"
        )
    if parts.username or parts.password:
        raise CaptchaError("url_invalid", "credentials in a mirror URL are not allowed")
    if parts.hostname != "127.0.0.1":
        raise CaptchaError(
            "url_not_loopback",
            "only the loopback address 127.0.0.1 is allowed",
        )
    try:
        port = parts.port
    except ValueError:
        raise CaptchaError("url_invalid", "url port is invalid") from None
    if port is None or port < 1 or port > 65535:
        raise CaptchaError("url_invalid", "url must contain an explicit TCP port")
    if parts.query or parts.fragment:
        raise CaptchaError("url_invalid", "a mirror URL has no query or fragment")
    match = re.fullmatch(r"/([0-9a-f]{8,64})/?", parts.path)
    if match is None:
        raise CaptchaError(
            "url_invalid",
            "mirror path must be /<8..64 lowercase hex token>/",
        )
    return "127.0.0.1", port, match.group(1)


# ---------------------------------------------------------------------------
# Surface helpers (mirror protocol only, no site knowledge)
# ---------------------------------------------------------------------------


def _find_node(nodes: object, node_id: object) -> dict[str, Any] | None:
    if not isinstance(node_id, str):
        return None
    stack = list(nodes) if isinstance(nodes, list) else []
    while stack:
        node = stack.pop(0)
        if not isinstance(node, dict):
            continue
        if node.get("node_id") == node_id:
            return node
        children = node.get("children")
        if isinstance(children, list):
            stack = list(children) + stack
    return None


def _iter_nodes(
    nodes: object, *, inside_control: bool = False
) -> Iterable[tuple[dict[str, Any], bool]]:
    if not isinstance(nodes, list):
        return
    for node in nodes:
        if not isinstance(node, dict):
            continue
        interactive = _is_interactive(node)
        yield node, inside_control
        if isinstance(node.get("children"), list):
            yield from _iter_nodes(
                node["children"], inside_control=inside_control or interactive
            )


def _rect(node: dict[str, Any]) -> dict[str, float]:
    raw = node.get("rect")
    if not isinstance(raw, dict):
        return {"x": 0.0, "y": 0.0, "w": 0.0, "h": 0.0}
    out: dict[str, float] = {}
    for key in ("x", "y", "w", "h"):
        number = _float(raw.get(key)) or 0.0
        out[key] = max(0.0, number) if key in ("w", "h") else number
    return out


def _visible(node: dict[str, Any]) -> bool:
    rect = _rect(node)
    if rect["w"] <= 0.0 or rect["h"] <= 0.0:
        return False
    style = node.get("style")
    if isinstance(style, dict):
        if str(style.get("display") or "").lower() == "none":
            return False
        if str(style.get("visibility") or "").lower() in ("hidden", "collapse"):
            return False
        opacity = _float(style.get("opacity"))
        if opacity is not None and opacity <= 0.01:
            return False
    return True


def _attrs(node: dict[str, Any]) -> dict[str, str]:
    raw = node.get("attrs")
    return raw if isinstance(raw, dict) else {}


def _is_interactive(node: dict[str, Any]) -> bool:
    tag = str(node.get("tag") or "").strip().lower()
    role = str(_attrs(node).get("role") or "").strip().lower()
    if tag in INTERACTIVE_TAGS or tag in POINTER_TAGS:
        return True
    if role in INTERACTIVE_ROLES:
        return True
    contenteditable = str(_attrs(node).get("contenteditable") or "").lower()
    return contenteditable in ("", "true", "plaintext-only") and (
        "contenteditable" in _attrs(node)
    )


def _role(node: dict[str, Any]) -> str:
    role = str(_attrs(node).get("role") or "").strip().lower()
    if role in INTERACTIVE_ROLES:
        return role
    tag = str(node.get("tag") or "").strip().lower()
    if tag == "input":
        field_type = str(_attrs(node).get("type") or "").strip().lower()
        return ROLE_BY_INPUT.get(field_type, "textbox")
    return ROLE_BY_TAG.get(tag, "generic")


def _label(node: dict[str, Any]) -> str:
    text = str(node.get("text") or "").strip()
    if text:
        return text[:MAX_NAME]
    attrs = _attrs(node)
    for key in ("aria-label", "title", "alt", "placeholder", "name", "id"):
        value = str(attrs.get(key) or "").strip()
        if value:
            return value[:MAX_NAME]
    return ""


def _enabled(node: dict[str, Any]) -> bool:
    attrs = _attrs(node)
    if str(attrs.get("aria-disabled") or "").strip().lower() == "true":
        return False
    return True


def _control_view(node: dict[str, Any]) -> dict[str, Any]:
    return {
        "node_id": str(node.get("node_id") or ""),
        "role": _role(node),
        "label": _label(node),
        "box": _rect(node),
        "enabled": _enabled(node),
        "tag": str(node.get("tag") or "")[:40],
    }


def _controls(surface: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for node, inside in _iter_nodes(surface.get("nodes")):
        if inside or not _is_interactive(node) or not _visible(node):
            continue
        node_id = str(node.get("node_id") or "")
        if not node_id or node_id in seen:
            continue
        seen.add(node_id)
        out.append(_control_view(node))
        if len(out) >= MAX_CONTROLS:
            break
    return out


def _media_view(node: dict[str, Any]) -> dict[str, Any]:
    texture = node.get("texture")
    texture_info: dict[str, Any] | None = None
    if isinstance(texture, dict):
        texture_info = {
            "w": texture.get("w"),
            "h": texture.get("h"),
            "updated_at": texture.get("updated_at"),
        }
    return {
        "node_id": str(node.get("node_id") or ""),
        "tag": str(node.get("tag") or "")[:40],
        "box": _rect(node),
        "opaque": node.get("opaque"),
        "has_texture": isinstance(texture, dict),
        "texture": texture_info,
        "texture_error": node.get("texture_error"),
    }


def _media_nodes(surface: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for node, inside in _iter_nodes(surface.get("nodes")):
        if inside or not _visible(node):
            continue
        tag = str(node.get("tag") or "").strip().lower()
        if tag in POINTER_TAGS or node.get("opaque") or isinstance(
            node.get("texture"), dict
        ):
            out.append(_media_view(node))
            if len(out) >= MAX_MEDIA_NODES:
                break
    return out


def _text_lines(surface: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for node, inside in _iter_nodes(surface.get("nodes")):
        if inside or not _visible(node) or _is_interactive(node):
            continue
        text = str(node.get("text") or "").strip()
        if len(text) < 2:
            continue
        text = _clean(text, 240)
        if text and text not in lines:
            lines.append(text)
        if len(lines) >= MAX_TEXT_LINES:
            break
    return lines


def _prompt(surface: dict[str, Any]) -> str:
    explicit = surface.get("prompt")
    if isinstance(explicit, str) and explicit.strip():
        return _clean(explicit.strip(), 240)
    explicit = surface.get("instruction")
    if isinstance(explicit, str) and explicit.strip():
        return _clean(explicit.strip(), 240)
    lines = _text_lines(surface)
    if not lines:
        return ""
    # Challenge frames are usually prompt text first, then controls.  Pick the
    # longest of the first few non-control lines instead of relying on a tag
    # name or a language-specific label.
    window = lines[:8]
    best = 0
    for index in range(1, len(window)):
        if len(window[index]) > len(window[best]):
            best = index
    return window[best][:240]


def _control_key(control: dict[str, Any]) -> tuple[str, str, str, bool]:
    return (
        str(control.get("node_id") or ""),
        str(control.get("role") or ""),
        str(control.get("label") or ""),
        bool(control.get("enabled")),
    )


def _controls_signature(controls: list[dict[str, Any]]) -> tuple[Any, ...]:
    return tuple(_control_key(item) for item in controls)


def _surface_id(surface: dict[str, Any]) -> str:
    value = surface.get("surface_id")
    if isinstance(value, str) and SURFACE_ID_RE.fullmatch(value):
        return value
    raise CaptchaError(
        "mirror_protocol_error", "mirror surface has no valid surface_id"
    )


def _frame_id(surface: dict[str, Any]) -> str:
    value = surface.get("frame_id")
    if isinstance(value, str) and value:
        return value[:64]
    return "frame-0"


def _committed(surface: dict[str, Any]) -> bool:
    for key in ("committed", "solved", "resolved"):
        if surface.get(key) is True:
            return True
    return False


def _surface_summary(surface: dict[str, Any]) -> dict[str, Any]:
    viewport = surface.get("viewport")
    frame_box = surface.get("frame_box")
    return {
        "surface_id": _surface_id(surface),
        "frame_id": _frame_id(surface),
        "frame_index": surface.get("frame_index"),
        "node_count": surface.get("node_count"),
        "truncated": surface.get("truncated") is True,
        "stable": surface.get("stable") is True,
        "viewport": viewport if isinstance(viewport, dict) else None,
        "frame_box": frame_box if isinstance(frame_box, dict) else None,
        "committed": _committed(surface),
    }


# ---------------------------------------------------------------------------
# PNG decoding and pixel diff
# ---------------------------------------------------------------------------


def _png_header(data: bytes) -> tuple[int, int, int, int, int, int]:
    if len(data) < 33 or not data.startswith(PNG_SIGNATURE):
        raise CaptchaError("decode_failed", "frame is not a PNG")
    length = struct.unpack(">I", data[8:12])[0]
    if data[12:16] != b"IHDR" or length != 13:
        raise CaptchaError("decode_failed", "PNG has no valid IHDR")
    width, height, depth, color, compression, filtering, interlace = (
        struct.unpack(">IIBBBBB", data[16:29])
    )
    if width <= 0 or height <= 0:
        raise CaptchaError("decode_failed", "PNG has an empty size")
    if width * height > MAX_DIFF_PIXELS:
        raise CaptchaError(
            "decode_failed", "PNG is larger than the pixel-diff budget"
        )
    if depth != 8:
        raise CaptchaError(
            "decode_failed", "only 8-bit PNG frames are supported"
        )
    if interlace != 0:
        raise CaptchaError(
            "decode_failed", "interlaced PNG frames are not supported"
        )
    if compression != 0 or filtering != 0:
        raise CaptchaError("decode_failed", "PNG uses an unknown coding method")
    if color not in (0, 2, 3, 4, 6):
        raise CaptchaError("decode_failed", "PNG colour type is unsupported")
    return width, height, depth, color, interlace, color


def _imagemagick_rgb(data: bytes) -> "np.ndarray":
    command = shutil.which("convert") or shutil.which("magick")
    if not command:
        raise CaptchaError("decoder_unavailable", "ImageMagick is not installed")
    argv = [command]
    if Path(command).name == "magick":
        argv.append("convert")
    argv += [
        "png:-",
        "-background",
        "black",
        "-alpha",
        "remove",
        "-alpha",
        "off",
        "-depth",
        "8",
        "RGB:-",
    ]
    try:
        result = subprocess.run(
            argv,
            input=data,
            capture_output=True,
            timeout=15.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CaptchaError(
            "decoder_unavailable", f"ImageMagick decode failed: {_clean(exc)}"
        ) from exc
    if result.returncode != 0:
        raise CaptchaError(
            "decode_failed",
            "ImageMagick could not decode the PNG: "
            + _clean(result.stderr.decode("utf-8", "replace"), 200),
        )
    width, height, *_ = _png_header(data)
    expected = width * height * 3
    if len(result.stdout) != expected:
        raise CaptchaError(
            "decode_failed",
            f"ImageMagick returned {len(result.stdout)} bytes, expected {expected}",
        )
    return np.frombuffer(result.stdout, dtype=np.uint8).reshape(
        height, width, 3
    )


def _png_decode_python(data: bytes) -> "np.ndarray":
    """Small non-interlaced 8-bit PNG decoder used when ImageMagick is absent."""
    width, height, _depth, color, _interlace, _ = _png_header(data)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color]
    pos = 8
    idat = bytearray()
    palette: bytearray | None = None
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        kind = data[pos + 4 : pos + 8]
        body = data[pos + 8 : pos + 8 + length]
        if len(body) != length:
            raise CaptchaError("decode_failed", "truncated PNG chunk")
        pos += 12 + length
        if kind == b"PLTE":
            palette = bytearray(body)
        elif kind == b"IDAT":
            idat.extend(body)
        elif kind == b"IEND":
            break
    if not idat:
        raise CaptchaError("decode_failed", "PNG has no image data")
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as exc:
        raise CaptchaError("decode_failed", f"PNG inflate failed: {exc}") from exc
    stride = width * channels
    if len(raw) != height * (stride + 1):
        raise CaptchaError("decode_failed", "PNG data size does not match its header")
    prev = np.zeros(stride, dtype=np.uint8)
    rows = np.empty((height, stride), dtype=np.uint8)
    for y in range(height):
        base = y * (stride + 1)
        kind = raw[base]
        line = np.frombuffer(
            raw, dtype=np.uint8, count=stride, offset=base + 1
        ).copy()
        if kind == 0:
            current = line
        elif kind == 1:
            current = line
            for offset in range(channels):
                current[offset::channels] = np.cumsum(
                    current[offset::channels], dtype=np.uint32
                ).astype(np.uint8)
        elif kind == 2:
            current = (line.astype(np.uint16) + prev.astype(np.uint16)).astype(
                np.uint8
            )
        elif kind in (3, 4):
            current = np.empty(stride, dtype=np.uint8)
            for x in range(stride):
                left = int(current[x - channels]) if x >= channels else 0
                up = int(prev[x])
                upper_left = int(prev[x - channels]) if x >= channels else 0
                if kind == 3:
                    predictor = (left + up) // 2
                else:
                    p = left + up - upper_left
                    pa, pb, pc = abs(p - left), abs(p - up), abs(p - upper_left)
                    predictor = (
                        left if pa <= pb and pa <= pc
                        else up if pb <= pc
                        else upper_left
                    )
                current[x] = (int(line[x]) + predictor) & 0xFF
        else:
            raise CaptchaError("decode_failed", f"unknown PNG filter {kind}")
        rows[y] = current
        prev = current
    if color == 0:
        gray = rows.reshape(height, width)
        return np.repeat(gray[:, :, None], 3, axis=2)
    if color == 2:
        return rows.reshape(height, width, 3)
    if color == 4:
        gray_alpha = rows.reshape(height, width, 2)
        return np.repeat(gray_alpha[:, :, :1], 3, axis=2)
    if color == 6:
        return rows.reshape(height, width, 4)[:, :, :3]
    if palette is None:
        raise CaptchaError("decode_failed", "indexed PNG has no palette")
    table = np.frombuffer(bytes(palette), dtype=np.uint8)
    if len(table) % 3:
        raise CaptchaError("decode_failed", "PNG palette is malformed")
    table = table.reshape(-1, 3)
    indices = rows.reshape(height, width)
    if int(indices.max()) >= len(table):
        raise CaptchaError("decode_failed", "PNG palette index is out of range")
    return table[indices]


def decode_png(data: bytes) -> "np.ndarray":
    """Decode PNG bytes to an RGB uint8 array (``height, width, 3``)."""
    if np is None:
        raise CaptchaError(
            "decoder_unavailable",
            "numpy is not installed; frame paths and hashes are still returned",
        )
    _png_header(data)
    if shutil.which("convert") or shutil.which("magick"):
        try:
            return _imagemagick_rgb(data)
        except CaptchaError:
            # Fall through to the numpy decoder for unusual colour types.
            pass
    return _png_decode_python(data)


def _read_image(path: str) -> "np.ndarray":
    if not isinstance(path, str) or not path:
        raise CaptchaError("bad_argument", "frame path must be a string")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise CaptchaError(
            "frame_missing", f"frame is not readable: {_clean(exc)}"
        ) from exc
    if size <= 0 or size > MAX_IMAGE_BYTES:
        raise CaptchaError("frame_missing", "frame is empty or too large")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_IMAGE_BYTES + 1)
    except OSError as exc:
        raise CaptchaError(
            "frame_missing", f"frame is not readable: {_clean(exc)}"
        ) from exc
    if len(data) > MAX_IMAGE_BYTES:
        raise CaptchaError("frame_missing", "frame is too large")
    return decode_png(data)


def _gray(rgb: "np.ndarray") -> "np.ndarray":
    return (
        rgb[:, :, 0].astype(np.float32) * 0.299
        + rgb[:, :, 1].astype(np.float32) * 0.587
        + rgb[:, :, 2].astype(np.float32) * 0.114
    )


def dhash(rgb: "np.ndarray") -> str:
    """64-bit difference hash as 16 lowercase hex digits."""
    gray = _gray(rgb)
    height, width = gray.shape
    small = np.empty((8, 9), dtype=np.float32)
    ys = np.linspace(0, height, 9).astype(int)
    xs = np.linspace(0, width, 10).astype(int)
    for row in range(8):
        y0, y1 = ys[row], ys[row + 1]
        if y1 <= y0:
            y1 = y0 + 1
        for col in range(9):
            x0, x1 = xs[col], xs[col + 1]
            if x1 <= x0:
                x1 = x0 + 1
            small[row, col] = gray[y0:y1, x0:x1].mean()
    bits = (small[:, 1:] > small[:, :-1]).reshape(-1)
    value = 0
    for bit in bits:
        value = (value << 1) | int(bool(bit))
    return f"{value:016x}"


def _hamming(left: str, right: str) -> int:
    return bin(int(left, 16) ^ int(right, 16)).count("1")


def _box_from_mask(mask: "np.ndarray", offset: tuple[int, int]) -> dict[str, int] | None:
    if not mask.any():
        return None
    rows = np.any(mask, axis=1)
    cols = np.any(mask, axis=0)
    y_indices = np.where(rows)[0]
    x_indices = np.where(cols)[0]
    x0 = int(x_indices[0]) + offset[0]
    x1 = int(x_indices[-1]) + offset[0]
    y0 = int(y_indices[0]) + offset[1]
    y1 = int(y_indices[-1]) + offset[1]
    return {"x": x0, "y": y0, "w": x1 - x0 + 1, "h": y1 - y0 + 1}


def _diff_mask(
    left: "np.ndarray", right: "np.ndarray", threshold: int
) -> "tuple[np.ndarray, np.ndarray]":
    if left.shape != right.shape:
        raise CaptchaError(
            "size_mismatch",
            f"frames differ in size: {left.shape[1]}x{left.shape[0]} vs "
            f"{right.shape[1]}x{right.shape[0]}",
        )
    delta = np.abs(left.astype(np.int16) - right.astype(np.int16)).max(axis=2)
    return delta > threshold, delta


def _diff_summary(
    left: "np.ndarray",
    right: "np.ndarray",
    *,
    threshold: int,
    roi: dict[str, int] | None,
) -> dict[str, Any]:
    height, width = left.shape[:2]
    if roi is not None:
        x0 = roi["x"]
        y0 = roi["y"]
        x1 = min(width, x0 + roi["w"])
        y1 = min(height, y0 + roi["h"])
        if x1 <= x0 or y1 <= y0:
            raise CaptchaError("bad_argument", "roi is outside the frames")
        left_crop = left[y0:y1, x0:x1]
        right_crop = right[y0:y1, x0:x1]
        offset = (x0, y0)
    else:
        left_crop, right_crop = left, right
        offset = (0, 0)
    mask, delta = _diff_mask(left_crop, right_crop, threshold)
    pixels = int(mask.sum())
    total = int(mask.size)
    return {
        "roi_delta_pct": round(pixels * 100.0 / total, 3) if total else 0.0,
        "changed_pixels": pixels,
        "changed_bbox": _box_from_mask(mask, offset),
        "mean_abs_delta": round(float(delta.mean()), 3) if total else 0.0,
        "max_abs_delta": int(delta.max()) if total else 0,
        "width": int(left_crop.shape[1]),
        "height": int(left_crop.shape[0]),
        "roi": roi,
        "threshold": threshold,
        "_mask": mask,
        "_offset": offset,
    }


def _public_diff(summary: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in summary.items() if not key.startswith("_")}


def _ambient_change(
    pre1: "np.ndarray",
    pre2: "np.ndarray",
    post1: "np.ndarray",
    post2: "np.ndarray",
    *,
    threshold: int,
) -> dict[str, Any]:
    """Diff that keeps only persistent change after masking ambient motion."""
    for frame in (post1, post2):
        if frame.shape != pre1.shape:
            raise CaptchaError(
                "size_mismatch",
                "the captured frame changed size during the action; "
                "no pixel verdict is claimed",
            )
    pre_ambient, _ = _diff_mask(pre1, pre2, threshold)
    post_ambient, _ = _diff_mask(post1, post2, threshold)
    first, _ = _diff_mask(pre2, post1, threshold)
    second, _ = _diff_mask(pre2, post2, threshold)
    persistent = first & second
    ambient = pre_ambient | post_ambient
    signal = persistent & ~ambient
    height, width = signal.shape
    pixels = int(signal.sum())
    total = int(signal.size)
    return {
        "roi_delta_pct": round(pixels * 100.0 / total, 3) if total else 0.0,
        "roi_delta_pct_raw": round(
            int((first & second).sum()) * 100.0 / total, 3
        )
        if total
        else 0.0,
        "changed_pixels": pixels,
        "changed_bbox": _box_from_mask(signal, (0, 0)),
        "ambient_pct": round(float(ambient.mean()) * 100.0, 3) if total else 0.0,
        "persistent_pct": round(
            float(persistent.mean()) * 100.0, 3
        )
        if total
        else 0.0,
        "width": width,
        "height": height,
        "threshold": threshold,
        "ambient_masked": True,
    }


# ---------------------------------------------------------------------------
# HTTP client for one mirror
# ---------------------------------------------------------------------------


class _SurfaceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_surface = False
        self.parts: list[str] = []
        self.found = False

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if self.found or tag.lower() != "script":
            return
        values = {name.lower(): (value or "") for name, value in attrs}
        if values.get("id") == "surface-data":
            self.in_surface = True
            self.found = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self.in_surface = False

    def handle_data(self, data: str) -> None:
        if self.in_surface:
            self.parts.append(data)


def parse_surface_html(body: bytes) -> dict[str, Any]:
    text = body.decode("utf-8", "replace")
    parser = _SurfaceParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        pass
    if not parser.found or not "".join(parser.parts).strip():
        raise CaptchaError(
            "mirror_protocol_error",
            "mirror HTML has no #surface-data snapshot",
        )
    try:
        surface = json.loads("".join(parser.parts))
    except json.JSONDecodeError as exc:
        raise CaptchaError(
            "mirror_protocol_error", f"surface snapshot is not JSON: {exc}"
        ) from exc
    if not isinstance(surface, dict):
        raise CaptchaError("mirror_protocol_error", "surface snapshot is not an object")
    return surface


class MirrorClient:
    """Bounded HTTP client.  No cookies, no redirects, no proxy, no TLS."""

    def __init__(self, host: str, port: int, token: str) -> None:
        self.host = host
        self.port = int(port)
        self.token = token
        self.timeout = HTTP_TIMEOUT_S
        self.prefix = f"/{token}/"

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        limit: int = MAX_JSON_BYTES,
    ) -> tuple[int, dict[str, str], bytes]:
        headers = {
            "Accept": "application/json, text/html;q=0.9",
            "Cache-Control": "no-store",
            "Connection": "close",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection: HTTPConnection | None = None
        try:
            connection = HTTPConnection(
                self.host, self.port, timeout=self.timeout
            )
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read(limit + 1)
            if len(data) > limit:
                raise CaptchaError(
                    "mirror_protocol_error",
                    f"mirror {method} response exceeded the size budget",
                )
            return (
                int(response.status),
                {k.lower(): v for k, v in response.getheaders()},
                data,
            )
        except CaptchaError:
            raise
        except (OSError, HTTPException, TimeoutError) as exc:
            raise CaptchaError(
                "mirror_unavailable",
                f"mirror is unreachable: {_clean(exc, 160)}",
            ) from exc
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass

    def load_surface(self) -> dict[str, Any]:
        status, headers, body = self._request(
            "GET", self.prefix, limit=MAX_HTML_BYTES
        )
        if status != 200:
            raise CaptchaError(
                "mirror_unavailable",
                f"mirror returned HTTP {status}: "
                + _clean(_json_error_text(body), 200),
            )
        content_type = headers.get("content-type", "").lower()
        if "json" in content_type:
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CaptchaError(
                    "mirror_protocol_error", f"mirror JSON is invalid: {exc}"
                ) from exc
            if isinstance(payload, dict) and isinstance(payload.get("surface"), dict):
                surface = payload["surface"]
            elif isinstance(payload, dict) and isinstance(
                payload.get("nodes"), list
            ):
                surface = payload
            else:
                raise CaptchaError(
                    "mirror_protocol_error", "mirror JSON has no surface"
                )
        else:
            surface = parse_surface_html(body)
        _surface_id(surface)  # fail early on a malformed snapshot
        if not isinstance(surface.get("nodes"), list):
            surface["nodes"] = []
        return surface

    def texture(self, node_id: str, surface_id: str) -> tuple[int, dict[str, Any]]:
        if not NODE_ID_RE.fullmatch(node_id):
            raise CaptchaError("bad_argument", "node_id is not a mirror node path")
        if not SURFACE_ID_RE.fullmatch(surface_id):
            raise CaptchaError("bad_argument", "surface_id is not a surface hash")
        path = (
            f"{self.prefix}texture?node_id={quote(node_id)}"
            f"&surface_id={quote(surface_id)}"
        )
        status, _headers, body = self._request("GET", path)
        payload = _loads_json(body)
        return status, payload

    def input(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        raw = json.dumps(event, ensure_ascii=False).encode("utf-8")
        if len(raw) > 64_000:
            raise CaptchaError("bad_argument", "input event is too large")
        status, _headers, body = self._request(
            "POST", self.prefix + "input", body=raw, limit=1_000_000
        )
        payload = _loads_json(body)
        return status, payload


def _loads_json(body: bytes) -> dict[str, Any]:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptchaError(
            "mirror_protocol_error", f"mirror JSON is invalid: {_clean(exc, 120)}"
        ) from exc
    if not isinstance(payload, dict):
        raise CaptchaError("mirror_protocol_error", "mirror JSON is not an object")
    return payload


def _json_error_text(body: bytes) -> str:
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return body.decode("utf-8", "replace")[:200]
    if isinstance(payload, dict):
        return str(payload.get("error") or payload.get("error_code") or "")
    return ""


# ---------------------------------------------------------------------------
# Tickets and journal
# ---------------------------------------------------------------------------


@dataclass
class Ticket:
    ticket_id: str
    host: str
    port: int
    token: str = field(repr=False)
    ttl_ms: int = DEFAULT_TTL_MS
    created_at: float = field(default_factory=_now)
    expires_at: float = 0.0
    last_used: float = field(default_factory=_now)
    surface: dict[str, Any] | None = None
    rev: int = 0
    frame_id: str = ""
    frame_epoch: int = 0
    prompt: str = ""
    controls: list[dict[str, Any]] = field(default_factory=list)
    media_nodes: list[dict[str, Any]] = field(default_factory=list)
    text_lines: list[str] = field(default_factory=list)
    prompt_history: list[dict[str, Any]] = field(default_factory=list)
    frames: list[dict[str, Any]] = field(default_factory=list)
    actions: list[dict[str, Any]] = field(default_factory=list)
    #: Latest before/after evidence of an applied action.  ``captcha_act``
    #: records it for the verify gate; ``captcha_state``/``captcha_wait``
    #: expose ``proof_ready`` and the proof summary.
    proof: dict[str, Any] | None = None
    #: Two-round bookkeeping.  ``captcha_round next`` is the only writer of
    #: ``rounds_completed``; nothing advances on its own.
    rounds_completed: int = 0
    round_proofs: list[dict[str, Any]] = field(default_factory=list)
    phase: str = "round1"
    solved: bool = False
    committed: bool = False
    mirror_surface_rev: int = 0
    scratch_dir: str = ""
    action_times: deque[float] = field(default_factory=deque)
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _key: tuple[Any, ...] | None = field(default=None, repr=False)
    _frame_seq: int = field(default=0, repr=False)

    def lease_rem_ms(self) -> int:
        return max(0, int((self.expires_at - _now()) * 1000.0))

    def handle(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "surface_rev": int(self.rev),
            "frame_epoch": int(self.frame_epoch),
            "lease_rem_ms": self.lease_rem_ms(),
            "committed": bool(self.committed),
        }

    def note_action_rate(self) -> None:
        now = _now()
        while self.action_times and now - self.action_times[0] >= 1.0:
            self.action_times.popleft()
        if len(self.action_times) >= MAX_ACTIONS_PER_SECOND:
            wait_ms = max(
                1,
                int((self.action_times[0] + 1.0 - now) * 1000.0) + 1,
            )
            raise CaptchaError(
                "rate_limited",
                f"at most {MAX_ACTIONS_PER_SECOND} actions per second per ticket",
                details={"retry_after_ms": wait_ms},
                ticket=self,
            )
        self.action_times.append(now)


class TicketStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tickets: dict[str, Ticket] = {}
        self._expired: dict[str, float] = {}
        #: Released tickets whose scratch frames were explicitly retained
        #: until a deadline (ticket TTL, at least MIN_RETAIN_MS).
        self._retained: dict[str, float] = {}
        self._stop = threading.Event()
        self._reaper = threading.Thread(
            target=self._reap_loop,
            name="captcha-mcp-ttl-reaper",
            daemon=True,
        )
        self._reaper.start()

    def _reap_loop(self) -> None:
        while not self._stop.wait(0.5):
            self.sweep()

    def __len__(self) -> int:
        with self._lock:
            return len(self._tickets)

    def sweep(self) -> None:
        expired: list[Ticket] = []
        due: list[str] = []
        with self._lock:
            now = _now()
            for ticket in list(self._tickets.values()):
                if now >= ticket.expires_at:
                    expired.append(self._tickets.pop(ticket.ticket_id))
                    self._expired[ticket.ticket_id] = now
            for ticket_id, when in list(self._expired.items()):
                if now - when > 60.0:
                    self._expired.pop(ticket_id, None)
            for ticket_id, when in list(self._retained.items()):
                if now >= when:
                    self._retained.pop(ticket_id, None)
                    due.append(ticket_id)
        for ticket in expired:
            try:
                _remove_scratch(ticket.ticket_id)
            except CaptchaError:
                pass
        for ticket_id in due:
            try:
                _remove_scratch(ticket_id)
            except CaptchaError:
                pass

    def create(
        self, host: str, port: int, token: str, ttl_ms: int
    ) -> Ticket:
        with self._lock:
            if len(self._tickets) >= MAX_TICKETS:
                raise CaptchaError(
                    "ticket_limit",
                    f"at most {MAX_TICKETS} live tickets are supported",
                )
            ticket_id = secrets.token_hex(8)
            while ticket_id in self._tickets:
                ticket_id = secrets.token_hex(8)
            scratch = _scratch_dir(ticket_id)
            try:
                os.mkdir(scratch, mode=0o700)
            except FileExistsError:
                if os.path.islink(scratch) or not os.path.isdir(scratch):
                    raise CaptchaError(
                        "scratch_failed",
                        "scratch path exists and is not a private directory",
                    )
            try:
                os.chmod(scratch, 0o700)
            except OSError as exc:
                raise CaptchaError(
                    "scratch_failed", f"cannot create scratch dir: {_clean(exc)}"
                ) from exc
            now = _now()
            ticket = Ticket(
                ticket_id=ticket_id,
                host=host,
                port=port,
                token=token,
                ttl_ms=ttl_ms,
                created_at=now,
                expires_at=now + ttl_ms / 1000.0,
                last_used=now,
                scratch_dir=scratch,
            )
            self._tickets[ticket_id] = ticket
            return ticket

    def get(self, ticket_id: object) -> Ticket:
        if not isinstance(ticket_id, str) or not ticket_id.strip():
            raise CaptchaError("bad_argument", "ticket_id is required")
        ticket_id = ticket_id.strip()
        with self._lock:
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                if ticket_id in self._expired:
                    raise CaptchaError(
                        "ticket_expired",
                        "ticket TTL has expired; attach again",
                    )
                raise CaptchaError("ticket_unknown", "ticket is unknown or released")
            if _now() >= ticket.expires_at:
                self._tickets.pop(ticket_id, None)
                self._expired[ticket_id] = _now()
            else:
                ticket.last_used = _now()
                return ticket
        try:
            _remove_scratch(ticket_id)
        except CaptchaError:
            pass
        raise CaptchaError(
            "ticket_expired", "ticket TTL has expired; attach again"
        )

    def remove(self, ticket_id: str) -> Ticket | None:
        with self._lock:
            return self._tickets.pop(ticket_id, None)

    def retain(self, ticket: Ticket) -> float:
        """Keep a released ticket's scratch frames until it expires.

        A normal release must not destroy the before/after proof the caller
        may still need; deletion is explicit (``purge=true``) or happens at
        the original TTL (never sooner than ``MIN_RETAIN_MS``).  Returns the
        absolute monotonic deadline.
        """
        with self._lock:
            deadline = max(
                ticket.expires_at, _now() + MIN_RETAIN_MS / 1000.0
            )
            self._retained[ticket.ticket_id] = deadline
            return deadline

    def close(self) -> None:
        self._stop.set()
        self._reaper.join(timeout=2.0)
        with self._lock:
            tickets = list(self._tickets.values())
            expired = list(self._expired)
            retained = list(self._retained)
            self._tickets.clear()
            self._expired.clear()
            self._retained.clear()
        for ticket in tickets:
            try:
                _remove_scratch(ticket.ticket_id)
            except CaptchaError:
                pass
        for ticket_id in expired:
            try:
                _remove_scratch(ticket_id)
            except CaptchaError:
                pass
        for ticket_id in retained:
            try:
                _remove_scratch(ticket_id)
            except CaptchaError:
                pass

    def all(self) -> list[Ticket]:
        with self._lock:
            return list(self._tickets.values())


def _apply_surface(
    ticket: Ticket,
    surface: dict[str, Any],
    *,
    initial: bool = False,
    source: str = "state",
) -> dict[str, Any]:
    """Update the ticket from a mirror surface and report what changed."""
    surface_id = _surface_id(surface)
    frame_id = _frame_id(surface)
    prompt = _prompt(surface)
    controls = _controls(surface)
    media = _media_nodes(surface)
    lines = _text_lines(surface)
    signature = _controls_signature(controls)
    key = (surface_id, frame_id, prompt, signature)
    changed_prompt = False
    changed_controls = False
    rev_advanced = False
    frame_advanced = False
    with ticket.lock:
        previous = ticket._key
        ticket.surface = surface
        ticket.mirror_surface_rev = _int_surface_rev(surface)
        if initial:
            ticket._key = key
            ticket.rev = 0
        elif key != previous:
            ticket._key = key
            ticket.rev += 1
            rev_advanced = True
        if initial:
            ticket.frame_id = frame_id
        elif frame_id != ticket.frame_id:
            ticket.frame_epoch += 1
            ticket.frame_id = frame_id
            frame_advanced = True
        if initial or prompt != ticket.prompt:
            changed_prompt = bool(ticket.prompt) or not initial
            ticket.prompt = prompt
        if initial or signature != _controls_signature(ticket.controls):
            changed_controls = True
        ticket.controls = controls
        ticket.media_nodes = media
        ticket.text_lines = lines
        if prompt:
            history = ticket.prompt_history
            if not history or history[-1].get("prompt") != prompt:
                history.append(
                    {
                        "t": round(_now() - ticket.created_at, 3),
                        "source": source,
                        "surface_rev": ticket.rev,
                        "frame_epoch": ticket.frame_epoch,
                        "prompt": prompt,
                    }
                )
                del history[:-50]
        if _committed(surface):
            ticket.committed = True
            ticket.solved = True
            ticket.phase = "solved"
    return {
        "rev_advanced": rev_advanced,
        "frame_advanced": frame_advanced,
        "prompt_changed": changed_prompt,
        "controls_changed": changed_controls,
    }


def _int_surface_rev(surface: dict[str, Any]) -> int:
    value = surface.get("surface_rev")
    if isinstance(value, int) and not isinstance(value, bool):
        return max(0, min(10**9, value))
    return 0


# ---------------------------------------------------------------------------
# Frame capture
# ---------------------------------------------------------------------------


def _texture_call(
    client: MirrorClient,
    surface: dict[str, Any],
    node_id: str,
    *,
    attempts: int = 4,
) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
    """Fetch one texture, waiting out the mirror's own FPS limiter."""
    surface_id = _surface_id(surface)
    last_error: CaptchaError | None = None
    for attempt in range(max(1, attempts)):
        status, payload = client.texture(node_id, surface_id)
        if status == 429:
            retry = payload.get("retry_after_ms")
            wait_ms = retry if isinstance(retry, int) and retry > 0 else 250
            last_error = CaptchaError(
                "texture_rate_limited",
                f"mirror texture refresh is limited; retry after {wait_ms} ms",
                details={"retry_after_ms": wait_ms},
            )
            if attempt + 1 < attempts:
                time.sleep(min(1.0, wait_ms / 1000.0))
                continue
            raise last_error
        if status == 409:
            details = {
                "surface_id": payload.get("surface_id"),
            }
            raise CaptchaError(
                "stale_surface",
                "surface_id no longer matches the mirror surface",
                details=details,
            )
        if status != 200 or payload.get("ok") is not True:
            raise CaptchaError(
                "capture_failed",
                f"texture request failed with HTTP {status}: "
                + _clean(payload.get("error") or payload.get("error_code"), 200),
                details={
                    "status": status,
                    "error_code": payload.get("error_code"),
                    "texture_error": payload.get("texture_error"),
                },
            )
        texture = payload.get("texture")
        if not isinstance(texture, dict):
            raise CaptchaError(
                "capture_failed", "mirror returned no texture object"
            )
        data_url = texture.get("data_url")
        if not isinstance(data_url, str) or not data_url.startswith(
            "data:image/png;base64,"
        ):
            raise CaptchaError(
                "capture_failed", "mirror texture is not a PNG data URL"
            )
        encoded = data_url[len("data:image/png;base64,"):]
        try:
            png = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise CaptchaError(
                "capture_failed", "mirror texture base64 is invalid"
            ) from exc
        if len(png) > MAX_FRAME_BYTES:
            raise CaptchaError("capture_failed", "frame exceeds the size budget")
        _png_header(png)
        return png, texture, payload
    raise last_error or CaptchaError("capture_failed", "texture capture failed")


def _frame_record(
    ticket: Ticket,
    png: bytes,
    *,
    node_id: str,
    t_ms: float,
    index: int,
) -> dict[str, Any]:
    width, height = struct.unpack(">II", png[16:24])
    return {
        "index": index,
        "path": "",
        "sha256": hashlib.sha256(png).hexdigest(),
        "t_ms": round(t_ms, 1),
        "w": int(width),
        "h": int(height),
        "node_id": node_id,
    }


def _texture_retryable(exc: CaptchaError) -> bool:
    """Whether a texture failure can heal while the frame becomes visible.

    ``node_not_found`` and malformed requests are programming errors and must
    fail immediately; a hidden/stale/offscreen frame is exactly the case the
    bounded proof wait exists for.
    """
    if exc.code in ("stale_surface", "texture_rate_limited"):
        return True
    if exc.code == "capture_failed":
        details = exc.details or {}
        if details.get("error_code") in TRANSIENT_TEXTURE_ERRORS:
            return True
        if details.get("texture_error") in TRANSIENT_TEXTURE_ERRORS:
            return True
        status = details.get("status")
        if isinstance(status, int) and not isinstance(status, bool):
            return status >= 500
    return False


def _save_frame(ticket: Ticket, png: bytes, name: str) -> str:
    path = os.path.join(ticket.scratch_dir, name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
        try:
            written = 0
            while written < len(png):
                chunk = os.write(descriptor, png[written:])
                if chunk <= 0:
                    raise OSError("short write")
                written += chunk
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.chmod(path, 0o600)
    except FileExistsError:
        raise
    except OSError as exc:
        raise CaptchaError(
            "capture_failed", f"cannot write frame: {_clean(exc)}"
        ) from exc
    return path


def _frame_name(ticket: Ticket, prefix: str, sha256: str) -> str:
    with ticket.lock:
        ticket._frame_seq += 1
        sequence = ticket._frame_seq
    return f"{prefix}-{sequence:04d}-{sha256[:8]}.png"


def _unique_node(
    ticket: Ticket, node_id: object, *, require_media: bool = True
) -> dict[str, Any]:
    surface = ticket.surface or {}
    if node_id is not None:
        node = _find_node(surface.get("nodes"), node_id)
        if node is None:
            raise CaptchaError(
                "node_not_found", "node_id is not in the current surface",
                ticket=ticket,
            )
        if require_media and not _is_media_node(node):
            raise CaptchaError(
                "node_not_media",
                "node has no canvas/video/opaque texture to capture",
                ticket=ticket,
            )
        if not _visible(node):
            raise CaptchaError(
                "node_not_visible", "node has no visible box", ticket=ticket
            )
        return node
    for node, inside in _iter_nodes(surface.get("nodes")):
        if not inside and _visible(node) and _is_media_node(node):
            return node
    raise CaptchaError(
        "no_media_node",
        "the surface has no visible canvas/video/opaque node",
        ticket=ticket,
    )


def _is_media_node(node: dict[str, Any]) -> bool:
    tag = str(node.get("tag") or "").strip().lower()
    return (
        tag in POINTER_TAGS
        or bool(node.get("opaque"))
        or isinstance(node.get("texture"), dict)
    )


def _frame_point(
    surface: dict[str, Any],
    *,
    node_id: object = None,
    rel_x: object = None,
    rel_y: object = None,
    frame_x: object = None,
    frame_y: object = None,
) -> tuple[float, float]:
    """Return a point relative to the committed frame box.

    ``frame_x``/``frame_y`` are already frame-relative.  A node point is
    projected to page coordinates first and then rebased onto the frame box,
    which is exactly what the mirror's ``frame_rel_x``/``frame_rel_y`` expects.
    """
    if (frame_x is None) != (frame_y is None):
        raise CaptchaError(
            "bad_argument", "frame_x and frame_y must be supplied together"
        )
    if frame_x is not None:
        relative_x = _float(frame_x)
        relative_y = _float(frame_y)
        if relative_x is None or relative_y is None:
            raise CaptchaError(
                "bad_argument", "frame_x/frame_y must be finite numbers"
            )
    else:
        if not isinstance(node_id, str) or not node_id:
            raise CaptchaError(
                "bad_argument", "node_id or frame_x/frame_y is required"
            )
        node = _find_node(surface.get("nodes"), node_id)
        if node is None:
            raise CaptchaError(
                "node_not_found", "node_id is not in the current surface"
            )
        rect = _rect(node)
        rx = rect["w"] / 2.0 if rel_x is None else _float(rel_x)
        ry = rect["h"] / 2.0 if rel_y is None else _float(rel_y)
        if rx is None or ry is None:
            raise CaptchaError(
                "bad_argument", "rel_x/rel_y must be finite numbers"
            )
        rx = max(0.0, min(rect["w"], rx))
        ry = max(0.0, min(rect["h"], ry))
        origin = surface.get("frame_root_box")
        if not isinstance(origin, dict):
            origin = surface.get("frame_box") or {"x": 0.0, "y": 0.0}
        scale = surface.get("frame_scale")
        if not isinstance(scale, dict):
            scale = {"x": 1.0, "y": 1.0}
        local = surface.get("frame_local_origin")
        if not isinstance(local, dict):
            local = {"x": 0.0, "y": 0.0}
        sx = _float(scale.get("x")) or 1.0
        sy = _float(scale.get("y")) or 1.0
        lx = _float(local.get("x")) or 0.0
        ly = _float(local.get("y")) or 0.0
        page_x = (_float(origin.get("x")) or 0.0) + sx * (
            rect["x"] - lx + rx
        )
        page_y = (_float(origin.get("y")) or 0.0) + sy * (
            rect["y"] - ly + ry
        )
    box = surface.get("frame_box")
    if not isinstance(box, dict):
        raise CaptchaError(
            "surface_missing", "surface has no committed frame box"
        )
    bx = _float(box.get("x")) or 0.0
    by = _float(box.get("y")) or 0.0
    bw = _float(box.get("w")) or 0.0
    bh = _float(box.get("h")) or 0.0
    if frame_x is None:
        relative_x = page_x - bx
        relative_y = page_y - by
    relative_x = round(float(relative_x), 2)
    relative_y = round(float(relative_y), 2)
    if not (0.0 <= relative_x <= bw and 0.0 <= relative_y <= bh):
        raise CaptchaError(
            "outside_frame",
            "the mapped point is outside the committed challenge frame",
        )
    return relative_x, relative_y


def _frame_box_of_node(
    surface: dict[str, Any], node: dict[str, Any]
) -> dict[str, float]:
    """Project a node's box into frame coordinates (the mirror's pointer space)."""
    node_id = str(node.get("node_id") or "")
    rect = _rect(node)
    left, top = _frame_point(surface, node_id=node_id, rel_x=0.0, rel_y=0.0)
    right, bottom = _frame_point(
        surface, node_id=node_id, rel_x=rect["w"], rel_y=rect["h"]
    )
    x0, x1 = sorted((left, right))
    y0, y1 = sorted((top, bottom))
    return {
        "x": round(x0, 2),
        "y": round(y0, 2),
        "w": round(x1 - x0, 2),
        "h": round(y1 - y0, 2),
    }


def _grid_inset(raw: object) -> dict[str, float]:
    """Parse ``inset`` as a number, ``{x,y}`` or four explicit sides."""
    inset = {"left": 0.0, "top": 0.0, "right": 0.0, "bottom": 0.0}
    if raw is None:
        return inset
    number = _float(raw)
    if number is not None:
        if number < 0:
            raise CaptchaError("bad_argument", "inset must not be negative")
        return {side: number for side in inset}
    if not isinstance(raw, dict):
        raise CaptchaError(
            "bad_argument", "inset must be a number or an object"
        )
    if "x" in raw or "y" in raw:
        x = _float(raw.get("x", 0.0))
        y = _float(raw.get("y", 0.0))
        if x is None or y is None:
            raise CaptchaError("bad_argument", "inset.x/inset.y must be finite")
        inset["left"] = inset["right"] = x
        inset["top"] = inset["bottom"] = y
    for side, key in (
        ("left", "left"),
        ("top", "top"),
        ("right", "right"),
        ("bottom", "bottom"),
    ):
        if key in raw:
            value = _float(raw.get(key))
            if value is None:
                raise CaptchaError(
                    "bad_argument", f"inset.{key} must be a finite number"
                )
            inset[side] = value
    if any(value < 0 for value in inset.values()):
        raise CaptchaError("bad_argument", "inset must not be negative")
    return inset


def _grid_cell_offset(raw: object) -> dict[str, float]:
    if raw is None:
        return {"x": 0.0, "y": 0.0}
    if not isinstance(raw, dict):
        raise CaptchaError(
            "bad_argument", "cell_offset must be an object with x/y"
        )
    x = _float(raw.get("x", 0.0))
    y = _float(raw.get("y", 0.0))
    if x is None or y is None:
        raise CaptchaError(
            "bad_argument", "cell_offset.x/cell_offset.y must be finite"
        )
    return {"x": x, "y": y}


def _parse_grid(
    action: dict[str, Any],
    canvas_box: dict[str, float],
    node_id: str,
) -> dict[str, Any]:
    """Parse a 0-based image grid anchored at the canvas content origin.

    ``grid.x``/``grid.y`` are offsets *inside* the canvas node box in frame
    coordinates (so the default ``0,0`` is the canvas top-left).  Cell
    centers are computed in frame coordinates:

        x = canvas.x + grid.x + inset.left + (col + 0.5) * usable_w / cols
        y = canvas.y + grid.y + inset.top  + (row + 0.5) * usable_h / rows

    Rows and columns are **0-based**.  A grid that leaves the canvas or a cell
    outside the declared rows/columns is a hard error, never a clamped guess.
    """
    raw = action.get("grid")
    if not isinstance(raw, dict):
        raise CaptchaError(
            "bad_argument",
            "drag_cell needs grid {x,y,w,h,rows,cols} in frame coordinates",
        )
    x = _float(raw.get("x", 0.0))
    y = _float(raw.get("y", 0.0))
    w = _float(raw.get("w"))
    h = _float(raw.get("h"))
    rows = raw.get("rows")
    cols = raw.get("cols")
    if x is None or y is None:
        raise CaptchaError("bad_argument", "grid.x/grid.y must be finite")
    if w is None or h is None or w <= 0.0 or h <= 0.0:
        raise CaptchaError(
            "bad_argument", "grid.w/grid.h must be positive numbers"
        )
    for name, value in (("rows", rows), ("cols", cols)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise CaptchaError("bad_argument", f"grid.{name} must be an integer")
    if not (1 <= rows <= MAX_GRID_ROWS):
        raise CaptchaError(
            "bad_argument", f"grid.rows must be 1..{MAX_GRID_ROWS}"
        )
    if not (1 <= cols <= MAX_GRID_COLS):
        raise CaptchaError(
            "bad_argument", f"grid.cols must be 1..{MAX_GRID_COLS}"
        )
    if rows * cols > MAX_GRID_CELLS:
        raise CaptchaError(
            "bad_argument", f"grid is limited to {MAX_GRID_CELLS} cells"
        )
    inset = _grid_inset(
        action.get("inset", raw.get("inset"))
    )
    offset = _grid_cell_offset(
        action.get("cell_offset", raw.get("cell_offset"))
    )
    usable_w = w - inset["left"] - inset["right"]
    usable_h = h - inset["top"] - inset["bottom"]
    if usable_w <= 0.0 or usable_h <= 0.0:
        raise CaptchaError(
            "bad_argument", "inset leaves no usable grid area"
        )
    gx = canvas_box["x"] + x
    gy = canvas_box["y"] + y
    tolerance = 0.01
    if (
        x < 0.0
        or y < 0.0
        or gx + w > canvas_box["x"] + canvas_box["w"] + tolerance
        or gy + h > canvas_box["y"] + canvas_box["h"] + tolerance
    ):
        raise CaptchaError(
            "grid_outside_canvas",
            "grid must lie inside the canvas box",
            details={
                "canvas": canvas_box,
                "grid": {"x": x, "y": y, "w": w, "h": h},
            },
        )
    return {
        "node_id": node_id,
        "canvas": dict(canvas_box),
        "x": round(gx, 4),
        "y": round(gy, 4),
        "w": round(float(w), 4),
        "h": round(float(h), 4),
        "rows": int(rows),
        "cols": int(cols),
        "inset": inset,
        "cell_offset": offset,
        "usable_w": round(usable_w, 4),
        "usable_h": round(usable_h, 4),
    }


def _grid_cell_center(
    grid: dict[str, Any], row: int, col: int
) -> tuple[float, float]:
    cell_w = grid["usable_w"] / grid["cols"]
    cell_h = grid["usable_h"] / grid["rows"]
    x = (
        grid["x"]
        + grid["inset"]["left"]
        + (col + 0.5) * cell_w
        + grid["cell_offset"]["x"]
    )
    y = (
        grid["y"]
        + grid["inset"]["top"]
        + (row + 0.5) * cell_h
        + grid["cell_offset"]["y"]
    )
    return round(x, 2), round(y, 2)


def _cell_arg(
    value: object, name: str, rows: int, cols: int
) -> dict[str, int]:
    if not isinstance(value, dict):
        raise CaptchaError(
            "bad_argument", f"{name} must be an object with row/col"
        )
    row = value.get("row")
    col = value.get("col")
    for key, number, limit in (("row", row, rows), ("col", col, cols)):
        if isinstance(number, bool) or not isinstance(number, int):
            raise CaptchaError(
                "bad_argument", f"{name}.{key} must be an integer"
            )
        if number < 0 or number >= limit:
            raise CaptchaError(
                "cell_out_of_range",
                f"{name}.{key}={number} is outside the 0-based "
                f"{limit} {key} range",
                details={
                    "cell": name,
                    "row": row,
                    "col": col,
                    "rows": rows,
                    "cols": cols,
                },
            )
    return {"row": int(row), "col": int(col)}


def _drag_source_point(
    value: object,
    name: str,
    canvas_box: dict[str, float],
    frame_w: float,
    frame_h: float,
) -> tuple[float, float]:
    """A mixed-drag source in frame coordinates, clamped into the canvas.

    ``from_point`` names an element of the challenge image that is *outside*
    the declared grid (e.g. a "move" tile next to the cut-out).  It uses the
    same frame coordinates as the grid and cell centers and must lie inside
    the committed challenge frame; a point that only overshoots the canvas
    edge is clamped onto the canvas box, exactly like ``rel_x``/``rel_y``
    clamp to a node, so a border tile can still be grabbed.
    """
    if not isinstance(value, dict):
        raise CaptchaError(
            "bad_argument", f"{name} must be an object with x/y"
        )
    x = _float(value.get("x"))
    y = _float(value.get("y"))
    if x is None or y is None:
        raise CaptchaError(
            "bad_argument", f"{name}.x/{name}.y must be finite numbers"
        )
    if not (0.0 <= x <= frame_w and 0.0 <= y <= frame_h):
        raise CaptchaError(
            "outside_frame",
            f"{name} is outside the committed challenge frame",
            details={
                "point": {"x": x, "y": y},
                "frame": {"w": frame_w, "h": frame_h},
            },
        )
    clamped_x = round(
        max(canvas_box["x"], min(canvas_box["x"] + canvas_box["w"], x)), 2
    )
    clamped_y = round(
        max(canvas_box["y"], min(canvas_box["y"] + canvas_box["h"], y)), 2
    )
    return clamped_x, clamped_y


def _drag_cell_geometry(
    action: dict[str, Any],
    surface: dict[str, Any],
    canvas_node: dict[str, Any],
) -> dict[str, Any]:
    node_id = str(canvas_node.get("node_id") or "")
    canvas_box = _frame_box_of_node(surface, canvas_node)
    grid = _parse_grid(action, canvas_box, node_id)
    raw_from_cell = action.get("from_cell")
    raw_from_point = action.get("from_point")
    has_cell = raw_from_cell is not None
    has_point = raw_from_point is not None
    if has_cell == has_point:
        raise CaptchaError(
            "bad_argument",
            "drag_cell needs exactly one of from_cell (a grid cell) or "
            "from_point (frame coordinates); both are set fail closed",
        )
    to_cell = _cell_arg(
        action.get("to_cell"), "to_cell", grid["rows"], grid["cols"]
    )
    to_x, to_y = _grid_cell_center(grid, to_cell["row"], to_cell["col"])
    frame_box = surface.get("frame_box") or {}
    fw = _float(frame_box.get("w")) or 0.0
    fh = _float(frame_box.get("h")) or 0.0
    from_cell: dict[str, int] | None = None
    if has_cell:
        from_cell = _cell_arg(
            raw_from_cell, "from_cell", grid["rows"], grid["cols"]
        )
        from_x, from_y = _grid_cell_center(
            grid, from_cell["row"], from_cell["col"]
        )
        source_label = "from_cell"
    else:
        # Mixed drag: the source is an element of the challenge image that
        # is *outside* the declared grid (e.g. a "move" tile next to the
        # cut-out).  It is given in the same frame coordinates as
        # ``grid``/cell centers and is clamped into the canvas box, but a
        # point outside the committed challenge frame is still a hard error,
        # never a guess.
        from_x, from_y = _drag_source_point(
            raw_from_point, "from_point", canvas_box, fw, fh
        )
        source_label = "from_point"
    for label, x, y in (
        (source_label, from_x, from_y),
        ("to_cell", to_x, to_y),
    ):
        if not (
            canvas_box["x"] - 0.01 <= x <= canvas_box["x"] + canvas_box["w"] + 0.01
            and canvas_box["y"] - 0.01
            <= y
            <= canvas_box["y"] + canvas_box["h"] + 0.01
        ):
            raise CaptchaError(
                "cell_out_of_range",
                f"{label} center is outside the canvas box",
                details={"center": {"x": x, "y": y}, "canvas": canvas_box},
            )
        if not (0.0 <= x <= fw and 0.0 <= y <= fh):
            raise CaptchaError(
                "cell_out_of_range",
                f"{label} center is outside the committed challenge frame",
                details={
                    "center": {"x": x, "y": y},
                    "frame": {"w": fw, "h": fh},
                },
            )
    public_grid = {
        key: grid[key]
        for key in (
            "node_id",
            "canvas",
            "x",
            "y",
            "w",
            "h",
            "rows",
            "cols",
            "inset",
            "cell_offset",
        )
    }
    return {
        "grid": public_grid,
        "from_cell": from_cell,
        "from_point": (
            {"x": from_x, "y": from_y} if not has_cell else None
        ),
        "to_cell": to_cell,
        "from_center": {"x": from_x, "y": from_y},
        "source_point": {"x": from_x, "y": from_y},
        "to_center": {"x": to_x, "y": to_y},
        "cell_center": {
            "x": to_x,
            "y": to_y,
            "row": to_cell["row"],
            "col": to_cell["col"],
        },
        "target_cell": dict(to_cell),
        "source_cell": dict(from_cell) if from_cell is not None else None,
    }


def _next_round_control(surface: dict[str, Any]) -> dict[str, Any] | None:
    """A visible, enabled "next challenge/round" control, if the mirror has one."""
    hit: dict[str, Any] | None = None
    for node, inside in _iter_nodes(surface.get("nodes")):
        if inside or not _is_interactive(node) or not _visible(node):
            continue
        if not _enabled(node):
            continue
        label = _label(node)
        if label and NEXT_ROUND_LABEL_RE.search(label):
            hit = _control_view(node)
    return hit


def _verify_control(surface: dict[str, Any]) -> dict[str, Any] | None:
    """A visible, enabled check/submit control on the current surface."""
    hit: dict[str, Any] | None = None
    for node, inside in _iter_nodes(surface.get("nodes")):
        if inside or not _is_interactive(node) or not _visible(node):
            continue
        if not _enabled(node):
            continue
        label = _label(node)
        if label and VERIFY_LABEL_RE.search(label):
            hit = _control_view(node)
    return hit


def _ready_signals(*sources: object) -> bool:
    """Explicit mirror "solved/token ready" signals; never infer from pixels."""
    for source in sources:
        if not isinstance(source, dict):
            continue
        for key in ("committed", "solved", "resolved", "token_ready", "ready"):
            if source.get(key) is True:
                return True
        token = source.get("token")
        if isinstance(token, str) and token.strip():
            return True
    return False


# ---------------------------------------------------------------------------
# Contact sheet
# ---------------------------------------------------------------------------


def _build_sheet(ticket: Ticket, frames: list[dict[str, Any]]) -> dict[str, Any]:
    if not frames:
        return {"path": None, "kind": None}
    montage = shutil.which("montage")
    if montage:
        out = os.path.join(ticket.scratch_dir, "sheet.png")
        argv = [
            montage,
            "-background",
            "#111111",
            "-fill",
            "#eeeeee",
            "-pointsize",
            "12",
            "-label",
            "%f",
            *[frame["path"] for frame in frames],
            "-tile",
            "4x",
            "-geometry",
            "+2+2",
            out,
        ]
        try:
            result = subprocess.run(
                argv, capture_output=True, timeout=20.0, check=False
            )
        except (OSError, subprocess.SubprocessError):
            result = None
        if result is not None and result.returncode == 0 and os.path.isfile(out):
            try:
                os.chmod(out, 0o600)
            except OSError:
                pass
            return {"path": out, "kind": "png"}
    out = os.path.join(ticket.scratch_dir, "sheet.html")
    items = []
    for frame in frames:
        name = html.escape(os.path.basename(frame["path"]), quote=True)
        stamp = html.escape(f"#{frame['index']} +{frame['t_ms']}ms", quote=True)
        items.append(
            f'<figure><img src="{name}" alt="{stamp}">'
            f"<figcaption>{stamp}</figcaption></figure>"
        )
    body = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>captcha frames</title><style>"
        "body{background:#111;color:#eee;font:12px sans-serif;margin:8px}"
        "figure{display:inline-block;margin:4px}img{image-rendering:pixelated}"
        "</style></head><body>"
        + "".join(items)
        + "</body></html>"
    )
    try:
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.chmod(out, 0o600)
    except OSError as exc:
        raise CaptchaError(
            "capture_failed", f"cannot write contact sheet: {_clean(exc)}"
        ) from exc
    return {"path": out, "kind": "html"}


def _grid_overlay(
    ticket: Ticket,
    source_path: str,
    grid: dict[str, Any],
    cells: list[dict[str, Any]],
) -> dict[str, Any]:
    """Draw cell borders and 0-based cell numbers over one canvas frame.

    ImageMagick is used when present; the fallback is a self-contained SVG
    with the PNG embedded, so calibration never depends on an optional tool.
    """
    try:
        with open(source_path, "rb") as handle:
            png = handle.read()
        width, height, *_rest = _png_header(png)
    except (OSError, CaptchaError) as exc:
        raise CaptchaError(
            "capture_failed", f"cannot read grid frame: {_clean(exc)}"
        ) from exc
    canvas = grid["canvas"]
    grid_rel_x = grid["x"] - canvas["x"]
    grid_rel_y = grid["y"] - canvas["y"]
    sx = width / grid["w"] if grid["w"] else 1.0
    sy = height / grid["h"] if grid["h"] else 1.0
    cell_w = grid["usable_w"] / grid["cols"] * sx
    cell_h = grid["usable_h"] / grid["rows"] * sy
    left = (grid_rel_x + grid["inset"]["left"]) * sx
    top = (grid_rel_y + grid["inset"]["top"]) * sy
    right = left + cell_w * grid["cols"]
    bottom = top + cell_h * grid["rows"]
    line_segments: list[tuple[float, float, float, float]] = []
    for col in range(grid["cols"] + 1):
        x = left + col * cell_w
        line_segments.append((x, top, x, bottom))
    for row in range(grid["rows"] + 1):
        y = top + row * cell_h
        line_segments.append((left, y, right, y))
    text_items: list[tuple[float, float, str]] = []
    for cell in cells:
        number = cell["number"]
        x = left + (cell["col"] + 0.15) * cell_w
        y = top + (cell["row"] + 0.72) * cell_h
        text_items.append((x, y, str(number)))
    point = max(9, min(18, int(min(cell_w, cell_h) * 0.35)))
    line_cmd = " ".join(
        f"line {x1:.2f},{y1:.2f} {x2:.2f},{y2:.2f}"
        for x1, y1, x2, y2 in line_segments
    )
    text_cmd = " ".join(
        f"text {x:.2f},{y:.2f} '{number}'"
        for x, y, number in text_items
    )
    exe = shutil.which("magick") or shutil.which("convert")
    out = os.path.join(
        ticket.scratch_dir,
        _frame_name(ticket, "grid-overlay", hashlib.sha256(png).hexdigest()[:12]),
    )
    if exe:
        argv = [
            exe,
            source_path,
            "-stroke",
            "#ff2d55",
            "-strokewidth",
            "1",
            "-fill",
            "none",
            "-draw",
            line_cmd,
            "-stroke",
            "none",
            "-fill",
            "#ffee00",
            "-pointsize",
            str(point),
            "-draw",
            text_cmd,
            out,
        ]
        try:
            result = subprocess.run(
                argv, capture_output=True, timeout=20.0, check=False
            )
        except (OSError, subprocess.SubprocessError):
            result = None
        if result is not None and result.returncode == 0 and os.path.isfile(out):
            try:
                os.chmod(out, 0o600)
            except OSError:
                pass
            return {"path": out, "kind": "png", "w": width, "h": height}
    # SVG fallback: embed the exact canvas frame plus the same overlay.
    encoded = base64.b64encode(png).decode("ascii")
    svg_lines = "".join(
        f'<line x1="{x1:.2f}" y1="{y1:.2f}" '
        f'x2="{x2:.2f}" y2="{y2:.2f}"/>'
        for x1, y1, x2, y2 in line_segments
    )
    svg_texts = "".join(
        f'<text x="{x:.2f}" y="{y:.2f}">{number}</text>'
        for x, y, number in text_items
    )
    body = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">'
        f'<image href="data:image/png;base64,{encoded}" width="{width}" '
        f'height="{height}"/>'
        f'<g stroke="#ff2d55" stroke-width="1" fill="none">{svg_lines}</g>'
        f'<g fill="#ffee00" font-family="monospace" font-size="{point}">'
        f"{svg_texts}</g></svg>"
    )
    out = os.path.splitext(out)[0] + ".svg"
    try:
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.chmod(out, 0o600)
    except OSError as exc:
        raise CaptchaError(
            "capture_failed", f"cannot write grid overlay: {_clean(exc)}"
        ) from exc
    return {"path": out, "kind": "svg", "w": width, "h": height}


# ---------------------------------------------------------------------------
# MCP server
# ---------------------------------------------------------------------------

TOOLS: dict[str, dict[str, Any]] = {
    "captcha_attach": {
        "description": (
            "Attach to one live loopback challenge mirror. Accepts only "
            "http://127.0.0.1:<port>/<token>/ and returns the prompt, "
            "controls, media nodes and a ticket handle. No challenge JS, "
            "no cookies, no auto-solve."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "http://127.0.0.1:<port>/<token>/",
                },
                "ttl_ms": {
                    "type": "integer",
                    "minimum": MIN_TTL_MS,
                    "maximum": MAX_TTL_MS,
                    "default": DEFAULT_TTL_MS,
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    "captcha_state": {
        "description": (
            "Read the current mirror surface: prompt, controls "
            "(node_id, role, label, box, enabled), media nodes and the "
            "frame epoch/revision handle."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"ticket": {"type": "string"}},
            "required": ["ticket"],
            "additionalProperties": False,
        },
    },
    "captcha_capture": {
        "description": (
            "Capture one or a burst of PNG frames from the mirror /texture "
            "endpoint, deduplicate by sha256, and build a contact sheet. "
            "Duration <= 5000 ms, fps <= 12, at most 60 frames."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "node_id": {"type": "string"},
                "mode": {"type": "string", "enum": ["single", "burst"]},
                "duration_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_CAPTURE_MS,
                },
                "fps": {
                    "type": "number",
                    "minimum": MIN_FPS,
                    "maximum": MAX_FPS,
                },
                "sheet": {"type": "boolean", "default": True},
                "inline_single": {"type": "boolean", "default": False},
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_PROOF_TIMEOUT_MS,
                    "default": 2_000,
                    "description": (
                        "Bounded wait for a hidden/re-rendering frame in "
                        "single mode."
                    ),
                },
            },
            "required": ["ticket"],
            "additionalProperties": False,
        },
    },
    "captcha_act": {
        "description": (
            "Send one trusted click/drag/type/key through the mirror /input "
            "endpoint, compared against expected_surface_id. Captures before "
            "and after frames, masks ambient motion and reports effective "
            "only for a stable control transition or stable ROI change. "
            "drag_cell takes from_cell or a frame-coordinate from_point for "
            "a mixed drag whose source lies outside the grid."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "expected_surface_id": {"type": "string"},
                "action": {
                    "type": "object",
                    "properties": {
                        "kind": {
                            "type": "string",
                            "enum": [
                                "click",
                                "drag",
                                "drag_cell",
                                "type",
                                "key",
                            ],
                        },
                        "node_id": {"type": "string"},
                        "rel_x": {"type": "number"},
                        "rel_y": {"type": "number"},
                        "frame_x": {"type": "number"},
                        "frame_y": {"type": "number"},
                        "to_x": {"type": "number"},
                        "to_y": {"type": "number"},
                        "grid": {
                            "type": "object",
                            "description": (
                                "Image grid in frame coordinates, anchored "
                                "at the canvas node box. x/y are offsets "
                                "inside the canvas (default 0,0); rows/cols "
                                "are 0-based cell coordinates."
                            ),
                            "properties": {
                                "x": {"type": "number", "default": 0},
                                "y": {"type": "number", "default": 0},
                                "w": {"type": "number"},
                                "h": {"type": "number"},
                                "rows": {"type": "integer"},
                                "cols": {"type": "integer"},
                                "inset": {
                                    "description": (
                                        "Optional number, {x,y} or "
                                        "{top,right,bottom,left}"
                                    )
                                },
                                "cell_offset": {
                                    "type": "object",
                                    "properties": {
                                        "x": {"type": "number"},
                                        "y": {"type": "number"},
                                    },
                                    "additionalProperties": False,
                                },
                            },
                            "required": ["w", "h", "rows", "cols"],
                            "additionalProperties": False,
                        },
                        "from_cell": {
                            "type": "object",
                            "description": (
                                "0-based {row,col} start cell. Exactly one "
                                "of from_cell/from_point is required."
                            ),
                            "properties": {
                                "row": {"type": "integer", "minimum": 0},
                                "col": {"type": "integer", "minimum": 0},
                            },
                            "required": ["row", "col"],
                            "additionalProperties": False,
                        },
                        "from_point": {
                            "type": "object",
                            "description": (
                                "Mixed drag: a frame-coordinate {x,y} source "
                                "outside the grid (e.g. a move tile next "
                                "to the cut-out), clamped into the canvas "
                                "box. Exactly one of from_cell/from_point is "
                                "required."
                            ),
                            "properties": {
                                "x": {"type": "number"},
                                "y": {"type": "number"},
                            },
                            "required": ["x", "y"],
                            "additionalProperties": False,
                        },
                        "to_cell": {
                            "type": "object",
                            "description": "0-based {row,col} target cell",
                            "properties": {
                                "row": {"type": "integer", "minimum": 0},
                                "col": {"type": "integer", "minimum": 0},
                            },
                            "required": ["row", "col"],
                            "additionalProperties": False,
                        },
                        "inset": {
                            "description": (
                                "Optional grid inset as a number, {x,y} or "
                                "{top,right,bottom,left}"
                            )
                        },
                        "cell_offset": {
                            "type": "object",
                            "properties": {
                                "x": {"type": "number"},
                                "y": {"type": "number"},
                            },
                            "additionalProperties": False,
                        },
                        "text": {"type": "string"},
                        "key": {"type": "string"},
                    },
                    "required": ["kind"],
                    "additionalProperties": False,
                },
                "settle_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_SETTLE_MS,
                    "default": 250,
                },
                "proof_timeout_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_PROOF_TIMEOUT_MS,
                    "default": DEFAULT_PROOF_TIMEOUT_MS,
                    "description": (
                        "Bounded wait for a visible after-frame after the "
                        "event was posted. No success is reported without it."
                    ),
                },
                "require_proof": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Refuse to post unless proof_path/proof is the "
                        "before/after evidence of this ticket's latest "
                        "applied action on the current surface."
                    ),
                },
                "proof_path": {
                    "type": "string",
                    "description": (
                        "after_path of the previous captcha_act on this "
                        "ticket; required for verify/submit controls."
                    ),
                },
                "proof": {
                    "type": "object",
                    "properties": {
                        "after_path": {"type": "string"},
                        "before_path": {"type": "string"},
                        "surface_id": {"type": "string"},
                        "sha256": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
            },
            "required": ["ticket", "expected_surface_id", "action"],
            "additionalProperties": False,
        },
    },
    "captcha_grid": {
        "description": (
            "Read-only grid calibration for the current canvas: returns the "
            "canvas box in frame coordinates, every 0-based cell center and "
            "an optional overlay image with cell numbers. Sends no input and "
            "changes no ticket state."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "node_id": {"type": "string"},
                "rows": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_GRID_ROWS,
                    "default": 4,
                },
                "cols": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_GRID_COLS,
                    "default": 5,
                },
                "inset": {
                    "description": (
                        "Optional number, {x,y} or {top,right,bottom,left}"
                    )
                },
                "cell_offset": {
                    "type": "object",
                    "properties": {
                        "x": {"type": "number"},
                        "y": {"type": "number"},
                    },
                    "additionalProperties": False,
                },
                "overlay": {"type": "boolean", "default": True},
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_PROOF_TIMEOUT_MS,
                    "default": 2_000,
                },
            },
            "required": ["ticket"],
            "additionalProperties": False,
        },
    },
    "captcha_analyze": {
        "description": (
            "Read-only CV analysis of the current canvas: detects the 5x4 "
            "board, classifies every cell (plus/star/empty/unknown), finds "
            "the external move tile and proposes a three-in-a-row drag. "
            "Captures one texture frame and writes a debug overlay; sends "
            "no input and starts no round or verify."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "node_id": {"type": "string"},
                "overlay": {"type": "boolean", "default": True},
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_PROOF_TIMEOUT_MS,
                    "default": 2_000,
                },
            },
            "required": ["ticket"],
            "additionalProperties": False,
        },
    },
    "captcha_solve_round": {
        "description": (
            "Analyse one canvas round and drag the external move tile into "
            "the empty cell that completes three equal shapes in a row. "
            "Verifies the after-frame by re-analysing the board. Never "
            "clicks verify and never advances a round; on success the caller "
            "must run captcha_round next explicitly. auto=true enables the "
            "bounded jitter retries, not any other automation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "max_retries": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 3,
                    "default": 2,
                    "description": (
                        "Bounded jitter retries after a drag whose target "
                        "cell was not recognised."
                    ),
                },
                "jitter_px": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 8,
                    "default": 4,
                },
                "auto": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "false: exactly one drag. true: allow up to "
                        "max_retries jitter variants. Never verify/advance."
                    ),
                },
            },
            "required": ["ticket"],
            "additionalProperties": False,
        },
    },
    "captcha_round": {
        "description": (
            "Track the human-confirmed image rounds of a multi-round "
            "challenge. next records the latest proven round only when the "
            "after_path belongs to an applied action with an effective "
            "image/control change; a cell_center alone is not proof. It "
            "increments rounds_completed and may explicitly press a visible "
            "'next challenge/round' control. Never advances automatically. "
            "status is read-only; reset clears the round bookkeeping."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "action": {
                    "type": "string",
                    "enum": ["next", "status", "reset"],
                },
            },
            "required": ["ticket", "action"],
            "additionalProperties": False,
        },
    },
    "captcha_verify": {
        "description": (
            "Submit the challenge only after two proven, human-confirmed "
            "rounds. Without two rounds it fails closed with "
            "two_rounds_required and sends no POST. A 200 reply leaves "
            "phase=verify_pending; solved requires an explicit mirror "
            "token/ready/committed signal."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "proof_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Optional after_paths of the two recorded rounds; "
                        "they must match the ticket's round proofs."
                    ),
                },
            },
            "required": ["ticket"],
            "additionalProperties": False,
        },
    },
    "captcha_diff": {
        "description": (
            "Pixel diff two saved PNG frames with optional ROI, plus a 64-bit "
            "dHash and changed bbox. Returns hashes and a clear degraded "
            "result when a decoder is unavailable."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "frame_a": {"type": "string"},
                "frame_b": {"type": "string"},
                "roi": {
                    "type": "object",
                    "properties": {
                        "x": {"type": "integer"},
                        "y": {"type": "integer"},
                        "w": {"type": "integer"},
                        "h": {"type": "integer"},
                    },
                    "required": ["x", "y", "w", "h"],
                    "additionalProperties": False,
                },
                "threshold": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 255,
                    "default": DIFF_THRESHOLD,
                },
            },
            "required": ["frame_a", "frame_b"],
            "additionalProperties": False,
        },
    },
    "captcha_wait": {
        "description": (
            "Poll the mirror until the semantic revision advances, the prompt "
            "or controls change, or the mirror explicitly reports committed. "
            "Never infers solved from pixels."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "until": {
                    "type": "string",
                    "enum": [
                        "rev_advance",
                        "prompt_change",
                        "controls_change",
                        "resolved",
                    ],
                },
                "quiet_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_QUIET_MS,
                    "default": 0,
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 100,
                    "maximum": MAX_WAIT_MS,
                    "default": 5000,
                },
            },
            "required": ["ticket", "until"],
            "additionalProperties": False,
        },
    },
    "captcha_release": {
        "description": (
            "Release a ticket and end its journal. The before/after proof "
            "frames are retained in scratch until the ticket TTL by default; "
            "purge=true deletes them immediately. Never closes or touches "
            "the browser or the mirror process."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {"type": "string"},
                "purge": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Delete the scratch frames now instead of retaining "
                        "them until the ticket TTL."
                    ),
                },
            },
            "required": ["ticket"],
            "additionalProperties": False,
        },
    },
}


class CaptchaMcp:
    def __init__(self) -> None:
        self.store = TicketStore()
        self._stdout_framed = False

    # -- protocol --------------------------------------------------------
    def _reply(
        self, request_id: object, result: dict[str, Any], *, framed: bool
    ) -> None:
        message = {"jsonrpc": "2.0", "id": request_id, "result": result}
        self._write(message, framed)

    def _fail(
        self,
        request_id: object,
        code: int,
        message: str,
        *,
        framed: bool,
    ) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": _clean(message, 300)},
        }
        self._write(payload, framed)

    def _write(self, payload: dict[str, Any], framed: bool) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        out = sys.stdout.buffer
        if framed:
            out.write(b"Content-Length: " + str(len(data)).encode("ascii"))
            out.write(b"\r\n\r\n")
            out.write(data)
        else:
            out.write(data + b"\n")
        out.flush()

    def handle(self, message: dict[str, Any], *, framed: bool) -> None:
        method = message.get("method")
        request_id = message.get("id")
        if not isinstance(method, str):
            if "id" in message:
                self._fail(request_id, -32600, "invalid request", framed=framed)
            return
        if method == "initialize":
            params = message.get("params")
            params = params if isinstance(params, dict) else {}
            requested = params.get("protocolVersion")
            version = (
                requested
                if requested in SUPPORTED_PROTOCOLS
                else DEFAULT_PROTOCOL
            )
            self._reply(
                request_id,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                    "instructions": (
                        "Human-in-the-loop test driver for a loopback challenge "
                        "mirror. It only talks to http://127.0.0.1 mirror HTTP, "
                        "never executes challenge JavaScript, never reads "
                        "cookies and never auto-solves: captcha_solve_round "
                        "does one explicitly requested analysed drag, without "
                        "verify or round advance."
                    ),
                },
                framed=framed,
            )
            return
        if method == "notifications/initialized":
            return
        if method == "ping":
            self._reply(request_id, {}, framed=framed)
            return
        if method == "tools/list":
            self._reply(
                request_id,
                {
                    "tools": [
                        {
                            "name": name,
                            "description": spec["description"],
                            "inputSchema": spec["inputSchema"],
                        }
                        for name, spec in TOOLS.items()
                    ]
                },
                framed=framed,
            )
            return
        if method == "tools/call":
            params = message.get("params")
            params = params if isinstance(params, dict) else {}
            name = params.get("name")
            if name not in TOOLS:
                self._fail(
                    request_id, -32602, f"unknown tool {name!r}", framed=framed
                )
                return
            args = params.get("arguments")
            args = args if isinstance(args, dict) else {}
            try:
                result = self._call_tool(str(name), args)
            except CaptchaError as exc:
                result = self._error_result(exc)
            except Exception as exc:  # noqa: BLE001 - never leak a traceback
                print(
                    "captcha-mcp: internal error "
                    + _clean(type(exc).__name__, 80),
                    file=sys.stderr,
                    flush=True,
                )
                result = self._error_result(
                    CaptchaError("internal_error", "internal tool error")
                )
            self._reply(request_id, result, framed=framed)
            return
        if "id" in message:
            self._fail(
                request_id,
                -32601,
                f"method not found: {method}",
                framed=framed,
            )

    # -- result helpers --------------------------------------------------
    def _text_result(
        self,
        payload: dict[str, Any],
        *,
        is_error: bool = False,
        images: list[str] | None = None,
        text_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        content: list[dict[str, Any]] = []
        for encoded in images or []:
            content.append(
                {
                    "type": "image",
                    "data": encoded,
                    "mimeType": "image/png",
                }
            )
        content.append(
            {
                "type": "text",
                "text": json.dumps(
                    payload if text_payload is None else text_payload,
                    ensure_ascii=False,
                ),
            }
        )
        return {
            "content": content,
            "structuredContent": payload,
            "isError": bool(is_error),
        }

    def _error_result(self, exc: CaptchaError) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "error_code": exc.code,
            "error": exc.payload(),
        }
        if exc.ticket is not None:
            payload["handle"] = exc.ticket.handle()
        else:
            payload["handle"] = None
        for key, value in exc.extra.items():
            if key not in ("ok", "error", "handle"):
                payload[key] = value
        return self._text_result(payload, is_error=True)

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        handler = getattr(self, f"_tool_{name}")
        return handler(args)

    # -- tools -----------------------------------------------------------
    def _tool_captcha_attach(self, args: dict[str, Any]) -> dict[str, Any]:
        self.store.sweep()
        url = _str_arg(args, "url", cap=512)
        ttl_ms = _int_arg(args, "ttl_ms", DEFAULT_TTL_MS, MIN_TTL_MS, MAX_TTL_MS)
        host, port, token = parse_mirror_url(url)
        client = MirrorClient(host, port, token)
        surface = client.load_surface()
        ticket = self.store.create(host, port, token, ttl_ms)
        try:
            _apply_surface(ticket, surface, initial=True, source="attach")
        except CaptchaError:
            self.store.remove(ticket.ticket_id)
            _remove_scratch(ticket.ticket_id)
            raise
        return self._text_result(
            {
                "ok": True,
                "handle": ticket.handle(),
                "prompt": ticket.prompt,
                "text_lines": ticket.text_lines,
                "controls": ticket.controls,
                "media_nodes": ticket.media_nodes,
                "surface": _surface_summary(surface),
                "ttl_ms": ttl_ms,
                "scratch_dir": ticket.scratch_dir,
                "policy": {
                    "loopback_only": True,
                    "challenge_js": False,
                    "cookies": False,
                    "auto_solve": False,
                },
            }
        )

    def _tool_captcha_state(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        change = self._refresh(ticket)
        return self._text_result(
            self._state_payload(ticket, {k: v for k, v in change.items() if k != "surface"})
        )

    def _refresh(self, ticket: Ticket) -> dict[str, Any]:
        if _now() >= ticket.expires_at:
            raise CaptchaError(
                "ticket_expired",
                "ticket TTL has expired; attach again",
                ticket=ticket,
            )
        client = MirrorClient(ticket.host, ticket.port, ticket.token)
        try:
            surface = client.load_surface()
            change = _apply_surface(ticket, surface, source="state")
        except CaptchaError as exc:
            exc.ticket = ticket
            raise
        return {"surface": surface, **change}

    def _state_payload(
        self, ticket: Ticket, change: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return {
            "ok": True,
            "handle": ticket.handle(),
            "prompt": ticket.prompt,
            "text_lines": ticket.text_lines,
            "controls": ticket.controls,
            "media_nodes": ticket.media_nodes,
            "proof_ready": self._proof_ready(ticket),
            "proof": self._public_proof(ticket),
            **self._round_state_payload(ticket),
            "frame_epoch": ticket.frame_epoch,
            "frame_id": ticket.frame_id,
            "surface_id": (
                _surface_id(ticket.surface) if ticket.surface else None
            ),
            "mirror_surface_rev": ticket.mirror_surface_rev,
            "committed": ticket.committed,
            "surface": (
                _surface_summary(ticket.surface) if ticket.surface else None
            ),
            "change": change or {},
            "journal": {
                "prompt_history": list(ticket.prompt_history),
                "frames": len(ticket.frames),
                "actions": len(ticket.actions),
                "controls": len(ticket.controls),
                "frame_epoch": ticket.frame_epoch,
            },
        }

    # -- proof helpers ---------------------------------------------------
    def _safe_refresh(self, ticket: Ticket) -> dict[str, Any] | None:
        """Refresh the surface, tolerating a transient mirror read failure."""
        try:
            return self._refresh(ticket)
        except CaptchaError as exc:
            if exc.code == "ticket_expired":
                raise
            return None

    def _poll_texture(
        self,
        ticket: Ticket,
        node_id: object,
        *,
        timeout_ms: int,
        attempts: int = 3,
    ) -> tuple[bytes, dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Wait (bounded) for a visible texture of the current surface.

        A hidden frame, a stale surface or a transient texture failure is
        retried after refreshing the surface; a bad node id fails at once.
        The whole wait is bounded by ``timeout_ms`` so an after-frame can
        never hang a tool call.
        """
        deadline = _now() + max(0, timeout_ms) / 1000.0
        client = MirrorClient(ticket.host, ticket.port, ticket.token)
        last: CaptchaError | None = None
        while True:
            refreshed = False
            if _now() >= ticket.expires_at:
                raise CaptchaError(
                    "ticket_expired",
                    "ticket TTL has expired; attach again",
                    ticket=ticket,
                )
            if ticket.surface is None:
                try:
                    self._refresh(ticket)
                    refreshed = True
                except CaptchaError as exc:
                    if exc.code == "ticket_expired":
                        raise
                    last = exc
            node: dict[str, Any] | None = None
            if ticket.surface is not None:
                wanted = node_id if isinstance(node_id, str) and node_id else None
                try:
                    node = _unique_node(ticket, wanted, require_media=True)
                except CaptchaError as exc:
                    last = exc
                    if wanted:
                        try:
                            node = _unique_node(ticket, None, require_media=True)
                        except CaptchaError as fallback:
                            last = fallback
            if node is not None:
                try:
                    png, texture, reply = _texture_call(
                        client,
                        ticket.surface or {},
                        str(node.get("node_id") or ""),
                        attempts=attempts,
                    )
                    return png, texture, reply, node
                except CaptchaError as exc:
                    exc.ticket = ticket
                    last = exc
                    if not _texture_retryable(exc):
                        raise
                    # Reload the surface even when the caller's budget is
                    # already spent: a stale surface must not wedge a burst
                    # that retries from the caller loop.
                    try:
                        self._refresh(ticket)
                        refreshed = True
                    except CaptchaError as refresh_exc:
                        if refresh_exc.code == "ticket_expired":
                            raise
                        last = refresh_exc
            if _now() >= deadline:
                if last is not None:
                    last.ticket = ticket
                    raise last
                raise CaptchaError(
                    "capture_failed",
                    "no visible texture frame became available",
                    ticket=ticket,
                )
            if not refreshed:
                try:
                    self._refresh(ticket)
                except CaptchaError as exc:
                    if exc.code == "ticket_expired":
                        raise
                    last = exc
            if _now() >= deadline:
                if last is not None:
                    last.ticket = ticket
                    raise last
                break
            time.sleep(
                min(PROOF_POLL_MS / 1000.0, max(0.0, deadline - _now()))
            )
        raise last or CaptchaError(
            "capture_failed", "no visible texture frame became available"
        )

    def _store_sample(
        self, ticket: Ticket, png: bytes, node_id: str
    ) -> dict[str, Any] | None:
        record = _frame_record(
            ticket,
            png,
            node_id=node_id,
            t_ms=(_now() - ticket.created_at) * 1000.0,
            index=len(ticket.frames),
        )
        name = _frame_name(ticket, "act", record["sha256"])
        if ticket.lock.acquire(timeout=2.0):
            try:
                try:
                    record["path"] = _save_frame(ticket, png, name)
                    ticket.frames.append(record)
                    del ticket.frames[:-MAX_FRAMES_PER_TICKET]
                except CaptchaError:
                    record = None
            finally:
                ticket.lock.release()
        else:
            return None
        if record is None:
            return None
        try:
            array = decode_png(png)
        except CaptchaError:
            array = None
        return {"record": record, "array": array}

    def _proof_ready(
        self, ticket: Ticket, proof: dict[str, Any] | None = None
    ) -> bool:
        """Whether the latest proof still describes the live surface."""
        proof = ticket.proof if proof is None else proof
        if not isinstance(proof, dict) or not proof:
            return False
        if proof.get("surface_changed") or not proof.get("applied"):
            return False
        # A verify/submit proof needs a real control/prompt transition.  A
        # persistent ROI change (two identical posts, an animation step
        # against the pre pair) or a raw sha256 delta is not enough.
        if proof.get("stable_control_transition") is not True:
            return False
        if proof.get("samples_complete") is not True:
            return False
        before_path = proof.get("before_path")
        after_path = proof.get("after_path")
        if not isinstance(before_path, str) or not isinstance(after_path, str):
            return False
        if not (os.path.isfile(before_path) and os.path.isfile(after_path)):
            return False
        surface = ticket.surface
        if surface is None:
            return False
        return _surface_id(surface) == proof.get("surface_id")

    def _public_proof(self, ticket: Ticket) -> dict[str, Any] | None:
        proof = ticket.proof
        if not isinstance(proof, dict) or not proof:
            return None
        return {
            "before_path": proof.get("before_path"),
            "after_path": proof.get("after_path"),
            "before_sha256": proof.get("before_sha256"),
            "after_sha256": proof.get("after_sha256"),
            "changed_bbox": proof.get("changed_bbox"),
            "roi_delta_pct": proof.get("roi_delta_pct"),
            "prompt": proof.get("prompt"),
            "controls": proof.get("controls") or [],
            "surface_id": proof.get("surface_id"),
            "previous_surface_id": proof.get("previous_surface_id"),
            "surface_changed": bool(proof.get("surface_changed")),
            "applied": bool(proof.get("applied")),
            "changed": bool(proof.get("changed")),
            "effective": bool(proof.get("effective")),
            "stable_control": bool(proof.get("stable_control")),
            "stable_control_transition": bool(
                proof.get("stable_control_transition")
            ),
            "stable_roi": bool(proof.get("stable_roi")),
            "samples_complete": bool(proof.get("samples_complete")),
            "kind": proof.get("kind"),
            "cell_center": proof.get("cell_center"),
            "target_cell": proof.get("target_cell"),
            "source_cell": proof.get("source_cell"),
            "source_point": proof.get("source_point"),
            "grid": proof.get("grid"),
            "t": proof.get("t"),
            "proof_ready": self._proof_ready(ticket, proof),
        }

    def _record_proof(self, ticket: Ticket, proof: dict[str, Any]) -> None:
        with ticket.lock:
            ticket.proof = proof

    # -- two-round state -------------------------------------------------
    @staticmethod
    def _public_round_proof(record: dict[str, Any]) -> dict[str, Any]:
        return {
            "round": record.get("round"),
            "before_path": record.get("before_path"),
            "after_path": record.get("after_path"),
            "before_sha256": record.get("before_sha256"),
            "after_sha256": record.get("after_sha256"),
            "surface_id": record.get("surface_id"),
            "kind": record.get("kind"),
            "node_id": record.get("node_id"),
            "applied": bool(record.get("applied")),
            "effective": bool(record.get("effective")),
            "stable_control_transition": bool(
                record.get("stable_control_transition")
            ),
            "cell_center": record.get("cell_center"),
            "target_cell": record.get("target_cell"),
            "source_cell": record.get("source_cell"),
            "source_point": record.get("source_point"),
            "grid": record.get("grid"),
            "t": record.get("t"),
            "recorded_t": record.get("recorded_t"),
        }

    def _round_state_payload(self, ticket: Ticket) -> dict[str, Any]:
        return {
            "rounds_completed": int(ticket.rounds_completed),
            "rounds_required": ROUNDS_REQUIRED,
            "round_proofs": [
                self._public_round_proof(record)
                for record in ticket.round_proofs
            ],
            "phase": ticket.phase,
            "can_verify": self._can_verify(ticket),
            "solved": bool(ticket.solved),
        }

    def _round_candidate(self, ticket: Ticket) -> dict[str, Any] | None:
        """The latest proof if it can document one completed round.

        A round is proven by an applied action with a real after-frame that
        still belongs to the live surface **and** an effective image change or
        a stable control/prompt transition.  A ``drag_cell`` must carry its
        ``cell_center``/``target_cell`` metadata, but that metadata only names
        the target: it is never evidence that the tile moved.
        """
        proof = ticket.proof
        if not isinstance(proof, dict) or not proof:
            return None
        after_path = proof.get("after_path")
        before_path = proof.get("before_path")
        if not isinstance(after_path, str) or not os.path.isfile(after_path):
            return None
        if not isinstance(before_path, str) or not os.path.isfile(before_path):
            return None
        if proof.get("applied") is not True:
            return None
        if proof.get("surface_changed"):
            return None
        surface = ticket.surface
        if surface is None or proof.get("surface_id") != _surface_id(surface):
            return None
        cell_center = proof.get("cell_center")
        target_cell = proof.get("target_cell")
        has_cell = isinstance(cell_center, dict) and isinstance(
            target_cell, dict
        )
        if proof.get("kind") == "drag_cell" and not has_cell:
            return None
        # A cell center is only a target, never evidence that the tile
        # actually moved.  The round needs the same causal proof as verify:
        # an effective image change or a stable control/prompt transition.
        if (
            proof.get("effective") is not True
            and proof.get("stable_control_transition") is not True
        ):
            return None
        record = {
            "round": int(ticket.rounds_completed) + 1,
            "before_path": before_path,
            "after_path": after_path,
            "before_sha256": proof.get("before_sha256"),
            "after_sha256": proof.get("after_sha256"),
            "surface_id": proof.get("surface_id"),
            "kind": proof.get("kind"),
            "node_id": proof.get("node_id"),
            "applied": True,
            "effective": bool(proof.get("effective")),
            "stable_control_transition": bool(
                proof.get("stable_control_transition")
            ),
            "cell_center": cell_center if has_cell else None,
            "target_cell": target_cell if has_cell else None,
            "source_cell": proof.get("source_cell"),
            "source_point": proof.get("source_point"),
            "grid": proof.get("grid"),
            "t": proof.get("t"),
            "recorded_t": round(_now() - ticket.created_at, 3),
        }
        return record

    @staticmethod
    def _round_proof_files(ticket: Ticket) -> list[str]:
        paths: list[str] = []
        for record in ticket.round_proofs:
            after_path = record.get("after_path")
            before_path = record.get("before_path")
            if not (
                isinstance(after_path, str)
                and os.path.isfile(after_path)
                and isinstance(before_path, str)
                and os.path.isfile(before_path)
            ):
                raise CaptchaError(
                    "proof_missing",
                    "a recorded round proof is no longer on disk",
                    details={"round": record.get("round")},
                    ticket=ticket,
                )
            paths.append(after_path)
        return paths

    def _can_verify(self, ticket: Ticket) -> bool:
        if ticket.phase != "verify" or ticket.solved:
            return False
        if ticket.rounds_completed < ROUNDS_REQUIRED:
            return False
        if len(ticket.round_proofs) < ROUNDS_REQUIRED:
            return False
        try:
            self._round_proof_files(ticket)
        except CaptchaError:
            return False
        surface = ticket.surface
        latest = ticket.round_proofs[-1]
        return bool(
            surface is not None
            and latest.get("surface_id") == _surface_id(surface)
        )

    def _click_next_round(
        self, ticket: Ticket, surface: dict[str, Any]
    ) -> dict[str, Any]:
        """Press a visible "next challenge/round" control for an explicit round.

        The caller (``captcha_round next``) has already validated a proof and
        is an explicit human/agent confirmation, so this is not an automatic
        advance.  A surface change is the expected effect of that control and
        is reported rather than treated as a failed action.
        """
        control = _next_round_control(surface)
        if control is None:
            return {"clicked": False, "control": None}
        node_id = str(control.get("node_id") or "")
        point = _frame_point(surface, node_id=node_id)
        client = MirrorClient(ticket.host, ticket.port, ticket.token)
        try:
            reply = self._post_event(
                ticket,
                client,
                {
                    "kind": "click",
                    "node_id": node_id,
                    "frame_rel_x": point[0],
                    "frame_rel_y": point[1],
                },
                expected_surface_id=_surface_id(surface),
            )
        except CaptchaError as exc:
            if (exc.details or {}).get("phase") != "after_post":
                raise
            self._safe_refresh(ticket)
            return {
                "clicked": True,
                "control": control,
                "surface_changed": True,
                "surface_id": (
                    _surface_id(ticket.surface)
                    if ticket.surface is not None
                    else None
                ),
                "error_code": exc.code,
            }
        return {
            "clicked": True,
            "control": control,
            "surface_changed": bool(reply.get("surface_changed")),
            "surface_id": reply.get("surface_id"),
            "committed": bool(reply.get("committed")),
        }

    @staticmethod
    def _verify_node_view(
        surface: dict[str, Any], node_id: object
    ) -> dict[str, str] | None:
        if not isinstance(node_id, str) or not node_id:
            return None
        node = _find_node(surface.get("nodes"), node_id)
        if node is None or not _visible(node):
            return None
        label = _label(node)
        if not label or not VERIFY_LABEL_RE.search(label):
            return None
        return {"node_id": node_id, "label": label}

    @staticmethod
    def _verify_node_at(
        surface: dict[str, Any], point: tuple[float, float]
    ) -> dict[str, str] | None:
        """Topmost interactive node whose projected box contains *point*.

        The mirror maps a human pointer by ``frame_rel_x``/``frame_rel_y`` and
        discards ``node_id``, so the *actual* target at the posted frame point
        decides whether a verify control is activated.  Node boxes are
        projected to frame coordinates with the same helper the action uses.
        """
        x, y = point
        hit: dict[str, Any] | None = None
        for node, _inside in _iter_nodes(surface.get("nodes")):
            if not _is_interactive(node) or not _visible(node):
                continue
            rect = _rect(node)
            if rect["w"] <= 0.0 or rect["h"] <= 0.0:
                continue
            node_id = str(node.get("node_id") or "")
            try:
                left, top = _frame_point(
                    surface, node_id=node_id, rel_x=0.0, rel_y=0.0
                )
                right, bottom = _frame_point(
                    surface,
                    node_id=node_id,
                    rel_x=rect["w"],
                    rel_y=rect["h"],
                )
            except CaptchaError:
                continue
            x0, x1 = sorted((left, right))
            y0, y1 = sorted((top, bottom))
            # The posted point is rounded to 2 decimals; allow half a pixel
            # so an exact edge still resolves to the control it belongs to.
            if x0 - 0.5 <= x <= x1 + 0.5 and y0 - 0.5 <= y <= y1 + 0.5:
                # Later nodes paint above earlier ones; keep the topmost.
                hit = node
        if hit is None:
            return None
        return CaptchaMcp._verify_node_view(
            surface, str(hit.get("node_id") or "")
        )

    def _action_point(
        self,
        surface: dict[str, Any],
        action: dict[str, Any],
        *,
        frame_x: object = None,
        frame_y: object = None,
    ) -> tuple[float, float] | None:
        try:
            return _frame_point(
                surface,
                node_id=action.get("node_id"),
                rel_x=action.get("rel_x"),
                rel_y=action.get("rel_y"),
                frame_x=frame_x if frame_x is not None else action.get("frame_x"),
                frame_y=frame_y if frame_y is not None else action.get("frame_y"),
            )
        except CaptchaError:
            return None

    def _verify_target(
        self, ticket: Ticket, action: dict[str, Any]
    ) -> dict[str, str] | None:
        """Return the *actual* verify/submit control an action would activate.

        The mirror re-maps every human pointer by frame-relative coordinates
        and ignores ``node_id``, so a foreign ``node_id`` cannot hide a click
        (or a drag down/up) on a labeled verify button.  Clicks and the focus
        click of a type action are hit-tested at their posted frame point; key
        events and type text use their target node; a drag checks both its
        start and its end point.
        """
        kind = action.get("kind")
        if kind not in ("click", "drag", "type", "key"):
            return None
        surface = ticket.surface or {}
        node_id = action.get("node_id")
        if kind in ("click", "type"):
            point = self._action_point(surface, action)
            if point is not None:
                target = self._verify_node_at(surface, point)
                if target is not None:
                    return {**target, "via": "point"}
            # With an explicit frame point the mirror only uses that point;
            # falling back to node_id would gate a control the pointer never
            # touches.  Node-derived points already hit-test above.
            if action.get("frame_x") is None and action.get("frame_y") is None:
                target = self._verify_node_view(surface, node_id)
                if target is not None:
                    return {**target, "via": "node"}
            elif kind == "type":
                # Text is still routed to node_id even when the focus click
                # uses an explicit different point.
                target = self._verify_node_view(surface, node_id)
                if target is not None:
                    return {**target, "via": "node"}
        if kind == "key":
            target = self._verify_node_view(surface, node_id)
            if target is not None:
                return {**target, "via": "node"}
        if kind == "drag":
            start = self._action_point(surface, action)
            if start is not None:
                target = self._verify_node_at(surface, start)
                if target is not None:
                    return {**target, "via": "drag_start"}
            to_x = _float(action.get("to_x"))
            to_y = _float(action.get("to_y"))
            box = surface.get("frame_box")
            if to_x is not None and to_y is not None and isinstance(box, dict):
                end = (
                    round(max(0.0, min(_float(box.get("w")) or 0.0, to_x)), 2),
                    round(max(0.0, min(_float(box.get("h")) or 0.0, to_y)), 2),
                )
                target = self._verify_node_at(surface, end)
                if target is not None:
                    return {**target, "via": "drag_end"}
            if start is None and action.get("frame_x") is None:
                target = self._verify_node_view(surface, node_id)
                if target is not None:
                    return {**target, "via": "node"}
        return None

    @staticmethod
    def _proof_path_arg(args: dict[str, Any]) -> str:
        raw_path = args.get("proof_path")
        path = raw_path.strip() if isinstance(raw_path, str) else ""
        proof_arg = args.get("proof")
        if not path and isinstance(proof_arg, dict):
            candidate = proof_arg.get("after_path") or proof_arg.get("path")
            if isinstance(candidate, str):
                path = candidate.strip()
        if not path and isinstance(proof_arg, str):
            path = proof_arg.strip()
        return path

    def _require_action_proof(
        self,
        ticket: Ticket,
        args: dict[str, Any],
        *,
        surface_id: str,
        verify: dict[str, str] | None,
    ) -> dict[str, Any]:
        """Validate a before/after proof for a verify/submit control.

        The proof must come from this ticket, be the after-frame of its
        latest applied action, still exist on disk and describe the live
        surface.  Every failure is a fail-closed tool error with
        ``proof_required``/``proof_missing``/``proof_stale`` — no POST is
        sent.
        """
        ready = self._proof_ready(ticket)

        def fail(code: str, message: str, **extra: Any) -> CaptchaError:
            return CaptchaError(
                code,
                message,
                details={
                    "verify_label": (verify or {}).get("label"),
                    "surface_id": surface_id,
                },
                extra={
                    "proof_required": code == "proof_required",
                    "proof_missing": code == "proof_missing",
                    "proof_not_effective": code == "proof_not_effective",
                    "proof_ready": ready,
                    **extra,
                },
                ticket=ticket,
            )

        path = self._proof_path_arg(args)
        if not path:
            raise fail(
                "proof_required",
                "verify actions require proof_path/proof (the after frame of "
                "the last action); no proof was supplied",
            )
        proof = ticket.proof
        if not isinstance(proof, dict) or not proof:
            raise fail(
                "proof_required",
                "this ticket has no before/after proof yet; change the "
                "challenge first and pass that after frame",
            )
        real_path = os.path.realpath(path)
        scratch = os.path.realpath(ticket.scratch_dir)
        if not real_path.startswith(scratch + os.sep):
            raise fail(
                "proof_invalid",
                "proof_path is outside this ticket's scratch directory",
            )
        after_path = proof.get("after_path")
        if not isinstance(after_path, str) or os.path.realpath(
            after_path
        ) != real_path:
            raise fail(
                "proof_invalid",
                "proof_path is not the after frame of this ticket's last "
                "action",
            )
        before_path = proof.get("before_path")
        if not (
            os.path.isfile(real_path)
            and isinstance(before_path, str)
            and os.path.isfile(before_path)
        ):
            raise fail(
                "proof_missing",
                "the before/after proof frames are no longer on disk",
            )
        if proof.get("surface_id") != surface_id:
            raise fail(
                "proof_stale",
                "the proof belongs to another surface; capture a fresh "
                "before/after pair on the current surface",
            )
        if proof.get("surface_changed") or not proof.get("applied"):
            raise fail(
                "proof_required",
                "the last action has no verified before/after change to submit",
            )
        if proof.get("stable_control_transition") is not True:
            raise fail(
                "proof_not_effective",
                "the last action has no stable control/prompt transition; a "
                "pure ROI or hash-only frame delta is not a verify proof",
            )
        if proof.get("samples_complete") is not True:
            raise fail(
                "proof_not_effective",
                "the last action has no complete before/after capture "
                "(two real post samples)",
            )
        if not proof.get("changed"):
            raise fail(
                "proof_required",
                "the last action has no verified before/after change to submit",
            )
        if proof.get("kind") == "drag_cell":
            # A grid proof is only meaningful together with the cell it
            # targeted; refuse a stripped/synthetic drag_cell proof.
            if not (
                isinstance(proof.get("cell_center"), dict)
                and isinstance(proof.get("target_cell"), dict)
            ):
                raise fail(
                    "proof_invalid",
                    "a drag_cell proof is missing its cell_center/target_cell "
                    "metadata",
                )
        return {
            "proof_path": real_path,
            "after_sha256": proof.get("after_sha256"),
            "before_path": proof.get("before_path"),
            "surface_id": proof.get("surface_id"),
            "roi_delta_pct": proof.get("roi_delta_pct"),
            "changed_bbox": proof.get("changed_bbox"),
            "kind": proof.get("kind"),
            "cell_center": proof.get("cell_center"),
            "target_cell": proof.get("target_cell"),
        }

    def _require_two_rounds(
        self,
        ticket: Ticket,
        *,
        verify: dict[str, Any] | None,
        surface_id: str,
    ) -> None:
        """Fail closed before a verify control when fewer than two rounds are proven."""
        if verify is None:
            return
        if ticket.rounds_completed >= ROUNDS_REQUIRED:
            return
        raise CaptchaError(
            "two_rounds_required",
            "a verify/submit control requires two proven rounds; call "
            "captcha_round next after each round and then captcha_verify",
            details={
                "rounds_completed": int(ticket.rounds_completed),
                "rounds_required": ROUNDS_REQUIRED,
                "round_proofs": len(ticket.round_proofs),
                "verify_label": (verify or {}).get("label"),
                "surface_id": surface_id,
                "blocked_before_post": True,
            },
            extra={
                "two_rounds_required": True,
                "rounds_completed": int(ticket.rounds_completed),
                "rounds_required": ROUNDS_REQUIRED,
                "can_verify": self._can_verify(ticket),
                "effective": False,
            },
            ticket=ticket,
        )

    # -- capture ---------------------------------------------------------
    def _tool_captcha_capture(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        mode = str(args.get("mode") or "single")
        if mode not in ("single", "burst"):
            raise CaptchaError("bad_argument", "mode must be single or burst")
        duration_ms = _int_arg(
            args, "duration_ms", 500 if mode == "burst" else 0,
            0, MAX_CAPTURE_MS,
        )
        fps = _float_arg(args, "fps", 4.0, MIN_FPS, MAX_FPS)
        sheet = _bool_arg(args, "sheet", True)
        inline_single = _bool_arg(args, "inline_single", False)
        # A challenge frame can be hidden for a moment while it re-renders.
        # In single mode the capture waits for it instead of returning an
        # error; a burst already polls until its own duration is spent.
        timeout_ms = _int_arg(
            args, "timeout_ms", 2_000, 0, MAX_PROOF_TIMEOUT_MS
        )
        if mode == "burst" and inline_single:
            raise CaptchaError(
                "bad_argument", "inline_single is only valid for mode=single"
            )
        node_id = args.get("node_id")
        if node_id is not None and not isinstance(node_id, str):
            raise CaptchaError("bad_argument", "node_id must be a string")
        self._refresh(ticket)
        try:
            node = _unique_node(ticket, node_id, require_media=True)
            chosen = str(node.get("node_id") or "")
        except CaptchaError:
            if node_id is not None:
                raise
            # No visible media node right now (frame hidden); the bounded
            # texture wait below can still resolve it.
            chosen = ""
        remaining_frames = MAX_FRAMES_PER_TICKET - len(ticket.frames)
        if remaining_frames <= 0:
            raise CaptchaError(
                "frame_budget_exceeded",
                f"a ticket stores at most {MAX_FRAMES_PER_TICKET} frames",
                ticket=ticket,
            )
        frames: list[dict[str, Any]] = []
        seen: dict[str, int] = {}
        duplicates = 0
        attempts = 0
        last_error: CaptchaError | None = None
        start = _now()
        interval = 1.0 / fps
        deadline = start + duration_ms / 1000.0
        next_at = start
        limit = (
            1
            if mode == "single"
            else min(MAX_FRAMES_PER_CAPTURE, remaining_frames)
        )
        while attempts < limit:
            if _now() >= ticket.expires_at:
                raise CaptchaError(
                    "ticket_expired",
                    "ticket TTL has expired; attach again",
                    ticket=ticket,
                )
            if mode == "burst" and attempts > 0 and _now() >= deadline:
                break
            if mode == "burst" and attempts >= 60:
                break
            wait = next_at - _now()
            if wait > 0:
                time.sleep(wait)
            attempts += 1
            try:
                png, texture, _reply, node = self._poll_texture(
                    ticket,
                    chosen,
                    timeout_ms=(timeout_ms if mode == "single" else 0),
                    attempts=3,
                )
                chosen = str(node.get("node_id") or chosen)
            except CaptchaError as exc:
                last_error = exc
                if mode == "single":
                    raise
                if exc.code in (
                    "texture_rate_limited",
                    "capture_failed",
                    "stale_surface",
                ):
                    next_at = max(next_at + interval, _now())
                    if _now() >= deadline and frames:
                        break
                    continue
                raise
            assert isinstance(texture, dict)
            record = _frame_record(
                ticket,
                png,
                node_id=chosen,
                t_ms=(_now() - start) * 1000.0,
                index=len(frames) + duplicates,
            )
            if record["sha256"] in seen:
                duplicates += 1
            else:
                seen[record["sha256"]] = record["index"]
                name = _frame_name(ticket, "frame", record["sha256"])
                try:
                    record["path"] = _save_frame(ticket, png, name)
                except CaptchaError as exc:
                    exc.ticket = ticket
                    raise
                frames.append(record)
            next_at += interval
        if not frames:
            error = last_error or CaptchaError(
                "capture_failed", "no texture frame was captured"
            )
            error.ticket = ticket
            raise error
        if sheet:
            try:
                sheet_info = _build_sheet(ticket, frames)
            except CaptchaError as exc:
                exc.ticket = ticket
                raise
        else:
            sheet_info = {"path": None, "kind": None}
        with ticket.lock:
            ticket.frames.extend(frames)
            del ticket.frames[:-MAX_FRAMES_PER_TICKET]
        payload: dict[str, Any] = {
            "ok": True,
            "handle": ticket.handle(),
            "node_id": chosen,
            "mode": mode,
            "fps": fps,
            "duration_ms": duration_ms,
            "duration_actual_ms": round((_now() - start) * 1000.0, 1),
            "frame_count": len(frames),
            "frames_total": len(frames) + duplicates,
            "duplicates": duplicates,
            "deduplicated_by": "sha256",
            "frames": frames,
            "sheet_path": sheet_info["path"],
            "sheet_kind": sheet_info["kind"],
        }
        images: list[str] = []
        if inline_single:
            try:
                with open(frames[0]["path"], "rb") as handle:
                    encoded = base64.b64encode(handle.read()).decode("ascii")
                payload["image_base64"] = encoded
                images.append(encoded)
            except OSError as exc:
                raise CaptchaError(
                    "capture_failed", f"cannot inline frame: {_clean(exc)}"
                ) from exc
        return self._text_result(
            payload,
            images=images,
            text_payload=(
                {key: value for key, value in payload.items()
                 if key != "image_base64"}
                if images
                else None
            ),
        )

    # -- act -------------------------------------------------------------
    def _tool_captcha_act(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        expected = _str_arg(args, "expected_surface_id", cap=64)
        action = args.get("action")
        if not isinstance(action, dict):
            raise CaptchaError("bad_argument", "action must be an object")
        kind = str(action.get("kind") or "")
        if kind not in ("click", "drag", "drag_cell", "type", "key"):
            raise CaptchaError(
                "bad_argument",
                "action.kind must be click, drag, drag_cell, type or key",
            )
        settle_ms = _int_arg(args, "settle_ms", 250, 0, MAX_SETTLE_MS)
        proof_timeout_ms = _int_arg(
            args,
            "proof_timeout_ms",
            DEFAULT_PROOF_TIMEOUT_MS,
            0,
            MAX_PROOF_TIMEOUT_MS,
        )
        require_proof = _bool_arg(args, "require_proof", False)
        ticket.note_action_rate()
        fresh = self._refresh(ticket)
        surface0 = fresh["surface"]
        current = _surface_id(surface0)
        if expected != current:
            raise CaptchaError(
                "stale_surface",
                "expected_surface_id does not match the live mirror surface",
                details={
                    "expected": expected,
                    "current": current,
                    "surface_changed": True,
                    "blocked_before_post": True,
                },
                extra={
                    "effective": False,
                    "surface_changed": True,
                    "surface_id": current,
                },
                ticket=ticket,
            )
        # A verify/submit control (or an explicit require_proof=true) may only
        # be clicked with the before/after frame of a real action on this
        # ticket and this surface.  The gate runs before every POST.
        verify = self._verify_target(ticket, action)
        proof_used: dict[str, Any] | None = None
        if require_proof or verify is not None:
            proof_used = self._require_action_proof(
                ticket, args, surface_id=current, verify=verify
            )
        # A verify/submit control is only allowed after two explicitly
        # confirmed rounds; the proof check above keeps its original
        # fail-closed order, this gate adds the round requirement.
        self._require_two_rounds(
            ticket, verify=verify, surface_id=current
        )
        if verify is not None and (
            ticket.solved or ticket.phase == "verify_pending"
        ):
            raise CaptchaError(
                "verify_already_sent",
                "the verify action was already posted; wait for the mirror's "
                "token/ready signal instead of clicking it again",
                details={
                    "phase": ticket.phase,
                    "rounds_completed": int(ticket.rounds_completed),
                    "blocked_before_post": True,
                },
                extra={"can_verify": False, "effective": False},
                ticket=ticket,
            )
        drag_cell: dict[str, Any] | None = None
        if kind == "drag_cell":
            canvas_node = _unique_node(
                ticket, action.get("node_id"), require_media=True
            )
            drag_cell = _drag_cell_geometry(action, surface0, canvas_node)
        controls0 = list(ticket.controls)
        signature0 = _controls_signature(controls0)
        prompt0 = ticket.prompt
        node0 = ticket.surface or surface0
        chosen_media: dict[str, Any] | None = None
        try:
            chosen_media = _unique_node(ticket, None, require_media=True)
        except CaptchaError:
            chosen_media = None
        pre1 = self._sample(ticket, chosen_media)
        time.sleep(SAMPLE_GAP_S)
        pre2 = self._sample(ticket, chosen_media)
        client = MirrorClient(ticket.host, ticket.port, ticket.token)
        events: list[dict[str, Any]] = []
        committed = False
        surface_change_error: CaptchaError | None = None
        drag_active = False
        drag_point: tuple[float, float] | None = None
        grab_missed = False
        try:
            if kind == "click":
                point = _frame_point(
                    node0,
                    node_id=action.get("node_id"),
                    rel_x=action.get("rel_x"),
                    rel_y=action.get("rel_y"),
                    frame_x=action.get("frame_x"),
                    frame_y=action.get("frame_y"),
                )
                events.append(
                    self._post_event(
                        ticket,
                        client,
                        {
                            "kind": "click",
                            "node_id": action.get("node_id"),
                            "frame_rel_x": point[0],
                            "frame_rel_y": point[1],
                        },
                        expected_surface_id=expected,
                    )
                )
            elif kind in ("drag", "drag_cell"):
                if drag_cell is not None:
                    start_point = (
                        drag_cell["from_center"]["x"],
                        drag_cell["from_center"]["y"],
                    )
                    end_x = drag_cell["to_center"]["x"]
                    end_y = drag_cell["to_center"]["y"]
                else:
                    start_point = _frame_point(
                        node0,
                        node_id=action.get("node_id"),
                        rel_x=action.get("rel_x"),
                        rel_y=action.get("rel_y"),
                        frame_x=action.get("frame_x"),
                        frame_y=action.get("frame_y"),
                    )
                    to_x = _float(action.get("to_x"))
                    to_y = _float(action.get("to_y"))
                    if to_x is None or to_y is None:
                        raise CaptchaError(
                            "bad_argument", "drag needs finite to_x/to_y"
                        )
                    # Clamp the endpoint into the frame without assuming a scale.
                    box = node0.get("frame_box") or {}
                    bw = _float(box.get("w")) or 0.0
                    bh = _float(box.get("h")) or 0.0
                    end_x = round(max(0.0, min(bw, to_x)), 2)
                    end_y = round(max(0.0, min(bh, to_y)), 2)
                drag_point = start_point
                if action.get("probe") is True:
                    sequence = captcha_solver.drag_waypoints(
                        start_point, (end_x, end_y)
                    )
                    for step in sequence:
                        drag_point = (float(step["x"]), float(step["y"]))
                        if step["role"] == "probe":
                            events.append(
                                self._post_event(
                                    ticket,
                                    client,
                                    {
                                        "kind": "move",
                                        "frame_rel_x": drag_point[0],
                                        "frame_rel_y": drag_point[1],
                                    },
                                    expected_surface_id=expected,
                                )
                            )
                            time.sleep(0.04)
                            if not self._grab_confirmed(
                                ticket,
                                chosen_media,
                                pre2,
                                drag_point,
                                action,
                            ):
                                grab_missed = True
                                events.append(
                                    self._post_event(
                                        ticket,
                                        client,
                                        {
                                            "kind": "up",
                                            "frame_rel_x": drag_point[0],
                                            "frame_rel_y": drag_point[1],
                                        },
                                        expected_surface_id=expected,
                                    )
                                )
                                drag_active = False
                                break
                            continue
                        if step["kind"] == "down":
                            drag_active = True
                        events.append(
                            self._post_event(
                                ticket,
                                client,
                                {
                                    "kind": step["kind"],
                                    "frame_rel_x": drag_point[0],
                                    "frame_rel_y": drag_point[1],
                                },
                                expected_surface_id=expected,
                            )
                        )
                        if step["kind"] == "up":
                            drag_active = False
                        pause_ms = float(step.get("pause_ms") or 0.0)
                        if pause_ms > 0.0 and step["kind"] != "up":
                            time.sleep(pause_ms / 1000.0)
                else:
                    down_event = self._post_event(
                        ticket,
                        client,
                        {
                            "kind": "down",
                            "frame_rel_x": start_point[0],
                            "frame_rel_y": start_point[1],
                        },
                        expected_surface_id=expected,
                    )
                    drag_active = True
                    events.append(down_event)
                    for fraction in (0.25, 0.5, 0.75, 1.0):
                        between_x = round(
                            start_point[0]
                            + (end_x - start_point[0]) * fraction,
                            2,
                        )
                        between_y = round(
                            start_point[1]
                            + (end_y - start_point[1]) * fraction,
                            2,
                        )
                        drag_point = (between_x, between_y)
                        events.append(
                            self._post_event(
                                ticket,
                                client,
                                {
                                    "kind": "move",
                                    "frame_rel_x": between_x,
                                    "frame_rel_y": between_y,
                                },
                                expected_surface_id=expected,
                            )
                        )
                    drag_point = (end_x, end_y)
                    events.append(
                        self._post_event(
                            ticket,
                            client,
                            {
                                "kind": "up",
                                "frame_rel_x": end_x,
                                "frame_rel_y": end_y,
                            },
                            expected_surface_id=expected,
                        )
                    )
                    drag_active = False
            elif kind == "type":
                node_id = action.get("node_id")
                if not isinstance(node_id, str) or not node_id:
                    raise CaptchaError(
                        "bad_argument", "type needs the node_id of the field"
                    )
                text = action.get("text")
                if not isinstance(text, str) or not text.strip():
                    raise CaptchaError("bad_argument", "type needs non-empty text")
                if len(text) > MAX_ACTION_TEXT:
                    raise CaptchaError(
                        "bad_argument",
                        f"text is limited to {MAX_ACTION_TEXT} characters",
                    )
                text = "".join(
                    ch for ch in text if ch in "\n\t" or ord(ch) >= 32
                )
                point = _frame_point(
                    node0,
                    node_id=node_id,
                    rel_x=action.get("rel_x"),
                    rel_y=action.get("rel_y"),
                    frame_x=action.get("frame_x"),
                    frame_y=action.get("frame_y"),
                )
                focus = self._post_event(
                    ticket,
                    client,
                    {
                        "kind": "click",
                        "node_id": node_id,
                        "frame_rel_x": point[0],
                        "frame_rel_y": point[1],
                    },
                    expected_surface_id=expected,
                )
                events.append(focus)
                events.append(
                    self._post_event(
                        ticket,
                        client,
                        {"kind": "text", "node_id": node_id, "text": text},
                        expected_surface_id=expected,
                    )
                )
            else:
                node_id = action.get("node_id")
                key_value = action.get("key")
                if not isinstance(node_id, str) or not node_id:
                    raise CaptchaError("bad_argument", "key needs node_id")
                if not isinstance(key_value, str) or not key_value:
                    raise CaptchaError("bad_argument", "key needs key")
                if len(key_value) > 40:
                    raise CaptchaError("bad_argument", "key is too long")
                events.append(
                    self._post_event(
                        ticket,
                        client,
                        {"kind": "key", "node_id": node_id, "key": key_value},
                        expected_surface_id=expected,
                    )
                )
            committed = any(
                event.get("committed") is True for event in events
            )
        except CaptchaError as exc:
            exc.ticket = ticket
            phase = (exc.details or {}).get("phase")
            if drag_active or phase == "after_post":
                released = self._release_pointer(
                    ticket, client, drag_point
                )
                events.append(
                    {
                        "kind": "up",
                        "ok": released,
                        "release_after_error": True,
                    }
                )
            if phase == "after_post":
                # The POST was applied, but the mirror reported that the
                # surface it used is no longer the one the caller expected
                # (or tolerated a stale human pointer).  Keep sampling so the
                # caller gets the new surface/after frame, but never report
                # success or `effective`.
                surface_change_error = exc
            else:
                raise
        applied = bool(
            surface_change_error is not None
            and not (surface_change_error.details or {}).get(
                "blocked_before_post"
            )
        ) or any(event.get("ok") is True for event in events)
        # The click/drag was applied.  A re-rendering challenge can hide the
        # frame for a moment, so wait (bounded) for a visible after-frame
        # instead of reporting an unproven action with `after_path: null`.
        time.sleep(settle_ms / 1000.0)
        proof_start = _now()
        post1 = self._sample(
            ticket, chosen_media, timeout_ms=proof_timeout_ms
        )
        change1 = self._safe_refresh(ticket)
        time.sleep(SAMPLE_GAP_S)
        remaining_ms = max(
            0,
            proof_timeout_ms
            - int((_now() - proof_start) * 1000.0),
        )
        post2 = self._sample(
            ticket,
            chosen_media,
            timeout_ms=min(remaining_ms, 750),
        )
        # Never duplicate post1 as post2: the ambient mask needs two *real*
        # post samples, otherwise an animated frame looks like a stable ROI
        # change.  A single after-frame is still useful evidence for
        # `after_path`, but it cannot prove an effect.
        samples_complete = post1 is not None and post2 is not None
        change2 = self._safe_refresh(ticket)
        # Compare the two post-action observations for a stable control change.
        state_after_1 = (change1 or {}).get("surface") or (
            ticket.surface or surface0
        )
        state_after_2 = (change2 or {}).get("surface") or (
            ticket.surface or surface0
        )
        controls_after_1 = _controls(state_after_1)
        controls_after_2 = _controls(state_after_2)
        signature_a = _controls_signature(controls_after_1)
        signature_b = _controls_signature(controls_after_2)
        prompt_after_1 = _prompt(state_after_1)
        prompt_after_2 = _prompt(state_after_2)
        stable_prompt = bool(
            prompt_after_1
            and prompt_after_1 == prompt_after_2
            and prompt_after_2 != prompt0
        )
        stable_control = (
            signature_a == signature_b and signature_a != signature0
        ) or stable_prompt
        before_controls = {item["node_id"]: _control_key(item) for item in controls0}
        after_controls = {
            item["node_id"]: _control_key(item) for item in controls_after_2
        }
        added = sorted(set(after_controls) - set(before_controls))
        removed = sorted(set(before_controls) - set(after_controls))
        changed = sorted(
            node_id
            for node_id in set(before_controls) & set(after_controls)
            if before_controls[node_id] != after_controls[node_id]
        )
        dom_delta = {
            "surface_id_changed": _surface_id(state_after_2) != current,
            "frame_changed": state_after_2.get("frame_id")
            != surface0.get("frame_id"),
            "prompt_changed": ticket.prompt != prompt0,
            "prompt_stable": bool(stable_prompt),
            "controls_added": added,
            "controls_removed": removed,
            "controls_changed": changed,
            "controls_changed_bool": bool(added or removed or changed),
            "stable": bool(stable_control),
        }
        diff: dict[str, Any] | None = None
        diff_error: str | None = None
        stable_roi = False
        if all(
            frame is not None and frame.get("array") is not None
            for frame in (pre1, pre2, post1, post2)
        ):
            try:
                diff = _ambient_change(
                    pre1["array"],
                    pre2["array"],
                    post1["array"],
                    post2["array"],
                    threshold=DIFF_THRESHOLD,
                )
                stable_roi = (
                    diff["roi_delta_pct"] >= _roi_min_pct()
                    and diff["changed_pixels"] >= 16
                )
            except CaptchaError as exc:
                diff_error = exc.message
        surface_changed = bool(
            surface_change_error is not None
            or _surface_id(state_after_2) != expected
        )
        after = post2 or post1
        after_path = after["record"]["path"] if after else None
        effective = (
            False
            if (
                after_path is None
                or not samples_complete
                or surface_change_error is not None
                or surface_changed
            )
            else bool(stable_control or stable_roi)
        )
        if surface_change_error is not None or surface_changed:
            # A DOM/ROI delta after a surface shift is not evidence for the
            # requested action.  Keep the raw delta, but never claim a stable
            # control transition or ROI verdict.
            stable_control = False
            stable_roi = False
            dom_delta["stable"] = False
        if grab_missed:
            stable_control = False
            stable_roi = False
            effective = False
            applied = False
            dom_delta["stable"] = False
        if committed or ticket.committed:
            ticket.committed = True
        before_sha = pre2["record"]["sha256"] if pre2 else None
        after_sha = after["record"]["sha256"] if after else None
        # A raw frame delta is ambient motion until two real post samples
        # survive the ambient mask and show a stable control transition or a
        # stable ROI change.  An animation must not become "proof" just
        # because two sha256 differ.
        proof_effective = bool(effective)
        proof_changed = bool(proof_effective)
        if applied and after_path is None:
            # A new action cannot reuse evidence from before it.  Drop the
            # old proof so the verify gate cannot accept a stale submission.
            with ticket.lock:
                ticket.proof = None
        if after_path is not None:
            with ticket.lock:
                final_surface_id = (
                    _surface_id(ticket.surface)
                    if ticket.surface is not None
                    else _surface_id(state_after_2)
                )
                final_controls = (
                    _controls(ticket.surface)
                    if ticket.surface is not None
                    else ticket.controls
                )
                ticket.controls = final_controls
                if ticket.surface is not None:
                    ticket.media_nodes = _media_nodes(ticket.surface)
            self._record_proof(
                ticket,
                {
                    "kind": kind,
                    "node_id": action.get("node_id"),
                    "cell_center": (
                        drag_cell["cell_center"]
                        if drag_cell is not None
                        else None
                    ),
                    "target_cell": (
                        drag_cell["target_cell"]
                        if drag_cell is not None
                        else None
                    ),
                    "source_cell": (
                        drag_cell["source_cell"]
                        if drag_cell is not None
                        else None
                    ),
                    "source_point": (
                        drag_cell["source_point"]
                        if drag_cell is not None
                        else None
                    ),
                    "grid": (
                        drag_cell["grid"]
                        if drag_cell is not None
                        else None
                    ),
                    "before_path": pre2["record"]["path"] if pre2 else None,
                    "after_path": after_path,
                    "before_sha256": before_sha,
                    "after_sha256": after_sha,
                    "changed_bbox": diff["changed_bbox"] if diff else None,
                    "roi_delta_pct": diff["roi_delta_pct"] if diff else None,
                    "prompt": ticket.prompt,
                    "controls": list(final_controls),
                    "surface_id": final_surface_id,
                    "previous_surface_id": expected,
                    "surface_changed": surface_changed,
                    "frame_changed": bool(dom_delta.get("frame_changed")),
                    "applied": applied,
                    "changed": proof_changed,
                    "samples_complete": samples_complete,
                    "effective": effective,
                    "stable_control": bool(stable_control),
                    "stable_control_transition": bool(stable_control),
                    "stable_roi": bool(stable_roi),
                    "t": round(_now() - ticket.created_at, 3),
                },
            )
        action_record = {
            "t": round(_now() - ticket.created_at, 3),
            "kind": kind,
            "node_id": action.get("node_id"),
            "cell_center": (
                drag_cell["cell_center"] if drag_cell is not None else None
            ),
            "target_cell": (
                drag_cell["target_cell"] if drag_cell is not None else None
            ),
            "text_len": len(action.get("text") or "")
            if isinstance(action.get("text"), str)
            else 0,
            "effective": effective,
            "applied": applied,
            "proof_missing": after_path is None,
            "committed": ticket.committed,
            "surface_changed": surface_changed,
            "error": (
                surface_change_error.code
                if surface_change_error is not None
                else None
            ),
        }
        with ticket.lock:
            ticket.actions.append(action_record)
            del ticket.actions[:-200]
            if ticket.surface is not None:
                ticket.controls = _controls(ticket.surface)
                ticket.media_nodes = _media_nodes(ticket.surface)
        payload: dict[str, Any] = {
            "ok": surface_change_error is None and after_path is not None,
            "handle": ticket.handle(),
            "action": {
                "kind": kind,
                "node_id": action.get("node_id"),
                "text_len": action_record["text_len"],
                "cell_center": (
                    drag_cell["cell_center"]
                    if drag_cell is not None
                    else None
                ),
                "target_cell": (
                    drag_cell["target_cell"]
                    if drag_cell is not None
                    else None
                ),
                "source_point": (
                    drag_cell["source_point"]
                    if drag_cell is not None
                    else None
                ),
            },
            "effective": effective,
            "grab_missed": grab_missed,
            "applied": applied,
            "applied_but_unproven": bool(
                applied and (after_path is None or surface_changed)
            ),
            "proof_missing": after_path is None,
            "proof_ready": self._proof_ready(ticket),
            "proof": self._public_proof(ticket),
            "surface_changed": surface_changed,
            "previous_surface_id": expected,
            "surface_id": _surface_id(state_after_2),
            "stale_surface_tolerated": bool(
                (surface_change_error.details or {}).get(
                    "stale_surface_tolerated"
                )
                if surface_change_error is not None
                else False
            ),
            "stable_control_transition": stable_control,
            "stable_roi_change": stable_roi,
            "dom_delta": dom_delta,
            "roi_delta_pct": diff["roi_delta_pct"] if diff else None,
            "roi_delta_pct_raw": diff["roi_delta_pct_raw"] if diff else None,
            "changed_bbox": diff["changed_bbox"] if diff else None,
            "ambient_pct": diff["ambient_pct"] if diff else None,
            "diff_error": diff_error,
            "before_path": pre2["record"]["path"] if pre2 else None,
            "after_path": after_path,
            "before_sha256": before_sha,
            "after_sha256": after_sha,
            "before_samples": [
                frame["record"]["path"] for frame in (pre1, pre2) if frame
            ],
            "after_samples": [
                frame["record"]["path"] for frame in (post1, post2) if frame
            ],
            "events": events,
            "prompt": ticket.prompt,
            "controls": ticket.controls,
            "committed": ticket.committed,
            "proof_timeout_ms": proof_timeout_ms,
        }
        if drag_cell is not None:
            # Explicit cell evidence for the result *and* the proof above:
            # ``cell_center`` is the exact down/up target in frame
            # coordinates, ``target_cell`` is the 0-based (row, col).  A
            # mixed drag additionally reports the clamped ``source_point``
            # and leaves ``source_cell`` null.
            payload["cell_center"] = drag_cell["cell_center"]
            payload["target_cell"] = drag_cell["target_cell"]
            payload["source_cell"] = drag_cell["source_cell"]
            payload["source_point"] = drag_cell["source_point"]
            payload["from_center"] = drag_cell["from_center"]
            payload["to_center"] = drag_cell["to_center"]
            payload["grid"] = drag_cell["grid"]
        if proof_used is not None:
            payload["verify"] = {
                "gated": True,
                "label": (verify or {}).get("label"),
                "proof": proof_used,
            }
        if after_path is None:
            # The mirror never delivered a visible after-frame inside the
            # proof window.  The event may have been applied, but the tool
            # must not claim an effect without an image.
            payload["ok"] = False
            payload["effective"] = False
            payload["proof_missing"] = True
            payload["error_code"] = "after_frame_missing"
            payload["error"] = {
                "code": "after_frame_missing",
                "message": (
                    "the event was applied but no visible after-frame became "
                    f"available within {proof_timeout_ms} ms; the action is "
                    "unproven"
                ),
                "details": {
                    "proof_timeout_ms": proof_timeout_ms,
                    "surface_changed": surface_changed,
                    "applied": applied,
                },
            }
            return self._text_result(payload, is_error=True)
        if surface_change_error is not None:
            payload["error"] = surface_change_error.payload()
            payload["failed_event"] = surface_change_error.details
            return self._text_result(payload, is_error=True)
        if surface_changed:
            payload["ok"] = False
            payload["error"] = {
                "code": "surface_changed",
                "message": (
                    "the surface changed while the event was applied; the "
                    "action is not accepted as verified"
                ),
                "details": {
                    "expected": expected,
                    "surface_id": payload["surface_id"],
                },
            }
            return self._text_result(payload, is_error=True)
        return self._text_result(payload)

    # -- grid calibration -------------------------------------------------
    def _tool_captcha_grid(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        node_id = args.get("node_id")
        if node_id is not None and not isinstance(node_id, str):
            raise CaptchaError("bad_argument", "node_id must be a string")
        rows = _int_arg(args, "rows", 4, 1, MAX_GRID_ROWS)
        cols = _int_arg(args, "cols", 5, 1, MAX_GRID_COLS)
        if rows * cols > MAX_GRID_CELLS:
            raise CaptchaError(
                "bad_argument", f"grid is limited to {MAX_GRID_CELLS} cells"
            )
        overlay = _bool_arg(args, "overlay", True)
        timeout_ms = _int_arg(
            args, "timeout_ms", 2_000, 0, MAX_PROOF_TIMEOUT_MS
        )
        self._refresh(ticket)
        canvas_node = _unique_node(ticket, node_id, require_media=True)
        chosen = str(canvas_node.get("node_id") or "")
        surface = ticket.surface or {}
        canvas_box = _frame_box_of_node(surface, canvas_node)
        grid = _parse_grid(
            {
                "grid": {
                    "x": 0.0,
                    "y": 0.0,
                    "w": canvas_box["w"],
                    "h": canvas_box["h"],
                    "rows": rows,
                    "cols": cols,
                },
                "inset": args.get("inset"),
                "cell_offset": args.get("cell_offset"),
            },
            canvas_box,
            chosen,
        )
        png, _texture, _reply, chosen_node = self._poll_texture(
            ticket, chosen, timeout_ms=timeout_ms
        )
        chosen = str(chosen_node.get("node_id") or chosen)
        width, height, *_rest = _png_header(png)
        sha = hashlib.sha256(png).hexdigest()
        source_path = _save_frame(
            ticket,
            png,
            _frame_name(ticket, "grid-src", sha[:12]),
        )
        cells: list[dict[str, Any]] = []
        for row in range(rows):
            for col in range(cols):
                x, y = _grid_cell_center(grid, row, col)
                cells.append(
                    {
                        "number": row * cols + col,
                        "row": row,
                        "col": col,
                        "center": {"x": x, "y": y},
                        "image": {
                            "x": round(
                                (x - canvas_box["x"])
                                * width
                                / (canvas_box["w"] or 1.0),
                                2,
                            ),
                            "y": round(
                                (y - canvas_box["y"])
                                * height
                                / (canvas_box["h"] or 1.0),
                                2,
                            ),
                        },
                    }
                )
        overlay_info: dict[str, Any] = {
            "path": None,
            "kind": None,
            "w": width,
            "h": height,
        }
        if overlay:
            overlay_info = _grid_overlay(ticket, source_path, grid, cells)
        return self._text_result(
            {
                "ok": True,
                "handle": ticket.handle(),
                "node_id": chosen,
                "canvas": canvas_box,
                "grid": {
                    key: grid[key]
                    for key in (
                        "x",
                        "y",
                        "w",
                        "h",
                        "rows",
                        "cols",
                        "inset",
                        "cell_offset",
                    )
                },
                "cells": cells,
                "cell_count": len(cells),
                "cell_numbering": "0-based row-major: row * cols + col",
                "frame_path": source_path,
                "overlay_path": overlay_info["path"],
                "overlay_kind": overlay_info["kind"],
                "overlay_size": {
                    "w": overlay_info["w"],
                    "h": overlay_info["h"],
                },
                "read_only": True,
                "action": None,
                "policy": {
                    "read_only": True,
                    "posts_input": False,
                    "auto_solve": False,
                },
            }
        )

    # -- CV solver tools --------------------------------------------------
    @staticmethod
    def _solver_error(exc: object, ticket: Ticket) -> CaptchaError:
        code = getattr(exc, "code", "analysis_uncertain")
        message = getattr(exc, "message", "solver analysis failed")
        details = getattr(exc, "details", {}) or {}
        return CaptchaError(code, message, details=details, ticket=ticket)

    def _solver_capture(
        self,
        ticket: Ticket,
        node_id: object,
        *,
        timeout_ms: int,
    ) -> dict[str, Any]:
        """Capture one canvas frame through the existing texture path."""
        self._refresh(ticket)
        canvas_node = _unique_node(ticket, node_id, require_media=True)
        chosen = str(canvas_node.get("node_id") or "")
        png, texture, _reply, node = self._poll_texture(
            ticket, chosen, timeout_ms=timeout_ms
        )
        chosen = str(node.get("node_id") or chosen)
        canvas_box = _frame_box_of_node(ticket.surface or {}, node)
        sha = hashlib.sha256(png).hexdigest()
        path = _save_frame(
            ticket, png, _frame_name(ticket, "solver-src", sha[:12])
        )
        return {
            "node": node,
            "node_id": chosen,
            "canvas_box": canvas_box,
            "png": png,
            "path": path,
            "sha256": sha,
            "texture": texture,
            "node_rect": _rect(node),
        }

    def _grab_confirmed(
        self,
        ticket: Ticket,
        node: dict[str, Any] | None,
        before_sample: dict[str, Any] | None,
        frame_point: tuple[float, float],
        action: dict[str, Any],
    ) -> bool:
        """After-frame probe: the tile window must actually change."""
        mapping = action.get("probe_map") if isinstance(action, dict) else None
        mapping = mapping if isinstance(mapping, dict) else {}
        sx = float(mapping.get("sx") or 1.0) or 1.0
        sy = float(mapping.get("sy") or 1.0) or 1.0
        ox = float(mapping.get("ox") or 0.0)
        oy = float(mapping.get("oy") or 0.0)
        image_point = {
            "x": (float(frame_point[0]) - ox) / sx,
            "y": (float(frame_point[1]) - oy) / sy,
        }
        before = (
            before_sample.get("array")
            if isinstance(before_sample, dict)
            else None
        )
        if before is None:
            return False
        node_id = str((node or {}).get("node_id") or "")
        try:
            png, _texture, _reply, _node = self._poll_texture(
                ticket, node_id, timeout_ms=500, attempts=1
            )
            after = decode_png(png)
        except CaptchaError:
            return False
        return bool(
            captcha_solver.grab_visible(before, after, image_point).get(
                "grabbed"
            )
        )

    @staticmethod
    def _solver_map(
        analysis: dict[str, Any],
        canvas_box: dict[str, float],
        texture: dict[str, Any] | None = None,
        node_rect: dict[str, Any] | None = None,
    ) -> dict[str, float]:
        image = analysis.get("image") or {}
        mapped = captcha_solver.texture_frame_map(
            float(image.get("w") or 1.0),
            float(image.get("h") or 1.0),
            canvas_box,
            texture,
            node_rect,
        )
        return {
            "sx": float(mapped["sx"]),
            "sy": float(mapped["sy"]),
            "ox": float(mapped["ox"]),
            "oy": float(mapped["oy"]),
        }

    @staticmethod
    def _solver_point(
        point: dict[str, Any],
        canvas_box: dict[str, float],
        scale: dict[str, float],
    ) -> dict[str, float]:
        origin_x = float(scale.get("ox", canvas_box.get("x") or 0.0))
        origin_y = float(scale.get("oy", canvas_box.get("y") or 0.0))
        return {
            "x": round(origin_x + float(point.get("x") or 0.0) * scale["sx"], 2),
            "y": round(origin_y + float(point.get("y") or 0.0) * scale["sy"], 2),
        }

    def _solver_grid(
        self,
        analysis: dict[str, Any],
        canvas_box: dict[str, float],
        scale: dict[str, float],
    ) -> dict[str, Any]:
        grid = analysis.get("grid_image") or {}
        board = analysis.get("board") or {}
        canvas_x = float(canvas_box.get("x") or 0.0)
        canvas_y = float(canvas_box.get("y") or 0.0)
        ox = float(scale.get("ox", canvas_x)) - canvas_x
        oy = float(scale.get("oy", canvas_y)) - canvas_y
        return {
            "x": round(ox + float(grid.get("x") or 0.0) * scale["sx"], 2),
            "y": round(oy + float(grid.get("y") or 0.0) * scale["sy"], 2),
            "w": round(float(grid.get("w") or 0.0) * scale["sx"], 2),
            "h": round(float(grid.get("h") or 0.0) * scale["sy"], 2),
            "rows": int(board.get("rows") or 0),
            "cols": int(board.get("cols") or 0),
        }

    def _solver_plan_public(
        self,
        plan: dict[str, Any] | None,
        analysis: dict[str, Any],
        canvas_box: dict[str, float],
    ) -> dict[str, Any] | None:
        if not isinstance(plan, dict):
            return None
        scale = self._solver_map(analysis, canvas_box)
        return {
            "row": int(plan["row"]),
            "col": int(plan["col"]),
            "type": plan.get("type"),
            "line": plan.get("line", "row"),
            "triple_cols": plan.get("triple_cols"),
            "confidence": plan.get("confidence"),
            "source_point": self._solver_point(
                plan["source_point_image"], canvas_box, scale
            ),
            "source_point_image": plan.get("source_point_image"),
            "target_center": self._solver_point(
                plan["target_center_image"], canvas_box, scale
            ),
            "target_center_image": plan.get("target_center_image"),
            "row_types": plan.get("row_types"),
        }

    def _solver_public(
        self,
        ticket: Ticket,
        analysis: dict[str, Any],
        canvas_box: dict[str, float],
        *,
        plan: dict[str, Any] | None,
        overlay: dict[str, Any] | None,
    ) -> dict[str, Any]:
        scale = self._solver_map(analysis, canvas_box)
        board = analysis.get("board") or {}
        grid_image = analysis.get("grid_image") or {}
        grid = {
            "rows": int(board.get("rows") or 0),
            "cols": int(board.get("cols") or 0),
            "pitch": board.get("pitch"),
            "box_image": grid_image,
            "box_frame": self._solver_grid(analysis, canvas_box, scale),
        }
        tiles: list[dict[str, Any]] = []
        for row_cells in analysis.get("cells") or []:
            for cell in row_cells:
                center = cell.get("center_image") or {"x": 0.0, "y": 0.0}
                tiles.append(
                    {
                        "row": int(cell.get("row") or 0),
                        "col": int(cell.get("col") or 0),
                        "type": cell.get("type"),
                        "confidence": cell.get("confidence"),
                        "center_image": center,
                        "center_frame": self._solver_point(
                            center, canvas_box, scale
                        ),
                    }
                )
        external = analysis.get("external")
        external_out = None
        if isinstance(external, dict):
            external_out = {
                "type": external.get("type"),
                "confidence": external.get("confidence"),
                "center_image": external.get("center_image"),
                "source_point": self._solver_point(
                    external.get("center_image") or {"x": 0.0, "y": 0.0},
                    canvas_box,
                    scale,
                ),
                "area": external.get("area"),
            }
        overlay_info = overlay or {"path": None, "kind": None}
        return {
            "ok": True,
            "handle": ticket.handle(),
            "image": analysis.get("image"),
            "header": analysis.get("header"),
            "grid": grid,
            "tiles": tiles,
            "tiles_grid": [
                [cell.get("type") for cell in row_cells]
                for row_cells in analysis.get("cells") or []
            ],
            "external": external_out,
            "plan": self._solver_plan_public(plan, analysis, canvas_box),
            "confidence": analysis.get("confidence"),
            "analysis_uncertain": bool(analysis.get("uncertain")),
            "uncertainty": list(analysis.get("uncertainty") or []),
            "overlay_path": overlay_info.get("path"),
            "overlay_kind": overlay_info.get("kind"),
        }

    def _tool_captcha_analyze(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        node_id = args.get("node_id")
        if node_id is not None and not isinstance(node_id, str):
            raise CaptchaError("bad_argument", "node_id must be a string")
        overlay = _bool_arg(args, "overlay", True)
        timeout_ms = _int_arg(
            args, "timeout_ms", 2_000, 0, MAX_PROOF_TIMEOUT_MS
        )
        captured = self._solver_capture(
            ticket, node_id, timeout_ms=timeout_ms
        )
        try:
            analysis = captcha_solver.analyze_png(
                captured["path"], require_external=True
            )
        except captcha_solver.SolverError as exc:
            raise self._solver_error(exc, ticket) from exc
        plan: dict[str, Any] | None = None
        plan_error: dict[str, Any] | None = None
        if not analysis.get("uncertain"):
            try:
                plan = captcha_solver.plan_move(analysis)
            except captcha_solver.SolverError as exc:
                plan_error = exc.payload()
        overlay_info: dict[str, Any] | None = None
        if overlay:
            out_path = os.path.join(
                ticket.scratch_dir,
                _frame_name(
                    ticket, "solver-overlay", captured["sha256"][:12]
                ),
            )
            try:
                overlay_info = captcha_solver.write_overlay(
                    captured["path"], analysis, out_path, plan=plan
                )
            except captcha_solver.SolverError as exc:
                raise self._solver_error(exc, ticket) from exc
        payload = self._solver_public(
            ticket,
            analysis,
            captured["canvas_box"],
            plan=plan,
            overlay=overlay_info,
        )
        payload["plan_error"] = plan_error
        payload["frame_path"] = captured["path"]
        payload["node_id"] = captured["node_id"]
        payload["read_only"] = True
        payload["action"] = None
        payload["policy"] = {
            "read_only": True,
            "posts_input": False,
            "auto_solve": False,
            "verify": False,
            "round_next": False,
        }
        return self._text_result(payload)

    def _tool_captcha_solve_round(
        self, args: dict[str, Any]
    ) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        max_retries = _int_arg(args, "max_retries", 2, 0, 3)
        jitter_px = _float_arg(args, "jitter_px", 4.0, 0.0, 8.0)
        auto = _bool_arg(args, "auto", False)
        attempts_allowed = 1 + max_retries if auto else 1
        attempts: list[dict[str, Any]] = []
        last: dict[str, Any] | None = None
        for attempt in range(1, attempts_allowed + 1):
            try:
                captured = self._solver_capture(
                    ticket, None, timeout_ms=2_000
                )
                analysis = captcha_solver.analyze_png(
                    captured["path"], require_external=True
                )
                if analysis.get("uncertain"):
                    raise captcha_solver.SolverError(
                        "analysis_uncertain",
                        "the canvas could not be calibrated with confidence",
                        {
                            "uncertainty": list(
                                analysis.get("uncertainty") or []
                            ),
                            "confidence": analysis.get("confidence"),
                        },
                    )
                plan = captcha_solver.plan_move(analysis)
            except captcha_solver.SolverError as exc:
                if attempt == 1:
                    raise self._solver_error(exc, ticket) from exc
                break
            except CaptchaError:
                if attempt == 1:
                    raise
                break
            dx, dy = captcha_solver.jitter_offset(attempt, jitter_px)
            canvas_box = captured["canvas_box"]
            scale = self._solver_map(
                analysis,
                canvas_box,
                texture=captured.get("texture"),
                node_rect=captured.get("node_rect"),
            )
            grid = self._solver_grid(analysis, canvas_box, scale)
            grid["cell_offset"] = {"x": dx, "y": dy}
            pool = [
                item
                for item in (analysis.get("source_candidates") or [])
                if isinstance(item, dict)
                and isinstance(item.get("center_image"), dict)
            ]
            if not pool:
                pool = [{"center_image": plan["source_point_image"]}]
            source_index = (attempt - 1) % len(pool)
            mapped = self._solver_point(
                pool[source_index]["center_image"], canvas_box, scale
            )
            source_point = {
                "x": round(
                    max(
                        float(canvas_box.get("x") or 0.0),
                        min(
                            float(canvas_box.get("x") or 0.0)
                            + float(canvas_box.get("w") or 0.0),
                            float(mapped["x"]) + dx,
                        ),
                    ),
                    2,
                ),
                "y": round(
                    max(
                        float(canvas_box.get("y") or 0.0),
                        min(
                            float(canvas_box.get("y") or 0.0)
                            + float(canvas_box.get("h") or 0.0),
                            float(mapped["y"]) + dy,
                        ),
                    ),
                    2,
                ),
            }
            surface = ticket.surface or {}
            act_result = self._tool_captcha_act(
                {
                    "ticket": ticket.ticket_id,
                    "expected_surface_id": _surface_id(surface),
                    "action": {
                        "kind": "drag_cell",
                        "node_id": captured["node_id"],
                        "grid": grid,
                        "from_point": source_point,
                        "to_cell": {
                            "row": int(plan["row"]),
                            "col": int(plan["col"]),
                        },
                        "probe": True,
                        "probe_map": {
                            "ox": scale["ox"],
                            "oy": scale["oy"],
                            "sx": scale["sx"],
                            "sy": scale["sy"],
                        },
                    },
                    "settle_ms": 250,
                    "proof_timeout_ms": DEFAULT_PROOF_TIMEOUT_MS,
                }
            )
            act_payload = act_result.get("structuredContent") or {}
            if act_result.get("isError"):
                if attempt == 1:
                    error = act_payload.get("error") or {}
                    raise CaptchaError(
                        str(
                            act_payload.get("error_code")
                            or "action_failed"
                        ),
                        str(error.get("message") or "solver drag failed"),
                        details=error.get("details") or {},
                        extra={"solver_attempt": attempt},
                        ticket=ticket,
                    )
                break
            after_path = act_payload.get("after_path")
            if not isinstance(after_path, str) or not after_path:
                if attempt == 1:
                    raise CaptchaError(
                        "after_frame_missing",
                        "the solver drag has no after-frame proof",
                        details={"applied": act_payload.get("applied")},
                        extra={
                            "applied_but_unproven": True,
                            "solver_attempt": attempt,
                        },
                        ticket=ticket,
                    )
                break
            after_analysis: dict[str, Any] | None = None
            check: dict[str, Any] | None = None
            try:
                after_analysis = captcha_solver.analyze_png(
                    after_path, require_external=False
                )
                check = captcha_solver.check_solution(
                    after_analysis, plan
                )
            except captcha_solver.SolverError as exc:
                check = {
                    "solved": False,
                    "error": exc.code,
                    "message": exc.message,
                }
            target_reached = bool(check.get("solved"))
            grab_missed = act_payload.get("grab_missed") is True
            solved = captcha_solver.round_succeeded(
                check,
                stable_control=act_payload.get(
                    "stable_control_transition"
                )
                is True,
                applied=act_payload.get("applied") is True,
                grab_missed=grab_missed,
            )
            last = {
                "attempt": attempt,
                "jitter": {"x": dx, "y": dy},
                "source_candidate": source_index,
                "grab_missed": grab_missed,
                "captured": captured,
                "analysis": analysis,
                "plan": plan,
                "act": act_payload,
                "after_analysis": after_analysis,
                "check": check,
                "target_reached": target_reached,
                "solved": solved,
            }
            attempts.append(last)
            if solved:
                break
            if target_reached and act_payload.get("effective") is not True:
                # Target type is present, but the drag itself is not proven.
                # Another drag would only move the tile again.
                break

        if last is None:  # pragma: no cover - attempt 1 raises above
            raise CaptchaError(
                "analysis_uncertain",
                "no solver attempt could be completed",
                ticket=ticket,
            )
        canvas_box = last["captured"]["canvas_box"]
        plan_public = self._solver_plan_public(
            last["plan"], last["analysis"], canvas_box
        )
        act_payload = last["act"]
        proof = {
            "before_path": act_payload.get("before_path"),
            "after_path": act_payload.get("after_path"),
            "applied": act_payload.get("applied"),
            "effective": act_payload.get("effective"),
            "stable_roi_change": act_payload.get("stable_roi_change"),
            "stable_control_transition": act_payload.get(
                "stable_control_transition"
            ),
            "cell_center": act_payload.get("cell_center"),
            "target_cell": act_payload.get("target_cell"),
            "source_point": act_payload.get("source_point"),
            "target_type": (last["check"] or {}).get("target", {}).get(
                "type"
            ),
            "line_ok": (last["check"] or {}).get("line_ok"),
            "target_reached": bool(last.get("target_reached")),
            "solved": last["solved"],
        }
        board_after = None
        if isinstance(last["after_analysis"], dict):
            board_after = {
                "tiles_grid": [
                    [cell.get("type") for cell in row_cells]
                    for row_cells in last["after_analysis"].get("cells") or []
                ],
                "target": (last["check"] or {}).get("target"),
                "triple_cols": (last["check"] or {}).get("triple_cols"),
                "external": last["after_analysis"].get("external"),
                "confidence": last["after_analysis"].get("confidence"),
                "uncertain": bool(
                    last["after_analysis"].get("uncertain")
                ),
            }
        return self._text_result(
            {
                "ok": True,
                "handle": ticket.handle(),
                "solved_round": bool(last["solved"]),
                "grab_missed": bool(last.get("grab_missed")),
                "source_candidate": last.get("source_candidate"),
                "plan": plan_public,
                "attempt": last["attempt"],
                "attempts": len(attempts),
                "max_retries": max_retries,
                "jitter_px": jitter_px,
                "auto": auto,
                "proof": proof,
                "board_after": board_after,
                "next_action": (
                    "captcha_round next"
                    if last["solved"]
                    else "manual_review"
                ),
                "policy": {
                    "auto_verify": False,
                    "auto_round": False,
                    "rounds_completed": int(ticket.rounds_completed),
                    "verify": False,
                },
            }
        )

    # -- two-round tools --------------------------------------------------
    def _tool_captcha_round(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        action = _str_arg(args, "action", cap=20)
        if action not in ("next", "status", "reset"):
            raise CaptchaError(
                "bad_argument", "action must be next, status or reset"
            )
        if action == "reset":
            with ticket.lock:
                ticket.rounds_completed = 0
                ticket.round_proofs = []
                ticket.solved = bool(ticket.committed)
                ticket.phase = "solved" if ticket.committed else "round1"
            return self._text_result(
                {
                    "ok": True,
                    "handle": ticket.handle(),
                    "action": action,
                    **self._round_state_payload(ticket),
                }
            )
        self._refresh(ticket)
        surface = ticket.surface or {}
        if action == "status":
            return self._text_result(
                {
                    "ok": True,
                    "handle": ticket.handle(),
                    "action": action,
                    **self._round_state_payload(ticket),
                    "next_control": _next_round_control(surface),
                    "proof": self._public_proof(ticket),
                    "proof_ready": self._proof_ready(ticket),
                }
            )
        # action == "next": explicit human/agent confirmation, never automatic.
        if ticket.solved or ticket.phase == "solved":
            raise CaptchaError(
                "rounds_complete",
                "the challenge is already solved",
                extra={
                    "rounds_completed": int(ticket.rounds_completed),
                    "rounds_required": ROUNDS_REQUIRED,
                },
                ticket=ticket,
            )
        if ticket.rounds_completed >= ROUNDS_REQUIRED:
            raise CaptchaError(
                "rounds_complete",
                f"both of {ROUNDS_REQUIRED} rounds are already recorded",
                extra={
                    "rounds_completed": int(ticket.rounds_completed),
                    "rounds_required": ROUNDS_REQUIRED,
                },
                ticket=ticket,
            )
        used: set[str] = set()
        for record in ticket.round_proofs:
            after = record.get("after_path")
            if isinstance(after, str) and after:
                used.add(os.path.realpath(after))
        latest_after = (
            ticket.proof.get("after_path")
            if isinstance(ticket.proof, dict)
            else None
        )
        if (
            isinstance(latest_after, str)
            and os.path.realpath(latest_after) in used
        ):
            raise CaptchaError(
                "round_proof_consumed",
                "this after-frame already documents a recorded round; act on "
                "the current round first",
                details={
                    "rounds_completed": int(ticket.rounds_completed),
                    "after_path": latest_after,
                    "blocked_before_post": True,
                },
                extra={
                    "rounds_completed": int(ticket.rounds_completed),
                    "rounds_required": ROUNDS_REQUIRED,
                    "can_verify": False,
                },
                ticket=ticket,
            )
        candidate = self._round_candidate(ticket)
        if candidate is None:
            raise CaptchaError(
                "round_proof_required",
                "captcha_round next needs an applied action on the current "
                "surface with an effective image change or a stable "
                "control/prompt transition; a cell center alone is not proof",
                details={
                    "rounds_completed": int(ticket.rounds_completed),
                    "proof_ready": self._proof_ready(ticket),
                    "surface_id": _surface_id(surface),
                    "blocked_before_post": True,
                },
                extra={
                    "rounds_completed": int(ticket.rounds_completed),
                    "rounds_required": ROUNDS_REQUIRED,
                    "can_verify": False,
                },
                ticket=ticket,
            )
        ticket.note_action_rate()
        round_no = int(ticket.rounds_completed) + 1
        # Only the first confirmed round may press an explicit
        # "next challenge/round" control; the second round leads to verify.
        if round_no == 1:
            advance = self._click_next_round(ticket, surface)
        else:
            advance = {"clicked": False, "control": _next_round_control(surface)}
        with ticket.lock:
            ticket.round_proofs.append(candidate)
            ticket.rounds_completed = round_no
            ticket.phase = (
                "solved"
                if ticket.solved
                else ("round2" if round_no == 1 else "verify")
            )
        try:
            self._safe_refresh(ticket)
        except CaptchaError:
            pass
        return self._text_result(
            {
                "ok": True,
                "handle": ticket.handle(),
                "action": action,
                **self._round_state_payload(ticket),
                "round_proof": self._public_round_proof(candidate),
                "next_control": _next_round_control(ticket.surface or {}),
                "advance": advance,
                "advanced": bool(advance.get("clicked")),
            }
        )

    @staticmethod
    def _proof_paths_arg(args: dict[str, Any]) -> list[str]:
        raw = args.get("proof_paths")
        if raw is None:
            return []
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, list) or len(raw) > 8:
            raise CaptchaError(
                "bad_argument", "proof_paths must be a list of at most 8 paths"
            )
        paths: list[str] = []
        for item in raw:
            if not isinstance(item, str) or not item.strip():
                raise CaptchaError(
                    "bad_argument", "proof_paths entries must be strings"
                )
            paths.append(item.strip())
        return paths

    def _tool_captcha_verify(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        submitted_paths = self._proof_paths_arg(args)
        fresh = self._refresh(ticket)
        surface = fresh["surface"]
        current = _surface_id(surface)
        state = self._round_state_payload(ticket)
        if ticket.solved or ticket.phase == "solved":
            return self._text_result(
                {
                    "ok": True,
                    "handle": ticket.handle(),
                    "posted": False,
                    "already_solved": True,
                    **state,
                    "can_verify": False,
                }
            )
        if (
            ticket.rounds_completed < ROUNDS_REQUIRED
            or len(ticket.round_proofs) < ROUNDS_REQUIRED
        ):
            raise CaptchaError(
                "two_rounds_required",
                "captcha_verify needs two confirmed rounds with a proof each; "
                "no POST was sent",
                details={
                    "rounds_completed": int(ticket.rounds_completed),
                    "rounds_required": ROUNDS_REQUIRED,
                    "round_proofs": len(ticket.round_proofs),
                    "surface_id": current,
                    "blocked_before_post": True,
                },
                extra={
                    "two_rounds_required": True,
                    "rounds_completed": int(ticket.rounds_completed),
                    "rounds_required": ROUNDS_REQUIRED,
                    "round_proofs": state["round_proofs"],
                    "can_verify": False,
                    "posted": False,
                },
                ticket=ticket,
            )
        recorded = self._round_proof_files(ticket)
        rounds = sorted(int(record.get("round") or 0) for record in ticket.round_proofs)
        if rounds != list(range(1, ROUNDS_REQUIRED + 1)):
            raise CaptchaError(
                "proof_invalid",
                "the recorded rounds are not sequential",
                details={"rounds": rounds},
                ticket=ticket,
            )
        latest = ticket.round_proofs[-1]
        if latest.get("surface_id") != current:
            raise CaptchaError(
                "proof_stale",
                "the latest round proof belongs to another surface; no POST "
                "was sent",
                details={
                    "proof_surface_id": latest.get("surface_id"),
                    "surface_id": current,
                    "blocked_before_post": True,
                },
                extra={"can_verify": False, "posted": False},
                ticket=ticket,
            )
        if ticket.phase == "verify_pending":
            raise CaptchaError(
                "verify_already_sent",
                "the verify action was already posted; wait for the mirror's "
                "token/ready signal instead of posting again",
                extra={
                    "phase": ticket.phase,
                    "can_verify": False,
                    "posted": False,
                },
                ticket=ticket,
            )
        if ticket.phase != "verify":
            raise CaptchaError(
                "verify_not_ready",
                "the two-round state is not ready for verify",
                details={"phase": ticket.phase},
                extra={"can_verify": False, "posted": False},
                ticket=ticket,
            )
        scratch = os.path.realpath(ticket.scratch_dir)
        if submitted_paths:
            real_submitted = []
            for path in submitted_paths:
                real = os.path.realpath(path)
                if not real.startswith(scratch + os.sep):
                    raise CaptchaError(
                        "proof_invalid",
                        "proof_paths entry is outside this ticket's scratch "
                        "directory",
                        ticket=ticket,
                    )
                if not os.path.isfile(real):
                    raise CaptchaError(
                        "proof_missing",
                        "a proof_paths entry is no longer on disk",
                        details={"path": real},
                        ticket=ticket,
                    )
                real_submitted.append(real)
            if sorted(real_submitted) != sorted(
                os.path.realpath(path) for path in recorded
            ):
                raise CaptchaError(
                    "proof_invalid",
                    "proof_paths do not match the two recorded round proofs",
                    details={"proof_paths": real_submitted},
                    ticket=ticket,
                )
        control = _verify_control(surface)
        if control is None:
            raise CaptchaError(
                "verify_control_missing",
                "the current surface has no visible, enabled verify/submit "
                "control; no POST was sent",
                details={"surface_id": current},
                extra={"can_verify": False, "posted": False},
                ticket=ticket,
            )
        ticket.note_action_rate()
        node_id = str(control.get("node_id") or "")
        point = _frame_point(surface, node_id=node_id)
        client = MirrorClient(ticket.host, ticket.port, ticket.token)
        reply: dict[str, Any] = {}
        surface_error: CaptchaError | None = None
        try:
            reply = self._post_event(
                ticket,
                client,
                {
                    "kind": "click",
                    "node_id": node_id,
                    "frame_rel_x": point[0],
                    "frame_rel_y": point[1],
                },
                expected_surface_id=current,
            )
        except CaptchaError as exc:
            if (exc.details or {}).get("phase") != "after_post":
                raise
            # A verify reply frequently rotates the surface.  The POST is
            # still real; record the new surface but do not claim solved.
            surface_error = exc
            try:
                self._safe_refresh(ticket)
            except CaptchaError:
                pass
        ready = bool(
            _ready_signals(reply, ticket.surface) or ticket.committed
        )
        ticket.phase = "solved" if ready else "verify_pending"
        ticket.solved = ready
        if ready:
            ticket.committed = True
        media: dict[str, Any] | None = None
        try:
            media = _unique_node(ticket, None, require_media=True)
        except CaptchaError:
            media = None
        after = self._sample(ticket, media, timeout_ms=1_000)
        after_path = after["record"]["path"] if after else None
        payload: dict[str, Any] = {
            "ok": True,
            "handle": ticket.handle(),
            "posted": True,
            "phase": ticket.phase,
            "solved": bool(ticket.solved),
            "token_ready": ready,
            "committed": bool(ticket.committed),
            "rounds_completed": int(ticket.rounds_completed),
            "rounds_required": ROUNDS_REQUIRED,
            "round_proofs": state["round_proofs"],
            "can_verify": False,
            "verify": {
                "gated": True,
                "label": control.get("label"),
                "node_id": node_id,
                "point": {"x": point[0], "y": point[1]},
                "proof_paths": recorded,
            },
            "surface_id": (
                _surface_id(ticket.surface)
                if ticket.surface is not None
                else current
            ),
            "surface_changed": surface_error is not None,
            "after_path": after_path,
            "proof_missing": after_path is None,
        }
        if surface_error is not None:
            payload["surface_event"] = surface_error.payload()
        return self._text_result(payload)

    def _sample(
        self,
        ticket: Ticket,
        node: dict[str, Any] | None,
        *,
        timeout_ms: int = 0,
    ) -> dict[str, Any] | None:
        """Capture one sample, optionally waiting out a hidden frame."""
        if _now() >= ticket.expires_at:
            return None
        node_id = str(node.get("node_id") or "") if node else ""
        try:
            png, _texture, _reply, chosen = self._poll_texture(
                ticket, node_id, timeout_ms=timeout_ms, attempts=2
            )
        except CaptchaError:
            return None
        return self._store_sample(
            ticket, png, str(chosen.get("node_id") or node_id)
        )

    def _post_event(
        self,
        ticket: Ticket,
        client: MirrorClient,
        event: dict[str, Any],
        *,
        expected_surface_id: str,
    ) -> dict[str, Any]:
        if _now() >= ticket.expires_at:
            raise CaptchaError(
                "ticket_expired",
                "ticket TTL has expired; attach again",
                ticket=ticket,
            )
        # The pre-action samples can take longer than a challenge widget needs
        # to re-render.  Re-read the mirror immediately before every POST so a
        # stale surface is rejected before any input is sent.  The reply check
        # below still matters: the surface can change between this GET and the
        # POST (the real mirror tolerates that for a human pointer event).
        fresh = self._refresh(ticket)
        current_surface_id = _surface_id(fresh["surface"])
        if current_surface_id != expected_surface_id:
            raise CaptchaError(
                "stale_surface",
                "surface changed before the input was posted; no POST was sent",
                details={
                    "expected": expected_surface_id,
                    "current": current_surface_id,
                    "surface_changed": True,
                    "blocked_before_post": True,
                },
                extra={
                    "effective": False,
                    "surface_changed": True,
                    "surface_id": current_surface_id,
                },
                ticket=ticket,
            )
        surface = ticket.surface
        if surface is None:
            raise CaptchaError("surface_missing", "no current surface", ticket=ticket)
        prepared = dict(event)
        prepared["surface_id"] = current_surface_id
        if "frame_rel_x" in prepared:
            prepared["frame_id"] = _frame_id(surface)
            if isinstance(surface.get("frame_index"), int):
                prepared["frame_index"] = surface["frame_index"]
        if prepared.get("node_id") is None:
            prepared.pop("node_id", None)
        status, reply = client.input(prepared)
        if status == 409 or reply.get("error_code") == "stale_surface":
            if isinstance(reply.get("surface"), dict):
                _apply_surface(ticket, reply["surface"], source="input")
            rejected_surface_id = (
                _surface_id(ticket.surface)
                if ticket.surface is not None
                else reply.get("surface_id")
            )
            raise CaptchaError(
                "stale_surface",
                "mirror rejected the event for a stale surface",
                details={
                    "status": status,
                    "surface_changed": True,
                    "blocked_before_post": False,
                    "surface_id": rejected_surface_id,
                },
                extra={
                    "effective": False,
                    "surface_changed": True,
                    "surface_id": rejected_surface_id,
                },
                ticket=ticket,
            )
        if status != 200 or reply.get("ok") is not True:
            if reply.get("surface") is not None:
                _apply_surface(ticket, reply["surface"], source="input")
            raise CaptchaError(
                "action_failed",
                f"mirror rejected the event: "
                + _clean(reply.get("error") or reply.get("error_code"), 200),
                details={
                    "status": status,
                    "error_code": reply.get("error_code"),
                },
                ticket=ticket,
            )
        if isinstance(reply.get("surface"), dict):
            _apply_surface(ticket, reply["surface"], source="input")
        reply_surface_id = reply.get("surface_id")
        after_surface_id = (
            _surface_id(ticket.surface)
            if ticket.surface is not None
            else (
                reply_surface_id
                if isinstance(reply_surface_id, str)
                else current_surface_id
            )
        )
        tolerated = reply.get("stale_surface_tolerated") is True
        surface_changed = bool(
            tolerated
            or (
                isinstance(reply_surface_id, str)
                and reply_surface_id != expected_surface_id
            )
            or after_surface_id != expected_surface_id
        )
        if surface_changed:
            if (
                ticket.surface is not None
                and _surface_id(ticket.surface) != after_surface_id
            ):
                try:
                    after_surface_id = _surface_id(
                        self._refresh(ticket)["surface"]
                    )
                except CaptchaError:
                    pass
            code = "stale_surface" if tolerated else "surface_changed"
            message = (
                "mirror tolerated a stale human pointer against a new surface; "
                "the event was not accepted as a verified action"
                if tolerated
                else "the surface changed while the event was applied; "
                "the event was not accepted as a verified action"
            )
            raise CaptchaError(
                code,
                message,
                details={
                    "expected": expected_surface_id,
                    "surface_id": after_surface_id,
                    "surface_changed": True,
                    "stale_surface_tolerated": tolerated,
                    "phase": "after_post",
                    "kind": prepared.get("kind"),
                },
                extra={
                    "effective": False,
                    "surface_changed": True,
                    "surface_id": after_surface_id,
                    "stale_surface_tolerated": tolerated,
                },
                ticket=ticket,
            )
        return {
            "kind": prepared.get("kind"),
            "ok": True,
            "mapping": reply.get("mapping") or "frame_rel",
            "x": reply.get("x"),
            "y": reply.get("y"),
            "surface_id": after_surface_id,
            "surface_rev": reply.get("surface_rev"),
            "surface_changed": False,
            "committed": bool(
                reply.get("committed") is True or reply.get("solved") is True
            ),
        }

    def _release_pointer(
        self,
        ticket: Ticket,
        client: MirrorClient,
        point: tuple[float, float] | None,
    ) -> bool:
        """Best-effort mouse-up after an aborted drag; never raises.

        A failed drag must not leave the browser mouse button pressed.  This
        event is only a safety release: it is sent against the *current*
        surface, it is not counted as action success and it does not change
        the action verdict.
        """
        surface = ticket.surface
        if surface is None or point is None:
            return False
        box = surface.get("frame_box")
        if not isinstance(box, dict):
            return False
        width = _float(box.get("w")) or 0.0
        height = _float(box.get("h")) or 0.0
        if width <= 0.0 or height <= 0.0:
            return False
        x = round(max(0.0, min(width, point[0])), 2)
        y = round(max(0.0, min(height, point[1])), 2)
        event: dict[str, Any] = {
            "kind": "up",
            "surface_id": _surface_id(surface),
            "frame_id": _frame_id(surface),
            "frame_rel_x": x,
            "frame_rel_y": y,
        }
        frame_index = surface.get("frame_index")
        if isinstance(frame_index, int):
            event["frame_index"] = frame_index
        try:
            client.input(event)
            return True
        except Exception:
            return False

    # -- diff ------------------------------------------------------------
    def _tool_captcha_diff(self, args: dict[str, Any]) -> dict[str, Any]:
        frame_a = _str_arg(args, "frame_a", cap=4096)
        frame_b = _str_arg(args, "frame_b", cap=4096)
        threshold = _int_arg(args, "threshold", DIFF_THRESHOLD, 1, 255)
        roi_raw = args.get("roi")
        roi: dict[str, int] | None = None
        if roi_raw is not None:
            if not isinstance(roi_raw, dict):
                raise CaptchaError("bad_argument", "roi must be an object")
            roi = {}
            for key in ("x", "y", "w", "h"):
                value = roi_raw.get(key)
                if isinstance(value, bool) or not isinstance(value, int):
                    raise CaptchaError(
                        "bad_argument", f"roi.{key} must be an integer"
                    )
                roi[key] = value
            if roi["x"] < 0 or roi["y"] < 0 or roi["w"] <= 0 or roi["h"] <= 0:
                raise CaptchaError("bad_argument", "roi must be a positive rectangle")
        left = _read_image(frame_a)
        right = _read_image(frame_b)
        if left.shape != right.shape:
            raise CaptchaError(
                "size_mismatch",
                f"frames differ in size: {left.shape[1]}x{left.shape[0]} vs "
                f"{right.shape[1]}x{right.shape[0]}",
            )
        summary = _diff_summary(
            left, right, threshold=threshold, roi=roi
        )
        hash_a = dhash(left)
        hash_b = dhash(right)
        payload = {
            "ok": True,
            "handle": None,
            **_public_diff(summary),
            "dhash_a": hash_a,
            "dhash_b": hash_b,
            "dhash_distance": _hamming(hash_a, hash_b),
            "size_a": {"w": int(left.shape[1]), "h": int(left.shape[0])},
            "size_b": {"w": int(right.shape[1]), "h": int(right.shape[0])},
        }
        return self._text_result(payload)

    # -- wait ------------------------------------------------------------
    def _tool_captcha_wait(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket = self.store.get(args.get("ticket"))
        until = str(args.get("until") or "")
        if until not in (
            "rev_advance",
            "prompt_change",
            "controls_change",
            "resolved",
        ):
            raise CaptchaError(
                "bad_argument",
                "until must be rev_advance, prompt_change, controls_change "
                "or resolved",
            )
        quiet_ms = _int_arg(args, "quiet_ms", 0, 0, MAX_QUIET_MS)
        timeout_ms = _int_arg(args, "timeout_ms", 5000, 100, MAX_WAIT_MS)
        self._refresh(ticket)
        baseline_rev = ticket.rev
        baseline_prompt = ticket.prompt
        baseline_controls = _controls_signature(ticket.controls)
        baseline_epoch = ticket.frame_epoch
        baseline_surface_id = (
            _surface_id(ticket.surface) if ticket.surface is not None else None
        )
        surface_changed_observed = False
        transitions: list[dict[str, Any]] = []
        matched = until == "resolved" and ticket.committed
        matched_at = _now() if matched else None
        last_key = (
            ticket.rev,
            ticket.prompt,
            baseline_controls,
            ticket.frame_epoch,
        )
        start = _now()
        deadline = start + timeout_ms / 1000.0
        while True:
            if matched and quiet_ms == 0:
                break
            if _now() >= deadline:
                break
            time.sleep(DEFAULT_POLL_MS / 1000.0)
            try:
                self._refresh(ticket)
            except CaptchaError as exc:
                if exc.code == "ticket_expired":
                    raise
                # A transient mirror read failure is not a transition.
                if _now() >= deadline:
                    break
                continue
            current_controls = _controls_signature(ticket.controls)
            current_surface_id = (
                _surface_id(ticket.surface) if ticket.surface is not None else None
            )
            if (
                baseline_surface_id is not None
                and current_surface_id is not None
                and current_surface_id != baseline_surface_id
            ):
                surface_changed_observed = True
            key = (ticket.rev, ticket.prompt, current_controls, ticket.frame_epoch)
            transitioned = key != last_key
            if transitioned:
                last_key = key
                transitions.append(
                    {
                        "t_ms": round((_now() - start) * 1000.0, 1),
                        "surface_rev": ticket.rev,
                        "frame_epoch": ticket.frame_epoch,
                        "surface_id": (
                            current_surface_id
                        ),
                        "prompt": ticket.prompt,
                        "controls_count": len(ticket.controls),
                    }
                )
                del transitions[:-MAX_TRANSITIONS]
            condition = False
            if until == "rev_advance":
                condition = ticket.rev > baseline_rev
            elif until == "prompt_change":
                condition = ticket.prompt != baseline_prompt
            elif until == "controls_change":
                condition = current_controls != baseline_controls
            else:
                condition = ticket.committed
            if condition:
                if not matched:
                    matched = True
                    matched_at = _now()
                elif transitioned:
                    matched_at = _now()
                if quiet_ms and matched_at is not None:
                    if (_now() - matched_at) * 1000.0 >= quiet_ms:
                        break
        quiet_met = bool(
            matched
            and (
                quiet_ms == 0
                or (
                    matched_at is not None
                    and (_now() - matched_at) * 1000.0 >= quiet_ms
                )
            )
        )
        matched = bool(matched and quiet_met)
        timed_out = not matched
        final_surface_id = (
            _surface_id(ticket.surface) if ticket.surface is not None else None
        )
        surface_changed = bool(
            surface_changed_observed
            or (
                baseline_surface_id is not None
                and final_surface_id is not None
                and final_surface_id != baseline_surface_id
            )
        )
        return self._text_result(
            {
                "ok": True,
                "handle": ticket.handle(),
                "until": until,
                "matched": matched,
                "quiet_met": quiet_met,
                "committed": ticket.committed,
                "timed_out": timed_out,
                "waited_ms": round((_now() - start) * 1000.0, 1),
                "transitions": transitions,
                "prompt": ticket.prompt,
                "controls_count": len(ticket.controls),
                "surface_id": final_surface_id,
                "surface_changed": surface_changed,
                "proof_ready": self._proof_ready(ticket),
                "proof": self._public_proof(ticket),
                "frame_epoch": ticket.frame_epoch,
                "baseline": {
                    "surface_rev": baseline_rev,
                    "frame_epoch": baseline_epoch,
                    "prompt": baseline_prompt,
                    "controls_count": len(baseline_controls),
                    "surface_id": baseline_surface_id,
                },
            }
        )

    # -- release ---------------------------------------------------------
    def _tool_captcha_release(self, args: dict[str, Any]) -> dict[str, Any]:
        ticket_id = args.get("ticket")
        if not isinstance(ticket_id, str) or not ticket_id.strip():
            raise CaptchaError("bad_argument", "ticket_id is required")
        ticket_id = ticket_id.strip()
        purge = _bool_arg(args, "purge", False)
        ticket = self.store.remove(ticket_id)
        if ticket is None:
            raise CaptchaError("ticket_unknown", "ticket is unknown or released")
        frames_total = len(ticket.frames)
        if purge:
            path, removed = _remove_scratch(ticket_id)
            retained_until_ms = 0
        else:
            # A normal release keeps the evidence for a human/agent review;
            # the TTL reaper removes it (at most the original lease, never
            # sooner than MIN_RETAIN_MS).
            deadline = self.store.retain(ticket)
            path = ticket.scratch_dir
            removed = False
            retained_until_ms = max(
                0, int((deadline - _now()) * 1000.0)
            )
        handle = ticket.handle()
        handle["lease_rem_ms"] = 0
        return self._text_result(
            {
                "ok": True,
                "released": True,
                "handle": handle,
                "frames_total": frames_total,
                "frames_removed": frames_total if removed else 0,
                "frames_retained": 0 if removed else frames_total,
                "scratch_dir": path,
                "scratch_removed": removed,
                "retained_until_ms": retained_until_ms,
                "browser_closed": False,
                "mirror_stopped": False,
                "committed": ticket.committed,
            }
        )

# ---------------------------------------------------------------------------
# stdio framing
# ---------------------------------------------------------------------------


def _read_message(stream: Any) -> tuple[bytes, bool] | None:
    first = stream.readline()
    if not first:
        return None
    while first.strip() == b"":
        first = stream.readline()
        if not first:
            return None
    if first.lower().startswith(b"content-length:"):
        headers: dict[str, str] = {}
        line = first
        while True:
            if b":" not in line:
                raise ValueError("malformed Content-Length header")
            name, value = line.split(b":", 1)
            headers[name.strip().lower().decode("ascii", "replace")] = (
                value.strip().decode("ascii", "replace")
            )
            line = stream.readline()
            if line in (b"\r\n", b"\n", b""):
                break
        try:
            length = int(headers.get("content-length", ""))
        except ValueError:
            raise ValueError("invalid Content-Length") from None
        if length < 0 or length > 1_000_000:
            raise ValueError("Content-Length is out of range")
        body = bytearray()
        while len(body) < length:
            chunk = stream.read(length - len(body))
            if not chunk:
                raise ValueError("truncated Content-Length body")
            body.extend(chunk)
        return bytes(body), True
    return first, False


def main() -> None:
    server = CaptchaMcp()
    framed = False
    try:
        while True:
            try:
                message = _read_message(sys.stdin.buffer)
            except (ValueError, OSError) as exc:
                print(f"captcha-mcp: {_clean(exc)}", file=sys.stderr, flush=True)
                break
            if message is None:
                break
            raw, framed = message
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                server._fail(None, -32700, "parse error", framed=framed)
                continue
            if not isinstance(payload, dict):
                server._fail(None, -32600, "invalid request", framed=framed)
                continue
            try:
                server.handle(payload, framed=framed)
            except Exception as exc:  # noqa: BLE001
                request_id = payload.get("id") if isinstance(payload, dict) else None
                if request_id is not None or (
                    isinstance(payload, dict) and "id" in payload
                ):
                    server._fail(
                        request_id, -32603, "internal error", framed=framed
                    )
                print(
                    "captcha-mcp: internal error " + _clean(type(exc).__name__),
                    file=sys.stderr,
                    flush=True,
                )
    except KeyboardInterrupt:
        pass
    finally:
        server.store.close()
        try:
            sys.stdout.flush()
        except Exception:
            pass


if __name__ == "__main__":
    main()
