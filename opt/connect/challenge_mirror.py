"""Live DOM mirror for challenge frames (phase 1).

A challenge widget (hCaptcha, Turnstile, reCAPTCHA, Arkose/FunCaptcha,
GeeTest, DataDome) typically lives in a cross-origin iframe.  A person in
front of the real browser can see it, but a remote/MCP caller only gets text
or a screenshot of the whole page.  This module turns the *challenge frame*
into a small, sanitised DOM snapshot, renders that snapshot in a local
loopback client, and maps clicks/keys back to the real frame through
trusted browser input (``page.mouse`` / ``page.keyboard``).

Phase 1 scope:

* frame discovery by challenge vendor host (no site rules),
* a bounded DOM tree with stable path ``node_id`` values and safe attributes,
* open shadow roots, opaque markers for canvas and closed-shadow hosts,
* an optional compositor texture for opaque nodes (canvas/video/closed-shadow):
  a bounded ``page.screenshot(clip=...)`` of exactly that node, never a
  full-page screenshot and never ``toDataURL``,
* a loopback-only HTML client and a strict input event mapper,
* no canvas readback, no asset download, no cookie/storage export, no
  automatic solving, no lease/popup/resume session.

The serializer runs inside the frame via ``frame.evaluate``.  It never calls
``toDataURL``, never fetches an asset and never returns a form value.  Python
sanitises the reply a second time: unknown attributes, tags, style keys and
non-finite geometry are dropped, URLs are redacted, and long token-like runs
are redacted by :mod:`redaction`.  Page text remains untrusted; the MCP layer
fences the result.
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
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterable, NamedTuple
from urllib.parse import parse_qs, urlsplit

try:  # Script-Run: opt/connect liegt auf sys.path
    from logsafe import strip_control_sequences
    from redaction import redact_text, redact_url
except ImportError:  # importlib-Tests
    import sys as _sys
    from pathlib import Path as _Path

    _sys.path.insert(0, str(_Path(__file__).resolve().parent))
    from logsafe import strip_control_sequences
    from redaction import redact_text, redact_url

__all__ = [
    "CHALLENGE_HOSTS",
    "FrameResolutionError",
    "FrameGeometryResolver",
    "INPUT_KINDS",
    "MAX_DEPTH",
    "MAX_FRAME_DEPTH",
    "MIN_FRAME_EDGE",
    "MAX_NODES",
    "MAX_TEXTURE_AREA",
    "SERIALIZER_JS",
    "MirrorApp",
    "MirrorServer",
    "Response",
    "TEXTURE_ERRORS",
    "attach_frame_bind",
    "attach_textures",
    "apply_input",
    "apply_input_from_page",
    "capture_surface",
    "capture_texture",
    "discover_frames",
    "find_node",
    "first_interactive_node",
    "frame_matches_surface",
    "input_readiness",
    "inspect_target",
    "inspect_target_from_page",
    "is_challenge_url",
    "map_frame_point",
    "map_point",
    "normalize_texture_fps",
    "render_mirror_html",
    "resolve_frame",
    "resolve_geometry",
    "sanitize_surface",
    "surface_stats",
    "texture_clip",
    "texture_config",
    "token_present",
]

SURFACE_SCHEMA = "challenge-surface/1"

#: Challenge vendor hosts, matched as exact host or parent-domain suffix.  The
#: list is vendor-based, never site-based; a challenge host outside this list
#: is a visible gap, not silently treated as a normal frame.
CHALLENGE_HOSTS: tuple[str, ...] = (
    "hcaptcha.com",
    "challenges.cloudflare.com",
    "recaptcha.net",
    "google.com",  # only with a /recaptcha path, checked separately
    "arkoselabs.com",
    "funcaptcha.com",
    "geetest.com",
    "captcha-delivery.com",
    "datadome.co",
    "datadome.com",
)

#: ``google.com`` is the origin of many things; only this path prefix is a
#: reCAPTCHA frame.  The path is checked, never the query string: a tracker
#: parameter such as ``?datadome=`` is not a challenge frame.
GOOGLE_RECAPTCHA_PREFIX = "/recaptcha"

INPUT_KINDS: tuple[str, ...] = ("click", "move", "down", "up", "key", "text")
#: Kinds that can carry the mirror client's frame-relative point.  Only these
#: may be re-authorized across a stale surface for the human lease.
HUMAN_POINTER_KINDS = frozenset({"click", "move", "down", "up"})

#: Nodes per surface.  The client is a human-sized overlay, not a crawler.
MAX_NODES = 400
#: Hard node bound.  Interactive controls (Skip/Weiter/…) and opaque pixel
#: targets survive the soft ``MAX_NODES`` budget up to this bound, so decoy
#: or hidden markup that was serialised first can never prune a control.
HARD_NODE_LIMIT = 800
MAX_DEPTH = 40
MAX_TEXT = 200
MAX_ATTR = 200
MAX_STYLE = 80
MAX_URL = 300
MAX_KEY = 40
MAX_TEXT_INPUT = 2000

#: Compositor textures.  Opaque content (canvas, video, closed-shadow hosts)
#: cannot be serialised as DOM.  A bounded screenshot of exactly that node's
#: box is the only faithful representation, so the mirror captures one per
#: visible opaque node.  Every limit is deliberately small and env-overridable:
#: a challenge widget is a few hundred pixels, not a page.
TEXTURE_DATA_PREFIX = "data:image/png;base64,"
TEXTURE_FPS_ENV = "CAMOUFOX_MIRROR_TEXTURE_FPS"
TEXTURE_MAX_NODES_ENV = "CAMOUFOX_MIRROR_TEXTURE_MAX_NODES"
TEXTURE_MAX_AREA_ENV = "CAMOUFOX_MIRROR_TEXTURE_MAX_AREA"
TEXTURE_TIMEOUT_ENV = "CAMOUFOX_MIRROR_TEXTURE_TIMEOUT_MS"

DEFAULT_TEXTURE_FPS = 4.0
DEFAULT_TEXTURE_MAX_NODES = 4
#: 2 megapixels.  A 1080p full-screen canvas is above this on purpose: the
#: mirror captures a challenge widget, not the page behind it.
MAX_TEXTURE_AREA = 2_000_000
MAX_TEXTURE_NODES = 8
MAX_TEXTURE_FPS = 10.0
MIN_TEXTURE_FPS = 0.1
DEFAULT_TEXTURE_TIMEOUT_MS = 2500
MAX_TEXTURE_TIMEOUT_MS = 10_000
#: Longest accepted data URI.  A PNG of 2 MP is usually far below this; the
#: cap keeps a hand-built/hostile surface from inflating the HTML reply.
MAX_TEXTURE_DATA_URL = 8_000_000
MAX_TEXTURE_EDGE = 8192
#: A texture refresh reuses the last surface geometry, so it must at least
#: prove that the frame is still a real, visible challenge frame.  A live
#: ``:root`` box smaller than this is a navigation/teardown, not the widget.
TEXTURE_MIN_FRAME_EDGE = 32.0
#: A live frame box may differ from the captured one by sub-pixel layout
#: noise; anything above this is a scroll/move/resize and makes the cached
#: clip unsafe (the screenshot would capture neighbouring pixels).
TEXTURE_BOX_TOLERANCE = 2.0

#: A per-node texture failure never fails the surface.  The node keeps its
#: placeholder and this code, so the client can show why it is not textured.
TEXTURE_ERRORS = frozenset(
    {
        "texture_unavailable",
        "texture_offscreen",
        "texture_too_large",
        "texture_limit",
        "texture_timeout",
        "texture_invalid",
        "screenshot_failed",
        "node_not_found",
        "node_not_visible",
        "texture_surface_stale",
    }
)

#: A challenge frame nested deeper than this is not a mirror target.  The
#: depth is counted over ``parent_frame`` up to the main frame; the cap comes
#: from the architecture decision, not from a per-site rule.
MAX_FRAME_DEPTH = 5

#: Smallest visible edge of the clipped frame box.  A 0x0 frame and a
#: 16x16-ish RPC/beacon sibling are not human-clickable challenge widgets.
MIN_FRAME_EDGE = 16.0

#: Geometry must agree in two samples separated by a quiet window.  A modal
#: that is still animating therefore never becomes a click target.
GEOMETRY_SAMPLES = 2
GEOMETRY_QUIET_MS = 80
GEOMETRY_STABLE_DELTA = 1.0

#: Tags whose subtree is never serialised.  ``script`` is code, the others
#: are metadata/inert templates; none is visible challenge UI.
DROP_TAGS = frozenset(
    {"script", "style", "link", "meta", "template", "noscript", "base", "title"}
)

#: Embedded surfaces whose pixels/content cannot be represented as DOM.
#: ``canvas`` is explicit; ``video``/``audio``/``object``/``embed`` and a
#: nested iframe are the same class of opaque content.
OPAQUE_TAGS = frozenset(
    {"canvas", "video", "audio", "object", "embed", "iframe", "frame"}
)
OPAQUE_VALUES = frozenset(
    {"canvas", "embedded", "shadow", "closed-shadow"}
)

#: Attribute allow list.  There is no ``value``, no ``srcdoc``, no ``style``
#: and no ``data-*``: a page cannot smuggle a secret into the surface under a
#: familiar attribute name.  Every ``on*`` name is dropped even if a later
#: edit adds it here.
ATTR_ALLOW = frozenset(
    {
        "id",
        "name",
        "type",
        "role",
        "aria-label",
        "aria-labelledby",
        "aria-describedby",
        "aria-checked",
        "aria-disabled",
        "aria-expanded",
        "aria-pressed",
        "aria-selected",
        "aria-required",
        "aria-haspopup",
        "aria-valuenow",
        "aria-valuemin",
        "aria-valuemax",
        "placeholder",
        "title",
        "alt",
        "for",
        "href",
        "src",
        "rel",
        "width",
        "height",
        "autocomplete",
        "inputmode",
        "maxlength",
        "minlength",
        "pattern",
        "lang",
        "dir",
        "colspan",
        "rowspan",
        "scope",
        "datetime",
        "cite",
    }
)

#: Computed-style keys the mirror needs for a recognisable widget.  This is a
#: deliberately small allow list, not a ``getComputedStyle`` dump.
STYLE_ALLOW = frozenset(
    {
        "display",
        "visibility",
        "opacity",
        "color",
        "backgroundColor",
        "borderColor",
        "borderWidth",
        "borderStyle",
        "borderRadius",
        "fontSize",
        "fontWeight",
        "fontFamily",
        "textAlign",
        "textDecorationLine",
        "boxShadow",
    }
)

_STYLE_BAD = ("url(", "expression", "javascript:", "@import", "behavior:")

_DISPLAY_VALUES = frozenset(
    {
        "none",
        "block",
        "inline",
        "inline-block",
        "flex",
        "inline-flex",
        "grid",
        "inline-grid",
        "table",
        "table-row",
        "table-cell",
        "contents",
        "list-item",
    }
)
_VISIBILITY_VALUES = frozenset({"visible", "hidden", "collapse"})

#: Path ids: root ``0``, light children ``0.1``, open-shadow children ``0.s0``.
NODE_ID_RE = re.compile(r"\A[0-9]{1,6}(?:\.(?:[0-9]{1,6}|s[0-9]{1,6})){0,24}\Z")
FRAME_ID_RE = re.compile(r"\Aframe-([0-9]{1,3})\Z")
TAG_RE = re.compile(r"\A[a-z][a-z0-9-]{0,31}\Z")
KEY_RE = re.compile(r"\A[A-Za-z0-9+_.\- ]{1,40}\Z")

#: Loopback only.  The mirror is a privileged view of a live challenge frame;
#: it must never be reachable from a LAN or a public interface.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
BIND_HOSTS = frozenset({"127.0.0.1"})

_ZERO_RECT = {"x": 0.0, "y": 0.0, "w": 0.0, "h": 0.0}


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


def is_challenge_url(url: object) -> bool:
    """Return True for a known challenge vendor host.

    Matching is exact-host / parent-domain suffix only.  The query string is
    never a marker.  ``google.com`` is special because it hosts many products:
    only the ``/recaptcha`` path prefix is accepted.  A tracker parameter such
    as ``?datadome=`` or an arbitrary ``/recaptcha`` path on another host must
    not turn that frame into a serialiser/click target.
    """
    if not isinstance(url, str) or not url:
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    if host:
        for suffix in CHALLENGE_HOSTS:
            if host == suffix or host.endswith("." + suffix):
                if suffix == "google.com":
                    path = (parts.path or "").lower()
                    return (
                        path == GOOGLE_RECAPTCHA_PREFIX
                        or path.startswith(GOOGLE_RECAPTCHA_PREFIX + "/")
                    )
                return True
    return False


def _viewport(page: object) -> dict[str, float]:
    size = getattr(page, "viewport_size", None)
    width = height = 0
    if isinstance(size, dict):
        width = _number(size.get("width"))
        height = _number(size.get("height"))
    elif size is not None:
        width = _number(getattr(size, "width", 0))
        height = _number(getattr(size, "height", 0))
    if width <= 0 or height <= 0:
        try:
            raw = page.evaluate(  # type: ignore[attr-defined]
                "() => ({w: window.innerWidth, h: window.innerHeight})"
            )
        except Exception:
            raw = None
        if isinstance(raw, dict):
            width = _number(raw.get("w"))
            height = _number(raw.get("h"))
    return {"w": _round(width), "h": _round(height)}


#: Computed style of a frame's *owner element*.  ``getComputedStyle`` is
#: called with the element's own window: a JS handle obtained through
#: ``window.frameElement`` lives in the parent document, not in the frame that
#: produced the handle.
FRAME_STATE_JS = r"""(el) => {
  "use strict";
  let cs = null;
  try {
    let win = null;
    try { win = el.ownerDocument && el.ownerDocument.defaultView; } catch (e) {}
    cs = (win || window).getComputedStyle(el);
  } catch (e) { cs = null; }
  return {
    display: cs ? String(cs.display || '') : '',
    visibility: cs ? String(cs.visibility || '') : '',
    opacity: cs ? Number(cs.opacity) : 1
  };
}"""

#: Local box of the frame document's root element.  The ratio between its size
#: and the browser-projected ``:root`` box is the accumulated CSS scale at the
#: parent level; its local x/y is the offset between the root border box and
#: the frame's *viewport* origin (HTML margin/scroll), which
#: ``elementFromPoint`` and ``getBoundingClientRect`` use.
FRAME_LOCAL_BOX_JS = r"""() => {
  "use strict";
  try {
    const r = document.documentElement.getBoundingClientRect();
    return {
      x: Number(r.x) || 0,
      y: Number(r.y) || 0,
      w: Number(r.width) || 0,
      h: Number(r.height) || 0
    };
  } catch (e) {
    return null;
  }
}"""

_VISIBLE_STATE: dict[str, Any] = {
    "display": "block",
    "visibility": "visible",
    "opacity": 1.0,
}


def _frame_state(handle: object) -> dict[str, Any] | None:
    """Computed style of a frame's owner element, or ``None`` if unknown."""
    try:
        raw = handle.evaluate(FRAME_STATE_JS)  # type: ignore[attr-defined]
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    display = raw.get("display")
    visibility = raw.get("visibility")
    opacity = raw.get("opacity")
    if not isinstance(display, str) or not isinstance(visibility, str):
        return None
    if isinstance(opacity, bool) or not isinstance(opacity, (int, float)):
        return None
    if not math.isfinite(float(opacity)):
        return None
    return {
        "display": display,
        "visibility": visibility,
        "opacity": _clamp(float(opacity), 0.0, 1.0),
    }


def _state_visible(state: dict[str, Any] | None) -> bool:
    """Only an explicitly visible CSS state may become a click target.

    A missing/failed ``getComputedStyle`` result is not evidence that a frame
    is visible; an overlay can hide it with ``visibility:hidden`` or
    ``opacity:0`` while the box stays positive.
    """
    if not isinstance(state, dict):
        return False
    display = state.get("display")
    visibility = state.get("visibility")
    opacity = state.get("opacity")
    if not isinstance(display, str) or not display or display == "none":
        return False
    if visibility != "visible":
        return False
    if isinstance(opacity, bool) or not isinstance(opacity, (int, float)):
        return False
    return math.isfinite(float(opacity)) and float(opacity) > 0.01


def _normalize_box(raw: object) -> dict[str, float] | None:
    """Playwright box (``width``/``height``) to the module's ``w``/``h``."""
    if not isinstance(raw, dict):
        return None
    x = _number(raw.get("x"), float("nan"))
    y = _number(raw.get("y"), float("nan"))
    w = _number(raw.get("width", raw.get("w")), float("nan"))
    h = _number(raw.get("height", raw.get("h")), float("nan"))
    if not all(math.isfinite(value) for value in (x, y, w, h)):
        return None
    return {
        "x": _round(x),
        "y": _round(y),
        "w": _round(max(0.0, w)),
        "h": _round(max(0.0, h)),
    }


def _intersect_boxes(
    first: dict[str, float] | None, second: dict[str, float] | None
) -> dict[str, float] | None:
    """Clip two boxes; ``None`` when they do not overlap."""
    if first is None or second is None:
        return None
    left = max(first["x"], second["x"])
    top = max(first["y"], second["y"])
    right = min(first["x"] + first["w"], second["x"] + second["w"])
    bottom = min(first["y"] + first["h"], second["y"] + second["h"])
    if right <= left or bottom <= top:
        return None
    return {
        "x": _round(left),
        "y": _round(top),
        "w": _round(right - left),
        "h": _round(bottom - top),
    }


def _intersection_area(box: dict[str, float], viewport: dict[str, float]) -> float:
    clipped = _intersect_boxes(
        box, {"x": 0.0, "y": 0.0, "w": viewport["w"], "h": viewport["h"]}
    )
    if clipped is None:
        return 0.0
    return clipped["w"] * clipped["h"]


def _same_box(
    first: dict[str, float] | None,
    second: dict[str, float] | None,
    delta: float = GEOMETRY_STABLE_DELTA,
) -> bool:
    if first is None or second is None:
        return False
    return all(
        abs(first[key] - second[key]) <= delta for key in ("x", "y", "w", "h")
    )


def _same_scale(
    first: dict[str, float] | None,
    second: dict[str, float] | None,
    delta: float = 0.01,
) -> bool:
    if first is None or second is None:
        return False
    return all(
        abs(first[key] - second[key]) <= delta for key in ("x", "y")
    )


class FrameResolutionError(ValueError):
    """A frame is missing, hidden, too deep, or not a challenge vendor frame."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _owner_element(frame: object) -> object | None:
    """Best-effort owner ``<iframe>`` handle for *frame*.

    ``frame.frame_element()`` is the direct path.  For an iframe inside a
    *closed* shadow root the owner is still reachable from inside a
    same-origin frame through ``window.frameElement``; that is page-platform
    API, not an extension or ``openOrClosedShadowRoot``.  A cross-origin
    parent yields ``None`` and the caller fails closed where it needs the
    element.
    """
    try:
        handle = frame.frame_element()  # type: ignore[attr-defined]
    except Exception:
        handle = None
    if handle is not None:
        return handle
    evaluate_handle = getattr(frame, "evaluate_handle", None)
    if not callable(evaluate_handle):
        return None
    try:
        handle = evaluate_handle(
            "() => { try { return window.frameElement || null; }"
            " catch (e) { return null; } }"
        )
    except Exception:
        return None
    if handle is None:
        return None
    as_element = getattr(handle, "as_element", None)
    if callable(as_element):
        try:
            return as_element()
        except Exception:
            return None
    return handle


def _owner_state(frame: object) -> dict[str, Any] | None:
    """Computed style of the frame's owner element, or ``None`` if unknown."""
    handle = _owner_element(frame)
    if handle is None:
        return None
    return _frame_state(handle)


def _project_box(frame: object) -> tuple[dict[str, float] | None, str]:
    """The browser-projected frame box in **top-level** coordinates.

    Firefox/Juggler already adds every ancestor offset and CSS transform to
    the result, so callers must only intersect these boxes, never add an
    ancestor box (that would be the double-offset bug).  ``:root`` is the
    primary source; the owner element is the fallback for older responses.
    """
    locator = getattr(frame, "locator", None)
    if callable(locator):
        try:
            box = _normalize_box(locator(":root").bounding_box())
        except Exception:
            box = None
        if box is not None:
            return box, ":root"
    handle = _owner_element(frame)
    if handle is not None:
        try:
            box = _normalize_box(handle.bounding_box())  # type: ignore[attr-defined]
        except Exception:
            box = None
        if box is not None:
            return box, "frame_element"
    return None, ""


def _element_box(frame: object) -> dict[str, float] | None:
    """Projected owner-element (border) box, or ``None``.

    Intersecting it with the frame's ``:root`` box clips content that overflows
    the iframe viewport; the root box alone is content-sized and can extend
    beyond the visible viewport of a scrolling document.
    """
    handle = _owner_element(frame)
    if handle is None:
        return None
    try:
        return _normalize_box(handle.bounding_box())  # type: ignore[attr-defined]
    except Exception:
        return None


def _owner_chain(
    frame: object, main: object | None, max_depth: int = MAX_FRAME_DEPTH
) -> tuple[list[object] | None, str]:
    """Frames from *frame* up to (excluding) main, plus a failure code.

    The chain is used for clipping only.  It must reach the main frame:
    accepting a detached/unknown parent link would silently drop an ancestor
    box from the clipping intersection.  Returns ``(None, code)`` for a chain
    that is too deep or does not reach the main frame.
    """
    chain: list[object] = []
    seen: set[int] = set()
    node = frame
    while node is not None and node is not main:
        if id(node) in seen or len(chain) >= max_depth:
            return None, "frame_too_deep"
        seen.add(id(node))
        chain.append(node)
        node = getattr(node, "parent_frame", None)
    if node is not main:
        return None, "frame_geometry_unavailable"
    return chain, ""


def _chain_ids(chain: list[object], frames: list[object]) -> list[str]:
    index_by_object = {id(item): index for index, item in enumerate(frames)}
    return [
        f"frame-{index_by_object[id(item)]}"
        for item in chain
        if id(item) in index_by_object
    ]


def _quiet_wait(page: object, milliseconds: int) -> None:
    """Wait one quiet window if the page object exposes a timer."""
    waiter = getattr(page, "wait_for_timeout", None)
    if callable(waiter):
        try:
            waiter(int(milliseconds))
        except Exception:
            pass


class FrameGeometryResolver:
    """Resolve a challenge frame's clickable box in top-level coordinates.

    One *sample* projects the frame's ``:root`` box (fallback: owner element),
    intersects it with every ancestor box and the viewport, and filters CSS
    visibility.  ``resolve`` takes two samples across a quiet window and only
    reports ``ok`` when the frame box and the root box agree within one pixel.
    A caller must treat every other result as fail closed: no blind click.
    """

    def __init__(
        self,
        page: object,
        *,
        viewport: dict[str, float] | None = None,
        samples: int = GEOMETRY_SAMPLES,
        quiet_ms: int = GEOMETRY_QUIET_MS,
        delta: float = GEOMETRY_STABLE_DELTA,
        max_depth: int = MAX_FRAME_DEPTH,
        min_edge: float = MIN_FRAME_EDGE,
    ) -> None:
        self.page = page
        self.viewport = viewport if viewport is not None else _viewport(page)
        self.samples = max(2, min(4, int(samples)))
        self.quiet_ms = max(0, int(quiet_ms))
        self.delta = max(0.0, float(delta))
        self.max_depth = max(1, int(max_depth))
        self.min_edge = max(1.0, float(min_edge))
        try:
            self.frames = list(page.frames)  # type: ignore[attr-defined]
        except Exception:
            self.frames = []
        try:
            self.main = getattr(page, "main_frame", None)
        except Exception:
            self.main = None

    def _sample(
        self, frame: object, index: int, viewport: dict[str, float]
    ) -> dict[str, Any]:
        base: dict[str, Any] = {
            "frame_id": f"frame-{index}",
            "frame_index": index,
            "viewport": viewport,
            "offset": {"x": 0.0, "y": 0.0},
            "box": None,
            "root_box": None,
            "scale": {"x": 1.0, "y": 1.0},
            "local_origin": {"x": 0.0, "y": 0.0},
            "source": "",
            "owner_chain": [],
            "depth": 0,
            "state": None,
            "stable": False,
            "stable_samples": 0,
        }
        is_main = (self.main is not None and frame is self.main) or index == 0
        if is_main:
            box = _normalize_box(
                {"x": 0, "y": 0, "width": viewport["w"],
                 "height": viewport["h"]}
            )
            if box is None or box["w"] <= 0 or box["h"] <= 0:
                return {
                    **base,
                    "error_code": "frame_geometry_unavailable",
                    "error": "main frame has no viewport box",
                }
            return {
                **base,
                "ok": True,
                "box": box,
                "root_box": dict(box),
                "scale": {"x": 1.0, "y": 1.0},
                "local_origin": {"x": 0.0, "y": 0.0},
                "source": "main",
                "state": dict(_VISIBLE_STATE),
            }

        chain, chain_error = _owner_chain(frame, self.main, self.max_depth)
        if chain is None:
            return {
                **base,
                "error_code": chain_error or "frame_geometry_unavailable",
                "error": (
                    f"frame nesting exceeds {self.max_depth} levels"
                    if chain_error == "frame_too_deep"
                    else "frame owner chain does not reach the main frame; "
                    "the visible area cannot be clipped"
                ),
            }
        depth = len(chain)
        owner_chain = _chain_ids(chain, self.frames)
        state = _owner_state(frame)
        if not _state_visible(state):
            return {
                **base,
                "depth": depth,
                "owner_chain": owner_chain,
                "state": state,
                "error_code": "frame_not_visible",
                "error": "challenge frame is hidden by CSS",
            }
        root_box, source = _project_box(frame)
        if root_box is None:
            return {
                **base,
                "depth": depth,
                "owner_chain": owner_chain,
                "error_code": "frame_geometry_unavailable",
                "error": (
                    "frame exposes neither a :root box nor a frame-element box"
                ),
            }
        if root_box["w"] <= 0.0 or root_box["h"] <= 0.0:
            return {
                **base,
                "ok": False,
                "root_box": root_box,
                "source": source,
                "depth": depth,
                "owner_chain": owner_chain,
                "error_code": "frame_not_visible",
                "error": (
                    f"challenge frame has a {root_box['w']:g}x"
                    f"{root_box['h']:g} box"
                ),
            }
        metrics = _local_metrics(frame)
        scale = _scale_from_metrics(root_box, metrics)
        if metrics is None or scale is None:
            return {
                **base,
                "root_box": root_box,
                "source": source,
                "depth": depth,
                "owner_chain": owner_chain,
                "state": state,
                "error_code": "frame_geometry_unavailable",
                "error": (
                    "frame local box/scale is unavailable, so node points "
                    "cannot be projected without guessing"
                ),
            }
        base["scale"] = scale
        base["local_origin"] = {
            "x": _round(metrics["x"], 4),
            "y": _round(metrics["y"], 4),
        }

        clip = dict(root_box)
        # The root box is content-sized.  Intersect the frame's own owner
        # element so content that overflows the iframe viewport is clipped.
        own_element_box = _element_box(frame)
        if own_element_box is not None:
            clip = _intersect_boxes(clip, own_element_box)
            if clip is None:
                return {
                    **base,
                    "root_box": root_box,
                    "scale": scale,
                    "source": source,
                    "depth": depth,
                    "owner_chain": owner_chain,
                    "state": state,
                    "error_code": "frame_not_visible",
                    "error": "challenge frame root box misses its element box",
                }
        for ancestor in chain[1:]:
            ancestor_box, _ancestor_source = _project_box(ancestor)
            if ancestor_box is None:
                return {
                    **base,
                    "root_box": root_box,
                    "scale": scale,
                    "source": source,
                    "depth": depth,
                    "owner_chain": owner_chain,
                    "state": state,
                    "error_code": "frame_geometry_unavailable",
                    "error": (
                        "an ancestor frame exposes no box; the visible area "
                        "cannot be clipped"
                    ),
                }
            ancestor_state = _owner_state(ancestor)
            if not _state_visible(ancestor_state):
                return {
                    **base,
                    "root_box": root_box,
                    "scale": scale,
                    "source": source,
                    "depth": depth,
                    "owner_chain": owner_chain,
                    "state": state,
                    "error_code": "frame_not_visible",
                    "error": "an ancestor frame is hidden by CSS",
                }
            ancestor_element_box = _element_box(ancestor)
            if ancestor_element_box is not None:
                ancestor_box = _intersect_boxes(
                    ancestor_box, ancestor_element_box
                )
                if ancestor_box is None:
                    return {
                        **base,
                        "root_box": root_box,
                        "scale": scale,
                        "source": source,
                        "depth": depth,
                        "owner_chain": owner_chain,
                        "state": state,
                        "error_code": "frame_not_visible",
                        "error": (
                            "an ancestor root box misses its element box"
                        ),
                    }
            clip = _intersect_boxes(clip, ancestor_box)
            if clip is None:
                return {
                    **base,
                    "root_box": root_box,
                    "scale": scale,
                    "source": source,
                    "depth": depth,
                    "owner_chain": owner_chain,
                    "state": state,
                    "error_code": "frame_not_visible",
                    "error": "challenge frame is clipped by an ancestor",
                }

        visible = _intersect_boxes(
            clip,
            {"x": 0.0, "y": 0.0, "w": viewport["w"], "h": viewport["h"]},
        )
        if (
            visible is None
            or visible["w"] <= self.min_edge
            or visible["h"] <= self.min_edge
        ):
            size = "0x0" if visible is None else (
                f"{visible['w']:g}x{visible['h']:g}"
            )
            return {
                **base,
                "root_box": root_box,
                "scale": scale,
                "source": source,
                "depth": depth,
                "owner_chain": owner_chain,
                "state": state,
                "error_code": "frame_not_visible",
                "error": (
                    f"visible frame area is {size}, at least "
                    f"{self.min_edge:g}x{self.min_edge:g} is required"
                ),
            }
        return {
            **base,
            "ok": True,
            "box": visible,
            "root_box": root_box,
            "scale": scale,
            "source": source,
            "depth": depth,
            "owner_chain": owner_chain,
            "state": state,
        }

    def sample(
        self, frame: object, index: int, viewport: dict[str, float] | None = None
    ) -> dict[str, Any]:
        """One geometry sample, without the quiet window."""
        return self._sample(frame, index, viewport or self.viewport)

    def resolve(
        self, frame: object, index: int, viewport: dict[str, float] | None = None
    ) -> dict[str, Any]:
        """Resolve *frame* with two stable samples or fail closed."""
        view = viewport if viewport is not None else self.viewport
        first = self._sample(frame, index, view)
        if first.get("ok") is not True:
            return {
                **first,
                "stable": False,
                "stable_samples": 1,
            }
        if first.get("source") == "main":
            return {
                **first,
                "stable": True,
                "stable_samples": 1,
            }
        samples = [first]
        last = first
        for _ in range(self.samples - 1):
            _quiet_wait(self.page, self.quiet_ms)
            nxt = self._sample(frame, index, view)
            samples.append(nxt)
            if nxt.get("ok") is not True:
                return {
                    **nxt,
                    "ok": False,
                    "stable": False,
                    "stable_samples": len(samples),
                    "error_code": "frame_geometry_unstable",
                    "error": (
                        "frame geometry became "
                        f"{nxt.get('error_code') or 'unavailable'} during the "
                        "quiet window"
                    ),
                }
            if not all(
                _same_box(first["box"], sample["box"], self.delta)
                and _same_box(first["root_box"], sample["root_box"], self.delta)
                and _same_scale(first["scale"], sample["scale"])
                for sample in samples[1:]
            ):
                return {
                    **nxt,
                    "ok": False,
                    "stable": False,
                    "stable_samples": len(samples),
                    "error_code": "frame_geometry_unstable",
                    "error": (
                        "frame box moved more than "
                        f"{self.delta:g}px between geometry samples"
                    ),
                }
            last = nxt
        return {
            **last,
            "stable": True,
            "stable_samples": len(samples),
        }


def resolve_geometry(
    frame: object,
    index: int,
    page: object,
    viewport: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Convenience wrapper around :class:`FrameGeometryResolver`."""
    return FrameGeometryResolver(page, viewport=viewport).resolve(
        frame, index, viewport=viewport
    )


def discover_frames(
    page: object,
    *,
    frame_url: str | None = None,
    include_hidden: bool = False,
    max_frames: int = 20,
) -> dict[str, Any]:
    """List challenge frames of *page* with redacted URL, box and visibility.

    ``frame_url`` is an optional substring filter (debugging); the default is
    every frame whose URL matches a challenge vendor.  Hidden frames are
    returned only with ``include_hidden=true`` and are never sufficient for a
    click target on their own.
    """
    limit = int(max(1, min(50, max_frames)))
    viewport = _viewport(page)
    try:
        frames = list(page.frames)  # type: ignore[attr-defined]
    except Exception:
        frames = []
    resolver = FrameGeometryResolver(page, viewport=viewport)
    found: list[dict[str, Any]] = []
    for index, frame in enumerate(frames):
        try:
            url = str(frame.url or "")
        except Exception:
            url = ""
        if not is_challenge_url(url):
            continue
        if isinstance(frame_url, str) and frame_url and frame_url not in url:
            continue
        # Every vendor frame is a candidate, nested or not.  A 0x0 or hidden
        # sibling is skipped, never treated as the end of discovery.
        geometry = resolver.resolve(frame, index, viewport)
        box = geometry.get("box")
        visible = bool(geometry.get("ok")) and bool(geometry.get("stable"))
        area = _intersection_area(box, viewport) if box is not None else 0.0
        if not visible and not include_hidden:
            continue
        try:
            name = _clean_text(str(frame.name or ""), 80)
        except Exception:
            name = ""
        row: dict[str, Any] = {
            "frame_id": f"frame-{index}",
            "frame_index": index,
            "url": _safe_url(url),
            "name": name,
            "box": box,
            "root_box": geometry.get("root_box"),
            "scale": geometry.get("scale"),
            "local_origin": geometry.get("local_origin"),
            # Legacy key.  It is always zero now: the projected :root box is
            # the content origin, and an extra offset would be the
            # double-offset bug.
            "content_offset": {"x": 0.0, "y": 0.0},
            "source": geometry.get("source") or "",
            "depth": geometry.get("depth") or 0,
            "owner_chain": geometry.get("owner_chain") or [],
            "stable": bool(geometry.get("stable")),
            "stable_samples": geometry.get("stable_samples") or 0,
            "visible": visible,
            "in_viewport": area > 0.25,
            "area": _round(area),
        }
        if not geometry.get("ok"):
            row["error_code"] = geometry.get("error_code") or (
                "frame_geometry_unavailable"
            )
            row["error"] = geometry.get("error") or "geometry unavailable"
        found.append(row)
        if len(found) >= limit:
            break
    return {
        "ok": True,
        "human_required": True,
        "frames": found,
        "viewport": viewport,
    }


def token_present(page: object, *, max_frames: int = 20) -> bool:
    """Whether a standard challenge token field is non-empty.

    Only a boolean leaves the page: the token value is never returned, logged
    or stored.  Used by the phase-2 lease as one of several *solved* signals;
    on its own a token is not a resume (the popup must be closed and the
    opener re-observed as committed).
    """
    try:
        frames = list(page.frames)  # type: ignore[attr-defined]
    except Exception:
        return False
    candidates: list[object] = []
    try:
        main = getattr(page, "main_frame", None)
    except Exception:
        main = None
    if main is not None:
        candidates.append(main)
    for frame in frames:
        if any(frame is item for item in candidates):
            continue
        try:
            url = str(frame.url or "")  # type: ignore[attr-defined]
        except Exception:
            url = ""
        if is_challenge_url(url):
            candidates.append(frame)
    # Only the main document and vendor challenge frames can legitimately
    # carry the token; an unrelated ad/tracker frame is not scanned.
    for frame in candidates[: max(1, int(max_frames))]:
        try:
            if frame.evaluate(TOKEN_PRESENT_JS) is True:  # type: ignore[attr-defined]
                return True
        except Exception:
            continue
    return False


def resolve_frame(
    page: object,
    frame_id: object = None,
    frame_index: object = None,
) -> tuple[object, int]:
    """Resolve a *visible vendor challenge frame* by id or index.

    This is deliberately stricter than ``page.frames[i]``.  A caller cannot
    use the mirror to serialise or click an arbitrary cross-origin frame by
    passing its index: the resolved ``frame.url`` must match
    :func:`is_challenge_url`, must be nested at most
    :data:`MAX_FRAME_DEPTH` levels deep, and must expose a stable visible box
    of at least :data:`MIN_FRAME_EDGE`.  Raises
    :class:`FrameResolutionError` with ``frame_not_found``,
    ``not_a_challenge_frame``, ``frame_too_deep``, ``frame_not_visible``,
    ``frame_geometry_unstable`` or ``frame_geometry_unavailable``.
    """
    try:
        frames = list(page.frames)  # type: ignore[attr-defined]
    except Exception:
        raise FrameResolutionError("frame_not_found", "page has no frames")
    index: int | None = None
    if frame_index is not None:
        index = _int(frame_index)
        if index is None:
            raise FrameResolutionError("bad_frame_index",
                                       "frame_index must be an integer")
    elif isinstance(frame_id, str):
        match = FRAME_ID_RE.fullmatch(frame_id.strip())
        if match:
            index = int(match.group(1))
        else:
            stripped = frame_id.strip()
            if stripped.isdigit():
                index = int(stripped)
            else:
                raise FrameResolutionError("frame_not_found",
                                           "unknown frame_id")
    if index is None or not (0 <= index < len(frames)):
        raise FrameResolutionError("frame_not_found", "frame index is out of range")
    frame = frames[index]
    _validate_frame(page, frame, index)
    return frame, index


def _validate_frame(
    page: object, frame: object, frame_index: int
) -> dict[str, Any]:
    """Return the stable geometry dict or raise FrameResolutionError."""
    try:
        url = str(frame.url or "")
    except Exception:
        url = ""
    if not is_challenge_url(url):
        raise FrameResolutionError(
            "not_a_challenge_frame",
            "resolved frame is not a known challenge vendor frame",
        )
    geometry = FrameGeometryResolver(page).resolve(frame, frame_index)
    if geometry.get("ok") is not True or geometry.get("stable") is not True:
        raise FrameResolutionError(
            str(geometry.get("error_code") or "frame_geometry_unavailable"),
            str(geometry.get("error") or "challenge frame geometry is unavailable"),
        )
    return geometry


# ---------------------------------------------------------------------------
# Serializer (runs inside the frame)
# ---------------------------------------------------------------------------

SERIALIZER_JS = r"""(spec) => {
  "use strict";
  const maxNodes = Math.max(1, Math.min(800, Number(spec && spec.max_nodes) || 400));
  const maxDepth = Math.max(1, Math.min(64, Number(spec && spec.max_depth) || 40));
  // Interactive controls and opaque pixel targets are never pruned just
  // because hidden/decoy markup consumed the soft budget first.  They survive
  // up to this hard bound; visible structure still follows ``maxNodes``.
  const hardNodes = 800;
  const MAX_TEXT = 200;
  const DROP = {script:1, style:1, link:1, meta:1, template:1, noscript:1, base:1, title:1};
  const OPAQUE = {canvas:1, video:1, audio:1, object:1, embed:1, iframe:1, frame:1};
  const INTERACTIVE = {
    a:1, button:1, input:1, select:1, summary:1, textarea:1, canvas:1, video:1
  };
  const ROLES = {
    button:1, checkbox:1, combobox:1, link:1, menuitem:1, radio:1, slider:1,
    spinbutton:1, switch:1, tab:1, textbox:1
  };
  const ATTRS = [
    "id","name","type","role","aria-label","aria-labelledby","aria-describedby",
    "aria-checked","aria-disabled","aria-expanded","aria-pressed","aria-selected",
    "aria-required","aria-haspopup","aria-valuenow","aria-valuemin","aria-valuemax",
    "placeholder","title","alt","for","href","src","rel","width","height",
    "autocomplete","inputmode","maxlength","minlength","pattern","lang","dir",
    "colspan","rowspan","scope","datetime","cite"
  ];
  const STYLES = [
    "display","visibility","opacity","color","backgroundColor","borderColor",
    "borderWidth","borderStyle","borderRadius","fontSize","fontWeight",
    "fontFamily","textAlign","textDecorationLine","boxShadow"
  ];
  let count = 0;
  let visited = 0;
  let truncated = false;

  function isInteractive(el, tag, role) {
    if (INTERACTIVE[tag] === 1) return true;
    if (role && ROLES[role] === 1) return true;
    try { if (el.isContentEditable === true) return true; } catch (e) {}
    return false;
  }

  function build(el, id, depth) {
    if (!el || el.nodeType !== 1) return null;
    // Bound the traversal itself, not only the kept nodes: a subtree that is
    // entirely hidden must not turn into an unbounded walk.
    if (visited >= hardNodes * 25 || depth > maxDepth) {
      truncated = true;
      return null;
    }
    visited += 1;
    let tag = "";
    try { tag = String(el.tagName || "").toLowerCase(); } catch (e) { tag = ""; }
    if (!tag || DROP[tag]) return null;

    let cs = null;
    try { cs = getComputedStyle(el); } catch (e) { cs = null; }
    const display = cs ? String(cs.display || "") : "";
    const visibility = cs ? String(cs.visibility || "") : "";
    if (display === "none" || visibility === "hidden" ||
        visibility === "collapse") {
      // Not part of the visible DOM tree and never a control the human can
      // use.  Dropping the whole subtree keeps hidden decoys out of the
      // node budget.
      return null;
    }

    let rect = {x: 0, y: 0, w: 0, h: 0};
    try {
      const r = el.getBoundingClientRect();
      rect = {x: r.left, y: r.top, w: r.width, h: r.height};
    } catch (e) {}

    const attrs = {};
    let names = [];
    try { names = el.getAttributeNames ? el.getAttributeNames() : []; } catch (e) {}
    for (const rawName of names) {
      const name = String(rawName).toLowerCase();
      if (ATTRS.indexOf(name) < 0) continue;
      if (name.indexOf("on") === 0) continue;
      let value = null;
      try { value = el.getAttribute(rawName); } catch (e) { value = null; }
      if (value == null) continue;
      value = String(value);
      if (value.length > 300) value = value.slice(0, 300);
      attrs[name] = value;
    }

    const style = {};
    if (cs) {
      try {
        for (const key of STYLES) {
          const value = cs[key];
          if (value && String(value).length <= 80) style[key] = String(value);
        }
      } catch (e) {}
    }
    const interactive = isInteractive(el, tag, attrs["role"] || "");

    const node = {node_id: id, tag: tag, rect: rect, attrs: attrs, style: style};
    let shadow = null;
    try { shadow = el.shadowRoot; } catch (e) { shadow = null; }
    let light = [];
    try { light = Array.from(el.children || []); } catch (e) { light = []; }
    const isCustom = tag.indexOf("-") >= 0;
    const isEmbedded = OPAQUE[tag] === 1;
    // A closed shadow root is not readable from *any* script.  A custom
    // element with no light DOM and no open root is therefore treated as an
    // opaque host instead of pretending we can see through it.
    const isClosedHost = isCustom && !shadow && light.length === 0;
    const opaque = isEmbedded || isClosedHost;
    if (opaque) {
      if (count >= hardNodes) { truncated = true; return null; }
      // An opaque node is a legitimate pointer target (image grid, slider,
      // video) and must not be crowded out by non-control structure.
      if (count >= maxNodes) truncated = true;
      count += 1;
      if (isEmbedded) node.opaque = tag === "canvas" ? "canvas" : "embedded";
      else node.opaque = "shadow";
      return node;
    }

    let text = "";
    if (tag !== "input" && tag !== "textarea" && tag !== "select") {
      try {
        for (const child of Array.from(el.childNodes || [])) {
          if (child.nodeType === 3) text += child.nodeValue || "";
        }
      } catch (e) {}
    }
    text = text.replace(/\s+/g, " ").trim().slice(0, MAX_TEXT);
    if (text) node.text = text;
    if (shadow && shadow.mode === "open") node.shadow = "open";

    const children = [];
    let index = 0;
    for (const child of light) {
      const built = build(child, id + "." + index, depth + 1);
      index += 1;
      if (built) children.push(built);
    }
    if (shadow && shadow.mode === "open") {
      let sindex = 0;
      let shadowChildren = [];
      try { shadowChildren = Array.from(shadow.children || []); } catch (e) {}
      for (const child of shadowChildren) {
        const built = build(child, id + ".s" + sindex, depth + 1);
        sindex += 1;
        if (built) children.push(built);
      }
    }
    // Keep every control and every ancestor of a kept node even after the
    // soft budget is used up; plain hidden/decoy structure is dropped first.
    const priority = interactive || children.length > 0;
    if (count >= maxNodes && !priority) { truncated = true; return null; }
    if (count >= hardNodes) { truncated = true; return null; }
    if (count >= maxNodes) truncated = true;
    count += 1;
    if (children.length) node.children = children;
    return node;
  }

  let root = null;
  try { root = build(document.documentElement, "0", 0); } catch (e) { root = null; }
  if (count >= maxNodes) truncated = true;
  return {
    root: root,
    truncated: truncated,
    viewport: {w: window.innerWidth, h: window.innerHeight},
    title: String(document.title || "").slice(0, 120)
  };
}"""


#: Resolve a node id inside the frame, then check the browser's own hit test
#: and keyboard focus.  ``elementFromPoint`` sees overlays and pointer-events
#: correctly; a click that would land on a parent/overlay is not trusted.
TARGET_PROBE_JS = r"""(spec) => {
  "use strict";
  const path = String((spec && spec.node_id) || "");
  function attr(el, name) {
    try {
      if (el && typeof el.getAttribute === "function") {
        const value = el.getAttribute(name);
        return value == null ? "" : String(value);
      }
    } catch (e) {}
    return "";
  }
  function brief(value, cap) {
    let text = String(value == null ? "" : value);
    text = text.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ");
    text = text.replace(/\s+/g, " ").trim();
    return text.slice(0, cap);
  }
  function className(el) {
    let value = attr(el, "class");
    if (!value) {
      try { value = String(el.className || ""); } catch (e) { value = ""; }
    }
    const first = String(value).split(/\s+/).filter(Boolean)[0] || "";
    return first.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64);
  }
  function roleOf(el, tag) {
    const explicit = brief(attr(el, "role"), 40).toLowerCase();
    if (explicit) return explicit;
    if (tag === "button") return "button";
    if (tag === "a" && attr(el, "href")) return "link";
    if (tag === "input") {
      const type = attr(el, "type").toLowerCase();
      if (type === "checkbox") return "checkbox";
      if (type === "radio") return "radio";
      if (type === "submit" || type === "button") return "button";
      return "textbox";
    }
    if (tag === "textarea") return "textbox";
    if (tag === "select") return "combobox";
    return "";
  }
  function descriptor(el) {
    if (!el) return "";
    const tag = String(el.tagName || "").toLowerCase().slice(0, 32);
    if (!tag) return "";
    const cls = className(el);
    if (cls) return tag + "." + cls;
    const role = roleOf(el, tag);
    if (role) return tag + "[" + role + "]";
    return tag;
  }
  function info(el) {
    const tag = String(el.tagName || "").toLowerCase().slice(0, 32);
    const text = brief(
      el.innerText != null ? el.innerText : el.textContent, 80
    );
    const aria = brief(attr(el, "aria-label"), 80);
    const ariaDisabled = brief(attr(el, "aria-disabled"), 10).toLowerCase();
    const ancestors = [];
    let parent = el.parentNode || el.host || null;
    let guard = 0;
    while (parent && guard < 8) {
      const desc = descriptor(parent);
      if (desc) ancestors.push(desc);
      parent = parent.parentNode || parent.host || null;
      guard += 1;
    }
    return {
      tag: tag,
      id: brief(attr(el, "id") || el.id, 80),
      class: className(el),
      role: roleOf(el, tag),
      aria_label: aria,
      text: text,
      disabled: el.disabled === true || ariaDisabled === "true",
      aria_disabled: ariaDisabled,
      ancestors: ancestors
    };
  }
  function byPath(id) {
    const parts = id.split(".");
    if (!parts.length || parts[0] !== "0") return null;
    let el = document.documentElement;
    for (let i = 1; i < parts.length; i += 1) {
      if (!el) return null;
      const part = String(parts[i]);
      if (part.charAt(0) === "s") {
        if (!el.shadowRoot) return null;
        el = el.shadowRoot.children[Number(part.slice(1))] || null;
      } else {
        el = el.children[Number(part)] || null;
      }
    }
    return el;
  }
  function deepHit(x, y) {
    let el = null;
    try { el = document.elementFromPoint(x, y); } catch (e) { el = null; }
    let guard = 0;
    while (el && el.shadowRoot && guard < 20) {
      guard += 1;
      let inner = null;
      try { inner = el.shadowRoot.elementFromPoint(x, y); } catch (e) { inner = null; }
      if (!inner || inner === el) break;
      el = inner;
    }
    return el;
  }
  function deepActive() {
    let el = document.activeElement;
    let guard = 0;
    while (el && el.shadowRoot && el.shadowRoot.activeElement && guard < 20) {
      guard += 1;
      el = el.shadowRoot.activeElement;
    }
    return el;
  }
  function containsDeep(parent, child) {
    let node = child;
    let guard = 0;
    while (node && guard < 50) {
      if (node === parent) return true;
      node = node.parentNode || node.host || null;
      guard += 1;
    }
    return false;
  }
  const target = byPath(path);
  const hit = target ? deepHit(Number(spec.x), Number(spec.y)) : null;
  const matched = !!(target && hit &&
    (hit === target || containsDeep(target, hit)));
  if (!target) {
    return {found: false, hit: false, hit_found: false, matched: false,
            covered_by: "", target_info: {}, hit_info: {},
            has_focus: false,
            active_is_target: false, active_is_descendant: false,
            active_is_root: false, target_is_root: false,
            target_focusable: false, hit_tag: "", active_tag: ""};
  }
  const targetInfo = info(target);
  const hitInfo = hit ? info(hit) : {};
  const active = deepActive();
  const tag = String(target.tagName || "").toLowerCase();
  const targetFocusable = (tag === "input" || tag === "textarea"
    || tag === "select" || tag === "button" || tag === "a"
    || tag === "summary" || target.isContentEditable === true
    || Number(target.tabIndex) >= 0);
  const hasFocus = (typeof document.hasFocus === "function")
    ? document.hasFocus() === true : false;
  const activeIsRoot = !!active && (
    active === document.documentElement || active === document.body
  );
  const targetIsRoot = target === document.documentElement
    || target === document.body;
  return {
    found: true,
    hit: matched,
    hit_found: !!hit,
    matched: matched,
    covered_by: (hit && !matched) ? descriptor(hit) : "",
    target_info: targetInfo,
    hit_info: hitInfo,
    has_focus: hasFocus,
    active_is_target: !!active && active === target,
    active_is_descendant: !!active && active !== target
      && containsDeep(target, active),
    active_is_root: activeIsRoot,
    target_is_root: targetIsRoot,
    target_focusable: targetFocusable,
    hit_tag: hit ? String(hit.tagName || "").toLowerCase() : "",
    active_tag: active ? String(active.tagName || "").toLowerCase() : ""
  };
}"""


#: Top-level hit test before a trusted mouse event.  ``elementFromPoint`` in
#: the challenge frame cannot see a parent overlay or a ``pointer-events:none``
#: iframe; the parent document's own hit test can.  The hit must be the frame
#: element itself (a descendant in the parent DOM is acceptable; frame content
#: is not visible across the boundary).  A closed shadow host is the deepest
#: element the parent document can report for an iframe inside it, so the
#: flat-tree host chain of the frame element is accepted as well.
PAGE_HIT_JS = r"""(el, point) => {
  const doc = el && el.ownerDocument ? el.ownerDocument : null;
  let hit = null;
  try { hit = doc ? doc.elementFromPoint(Number(point.x), Number(point.y)) : null; }
  catch (e) { hit = null; }
  let guard = 0;
  while (hit && hit.shadowRoot && guard < 20) {
    guard += 1;
    let inner = null;
    try { inner = hit.shadowRoot.elementFromPoint(Number(point.x), Number(point.y)); }
    catch (e) { inner = null; }
    if (!inner || inner === hit) break;
    hit = inner;
  }
  const hosts = [];
  let node = el;
  let guard2 = 0;
  while (node && guard2 < 50) {
    let parent = node.parentNode || null;
    let crossed = false;
    if (!parent && node.getRootNode) {
      try {
        const root = node.getRootNode();
        if (root && root.host) { parent = root.host; crossed = true; }
      } catch (e) { parent = null; }
    }
    if (!parent || parent === node) break;
    if (crossed) hosts.push(parent);
    node = parent;
    guard2 += 1;
  }
  let viaHost = false;
  if (hit && hosts.indexOf(hit) >= 0) {
    // A closed shadow root is opaque to document.elementFromPoint, which
    // reports the host for both "iframe is on top" and "an overlay inside
    // the same shadow covers it".  Ask the frame's own shadow root, then the
    // root of every crossed host, for the topmost element at the point.
    viaHost = true;
    const checks = [];
    try {
      const ownRoot = el.getRootNode ? el.getRootNode() : null;
      if (ownRoot && ownRoot !== doc) checks.push([el, ownRoot]);
    } catch (e) { viaHost = false; }
    for (let i = 0; i < hosts.length; i += 1) {
      const host = hosts[i];
      let root = null;
      try { root = host.getRootNode ? host.getRootNode() : null; }
      catch (e) { root = null; }
      if (root && root !== doc) checks.push([host, root]);
    }
    if (checks.length === 0) viaHost = false;
    for (let i = 0; i < checks.length; i += 1) {
      const expected = checks[i][0];
      const root = checks[i][1];
      if (!root || root.nodeType !== 11 ||
          typeof root.elementFromPoint !== "function") {
        viaHost = false;
        break;
      }
      let deep = null;
      try { deep = root.elementFromPoint(Number(point.x), Number(point.y)); }
      catch (e) { deep = null; }
      if (!deep || !(deep === expected ||
          (expected.contains && expected.contains(deep)))) {
        viaHost = false;
        break;
      }
    }
  }
  return {
    found: !!hit,
    matches: !!(hit && (hit === el || el.contains(hit) || viaHost)),
    via_host: viaHost,
    tag: hit ? String(hit.tagName || "").toLowerCase() : ""
  };
}"""


#: Phase-2 solve evidence.  Challenge vendors write the solved token into a
#: hidden field in the main document or the challenge frame.  The script only
#: answers whether such a field is non-empty; the token value never leaves the
#: page and the Python wrapper receives a boolean, not a string.
TOKEN_PRESENT_JS = r"""() => {
  const names = new Set([
    "h-captcha-response", "hcaptcha-response", "g-recaptcha-response",
    "cf-turnstile-response", "fc-token", "arkose-token",
    "geetest_challenge", "geetest_validate", "geetest_seccode", "datadome"
  ]);
  try {
    const nodes = document.querySelectorAll("textarea, input");
    for (const el of nodes) {
      const name = String(el.name || el.id || "").trim().toLowerCase();
      if (!names.has(name)) continue;
      const value = el.value;
      if (typeof value === "string" && value.length > 0) return true;
    }
  } catch (e) {
    return false;
  }
  return false;
}"""


# ---------------------------------------------------------------------------
# Sanitising
# ---------------------------------------------------------------------------


def _number(value: object, default: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    number = float(value)
    return number if math.isfinite(number) else default


def _round(value: object, digits: int = 2) -> float:
    return round(_number(value), digits)


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _clean_text(value: object, cap: int = MAX_TEXT) -> str:
    text = strip_control_sequences(str(value if value is not None else ""))
    text = " ".join(text.split())
    if len(text) > cap:
        text = text[:cap]
    return redact_text(text)


def _safe_url(value: object) -> str:
    """Redact an asset/frame URL; non-web schemes become an opaque marker."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    lowered = raw.lower()
    if lowered.startswith(("javascript:", "data:", "blob:", "vbscript:")):
        return "<asset>"
    if lowered.startswith(("http://", "https://", "//")):
        return strip_control_sequences(redact_url(raw))[:MAX_URL]
    if raw.startswith(("/", "./", "../")):
        return strip_control_sequences(redact_url(raw))[:MAX_URL]
    return "<asset>"


def _sanitize_rect(raw: object) -> dict[str, float]:
    if not isinstance(raw, dict):
        return dict(_ZERO_RECT)
    values: dict[str, float] = {}
    for key in ("x", "y", "w", "h"):
        number = _number(raw.get(key))
        number = _clamp(number, -100000.0, 100000.0)
        values[key] = round(number, 2)
    values["w"] = max(0.0, values["w"])
    values["h"] = max(0.0, values["h"])
    return values


def _sanitize_attrs(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    attrs: dict[str, str] = {}
    for raw_name, raw_value in raw.items():
        name = str(raw_name or "").strip().lower()
        if name not in ATTR_ALLOW or name.startswith("on"):
            continue
        if isinstance(raw_value, bool) or not isinstance(
            raw_value, (str, int, float)
        ):
            continue
        if name in ("href", "src"):
            value = _safe_url(raw_value)
        else:
            value = _clean_text(raw_value, MAX_ATTR)
        if value:
            attrs[name] = value
    return attrs


def _sanitize_style(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    style: dict[str, str] = {}
    for raw_key, raw_value in raw.items():
        key = str(raw_key or "").strip()
        if key not in STYLE_ALLOW:
            continue
        if not isinstance(raw_value, (str, int, float)) or isinstance(
            raw_value, bool
        ):
            continue
        value = str(raw_value).strip()
        if not value or len(value) > MAX_STYLE:
            continue
        lowered = value.lower()
        if any(bad in lowered for bad in _STYLE_BAD):
            continue
        if key == "display" and lowered not in _DISPLAY_VALUES:
            continue
        if key == "visibility" and lowered not in _VISIBILITY_VALUES:
            continue
        if key == "opacity":
            try:
                opacity = _clamp(float(value), 0.0, 1.0)
            except ValueError:
                continue
            style[key] = f"{opacity:g}"
            continue
        style[key] = value
    return style


def _sanitize_texture(raw: object) -> dict[str, Any] | None:
    """Validate one node texture produced by the compositor capture.

    ``render_mirror_html`` is a public boundary, so a hand-built surface may
    carry any ``texture`` value.  Only a bounded ``data:image/png;base64,``
    URI survives: no remote URL, no SVG, no ``javascript:`` payload and no
    unbounded blob.  The metadata is re-derived, never trusted.
    """
    if not isinstance(raw, dict):
        return None
    data = raw.get("data_url")
    if not isinstance(data, str) or not data.startswith(TEXTURE_DATA_PREFIX):
        return None
    if len(data) > MAX_TEXTURE_DATA_URL:
        return None
    payload = data[len(TEXTURE_DATA_PREFIX):]
    if not payload or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", payload):
        return None
    if len(payload) % 4 != 0:
        return None
    try:
        # Cheap structural check: the bytes must start with the PNG signature.
        head = base64.b64decode(payload[:24] + "=" * (-len(payload[:24]) % 4))
    except (ValueError, TypeError):
        return None
    if not head.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    width = _round(raw.get("w"))
    height = _round(raw.get("h"))
    if width <= 0.0 or height <= 0.0:
        return None
    if width > MAX_TEXTURE_EDGE or height > MAX_TEXTURE_EDGE:
        return None
    if width * height > MAX_TEXTURE_AREA:
        return None
    updated_at = _number(raw.get("updated_at"), 0.0)
    if not math.isfinite(updated_at) or updated_at < 0.0:
        updated_at = 0.0
    offset_raw = (
        raw.get("clip_offset") if isinstance(raw.get("clip_offset"), dict)
        else {}
    )
    size_raw = (
        raw.get("clip_size") if isinstance(raw.get("clip_size"), dict)
        else {}
    )
    offset_x = _number(offset_raw.get("x"), 0.0)
    offset_y = _number(offset_raw.get("y"), 0.0)
    size_w = _number(size_raw.get("w"), width)
    size_h = _number(size_raw.get("h"), height)
    if (
        not all(math.isfinite(value) for value in
                (offset_x, offset_y, size_w, size_h))
        or offset_x < 0.0
        or offset_y < 0.0
        or size_w < 1.0
        or size_h < 1.0
        or offset_x + size_w > 100000.0
        or offset_y + size_h > 100000.0
    ):
        return None
    return {
        "data_url": data,
        "mime": "image/png",
        "source": "compositor",
        "w": width,
        "h": height,
        # Where the clip sits inside the node, in the node's own CSS pixels.
        # The client positions the image there; it never stretches a partial
        # clip over the full node.
        "clip_offset": {
            "x": round(offset_x, 4),
            "y": round(offset_y, 4),
        },
        "clip_size": {
            "w": round(size_w, 4),
            "h": round(size_h, 4),
        },
        "updated_at": round(updated_at, 3),
    }


def _sanitize_texture_error(raw: object) -> str | None:
    if isinstance(raw, str) and raw in TEXTURE_ERRORS:
        return raw
    return None


def _sanitize_frame_bind(raw: object) -> dict[str, Any] | None:
    """Validate the frame geometry a surface's textures were clipped from.

    A texture refresh compares the live frame against this bind; it is
    internal data (never page input), but a hand-built surface may still carry
    any shape, so both boxes are re-validated.  A missing/zero box becomes
    ``None`` and simply skips that half of the comparison.
    """
    if not isinstance(raw, dict):
        return None
    bind: dict[str, Any] = {}
    for key in ("root_box", "element_box"):
        box_raw = raw.get(key)
        box = _sanitize_rect(box_raw) if isinstance(box_raw, dict) else None
        if box is not None and (box["w"] <= 0.0 or box["h"] <= 0.0):
            box = None
        bind[key] = box
    if bind["root_box"] is None and bind["element_box"] is None:
        return None
    return bind


def _budget_keep(budget: dict[str, Any], *, priority: bool) -> bool:
    """Decide whether one sanitised node may stay in the surface.

    The soft ``max_nodes`` budget is spent on document order, so hidden or
    decorative structure could otherwise crowd out the control the human
    needs.  A priority node (interactive control, opaque pixel target or an
    ancestor of one) is kept past the soft budget up to the hard bound; a
    plain filler node is dropped and marks the surface as truncated.
    """
    if budget["count"] >= budget["max_nodes"]:
        if not priority:
            budget["truncated"] = True
            return False
        budget["truncated"] = True
    if budget["count"] >= HARD_NODE_LIMIT:
        budget["truncated"] = True
        return False
    budget["count"] += 1
    return True


def _sanitize_node(
    raw: object,
    *,
    depth: int,
    budget: dict[str, Any],
    max_depth: int,
    parent_id: str,
    index: int,
    seen: set[str],
) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    if budget["count"] >= HARD_NODE_LIMIT or depth > max_depth:
        budget["truncated"] = True
        return None
    tag = str(raw.get("tag") or "").strip().lower()
    if not TAG_RE.fullmatch(tag) or tag in DROP_TAGS:
        return None

    node_id = raw.get("node_id")
    if (
        not isinstance(node_id, str)
        or not NODE_ID_RE.fullmatch(node_id)
        or len(node_id) > 128
        or node_id in seen
    ):
        node_id = f"{parent_id}.{index}" if parent_id else "0"
        if node_id in seen:
            node_id = f"n{budget['count']}"
    while node_id in seen:
        node_id = f"{node_id}_{budget['count']}"
    seen.add(node_id)
    # Spend the soft budget in document order (parent first), so a shallow
    # filler node cannot push a control's ancestor out of the budget.
    counted = False
    if budget["count"] < budget["max_nodes"]:
        budget["count"] += 1
        counted = True

    opaque = raw.get("opaque")
    shadow_raw = raw.get("shadow")
    if tag in OPAQUE_TAGS:
        opaque = "canvas" if tag == "canvas" else "embedded"
    elif shadow_raw == "closed":
        opaque = "closed-shadow"
    elif not (isinstance(opaque, str) and opaque in OPAQUE_VALUES):
        opaque = None

    attrs = _sanitize_attrs(raw.get("attrs"))
    style = _sanitize_style(raw.get("style"))
    node: dict[str, Any] = {
        "node_id": node_id,
        "tag": tag,
        "rect": _sanitize_rect(raw.get("rect")),
        "attrs": attrs,
        "style": style,
    }
    field_type = str(attrs.get("type") or "").lower()
    if tag == "input" and field_type in ("password", "hidden"):
        node["secret"] = True
    if shadow_raw == "open" and opaque is None:
        node["shadow"] = "open"

    if opaque is not None:
        node["opaque"] = opaque
        budget["opaque"] += 1
        # Textures are produced by this module (compositor capture), never by
        # the page serializer.  Re-validate them at every boundary.
        texture = _sanitize_texture(raw.get("texture"))
        if texture is not None:
            node["texture"] = texture
            budget["textured"] += 1
        texture_error = _sanitize_texture_error(raw.get("texture_error"))
        if texture_error is not None:
            node["texture_error"] = texture_error
        if not counted and not _budget_keep(budget, priority=True):
            return None
        return node

    if tag not in ("input", "textarea", "select"):
        text = _clean_text(raw.get("text"))
        if text:
            node["text"] = text

    children_raw = raw.get("children")
    if isinstance(children_raw, list):
        children: list[dict[str, Any]] = []
        for child_index, child_raw in enumerate(children_raw):
            child = _sanitize_node(
                child_raw,
                depth=depth + 1,
                budget=budget,
                max_depth=max_depth,
                parent_id=node_id,
                index=child_index,
                seen=seen,
            )
            if child is not None:
                children.append(child)
        # A control (or an ancestor of a control) survives the soft budget;
        # plain structural filler is what gets pruned first.  This is the
        # same priority the serializer applies, so a Skip/Weiter node can
        # never disappear between capture and rendering.
        if not counted and not _budget_keep(
            budget,
            priority=_node_interactive(node) or bool(children),
        ):
            return None
        if children:
            node["children"] = children
    elif not counted and not _budget_keep(
        budget,
        priority=_node_interactive(node),
    ):
        return None
    return node


def sanitize_surface(
    raw: object,
    *,
    frame_id: str,
    frame_url: object = "",
    frame_box: object = None,
    frame_root_box: object = None,
    frame_scale: object = None,
    frame_local_origin: object = None,
    content_offset: object = None,
    viewport: object = None,
    frame_index: int | None = None,
    geometry_source: object = "",
    owner_chain: object = None,
    depth: object = None,
    stable: object = None,
    stable_samples: object = None,
    max_nodes: int = MAX_NODES,
    max_depth: int = MAX_DEPTH,
) -> dict[str, Any]:
    """Turn a raw serializer reply into the public phase-1 surface.

    Every field is re-validated here.  A compromised or buggy page script can
    return any shape; it still cannot introduce an ``on*`` attribute, a form
    value, a script node, a non-finite coordinate or an unredacted URL.
    """
    max_nodes = int(max(1, min(HARD_NODE_LIMIT, max_nodes)))
    max_depth = int(max(1, min(64, max_depth)))
    budget: dict[str, Any] = {"count": 0, "max_nodes": max_nodes, "opaque": 0,
                              "textured": 0, "truncated": False}
    seen: set[str] = set()
    roots_raw: list[object]
    if isinstance(raw, dict) and isinstance(raw.get("nodes"), list):
        roots_raw = list(raw["nodes"])
    elif isinstance(raw, dict) and isinstance(raw.get("root"), dict):
        roots_raw = [raw["root"]]
    else:
        roots_raw = []
    nodes: list[dict[str, Any]] = []
    for index, item in enumerate(roots_raw):
        node = _sanitize_node(
            item,
            depth=0,
            budget=budget,
            max_depth=max_depth,
            parent_id="",
            index=index,
            seen=seen,
        )
        if node is not None:
            nodes.append(node)
    truncated = bool(budget["truncated"])
    if isinstance(raw, dict) and raw.get("truncated") is True:
        truncated = True
    frame_viewport = {"w": 0.0, "h": 0.0}
    if isinstance(raw, dict) and isinstance(raw.get("viewport"), dict):
        frame_viewport = {
            "w": max(0.0, _round(raw["viewport"].get("w"))),
            "h": max(0.0, _round(raw["viewport"].get("h"))),
        }
    box = _sanitize_rect(frame_box)
    root_box = _sanitize_rect(
        frame_root_box if frame_root_box is not None else box
    )
    scale_raw = frame_scale if isinstance(frame_scale, dict) else {}
    scale = {
        "x": _round(_clamp(_number(scale_raw.get("x"), 1.0), 0.05, 20.0), 4),
        "y": _round(_clamp(_number(scale_raw.get("y"), 1.0), 0.05, 20.0), 4),
    }
    origin_raw = frame_local_origin if isinstance(frame_local_origin, dict) else {}
    local_origin = {
        "x": _round(
            _clamp(_number(origin_raw.get("x"), 0.0), -100000.0, 100000.0), 4
        ),
        "y": _round(
            _clamp(_number(origin_raw.get("y"), 0.0), -100000.0, 100000.0), 4
        ),
    }
    # Legacy field, deliberately zero: mapping uses the browser-projected
    # ``:root`` box directly, so a second offset would double-count borders
    # and ancestor transforms.
    offset = {"x": 0.0, "y": 0.0, "w": 0.0, "h": 0.0}
    chain: list[str] = []
    if isinstance(owner_chain, (list, tuple)):
        for item in owner_chain:
            if isinstance(item, str) and FRAME_ID_RE.fullmatch(item):
                chain.append(item)
            if len(chain) >= MAX_FRAME_DEPTH + 1:
                break
    frame_depth: int | None = None
    if isinstance(depth, int) and not isinstance(depth, bool):
        frame_depth = max(0, min(MAX_FRAME_DEPTH, depth))
    source = str(geometry_source or "")[:20]
    if source not in (":root", "frame_element", "main"):
        source = ""
    if isinstance(stable_samples, int) and not isinstance(stable_samples, bool):
        samples_count = max(0, min(4, stable_samples))
    else:
        samples_count = 0
    view = {
        "w": max(0.0, _round((viewport or {}).get("w") if isinstance(viewport, dict) else 0)),
        "h": max(0.0, _round((viewport or {}).get("h") if isinstance(viewport, dict) else 0)),
    }
    surface: dict[str, Any] = {
        "schema": SURFACE_SCHEMA,
        "frame_id": frame_id,
        "frame_index": frame_index,
        "frame_url": _safe_url(frame_url),
        "frame_box": box,
        # Top-level box of the frame's own :root element.  Input mapping
        # starts here; it is never derived by adding an ancestor offset.
        "frame_root_box": root_box,
        "frame_scale": scale,
        "frame_local_origin": local_origin,
        "content_offset": offset,
        "source": source,
        "owner_chain": chain,
        "depth": frame_depth,
        "stable": stable is True,
        "stable_samples": samples_count,
        "viewport": view,
        "frame_viewport": frame_viewport,
        "nodes": nodes,
        "node_count": budget["count"],
        "opaque_count": budget["opaque"],
        "textured_count": budget["textured"],
        "truncated": truncated,
        # Phase 1 has no lease: the field documents the slot a later phase
        # fills without pretending a token exists.  The key is deliberately not
        # called ``lease_token``: a redactor would replace its ``None`` value
        # with ``<redacted>`` and make the wire reply lie.
        "lease": {
            "phase": 1,
            "token_present": False,
            "expires_at": None,
        },
        "human_required": True,
    }
    surface["surface_id"] = _surface_id(surface)
    return surface


def _node_signature(node: dict[str, Any]) -> dict[str, Any]:
    """The part of a node that changes input mapping, not its appearance."""
    style = node.get("style") or {}
    children = node.get("children")
    return {
        "node_id": node.get("node_id"),
        "tag": node.get("tag"),
        "rect": node.get("rect"),
        "opaque": node.get("opaque"),
        "shadow": node.get("shadow"),
        "display": style.get("display"),
        "visibility": style.get("visibility"),
        "opacity": style.get("opacity"),
        "children": [
            _node_signature(child)
            for child in (children if isinstance(children, list) else [])
            if isinstance(child, dict)
        ],
    }


def _surface_id(surface: dict[str, Any]) -> str:
    """Identity for input mapping: geometry/structure, not text or colours.

    A focus ring or a status label changing after a click must not make the
    next event "stale"; a moved node, a hidden node or a changed frame box
    must.  Text and decorative style are therefore excluded.
    """
    nodes = surface.get("nodes")
    payload = {
        "frame_index": surface.get("frame_index"),
        "frame_url": surface.get("frame_url"),
        "frame_box": surface.get("frame_box"),
        "frame_root_box": surface.get("frame_root_box"),
        "frame_scale": surface.get("frame_scale"),
        "frame_local_origin": surface.get("frame_local_origin"),
        "viewport": surface.get("viewport"),
        "frame_viewport": surface.get("frame_viewport"),
        "nodes": [
            _node_signature(node)
            for node in (nodes if isinstance(nodes, list) else [])
            if isinstance(node, dict)
        ],
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Compositor textures for opaque nodes
# ---------------------------------------------------------------------------


def _env_float(environ: object, name: str, default: float) -> float:
    values = os.environ if environ is None else environ
    try:
        raw = values.get(name)  # type: ignore[attr-defined]
    except AttributeError:
        return default
    if raw is None or str(raw).strip() == "":
        return default
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return value if math.isfinite(value) else default


def texture_config(environ: object = None) -> dict[str, Any]:
    """Bounded texture settings, overridable through ``CAMOUFOX_MIRROR_*``.

    ``fps`` is the client refresh rate for visible textures, ``max_nodes`` the
    number of opaque nodes captured per surface, ``max_area`` the largest
    accepted clip in CSS pixels and ``timeout_ms`` the per-screenshot timeout.
    Invalid values fall back to the defaults; every value is clamped.
    """
    fps = _env_float(environ, TEXTURE_FPS_ENV, DEFAULT_TEXTURE_FPS)
    max_nodes = _env_float(
        environ, TEXTURE_MAX_NODES_ENV, DEFAULT_TEXTURE_MAX_NODES
    )
    max_area = _env_float(environ, TEXTURE_MAX_AREA_ENV, MAX_TEXTURE_AREA)
    timeout_ms = _env_float(
        environ, TEXTURE_TIMEOUT_ENV, DEFAULT_TEXTURE_TIMEOUT_MS
    )
    return {
        "fps": _clamp(fps, MIN_TEXTURE_FPS, MAX_TEXTURE_FPS),
        "max_nodes": int(_clamp(max_nodes, 1, MAX_TEXTURE_NODES)),
        "max_area": int(_clamp(max_area, 256, MAX_TEXTURE_AREA)),
        "timeout_ms": int(
            _clamp(timeout_ms, 100, MAX_TEXTURE_TIMEOUT_MS)
        ),
    }


def normalize_texture_fps(
    value: object, default: float = DEFAULT_TEXTURE_FPS
) -> float:
    """Clamp an FPS value into the supported texture refresh range."""
    return _clamp(_number(value, default), MIN_TEXTURE_FPS, MAX_TEXTURE_FPS)


def texture_clip(
    surface: dict[str, Any], node: dict[str, Any]
) -> dict[str, Any] | None:
    """Absolute viewport clip for one node, or ``None`` if it is not visible.

    The projection is the same one ``map_point`` and the mirror client use::

        point = frame_root_box + frame_scale * (node_rect - local_origin)

    ``frame_root_box`` is already projected into top-level (viewport) CSS
    pixels by the browser, so no ancestor/border offset is added.  The result
    is clipped by the frame's visible box and the viewport; a clip outside
    either is ``None`` and the caller reports ``texture_offscreen``.

    A clip can be a *part* of the node (a node at the frame/viewport edge, or
    a scaled frame).  The returned ``node_offset``/``node_size`` describe that
    part in the node's own CSS pixels, so the mirror client can place the
    image at the right position instead of stretching it over the whole node.
    """
    if not isinstance(surface, dict) or not isinstance(node, dict):
        return None
    rect = node.get("rect")
    if not isinstance(rect, dict):
        return None
    width = _number(rect.get("w"))
    height = _number(rect.get("h"))
    if width <= 0.0 or height <= 0.0:
        return None
    frame_box = surface.get("frame_box")
    origin = surface.get("frame_root_box")
    if not isinstance(origin, dict):
        origin = frame_box if isinstance(frame_box, dict) else _ZERO_RECT
    scale = surface.get("frame_scale")
    if not isinstance(scale, dict):
        scale = {"x": 1.0, "y": 1.0}
    local_origin = surface.get("frame_local_origin")
    if not isinstance(local_origin, dict):
        local_origin = {"x": 0.0, "y": 0.0}
    scale_x = _clamp(_number(scale.get("x"), 1.0), 0.05, 20.0)
    scale_y = _clamp(_number(scale.get("y"), 1.0), 0.05, 20.0)
    local_x = _clamp(
        _number(local_origin.get("x"), 0.0), -100000.0, 100000.0
    )
    local_y = _clamp(
        _number(local_origin.get("y"), 0.0), -100000.0, 100000.0
    )
    absolute_x = _number(origin.get("x")) + scale_x * (
        _number(rect.get("x")) - local_x
    )
    absolute_y = _number(origin.get("y")) + scale_y * (
        _number(rect.get("y")) - local_y
    )
    clip = {
        "x": _round(absolute_x),
        "y": _round(absolute_y),
        "w": _round(width * scale_x),
        "h": _round(height * scale_y),
    }
    if not isinstance(frame_box, dict):
        frame_box = None
    if frame_box is not None:
        clip = _intersect_boxes(clip, frame_box)
        if clip is None:
            return None
    viewport = surface.get("viewport")
    if isinstance(viewport, dict):
        clip = _intersect_boxes(
            clip,
            {
                "x": 0.0,
                "y": 0.0,
                "w": max(0.0, _number(viewport.get("w"))),
                "h": max(0.0, _number(viewport.get("h"))),
            },
        )
        if clip is None:
            return None
    if clip["w"] < 1.0 or clip["h"] < 1.0:
        return None
    return {
        **clip,
        "node_offset": {
            "x": _round((clip["x"] - absolute_x) / scale_x, 4),
            "y": _round((clip["y"] - absolute_y) / scale_y, 4),
        },
        "node_size": {
            "w": _round(clip["w"] / scale_x, 4),
            "h": _round(clip["h"] / scale_y, 4),
        },
    }


def _texture_failure(code: str) -> dict[str, Any]:
    return {"texture_error": code if code in TEXTURE_ERRORS else
            "screenshot_failed"}


def capture_texture(
    page: object,
    surface: dict[str, Any],
    node: dict[str, Any],
    *,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Capture exactly one opaque node as a bounded compositor texture.

    Returns ``{"texture": {...}}`` or ``{"texture_error": code}``.  The
    screenshot clip is the node's own visible box; there is no ``full_page``
    path and no DOM/JS readback.  A failure is per node and never raises: the
    surface stays usable and the client keeps a placeholder.
    """
    settings = config if isinstance(config, dict) else texture_config()
    if not isinstance(surface, dict) or not isinstance(node, dict):
        return _texture_failure("texture_invalid")
    if node.get("opaque") is None:
        return _texture_failure("texture_invalid")
    clip = texture_clip(surface, node)
    if clip is None:
        return _texture_failure("texture_offscreen")
    area = clip["w"] * clip["h"]
    max_area = int(settings.get("max_area") or MAX_TEXTURE_AREA)
    if area > float(max_area):
        return _texture_failure("texture_too_large")
    screenshot = getattr(page, "screenshot", None)
    if not callable(screenshot):
        return _texture_failure("texture_unavailable")
    timeout_ms = int(settings.get("timeout_ms") or DEFAULT_TEXTURE_TIMEOUT_MS)
    clip_arg = {
        "x": float(clip["x"]),
        "y": float(clip["y"]),
        "width": float(clip["w"]),
        "height": float(clip["h"]),
    }
    try:
        raw = screenshot(type="png", clip=clip_arg, timeout=timeout_ms)
    except Exception as exc:  # noqa: BLE001 - fail closed per node
        message = str(exc).lower()
        if "timeout" in message:
            return _texture_failure("texture_timeout")
        return _texture_failure("screenshot_failed")
    if isinstance(raw, bytearray):
        raw = bytes(raw)
    if not isinstance(raw, bytes) or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return _texture_failure("screenshot_failed")
    encoded = base64.b64encode(raw).decode("ascii")
    data_url = TEXTURE_DATA_PREFIX + encoded
    if len(data_url) > MAX_TEXTURE_DATA_URL:
        return _texture_failure("texture_too_large")
    offset = clip.get("node_offset") if isinstance(
        clip.get("node_offset"), dict
    ) else {"x": 0.0, "y": 0.0}
    size = clip.get("node_size") if isinstance(
        clip.get("node_size"), dict
    ) else {"w": clip["w"], "h": clip["h"]}
    return {
        "texture": {
            "data_url": data_url,
            "mime": "image/png",
            "source": "compositor",
            "w": _round(clip["w"]),
            "h": _round(clip["h"]),
            "clip_offset": {
                "x": _round(offset.get("x"), 4),
                "y": _round(offset.get("y"), 4),
            },
            "clip_size": {
                "w": _round(size.get("w"), 4),
                "h": _round(size.get("h"), 4),
            },
            "updated_at": round(time.time(), 3),
        }
    }


def attach_textures(
    page: object,
    surface: dict[str, Any],
    *,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Add a texture or a ``texture_error`` to every opaque node of *surface*.

    Only visible opaque nodes inside the configured area are captured; the
    first ``max_nodes`` nodes win, the rest carry ``texture_limit``.  Nodes
    outside the viewport keep ``texture_offscreen`` (the client does not poll
    them).  The surface (and its ``surface_id``) is not otherwise changed: a
    texture refresh must never invalidate an in-flight input lease.
    """
    if not isinstance(surface, dict):
        return surface
    settings = config if isinstance(config, dict) else texture_config()
    max_nodes = int(settings.get("max_nodes") or DEFAULT_TEXTURE_MAX_NODES)
    captured = 0
    for node in iter_nodes(surface.get("nodes")):
        if node.get("opaque") is None:
            continue
        if captured >= max_nodes:
            node.pop("texture", None)
            node["texture_error"] = "texture_limit"
            continue
        result = capture_texture(page, surface, node, config=settings)
        texture = result.get("texture")
        if isinstance(texture, dict):
            node["texture"] = texture
            node.pop("texture_error", None)
            captured += 1
        else:
            node.pop("texture", None)
            node["texture_error"] = str(
                result.get("texture_error") or "screenshot_failed"
            )
    surface["textured_count"] = captured
    return surface


def _box_close(
    first: object,
    second: object,
    tolerance: float = TEXTURE_BOX_TOLERANCE,
) -> bool:
    """Whether two boxes agree in x/y/w/h within *tolerance* pixels."""
    if not isinstance(first, dict) or not isinstance(second, dict):
        return False
    return all(
        abs(_number(first.get(key)) - _number(second.get(key))) <= tolerance
        for key in ("x", "y", "w", "h")
    )


def attach_frame_bind(
    page: object,
    frame: object,
    surface: dict[str, Any],
    *,
    root_box: object = None,
) -> dict[str, Any]:
    """Store the live frame geometry a surface's texture clips are based on.

    ``frame_root_box`` is the content origin used by input mapping (the
    viewport for a main-frame challenge), so it cannot express a scrolled main
    document.  The bind keeps the *actual* projected ``:root`` box and, for an
    iframe, its owner-element box; a texture refresh compares the live frame
    against these values (2 px tolerance) before it screenshots.  Callers that
    already have the resolver's root box pass it as *root_box* to avoid an
    extra box sample.
    """
    if not isinstance(surface, dict):
        return surface
    live_root: dict[str, float] | None
    if isinstance(root_box, dict):
        live_root = _normalize_box(root_box)
    else:
        live_root, _source = _project_box(frame)
    bind_root = (
        _sanitize_rect(live_root) if isinstance(live_root, dict) else None
    )
    if bind_root is not None and (bind_root["w"] <= 0.0 or bind_root["h"] <= 0.0):
        bind_root = None
    element = _element_box(frame)
    bind_element = _sanitize_rect(element) if isinstance(element, dict) else None
    if bind_element is not None and (
        bind_element["w"] <= 0.0 or bind_element["h"] <= 0.0
    ):
        bind_element = None
    surface["frame_bind"] = {
        "root_box": bind_root,
        "element_box": bind_element,
    }
    return surface


def frame_matches_surface(page: object, surface: dict[str, Any]) -> str | None:
    """Cheap liveness guard for a texture refresh, or ``None`` if it matches.

    A texture request reuses the geometry (and therefore the clip) of the last
    full surface capture.  This guard proves that

    * the addressed frame still exists at ``frame_index`` and is still the
      same challenge URL (redacted ``frame_url`` comparison),
    * its live ``:root`` box is at least :data:`TEXTURE_MIN_FRAME_EDGE` and
      intersects the viewport, and
    * its live root/owner-element box still matches the captured geometry
      (:data:`TEXTURE_BOX_TOLERANCE` px): a page scroll, a moved/resized or
      internally scrolled frame, or a reused frame index would otherwise
      screenshot neighbouring pixels.

    It performs one ``:root`` and one element box sample (no quiet window, no
    serialisation) and never raises: every mismatch is
    ``texture_surface_stale``.
    """
    if not isinstance(surface, dict):
        return "texture_surface_stale"
    try:
        frames = list(page.frames)  # type: ignore[attr-defined]
    except Exception:
        return "texture_surface_stale"
    index = surface.get("frame_index")
    if isinstance(index, bool) or not isinstance(index, int):
        return "texture_surface_stale"
    if not (0 <= index < len(frames)):
        return "texture_surface_stale"
    frame = frames[index]
    try:
        url = str(frame.url or "")
    except Exception:
        return "texture_surface_stale"
    if not is_challenge_url(url):
        return "texture_surface_stale"
    # ``frame_url`` is the redacted URL the surface was captured with.  The
    # same redactor on the live URL must reproduce it; a different path/host
    # (even at the same frame index) is a stale surface.
    expected_url = surface.get("frame_url")
    if isinstance(expected_url, str) and expected_url:
        if _safe_url(url) != expected_url:
            return "texture_surface_stale"

    live_root, _source = _project_box(frame)
    if live_root is None:
        return "texture_surface_stale"
    if (
        live_root["w"] < TEXTURE_MIN_FRAME_EDGE
        or live_root["h"] < TEXTURE_MIN_FRAME_EDGE
    ):
        return "texture_surface_stale"
    viewport = surface.get("viewport")
    view: dict[str, float] | None = None
    if isinstance(viewport, dict):
        view = {
            "x": 0.0,
            "y": 0.0,
            "w": max(0.0, _number(viewport.get("w"))),
            "h": max(0.0, _number(viewport.get("h"))),
        }
        if view["w"] > 0.0 and view["h"] > 0.0:
            if _intersection_area(live_root, view) <= 0.25:
                return "texture_surface_stale"
        else:
            view = None

    live_element = _element_box(frame)
    bind = surface.get("frame_bind")
    if isinstance(bind, dict) and isinstance(bind.get("root_box"), dict):
        if not _box_close(live_root, bind["root_box"]):
            return "texture_surface_stale"
        if str(surface.get("source") or "") != "main":
            # The resolver's ``frame_root_box`` is the same live ``:root`` box
            # at capture time; compare it explicitly as well.  Ancestors only
            # clip ``frame_box``, so the root box stays comparable for nested
            # frames.
            if not _box_close(live_root, surface.get("frame_root_box")):
                return "texture_surface_stale"
        if bind.get("element_box") is not None:
            if not _box_close(live_element, bind["element_box"]):
                return "texture_surface_stale"
        return None

    # Surfaces captured before the bind existed (or hand-built ones): the
    # resolver's ``frame_root_box`` is the live root box for an iframe.  A
    # main-frame challenge uses the viewport as the input origin, so without
    # a bind its scroll cannot be verified; fail closed only where a reference
    # exists.
    if str(surface.get("source") or "") == "main":
        return None
    if not _box_close(live_root, surface.get("frame_root_box")):
        return "texture_surface_stale"
    live_visible: dict[str, float] | None = live_root
    if live_element is not None:
        live_visible = _intersect_boxes(live_visible, live_element)
    if view is not None and live_visible is not None:
        live_visible = _intersect_boxes(live_visible, view)
    if live_visible is None or not _box_close(
        live_visible, surface.get("frame_box")
    ):
        return "texture_surface_stale"
    return None


def capture_surface(
    page: object,
    frame: object,
    *,
    frame_id: str | None = None,
    frame_index: int | None = None,
    max_nodes: int = MAX_NODES,
    max_depth: int = MAX_DEPTH,
    textures: bool = False,
    texture_settings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Serialize *frame* into a surface; raises ``FrameResolutionError``.

    The frame must be one of ``page.frames`` and it must be a visible,
    vendor challenge frame.  A caller cannot bypass discovery by handing the
    serializer an arbitrary frame object or a mismatched index.

    With ``textures=True`` every opaque node additionally gets a bounded
    compositor texture (``page.screenshot(clip=...)``) or a ``texture_error``.
    Off by default: the MCP surface reply stays small, only the mirror
    captures pixels.
    """
    if frame is None:
        raise FrameResolutionError("frame_not_found", "frame is required")
    try:
        actual_index = list(page.frames).index(frame)  # type: ignore[attr-defined]
    except Exception:
        raise FrameResolutionError("frame_not_found",
                                   "frame does not belong to this page")
    if frame_index is not None and frame_index != actual_index:
        raise FrameResolutionError("frame_not_found",
                                   "frame object and frame_index do not match")
    frame_index = actual_index
    if frame_id is None:
        frame_id = f"frame-{frame_index}"
    geometry = _validate_frame(page, frame, frame_index)
    viewport = geometry["viewport"]
    raw = frame.evaluate(  # type: ignore[attr-defined]
        SERIALIZER_JS, {"max_nodes": max_nodes, "max_depth": max_depth}
    )
    if not isinstance(raw, dict):
        raise ValueError("serializer returned no object")
    try:
        frame_url = str(frame.url or "")
    except Exception:
        frame_url = ""
    surface = sanitize_surface(
        raw,
        frame_id=frame_id,
        frame_index=frame_index,
        frame_url=frame_url,
        frame_box=geometry["box"],
        frame_root_box=geometry["root_box"],
        frame_scale=geometry.get("scale"),
        frame_local_origin=geometry.get("local_origin"),
        viewport=viewport,
        geometry_source=geometry.get("source"),
        owner_chain=geometry.get("owner_chain"),
        depth=geometry.get("depth"),
        stable=geometry.get("stable"),
        stable_samples=geometry.get("stable_samples"),
        max_nodes=max_nodes,
        max_depth=max_depth,
    )
    if textures:
        # The bind is the geometry the clips are taken from; it must exist
        # before the first texture and is compared on every refresh.
        attach_frame_bind(
            page,
            frame,
            surface,
            root_box=(
                None
                if geometry.get("source") == "main"
                else geometry.get("root_box")
            ),
        )
        attach_textures(page, surface, config=texture_settings)
    return surface


# ---------------------------------------------------------------------------
# Node lookup and input mapping
# ---------------------------------------------------------------------------


def iter_nodes(nodes: object) -> Iterable[dict[str, Any]]:
    """Yield every node of a nested surface list, document order."""
    if not isinstance(nodes, list):
        return
    for node in nodes:
        if not isinstance(node, dict):
            continue
        yield node
        children = node.get("children")
        if isinstance(children, list):
            yield from iter_nodes(children)


def find_node(nodes: object, node_id: object) -> dict[str, Any] | None:
    """Find one node by its stable ``node_id`` (nested or flat input)."""
    if not isinstance(node_id, str):
        return None
    for node in iter_nodes(nodes):
        if node.get("node_id") == node_id:
            return node
    return None


def _node_visible(node: dict[str, Any]) -> bool:
    rect = node.get("rect") or {}
    style = node.get("style") or {}
    if _number(rect.get("w")) <= 0.0 or _number(rect.get("h")) <= 0.0:
        return False
    if style.get("display") == "none":
        return False
    if style.get("visibility") in ("hidden", "collapse"):
        return False
    try:
        opacity = float(style.get("opacity", 1.0))
    except (TypeError, ValueError):
        opacity = 1.0
    if opacity <= 0.01:
        return False
    return True


def map_point(
    surface: dict[str, Any],
    node_id: object,
    rel_x: object = None,
    rel_y: object = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Map ``node_rect + rel`` inside a frame to page-viewport coordinates.

    ``rel_x``/``rel_y`` are CSS pixels from the node's top-left corner.  The
    pair is clamped into the node so a rounding error at an edge cannot send
    the click into a neighbouring control.  The point is
    ``frame_root_box + frame_scale * (node_rect - local_origin + rel)``: the
    ``:root`` box is already projected into top-level coordinates by the
    browser, so no ancestor or border offset is added.  ``local_origin`` is
    the root border box in the frame's own viewport coordinates (HTML
    margin/scroll) and ``frame_scale`` converts the node's local CSS pixels
    through an ancestor CSS transform (for example a scaled outer iframe).
    Returns ``(mapped, error)``.
    """
    node = find_node(surface.get("nodes"), node_id)
    if node is None:
        return None, {"ok": False, "error_code": "node_not_found",
                      "error": "node_id is not in the current surface"}
    if not _node_visible(node):
        return None, {"ok": False, "error_code": "node_not_visible",
                      "error": "node_id has no visible box"}
    rect = node.get("rect") or {}
    width = _number(rect.get("w"))
    height = _number(rect.get("h"))
    rx = width / 2.0 if rel_x is None else _number(rel_x, float("nan"))
    ry = height / 2.0 if rel_y is None else _number(rel_y, float("nan"))
    if not math.isfinite(rx) or not math.isfinite(ry):
        return None, {"ok": False, "error_code": "bad_coordinates",
                      "error": "rel_x/rel_y must be finite numbers"}
    rx = _clamp(rx, 0.0, width)
    ry = _clamp(ry, 0.0, height)
    box = surface.get("frame_box") or _ZERO_RECT
    origin = surface.get("frame_root_box")
    if not isinstance(origin, dict):
        # Older/hand-built surfaces: the frame box itself is the origin.
        origin = box
    scale = surface.get("frame_scale")
    if not isinstance(scale, dict):
        scale = {"x": 1.0, "y": 1.0}
    local_origin = surface.get("frame_local_origin")
    if not isinstance(local_origin, dict):
        local_origin = {"x": 0.0, "y": 0.0}
    scale_x = _clamp(_number(scale.get("x"), 1.0), 0.05, 20.0)
    scale_y = _clamp(_number(scale.get("y"), 1.0), 0.05, 20.0)
    local_x = _clamp(
        _number(local_origin.get("x"), 0.0), -100000.0, 100000.0
    )
    local_y = _clamp(
        _number(local_origin.get("y"), 0.0), -100000.0, 100000.0
    )
    x = _number(origin.get("x")) + scale_x * (
        _number(rect.get("x")) - local_x + rx
    )
    y = _number(origin.get("y")) + scale_y * (
        _number(rect.get("y")) - local_y + ry
    )
    x = _round(x)
    y = _round(y)
    viewport = surface.get("viewport") or {"w": 0.0, "h": 0.0}
    vw = _number(viewport.get("w"))
    vh = _number(viewport.get("h"))
    if not (0.0 <= x < vw and 0.0 <= y < vh):
        return None, {
            "ok": False,
            "error_code": "outside_viewport",
            "error": f"mapped point ({x:g},{y:g}) is outside the {vw:g}x{vh:g} viewport",
        }
    bx = _number(box.get("x"))
    by = _number(box.get("y"))
    bw = _number(box.get("w"))
    bh = _number(box.get("h"))
    if not (bx <= x <= bx + bw and by <= y <= by + bh):
        return None, {"ok": False, "error_code": "outside_frame",
                      "error": "mapped point is outside the challenge frame"}
    return (
        {
            "x": x,
            "y": y,
            "rel_x": _round(rx),
            "rel_y": _round(ry),
            "node_id": node.get("node_id"),
            "node_rect": dict(rect),
            "frame_box": dict(box),
        },
        None,
    )


def map_frame_point(
    surface: dict[str, Any],
    frame_rel_x: object,
    frame_rel_y: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Map a point measured from the challenge frame's committed box.

    The mirror client's stage is the frame box, so ``frame_rel_x``/
    ``frame_rel_y`` are the click position in top-level CSS pixels from the
    frame's top-left corner.  This is the fallback when the rendered
    ``node_id`` no longer exists (the widget replaced its controls between
    two events): the human still clicked a concrete point inside the
    committed challenge frame, not a coordinate derived from a stale node.

    The point is clamped into the frame box.  A value far outside the box is
    rejected as ``outside_frame``; nothing outside the challenge frame is
    ever clicked, even for the human lease.
    """
    box = surface.get("frame_box")
    if not isinstance(box, dict):
        return None, _input_error("surface_not_ready",
                                  "surface has no committed frame box")
    rx = _number(frame_rel_x, float("nan"))
    ry = _number(frame_rel_y, float("nan"))
    if not math.isfinite(rx) or not math.isfinite(ry):
        return None, _input_error(
            "bad_coordinates",
            "frame_rel_x/frame_rel_y must be finite numbers",
        )
    width = _number(box.get("w"))
    height = _number(box.get("h"))
    if width <= 0.0 or height <= 0.0:
        return None, _input_error("outside_frame",
                                  "the challenge frame has no visible box")
    # The stage is rounded to whole CSS pixels, so a point at the far edge
    # can be a fraction outside; anything beyond a pixel is not a stage click.
    if rx < -1.0 or ry < -1.0 or rx > width + 1.0 or ry > height + 1.0:
        return None, _input_error(
            "outside_frame",
            f"point ({rx:g},{ry:g}) is outside the "
            f"{width:g}x{height:g} challenge frame",
        )
    rx = _clamp(rx, 0.0, width)
    ry = _clamp(ry, 0.0, height)
    x = _round(_number(box.get("x")) + rx)
    y = _round(_number(box.get("y")) + ry)
    viewport = surface.get("viewport") or {"w": 0.0, "h": 0.0}
    vw = _number(viewport.get("w"))
    vh = _number(viewport.get("h"))
    if not (0.0 <= x < vw and 0.0 <= y < vh):
        return None, _input_error(
            "outside_viewport",
            f"mapped point ({x:g},{y:g}) is outside the {vw:g}x{vh:g} viewport",
        )
    return (
        {
            "x": x,
            "y": y,
            "rel_x": _round(rx),
            "rel_y": _round(ry),
            "node_id": None,
            "node_rect": {},
            "frame_box": dict(box),
        },
        None,
    )


def _frame_rel_point(event: dict[str, Any]) -> tuple[float, float] | None:
    """The client's finite frame-relative point, or ``None``.

    Used only at the HTTP boundary to decide whether a stale render may be
    re-authorized for the human lease; the daemon still validates the point
    against the committed frame box before any mouse event.
    """
    x = event.get("frame_rel_x")
    y = event.get("frame_rel_y")
    for value in (x, y):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        if not math.isfinite(float(value)):
            return None
    return float(x), float(y)


def _probe_target(
    page: object,
    surface: dict[str, Any],
    node_id: object,
    rel_x: object = None,
    rel_y: object = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Check hit-test and focus inside the real challenge frame.

    ``map_point`` only proves the point is inside the frame box.  The browser's
    own ``elementFromPoint`` is the authority for an overlay,
    ``pointer-events:none`` or a covered widget; keyboard input additionally
    requires ``document.activeElement`` to be the target node (or a descendant)
    *inside that frame*.
    """
    node = find_node(surface.get("nodes"), node_id)
    if node is None:
        return None, _input_error("node_not_found",
                                  "node_id is not in the current surface")
    if not _node_visible(node):
        return None, _input_error("node_not_visible",
                                  "node_id has no visible box")
    rect = node.get("rect") or {}
    width = _number(rect.get("w"))
    height = _number(rect.get("h"))
    rx = width / 2.0 if rel_x is None else _number(rel_x, float("nan"))
    ry = height / 2.0 if rel_y is None else _number(rel_y, float("nan"))
    if not math.isfinite(rx) or not math.isfinite(ry):
        return None, _input_error("bad_coordinates",
                                  "rel_x/rel_y must be finite numbers")
    rx = _clamp(rx, 0.0, width)
    ry = _clamp(ry, 0.0, height)
    try:
        frame, _index = resolve_frame(
            page, surface.get("frame_id"), surface.get("frame_index")
        )
    except FrameResolutionError as exc:
        return None, _input_error(exc.code, _clean_text(str(exc), 200))
    try:
        state = frame.evaluate(  # type: ignore[attr-defined]
            TARGET_PROBE_JS,
            {
                "node_id": node.get("node_id"),
                "x": _number(rect.get("x")) + rx,
                "y": _number(rect.get("y")) + ry,
            },
        )
    except Exception as exc:  # noqa: BLE001
        return None, _input_error("target_check_failed",
                                  _clean_text(str(exc), 200))
    if not isinstance(state, dict):
        return None, _input_error("target_check_failed",
                                  "target check returned no object")
    return state, None


def _focus_allowed(probe: dict[str, Any]) -> bool:
    """True only for a focused, non-root target inside the challenge frame.

    ``document.hasFocus()`` is required: in an unfocused document Firefox
    reports ``body`` as ``activeElement``, which would otherwise make every
    target look focused.  ``html``/``body`` are never a keyboard channel.
    """
    if probe.get("found") is not True:
        return False
    if probe.get("has_focus") is not True:
        return False
    if probe.get("active_is_root") is True or probe.get("target_is_root") is True:
        return False
    if probe.get("active_is_target") is True:
        return probe.get("target_focusable") is True
    return probe.get("active_is_descendant") is True


def _detail_text(value: object, cap: int) -> str:
    """Sanitise one short target/hit detail field."""
    return _clean_text(value, cap)


def _sanitize_detail(raw: object) -> dict[str, Any]:
    """Validate the page-provided target/hit description.

    The frame script only reads tag, id, class, role, aria-label and a short
    text excerpt.  Python still re-validates every field: a compromised page
    can return any shape, but this dictionary is what reaches the mirror and
    the MCP result.
    """
    if not isinstance(raw, dict):
        return {}
    detail: dict[str, Any] = {}
    tag = str(raw.get("tag") or "").strip().lower()
    if TAG_RE.fullmatch(tag):
        detail["tag"] = tag
    for key, cap in (
        ("id", 80),
        ("class", 64),
        ("role", 40),
        ("aria_label", 80),
        ("text", 120),
    ):
        value = _detail_text(raw.get(key), cap)
        if value:
            detail[key] = value
    if isinstance(raw.get("disabled"), bool):
        detail["disabled"] = raw["disabled"]
    aria_disabled = _detail_text(raw.get("aria_disabled"), 10).lower()
    if aria_disabled:
        detail["aria_disabled"] = aria_disabled
    ancestors = raw.get("ancestors")
    if isinstance(ancestors, list):
        cleaned: list[str] = []
        for item in ancestors[:8]:
            value = _detail_text(item, 80)
            if DETAIL_DESCRIPTOR_RE.fullmatch(value):
                cleaned.append(value)
        if cleaned:
            detail["ancestors"] = cleaned
    return detail


def _descriptor(detail: dict[str, Any]) -> str:
    """Build ``tag.class`` (or ``tag[role]``/``tag``) from a detail dict."""
    tag = str(detail.get("tag") or "")
    if not TAG_RE.fullmatch(tag):
        return ""
    raw_class = _detail_text(detail.get("class"), 64)
    first = raw_class.split()[0] if raw_class else ""
    first = "".join(ch for ch in first if ch.isalnum() or ch in "_-")[:64]
    if first:
        return f"{tag}.{first}"
    role = _detail_text(detail.get("role"), 40).lower()
    if re.fullmatch(r"[a-z][a-z0-9-]{0,31}", role):
        return f"{tag}[{role}]"
    return tag


def _fallback_target_detail(node: dict[str, Any]) -> dict[str, Any]:
    """The surface node's own fields, for a frame without detail support."""
    detail: dict[str, Any] = {"tag": str(node.get("tag") or "")}
    attrs = node.get("attrs") if isinstance(node.get("attrs"), dict) else {}
    for key in ("id", "role", "aria-label"):
        value = _detail_text(attrs.get(key), 80 if key != "role" else 40)
        if value:
            detail["aria_label" if key == "aria-label" else key] = value
    text = _detail_text(node.get("text"), 120)
    if text:
        detail["text"] = text
    detail["disabled"] = (
        str(attrs.get("aria-disabled") or "").strip().lower() == "true"
    )
    return detail


def _find_skip_node(surface: dict[str, Any]) -> str | None:
    """Return the visible interactive node whose label is a skip control.

    The search only uses the sanitised surface.  It never clicks the node:
    the result is a hint for the human/mirror, not an automatic skip.
    """
    for node in iter_nodes(surface.get("nodes")):
        if not isinstance(node, dict):
            continue
        if not _node_interactive(node) or not _node_visible(node):
            continue
        if node.get("secret") is True or node.get("opaque") is not None:
            continue
        attrs = node.get("attrs") if isinstance(node.get("attrs"), dict) else {}
        labels = [node.get("text")]
        labels.extend(attrs.get(key) for key in SKIP_ATTRS)
        for raw in labels:
            label = _detail_text(raw, 80).casefold()
            label = label.strip(" \t\r\n.!?:;,-–—…")
            if label in SKIP_LABELS:
                node_id = node.get("node_id")
                if isinstance(node_id, str) and NODE_ID_RE.fullmatch(node_id):
                    return node_id
    return None


def inspect_target(
    frame: object,
    surface: dict[str, Any],
    node_id: object,
    rel_x: object = None,
    rel_y: object = None,
) -> dict[str, Any]:
    """Describe the real target state at one mapped surface point.

    This is the read-only half of the trusted input path: the browser's own
    hit test decides whether the point lands on the target (or a descendant)
    or on another node, and the target's ``disabled``/``aria-disabled`` state
    is reported separately.  A covered or disabled target is *not* an
    inspection error: the report is ``ok`` and the caller decides whether to
    send input.  Only a missing/vanished node or a failed frame probe is an
    error.

    ``frame`` is the already resolved challenge frame; ``surface`` is a fresh
    surface captured from it.  The returned ``point`` is the same mapped point
    the trusted mouse path uses, so ``apply_input`` can share this state.
    """
    base: dict[str, Any] = {
        "ok": False,
        "node_id": None,
        "point": None,
        "target": {},
        "hit": {},
        "matched": False,
        "covered_by": "",
        "disabled": False,
        "suggested_action": None,
        "skip_node_id": None,
    }
    if not isinstance(surface, dict):
        return {**base, **_input_error("surface_not_ready",
                                       "surface must be an object")}
    node = find_node(surface.get("nodes"), node_id)
    if node is None:
        return {**base,
                **_input_error("node_not_found",
                               "node_id is not in the current surface")}
    node_id_value = node.get("node_id")
    base["node_id"] = node_id_value if isinstance(node_id_value, str) else None
    if not _node_visible(node):
        return {**base,
                **_input_error("node_not_visible",
                               "node_id has no visible box")}
    mapped, map_error = map_point(surface, node_id_value, rel_x, rel_y)
    if map_error is not None:
        return {**base, **map_error}
    assert mapped is not None
    point = {"x": mapped["x"], "y": mapped["y"]}
    base["point"] = point
    try:
        state = frame.evaluate(  # type: ignore[attr-defined]
            TARGET_PROBE_JS,
            {
                "node_id": node_id_value,
                "x": mapped["x"],
                "y": mapped["y"],
            },
        )
    except Exception as exc:  # noqa: BLE001
        return {**base,
                **_input_error("target_check_failed",
                               _clean_text(str(exc), 200))}
    if not isinstance(state, dict):
        return {**base,
                **_input_error("target_check_failed",
                               "target check returned no object")}
    if state.get("found") is not True:
        return {**base,
                **_input_error("node_not_found",
                               "target node disappeared before inspection")}

    target_detail = {
        **_fallback_target_detail(node),
        **_sanitize_detail(state.get("target_info")),
    }
    hit_detail = _sanitize_detail(state.get("hit_info"))
    hit_found = (
        state.get("hit_found") is True
        or state.get("hit") is True
        or bool(hit_detail)
        or bool(state.get("covered_by"))
    )
    matched_raw = state.get("matched")
    matched = (
        matched_raw if isinstance(matched_raw, bool)
        else state.get("hit") is True
    )
    if not hit_found:
        matched = False
        hit_detail = {}
    elif not hit_detail:
        hit_tag = _clean_text(str(state.get("hit_tag") or ""), 31).lower()
        if TAG_RE.fullmatch(hit_tag):
            hit_detail = {"tag": hit_tag}
    covered_by = ""
    if hit_found and not matched:
        candidate = _detail_text(state.get("covered_by"), 80)
        covered_by = (
            candidate if DETAIL_DESCRIPTOR_RE.fullmatch(candidate)
            else _descriptor(hit_detail)
        )
    disabled = target_detail.get("disabled") is True
    suggested = "click" if matched and not disabled else "skip_or_retry"
    skip_node_id = (
        _find_skip_node(surface) if suggested == "skip_or_retry" else None
    )
    return {
        **base,
        "ok": True,
        "target": target_detail,
        "hit": hit_detail,
        "matched": matched,
        "covered_by": covered_by,
        "disabled": disabled,
        "suggested_action": suggested,
        "skip_node_id": skip_node_id,
    }


#: Tags that a human can click or focus in a challenge surface.
INTERACTIVE_TAGS = frozenset(
    {"a", "button", "input", "select", "summary", "textarea"}
)

#: Opaque tags that are still a legitimate *pointer* target.  A challenge
#: image grid, a slider or a video captcha can be a canvas/video with no DOM
#: control inside; the browser hit test in the real frame decides whether the
#: mapped point actually lands on it.  They are never a keyboard channel.
POINTER_TAGS = frozenset({"canvas", "video"})

#: ARIA roles that make a non-form element interactive.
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

#: Tags where keyboard input is the normal path; readiness requires focus.
KEYBOARD_TAGS = frozenset({"input", "select", "textarea"})

#: Text labels of a vendor-provided "skip this challenge" control.  The
#: labels are language text, not a site rule: any surface node with this
#: visible, interactive text is offered as ``skip_node_id``.
SKIP_LABELS = frozenset(
    {
        "skip",
        "überspringen",
        "skip challenge",
        "überspringen der challenge",
    }
)

#: A target/hit descriptor, for example ``div.overlay`` or
#: ``button[button]``.  Re-validated in Python; the page script cannot put a
#: URL, a selector or a token-like string into ``covered_by``.
DETAIL_DESCRIPTOR_RE = re.compile(
    r"\A[a-z][a-z0-9-]{0,31}"
    r"(?:\.(?:[A-Za-z0-9_-]{1,64})|\[[a-z][a-z0-9-]{0,31}\])?\Z"
)

#: Attribute names that identify a skip control in addition to its text.
SKIP_ATTRS = ("aria-label", "title", "name")


def _node_interactive(node: dict[str, Any]) -> bool:
    tag = str(node.get("tag") or "").strip().lower()
    attrs = node.get("attrs") if isinstance(node.get("attrs"), dict) else {}
    role = str(attrs.get("role") or "").strip().lower()
    if tag in INTERACTIVE_TAGS or tag in POINTER_TAGS:
        return True
    if role in INTERACTIVE_ROLES:
        return True
    if "contenteditable" not in attrs:
        return False
    contenteditable = str(attrs.get("contenteditable") or "").lower()
    return contenteditable in ("", "true", "plaintext-only")


def surface_stats(surface: dict[str, Any]) -> dict[str, int]:
    """Count serialised nodes, interactive targets and styled nodes.

    Only counts leave the function.  The surface itself never contains text
    values, form values or credentials; this helper only makes the hydration
    decision (L4) measurable.
    """
    nodes = [node for node in iter_nodes(surface.get("nodes")) if node]
    interactive = sum(1 for node in nodes if _node_interactive(node))
    styled = 0
    opaque = 0
    for node in nodes:
        style = node.get("style")
        if isinstance(style, dict) and any(
            key in style
            for key in ("display", "visibility", "opacity", "color")
        ):
            styled += 1
        if node.get("opaque") is True:
            opaque += 1
    return {
        "nodes": len(nodes),
        "interactive": interactive,
        "styled": styled,
        "opaque": opaque,
    }


def first_interactive_node(surface: dict[str, Any]) -> dict[str, Any] | None:
    """First visible interactive node in document order, or ``None``.

    A real DOM control is preferred over an opaque canvas/video pointer
    target: a background canvas must not shadow a button for the readiness
    probe.  A canvas/video is returned when it is the only clickable thing
    (image-grid or video challenge with no DOM controls).
    """
    opaque_target: dict[str, Any] | None = None
    for node in iter_nodes(surface.get("nodes")):
        if not (node and _node_interactive(node) and _node_visible(node)):
            continue
        tag = str(node.get("tag") or "").strip().lower()
        if tag in POINTER_TAGS:
            if opaque_target is None:
                opaque_target = node
            continue
        return node
    return opaque_target


def input_readiness(
    page: object,
    surface: dict[str, Any],
    *,
    node_id: object = None,
) -> dict[str, Any]:
    """Check whether a trusted input can be delivered right now (L5).

    The check reuses the mirror input tests: the mapped box centre must be
    inside the frame/viewport, the parent document's hit test must resolve to
    the challenge iframe (``hit_owner == frame``) and the frame's own
    ``elementFromPoint`` must hit the target node.  A keyboard target
    (``input``/``select``/``textarea``) additionally has to pass
    :func:`_focus_allowed`; a pointer target (button/link) only needs the hit.
    Every failure is fail closed and returns a blocker name, never a guess.
    """
    base: dict[str, Any] = {
        "ok": False,
        "blocker": None,
        "node_id": None,
        "point": None,
        "focus_required": False,
        "focused": False,
    }
    if not isinstance(surface, dict):
        return {**base, "blocker": "surface_not_ready"}
    node = (
        find_node(surface.get("nodes"), node_id)
        if isinstance(node_id, str) and node_id
        else first_interactive_node(surface)
    )
    if node is None:
        return {**base, "blocker": "target_not_found"}
    if not _node_interactive(node) or not _node_visible(node):
        return {**base, "blocker": "target_not_visible",
                "node_id": node.get("node_id")}
    node_id_value = node.get("node_id")
    tag = str(node.get("tag") or "").strip().lower()
    focus_required = tag in KEYBOARD_TAGS
    mapped, map_error = map_point(surface, node_id_value)
    if map_error is not None:
        blocker = "box_not_visible"
        if map_error.get("error_code") in ("outside_viewport", "outside_frame"):
            blocker = "outside_viewport"
        return {
            **base,
            "blocker": blocker,
            "node_id": node_id_value,
            "error_code": map_error.get("error_code"),
            "focus_required": focus_required,
        }
    assert mapped is not None
    point = {"x": mapped["x"], "y": mapped["y"]}
    page_error = _page_hit_test(page, surface, mapped["x"], mapped["y"])
    if page_error is not None:
        return {
            **base,
            "blocker": "page_hit_test_failed",
            "node_id": node_id_value,
            "point": point,
            "focus_required": focus_required,
            "error_code": page_error.get("error_code"),
        }
    probe, probe_error = _probe_target(page, surface, node_id_value)
    if probe_error is not None:
        return {
            **base,
            "blocker": "target_check_failed",
            "node_id": node_id_value,
            "point": point,
            "focus_required": focus_required,
            "error_code": probe_error.get("error_code"),
        }
    assert probe is not None
    if probe.get("found") is not True:
        return {**base, "blocker": "target_not_found",
                "node_id": node_id_value, "point": point,
                "focus_required": focus_required}
    if probe.get("hit") is not True:
        return {
            **base,
            "blocker": "hit_test_failed",
            "node_id": node_id_value,
            "point": point,
            "focus_required": focus_required,
            "hit_tag": _clean_text(str(probe.get("hit_tag") or ""), 40),
        }
    focused = _focus_allowed(probe)
    if focus_required and not focused:
        return {
            **base,
            "blocker": "focus_required",
            "node_id": node_id_value,
            "point": point,
            "focus_required": True,
            "focused": False,
        }
    return {
        **base,
        "ok": True,
        "blocker": None,
        "node_id": node_id_value,
        "point": point,
        "focus_required": focus_required,
        "focused": focused,
    }


def _local_metrics(frame: object) -> dict[str, float] | None:
    """The frame's own root box in local CSS pixels, or ``None``.

    ``x``/``y`` is the offset between the root border box and the frame
    viewport origin (HTML margin or scroll); ``w``/``h`` gives the scale
    ratio against the projected box.
    """
    evaluate = getattr(frame, "evaluate", None)
    if not callable(evaluate):
        return None
    try:
        raw = evaluate(FRAME_LOCAL_BOX_JS)  # type: ignore[misc]
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    values = {
        key: _number(raw.get(key), float("nan"))
        for key in ("x", "y", "w", "h")
    }
    if not all(math.isfinite(value) for value in values.values()):
        return None
    if values["w"] <= 0.0 or values["h"] <= 0.0:
        return None
    return values


def _scale_from_metrics(
    root_box: dict[str, float] | None, metrics: dict[str, float] | None
) -> dict[str, float] | None:
    """Accumulated CSS scale from the projected/local root sizes."""
    if root_box is None or metrics is None:
        return None
    scale_x = root_box["w"] / metrics["w"]
    scale_y = root_box["h"] / metrics["h"]
    if not (0.05 <= scale_x <= 20.0 and 0.05 <= scale_y <= 20.0):
        return None
    return {"x": _round(scale_x, 4), "y": _round(scale_y, 4)}


def _page_hit_test(
    page: object, surface: dict[str, Any], x: float, y: float
) -> dict[str, Any] | None:
    """Check the parent document's hit test before a trusted mouse event.

    The challenge frame's own ``elementFromPoint`` cannot see a parent overlay
    or a ``pointer-events:none`` iframe.  For every level of the owner chain,
    the parent document's hit test at the mapped point must resolve to the
    child iframe element (or a descendant of it).  The top-level point is
    translated back into each nested parent's CSS pixels with the scale
    derived from its projected ``:root`` box; an unresolvable level fails
    closed.  The main-frame challenge is its own top-level document, so the
    in-frame test already covers it.
    """
    try:
        frame, index = resolve_frame(
            page, surface.get("frame_id"), surface.get("frame_index")
        )
    except FrameResolutionError as exc:
        return _input_error(exc.code, _clean_text(str(exc), 200))
    try:
        main = getattr(page, "main_frame", None)
    except Exception:
        main = None
    if index == 0 or (main is not None and frame is main):
        return None
    chain, _chain_error = _owner_chain(frame, main, MAX_FRAME_DEPTH)
    if chain is None:
        return _input_error(
            "page_hit_test_failed",
            _chain_error or "the challenge frame owner chain is unavailable",
        )
    for position, child in enumerate(chain):
        parent = chain[position + 1] if position + 1 < len(chain) else main
        if parent is None or parent is main:
            local_x, local_y = x, y
        else:
            parent_box, _parent_source = _project_box(parent)
            if parent_box is None:
                return _input_error(
                    "page_hit_test_failed",
                    "an ancestor frame has no projectable box; the nested "
                    "hit test cannot be resolved",
                )
            metrics = _local_metrics(parent)
            scale = _scale_from_metrics(parent_box, metrics)
            if metrics is None or scale is None:
                return _input_error(
                    "page_hit_test_failed",
                    "an ancestor frame local box/scale is unavailable; the "
                    "nested hit test cannot be resolved",
                )
            # Root border box -> local root coords -> frame viewport coords.
            local_x = (x - parent_box["x"]) / scale["x"] + metrics["x"]
            local_y = (y - parent_box["y"]) / scale["y"] + metrics["y"]
        handle = _owner_element(child)
        if handle is None:
            return _input_error(
                "page_hit_test_failed",
                "a challenge iframe in the owner chain has no element handle",
            )
        try:
            state = handle.evaluate(  # type: ignore[attr-defined]
                PAGE_HIT_JS, {"x": local_x, "y": local_y}
            )
        except Exception as exc:  # noqa: BLE001
            return _input_error("page_hit_test_failed",
                                _clean_text(str(exc), 200))
        if not isinstance(state, dict) or state.get("found") is not True:
            return _input_error(
                "page_hit_test_failed",
                "the parent page has no element at the mapped point",
            )
        if state.get("matches") is not True:
            tag = _clean_text(str(state.get("tag") or "unknown"), 40)
            return _input_error(
                "page_hit_test_failed",
                f"the parent hit is {tag}, not the challenge iframe; "
                "an overlay or pointer-events change covers it",
            )
    return None


def _input_error(code: str, message: str) -> dict[str, Any]:
    return {"ok": False, "error_code": code, "error": message,
            "human_required": True}


def _bring_to_front(page: object) -> None:
    """Activate the real tab before trusted input.

    A browser may drop pointer/key events for a background tab.  Bringing the
    tab forward is a no-op for a single-tab context and makes the multi-tab
    path deterministic; a page without the method (fakes, older wrappers) is
    left alone.
    """
    bring = getattr(page, "bring_to_front", None)
    if callable(bring):
        try:
            bring()
        except Exception:  # noqa: BLE001
            pass


def _human_input_diagnostics(
    report: dict[str, Any], mapping: str
) -> dict[str, Any]:
    """The target/overlay state of a human-lease event, for the client.

    This is informational only: the human click is already delivered or
    rejected by the frame-box/parent-hit guards.  The fields reuse the
    sanitised ``inspect_target`` report, so they stay bounded and can never
    carry page-controlled markup.
    """
    diagnostics: dict[str, Any] = {"mapping": mapping}
    if report.get("ok") is True:
        diagnostics.update(
            {
                "matched": report.get("matched") is True,
                "covered_by": report.get("covered_by") or "",
                "disabled": report.get("disabled") is True,
                "suggested_action": report.get("suggested_action"),
                "skip_node_id": report.get("skip_node_id"),
                "point": report.get("point"),
                "target": report.get("target") or {},
                "hit": report.get("hit") or {},
            }
        )
    else:
        diagnostics["target_error"] = report.get("error_code")
        diagnostics["target_error_detail"] = _clean_text(
            report.get("error") or "", 200
        )
    return diagnostics


def apply_input(
    page: object,
    surface: dict[str, Any],
    event: object,
    *,
    human: bool = False,
    stale_node: bool = False,
) -> dict[str, Any]:
    """Send one mirror event as trusted browser input.

    Mouse events go through ``page.mouse`` and keys/text through
    ``page.keyboard``.  There is deliberately no ``element.click()`` and no
    ``dispatchEvent`` path: a synthetic DOM event would not be trusted by a
    challenge widget and would not reproduce the human gesture.

    ``human`` selects the human lease (the loopback mirror).  In that mode a
    covered or disabled target is *diagnosed*, not rejected: the human can see
    the real widget and may click a canvas/overlay that a DOM hit test cannot
    resolve.  The only hard guards are the committed challenge frame box and
    the parent-document hit test, so the click can never leave the challenge
    frame or land through a host-page overlay.  The direct agent path keeps
    ``human=False`` and its strict target guard.

    A human pointer event always carries the mirror stage's point.  That point
    is authoritative: ``node_id`` is only a path into one captured snapshot,
    the DOM may change between the snapshot and this capture, and a path can
    be reused by a different element in the new tree.  For ``human`` pointer
    events with ``frame_rel_x``/``frame_rel_y`` the node id is therefore never
    mapped; only ``frame_box + frame_rel`` is used (plus the parent-hit and
    frame-box guards).  ``stale_node`` keeps the same rule available to a
    caller that knows the node id predates the surface.
    """
    if not isinstance(event, dict):
        return _input_error("bad_event", "event must be an object")
    kind = str(event.get("kind") or "").strip().lower()
    if kind not in INPUT_KINDS:
        return _input_error(
            "unsupported_kind", f"kind must be one of: {', '.join(INPUT_KINDS)}"
        )
    _bring_to_front(page)
    base: dict[str, Any] = {
        "kind": kind,
        "frame_id": surface.get("frame_id"),
        "surface_id": surface.get("surface_id"),
        "human_required": True,
    }
    if kind in ("click", "move", "down", "up"):
        frame_rel_x = event.get("frame_rel_x")
        frame_rel_y = event.get("frame_rel_y")
        frame_rel_present = frame_rel_x is not None or frame_rel_y is not None
        has_frame_rel = _frame_rel_point(event) is not None
        if frame_rel_present and not has_frame_rel:
            error = _input_error(
                "bad_coordinates",
                "frame_rel_x/frame_rel_y must be finite numbers",
            )
            error["surface_id"] = base["surface_id"]
            return error
        # A node path is snapshot identity, not geometry: the same path can
        # point at a different control after the widget re-renders.  A human
        # pointer event is generated from the stage, so its frame point is
        # used and the node id is discarded instead of being re-resolved.
        ignore_node = bool(
            stale_node
            or (human and has_frame_rel and kind in HUMAN_POINTER_KINDS)
        )
        mapping = "node"
        if ignore_node:
            if not (human and has_frame_rel):
                error = _input_error(
                    "frame_rel_required",
                    "a human pointer event requires frame_rel_x/frame_rel_y",
                )
                error["surface_id"] = base["surface_id"]
                return error
            mapped, error = map_frame_point(surface, frame_rel_x, frame_rel_y)
            mapping = "frame_rel"
        else:
            mapped, error = map_point(
                surface, event.get("node_id"),
                event.get("rel_x"), event.get("rel_y"),
            )
        if error is not None:
            if "surface_id" in base:
                error["surface_id"] = base["surface_id"]
            return error
        assert mapped is not None
        page_error = _page_hit_test(page, surface, mapped["x"], mapped["y"])
        if page_error is not None:
            page_error["surface_id"] = base["surface_id"]
            return page_error
        try:
            frame, _index = resolve_frame(
                page, surface.get("frame_id"), surface.get("frame_index")
            )
        except FrameResolutionError as exc:
            error = _input_error(exc.code, _clean_text(str(exc), 200))
            error["surface_id"] = base["surface_id"]
            return error
        probe_node = mapped.get("node_id") if mapping == "node" else None
        if not isinstance(probe_node, str) and mapping == "node":
            candidate = event.get("node_id")
            probe_node = candidate if isinstance(candidate, str) else None
        if probe_node is not None and find_node(surface.get("nodes"),
                                                 probe_node) is not None:
            report = inspect_target(
                frame, surface, probe_node,
                mapped.get("rel_x"), mapped.get("rel_y"),
            )
        else:
            report = {
                "ok": False,
                "error_code": "node_not_found",
                "error": "node_id is not in the current surface",
            }
        if not human:
            if report.get("ok") is not True:
                error = dict(report)
                error["surface_id"] = base["surface_id"]
                return error
            if report.get("matched") is not True:
                if report.get("covered_by"):
                    covered = report["covered_by"]
                    error = _input_error(
                        "target_covered",
                        f"the mapped point is covered by {covered}; "
                        "no trusted event was sent",
                    )
                else:
                    hit_tag = _clean_text(
                        str((report.get("hit") or {}).get("tag") or "none"), 40
                    )
                    error = _input_error(
                        "hit_test_failed",
                        "the mapped point does not hit the target node "
                        f"(browser hit: {hit_tag}); no trusted event was sent",
                    )
                error.update(
                    {
                        "node_id": report.get("node_id"),
                        "target": report.get("target"),
                        "hit": report.get("hit"),
                        "matched": report.get("matched"),
                        "covered_by": report.get("covered_by"),
                        "disabled": report.get("disabled"),
                        "suggested_action": report.get("suggested_action"),
                        "skip_node_id": report.get("skip_node_id"),
                        "point": report.get("point"),
                    }
                )
                error["surface_id"] = base["surface_id"]
                return error
            if report.get("disabled") is True:
                target = report.get("target") or {}
                label = (
                    target.get("text") or target.get("aria_label")
                    or target.get("role") or target.get("tag") or "target"
                )
                error = _input_error(
                    "target_disabled",
                    f"the target ({label}) is disabled; "
                    "no trusted event was sent",
                )
                error.update(
                    {
                        "node_id": report.get("node_id"),
                        "target": target,
                        "hit": report.get("hit"),
                        "matched": report.get("matched"),
                        "covered_by": report.get("covered_by"),
                        "disabled": True,
                        "suggested_action": report.get("suggested_action"),
                        "skip_node_id": report.get("skip_node_id"),
                        "point": report.get("point"),
                    }
                )
                error["surface_id"] = base["surface_id"]
                return error
        mouse = getattr(page, "mouse", None)
        if mouse is None:
            return _input_error("no_pointer", "page has no mouse")
        x, y = mapped["x"], mapped["y"]
        try:
            if kind == "click":
                mouse.click(x, y)
            elif kind == "move":
                mouse.move(x, y)
            elif kind == "down":
                mouse.move(x, y)
                mouse.down()
            else:
                mouse.move(x, y)
                mouse.up()
        except Exception as exc:  # noqa: BLE001
            return _input_error("input_failed", _clean_text(str(exc), 200))
        reply = {
            **base,
            "ok": True,
            "x": x,
            "y": y,
            "node_id": mapped["node_id"],
            "rel_x": mapped["rel_x"],
            "rel_y": mapped["rel_y"],
            "mode": "trusted",
        }
        if human:
            reply["human_lease"] = True
            reply["mapping"] = mapping
            reply["node_id_ignored"] = ignore_node
            reply["guards"] = {"frame_box": True, "parent_hit": True}
            reply["diagnostics"] = _human_input_diagnostics(report, mapping)
        return reply

    keyboard = getattr(page, "keyboard", None)
    if keyboard is None:
        return _input_error("no_keyboard", "page has no keyboard")
    node_id = event.get("node_id")
    if not isinstance(node_id, str) or not node_id:
        return _input_error(
            "focus_required",
            "key/text requires the node_id whose focus is being targeted",
        )
    if kind == "key":
        key = event.get("key")
        if not isinstance(key, str) or not KEY_RE.fullmatch(key):
            if key == " ":
                key = "Space"
            else:
                return _input_error(
                    "bad_key", "key must be a short Playwright key name"
                )
        probe, probe_error = _probe_target(page, surface, node_id)
        if probe_error is not None:
            probe_error["surface_id"] = base["surface_id"]
            return probe_error
        assert probe is not None
        if probe.get("found") is not True:
            return _input_error("node_not_found",
                                "target node disappeared before key input")
        if not _focus_allowed(probe):
            error = _input_error(
                "focus_required",
                "the document/frame is not focused on this node "
                "(html/body are never a keyboard channel); "
                "click the field in the mirror first",
            )
            error["surface_id"] = base["surface_id"]
            return error
        try:
            keyboard.press(key)
        except Exception as exc:  # noqa: BLE001
            return _input_error("input_failed", _clean_text(str(exc), 200))
        return {**base, "ok": True, "key": key, "mode": "trusted"}

    text = event.get("text")
    if not isinstance(text, str):
        return _input_error("bad_text", "text must be a string")
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    if not text.strip():
        return _input_error("bad_text", "text is empty")
    if len(text) > MAX_TEXT_INPUT:
        return _input_error(
            "text_too_long", f"text is limited to {MAX_TEXT_INPUT} characters"
        )
    probe, probe_error = _probe_target(page, surface, node_id)
    if probe_error is not None:
        probe_error["surface_id"] = base["surface_id"]
        return probe_error
    assert probe is not None
    if probe.get("found") is not True:
        return _input_error("node_not_found",
                            "target node disappeared before text input")
    if not _focus_allowed(probe):
        error = _input_error(
            "focus_required",
            "the document/frame is not focused on this node "
            "(html/body are never a keyboard channel); "
            "click the field in the mirror first",
        )
        error["surface_id"] = base["surface_id"]
        return error
    try:
        keyboard.type(text)
    except Exception as exc:  # noqa: BLE001
        return _input_error("input_failed", _clean_text(str(exc), 200))
    return {**base, "ok": True, "chars": len(text), "mode": "trusted"}


def _fresh_event_surface(
    page: object,
    event: dict[str, Any],
    *,
    max_nodes: int,
    max_depth: int,
) -> tuple[
    object | None,
    int | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
]:
    """Resolve the event frame and capture a fresh surface from it."""
    explicit_frame = (
        event.get("frame_id") is not None
        or event.get("frame_index") is not None
    )
    frame = None
    index: int | None = None
    try:
        frame, index = resolve_frame(
            page, event.get("frame_id"), event.get("frame_index")
        )
    except FrameResolutionError as exc:
        if explicit_frame:
            return None, None, None, _input_error(
                exc.code, _clean_text(str(exc), 200)
            )
    if frame is None:
        try:
            discovered = discover_frames(page, include_hidden=True)
        except Exception as exc:  # noqa: BLE001
            return None, None, None, _input_error(
                "frame_not_found", _clean_text(str(exc), 200)
            )
        last_error: dict[str, Any] | None = None
        for row in discovered.get("frames", []):
            if not row.get("visible") or row.get("box") is None:
                continue
            try:
                frame, index = resolve_frame(page, row["frame_id"], None)
                break
            except FrameResolutionError as exc:
                # A shaky/unavailable sibling is skipped; the next candidate
                # may still be a stable widget.  Never turn one 0x0 or
                # mid-animation frame into the end of discovery.
                last_error = _input_error(exc.code, _clean_text(str(exc), 200))
                continue
        if frame is None and last_error is not None:
            return None, None, None, last_error
    if frame is None or index is None:
        return None, None, None, _input_error(
            "frame_not_found",
            "no visible challenge frame matches frame_id/frame_index",
        )
    try:
        surface = capture_surface(
            page,
            frame,
            frame_id=f"frame-{index}",
            frame_index=index,
            max_nodes=max_nodes,
            max_depth=max_depth,
        )
    except FrameResolutionError as exc:
        return None, None, None, _input_error(
            exc.code, _clean_text(str(exc), 200)
        )
    except ValueError as exc:
        return None, None, None, _input_error(
            "surface_failed", _clean_text(str(exc), 200)
        )
    except Exception as exc:  # noqa: BLE001
        return None, None, None, _input_error(
            "surface_failed", _clean_text(str(exc), 200)
        )
    return frame, index, surface, None


def apply_input_from_page(
    page: object,
    event: object,
    *,
    max_nodes: int = MAX_NODES,
    max_depth: int = MAX_DEPTH,
    human: bool = False,
    stale_node: bool = False,
) -> dict[str, Any]:
    """Resolve the frame, take a fresh surface and apply one mirror event.

    Re-capturing instead of trusting a cached node rect means a scrolled or
    re-laid-out widget cannot make the click land on a stale coordinate.  On
    the direct agent path a node that disappeared is ``node_not_found``.  The
    human lease may additionally fall back to ``frame_rel_x``/``frame_rel_y``
    (see :func:`apply_input`); its stale-surface tolerance is limited to
    events that carry that frame-relative point.
    """
    if not isinstance(event, dict):
        return _input_error("bad_event", "event must be an object")
    requested_surface = event.get("surface_id")
    if not isinstance(requested_surface, str) or not requested_surface:
        return _input_error(
            "surface_required",
            "challenge-input requires the surface_id of a captured surface",
        )
    frame, index, surface, error = _fresh_event_surface(
        page, event, max_nodes=max_nodes, max_depth=max_depth
    )
    if error is not None:
        return error
    assert frame is not None and index is not None and surface is not None
    stale_event = requested_surface != surface.get("surface_id")
    if requested_surface != surface.get("surface_id"):
        has_frame_rel = (
            isinstance(event.get("frame_rel_x"), (int, float))
            and not isinstance(event.get("frame_rel_x"), bool)
            and isinstance(event.get("frame_rel_y"), (int, float))
            and not isinstance(event.get("frame_rel_y"), bool)
        )
        kind = str(event.get("kind") or "").strip().lower()
        if not (human and has_frame_rel and kind in HUMAN_POINTER_KINDS):
            return _input_error(
                "stale_surface",
                "surface_id does not match the current challenge surface",
            )
    prepared = dict(event)
    prepared["frame_id"] = f"frame-{index}"
    prepared["frame_index"] = index
    reply = apply_input(
        page, surface, prepared, human=human, stale_node=stale_node
    )
    if stale_event and isinstance(reply, dict) and reply.get("ok") is True:
        reply["stale_surface_tolerated"] = True
    return reply


def inspect_target_from_page(
    page: object,
    event: object,
    *,
    max_nodes: int = MAX_NODES,
    max_depth: int = MAX_DEPTH,
) -> dict[str, Any]:
    """Read-only target/overlay report for one ``(frame, node, rel)`` point.

    The surface is captured fresh, exactly like the input path, so a stale
    node id or a moved overlay cannot be reported from cached geometry.  No
    mouse/key event is sent and no surface lease is consumed.
    """
    if not isinstance(event, dict):
        return _input_error("bad_event", "event must be an object")
    node_id = event.get("node_id")
    if not isinstance(node_id, str) or not node_id:
        return _input_error(
            "node_id_required",
            "challenge-target requires the node_id to inspect",
        )
    frame, index, surface, error = _fresh_event_surface(
        page, event, max_nodes=max_nodes, max_depth=max_depth
    )
    if error is not None:
        return error
    assert frame is not None and index is not None and surface is not None
    requested_surface = event.get("surface_id")
    if (
        isinstance(requested_surface, str)
        and requested_surface
        and requested_surface != surface.get("surface_id")
    ):
        return _input_error(
            "stale_surface",
            "surface_id does not match the current challenge surface",
        )
    report = inspect_target(
        frame, surface, node_id, event.get("rel_x"), event.get("rel_y")
    )
    report["frame_id"] = surface.get("frame_id")
    report["frame_index"] = index
    report["surface_id"] = surface.get("surface_id")
    return report


# ---------------------------------------------------------------------------
# Loopback mirror client
# ---------------------------------------------------------------------------

MIRROR_CSS = """
:host { all: initial; display: block; }
* { box-sizing: border-box; }
.wrap {
  font: 13px/1.35 system-ui, -apple-system, "Segoe UI", sans-serif;
  color: #e6e8ec; background: #101318; border: 1px solid #2a303b;
  border-radius: 10px; overflow: hidden; width: min(720px, 96vw);
}
.bar {
  display: flex; flex-wrap: wrap; gap: 6px; align-items: center;
  padding: 8px; background: #171c24; border-bottom: 1px solid #2a303b;
}
.bar strong { font-size: 12px; letter-spacing: .04em; color: #9aa4b2; }
.bar input[type=text] {
  flex: 1 1 160px; min-width: 120px; background: #0c0f14; color: #e6e8ec;
  border: 1px solid #333c4a; border-radius: 6px; padding: 5px 7px;
}
.bar select, .bar button {
  background: #202733; color: #e6e8ec; border: 1px solid #333c4a;
  border-radius: 6px; padding: 5px 8px; font: inherit;
}
.bar button { cursor: pointer; }
.bar button:hover { background: #2a3443; }
.stage {
  position: relative; margin: 8px; background: #fff; overflow: hidden;
  outline: 1px dashed #3a4352; max-width: 100%;
}
.node { position: absolute; overflow: hidden; pointer-events: none; }
.node .text { white-space: pre-wrap; overflow-wrap: anywhere; }
.node.opaque {
  display: flex; align-items: center; justify-content: center;
  background: repeating-linear-gradient(45deg, #ddd 0 6px, #c9c9c9 6px 12px);
  color: #444; font-size: 11px; text-align: center;
}
.node.textured { background: transparent; }
.node.textured img.texture {
  position: absolute; display: block; object-fit: contain;
  image-rendering: auto; pointer-events: none;
}
.overlay {
  position: absolute; inset: 0; cursor: crosshair; touch-action: none;
  background: transparent;
}
.status {
  padding: 7px 9px; min-height: 1.6em; color: #9aa4b2;
  border-top: 1px solid #2a303b; background: #12161d;
  white-space: pre-wrap; overflow-wrap: anywhere;
}
.legend { padding: 0 9px 7px; color: #737e8d; font-size: 11px; }
"""

_CLIENT_JS = r"""
(function () {
  "use strict";
  var host = document.getElementById("mirror");
  if (!host || !host.attachShadow) return;
  var dataNode = document.getElementById("surface-data");
  var surface = {};
  try { surface = JSON.parse((dataNode && dataNode.textContent) || "{}"); } catch (e) { surface = {}; }
  // The server's monotonic surface generation.  A texture response carries
  // the revision it was captured for; a mismatch is discarded instead of
  // painting old canvas pixels over a newer surface.
  var surfaceRev = Number(surface.surface_rev) || 0;
  var readOnly = host.getAttribute("data-readonly") === "1";
  var inputPath = host.getAttribute("data-input-path") || "";
  var texturePath = host.getAttribute("data-texture-path") || "";
  var textureFps = Math.max(0.1, Math.min(10, Number(host.getAttribute("data-texture-fps")) || 4));

  var shadow = host.attachShadow({mode: "open"});
  var style = document.createElement("style");
  style.textContent = %CSS%;
  shadow.appendChild(style);

  var wrap = document.createElement("div"); wrap.className = "wrap";
  var bar = document.createElement("div"); bar.className = "bar";
  var title = document.createElement("strong"); title.textContent = "CHALLENGE MIRROR";
  var keySelect = document.createElement("select");
  ["Enter","Tab","Escape","Backspace","ArrowUp","ArrowDown","ArrowLeft","ArrowRight","Space"].forEach(function (k) {
    var o = document.createElement("option"); o.value = k; o.textContent = k; keySelect.appendChild(o);
  });
  var keyButton = document.createElement("button"); keyButton.type = "button"; keyButton.textContent = "Send key";
  var textInput = document.createElement("input"); textInput.type = "text"; textInput.placeholder = "type text for the focused field";
  textInput.autocomplete = "off"; textInput.spellcheck = false;
  var textButton = document.createElement("button"); textButton.type = "button"; textButton.textContent = "Send text";
  bar.appendChild(title); bar.appendChild(keySelect); bar.appendChild(keyButton);
  bar.appendChild(textInput); bar.appendChild(textButton);
  wrap.appendChild(bar);

  var stage = document.createElement("div"); stage.className = "stage";
  wrap.appendChild(stage);
  var overlay = document.createElement("div"); overlay.className = "overlay";
  var status = document.createElement("div"); status.className = "status";
  status.textContent = readOnly ? "read-only surface (no input endpoint)" : "click in the mirror; drag for pointer moves";
  wrap.appendChild(status);
  var legend = document.createElement("div"); legend.className = "legend";
  legend.textContent = "Canvas/video/closed-shadow content is composited as a bounded texture. No challenge script runs here.";
  wrap.appendChild(legend);
  shadow.appendChild(wrap);

  // One projection for drawing and hit-testing:
  //   stage = shift + (localRect - localOrigin) * scale
  // The :root box is already top-level; no ancestor/border offset is added.
  var frame = {x: 0, y: 0, w: 1, h: 1};
  var origin = frame;
  var scaleX = 1, scaleY = 1;
  var shiftX = 0, shiftY = 0;
  var baseX = 0, baseY = 0;
  var flat = [];
  var nodeEls = {};
  var lastNodeId = null;
  var press = null;
  var dragging = false;
  var lastMoveAt = 0;
  var textureTimer = null;
  var textureBusy = false;
  var textureErrors = 0;
  var textureCursor = 0;
  var textureStopped = false;
  var refreshTimers = [];

  function walk(list, depth) {
    if (!Array.isArray(list)) return;
    list.forEach(function (node) {
      if (!node || typeof node !== "object") return;
      flat.push({node: node, depth: depth});
      walk(node.children, depth + 1);
    });
  }

  function applyStyle(el, st) {
    if (!st || typeof st !== "object") return;
    if (st.color) el.style.color = st.color;
    if (st.backgroundColor) el.style.backgroundColor = st.backgroundColor;
    if (st.borderColor) el.style.borderColor = st.borderColor;
    if (st.borderWidth) el.style.borderWidth = st.borderWidth;
    if (st.borderStyle) el.style.borderStyle = st.borderStyle;
    if (st.borderRadius) el.style.borderRadius = st.borderRadius;
    if (st.fontSize) el.style.fontSize = st.fontSize;
    if (st.fontWeight) el.style.fontWeight = st.fontWeight;
    if (st.fontFamily) el.style.fontFamily = st.fontFamily;
    if (st.textAlign) el.style.textAlign = st.textAlign;
    if (st.textDecorationLine) el.style.textDecorationLine = st.textDecorationLine;
    if (st.boxShadow) el.style.boxShadow = st.boxShadow;
    if (st.opacity) el.style.opacity = st.opacity;
    if (st.display === "none" || st.visibility === "hidden" || st.visibility === "collapse") {
      el.style.display = "none";
    }
  }

  function hostLabel(url) {
    if (!url || url === "<asset>") return "asset";
    try { return new URL(url, "http://127.0.0.1/").host || "asset"; } catch (e) { return "asset"; }
  }

  function project() {
    frame = surface.frame_box || {x: 0, y: 0, w: 1, h: 1};
    origin = surface.frame_root_box || frame;
    var sc = surface.frame_scale || {x: 1, y: 1};
    scaleX = Math.max(0.05, Math.min(20, Number(sc.x) || 1));
    scaleY = Math.max(0.05, Math.min(20, Number(sc.y) || 1));
    shiftX = (Number(origin.x) || 0) - (Number(frame.x) || 0);
    shiftY = (Number(origin.y) || 0) - (Number(frame.y) || 0);
    var lo = surface.frame_local_origin || {x: 0, y: 0};
    baseX = Number(lo.x) || 0;
    baseY = Number(lo.y) || 0;
    stage.style.width = Math.max(1, Math.round(Number(frame.w) || 1)) + "px";
    stage.style.height = Math.max(1, Math.round(Number(frame.h) || 1)) + "px";
  }

  // Keyed DOM patch.  A surface update must not destroy the overlay, the
  // toolbar or a node element that still exists: a drag keeps its pointer
  // capture, the key/text toolbar keeps focus, and a texture image keeps its
  // decoded pixels until the rev-matched refresh replaces them.
  function nodeClassName(node) {
    if (node.opaque && node.texture &&
        typeof node.texture.data_url === "string") {
      return "node textured";
    }
    if (node.opaque) return "node opaque";
    if (node.tag === "img" && node.attrs && node.attrs.src) return "node image";
    return "node";
  }

  function createNodeEl(node) {
    var el = document.createElement("div");
    el.className = nodeClassName(node);
    el.setAttribute("data-node-id", String(node.node_id));
    return el;
  }

  function setNodeText(el, text) {
    var span = el.querySelector("span.text");
    if (!span) {
      for (var i = el.childNodes.length - 1; i >= 0; i -= 1) {
        var child = el.childNodes[i];
        if (child.nodeType === 1 && child.className === "texture") continue;
        el.removeChild(child);
      }
      span = document.createElement("span");
      span.className = "text";
      el.appendChild(span);
    }
    if (span.textContent !== text) span.textContent = text;
  }

  function updateNodeEl(el, node) {
    var rect = node.rect || {};
    el.removeAttribute("style");
    el.className = nodeClassName(node);
    el.style.left = ((Number(rect.x) - baseX) * scaleX + shiftX) + "px";
    el.style.top = ((Number(rect.y) - baseY) * scaleY + shiftY) + "px";
    el.style.width = Math.max(0, (Number(rect.w) || 0) * scaleX) + "px";
    el.style.height = Math.max(0, (Number(rect.h) || 0) * scaleY) + "px";
    applyStyle(el, node.style);
    var img = el.querySelector("img.texture");
    var textured = node.opaque && node.texture &&
      typeof node.texture.data_url === "string";
    if (textured) {
      for (var i = el.childNodes.length - 1; i >= 0; i -= 1) {
        if (el.childNodes[i] !== img) el.removeChild(el.childNodes[i]);
      }
      if (!img) {
        img = document.createElement("img");
        img.className = "texture";
        img.alt = "";
        img.draggable = false;
        el.appendChild(img);
      }
      positionTexture(img, node.texture);
      if (img.getAttribute("src") !== node.texture.data_url) {
        img.setAttribute("src", node.texture.data_url);
      }
      el.title = node.texture_error ? "texture: " + node.texture_error : "";
      return;
    }
    if (img) el.removeChild(img);
    if (node.opaque) {
      el.textContent = "opaque: " + node.opaque +
        (node.texture_error ? " (" + node.texture_error + ")" : "");
      el.title = "";
    } else if (node.tag === "img" && node.attrs && node.attrs.src) {
      el.textContent = "image: " + hostLabel(node.attrs.src);
      el.style.background = "#f2f2f2";
      el.style.color = "#555";
      el.style.fontSize = "11px";
      el.style.display = "flex";
      el.style.alignItems = "center";
      el.style.justifyContent = "center";
      el.title = "";
    } else if (node.text) {
      setNodeText(el, node.text);
      el.title = "";
    } else {
      while (el.firstChild) el.removeChild(el.firstChild);
      el.title = "";
    }
  }

  function patchStage() {
    // The overlay must be a child before insertBefore() can anchor on it on
    // the very first render.
    if (overlay.parentNode !== stage) stage.appendChild(overlay);
    flat = [];
    walk(surface.nodes || [], 0);
    flat.sort(function (a, b) { return a.depth - b.depth; });
    var wanted = {};
    flat.forEach(function (entry) {
      wanted[String(entry.node.node_id)] = true;
    });
    Object.keys(nodeEls).forEach(function (id) {
      if (wanted[id]) return;
      var gone = nodeEls[id];
      if (gone && gone.parentNode === stage) stage.removeChild(gone);
      delete nodeEls[id];
    });
    var cursor = stage.firstChild;
    flat.forEach(function (entry) {
      var node = entry.node;
      var id = String(node.node_id);
      var el = nodeEls[id];
      if (!el) {
        el = createNodeEl(node);
        nodeEls[id] = el;
      }
      el.__node = node;
      updateNodeEl(el, node);
      if (cursor === el) {
        cursor = el.nextSibling;
      } else {
        stage.insertBefore(el, cursor);
      }
    });
    // The overlay is never recreated: it owns the pointer capture.
    if (stage.lastChild !== overlay) stage.appendChild(overlay);
  }

  // A texture is the node's *visible clip*, not the whole node.  Place it at
  // the clip offset inside the node and at its own size; never stretch the
  // image over the full node box.  ``texture.w/h`` are viewport CSS pixels,
  // ``clip_offset``/``clip_size`` are the node's own CSS pixels.
  function positionTexture(img, texture) {
    var off = (texture && texture.clip_offset) || {x: 0, y: 0};
    var size = (texture && texture.clip_size) || {};
    var left = (Number(off.x) || 0) * scaleX;
    var top = (Number(off.y) || 0) * scaleY;
    var width = Number(texture && texture.w);
    var height = Number(texture && texture.h);
    if (!isFinite(width) || width <= 0) {
      width = (Number(size.w) || 0) * scaleX;
    }
    if (!isFinite(height) || height <= 0) {
      height = (Number(size.h) || 0) * scaleY;
    }
    img.style.left = left + "px";
    img.style.top = top + "px";
    img.style.width = Math.max(1, width) + "px";
    img.style.height = Math.max(1, height) + "px";
  }

  // After an input the daemon returns a DOM-only surface (no textures, so a
  // click never waits for screenshots).  Keep the texture of a node whose
  // geometry did not change; otherwise the placeholder shows until the next
  // refresh.
  function sameRect(first, second) {
    if (!first || !second) return false;
    var keys = ["x", "y", "w", "h"];
    for (var i = 0; i < keys.length; i += 1) {
      var key = keys[i];
      if (Math.abs((Number(first[key]) || 0) - (Number(second[key]) || 0)) > 0.5) {
        return false;
      }
    }
    return true;
  }

  function textureFits(texture, rect) {
    if (!texture || !texture.clip_offset || !texture.clip_size) return true;
    var off = texture.clip_offset;
    var size = texture.clip_size;
    var limitX = (Number(rect.w) || 0) + 0.5;
    var limitY = (Number(rect.h) || 0) + 0.5;
    return (Number(off.x) || 0) + (Number(size.w) || 0) <= limitX &&
      (Number(off.y) || 0) + (Number(size.h) || 0) <= limitY;
  }

  function carryTextures(list, previous) {
    if (!Array.isArray(list)) return;
    list.forEach(function (node) {
      if (!node || typeof node !== "object") return;
      if (node.opaque && !node.texture) {
        var prev = previous[String(node.node_id)];
        if (prev && sameRect(prev.rect, node.rect) &&
            textureFits(prev.texture, node.rect || {})) {
          node.texture = prev.texture;
          delete node.texture_error;
        }
      }
      carryTextures(node.children, previous);
    });
  }

  function applySurface(next) {
    if (!next || typeof next !== "object" || !Array.isArray(next.nodes)) return false;
    var previous = {};
    flat.forEach(function (entry) {
      var node = entry.node;
      if (node && node.texture) {
        previous[String(node.node_id)] = {
          texture: node.texture, rect: node.rect || {}
        };
      }
    });
    carryTextures(next.nodes, previous);
    var previousSurface = surface;
    var previousRev = surfaceRev;
    surface = next;
    var rev = Number(next.surface_rev);
    if (!isFinite(rev) || rev < 0) rev = surfaceRev + 1;
    surfaceRev = rev;
    textureCursor = 0;
    textureStopped = false;
    textureErrors = 0;
    try {
      project();
      patchStage();
    } catch (e) {
      // Transactional update: a malformed patch leaves the previous DOM and
      // projection intact instead of a half-applied surface.
      surface = previousSurface;
      surfaceRev = previousRev;
      try { project(); patchStage(); } catch (e2) {}
      return false;
    }
    // An in-flight drag keeps its press and pointer capture; only a toolbar
    // target that no longer exists is cleared.
    if (lastNodeId && !nodeEls[String(lastNodeId)]) lastNodeId = null;
    scheduleTextures();
    return true;
  }

  project();
  patchStage();

  // Bounded texture refresh.  Only nodes that are opaque, visible in the
  // mirror viewport and still retryable are polled, one request at a time at
  // ``textureFps``.  A closed/read-only mirror has no texture path and never
  // polls; ``pagehide`` stops the timer for good.
  var TEXTURE_PERMANENT = {
    "texture_too_large": 1, "texture_limit": 1, "texture_unavailable": 1,
    "texture_invalid": 1, "texture_offscreen": 1
  };

  function textureCandidates() {
    var found = [];
    if (!texturePath) return found;
    var stageBox = stage.getBoundingClientRect();
    var viewW = window.innerWidth || 0;
    var viewH = window.innerHeight || 0;
    for (var i = 0; i < flat.length; i += 1) {
      var node = flat[i].node;
      if (!node.opaque) continue;
      if (node.texture_error && TEXTURE_PERMANENT[node.texture_error]) continue;
      var el = nodeEls[String(node.node_id)];
      if (!el) continue;
      var r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) continue;
      if (r.bottom <= 0 || r.right <= 0 || r.top >= viewH || r.left >= viewW) continue;
      if (r.bottom <= stageBox.top || r.top >= stageBox.bottom ||
          r.right <= stageBox.left || r.left >= stageBox.right) continue;
      found.push(node);
    }
    return found;
  }

  function scheduleTextures() {
    if (textureStopped || readOnly || !texturePath) return;
    if (textureTimer !== null) clearTimeout(textureTimer);
    textureTimer = setTimeout(tickTextures,
      Math.max(120, Math.round(1000 / textureFps)));
  }

  function forceTextures() {
    // Mark every opaque node for one immediate refresh; the flag is cleared
    // by the next success/failure so this never becomes a busy loop.
    flat.forEach(function (entry) {
      if (entry.node && entry.node.opaque) entry.node.__force = true;
    });
  }

  function refreshAfterInput() {
    textureCursor = 0;
    forceTextures();
    while (refreshTimers.length) clearTimeout(refreshTimers.pop());
    // Two one-shot ticks: right after the event (60 ms) and after the
    // widget's transition (300 ms).  The fps-bounded timer remains the
    // long-term loop, so this never turns into an unbounded FPS pump.
    [60, 300].forEach(function (delay) {
      refreshTimers.push(setTimeout(function () {
        if (textureStopped || readOnly || !texturePath) return;
        if (document.visibilityState === "hidden") return;
        if (textureBusy) { scheduleTextures(); return; }
        tickTextures();
      }, delay));
    });
  }

  function tickTextures() {
    textureTimer = null;
    if (textureStopped || readOnly || !texturePath) return;
    if (document.visibilityState === "hidden") return;  // no timer while hidden
    if (textureBusy) { scheduleTextures(); return; }
    var list = textureCandidates();
    if (!list.length) { scheduleTextures(); return; }
    var forced = null;
    for (var i = 0; i < list.length; i += 1) {
      if (list[i].__force) { forced = list[i]; break; }
    }
    var node = forced || list[textureCursor % list.length];
    if (!forced) textureCursor += 1;
    fetchTexture(node);
  }

  function markTextured(node, texture) {
    node.texture = texture;
    delete node.texture_error;
    node.__texFails = 0;
    node.__force = false;
    node.__rev = surfaceRev;
    var el = nodeEls[String(node.node_id)];
    if (!el) return;
    var img = el.querySelector("img.texture");
    if (!img) {
      el.className = String(el.className).replace(/\bopaque\b/g, "").trim();
      el.className += " textured";
      el.textContent = "";
      el.title = "";
      img = document.createElement("img");
      img.className = "texture";
      img.alt = "";
      img.draggable = false;
      el.appendChild(img);
    }
    positionTexture(img, texture);
    img.src = texture.data_url;
  }

  function stopTextures(reason) {
    textureStopped = true;
    if (textureTimer !== null) {
      clearTimeout(textureTimer);
      textureTimer = null;
    }
    if (reason) setStatus(reason);
  }

  function fetchTexture(node) {
    textureBusy = true;
    var url = texturePath + "?node_id=" + encodeURIComponent(String(node.node_id));
    if (surface.surface_id) {
      url += "&surface_id=" + encodeURIComponent(String(surface.surface_id));
    }
    url += "&rev=" + encodeURIComponent(String(surfaceRev));
    fetch(url, {credentials: "omit", cache: "no-store"}).then(function (response) {
      return response.json().then(function (body) {
        return {status: response.status, body: body};
      });
    }).then(function (result) {
      textureBusy = false;
      var body = (result && result.body) || {};
      if (body.surface && applySurface(body.surface)) {
        textureErrors = 0;
        scheduleTextures();
        return;
      }
      if (body.ok && body.texture && typeof body.texture.data_url === "string") {
        var replyRev = body.surface_rev;
        if (replyRev !== undefined && replyRev !== null) {
          if (Number(replyRev) < surfaceRev) {
            // Captured for an older surface generation: the node may have
            // moved or changed content.  Never paint it over the newer DOM.
            node.__force = false;
            textureErrors = 0;
            scheduleTextures();
            return;
          }
          if (Number(replyRev) > surfaceRev) {
            // The host regenerated the same DOM (same surface_id) without
            // sending a new body; adopt its generation so later textures are
            // not discarded forever.
            surfaceRev = Number(replyRev);
          }
        }
        markTextured(node, body.texture);
        textureErrors = 0;
      } else if (result.status === 429 || body.error_code === "texture_rate_limited") {
        node.__force = false;
        textureErrors = 0;
      } else if (result.status === 400 && body.texture_error) {
        // A per-node capture failure is fail closed for that node only.
        node.texture_error = String(body.texture_error);
        node.__texFails = (node.__texFails || 0) + 1;
        if (node.__texFails >= 3) {
          // Stop polling a node that keeps failing; it stays a placeholder.
          node.texture_error = "texture_unavailable";
        }
        textureErrors = 0;
      } else {
        node.__force = false;
        textureErrors += 1;
        if (textureErrors >= 5) {
          stopTextures("texture refresh paused: " +
            String(body.error || body.error_code || "endpoint error"));
          return;
        }
      }
      scheduleTextures();
    }).catch(function () {
      textureBusy = false;
      node.__force = false;
      textureErrors += 1;
      if (textureErrors >= 5) {
        stopTextures("texture refresh paused: endpoint unreachable");
        return;
      }
      scheduleTextures();
    });
  }

  window.addEventListener("pagehide", function () { stopTextures(""); });
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") scheduleTextures();
  });
  scheduleTextures();

  function nodeAt(x, y) {
    for (var i = flat.length - 1; i >= 0; i -= 1) {
      var node = flat[i].node;
      var st = node.style || {};
      if (st.display === "none" || st.visibility === "hidden" || st.visibility === "collapse") continue;
      var op = Number(st.opacity);
      if (isFinite(op) && op <= 0.01) continue;
      var r = node.rect || {};
      var w = Number(r.w) || 0, h = Number(r.h) || 0;
      if (w <= 0 || h <= 0) continue;
      // Inverse of the drawing projection above: the event sends local CSS
      // pixels, so map_point applies the scale exactly once.
      var localX = ((x - shiftX) / scaleX + baseX) - Number(r.x);
      var localY = ((y - shiftY) / scaleY + baseY) - Number(r.y);
      if (localX >= 0 && localY >= 0 && localX <= w && localY <= h) {
        // Only the *visible clip* of a textured node is clickable.  A point
        // inside the node but outside its clip has no image; stop here
        // instead of falling through to an ancestor that would turn the same
        // point into input anyway (fail closed).
        if (!insideVisibleClip(node, localX, localY)) return null;
        return {node: node, relX: localX, relY: localY};
      }
    }
    return null;
  }

  function insideVisibleClip(node, localX, localY) {
    var texture = node.texture;
    if (!texture || !texture.clip_offset || !texture.clip_size) return true;
    var clipOff = texture.clip_offset;
    var size = texture.clip_size;
    var ox = Number(clipOff.x) || 0;
    var oy = Number(clipOff.y) || 0;
    var cw = Number(size.w) || 0;
    var ch = Number(size.h) || 0;
    if (cw <= 0 || ch <= 0) return true;
    return localX >= ox && localY >= oy &&
      localX <= ox + cw && localY <= oy + ch;
  }

  function setStatus(text) { status.textContent = String(text).slice(0, 500); }

  function send(payload) {
    if (readOnly || !inputPath) { setStatus("read-only surface (no input endpoint)"); return; }
    payload.surface_id = surface.surface_id;
    if (surface.frame_id && !payload.frame_id) payload.frame_id = surface.frame_id;
    fetch(inputPath, {
      method: "POST",
      credentials: "omit",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload)
    }).then(function (response) {
      return response.json().then(function (body) { return {ok: response.ok, body: body}; });
    }).then(function (result) {
      var body = (result && result.body) || {};
      var changed = !!(body.surface && applySurface(body.surface));
      if (result.ok && body.ok) {
        if (body.surface_id) surface.surface_id = body.surface_id;
        var note = changed ? " (surface updated)" : "";
        if (body.node_id_ignored) note += " (frame point)";
        setStatus("sent " + payload.kind +
                  (payload.node_id ? " on " + payload.node_id : "") +
                  " at " + String(body.x == null ? "" : body.x + "," + body.y) +
                  " r" + String(surfaceRev) + note);
        // A click may have changed the widget (Skip -> Weiter, new step, an
        // animated canvas).  Refresh the DOM-bearing textures right away and
        // once more after the transition, instead of waiting a full FPS tick.
        refreshAfterInput();
      } else {
        var code = String(body.error_code || "");
        var message = String(body.error || "unknown error");
        if (code === "target_covered" || code === "target_disabled") {
          var targetText = (body.target && body.target.text)
            ? String(body.target.text) : "";
          var hint;
          if (code === "target_covered") {
            hint = "target covered by " +
              String(body.covered_by || "an overlay");
            if (targetText) hint += " (target: " + targetText + ")";
          } else {
            hint = "target disabled" +
              (targetText ? ": " + targetText : "");
          }
          if (body.suggested_action) {
            hint += " - " + String(body.suggested_action);
          }
          if (body.skip_node_id) {
            hint += " (skip node " + String(body.skip_node_id) + ")";
          }
          message = hint + "; " + message;
        }
        setStatus((changed ? "surface updated - " : "") +
                  (code === "stale_surface" ? "surface stale: " : "input rejected: ") + message);
        if (changed) refreshAfterInput();
      }
    }).catch(function () {
      setStatus("input endpoint unreachable");
    });
  }

  function eventFor(hit, kind, x, y) {
    return {kind: kind, node_id: hit.node.node_id,
            rel_x: Math.round(hit.relX * 100) / 100,
            rel_y: Math.round(hit.relY * 100) / 100,
            frame_rel_x: Math.round(x * 100) / 100,
            frame_rel_y: Math.round(y * 100) / 100};
  }

  overlay.addEventListener("pointerdown", function (ev) {
    if (readOnly) return;
    var box = overlay.getBoundingClientRect();
    var x = ev.clientX - box.left, y = ev.clientY - box.top;
    var hit = nodeAt(x, y);
    if (!hit) { setStatus("no snapshot node at this point"); return; }
    lastNodeId = hit.node.node_id;
    press = {hit: hit, x: x, y: y, t: Date.now()};
    dragging = false;
    try { overlay.setPointerCapture(ev.pointerId); } catch (e) {}
    ev.preventDefault();
  });

  overlay.addEventListener("pointermove", function (ev) {
    if (!press || readOnly) return;
    var box = overlay.getBoundingClientRect();
    var x = ev.clientX - box.left, y = ev.clientY - box.top;
    var dx = x - press.x, dy = y - press.y;
    if (!dragging && Math.sqrt(dx * dx + dy * dy) < 5) return;
    if (!dragging) {
      dragging = true;
      send(eventFor(press.hit, "down", x, y));
    }
    var now = Date.now();
    if (now - lastMoveAt < 40) return;
    lastMoveAt = now;
    var hit = nodeAt(x, y) || press.hit;
    send(eventFor(hit, "move", x, y));
    ev.preventDefault();
  });

  overlay.addEventListener("pointerup", function (ev) {
    if (!press || readOnly) { press = null; return; }
    var box = overlay.getBoundingClientRect();
    var x = ev.clientX - box.left, y = ev.clientY - box.top;
    var hit = nodeAt(x, y) || press.hit;
    if (dragging) {
      send(eventFor(hit, "up", x, y));
    } else {
      send(eventFor(press.hit, "click", x, y));
    }
    press = null;
    dragging = false;
    ev.preventDefault();
  });

  overlay.addEventListener("pointercancel", function () {
    if (press && dragging && !readOnly) {
      var hit = press.hit;
      send(eventFor(hit, "up", press.x, press.y));
    }
    press = null;
    dragging = false;
  });

  keyButton.addEventListener("click", function () {
    var payload = {kind: "key", key: keySelect.value};
    if (lastNodeId) payload.node_id = lastNodeId;
    send(payload);
  });
  textButton.addEventListener("click", function () {
    var text = textInput.value;
    if (!text) { setStatus("text is empty"); return; }
    var payload = {kind: "text", text: text};
    if (lastNodeId) payload.node_id = lastNodeId;
    send(payload);
  });
  textInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") {
      ev.preventDefault();
      textButton.click();
    }
  });
})();
"""


def _json_for_html(value: object) -> str:
    """JSON safe inside a ``<script type="application/json">`` element."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return (
        text.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _resanitize_surface(surface: dict[str, Any]) -> dict[str, Any]:
    """Re-apply the node sanitiser before rendering, even for a "clean" input.

    ``render_mirror_html`` is a public boundary: a caller may hand it a
    hand-built or older surface.  Node ids, text, attributes and styles are
    re-validated; the original ``surface_id`` is preserved so the client's
    stale check still refers to the surface the server knows.
    """
    raw = {
        "nodes": surface.get("nodes"),
        "viewport": surface.get("frame_viewport"),
        "truncated": surface.get("truncated") is True,
    }
    count = surface.get("node_count")
    max_nodes = MAX_NODES
    if isinstance(count, int) and not isinstance(count, bool):
        max_nodes = max(MAX_NODES, min(HARD_NODE_LIMIT, count))
    frame_index = surface.get("frame_index")
    cleaned = sanitize_surface(
        raw,
        frame_id=str(surface.get("frame_id") or "frame-0"),
        frame_url=surface.get("frame_url"),
        frame_box=surface.get("frame_box"),
        frame_root_box=surface.get("frame_root_box"),
        frame_scale=surface.get("frame_scale"),
        frame_local_origin=surface.get("frame_local_origin"),
        content_offset=surface.get("content_offset"),
        viewport=surface.get("viewport"),
        frame_index=(
            frame_index
            if isinstance(frame_index, int) and not isinstance(frame_index, bool)
            else None
        ),
        geometry_source=surface.get("source"),
        owner_chain=surface.get("owner_chain"),
        depth=surface.get("depth"),
        stable=surface.get("stable"),
        stable_samples=surface.get("stable_samples"),
        max_nodes=max_nodes,
    )
    original_id = surface.get("surface_id")
    if isinstance(original_id, str) and re.fullmatch(r"[0-9a-f]{8,64}", original_id):
        cleaned["surface_id"] = original_id
    bind = _sanitize_frame_bind(surface.get("frame_bind"))
    if bind is not None:
        cleaned["frame_bind"] = bind
    lease = surface.get("lease")
    if isinstance(lease, dict):
        cleaned["lease"] = lease
    # The mirror host's monotonic revision is not page data; it lets the
    # client reject a texture captured for an older DOM generation.
    rev = surface.get("surface_rev")
    if isinstance(rev, int) and not isinstance(rev, bool) and 0 <= rev <= 10**9:
        cleaned["surface_rev"] = rev
    return cleaned


def render_mirror_html(
    surface: dict[str, Any],
    *,
    input_path: str | None = "input",
    texture_path: str | None = None,
    texture_fps: float | None = None,
    title: str = "Challenge mirror",
) -> str:
    """Render a self-contained mirror page for *surface*.

    The snapshot is inert JSON.  The only JavaScript is this module's fixed
    client; no challenge script, no inline handler and no remote asset is
    copied from the page.  With ``input_path=None`` the page is read-only
    (useful for a saved HTML file), otherwise it posts to that relative path.

    ``texture_path`` enables the bounded texture refresh (one GET per visible
    opaque node, at ``texture_fps``); without it the client renders the
    textures embedded in the surface and never polls.  A texture is only ever
    a ``data:image/png`` from the compositor; CSP allows ``img-src data:`` and
    nothing else.
    """
    if not isinstance(surface, dict):
        raise ValueError("surface must be an object")
    surface = _resanitize_surface(surface)
    read_only = input_path is None
    data_path = html.escape("" if input_path is None else str(input_path), quote=True)
    data_readonly = "1" if read_only else "0"
    if read_only:
        texture_path = None
    data_texture = html.escape(
        "" if texture_path is None else str(texture_path), quote=True
    )
    settings = texture_config()
    if texture_fps is None:
        fps = settings["fps"]
    else:
        fps = normalize_texture_fps(texture_fps, settings["fps"])
    data_fps = f"{fps:g}"
    css = json.dumps(MIRROR_CSS)
    client = _CLIENT_JS.replace("%CSS%", css)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
html, body {{ margin: 0; padding: 0; background: #0b0d11; }}
body {{ display: flex; justify-content: center; padding: 14px; min-height: 100vh; }}
</style></head>
<body>
<div id="mirror" data-input-path="{data_path}" data-readonly="{data_readonly}" data-texture-path="{data_texture}" data-texture-fps="{data_fps}"></div>
<script id="surface-data" type="application/json">{_json_for_html(surface)}</script>
<script>{client}</script>
</body></html>"""


class Response(NamedTuple):
    status: int
    headers: dict[str, str]
    body: bytes


_HTML_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src "
        "'unsafe-inline'; img-src data:; connect-src 'self'; frame-src "
        "'none'; base-uri 'none'; form-action 'none'"
    ),
}
_JSON_HEADERS = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


def _header(headers: object, name: str) -> str:
    if not headers:
        return ""
    try:
        items = headers.items()  # type: ignore[attr-defined]
    except AttributeError:
        return ""
    for key, value in items:
        if str(key).lower() == name.lower():
            return str(value)
    return ""


def _host_is_loopback(headers: object) -> bool:
    host = _header(headers, "host").strip()
    if not host:
        return True  # in-process test; the socket is loopback anyway
    name = host.rsplit(":", 1)[0].strip("[]").lower()
    return name in LOOPBACK_HOSTS


def _origin_is_loopback(headers: object) -> bool:
    origin = _header(headers, "origin").strip()
    if not origin:
        return True
    try:
        parts = urlsplit(origin)
    except ValueError:
        return False
    return (
        parts.scheme == "http"
        and (parts.hostname or "").lower() in LOOPBACK_HOSTS
    )


class MirrorApp:
    """Request routing and input validation without a bound socket.

    ``get``/``post`` return a :class:`Response`; the HTTP wrapper only adds
    socket handling.  Unit tests can therefore exercise the whole contract
    without opening a port.
    """

    MAX_BODY = 65536
    MAX_EVENT_TEXT = 4096

    def __init__(
        self,
        surface_provider: Any,
        input_handler: Any,
        *,
        token: str | None = None,
        texture_handler: Any = None,
        texture_fps: float | None = None,
        texture_clock: Any = None,
    ) -> None:
        if not callable(surface_provider) or not callable(input_handler):
            raise ValueError("surface_provider and input_handler must be callable")
        if texture_handler is not None and not callable(texture_handler):
            raise ValueError("texture_handler must be callable")
        self._surface_provider = surface_provider
        self._input_handler = input_handler
        self._texture_handler = texture_handler
        if texture_fps is None:
            texture_fps = texture_config()["fps"]
        self.texture_fps = normalize_texture_fps(texture_fps)
        self._texture_interval = 1.0 / self.texture_fps
        self._texture_clock = texture_clock or time.monotonic
        self._texture_last: float | None = None
        self._texture_lock = threading.Lock()
        self.token = token or secrets.token_hex(8)
        if not re.fullmatch(r"[0-9a-f]{8,64}", self.token):
            raise ValueError("token must be 8..64 lowercase hex characters")
        self.prefix = f"/{self.token}/"
        #: Exact browser origin once the socket is bound; ``None`` in the
        #: socket-free unit path (any loopback origin is then accepted).
        self.origin: str | None = None

    # -- routing ---------------------------------------------------------
    def get(self, path: str, headers: object = None) -> Response:
        if not _host_is_loopback(headers):
            return self._json(421, {"ok": False, "error": "non-loopback host"})
        route, _, query = str(path or "").partition("?")
        if route == self.prefix + "texture":
            return self._texture(query)
        if route != self.prefix:
            return self._json(404, {"ok": False, "error": "not found"})
        surface = self._current_surface()
        if surface is None:
            return self._json(503, {"ok": False, "error": "no surface"})
        body = render_mirror_html(
            surface,
            input_path="input",
            texture_path="texture" if self._texture_handler is not None else None,
            texture_fps=self.texture_fps,
        )
        return Response(200, dict(_HTML_HEADERS), body.encode("utf-8"))

    def _texture(self, query: str) -> Response:
        """One bounded texture refresh for a visible opaque node.

        The route carries the same path-token capability as the mirror page.
        It only returns pixels of the node the current surface already
        describes; the handler resolves the real page on the daemon owner
        thread.  Requests are rate-limited to the configured FPS so a client
        cannot turn the mirror into a continuous screen recorder.
        """
        if self._texture_handler is None:
            return self._json(404, {"ok": False, "error": "not found"})
        try:
            params = parse_qs(query, keep_blank_values=True, max_num_fields=8)
        except ValueError:
            return self._json(400, {"ok": False, "error": "bad query"})
        node_id = (params.get("node_id") or [""])[0]
        if (
            not isinstance(node_id, str)
            or len(node_id) > 128
            or not NODE_ID_RE.fullmatch(node_id)
        ):
            return self._json(400, {"ok": False,
                                    "error_code": "bad_node_id",
                                    "error": "node_id is not a surface path"})
        surface_id = (params.get("surface_id") or [None])[0]
        if surface_id is not None and (
            not isinstance(surface_id, str)
            or not re.fullmatch(r"[0-9a-f]{8,64}", surface_id)
        ):
            return self._json(400, {"ok": False,
                                    "error_code": "bad_surface_id",
                                    "error": "surface_id must be a surface hash"})
        now = float(self._texture_clock())
        with self._texture_lock:
            if self._texture_last is not None:
                wait = self._texture_interval - (now - self._texture_last)
                if wait > 0:
                    return self._json(429, {
                        "ok": False,
                        "error_code": "texture_rate_limited",
                        "error": "texture refresh is limited to "
                                 f"{self.texture_fps:g} fps",
                        "retry_after_ms": max(1, int(wait * 1000) + 1),
                    })
            self._texture_last = now
        try:
            result = self._texture_handler(node_id, surface_id)
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"ok": False,
                                    "error": _clean_text(str(exc), 200)})
        if not isinstance(result, dict):
            return self._json(500, {"ok": False,
                                    "error": "texture handler returned no object"})
        texture = _sanitize_texture(result.get("texture"))
        if result.get("ok") is True and texture is not None:
            reply = {
                "ok": True,
                "node_id": node_id,
                "surface_id": result.get("surface_id"),
                "texture": texture,
            }
            rev = result.get("surface_rev")
            if (
                isinstance(rev, int)
                and not isinstance(rev, bool)
                and 0 <= rev <= 10**9
            ):
                # The texture belongs to this surface generation only.
                reply["surface_rev"] = rev
            return self._json(200, reply)
        error_code = str(result.get("error_code") or "texture_unavailable")
        reply: dict[str, Any] = {
            "ok": False,
            "error_code": error_code,
            "error": _clean_text(
                result.get("error") or "texture unavailable", 200
            ),
            "human_required": True,
        }
        texture_error = _sanitize_texture_error(result.get("texture_error"))
        if texture_error is not None:
            reply["texture_error"] = texture_error
        rev = result.get("surface_rev")
        if (
            isinstance(rev, int)
            and not isinstance(rev, bool)
            and 0 <= rev <= 10**9
        ):
            reply["surface_rev"] = rev
        if isinstance(result.get("surface"), dict):
            # A replacement surface is rendered by the same client, so it
            # goes through the same sanitiser as the initial HTML.  A raw
            # handler reply must never put an arbitrary ``texture`` or node
            # attribute into an ``img.src``.
            reply["surface"] = _resanitize_surface(result["surface"])
            reply["surface_changed"] = True
        status = 409 if error_code == "stale_surface" else 400
        return self._json(status, reply)

    def post(self, path: str, body: bytes, headers: object = None) -> Response:
        if not _host_is_loopback(headers):
            return self._json(421, {"ok": False, "error": "non-loopback host"})
        if not self._origin_ok(headers):
            return self._json(403, {"ok": False, "error": "cross-origin request"})
        if path != self.prefix + "input":
            return self._json(404, {"ok": False, "error": "not found"})
        content_type = _header(headers, "content-type").lower()
        if not content_type.startswith("application/json"):
            return self._json(415, {"ok": False, "error": "application/json required"})
        if len(body) > self.MAX_BODY:
            return self._json(413, {"ok": False, "error": "event body too large"})
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._json(400, {"ok": False, "error": "invalid JSON"})
        event, problem = self._event(payload)
        if problem is not None:
            return self._json(problem[0], problem[1])
        surface = self._current_surface()
        if surface is None:
            return self._json(503, {"ok": False, "error_code": "no_surface",
                                    "error": "no current challenge surface"})
        requested = event.get("surface_id")
        if not isinstance(requested, str) or not requested:
            return self._json(400, {
                "ok": False,
                "error_code": "surface_required",
                "error": "surface_id of the rendered surface is required",
            })
        if requested != surface.get("surface_id"):
            # The loopback client is the human lease.  The daemon re-captures
            # the DOM on every POST, so a widget that replaced its controls
            # since the render would otherwise make every click a 409 before
            # the daemon can use the client's frame-relative point.  A
            # pointer event with a finite frame_rel_* is authorized against
            # the current surface instead; the daemon then discards the stale
            # node_id, maps the point into the current frame_box and keeps the
            # parent-hit/frame-box guards.  Without that point (or for a
            # key/text event) the stale event stays fail closed.
            point = _frame_rel_point(event)
            if (
                str(event.get("kind") or "").strip().lower()
                not in HUMAN_POINTER_KINDS
                or point is None
            ):
                return self._json(409, {
                    "ok": False,
                    "error_code": "stale_surface",
                    "error": "surface_id does not match the current surface; "
                             "reload the mirror",
                    # Carry the current surface so the client can replace its
                    # stale DOM instead of clicking old node ids.
                    "surface_id": surface.get("surface_id"),
                    "surface": _resanitize_surface(surface),
                    "surface_changed": True,
                })
            event["surface_id"] = surface.get("surface_id")
            # Server-side marker only: ``_event`` drops every key that is not
            # in its allow list, so a client cannot set this itself.
            event["allow_stale_human"] = True
        surface_frame = surface.get("frame_id")
        event_frame = event.get("frame_id")
        if event_frame is None and isinstance(surface_frame, str):
            event["frame_id"] = surface_frame
        elif isinstance(event_frame, str) and isinstance(surface_frame, str):
            if event_frame != surface_frame:
                return self._json(409, {
                    "ok": False,
                    "error_code": "frame_mismatch",
                    "error": "frame_id does not belong to the current surface",
                })
        surface_index = surface.get("frame_index")
        event_index = event.get("frame_index")
        if event_index is not None:
            if (
                isinstance(surface_index, int)
                and not isinstance(surface_index, bool)
                and event_index != surface_index
            ):
                return self._json(409, {
                    "ok": False,
                    "error_code": "frame_mismatch",
                    "error": "frame_index does not belong to the current surface",
                })
        elif isinstance(surface_index, int) and not isinstance(surface_index, bool):
            event["frame_index"] = surface_index
        try:
            result = self._input_handler(event)
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"ok": False,
                                    "error": _clean_text(str(exc), 200)})
        if not isinstance(result, dict):
            result = {"ok": False, "error": "input handler returned no object"}
        elif isinstance(result.get("surface"), dict):
            # Same boundary as the 409 above: the client will render this.
            result = dict(result)
            result["surface"] = _resanitize_surface(result["surface"])
        if not result.get("ok") and result.get("error_code") == "stale_surface":
            return self._json(409, result)
        return self._json(200 if result.get("ok") else 400, result)

    def _event(self, payload: object) -> tuple[dict[str, Any], tuple[int, dict[str, Any]] | None]:
        if not isinstance(payload, dict):
            return {}, (400, {"ok": False, "error": "event must be an object"})
        allowed = (
            "frame_id", "frame_index", "node_id", "kind", "rel_x", "rel_y",
            "frame_rel_x", "frame_rel_y", "key", "text", "surface_id",
        )
        event = {key: payload[key] for key in allowed if key in payload}
        kind = event.get("kind")
        if kind not in INPUT_KINDS:
            return {}, (400, {"ok": False, "error": "unsupported kind"})
        frame_id = event.get("frame_id")
        if frame_id is not None and (
            not isinstance(frame_id, str) or len(frame_id) > 64
        ):
            return {}, (400, {"ok": False, "error": "bad frame_id"})
        node_id = event.get("node_id")
        if node_id is not None and (
            not isinstance(node_id, str) or len(node_id) > 128
        ):
            return {}, (400, {"ok": False, "error": "bad node_id"})
        for key in ("rel_x", "rel_y", "frame_rel_x", "frame_rel_y"):
            if key in event:
                value = event[key]
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    return {}, (400, {"ok": False, "error": f"bad {key}"})
                if not math.isfinite(float(value)):
                    return {}, (400, {"ok": False, "error": f"bad {key}"})
        key_name = event.get("key")
        if key_name is not None and (
            not isinstance(key_name, str) or len(key_name) > MAX_KEY
        ):
            return {}, (400, {"ok": False, "error": "bad key"})
        text = event.get("text")
        if text is not None and (
            not isinstance(text, str) or len(text) > self.MAX_EVENT_TEXT
        ):
            return {}, (400, {"ok": False, "error": "bad text"})
        surface_id = event.get("surface_id")
        if surface_id is not None and (
            not isinstance(surface_id, str) or len(surface_id) > 64
        ):
            return {}, (400, {"ok": False, "error": "bad surface_id"})
        return event, None

    def _origin_ok(self, headers: object) -> bool:
        origin = _header(headers, "origin").strip().rstrip("/")
        if not origin:
            return True
        if self.origin is not None:
            return origin == self.origin
        return _origin_is_loopback(headers)

    def _current_surface(self) -> dict[str, Any] | None:
        try:
            surface = self._surface_provider()
        except Exception:
            return None
        return surface if isinstance(surface, dict) else None

    def _json(self, status: int, payload: dict[str, Any]) -> Response:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        return Response(status, dict(_JSON_HEADERS), body)


class _MirrorHandler(BaseHTTPRequestHandler):
    server_version = "ChallengeMirror/1.0"

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        response = self.server.owner.get(self.path, self.headers)  # type: ignore[attr-defined]
        self._send(response)

    def do_POST(self) -> None:  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MirrorApp.MAX_BODY:
            self._send(Response(413, dict(_JSON_HEADERS),
                                b'{"ok":false,"error":"body too large"}'))
            return
        body = self.rfile.read(length) if length else b""
        response = self.server.owner.post(self.path, body, self.headers)  # type: ignore[attr-defined]
        self._send(response)

    def _send(self, response: Response) -> None:
        self.send_response(response.status)
        for name, value in response.headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(response.body)))
        self.end_headers()
        self.wfile.write(response.body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class MirrorServer:
    """Loopback HTTP server for one live surface.

    The constructor binds immediately to ``127.0.0.1``; ``start()`` runs the
    request loop in a daemon thread.  The socket never listens on a public
    interface.
    """

    def __init__(
        self,
        surface_provider: Any,
        input_handler: Any,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        token: str | None = None,
        texture_handler: Any = None,
        texture_fps: float | None = None,
    ) -> None:
        if host not in BIND_HOSTS:
            raise ValueError("challenge mirror must bind to a loopback host")
        self.app = MirrorApp(
            surface_provider,
            input_handler,
            token=token,
            texture_handler=texture_handler,
            texture_fps=texture_fps,
        )
        self.host = host
        self._httpd = ThreadingHTTPServer((host, int(port)), _MirrorHandler)
        self._httpd.daemon_threads = True
        self._httpd.owner = self.app  # type: ignore[attr-defined]
        self.port = int(self._httpd.server_address[1])
        self.app.origin = f"http://{host}:{self.port}"
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{self.app.prefix}"

    def start(self) -> "MirrorServer":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._httpd.serve_forever,
                name="challenge-mirror",
                daemon=True,
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self._httpd.shutdown()
            self._thread.join(timeout=2.0)
            self._thread = None
        self._httpd.server_close()

    def __enter__(self) -> "MirrorServer":
        return self.start()

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.stop()
