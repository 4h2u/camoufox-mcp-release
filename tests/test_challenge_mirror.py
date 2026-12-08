"""Unit tests for the phase-1 challenge DOM mirror.

No browser, no site and no external network.  Fake frames implement the small
Playwright surface the module uses; a fake page records mouse/keyboard calls so
the test can prove trusted input instead of a DOM synthetic event.  The mirror
server is tested through :class:`MirrorApp` without binding a socket.
"""

from __future__ import annotations

import copy
import base64
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CONNECT = ROOT / "opt" / "connect"
CM_PATH = CONNECT / "challenge_mirror.py"
SESSION_PATH = CONNECT / "camoufox-session.py"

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


CM: Any = load_path("challenge_mirror", CM_PATH)
SESSION: Any = load_path("camoufox_session_challenge", SESSION_PATH)
CL: Any = load_path("challenge_lease", CONNECT / "challenge_lease.py")


class FakeHandle:
    def __init__(self, box: dict[str, float] | None, *,
                 state: dict[str, Any] | None = None) -> None:
        self.box = box
        self.state = state or {
            "display": "block",
            "visibility": "visible",
            "opacity": 1,
        }
        self.page_hit_state = {"found": True, "matches": True, "tag": "iframe"}

    def bounding_box(self) -> dict[str, float] | None:
        return None if self.box is None else dict(self.box)

    def evaluate(self, _script: str, _arg: object = None) -> dict[str, Any]:
        if _script == CM.PAGE_HIT_JS:
            return dict(self.page_hit_state)
        return dict(self.state)


_UNSET = object()


class FakeLocator:
    """Minimal Playwright locator: only ``:root`` + ``bounding_box``."""

    def __init__(self, frame: "FakeFrame", selector: str) -> None:
        self.frame = frame
        self.selector = selector

    def bounding_box(self) -> dict[str, float] | None:
        return self.frame._root_box()


class FakeFrame:
    def __init__(
        self,
        url: str,
        box: dict[str, float] | None = None,
        *,
        name: str = "",
        raw: object = None,
        main: bool = False,
        parent_frame: object = None,
        root_box: object = _UNSET,
        root_sequence: list[dict[str, float] | None] | None = None,
        state: dict[str, Any] | None = None,
        local_size: dict[str, float] | None = None,
        local_origin: dict[str, float] | None = None,
    ) -> None:
        self.url = url
        self.name = name
        self.raw = copy.deepcopy(raw)
        self.main = main
        self.parent_frame = parent_frame
        self.box = box
        self.root_box = box if root_box is _UNSET else root_box
        self.root_sequence = (
            [None if item is None else dict(item) for item in root_sequence]
            if root_sequence is not None
            else None
        )
        self.root_calls = 0
        if local_size is None:
            probe = (
                self.root_sequence[0]
                if self.root_sequence
                else self.root_box
            )
            if not isinstance(probe, dict):
                probe = box
            if isinstance(probe, dict):
                width = probe.get("width", probe.get("w"))
                height = probe.get("height", probe.get("h"))
                if (
                    isinstance(width, (int, float))
                    and isinstance(height, (int, float))
                    and width > 0
                    and height > 0
                ):
                    local_size = {"w": float(width), "h": float(height)}
        self.local_size = local_size
        self.local_origin = dict(local_origin or {"x": 0.0, "y": 0.0})
        self.handle = None if main else FakeHandle(box, state=state)
        self.eval_calls: list[tuple[str, object]] = []
        self.selector_calls: list[str] = []
        self.target_state = {
            "found": True,
            "hit": True,
            "has_focus": True,
            "active_is_target": True,
            "active_is_descendant": False,
            "active_is_root": False,
            "target_is_root": False,
            "target_focusable": True,
            "hit_tag": "button",
            "active_tag": "button",
        }

    def _root_box(self) -> dict[str, float] | None:
        if self.root_sequence is not None:
            index = min(self.root_calls, len(self.root_sequence) - 1)
            self.root_calls += 1
            value = self.root_sequence[index]
            return None if value is None else dict(value)
        value = self.root_box
        return None if value is None else dict(value)

    def locator(self, selector: str) -> FakeLocator:
        self.selector_calls.append(selector)
        return FakeLocator(self, selector)

    def frame_element(self) -> FakeHandle:
        if self.handle is None:
            raise RuntimeError("main frame has no frame element")
        return self.handle

    def evaluate(self, script: str, arg: object = None) -> object:
        self.eval_calls.append((script, arg))
        if script == CM.FRAME_LOCAL_BOX_JS:
            if self.local_size is None:
                return None
            return {
                "x": self.local_origin.get("x", 0.0),
                "y": self.local_origin.get("y", 0.0),
                "w": self.local_size.get("w", 0.0),
                "h": self.local_size.get("h", 0.0),
            }
        if script == CM.TARGET_PROBE_JS:
            return copy.deepcopy(self.target_state)
        return copy.deepcopy(self.raw)


class RecordingMouse:
    def __init__(self) -> None:
        self.calls: list[tuple[str, float, float]] = []

    def click(self, x: float, y: float) -> None:
        self.calls.append(("click", x, y))

    def move(self, x: float, y: float, steps: int = 1) -> None:
        self.calls.append(("move", x, y))

    def down(self) -> None:
        self.calls.append(("down", 0.0, 0.0))

    def up(self) -> None:
        self.calls.append(("up", 0.0, 0.0))


class RecordingKeyboard:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def press(self, key: str) -> None:
        self.calls.append(("press", key))

    def type(self, text: str, delay: float | None = None) -> None:
        self.calls.append(("type", text))


#: Minimal PNG header plus padding.  Tests never decode it; they prove the
#: texture pipeline only accepts the compositor's PNG and never fabricates
#: pixels from the DOM.
FAKE_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


class FakePage:
    def __init__(self, frames: list[FakeFrame], *,
                 width: int = 1024, height: int = 768,
                 autolink: bool = True) -> None:
        self.frames = frames
        self.main_frame = frames[0] if frames else None
        if autolink and self.main_frame is not None:
            for frame in frames:
                if frame is not self.main_frame and frame.parent_frame is None:
                    frame.parent_frame = self.main_frame
        self.viewport_size = {"width": width, "height": height}
        self.mouse = RecordingMouse()
        self.keyboard = RecordingKeyboard()
        self.screenshot_calls: list[dict[str, Any]] = []
        self.screenshot_result: object = FAKE_PNG
        self.screenshot_error: BaseException | None = None
        self.evaluate_calls: list[tuple[str, object]] = []
        self.brought_to_front = 0
        self.context = SimpleNamespace(cookies=self._boom, storage_state=self._boom)

    @staticmethod
    def _boom(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("challenge mirror must not read cookies/storage")

    def evaluate(self, script: str, arg: object = None) -> object:
        self.evaluate_calls.append((script, arg))
        return {"w": self.viewport_size["width"], "h": self.viewport_size["height"]}

    def bring_to_front(self) -> None:
        self.brought_to_front += 1

    def screenshot(self, **kwargs: Any) -> object:
        self.screenshot_calls.append(dict(kwargs))
        if self.screenshot_error is not None:
            raise self.screenshot_error
        return self.screenshot_result


def simple_raw() -> dict[str, Any]:
    return {
        "root": {
            "node_id": "0",
            "tag": "body",
            "rect": {"x": 0, "y": 0, "w": 400, "h": 300},
            "attrs": {},
            "style": {"display": "block", "color": "#111"},
            "text": "I am human",
            "children": [
                {
                    "node_id": "0.0",
                    "tag": "button",
                    "rect": {"x": 10, "y": 20, "w": 100, "h": 40},
                    "attrs": {"type": "button", "aria-label": "Verify"},
                    "style": {"display": "block", "color": "#000"},
                    "text": "I am human",
                }
            ],
        },
        "viewport": {"w": 400, "h": 300},
        "truncated": False,
    }


def hydrated_raw(count: int = 16) -> dict[str, Any]:
    """A small but hydrated surface: 16 nodes, one interactive target.

    The first child keeps the stable ``0.0`` button used by the input tests;
    the additional metadata nodes satisfy the L4 readiness threshold.
    """
    raw = simple_raw()
    children = raw["root"]["children"]
    for index in range(1, count - 1):
        children.append({
            "tag": "div",
            "rect": {"x": 0, "y": 0, "w": 1, "h": 1},
            "attrs": {},
            "style": {"display": "block", "visibility": "visible",
                      "opacity": 1, "color": "#333"},
            "text": f"meta-{index}",
        })
    return raw


def input_surface(**overrides: Any) -> dict[str, Any]:
    raw = simple_raw()
    for key, value in overrides.items():
        raw[key] = value
    return CM.sanitize_surface(
        raw,
        frame_id="frame-1",
        frame_index=1,
        frame_url="https://newassets.hcaptcha.com/captcha/v1/x?frame=challenge",
        frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
        content_offset={"x": 2, "y": 3},
        viewport={"w": 1024, "h": 768},
    )


def input_page(*, focus: bool = True, hit: bool = True) -> tuple[FakePage, FakeFrame]:
    frame = FakeFrame(
        "https://newassets.hcaptcha.com/captcha/v1/x",
        {"x": 100, "y": 200, "width": 300, "height": 200},
        raw=simple_raw(),
    )
    frame.target_state["has_focus"] = focus
    frame.target_state["active_is_target"] = focus
    frame.target_state["active_is_descendant"] = False
    frame.target_state["hit"] = hit
    page = FakePage([FakeFrame("about:blank", main=True), frame])
    return page, frame


def skip_surface() -> dict[str, Any]:
    """A surface with the hCaptcha-style skip control as a second button."""
    raw = simple_raw()
    raw["root"]["children"].append({
        "node_id": "0.1",
        "tag": "button",
        "rect": {"x": 120, "y": 20, "w": 80, "h": 30},
        "attrs": {"type": "button"},
        "style": {"display": "block", "color": "#333"},
        "text": "Überspringen",
    })
    return CM.sanitize_surface(
        raw,
        frame_id="frame-1",
        frame_index=1,
        frame_url="https://newassets.hcaptcha.com/captcha/v1/x",
        frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
        viewport={"w": 1024, "h": 768},
    )


def texture_payload(
    width: float = 120, height: float = 60, updated_at: float = 1.0
) -> dict[str, Any]:
    """A valid compositor texture as stored on a node."""
    return {
        "data_url": "data:image/png;base64,"
                    + base64.b64encode(FAKE_PNG).decode("ascii"),
        "mime": "image/png",
        "source": "compositor",
        "w": width,
        "h": height,
        "updated_at": updated_at,
    }


def opaque_surface(
    *,
    tag: str = "canvas",
    rect: dict[str, float] | None = None,
    frame_box: dict[str, float] | None = None,
    frame_root_box: dict[str, float] | None = None,
    frame_scale: dict[str, float] | None = None,
    frame_local_origin: dict[str, float] | None = None,
    viewport: dict[str, float] | None = None,
) -> dict[str, Any]:
    """A small surface with one interactive button and one opaque node."""
    raw = simple_raw()
    raw["root"]["children"].append({
        "tag": tag,
        "rect": dict(rect or {"x": 20, "y": 30, "w": 120, "h": 60}),
        "attrs": {},
        "style": {"display": "block", "visibility": "visible", "opacity": 1},
    })
    return CM.sanitize_surface(
        raw,
        frame_id="frame-1",
        frame_index=1,
        frame_url="https://newassets.hcaptcha.com/captcha/v1/x",
        frame_box=frame_box or {"x": 100, "y": 200, "w": 300, "h": 200},
        frame_root_box=(
            frame_root_box
            if frame_root_box is not None
            else (frame_box or {"x": 100, "y": 200, "w": 300, "h": 200})
        ),
        frame_scale=frame_scale,
        frame_local_origin=frame_local_origin,
        viewport=viewport or {"w": 1024, "h": 768},
    )


def simple_raw_with_canvas(
    rect: dict[str, float] | None = None,
) -> dict[str, Any]:
    raw = simple_raw()
    raw["root"]["children"].append({
        "node_id": "0.1",
        "tag": "canvas",
        "rect": dict(rect or {"x": 20, "y": 30, "w": 120, "h": 60}),
        "attrs": {},
        "style": {"display": "block", "visibility": "visible", "opacity": 1},
    })
    return raw


class ChallengeUrlTests(unittest.TestCase):
    def test_vendor_hosts(self) -> None:
        urls = [
            "https://newassets.hcaptcha.com/captcha/v1/x",
            "https://hcaptcha.com/1/api.js",
            "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b",
            "https://www.google.com/recaptcha/api2/anchor?k=x",
            "https://www.recaptcha.net/recaptcha/api.js",
            "https://client-api.arkoselabs.com/fc/assets",
            "https://funcaptcha.com/fc/api",
            "https://gcaptcha4.geetest.com/load",
            "https://geo.captcha-delivery.com/captcha",
            "https://js.datadome.co/tags.js",
            "https://datadome.com/tags.js",
            "https://www.google.com/recaptcha",
        ]
        for url in urls:
            with self.subTest(url=url):
                self.assertTrue(CM.is_challenge_url(url))

    def test_non_challenge_hosts_and_tracker_parameters(self) -> None:
        for url in (
            "https://example.test/login",
            "https://example.test/recaptcha",
            "https://example.test/captcha/v1",
            "https://example.test/?datadome=tracker",
            "https://tracker.test/?geetest=1",
            "https://example.test/?recaptcha=1",
            "https://datadome.evil.test/",
            "https://google.com.evil.test/recaptcha",
            "https://www.google.com/search?q=captcha+test",
            "https://www.google.com/search?q=recaptcha",
            "about:blank",
            "",
            None,
        ):
            with self.subTest(url=url):
                self.assertFalse(CM.is_challenge_url(url))

    def test_no_site_hardcode(self) -> None:
        self.assertNotIn("discord", CM.CHALLENGE_HOSTS)
        self.assertNotIn("example.test", CM.CHALLENGE_HOSTS)


class DiscoveryTests(unittest.TestCase):
    def test_visible_challenge_frame_is_reported_with_redacted_url(self) -> None:
        page = FakePage(
            [
                FakeFrame("about:blank", main=True),
                FakeFrame(
                    "https://newassets.hcaptcha.com/captcha/v1/x"
                    "?token=zzz9",
                    {"x": 100, "y": 50, "width": 300, "height": 90},
                    name="hcaptcha",
                ),
                FakeFrame(
                    "https://example.test/ordinary",
                    {"x": 0, "y": 0, "width": 100, "height": 100},
                ),
                FakeFrame(
                    "https://challenges.cloudflare.com/cdn-cgi/challenge",
                    {"x": 0, "y": 0, "width": 0, "height": 0},
                ),
            ]
        )
        found = CM.discover_frames(page)
        self.assertTrue(found["ok"])
        self.assertTrue(found["human_required"])
        self.assertEqual(len(found["frames"]), 1)
        row = found["frames"][0]
        self.assertEqual(row["frame_id"], "frame-1")
        self.assertEqual(row["frame_index"], 1)
        self.assertEqual(row["box"], {"x": 100, "y": 50, "w": 300, "h": 90})
        self.assertTrue(row["visible"])
        self.assertFalse(row["in_viewport"] is False)
        self.assertNotIn("zzz9", row["url"])
        self.assertIn("<redacted>", row["url"])

    def test_hidden_frames_only_with_include_hidden(self) -> None:
        page = FakePage(
            [
                FakeFrame("about:blank", main=True),
                FakeFrame(
                    "https://challenges.cloudflare.com/cdn-cgi/challenge",
                    {"x": 0, "y": 0, "width": 0, "height": 0},
                ),
            ]
        )
        self.assertEqual(CM.discover_frames(page)["frames"], [])
        rows = CM.discover_frames(page, include_hidden=True)["frames"]
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["visible"])

    def test_main_frame_challenge_uses_the_viewport(self) -> None:
        page = FakePage(
            [FakeFrame("https://challenges.cloudflare.com/cdn-cgi/challenge",
                       main=True)]
        )
        row = CM.discover_frames(page)["frames"][0]
        self.assertEqual(row["frame_id"], "frame-0")
        self.assertEqual(row["box"], {"x": 0.0, "y": 0.0, "w": 1024.0, "h": 768.0})
        self.assertTrue(row["visible"])

    def test_frame_url_filter(self) -> None:
        page = FakePage(
            [
                FakeFrame("about:blank", main=True),
                FakeFrame("https://newassets.hcaptcha.com/x",
                          {"x": 1, "y": 2, "width": 300, "height": 90}),
                FakeFrame("https://challenges.cloudflare.com/y",
                          {"x": 1, "y": 2, "width": 300, "height": 90}),
            ]
        )
        rows = CM.discover_frames(page, frame_url="cloudflare")["frames"]
        self.assertEqual([row["frame_index"] for row in rows], [2])

    def test_resolve_frame_accepts_id_and_index(self) -> None:
        page = FakePage(
            [
                FakeFrame("about:blank", main=True),
                FakeFrame("https://hcaptcha.com/x", {"x": 0, "y": 0, "width": 300,
                                                     "height": 90}),
            ]
        )
        frame, index = CM.resolve_frame(page, "frame-1")
        self.assertIs(frame, page.frames[1])
        self.assertEqual(index, 1)
        self.assertIs(CM.resolve_frame(page, None, 1)[0], page.frames[1])

    def test_resolve_frame_rejects_unknown_and_non_challenge_frames(self) -> None:
        page = FakePage(
            [
                FakeFrame("about:blank", main=True),
                FakeFrame("https://example.test/ordinary",
                          {"x": 0, "y": 0, "width": 100, "height": 100}),
            ]
        )
        with self.assertRaises(CM.FrameResolutionError) as missing:
            CM.resolve_frame(page, "frame-99")
        self.assertEqual(missing.exception.code, "frame_not_found")
        with self.assertRaises(CM.FrameResolutionError) as ordinary:
            CM.resolve_frame(page, None, 1)
        self.assertEqual(ordinary.exception.code, "not_a_challenge_frame")
        with self.assertRaises(CM.FrameResolutionError) as main_frame:
            CM.resolve_frame(page, None, 0)
        self.assertEqual(main_frame.exception.code, "not_a_challenge_frame")

    def test_resolve_frame_accepts_a_nested_challenge_frame(self) -> None:
        outer = FakeFrame("https://example.test/outer",
                          {"x": 100, "y": 100, "width": 600, "height": 500})
        child = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 110, "y": 110, "width": 300, "height": 200},
            parent_frame=outer,
        )
        page = FakePage([FakeFrame("about:blank", main=True), outer, child])
        frame, index = CM.resolve_frame(page, "frame-2")
        self.assertIs(frame, child)
        self.assertEqual(index, 2)

    def test_resolve_frame_rejects_depth_greater_than_five(self) -> None:
        main = FakeFrame("about:blank", main=True)
        frames = [main]
        parent: object = main
        for depth in range(6):
            frame = FakeFrame(
                "https://example.test/wrapper" if depth < 5
                else "https://hcaptcha.com/x",
                {"x": 10, "y": 10, "width": 600, "height": 500},
                parent_frame=parent,
            )
            frames.append(frame)
            parent = frame
        page = FakePage(frames)
        with self.assertRaises(CM.FrameResolutionError) as too_deep:
            CM.resolve_frame(page, "frame-6")
        self.assertEqual(too_deep.exception.code, "frame_too_deep")

    def test_zero_sized_sibling_does_not_stop_discovery(self) -> None:
        outer = FakeFrame("https://example.test/outer",
                          {"x": 40, "y": 40, "width": 700, "height": 600})
        zero = FakeFrame(
            "https://hcaptcha.com/zero",
            {"x": 0, "y": 0, "width": 0, "height": 0},
        )
        nested = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 120, "y": 130, "width": 400, "height": 300},
            parent_frame=outer,
        )
        page = FakePage([FakeFrame("about:blank", main=True), outer, zero, nested])
        rows = CM.discover_frames(page)["frames"]
        self.assertEqual([row["frame_id"] for row in rows], ["frame-3"])
        self.assertTrue(rows[0]["visible"])
        self.assertEqual(rows[0]["source"], ":root")
        hidden = CM.discover_frames(page, include_hidden=True)["frames"]
        self.assertEqual([row["frame_id"] for row in hidden], ["frame-2", "frame-3"])
        self.assertFalse(hidden[0]["visible"])
        self.assertEqual(hidden[0]["error_code"], "frame_not_visible")

    def test_geometry_is_the_intersection_without_offset_addition(self) -> None:
        outer = FakeFrame(
            "https://example.test/outer",
            {"x": 600, "y": 450, "width": 400, "height": 300},
            root_box={"x": 604, "y": 454, "width": 392, "height": 292},
        )
        child = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 700, "y": 650, "width": 300, "height": 200},
            root_box={"x": 704, "y": 654, "width": 300, "height": 200},
            parent_frame=outer,
            raw=simple_raw(),
        )
        page = FakePage(
            [FakeFrame("about:blank", main=True), outer, child],
            width=1024, height=768,
        )
        surface = CM.capture_surface(page, child)
        # The outer :root box ends at x=996/y=746; that clips the child.
        self.assertEqual(surface["frame_box"],
                         {"x": 704.0, "y": 654.0, "w": 292.0, "h": 92.0})
        self.assertEqual(surface["frame_root_box"],
                         {"x": 704.0, "y": 654.0, "w": 300.0, "h": 200.0})
        self.assertEqual(surface["content_offset"],
                         {"x": 0.0, "y": 0.0, "w": 0.0, "h": 0.0})
        self.assertEqual(surface["source"], ":root")
        self.assertEqual(surface["depth"], 2)
        self.assertEqual(surface["stable"], True)
        self.assertEqual(surface["stable_samples"], 2)
        # The point is :root + node rect + rel.  Adding the outer box would
        # produce (1419, 1302), i.e. a double offset.
        mapped, error = CM.map_point(surface, "0.0", 5, 6)
        self.assertIsNone(error)
        assert mapped is not None
        self.assertEqual((mapped["x"], mapped["y"]), (719.0, 680.0))

    def test_unstable_geometry_fails_closed(self) -> None:
        frame = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 100, "y": 100, "width": 300, "height": 200},
            root_sequence=[
                {"x": 100, "y": 100, "width": 300, "height": 200},
                {"x": 140, "y": 100, "width": 300, "height": 200},
            ],
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        with self.assertRaises(CM.FrameResolutionError) as unstable:
            CM.resolve_frame(page, "frame-1")
        self.assertEqual(unstable.exception.code, "frame_geometry_unstable")
        frame.root_calls = 0
        rows = CM.discover_frames(page, include_hidden=True)["frames"]
        self.assertEqual(rows[0]["error_code"], "frame_geometry_unstable")
        self.assertFalse(rows[0]["stable"])

    def test_missing_geometry_fails_closed(self) -> None:
        frame = FakeFrame("https://hcaptcha.com/x", None, root_box=None)
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        with self.assertRaises(CM.FrameResolutionError) as unavailable:
            CM.capture_surface(page, frame)
        self.assertEqual(unavailable.exception.code,
                         "frame_geometry_unavailable")

    def test_frame_element_fallback_reports_its_source(self) -> None:
        frame = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 100, "y": 100, "width": 300, "height": 200},
            root_box=None,
            raw=simple_raw(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        surface = CM.capture_surface(page, frame)
        self.assertEqual(surface["source"], "frame_element")
        self.assertEqual(surface["frame_root_box"],
                         {"x": 100.0, "y": 100.0, "w": 300.0, "h": 200.0})

    def test_scaled_ancestor_maps_local_node_pixels(self) -> None:
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 100, "width": 400, "height": 300},
            root_box={"x": 100, "y": 100, "width": 380, "height": 285},
            local_size={"w": 400, "h": 300},
            raw=simple_raw(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        surface = CM.capture_surface(page, frame)
        self.assertEqual(surface["frame_scale"], {"x": 0.95, "y": 0.95})
        mapped, error = CM.map_point(surface, "0.0", 5, 6)
        self.assertIsNone(error)
        assert mapped is not None
        # :root (100,100) + 0.95 * (node rect + rel), not plus an ancestor.
        self.assertEqual((mapped["x"], mapped["y"]), (114.25, 124.7))

    def test_hidden_ancestor_is_not_a_click_target(self) -> None:
        outer = FakeFrame(
            "https://example.test/outer",
            {"x": 100, "y": 100, "width": 600, "height": 500},
            state={"display": "block", "visibility": "visible", "opacity": 0},
        )
        child = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 110, "y": 110, "width": 300, "height": 200},
            parent_frame=outer,
        )
        page = FakePage([FakeFrame("about:blank", main=True), outer, child])
        rows = CM.discover_frames(page, include_hidden=True)["frames"]
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["visible"])
        self.assertEqual(rows[0]["error_code"], "frame_not_visible")

    def test_unprojectable_ancestor_fails_closed(self) -> None:
        outer = FakeFrame(
            "https://example.test/outer",
            None,
            root_box=None,
        )
        child = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 110, "y": 110, "width": 300, "height": 200},
            parent_frame=outer,
        )
        page = FakePage([FakeFrame("about:blank", main=True), outer, child])
        with self.assertRaises(CM.FrameResolutionError) as unavailable:
            CM.resolve_frame(page, "frame-2")
        self.assertEqual(unavailable.exception.code,
                         "frame_geometry_unavailable")

    def test_visibility_hidden_with_a_box_fails_closed(self) -> None:
        frame = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 100, "y": 100, "width": 300, "height": 200},
            state={
                "display": "block",
                "visibility": "hidden",
                "opacity": 1,
            },
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        with self.assertRaises(CM.FrameResolutionError) as hidden:
            CM.resolve_frame(page, "frame-1")
        self.assertEqual(hidden.exception.code, "frame_not_visible")

    def test_unknown_css_state_fails_closed(self) -> None:
        frame = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 100, "y": 100, "width": 300, "height": 200},
            state={"weird": "no computed style"},
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        with self.assertRaises(CM.FrameResolutionError) as unknown:
            CM.resolve_frame(page, "frame-1")
        self.assertEqual(unknown.exception.code, "frame_not_visible")

    def test_detached_ancestor_chain_fails_closed(self) -> None:
        frame = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 100, "y": 100, "width": 300, "height": 200},
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        frame.parent_frame = object()
        with self.assertRaises(CM.FrameResolutionError) as detached:
            CM.resolve_frame(page, "frame-1")
        self.assertEqual(detached.exception.code, "frame_geometry_unavailable")

    def test_unavailable_scale_fails_closed(self) -> None:
        frame = FakeFrame(
            "https://hcaptcha.com/x",
            {"x": 100, "y": 100, "width": 300, "height": 200},
            local_size={"w": 0, "h": 0},
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        with self.assertRaises(CM.FrameResolutionError) as unavailable:
            CM.resolve_frame(page, "frame-1")
        self.assertEqual(unavailable.exception.code,
                         "frame_geometry_unavailable")

    def test_resolve_frame_rejects_a_hidden_challenge_frame(self) -> None:
        page = FakePage(
            [
                FakeFrame("about:blank", main=True),
                FakeFrame("https://hcaptcha.com/x",
                          {"x": 0, "y": 0, "width": 0, "height": 0}),
            ]
        )
        with self.assertRaises(CM.FrameResolutionError) as hidden:
            CM.resolve_frame(page, "frame-1")
        self.assertEqual(hidden.exception.code, "frame_not_visible")


class SerializerTests(unittest.TestCase):
    def raw_hostile(self) -> dict[str, Any]:
        # Synthetic three-segment token, not a credential.
        jwt = (
            "eyJhbGciOiJIUzI1NiJ9."
            "eyJzdWIiOiJ0ZXN0In0."
            + "Q" * 43
        )
        return {
            "root": {
                "node_id": "0",
                "tag": "div",
                "rect": {"x": 1, "y": 2, "w": 300, "h": 200},
                "attrs": {
                    "onclick": "steal()",
                    "onerror": "steal()",
                    "value": "hunter2-password",
                    "srcdoc": "<script>alert(1)</script>",
                    "style": "background:url(secret)",
                    "href": "https://newassets.hcaptcha.com/a"
                            "?token=zzz9",
                },
                "style": {
                    "display": "block",
                    "position": "fixed",
                    "color": "#111",
                    "backgroundImage": "url(secret)",
                    "opacity": "0.8",
                },
                "text": f"I am human {jwt}",
                "children": [
                    {"node_id": "0.0", "tag": "script", "text": "alert(1)"},
                    {
                        "node_id": "0.1",
                        "tag": "button",
                        "rect": {"x": 10, "y": 20, "w": 100, "h": 40},
                        "attrs": {"type": "button", "title": "Verify"},
                        "text": "I am human",
                    },
                    {
                        "node_id": "0.2",
                        "tag": "canvas",
                        "rect": {"x": 0, "y": 0, "w": 80, "h": 40},
                        "text": "pixels",
                        "children": [
                            {"node_id": "0.2.0", "tag": "div", "text": "nope"}
                        ],
                    },
                    {
                        "node_id": "0.3",
                        "tag": "x-closed",
                        "shadow": "closed",
                        "children": [
                            {"node_id": "0.3.0", "tag": "div",
                             "text": "closed-secret-marker"}
                        ],
                    },
                    {
                        "node_id": "0.4",
                        "tag": "x-open",
                        "shadow": "open",
                        "children": [
                            {"node_id": "0.4.s0", "tag": "button",
                             "text": "Shadow action"}
                        ],
                    },
                    {
                        "node_id": "0.5",
                        "tag": "input",
                        "attrs": {"type": "password", "value": "hunter2-password"},
                    },
                ],
            },
            "viewport": {"w": 400, "h": 300},
            "truncated": False,
        }

    def surface(self) -> dict[str, Any]:
        return CM.sanitize_surface(
            self.raw_hostile(),
            frame_id="frame-1",
            frame_url="https://newassets.hcaptcha.com/x?token=zzz9",
            frame_box={"x": 10, "y": 20, "w": 400, "h": 300},
            content_offset={"x": 2, "y": 2},
            viewport={"w": 1024, "h": 768},
        )

    def test_script_on_attributes_values_and_style_markup_are_dropped(self) -> None:
        surface = self.surface()
        blob = json.dumps(surface, ensure_ascii=False)
        self.assertNotIn("script", [row["tag"] for row in CM.iter_nodes(surface["nodes"])])
        self.assertNotIn("steal()", blob)
        self.assertNotIn("alert(1)", blob)
        self.assertNotIn("hunter2-password", blob)
        self.assertNotIn("srcdoc", blob)
        self.assertNotIn("onclick", blob)
        self.assertNotIn("onerror", blob)
        self.assertNotIn("backgroundImage", blob)
        self.assertNotIn("position", blob)
        self.assertNotIn("closed-secret-marker", blob)
        root = CM.find_node(surface["nodes"], "0")
        assert root is not None
        self.assertNotIn("value", root["attrs"])
        self.assertNotIn("onclick", root["attrs"])
        self.assertNotIn("srcdoc", root["attrs"])
        self.assertNotIn("style", root["attrs"])
        self.assertEqual(root["style"]["display"], "block")
        self.assertEqual(root["style"]["opacity"], "0.8")
        self.assertNotIn("position", root["style"])

    def test_urls_and_long_tokens_are_redacted(self) -> None:
        surface = self.surface()
        blob = json.dumps(surface, ensure_ascii=False)
        root = CM.find_node(surface["nodes"], "0")
        assert root is not None
        self.assertIn("<redacted>", root["attrs"]["href"])
        self.assertNotIn("zzz9", blob)
        self.assertNotIn("Q" * 43, blob)
        self.assertNotIn("zzz9", blob)

    def test_canvas_and_closed_shadow_are_opaque_without_children(self) -> None:
        surface = self.surface()
        canvas = CM.find_node(surface["nodes"], "0.2")
        closed = CM.find_node(surface["nodes"], "0.3")
        assert canvas is not None and closed is not None
        self.assertEqual(canvas["opaque"], "canvas")
        self.assertNotIn("children", canvas)
        self.assertNotIn("text", canvas)
        self.assertEqual(closed["opaque"], "closed-shadow")
        self.assertNotIn("children", closed)
        self.assertNotIn("text", closed)
        self.assertEqual(surface["opaque_count"], 2)

    def test_open_shadow_root_children_survive(self) -> None:
        surface = self.surface()
        host = CM.find_node(surface["nodes"], "0.4")
        child = CM.find_node(surface["nodes"], "0.4.s0")
        assert host is not None and child is not None
        self.assertEqual(host["shadow"], "open")
        self.assertEqual(child["text"], "Shadow action")

    def test_node_ids_are_unique_and_path_shaped(self) -> None:
        surface = self.surface()
        ids = [node["node_id"] for node in CM.iter_nodes(surface["nodes"])]
        self.assertEqual(len(ids), len(set(ids)))
        for node_id in ids:
            self.assertIsNotNone(re.match(r"^[0-9]+(?:\.[0-9]+|\.s[0-9]+)*$",
                                          node_id), node_id)

    def test_surface_id_is_deterministic_and_geometry_bound(self) -> None:
        first = self.surface()
        second = self.surface()
        self.assertEqual(first["surface_id"], second["surface_id"])
        # A label or focus colour is not an input-mapping change.
        changed_text = self.raw_hostile()
        changed_text["root"]["text"] = "different human"
        same = CM.sanitize_surface(
            changed_text,
            frame_id="frame-1",
            frame_url=first["frame_url"],
            frame_box=first["frame_box"],
            content_offset=first["content_offset"],
            viewport=first["viewport"],
        )
        self.assertEqual(first["surface_id"], same["surface_id"])
        # A moved node or a changed frame box is.
        changed_rect = self.raw_hostile()
        changed_rect["root"]["children"][1]["rect"]["x"] = 99
        moved = CM.sanitize_surface(
            changed_rect,
            frame_id="frame-1",
            frame_url=first["frame_url"],
            frame_box=first["frame_box"],
            content_offset=first["content_offset"],
            viewport=first["viewport"],
        )
        self.assertNotEqual(first["surface_id"], moved["surface_id"])

    def test_max_nodes_truncates_and_marks_the_surface(self) -> None:
        raw = simple_raw()
        raw["root"]["children"] = [
            {"node_id": f"0.{index}", "tag": "div", "rect": {"x": 0, "y": 0,
                                                            "w": 5, "h": 5}}
            for index in range(10)
        ]
        surface = CM.sanitize_surface(
            raw, frame_id="frame-1", frame_box={"x": 0, "y": 0, "w": 10, "h": 10},
            viewport={"w": 100, "h": 100}, max_nodes=3,
        )
        self.assertTrue(surface["truncated"])
        self.assertLessEqual(surface["node_count"], 3)

    def test_capture_surface_uses_frame_evaluate_and_geometry(self) -> None:
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 50, "width": 300, "height": 90},
            raw=simple_raw(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        surface = CM.capture_surface(page, frame, max_nodes=50)
        self.assertEqual(surface["frame_id"], "frame-1")
        self.assertEqual(surface["frame_box"], {"x": 100.0, "y": 50.0,
                                                "w": 300.0, "h": 90.0})
        self.assertEqual(surface["frame_root_box"], {"x": 100.0, "y": 50.0,
                                                     "w": 300.0, "h": 90.0})
        self.assertEqual(surface["content_offset"], {"x": 0.0, "y": 0.0,
                                                     "w": 0.0, "h": 0.0})
        self.assertEqual(surface["source"], ":root")
        self.assertEqual(surface["stable"], True)
        self.assertEqual(surface["stable_samples"], 2)
        self.assertEqual(surface["frame_viewport"], {"w": 400.0, "h": 300.0})
        self.assertEqual(surface["node_count"], 2)
        self.assertTrue(frame.eval_calls)
        script, arg = frame.eval_calls[-1]
        self.assertIs(script, CM.SERIALIZER_JS)
        self.assertEqual(arg["max_nodes"], 50)

    def test_capture_rejects_a_frame_without_a_box(self) -> None:
        frame = FakeFrame("https://hcaptcha.com/x", None, raw=simple_raw())
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        with self.assertRaises(ValueError):
            CM.capture_surface(page, frame)


class TextureClipTests(unittest.TestCase):
    """Clip = frame_root_box + scale * (node_rect - local_origin), clipped."""

    def node(self, surface: dict[str, Any], node_id: str) -> dict[str, Any]:
        node = CM.find_node(surface["nodes"], node_id)
        assert node is not None
        return node

    def test_projection_applies_scale_and_local_origin(self) -> None:
        surface = opaque_surface(
            frame_scale={"x": 2.0, "y": 1.5},
            frame_local_origin={"x": 10.0, "y": 5.0},
            rect={"x": 20, "y": 30, "w": 120, "h": 60},
        )
        clip = CM.texture_clip(surface, self.node(surface, "0.1"))
        self.assertEqual(clip, {
            "x": 120.0, "y": 237.5, "w": 240.0, "h": 90.0,
            "node_offset": {"x": 0.0, "y": 0.0},
            "node_size": {"w": 120.0, "h": 60.0},
        })

    def test_clip_is_intersected_with_the_viewport(self) -> None:
        surface = opaque_surface(
            viewport={"w": 150, "h": 250},
            rect={"x": 20, "y": 30, "w": 120, "h": 60},
        )
        clip = CM.texture_clip(surface, self.node(surface, "0.1"))
        self.assertEqual(clip, {
            "x": 120.0, "y": 230.0, "w": 30.0, "h": 20.0,
            "node_offset": {"x": 0.0, "y": 0.0},
            "node_size": {"w": 30.0, "h": 20.0},
        })

    def test_clip_is_intersected_with_the_visible_frame_box(self) -> None:
        surface = opaque_surface(
            frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
            rect={"x": 250, "y": 30, "w": 200, "h": 60},
        )
        clip = CM.texture_clip(surface, self.node(surface, "0.1"))
        self.assertEqual(clip, {
            "x": 350.0, "y": 230.0, "w": 50.0, "h": 60.0,
            "node_offset": {"x": 0.0, "y": 0.0},
            "node_size": {"w": 50.0, "h": 60.0},
        })

    def test_partial_clip_keeps_its_offset_inside_the_node(self) -> None:
        # The visible frame box starts 10px right and 5px below the node's
        # top-left (root box 100,200; frame box 130,235): the clip is a
        # 110x55 part of the 120x60 node at node offset (10,5).
        surface = opaque_surface(
            frame_root_box={"x": 100, "y": 200, "w": 300, "h": 200},
            frame_box={"x": 130, "y": 235, "w": 180, "h": 100},
            rect={"x": 20, "y": 30, "w": 120, "h": 60},
        )
        clip = CM.texture_clip(surface, self.node(surface, "0.1"))
        self.assertEqual(clip, {
            "x": 130.0, "y": 235.0, "w": 110.0, "h": 55.0,
            "node_offset": {"x": 10.0, "y": 5.0},
            "node_size": {"w": 110.0, "h": 55.0},
        })

    def test_offscreen_or_zero_sized_node_has_no_clip(self) -> None:
        offscreen = opaque_surface(rect={"x": -500, "y": -500,
                                         "w": 20, "h": 20})
        self.assertIsNone(
            CM.texture_clip(offscreen, self.node(offscreen, "0.1"))
        )
        zero = opaque_surface(rect={"x": 20, "y": 30, "w": 0, "h": 0})
        self.assertIsNone(CM.texture_clip(zero, self.node(zero, "0.1")))


class TextureLivenessTests(unittest.TestCase):
    """A texture reuses old geometry, so the frame must still be the same."""

    def scene(self) -> tuple[FakePage, FakeFrame, dict[str, Any]]:
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=simple_raw_with_canvas(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        surface = CM.capture_surface(page, frame, frame_index=1)
        return page, frame, surface

    def test_unchanged_frame_matches(self) -> None:
        page, frame, surface = self.scene()
        self.assertIsNone(CM.frame_matches_surface(page, surface))
        self.assertTrue(frame.selector_calls)

    def test_a_different_challenge_url_is_stale(self) -> None:
        page, frame, surface = self.scene()
        frame.url = "https://newassets.hcaptcha.com/captcha/v1/other"
        self.assertEqual(CM.frame_matches_surface(page, surface),
                         "texture_surface_stale")

    def test_an_ordinary_url_is_stale(self) -> None:
        page, frame, surface = self.scene()
        frame.url = "https://example.test/ordinary"
        self.assertEqual(CM.frame_matches_surface(page, surface),
                         "texture_surface_stale")

    def test_a_small_or_offscreen_box_is_stale(self) -> None:
        page, frame, surface = self.scene()
        frame.root_box = {"x": 100, "y": 200, "width": 10, "height": 10}
        self.assertEqual(CM.frame_matches_surface(page, surface),
                         "texture_surface_stale")
        frame.root_box = {"x": 5000, "y": 5000, "width": 300, "height": 200}
        self.assertEqual(CM.frame_matches_surface(page, surface),
                         "texture_surface_stale")
        frame.root_box = {"x": 100, "y": 200, "width": 300, "height": 200}
        self.assertIsNone(CM.frame_matches_surface(page, surface))

    def textured_scene(self) -> tuple[FakePage, FakeFrame, dict[str, Any]]:
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=simple_raw_with_canvas(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        surface = CM.capture_surface(
            page, frame, frame_index=1, textures=True,
            texture_settings={"fps": 4, "max_nodes": 4,
                              "max_area": 2000000, "timeout_ms": 500},
        )
        return page, frame, surface

    def test_bound_box_must_match_the_captured_geometry(self) -> None:
        page, frame, surface = self.textured_scene()
        self.assertIn("frame_bind", surface)
        self.assertIsNone(CM.frame_matches_surface(page, surface))
        # One pixel of layout noise is tolerated.
        frame.root_box = {"x": 101, "y": 200, "width": 300, "height": 200}
        self.assertIsNone(CM.frame_matches_surface(page, surface))
        # A scroll/move beyond the tolerance is stale.
        frame.root_box = {"x": 105, "y": 200, "width": 300, "height": 200}
        self.assertEqual(CM.frame_matches_surface(page, surface),
                         "texture_surface_stale")
        # Only the owner element moved/resized: still stale.
        frame.root_box = {"x": 100, "y": 200, "width": 300, "height": 200}
        moved = {"x": 100, "y": 200, "width": 250, "height": 200}
        frame.box = moved
        frame.handle.box = moved
        self.assertEqual(CM.frame_matches_surface(page, surface),
                         "texture_surface_stale")

    def test_an_internally_scrolled_frame_is_stale(self) -> None:
        page, frame, surface = self.textured_scene()
        # An iframe scroll moves its :root box (the input origin).
        frame.root_box = {"x": 100, "y": 160, "width": 300, "height": 240}
        self.assertEqual(CM.frame_matches_surface(page, surface),
                         "texture_surface_stale")

    def test_a_missing_frame_index_is_stale(self) -> None:
        page, frame, surface = self.scene()
        self.assertEqual(
            CM.frame_matches_surface(page, {**surface, "frame_index": 9}),
            "texture_surface_stale",
        )


class TextureConfigTests(unittest.TestCase):
    def test_defaults_are_bounded(self) -> None:
        self.assertEqual(
            CM.texture_config({}),
            {"fps": 4.0, "max_nodes": 4, "max_area": 2000000,
             "timeout_ms": 2500},
        )

    def test_env_values_are_parsed_and_clamped(self) -> None:
        config = CM.texture_config({
            "CAMOUFOX_MIRROR_TEXTURE_FPS": "99",
            "CAMOUFOX_MIRROR_TEXTURE_MAX_NODES": "0",
            "CAMOUFOX_MIRROR_TEXTURE_MAX_AREA": "999999999",
            "CAMOUFOX_MIRROR_TEXTURE_TIMEOUT_MS": "nope",
        })
        self.assertEqual(config["fps"], CM.MAX_TEXTURE_FPS)
        self.assertEqual(config["max_nodes"], 1)
        self.assertEqual(config["max_area"], CM.MAX_TEXTURE_AREA)
        self.assertEqual(config["timeout_ms"], CM.DEFAULT_TEXTURE_TIMEOUT_MS)

    def test_mirror_app_reads_the_fps_environment(self) -> None:
        with mock.patch.dict(os.environ,
                             {"CAMOUFOX_MIRROR_TEXTURE_FPS": "7"}):
            app = CM.MirrorApp(lambda: opaque_surface(),
                               lambda event: {"ok": True}, token="7" * 16)
        self.assertEqual(app.texture_fps, 7.0)
        self.assertAlmostEqual(app._texture_interval, 1.0 / 7.0)


class TextureCaptureTests(unittest.TestCase):
    """Compositor textures: one clipped screenshot, fail closed per node."""

    def page(self) -> FakePage:
        return FakePage([FakeFrame("about:blank", main=True)])

    def test_capture_texture_returns_a_png_data_url_and_only_a_clip(self) -> None:
        page = self.page()
        surface = opaque_surface()
        node = CM.find_node(surface["nodes"], "0.1")
        assert node is not None
        result = CM.capture_texture(page, surface, node)
        self.assertNotIn("texture_error", result)
        texture = result["texture"]
        self.assertEqual(texture["mime"], "image/png")
        self.assertEqual(texture["source"], "compositor")
        self.assertEqual((texture["w"], texture["h"]), (120.0, 60.0))
        self.assertTrue(texture["data_url"].startswith(
            CM.TEXTURE_DATA_PREFIX
        ))
        self.assertEqual(CM._sanitize_texture(texture)["data_url"],
                         texture["data_url"])
        self.assertEqual(len(page.screenshot_calls), 1)
        call = page.screenshot_calls[0]
        self.assertEqual(call["type"], "png")
        self.assertEqual(call["clip"], {"x": 120.0, "y": 230.0,
                                        "width": 120.0, "height": 60.0})
        self.assertIn("timeout", call)
        self.assertNotIn("full_page", call)
        self.assertNotIn("fullPage", call)

    def test_capture_uses_the_supplied_config_limits(self) -> None:
        page = self.page()
        surface = opaque_surface()
        node = CM.find_node(surface["nodes"], "0.1")
        assert node is not None
        result = CM.capture_texture(
            page, surface, node,
            config={"max_area": 100, "timeout_ms": 500},
        )
        self.assertEqual(result["texture_error"], "texture_too_large")
        self.assertEqual(page.screenshot_calls, [])
        result = CM.capture_texture(
            page, surface, node, config={"max_area": 100000, "timeout_ms": 500}
        )
        self.assertEqual(page.screenshot_calls[0]["timeout"], 500)
        self.assertIn("texture", result)

    def test_screenshot_failure_and_timeout_fail_closed(self) -> None:
        page = self.page()
        surface = opaque_surface()
        node = CM.find_node(surface["nodes"], "0.1")
        assert node is not None
        page.screenshot_error = RuntimeError("target closed")
        self.assertEqual(
            CM.capture_texture(page, surface, node)["texture_error"],
            "screenshot_failed",
        )
        page.screenshot_error = RuntimeError("Timeout 2500ms exceeded")
        self.assertEqual(
            CM.capture_texture(page, surface, node)["texture_error"],
            "texture_timeout",
        )
        page.screenshot_error = None
        page.screenshot_result = b"not a png"
        self.assertEqual(
            CM.capture_texture(page, surface, node)["texture_error"],
            "screenshot_failed",
        )
        page.screenshot_result = None
        self.assertEqual(
            CM.capture_texture(page, surface, node)["texture_error"],
            "screenshot_failed",
        )

    def test_a_missing_screenshot_api_is_texture_unavailable(self) -> None:
        surface = opaque_surface()
        node = CM.find_node(surface["nodes"], "0.1")
        assert node is not None
        anonymous = SimpleNamespace()
        self.assertEqual(
            CM.capture_texture(anonymous, surface, node)["texture_error"],
            "texture_unavailable",
        )

    def test_non_opaque_node_is_never_textured(self) -> None:
        page = self.page()
        surface = opaque_surface()
        button = CM.find_node(surface["nodes"], "0.0")
        assert button is not None
        self.assertEqual(
            CM.capture_texture(page, surface, button)["texture_error"],
            "texture_invalid",
        )
        self.assertEqual(page.screenshot_calls, [])

    def test_node_limit_marks_the_rest_as_texture_limit(self) -> None:
        raw = simple_raw()
        for index in range(5):
            raw["root"]["children"].append({
                "tag": "canvas",
                "rect": {"x": 10 + index * 20, "y": 30, "w": 20, "h": 20},
                "attrs": {},
                "style": {"display": "block"},
            })
        surface = CM.sanitize_surface(
            raw,
            frame_id="frame-1",
            frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
            viewport={"w": 1024, "h": 768},
        )
        page = self.page()
        CM.attach_textures(
            page, surface, config={"max_nodes": 2, "max_area": 2000000,
                                   "timeout_ms": 500, "fps": 4},
        )
        nodes = [
            node for node in CM.iter_nodes(surface["nodes"])
            if node.get("opaque")
        ]
        self.assertEqual(len(nodes), 5)
        self.assertEqual(sum(1 for n in nodes if n.get("texture")), 2)
        self.assertEqual(
            [n.get("texture_error") for n in nodes[2:]],
            ["texture_limit"] * 3,
        )
        self.assertEqual(surface["textured_count"], 2)
        self.assertEqual(len(page.screenshot_calls), 2)

    def test_canvas_video_and_closed_shadow_all_get_textures(self) -> None:
        raw = simple_raw()
        raw["root"]["children"].extend([
            {"node_id": "0.1", "tag": "canvas",
             "rect": {"x": 10, "y": 20, "w": 120, "h": 60},
             "attrs": {}, "style": {"display": "block"}},
            {"node_id": "0.2", "tag": "video",
             "rect": {"x": 150, "y": 20, "w": 80, "h": 40},
             "attrs": {}, "style": {"display": "block"}},
            {"node_id": "0.3", "tag": "x-closed",
             "opaque": "closed-shadow",
             "rect": {"x": 10, "y": 90, "w": 40, "h": 20},
             "attrs": {}, "style": {"display": "block"}},
        ])
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=raw,
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        surface = CM.capture_surface(page, frame, frame_index=1, textures=True)
        self.assertEqual(surface["opaque_count"], 3)
        self.assertEqual(surface["textured_count"], 3)
        for node_id, tag in (("0.1", "canvas"), ("0.2", "video"),
                             ("0.3", "x-closed")):
            node = CM.find_node(surface["nodes"], node_id)
            assert node is not None
            self.assertEqual(node["tag"], tag)
            self.assertIn("texture", node)
            self.assertNotIn("texture_error", node)
        self.assertEqual(
            [call["clip"] for call in page.screenshot_calls],
            [
                {"x": 110.0, "y": 220.0, "width": 120.0, "height": 60.0},
                {"x": 250.0, "y": 220.0, "width": 80.0, "height": 40.0},
                {"x": 110.0, "y": 290.0, "width": 40.0, "height": 20.0},
            ],
        )

    def test_capture_surface_textures_are_opt_in_and_do_not_change_identity(
        self,
    ) -> None:
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=simple_raw_with_canvas(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        plain = CM.capture_surface(page, frame, frame_index=1)
        plain_node = CM.find_node(plain["nodes"], "0.1")
        assert plain_node is not None
        self.assertNotIn("texture", plain_node)
        self.assertNotIn("texture_error", plain_node)
        self.assertEqual(page.screenshot_calls, [])
        textured = CM.capture_surface(
            page, frame, frame_index=1, textures=True,
            texture_settings={"fps": 4, "max_nodes": 4,
                              "max_area": 2000000, "timeout_ms": 500},
        )
        node = CM.find_node(textured["nodes"], "0.1")
        assert node is not None
        self.assertIn("texture", node)
        self.assertEqual(textured["surface_id"], plain["surface_id"])
        self.assertEqual(textured["textured_count"], 1)
        self.assertEqual(len(page.screenshot_calls), 1)

    def test_texture_failure_leaves_a_usable_surface(self) -> None:
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=simple_raw_with_canvas(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        page.screenshot_error = RuntimeError("gpu lost")
        surface = CM.capture_surface(page, frame, frame_index=1, textures=True)
        node = CM.find_node(surface["nodes"], "0.1")
        assert node is not None
        self.assertNotIn("texture", node)
        self.assertEqual(node["texture_error"], "screenshot_failed")
        html = CM.render_mirror_html(surface, input_path=None)
        self.assertIn("screenshot_failed", html)
        self.assertNotIn(CM.TEXTURE_DATA_PREFIX, html)

    def test_sanitizer_rejects_non_png_and_foreign_textures(self) -> None:
        valid = texture_payload()
        self.assertEqual(CM._sanitize_texture(valid)["source"], "compositor")
        for bad in (
            None,
            {},
            {"data_url": "https://evil.test/x.png", "w": 1, "h": 1},
            {"data_url": "javascript:alert(1)", "w": 1, "h": 1},
            {"data_url": "data:image/svg+xml;base64,PHN2Zz4=",
             "w": 1, "h": 1},
            {"data_url": CM.TEXTURE_DATA_PREFIX + "!!!!", "w": 1, "h": 1},
            {"data_url": valid["data_url"], "w": 0, "h": 0},
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(CM._sanitize_texture(bad))

    def test_sanitizer_normalizes_and_validates_clip_metadata(self) -> None:
        clean = CM._sanitize_texture(texture_payload())
        self.assertEqual(clean["clip_offset"], {"x": 0.0, "y": 0.0})
        self.assertEqual(clean["clip_size"], {"w": 120.0, "h": 60.0})
        partial = CM._sanitize_texture({
            **texture_payload(),
            "clip_offset": {"x": 10, "y": 5},
            "clip_size": {"w": 30, "h": 20},
        })
        self.assertEqual(partial["clip_offset"], {"x": 10.0, "y": 5.0})
        self.assertEqual(partial["clip_size"], {"w": 30.0, "h": 20.0})
        for bad in (
            {"clip_offset": {"x": -1, "y": 0}},
            {"clip_offset": {"x": 0, "y": -1}},
            {"clip_size": {"w": 0, "h": 20}},
            {"clip_size": {"w": 30, "h": 0}},
            {"clip_offset": {"x": 99999, "y": 0},
             "clip_size": {"w": 99999, "h": 20}},
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(CM._sanitize_texture({
                    **texture_payload(), **bad,
                }))

    def test_source_has_no_canvas_readback_or_full_page_screenshot(self) -> None:
        source = CM_PATH.read_text(encoding="utf-8")
        self.assertNotIn("toDataURL(", source)
        self.assertNotIn("getImageData(", source)
        self.assertNotIn("readPixels(", source)
        self.assertNotIn("full_page=", source)
        self.assertNotIn("fullPage=", source)
        self.assertNotIn("captureBeyondViewport", source)


class TargetProbeJsTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_probe_js_distinguishes_unfocused_body_and_focused_target(self) -> None:
        script = r"""
const src = %s;
const fn = eval("(" + src + ")");
class El {
  constructor(tag, id) {
    this.tagName = tag; this.id = id; this.children = [];
    this.parentNode = null; this.shadowRoot = null; this.tabIndex = -1;
    this.isContentEditable = false;
  }
  append(child) { child.parentNode = this; this.children.push(child); return child; }
}
const html = new El("HTML", "html");
const head = new El("HEAD", "head");
const body = new El("BODY", "body");
html.append(head); html.append(body);
const input = body.append(new El("INPUT", "answer")); input.tabIndex = 0;
const wrap = body.append(new El("DIV", "wrap"));
const inner = wrap.append(new El("INPUT", "inner")); inner.tabIndex = 0;
const overlay = body.append(new El("DIV", "overlay"));
const document = {
  documentElement: html, body: body, activeElement: body,
  hasFocus: function () { return false; },
  elementFromPoint: function () { return input; }
};
function run(active, hasFocus, id, hit) {
  document.activeElement = active;
  document.hasFocus = function () { return hasFocus; };
  document.elementFromPoint = function () { return hit; };
  return fn({node_id: id, x: 10, y: 10});
}
console.log(JSON.stringify({
  unfocused: run(body, false, "0.1.0", input),
  bodyActive: run(body, true, "0.1.0", input),
  focused: run(input, true, "0.1.0", input),
  htmlTarget: run(html, true, "0", input),
  wrapperDescendant: run(inner, true, "0.1.1", inner),
  covered: run(input, true, "0.1.0", overlay)
}));
""" % json.dumps(CM.TARGET_PROBE_JS)
        proc = subprocess.run(
            ["node", "-e", script], capture_output=True, text=True, timeout=20
        )
        self.assertEqual(proc.returncode, 0, proc.stderr[-1000:])
        data = json.loads(proc.stdout)
        self.assertFalse(CM._focus_allowed(data["unfocused"]))
        self.assertFalse(CM._focus_allowed(data["bodyActive"]))
        self.assertTrue(CM._focus_allowed(data["focused"]))
        self.assertFalse(CM._focus_allowed(data["htmlTarget"]))
        self.assertTrue(CM._focus_allowed(data["wrapperDescendant"]))
        self.assertFalse(data["covered"]["hit"])

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_probe_js_reports_target_hit_details_and_covered_by(self) -> None:
        script = r"""
const src = %s;
const fn = eval("(" + src + ")");
class El {
  constructor(tag, id) {
    this.tagName = tag; this.id = id; this.children = [];
    this.parentNode = null; this.shadowRoot = null; this.tabIndex = -1;
    this.isContentEditable = false; this.attrs = {}; this.className = "";
    this.textContent = ""; this.innerText = undefined;
  }
  getAttribute(name) { return this.attrs[name] || ""; }
  append(child) { child.parentNode = this; this.children.push(child); return child; }
}
const html = new El("HTML", "html");
const head = new El("HEAD", "head");
const body = new El("BODY", "body");
html.append(head); html.append(body);
const target = body.append(new El("DIV", "target"));
target.className = "btn primary";
target.attrs.role = "button";
target.textContent = "Weiter";
const overlay = body.append(new El("DIV", "overlay"));
overlay.className = "overlay dim";
overlay.attrs.role = "presentation";
const document = {
  documentElement: html, body: body, activeElement: body,
  hasFocus: function () { return true; },
  elementFromPoint: function () { return target; }
};
document.elementFromPoint = function () { return overlay; };
const covered = fn({node_id: "0.1.0", x: 10, y: 10});
document.elementFromPoint = function () { return target; };
const matched = fn({node_id: "0.1.0", x: 10, y: 10});
console.log(JSON.stringify({covered: covered, matched: matched}));
""" % json.dumps(CM.TARGET_PROBE_JS)
        proc = subprocess.run(
            ["node", "-e", script], capture_output=True, text=True, timeout=20
        )
        self.assertEqual(proc.returncode, 0, proc.stderr[-1000:])
        data = json.loads(proc.stdout)
        covered = data["covered"]
        self.assertFalse(covered["matched"])
        self.assertEqual(covered["covered_by"], "div.overlay")
        self.assertEqual(covered["target_info"]["tag"], "div")
        self.assertEqual(covered["target_info"]["class"], "btn")
        self.assertEqual(covered["target_info"]["role"], "button")
        self.assertEqual(covered["target_info"]["text"], "Weiter")
        self.assertFalse(covered["target_info"]["disabled"])
        self.assertEqual(covered["hit_info"]["class"], "overlay")
        self.assertEqual(covered["hit_info"]["ancestors"][0], "body")
        matched = data["matched"]
        self.assertTrue(matched["matched"])
        self.assertEqual(matched["covered_by"], "")
        self.assertEqual(matched["hit_info"]["tag"], "div")
        self.assertEqual(matched["hit_info"]["class"], "btn")


class PageHitJsTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_closed_shadow_host_is_accepted_only_without_an_overlay(self) -> None:
        script = r"""
const src = %s;
const fn = eval("(" + src + ")");
class Doc {
  constructor() { this.nodeType = 9; this._hit = null; }
  elementFromPoint() { return this._hit; }
}
class ShadowRoot {
  constructor(host) { this.nodeType = 11; this.host = host; this._hit = null; }
  getRootNode() { return this; }
  elementFromPoint() { return this._hit; }
}
class El {
  constructor(tag, id, doc) {
    this.tagName = tag; this.id = id; this.ownerDocument = doc;
    this.parentNode = null; this.children = []; this.shadowRoot = null;
  }
  append(child) { child.parentNode = this; this.children.push(child); return child; }
  contains(other) {
    let node = other;
    while (node) { if (node === this) return true; node = node.parentNode; }
    return false;
  }
  getRootNode() {
    let node = this;
    while (node.parentNode) node = node.parentNode;
    return node;
  }
}
const doc = new Doc();
const html = new El("HTML", "html", doc);
const body = new El("BODY", "body", doc);
html.append(body);
html.parentNode = doc;
const host = body.append(new El("X-HOST", "host", doc));
const root = new ShadowRoot(host);
const frame = new El("IFRAME", "frame", doc);
const overlay = new El("DIV", "overlay", doc);
frame.parentNode = root;
overlay.parentNode = root;
const outerOverlay = body.append(new El("DIV", "outer-overlay", doc));
function run(docHit, rootHit) {
  doc._hit = docHit;
  root._hit = rootHit;
  return fn(frame, {x: 10, y: 10});
}
console.log(JSON.stringify({
  clear: run(host, frame),
  shadowOverlay: run(host, overlay),
  outerOverlay: run(outerOverlay, frame),
  direct: run(frame, null)
}));
""" % json.dumps(CM.PAGE_HIT_JS)
        proc = subprocess.run(
            ["node", "-e", script], capture_output=True, text=True, timeout=20
        )
        self.assertEqual(proc.returncode, 0, proc.stderr[-1000:])
        data = json.loads(proc.stdout)
        self.assertTrue(data["clear"]["matches"])
        self.assertTrue(data["clear"]["via_host"])
        self.assertFalse(data["shadowOverlay"]["matches"])
        self.assertFalse(data["shadowOverlay"]["via_host"])
        self.assertFalse(data["outerOverlay"]["matches"])
        self.assertTrue(data["direct"]["matches"])
        self.assertFalse(data["direct"]["via_host"])


class InputTests(unittest.TestCase):
    def test_maps_node_relative_to_the_root_box_without_an_offset(self) -> None:
        surface = input_surface()
        mapped, error = CM.map_point(surface, "0.0", 5, 6)
        self.assertIsNone(error)
        assert mapped is not None
        # frame_root_box (100,200) + node rect (10,20) + rel (5,6).
        self.assertEqual((mapped["x"], mapped["y"]), (115.0, 226.0))
        center, error = CM.map_point(surface, "0.0")
        self.assertIsNone(error)
        assert center is not None
        self.assertEqual((center["x"], center["y"]), (160.0, 240.0))

    def test_relative_coordinates_are_clamped_into_the_node(self) -> None:
        mapped, error = CM.map_point(input_surface(), "0.0", 999, -50)
        self.assertIsNone(error)
        assert mapped is not None
        self.assertEqual((mapped["x"], mapped["y"]), (210.0, 220.0))

    def test_local_root_origin_is_subtracted_before_scaling(self) -> None:
        surface = CM.sanitize_surface(
            simple_raw(),
            frame_id="frame-1",
            frame_box={"x": 100, "y": 100, "w": 400, "h": 300},
            frame_root_box={"x": 100, "y": 100, "w": 400, "h": 300},
            frame_scale={"x": 1.0, "y": 1.0},
            frame_local_origin={"x": 10, "y": 5},
            viewport={"w": 1024, "h": 768},
        )
        mapped, error = CM.map_point(surface, "0.0", 5, 6)
        self.assertIsNone(error)
        assert mapped is not None
        # 100 + (10 - 10 + 5), 100 + (20 - 5 + 6).
        self.assertEqual((mapped["x"], mapped["y"]), (105.0, 121.0))

    def test_transparent_node_is_not_a_click_target(self) -> None:
        raw = simple_raw()
        raw["root"]["children"][0]["style"]["opacity"] = "0"
        surface = CM.sanitize_surface(
            raw, frame_id="frame-1",
            frame_box={"x": 0, "y": 0, "w": 400, "h": 300},
            viewport={"w": 800, "h": 600},
        )
        _, error = CM.map_point(surface, "0.0")
        assert error is not None
        self.assertEqual(error["error_code"], "node_not_visible")

    def test_unknown_node_and_viewport_escape_are_errors(self) -> None:
        surface = input_surface()
        _, error = CM.map_point(surface, "0.9")
        assert error is not None
        self.assertEqual(error["error_code"], "node_not_found")
        _, error = CM.map_point(surface, "0.0", 5000, 0)
        # Clamped to the node, then checked against the viewport/frame.
        self.assertIsNone(error)
        small = CM.sanitize_surface(
            simple_raw(), frame_id="frame-1",
            frame_box={"x": 100, "y": 700, "w": 300, "h": 200},
            viewport={"w": 200, "h": 200},
        )
        _, error = CM.map_point(small, "0.0")
        assert error is not None
        self.assertEqual(error["error_code"], "outside_viewport")

    def test_click_uses_page_mouse_and_never_the_dom(self) -> None:
        page, frame = input_page()
        page.evaluate = mock.Mock(side_effect=AssertionError("no DOM evaluation"))
        surface = input_surface()
        reply = CM.apply_input(page, surface,
                               {"kind": "click", "node_id": "0.0", "rel_x": 5,
                                "rel_y": 6})
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["mode"], "trusted")
        self.assertEqual(page.mouse.calls, [("click", 115.0, 226.0)])
        self.assertEqual(page.keyboard.calls, [])
        self.assertEqual(page.brought_to_front, 1)
        page.evaluate.assert_not_called()
        self.assertIn(CM.TARGET_PROBE_JS,
                      [script for script, _arg in frame.eval_calls])

    def test_click_is_rejected_when_the_hit_test_misses_the_node(self) -> None:
        page, _frame = input_page(hit=False)
        reply = CM.apply_input(
            page, input_surface(), {"kind": "click", "node_id": "0.0"}
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "hit_test_failed")
        self.assertEqual(page.mouse.calls, [])

    def test_page_hit_test_rejects_a_parent_overlay(self) -> None:
        page, frame = input_page()
        assert frame.handle is not None
        frame.handle.page_hit_state = {"found": True, "matches": False,
                                       "tag": "div"}
        reply = CM.apply_input(
            page, input_surface(), {"kind": "click", "node_id": "0.0"}
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "page_hit_test_failed")
        self.assertEqual(page.mouse.calls, [])
        self.assertNotIn(CM.TARGET_PROBE_JS,
                         [script for script, _arg in frame.eval_calls])

    def test_move_down_up_are_pointer_events(self) -> None:
        page, _frame = input_page()
        surface = input_surface()
        self.assertTrue(CM.apply_input(page, surface,
                                       {"kind": "move", "node_id": "0.0"})["ok"])
        self.assertTrue(CM.apply_input(page, surface,
                                       {"kind": "down", "node_id": "0.0"})["ok"])
        self.assertTrue(CM.apply_input(page, surface,
                                       {"kind": "up", "node_id": "0.0"})["ok"])
        self.assertEqual(
            page.mouse.calls,
            [("move", 160.0, 240.0), ("move", 160.0, 240.0), ("down", 0.0, 0.0),
             ("move", 160.0, 240.0), ("up", 0.0, 0.0)],
        )

    def test_key_and_text_use_the_keyboard_after_focus(self) -> None:
        page, _frame = input_page()
        surface = input_surface()
        self.assertTrue(CM.apply_input(
            page, surface,
            {"kind": "key", "key": "Enter", "node_id": "0.0"},
        )["ok"])
        self.assertTrue(CM.apply_input(
            page, surface,
            {"kind": "text", "text": "abc\x00def", "node_id": "0.0"},
        )["ok"])
        self.assertEqual(page.keyboard.calls,
                         [("press", "Enter"), ("type", "abcdef")])
        self.assertEqual(page.mouse.calls, [])

    def test_key_and_text_require_focus_in_the_target_frame(self) -> None:
        page, _frame = input_page(focus=False)
        surface = input_surface()
        for event in (
            {"kind": "key", "key": "Enter", "node_id": "0.0"},
            {"kind": "text", "text": "secret", "node_id": "0.0"},
        ):
            with self.subTest(event=event):
                reply = CM.apply_input(page, surface, event)
                self.assertFalse(reply["ok"])
                self.assertEqual(reply["error_code"], "focus_required")
        self.assertEqual(page.keyboard.calls, [])

    def test_key_and_text_require_document_focus(self) -> None:
        page, frame = input_page()
        frame.target_state["has_focus"] = False
        surface = input_surface()
        for event in (
            {"kind": "key", "key": "Enter", "node_id": "0.0"},
            {"kind": "text", "text": "secret", "node_id": "0.0"},
        ):
            with self.subTest(event=event):
                reply = CM.apply_input(page, surface, event)
                self.assertFalse(reply["ok"])
                self.assertEqual(reply["error_code"], "focus_required")
        self.assertEqual(page.keyboard.calls, [])

    def test_key_and_text_reject_body_or_html_targets(self) -> None:
        page, frame = input_page()
        frame.target_state["target_is_root"] = True
        frame.target_state["target_focusable"] = False
        surface = input_surface()
        for event in (
            {"kind": "key", "key": "Enter", "node_id": "0.0"},
            {"kind": "text", "text": "secret", "node_id": "0.0"},
        ):
            with self.subTest(event=event):
                reply = CM.apply_input(page, surface, event)
                self.assertFalse(reply["ok"])
                self.assertEqual(reply["error_code"], "focus_required")
        self.assertEqual(page.keyboard.calls, [])

    def test_key_and_text_reject_a_root_active_element(self) -> None:
        page, frame = input_page()
        frame.target_state["active_is_target"] = False
        frame.target_state["active_is_descendant"] = False
        frame.target_state["active_is_root"] = True
        surface = input_surface()
        for event in (
            {"kind": "key", "key": "Enter", "node_id": "0.0"},
            {"kind": "text", "text": "secret", "node_id": "0.0"},
        ):
            with self.subTest(event=event):
                reply = CM.apply_input(page, surface, event)
                self.assertFalse(reply["ok"])
                self.assertEqual(reply["error_code"], "focus_required")
        self.assertEqual(page.keyboard.calls, [])

    def test_key_allows_a_focused_descendant_of_a_wrapper(self) -> None:
        page, frame = input_page()
        frame.target_state["active_is_target"] = False
        frame.target_state["active_is_descendant"] = True
        frame.target_state["target_focusable"] = False
        reply = CM.apply_input(
            page, input_surface(),
            {"kind": "key", "key": "Enter", "node_id": "0.0"},
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(page.keyboard.calls, [("press", "Enter")])

    def test_key_and_text_require_a_node_id(self) -> None:
        page, _frame = input_page()
        surface = input_surface()
        for event in (
            {"kind": "key", "key": "Enter"},
            {"kind": "text", "text": "secret"},
        ):
            with self.subTest(event=event):
                reply = CM.apply_input(page, surface, event)
                self.assertFalse(reply["ok"])
                self.assertEqual(reply["error_code"], "focus_required")
        self.assertEqual(page.keyboard.calls, [])

    def test_bad_events_are_rejected(self) -> None:
        page, _frame = input_page()
        surface = input_surface()
        for event in (
            {"kind": "click", "node_id": "0.9"},
            {"kind": "tap", "node_id": "0.0"},
            {"kind": "key", "key": "\n", "node_id": "0.0"},
            {"kind": "text", "text": "   ", "node_id": "0.0"},
            {"kind": "click", "node_id": "0.0", "rel_x": "x"},
        ):
            with self.subTest(event=event):
                self.assertFalse(CM.apply_input(page, surface, event)["ok"])
        self.assertEqual(page.mouse.calls, [])
        self.assertEqual(page.keyboard.calls, [])

    def test_apply_input_from_page_recaptures_before_clicking(self) -> None:
        page, frame = input_page()
        surface = CM.capture_surface(
            page, frame, frame_id="frame-1", frame_index=1
        )
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "node_id": "0.0", "kind": "click",
             "rel_x": 5, "rel_y": 6, "surface_id": surface["surface_id"]},
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["mode"], "trusted")
        self.assertEqual(reply["surface_id"], surface["surface_id"])
        self.assertEqual(page.mouse.calls, [("click", 115.0, 226.0)])
        self.assertTrue(frame.eval_calls)

    def test_apply_input_from_page_requires_a_surface_id(self) -> None:
        page, _frame = input_page()
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "node_id": "0.0", "kind": "click"},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "surface_required")
        self.assertEqual(page.mouse.calls, [])

    def test_apply_input_from_page_rejects_a_stale_surface(self) -> None:
        page, _frame = input_page()
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "node_id": "0.0", "kind": "click",
             "surface_id": "old"},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "stale_surface")
        self.assertEqual(page.mouse.calls, [])

    def test_apply_input_from_page_reports_a_stale_node(self) -> None:
        page, frame = input_page()
        surface = CM.capture_surface(
            page, frame, frame_id="frame-1", frame_index=1
        )
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "node_id": "0.7", "kind": "click",
             "surface_id": surface["surface_id"]},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "node_not_found")
        self.assertEqual(page.mouse.calls, [])

    def test_an_explicit_unknown_frame_is_not_redirected(self) -> None:
        page, frame = input_page()
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-9", "node_id": "0.0", "kind": "click",
             "surface_id": "x"},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "frame_not_found")
        self.assertEqual(page.mouse.calls, [])
        self.assertEqual(frame.eval_calls, [])

    def test_an_ordinary_frame_is_not_a_surface_or_input_target(self) -> None:
        ordinary = FakeFrame(
            "https://example.test/ordinary",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=simple_raw(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), ordinary])
        with self.assertRaises(CM.FrameResolutionError) as capture:
            CM.capture_surface(page, ordinary, frame_index=1)
        self.assertEqual(capture.exception.code, "not_a_challenge_frame")
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "node_id": "0.0", "kind": "click",
             "surface_id": "x"},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "not_a_challenge_frame")
        self.assertEqual(ordinary.eval_calls, [])


class TargetReportTests(unittest.TestCase):
    """The read-only target report and the shared pre-click check."""

    def covered_scene(
        self, *, surface: dict[str, Any] | None = None
    ) -> tuple[FakePage, FakeFrame, dict[str, Any]]:
        page, frame = input_page(hit=False)
        frame.target_state.update({
            "hit": False,
            "hit_found": True,
            "matched": False,
            "covered_by": "div.overlay",
            "target_info": {
                "tag": "div",
                "id": "target",
                "class": "button",
                "role": "button",
                "text": "Weiter",
                "disabled": False,
                "ancestors": ["div.frame"],
            },
            "hit_info": {
                "tag": "div",
                "class": "overlay",
                "role": "presentation",
                "text": "",
                "ancestors": ["div.wrap", "body"],
            },
        })
        return page, frame, surface or input_surface()

    def test_matched_button_reports_a_click_and_stays_trusted(self) -> None:
        page, frame = input_page()
        surface = input_surface()
        report = CM.inspect_target(frame, surface, "0.0")
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["matched"])
        self.assertEqual(report["target"]["tag"], "button")
        self.assertEqual(report["target"]["text"], "I am human")
        self.assertFalse(report["disabled"])
        self.assertEqual(report["covered_by"], "")
        self.assertEqual(report["suggested_action"], "click")
        self.assertIsNone(report["skip_node_id"])
        self.assertEqual(report["point"], {"x": 160.0, "y": 240.0})
        reply = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(page.mouse.calls, [("click", 160.0, 240.0)])

    def test_covered_button_reports_target_covered_without_an_event(self) -> None:
        page, frame, surface = self.covered_scene()
        report = CM.inspect_target(frame, surface, "0.0")
        self.assertTrue(report["ok"], report)
        self.assertFalse(report["matched"])
        self.assertEqual(report["covered_by"], "div.overlay")
        self.assertEqual(report["target"]["text"], "Weiter")
        self.assertEqual(report["suggested_action"], "skip_or_retry")

        reply = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "target_covered")
        self.assertEqual(reply["covered_by"], "div.overlay")
        self.assertEqual(reply["hit"]["class"], "overlay")
        self.assertEqual(reply["target"]["text"], "Weiter")
        self.assertFalse(reply["matched"])
        self.assertEqual(reply["suggested_action"], "skip_or_retry")
        self.assertIsNone(reply.get("skip_node_id"))
        self.assertNotIn("verified", reply)
        self.assertEqual(page.mouse.calls, [])

    def test_disabled_button_reports_target_disabled_without_an_event(self) -> None:
        page, frame = input_page()
        frame.target_state.update({
            "hit": True,
            "hit_found": True,
            "matched": True,
            "target_info": {
                "tag": "div",
                "class": "button",
                "role": "button",
                "text": "Weiter",
                "disabled": True,
                "aria_disabled": "true",
            },
            "hit_info": {
                "tag": "div",
                "class": "button",
                "role": "button",
                "text": "Weiter",
            },
        })
        reply = CM.apply_input(
            page, input_surface(), {"kind": "click", "node_id": "0.0"}
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "target_disabled")
        self.assertTrue(reply["disabled"])
        self.assertEqual(reply["target"]["text"], "Weiter")
        self.assertEqual(reply["suggested_action"], "skip_or_retry")
        self.assertNotIn("verified", reply)
        self.assertEqual(page.mouse.calls, [])

    def test_skip_control_is_reported_as_a_hint_only(self) -> None:
        page, frame, surface = self.covered_scene(surface=skip_surface())
        report = CM.inspect_target(frame, surface, "0.0")
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["suggested_action"], "skip_or_retry")
        self.assertEqual(report["skip_node_id"], "0.1")
        reply = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}
        )
        self.assertEqual(reply["error_code"], "target_covered")
        self.assertEqual(reply["skip_node_id"], "0.1")
        self.assertEqual(page.mouse.calls, [])

    def test_target_details_are_sanitized_and_covered_by_is_revalidated(self) -> None:
        page, frame, surface = self.covered_scene()
        frame.target_state["target_info"] = {
            "tag": "div",
            "class": "button",
            "role": "button",
            "text": "token" + "=supersecretvalue123",
            "disabled": False,
        }
        frame.target_state["covered_by"] = "https://evil.test/@x"
        report = CM.inspect_target(frame, surface, "0.0")
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["target"]["text"], "token=<redacted>")
        # A page-controlled descriptor that is not tag[.class]/tag[role] is
        # discarded and rebuilt from the sanitised hit detail.
        self.assertEqual(report["covered_by"], "div.overlay")
        self.assertNotIn("evil.test", json.dumps(report))


class CanvasPointerTargetTests(unittest.TestCase):
    """Canvas/video nodes are legitimate pointer targets, never a blind click."""

    def scene(
        self, *, tag: str = "canvas", hit: bool = True
    ) -> tuple[FakePage, FakeFrame, dict[str, Any]]:
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=simple_raw_with_canvas(),
        )
        frame.target_state["hit"] = hit
        frame.target_state["hit_tag"] = tag
        frame.target_state["active_is_target"] = False
        frame.target_state["active_is_descendant"] = False
        frame.target_state["target_focusable"] = False
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        surface = CM.capture_surface(page, frame, frame_id="frame-1",
                                     frame_index=1)
        return page, frame, surface

    def test_canvas_is_counted_and_ready_as_a_pointer_target(self) -> None:
        page, _frame, surface = self.scene()
        canvas = CM.find_node(surface["nodes"], "0.1")
        assert canvas is not None
        self.assertTrue(CM._node_interactive(canvas))
        self.assertGreaterEqual(CM.surface_stats(surface)["interactive"], 1)
        ready = CM.input_readiness(page, surface, node_id="0.1")
        self.assertTrue(ready["ok"], ready)
        self.assertFalse(ready["focus_required"])
        self.assertEqual(ready["node_id"], "0.1")

    def test_video_is_a_pointer_target(self) -> None:
        page, _frame, surface = self.scene(tag="video")
        ready = CM.input_readiness(page, surface, node_id="0.1")
        self.assertTrue(ready["ok"], ready)

    def test_click_on_a_canvas_maps_to_the_real_node(self) -> None:
        page, _frame, surface = self.scene()
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "kind": "click", "node_id": "0.1",
             "rel_x": 10, "rel_y": 20,
             "surface_id": surface["surface_id"]},
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["mode"], "trusted")
        # frame_root_box (100,200) + node (20,30) + rel (10,20).
        self.assertEqual(page.mouse.calls, [("click", 130.0, 250.0)])

    def test_canvas_target_report_is_matched_and_clickable(self) -> None:
        page, frame, surface = self.scene()
        report = CM.inspect_target(frame, surface, "0.1")
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["matched"])
        self.assertEqual(report["target"]["tag"], "canvas")
        self.assertEqual(report["covered_by"], "")
        self.assertFalse(report["disabled"])
        self.assertEqual(report["suggested_action"], "click")
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "kind": "click", "node_id": "0.1",
             "surface_id": surface["surface_id"]},
        )
        self.assertTrue(reply["ok"], reply)

    def test_a_missed_canvas_hit_sends_no_click(self) -> None:
        page, _frame, surface = self.scene(hit=False)
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "kind": "click", "node_id": "0.1",
             "surface_id": surface["surface_id"]},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "hit_test_failed")
        self.assertEqual(page.mouse.calls, [])
        ready = CM.input_readiness(page, surface, node_id="0.1")
        self.assertFalse(ready["ok"])
        self.assertEqual(ready["blocker"], "hit_test_failed")

    def test_a_background_canvas_does_not_shadow_a_real_control(self) -> None:
        raw = simple_raw()
        raw["root"]["children"] = [
            {"node_id": "0.0", "tag": "canvas",
             "rect": {"x": 0, "y": 0, "w": 200, "h": 100},
             "attrs": {}, "style": {"display": "block"}},
            {"node_id": "0.1", "tag": "button",
             "rect": {"x": 10, "y": 20, "w": 100, "h": 40},
             "attrs": {"type": "button"}, "style": {"display": "block"},
             "text": "Verify"},
        ]
        surface = CM.sanitize_surface(
            raw, frame_id="frame-1", frame_index=1,
            frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
            viewport={"w": 1024, "h": 768},
        )
        first = CM.first_interactive_node(surface)
        assert first is not None
        self.assertEqual(first["tag"], "button")
        canvas = CM.find_node(surface["nodes"], "0.0")
        assert canvas is not None
        self.assertTrue(CM._node_interactive(canvas))


class HumanLeaseInputTests(unittest.TestCase):
    """The loopback mirror is a human lease: diagnose, never block blindly.

    A person can see the real widget.  A DOM hit test that reports an overlay
    or a ``disabled`` label is therefore a hint, not a veto; the only hard
    guards are the committed frame box and the parent-document hit test.  The
    direct agent path stays target-guarded.
    """

    def covered_scene(
        self, *, surface: dict[str, Any] | None = None
    ) -> tuple[FakePage, FakeFrame, dict[str, Any]]:
        page, frame = input_page(hit=False)
        frame.target_state.update({
            "hit": False,
            "hit_found": True,
            "matched": False,
            "covered_by": "div.overlay",
            "target_info": {
                "tag": "div",
                "class": "button",
                "role": "button",
                "text": "Weiter",
                "disabled": False,
            },
            "hit_info": {
                "tag": "div",
                "class": "overlay",
                "role": "presentation",
            },
        })
        return page, frame, surface or input_surface()

    def disabled_scene(self) -> tuple[FakePage, FakeFrame, dict[str, Any]]:
        page, frame = input_page()
        frame.target_state.update({
            "hit": True,
            "hit_found": True,
            "matched": True,
            "target_info": {
                "tag": "div",
                "class": "button",
                "role": "button",
                "text": "Weiter",
                "disabled": True,
                "aria_disabled": "true",
            },
            "hit_info": {
                "tag": "div",
                "class": "button",
                "role": "button",
            },
        })
        return page, frame, input_surface()

    def test_covered_target_is_delivered_for_the_human_lease(self) -> None:
        page, frame, surface = self.covered_scene()
        reply = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}, human=True
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["mode"], "trusted")
        self.assertTrue(reply["human_lease"])
        self.assertEqual(reply["mapping"], "node")
        self.assertEqual(reply["guards"], {"frame_box": True, "parent_hit": True})
        self.assertEqual(page.mouse.calls, [("click", 160.0, 240.0)])
        diagnostics = reply["diagnostics"]
        self.assertFalse(diagnostics["matched"])
        self.assertEqual(diagnostics["covered_by"], "div.overlay")
        self.assertEqual(diagnostics["target"]["text"], "Weiter")
        self.assertEqual(diagnostics["suggested_action"], "skip_or_retry")
        self.assertNotIn("error_code", reply)

    def test_disabled_target_is_delivered_for_the_human_lease(self) -> None:
        page, _frame, surface = self.disabled_scene()
        reply = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}, human=True
        )
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["diagnostics"]["disabled"])
        self.assertEqual(reply["diagnostics"]["target"]["text"], "Weiter")
        self.assertEqual(page.mouse.calls, [("click", 160.0, 240.0)])

    def test_the_event_dict_cannot_enable_the_human_lease(self) -> None:
        page, _frame, surface = self.covered_scene()
        reply = CM.apply_input(
            page,
            surface,
            {"kind": "click", "node_id": "0.0",
             "human": True, "lease": "human", "human_lease": True},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "target_covered")
        self.assertEqual(page.mouse.calls, [])

    def test_direct_agent_input_remains_target_guarded(self) -> None:
        page, _frame, surface = self.covered_scene()
        covered = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}
        )
        self.assertFalse(covered["ok"])
        self.assertEqual(covered["error_code"], "target_covered")
        page, _frame, surface = self.disabled_scene()
        disabled = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}
        )
        self.assertFalse(disabled["ok"])
        self.assertEqual(disabled["error_code"], "target_disabled")
        self.assertEqual(page.mouse.calls, [])

    def test_frame_relative_fallback_for_a_detached_node(self) -> None:
        page, _frame, surface = self.covered_scene()
        reply = CM.apply_input(
            page,
            surface,
            {"kind": "click", "node_id": "0.7",
             "frame_rel_x": 5, "frame_rel_y": 6},
            human=True,
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["mapping"], "frame_rel")
        # frame_box (100,200) + frame-relative (5,6).
        self.assertEqual(page.mouse.calls, [("click", 105.0, 206.0)])
        self.assertEqual(
            reply["diagnostics"]["target_error"], "node_not_found"
        )
        # The same stale node without the human lease stays fail closed.
        page.mouse.calls.clear()
        agent = CM.apply_input(
            page,
            surface,
            {"kind": "click", "node_id": "0.7",
             "frame_rel_x": 5, "frame_rel_y": 6},
        )
        self.assertFalse(agent["ok"])
        self.assertEqual(agent["error_code"], "node_not_found")
        self.assertEqual(page.mouse.calls, [])

    def test_frame_relative_point_cannot_leave_the_frame(self) -> None:
        page, _frame, surface = self.covered_scene()
        for event in (
            {"kind": "click", "node_id": "0.7",
             "frame_rel_x": 5000, "frame_rel_y": 6},
            {"kind": "click", "node_id": "0.7",
             "frame_rel_x": 5, "frame_rel_y": -500},
        ):
            with self.subTest(event=event):
                reply = CM.apply_input(page, surface, event, human=True)
                self.assertFalse(reply["ok"])
                self.assertEqual(reply["error_code"], "outside_frame")
        self.assertEqual(page.mouse.calls, [])

    def test_a_reused_node_path_is_never_the_human_click_target(self) -> None:
        """The same path can name a different element in a newer tree."""
        raw = simple_raw()
        raw["root"]["children"][0]["rect"]["x"] = 200
        surface = CM.sanitize_surface(
            raw, frame_id="frame-1", frame_index=1,
            frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
            viewport={"w": 1024, "h": 768},
        )
        page, _frame = input_page()
        reply = CM.apply_input(
            page,
            surface,
            {"kind": "click", "node_id": "0.0",
             "frame_rel_x": 30, "frame_rel_y": 40},
            human=True,
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["mapping"], "frame_rel")
        self.assertIs(reply["node_id_ignored"], True)
        # The clicked point is frame box (100,200) + (30,40) = (130,240), not
        # the reused node's centre (100+200+50, 200+20+20) = (350,240).
        self.assertEqual(page.mouse.calls, [("click", 130.0, 240.0)])

    def test_current_surface_frame_point_still_ignores_the_node(self) -> None:
        page, frame = input_page()
        surface = CM.capture_surface(
            page, frame, frame_id="frame-1", frame_index=1
        )
        event = {"frame_id": "frame-1", "kind": "click", "node_id": "0.0",
                 "frame_rel_x": 30, "frame_rel_y": 40,
                 "surface_id": surface["surface_id"]}
        human = CM.apply_input_from_page(page, dict(event), human=True)
        self.assertTrue(human["ok"], human)
        self.assertIs(human["node_id_ignored"], True)
        # frame point (130,240), not the node centre (160,240).
        self.assertEqual(page.mouse.calls, [("click", 130.0, 240.0)])
        # The agent path has no frame-relative concept: the same event still
        # maps the node centre and does not gain the human point.
        page.mouse.calls.clear()
        agent = CM.apply_input_from_page(page, dict(event))
        self.assertTrue(agent["ok"], agent)
        self.assertNotIn("node_id_ignored", agent)
        self.assertEqual(page.mouse.calls, [("click", 160.0, 240.0)])

    def test_a_stale_key_event_is_not_tolerated_by_the_point(self) -> None:
        page, frame = input_page()
        surface = CM.capture_surface(
            page, frame, frame_id="frame-1", frame_index=1
        )
        frame.raw["root"]["children"][0]["rect"]["x"] = 12.0
        reply = CM.apply_input_from_page(
            page,
            {"frame_id": "frame-1", "kind": "key", "key": "Enter",
             "node_id": "0.0", "frame_rel_x": 20, "frame_rel_y": 30,
             "surface_id": surface["surface_id"]},
            human=True,
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "stale_surface")
        self.assertEqual(page.keyboard.calls, [])

    def test_human_click_still_requires_the_parent_hit_test(self) -> None:
        page, frame, surface = self.covered_scene()
        assert frame.handle is not None
        frame.handle.page_hit_state = {
            "found": True, "matches": False, "tag": "div",
        }
        reply = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}, human=True
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "page_hit_test_failed")
        self.assertEqual(page.mouse.calls, [])

    def test_stale_surface_is_tolerated_only_with_a_frame_relative_point(
        self,
    ) -> None:
        page, frame = input_page()
        surface = CM.capture_surface(
            page, frame, frame_id="frame-1", frame_index=1
        )
        frame.raw["root"]["children"][0]["rect"]["x"] = 12.0
        base = {"frame_id": "frame-1", "kind": "click", "node_id": "0.0",
                "surface_id": surface["surface_id"]}
        agent = CM.apply_input_from_page(page, dict(base))
        self.assertEqual(agent["error_code"], "stale_surface")
        human_without = CM.apply_input_from_page(page, dict(base), human=True)
        self.assertEqual(human_without["error_code"], "stale_surface")
        point = dict(base, frame_rel_x=20, frame_rel_y=30)
        human = CM.apply_input_from_page(page, point, human=True)
        self.assertTrue(human["ok"], human)
        self.assertTrue(human["stale_surface_tolerated"])
        self.assertIs(human["node_id_ignored"], True)
        # frame box (100,200) + (20,30), not the moved node's centre.
        self.assertEqual(page.mouse.calls, [("click", 120.0, 230.0)])

    def test_canvas_click_passes_a_transparent_overlay(self) -> None:
        frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=simple_raw_with_canvas(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), frame])
        surface = CM.capture_surface(
            page, frame, frame_id="frame-1", frame_index=1
        )
        frame.target_state.update({
            "hit": False,
            "hit_found": True,
            "matched": False,
            "covered_by": "div.overlay",
            "target_info": {"tag": "canvas"},
            "hit_info": {"tag": "div", "class": "overlay"},
        })
        reply = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.1"}, human=True
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["diagnostics"]["covered_by"], "div.overlay")
        # canvas rect (20,30,120,60): frame box + (20+60, 30+30).
        self.assertEqual(page.mouse.calls, [("click", 180.0, 260.0)])

    def test_skip_hint_is_reported_but_never_removes_the_control(self) -> None:
        page, frame, surface = self.covered_scene(surface=skip_surface())
        before = json.dumps(surface, sort_keys=True)
        report = CM.inspect_target(frame, surface, "0.0")
        self.assertEqual(report["skip_node_id"], "0.1")
        # The target report is read-only: no node may disappear or move.
        self.assertEqual(before, json.dumps(surface, sort_keys=True))
        self.assertIsNotNone(CM.find_node(surface["nodes"], "0.1"))
        reply = CM.apply_input(
            page, surface, {"kind": "click", "node_id": "0.0"}, human=True
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["diagnostics"]["skip_node_id"], "0.1")
        # The next widget state may label the control "Weiter"; the client
        # renders it instead of keeping the stale Skip button.
        raw = simple_raw()
        raw["root"]["children"][0]["text"] = "Weiter"
        nxt = CM.sanitize_surface(
            raw, frame_id="frame-1", frame_index=1,
            frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
            viewport={"w": 1024, "h": 768},
        )
        page_html = CM.render_mirror_html(nxt, input_path="input")
        self.assertIn("Weiter", page_html)

    def test_drag_across_neighbour_nodes_does_not_abort(self) -> None:
        page, _frame, surface = self.covered_scene(surface=skip_surface())
        events = [
            {"kind": "down", "node_id": "0.0",
             "frame_rel_x": 60, "frame_rel_y": 40},
            {"kind": "move", "node_id": "0.1",
             "frame_rel_x": 140, "frame_rel_y": 35},
            {"kind": "up", "node_id": "0.1",
             "frame_rel_x": 140, "frame_rel_y": 35},
        ]
        for event in events:
            reply = CM.apply_input(page, surface, event, human=True)
            self.assertTrue(reply["ok"], (event, reply))
        self.assertEqual(
            page.mouse.calls,
            [("move", 160.0, 240.0), ("down", 0.0, 0.0),
             ("move", 240.0, 235.0),
             ("move", 240.0, 235.0), ("up", 0.0, 0.0)],
        )

    def test_control_survives_the_soft_node_budget(self) -> None:
        raw = simple_raw()
        raw["root"]["children"] = [
            {"node_id": f"0.{index}", "tag": "div",
             "rect": {"x": 0, "y": 0, "w": 5, "h": 5},
             "style": {"display": "block"}}
            for index in range(10)
        ]
        raw["root"]["children"].append({
            "node_id": "0.10", "tag": "button",
            "rect": {"x": 10, "y": 20, "w": 100, "h": 40},
            "attrs": {"type": "button"}, "text": "Weiter",
        })
        surface = CM.sanitize_surface(
            raw, frame_id="frame-1",
            frame_box={"x": 0, "y": 0, "w": 400, "h": 300},
            viewport={"w": 1024, "h": 768}, max_nodes=3,
        )
        self.assertTrue(surface["truncated"])
        # The interactive control (and thus the Skip/Weiter button) is never
        # pruned by decorative filler, even well past the soft budget.
        self.assertIsNotNone(CM.find_node(surface["nodes"], "0.10"))
        self.assertGreater(surface["node_count"], 3)


class MirrorClientTests(unittest.TestCase):
    def test_client_projection_uses_one_scale_and_no_legacy_offset(self) -> None:
        client = CM._CLIENT_JS
        self.assertNotIn("offset.", client)
        self.assertIn("frame_local_origin", client)
        self.assertIn("(x - shiftX) / scaleX", client)
        self.assertIn("(y - shiftY) / scaleY", client)
        self.assertIn("(Number(rect.x) - baseX) * scaleX", client)

    def test_client_places_a_partial_clip_at_its_node_offset(self) -> None:
        client = CM._CLIENT_JS
        self.assertIn("texture.clip_offset", client)
        self.assertIn("texture.clip_size", client)
        self.assertIn("insideVisibleClip", client)
        self.assertIn("positionTexture", client)
        # The image sits at the clip offset, sized by the clip, not by 100%.
        self.assertNotIn("width: 100%; height: 100%", CM.MIRROR_CSS)
        self.assertIn("object-fit: contain", CM.MIRROR_CSS)
        self.assertIn("position: absolute", CM.MIRROR_CSS)

    def test_client_refreshes_only_visible_textures_until_pagehide(self) -> None:
        client = CM._CLIENT_JS
        self.assertIn('createElement("img")', client)
        self.assertIn("data-texture-path", client)
        self.assertIn('addEventListener("pagehide"', client)
        self.assertIn('visibilityState === "hidden") return;', client)
        self.assertIn("texture_rate_limited", client)
        self.assertIn("textureCandidates", client)
        # The timer is bounded by the fps attribute, not a fixed hot loop.
        self.assertIn("1000 / textureFps", client)

    def test_client_patches_nodes_by_key_instead_of_rebuilding(self) -> None:
        client = CM._CLIENT_JS
        self.assertIn("function patchStage", client)
        self.assertIn("function updateNodeEl", client)
        self.assertIn("nodeEls", client)
        self.assertIn('data-node-id', client)
        # No destructive surface replace and no recreated overlay.
        self.assertNotIn("while (stage.firstChild)", client)
        self.assertNotIn("rebuild()", client)
        self.assertIn("stage.insertBefore(el, cursor)", client)

    def test_client_keeps_the_overlay_and_an_active_drag_on_a_surface_update(
        self,
    ) -> None:
        client = CM._CLIENT_JS
        start = client.index("function applySurface")
        end = client.index("project();\n  patchStage();", start)
        body = client[start:end]
        # A surface update no longer drops an in-flight drag or its pointer
        # capture; the keyed patch reuses the node elements.
        self.assertNotIn("press = null", body)
        self.assertNotIn("dragging = false", body)
        self.assertNotIn("while (stage.firstChild)", body)
        self.assertIn("patchStage()", body)
        self.assertIn(
            "if (stage.lastChild !== overlay) stage.appendChild(overlay);",
            client,
        )

    def test_client_sends_frame_relative_points_and_refreshes_textures(
        self,
    ) -> None:
        client = CM._CLIENT_JS
        for needle in (
            "frame_rel_x",
            "frame_rel_y",
            "refreshAfterInput",
            "[60, 300]",
            "&rev=",
            "surfaceRev",
            "body.surface_rev",
            "node.__force = true",
        ):
            self.assertIn(needle, client)

    def test_render_preserves_the_surface_revision(self) -> None:
        surface = input_surface()
        surface["surface_rev"] = 7
        page = CM.render_mirror_html(surface, input_path="input")
        self.assertIn('"surface_rev":7', page)

    def test_html_embeds_the_surface_and_is_read_only_without_an_endpoint(self) -> None:
        surface = input_surface()
        page = CM.render_mirror_html(surface, input_path=None)
        self.assertIn('data-readonly="1"', page)
        self.assertIn("read-only surface", page)
        self.assertIn("I am human", page)
        self.assertIn('id="surface-data"', page)
        self.assertIn("Content-Security-Policy", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("onclick=", page)

    def test_html_embeds_a_texture_and_the_refresh_endpoint(self) -> None:
        surface = opaque_surface()
        node = CM.find_node(surface["nodes"], "0.1")
        assert node is not None
        node["texture"] = texture_payload()
        surface["textured_count"] = 1
        page = CM.render_mirror_html(
            surface, input_path="input", texture_path="texture",
            texture_fps=3,
        )
        self.assertIn('data-texture-path="texture"', page)
        self.assertIn('data-texture-fps="3"', page)
        self.assertIn("img-src data:", page)
        self.assertIn(CM.TEXTURE_DATA_PREFIX, page)
        # The image is created by the fixed client, not by page HTML.
        self.assertIn('createElement("img")', page)

    def test_render_resanitizes_a_hand_built_surface(self) -> None:
        raw = simple_raw()
        raw["root"]["attrs"] = {"onclick": "steal()", "value": "hunter2"}
        raw["root"]["children"].append(
            {"node_id": "0.9", "tag": "script", "text": "alert(1)"}
        )
        surface = CM.sanitize_surface(
            raw, frame_id="frame-1", frame_box={"x": 0, "y": 0, "w": 10, "h": 10},
            viewport={"w": 100, "h": 100},
        )
        # Simulate a caller that removed the sanitiser output and built a
        # surface by hand: rendering must still drop the handler and script.
        surface["nodes"][0]["attrs"]["onclick"] = "steal()"
        surface["nodes"][0]["children"].append(
            {"node_id": "0.9", "tag": "script", "text": "alert(1)"}
        )
        page = CM.render_mirror_html(surface, input_path=None)
        self.assertNotIn("onclick", page)
        self.assertNotIn("steal()", page)
        self.assertNotIn("alert(1)", page)
        self.assertNotIn("<script>alert", page)

    def test_page_text_cannot_close_the_json_script_element(self) -> None:
        raw = simple_raw()
        raw["root"]["text"] = "</script><script>alert(1)</script>"
        surface = CM.sanitize_surface(
            raw, frame_id="frame-1", frame_box={"x": 0, "y": 0, "w": 10, "h": 10},
            viewport={"w": 100, "h": 100},
        )
        page = CM.render_mirror_html(surface, input_path=None)
        self.assertNotIn("</script><script>alert", page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("\\u003c", page)

    def test_mirror_app_serves_the_page_and_forwards_input(self) -> None:
        surface = input_surface()
        events: list[dict[str, Any]] = []

        def handler(event: dict[str, Any]) -> dict[str, Any]:
            events.append(event)
            return {"ok": True, "x": 1, "y": 2}

        app = CM.MirrorApp(lambda: surface, handler, token="a" * 16)
        page = app.get(app.prefix, {"Host": "127.0.0.1:9"})
        self.assertEqual(page.status, 200)
        self.assertIn("default-src 'none'", page.headers["Content-Security-Policy"])
        self.assertIn(b"CHALLENGE MIRROR", page.body)
        body = json.dumps(
            {"kind": "click", "node_id": "0.0", "rel_x": 1, "rel_y": 2,
             "surface_id": surface["surface_id"], "cmd": "evil", "id": 99}
        ).encode()
        reply = app.post(app.prefix + "input", body,
                         {"Content-Type": "application/json",
                          "Origin": "http://127.0.0.1:9"})
        self.assertEqual(reply.status, 200)
        self.assertEqual(events, [{
            "kind": "click", "node_id": "0.0", "rel_x": 1, "rel_y": 2,
            "surface_id": surface["surface_id"],
            "frame_id": surface["frame_id"],
            "frame_index": surface["frame_index"],
        }])
        self.assertNotIn("cmd", events[0])
        self.assertEqual(json.loads(reply.body)["ok"], True)

    def test_mirror_app_rejects_bad_requests(self) -> None:
        surface = input_surface()
        app = CM.MirrorApp(lambda: surface, lambda event: {"ok": True},
                           token="b" * 16)
        good = json.dumps({"kind": "click", "node_id": "0.0",
                           "surface_id": surface["surface_id"]}).encode()
        cases = [
            (app.get("/wrong"), 404),
            (app.get(app.prefix, {"Host": "evil.test"}), 421),
            (app.post(app.prefix + "input", good,
                      {"Content-Type": "text/plain"}), 415),
            (app.post(app.prefix + "input", good,
                      {"Content-Type": "application/json",
                       "Origin": "http://evil.test"}), 403),
            (app.post(app.prefix + "input", b"not-json",
                      {"Content-Type": "application/json"}), 400),
            (app.post(app.prefix + "input",
                      json.dumps({"kind": "tap",
                                  "surface_id": surface["surface_id"]}).encode(),
                      {"Content-Type": "application/json"}), 400),
            (app.post(app.prefix + "input",
                      json.dumps({"kind": "click", "rel_x": True,
                                  "surface_id": surface["surface_id"]}).encode(),
                      {"Content-Type": "application/json"}), 400),
            (app.post(app.prefix + "input", b"x" * (CM.MirrorApp.MAX_BODY + 1),
                      {"Content-Type": "application/json"}), 413),
        ]
        for response, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(response.status, expected)

    def test_mirror_app_rejects_a_foreign_frame_id(self) -> None:
        surface = input_surface()
        calls: list[dict[str, Any]] = []
        app = CM.MirrorApp(
            lambda: surface,
            lambda event: calls.append(event) or {"ok": True},
            token="f" * 16,
        )
        body = json.dumps({
            "kind": "click", "node_id": "0.0",
            "surface_id": surface["surface_id"], "frame_id": "frame-9",
        }).encode()
        response = app.post(app.prefix + "input", body,
                            {"Content-Type": "application/json"})
        self.assertEqual(response.status, 409)
        self.assertEqual(json.loads(response.body)["error_code"], "frame_mismatch")
        self.assertEqual(calls, [])

    def test_mirror_app_rejects_a_stale_or_missing_surface(self) -> None:
        surface = input_surface()
        calls: list[dict[str, Any]] = []

        def handler(event: dict[str, Any]) -> dict[str, Any]:
            calls.append(event)
            return {"ok": True}

        app = CM.MirrorApp(lambda: surface, handler, token="e" * 16)
        stale = json.dumps({"kind": "click", "node_id": "0.0",
                            "surface_id": "old"}).encode()
        response = app.post(app.prefix + "input", stale,
                            {"Content-Type": "application/json"})
        self.assertEqual(response.status, 409)
        self.assertEqual(json.loads(response.body)["error_code"], "stale_surface")
        missing = json.dumps({"kind": "click", "node_id": "0.0"}).encode()
        response = app.post(app.prefix + "input", missing,
                            {"Content-Type": "application/json"})
        self.assertEqual(response.status, 400)
        self.assertEqual(json.loads(response.body)["error_code"], "surface_required")
        self.assertEqual(calls, [])

    def test_human_stale_event_with_a_frame_point_is_forwarded(self) -> None:
        rendered = input_surface()
        current = input_surface()
        current["surface_id"] = "b" * 16
        events: list[dict[str, Any]] = []

        def handler(event: dict[str, Any]) -> dict[str, Any]:
            events.append(dict(event))
            return {
                "ok": True, "x": 1, "y": 2,
                "surface_id": current["surface_id"], "surface": current,
            }

        app = CM.MirrorApp(lambda: current, handler, token="c" * 16)
        body = json.dumps({
            "kind": "click", "node_id": "0.0",
            "frame_rel_x": 50, "frame_rel_y": 60,
            "surface_id": rendered["surface_id"],
            # A client cannot set the marker; MirrorApp drops unknown keys.
            "allow_stale_human": True,
        }).encode()
        reply = app.post(app.prefix + "input", body,
                         {"Content-Type": "application/json"})
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["surface_id"], current["surface_id"])
        self.assertIs(events[0]["allow_stale_human"], True)

    def test_human_stale_event_without_a_frame_point_stays_409(self) -> None:
        rendered = input_surface()
        current = input_surface()
        current["surface_id"] = "d" * 16
        calls: list[dict[str, Any]] = []

        def handler(event: dict[str, Any]) -> dict[str, Any]:
            calls.append(dict(event))
            return {"ok": True}

        app = CM.MirrorApp(lambda: current, handler, token="e" * 16)
        cases = [
            # No frame-relative point.
            {"kind": "click", "node_id": "0.0"},
            # Keyboard events have no point; a stale render must not reach
            # the keyboard path.
            {"kind": "key", "key": "Enter",
             "frame_rel_x": 1, "frame_rel_y": 2},
            # The marker alone is not enough, even if a client smuggles it in.
            {"kind": "click", "node_id": "0.0",
             "allow_stale_human": True},
        ]
        for event in cases:
            payload = dict(event, surface_id=rendered["surface_id"])
            with self.subTest(event=event):
                response = app.post(
                    app.prefix + "input",
                    json.dumps(payload).encode(),
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(response.status, 409, response.body)
                self.assertEqual(
                    json.loads(response.body)["error_code"], "stale_surface"
                )
        self.assertEqual(calls, [])

    def test_mirror_app_reports_provider_failure(self) -> None:
        def broken() -> dict[str, Any]:
            raise RuntimeError("no page")

        app = CM.MirrorApp(broken, lambda event: {"ok": True}, token="c" * 16)
        self.assertEqual(app.get(app.prefix).status, 503)

    def test_bound_origin_must_match_exactly(self) -> None:
        app = CM.MirrorApp(lambda: input_surface(), lambda event: {"ok": True},
                           token="d" * 16)
        app.origin = "http://127.0.0.1:4242"
        body = json.dumps({"kind": "click", "node_id": "0.0",
                           "surface_id": input_surface()["surface_id"]}).encode()
        headers = {"Content-Type": "application/json",
                   "Origin": "http://127.0.0.1:4242"}
        self.assertEqual(app.post(app.prefix + "input", body, headers).status, 200)
        headers["Origin"] = "http://127.0.0.1:9999"
        self.assertEqual(app.post(app.prefix + "input", body, headers).status, 403)

    def test_server_refuses_a_non_loopback_bind(self) -> None:
        with self.assertRaises(ValueError):
            CM.MirrorServer(lambda: input_surface(), lambda event: {"ok": True},
                            host="0.0.0.0")
        with self.assertRaises(ValueError):
            CM.MirrorServer(lambda: input_surface(), lambda event: {"ok": True},
                            host="192.168.1.10")


class TextureEndpointTests(unittest.TestCase):
    """MirrorApp's /texture route: bounded, token-scoped, fail closed."""

    def app(
        self,
        handler: Any,
        *,
        surface: dict[str, Any] | None = None,
        now: list[float] | None = None,
        fps: float = 4.0,
    ) -> Any:
        clock = now if now is not None else [0.0]
        return CM.MirrorApp(
            lambda: surface if surface is not None else opaque_surface(),
            lambda event: {"ok": True},
            token="9" * 16,
            texture_handler=handler,
            texture_fps=fps,
            texture_clock=lambda: clock[0],
        )

    def test_texture_route_returns_a_sanitized_texture(self) -> None:
        calls: list[tuple[str, object]] = []
        surface = opaque_surface()

        def handler(node_id: str, surface_id: object) -> dict[str, Any]:
            calls.append((node_id, surface_id))
            return {"ok": True, "node_id": node_id,
                    "surface_id": surface_id,
                    "texture": texture_payload()}

        app = self.app(handler, surface=surface)
        response = app.get(
            app.prefix + "texture?node_id=0.1&surface_id="
            + surface["surface_id"]
        )
        self.assertEqual(response.status, 200)
        body = json.loads(response.body)
        self.assertTrue(body["ok"])
        self.assertEqual(body["node_id"], "0.1")
        self.assertEqual(body["surface_id"], surface["surface_id"])
        self.assertEqual(body["texture"]["source"], "compositor")
        self.assertTrue(body["texture"]["data_url"].startswith(
            CM.TEXTURE_DATA_PREFIX
        ))
        self.assertEqual(calls, [("0.1", surface["surface_id"])])

    def test_texture_route_echoes_the_surface_revision(self) -> None:
        surface = opaque_surface()
        surface["surface_rev"] = 7

        def handler(node_id: str, surface_id: object) -> dict[str, Any]:
            return {"ok": True, "node_id": node_id,
                    "surface_id": surface_id,
                    "surface_rev": 7,
                    "texture": texture_payload()}

        app = self.app(handler, surface=surface)
        response = app.get(
            app.prefix + "texture?node_id=0.1&surface_id="
            + surface["surface_id"] + "&rev=7"
        )
        self.assertEqual(response.status, 200)
        body = json.loads(response.body)
        # The client only paints a texture when the echoed generation matches
        # its own surface; a stale reply is discarded.
        self.assertEqual(body["surface_rev"], 7)

    def test_texture_route_is_rate_limited(self) -> None:
        now = [100.0]

        def handler(node_id: str, surface_id: object) -> dict[str, Any]:
            return {"ok": True, "node_id": node_id,
                    "surface_id": surface_id, "texture": texture_payload()}

        app = self.app(handler, now=now, fps=4.0)
        path = app.prefix + "texture?node_id=0.1"
        self.assertEqual(app.get(path).status, 200)
        limited = app.get(path)
        self.assertEqual(limited.status, 429)
        body = json.loads(limited.body)
        self.assertEqual(body["error_code"], "texture_rate_limited")
        self.assertGreater(body["retry_after_ms"], 0)
        now[0] += 0.3
        self.assertEqual(app.get(path).status, 200)

    def test_texture_route_rejects_a_bad_node_or_surface_id(self) -> None:
        calls: list[tuple[str, object]] = []
        app = self.app(lambda node_id, surface_id: calls.append(
            (node_id, surface_id)) or {"ok": True})
        for query in (
            "node_id=../../etc/passwd",
            "node_id=",
            "node_id=0.1%3Cscript%3E",
            "node_id=0.1&surface_id=not-a-hash",
        ):
            with self.subTest(query=query):
                response = app.get(app.prefix + "texture?" + query)
                self.assertEqual(response.status, 400)
        self.assertEqual(calls, [])

    def test_texture_route_requires_a_handler(self) -> None:
        app = CM.MirrorApp(lambda: opaque_surface(),
                           lambda event: {"ok": True}, token="8" * 16)
        response = app.get(app.prefix + "texture?node_id=0.1")
        self.assertEqual(response.status, 404)
        self.assertNotIn(b"texture", response.body)

    def test_texture_route_forwards_a_stale_surface_with_the_new_one(self) -> None:
        current = opaque_surface()
        current["surface_id"] = "b" * 16

        def handler(node_id: str, surface_id: object) -> dict[str, Any]:
            return {"ok": False, "error_code": "stale_surface",
                    "error": "surface moved", "surface": current,
                    "surface_changed": True}

        app = self.app(handler, surface=current)
        response = app.get(app.prefix + "texture?node_id=0.1&surface_id=" + "a" * 16)
        self.assertEqual(response.status, 409)
        body = json.loads(response.body)
        self.assertEqual(body["error_code"], "stale_surface")
        self.assertEqual(body["surface"]["surface_id"], "b" * 16)

    def test_texture_route_rejects_an_invalid_texture_payload(self) -> None:
        app = self.app(lambda node_id, surface_id: {
            "ok": True, "node_id": node_id, "surface_id": surface_id,
            "texture": {"data_url": "data:image/svg+xml;base64,PHN2Zz4=",
                        "w": 1, "h": 1},
        })
        response = app.get(app.prefix + "texture?node_id=0.1")
        self.assertEqual(response.status, 400)
        body = json.loads(response.body)
        self.assertEqual(body["error_code"], "texture_unavailable")

    def test_texture_route_sanitizes_a_replacement_surface(self) -> None:
        hostile = opaque_surface()
        canvas = CM.find_node(hostile["nodes"], "0.1")
        assert canvas is not None
        canvas["texture"] = {
            "data_url": "data:image/svg+xml;base64,PHN2Zz4=",
            "w": 10, "h": 10,
        }
        hostile["nodes"][0]["attrs"]["onclick"] = "steal()"

        def handler(node_id: str, surface_id: object) -> dict[str, Any]:
            return {"ok": False, "error_code": "stale_surface",
                    "error": "moved", "surface": hostile,
                    "surface_changed": True}

        app = self.app(handler, surface=hostile)
        response = app.get(
            app.prefix + "texture?node_id=0.1&surface_id=" + "a" * 16
        )
        self.assertEqual(response.status, 409)
        blob = response.body.decode("utf-8")
        self.assertNotIn("svg", blob)
        self.assertNotIn("onclick", blob)
        body = json.loads(response.body)
        node = CM.find_node(body["surface"]["nodes"], "0.1")
        assert node is not None
        self.assertNotIn("texture", node)

    def test_texture_route_rejects_a_non_loopback_host(self) -> None:
        app = self.app(lambda node_id, surface_id: {"ok": True})
        response = app.get(app.prefix + "texture?node_id=0.1",
                           {"Host": "evil.test"})
        self.assertEqual(response.status, 421)

    def test_html_advertises_the_texture_endpoint_and_fps(self) -> None:
        app = self.app(lambda node_id, surface_id: {"ok": True}, fps=3.0)
        page = app.get(app.prefix)
        self.assertEqual(page.status, 200)
        body = page.body.decode("utf-8")
        self.assertIn('data-texture-path="texture"', body)
        self.assertIn('data-texture-fps="3"', body)
        self.assertIn("img-src data:", body)
        self.assertIn("img-src data:", page.headers["Content-Security-Policy"])

    def test_read_only_html_cannot_poll_textures(self) -> None:
        html = CM.render_mirror_html(
            opaque_surface(), input_path=None, texture_path="texture"
        )
        self.assertIn('data-texture-path=""', html)
        self.assertNotIn('data-texture-path="texture"', html)


class DaemonCommandTests(unittest.TestCase):
    def frame(self) -> FakeFrame:
        return FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=hydrated_raw(),
        )

    def page(self) -> tuple[FakePage, FakeFrame]:
        frame = self.frame()
        return FakePage([FakeFrame("about:blank", main=True), frame]), frame

    def dispatch(self, page: FakePage, message: dict[str, Any]) -> dict[str, Any]:
        session = getattr(self, "_session", None)
        if session is None:
            session = SimpleNamespace(pending_dialog=None, capabilities=None,
                                      profile_name="test")
            self._session = session
        with mock.patch.object(SESSION, "_page_for", return_value=(7, page)), \
                mock.patch.object(SESSION, "touch_activity", lambda: None):
            return SESSION._dispatch(session, json.dumps(message).encode())

    def lease(self, page: FakePage) -> dict[str, Any]:
        watcher = CL.ContextChallengeWatcher("default", now=lambda: 1000.0)
        opener = FakePage([FakeFrame("about:blank", main=True)])
        watcher.bind_page(1, opener)
        watcher.bind_page(7, page)
        watcher.note_action(1, "click", at=1000.0)
        ticket = watcher.page_opened(7, opener_page_id=1, at=1000.0)
        watcher.observe_page(
            7,
            phase="interactive_challenge",
            committed=True,
            frames=[{
                "frame_id": "frame-1",
                "url": "https://newassets.hcaptcha.com/captcha/v1/x",
                "visible": True,
                "in_viewport": True,
            }],
        )
        lease = watcher.attach(ticket.id, viewport={"w": 1024, "h": 768})
        self._session = SimpleNamespace(
            pending_dialog=None,
            capabilities=None,
            profile_name="test",
            contexts={"default": SimpleNamespace(
                id="default", challenge_watcher=watcher
            )},
            current_context_id="default",
            pages={1: opener, 7: page},
            active_id=7,
        )
        return lease

    def surface_session(self, page: FakePage) -> Any:
        """A watcher for the same-tab phase-1 path, without a popup ticket."""
        watcher = CL.ContextChallengeWatcher("default", now=lambda: 1000.0)
        watcher.bind_page(7, page)
        self._session = SimpleNamespace(
            pending_dialog=None,
            capabilities=None,
            profile_name="test",
            contexts={"default": SimpleNamespace(
                id="default", challenge_watcher=watcher
            )},
            current_context_id="default",
            pages={7: page},
            active_id=7,
        )
        return watcher

    def test_challenge_frames_is_dispatched(self) -> None:
        page, _frame = self.page()
        reply = self.dispatch(page, {"cmd": "challenge-frames", "id": 7})
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["id"], 7)
        self.assertTrue(reply["human_required"])
        self.assertEqual(reply["frames"][0]["frame_id"], "frame-1")

    def test_challenge_surface_is_dispatched(self) -> None:
        page, _frame = self.page()
        self.surface_session(page)
        reply = self.dispatch(page, {"cmd": "challenge-surface", "id": 7,
                                     "frame_id": "frame-1", "max_nodes": 50})
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["human_required"])
        self.assertEqual(reply["lease_scope"], "surface")
        self.assertTrue(reply["lease_grant"])
        self.assertEqual(reply["surface"]["frame_id"], "frame-1")
        self.assertEqual(reply["surface"]["node_count"], 16)
        self.assertFalse(reply["surface"]["lease"]["token_present"])
        self.assertEqual(reply["surface"]["lease"]["phase"], 1)

    def test_challenge_input_is_dispatched_as_trusted_click(self) -> None:
        page, _frame = self.page()
        self.surface_session(page)
        surface = self.dispatch(
            page,
            {"cmd": "challenge-surface", "id": 7, "frame_id": "frame-1"},
        )
        grant = surface["lease_grant"]
        self.assertEqual(surface["lease_scope"], "surface")
        denied = self.dispatch(
            page,
            {"cmd": "challenge-input", "id": 7, "frame_id": "frame-1",
             "node_id": "0.0", "kind": "click", "rel_x": 5, "rel_y": 6,
             "surface_id": surface["surface"]["surface_id"]},
        )
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error"], "challenge_lease_required")
        self.assertEqual(page.mouse.calls, [])
        reply = self.dispatch(
            page,
            {"cmd": "challenge-input", "id": 7, "frame_id": "frame-1",
             "node_id": "0.0", "kind": "click", "rel_x": 5, "rel_y": 6,
             "surface_id": surface["surface"]["surface_id"],
             "lease_token": grant},
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["mode"], "trusted")
        self.assertEqual(page.mouse.calls, [("click", 115.0, 226.0)])

    def test_challenge_target_is_dispatched_readonly(self) -> None:
        page, _frame = self.page()
        reply = self.dispatch(
            page,
            {"cmd": "challenge-target", "id": 7, "frame_id": "frame-1",
             "node_id": "0.0", "rel_x": 5, "rel_y": 6},
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["id"], 7)
        self.assertTrue(reply["matched"])
        self.assertEqual(reply["target"]["tag"], "button")
        self.assertEqual(reply["suggested_action"], "click")
        self.assertNotIn("lease_grant", reply)
        self.assertEqual(page.mouse.calls, [])
        self.assertEqual(page.keyboard.calls, [])

    def test_surface_lease_rejects_another_surface_on_the_same_page(self) -> None:
        page, _frame = self.page()
        self.surface_session(page)
        surface = self.dispatch(
            page,
            {"cmd": "challenge-surface", "id": 7, "frame_id": "frame-1"},
        )
        reply = self.dispatch(
            page,
            {"cmd": "challenge-input", "id": 7, "node_id": "0.0",
             "kind": "click", "surface_id": "0" * 16,
             "lease_token": surface["lease_grant"]},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "challenge_surface_mismatch")
        self.assertEqual(page.mouse.calls, [])

    def test_surface_is_gated_while_a_popup_ticket_is_active(self) -> None:
        page, _frame = self.page()
        lease = self.lease(page)
        reply = self.dispatch(
            page,
            {"cmd": "challenge-surface", "id": 7, "frame_id": "frame-1"},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "challenge_active")
        self.assertEqual(reply["challenge_id"], lease["challenge_id"])
        self.assertNotIn("lease_grant", reply)

    def test_surface_rejects_unknown_frame_and_bad_limit(self) -> None:
        page, _frame = self.page()
        unknown = self.dispatch(page, {"cmd": "challenge-surface", "id": 7,
                                       "frame_id": "frame-9"})
        self.assertFalse(unknown["ok"])
        self.assertEqual(unknown["error_code"], "frame_not_found")
        bad = self.dispatch(page, {"cmd": "challenge-surface", "id": 7,
                                   "max_nodes": 0})
        self.assertFalse(bad["ok"])

    def test_an_ordinary_frame_index_is_rejected_by_surface_and_input(self) -> None:
        ordinary = FakeFrame(
            "https://example.test/ordinary",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=simple_raw(),
        )
        page = FakePage([FakeFrame("about:blank", main=True), ordinary])
        surface = self.dispatch(
            page, {"cmd": "challenge-surface", "id": 7, "frame_index": 1}
        )
        self.assertFalse(surface["ok"])
        self.assertEqual(surface["error_code"], "not_a_challenge_frame")
        reply = self.dispatch(
            page,
            {"cmd": "challenge-input", "id": 7, "frame_index": 1,
             "node_id": "0.0", "kind": "click", "surface_id": "x"},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "not_a_challenge_frame")
        self.assertEqual(ordinary.eval_calls, [])
        self.assertEqual(page.mouse.calls, [])

    def test_module_is_hooked_into_the_daemon(self) -> None:
        self.assertIs(SESSION.challenge_mirror, CM)
        source = SESSION_PATH.read_text(encoding="utf-8")
        for command in ("challenge-frames", "challenge-surface",
                        "challenge-input", "challenge-target"):
            self.assertIn(f'"{command}"', source)


if __name__ == "__main__":
    unittest.main()
