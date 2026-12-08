"""Tests for the automatic challenge mirror host (loopback + auto-open).

No browser and no external network.  A fake opener records URLs; a fake daemon
worker drains the bridge on its own thread so the HTTP handler never touches a
page object.  The daemon hooks are tested with the same fake frames as
``tests/test_challenge_mirror.py``.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CONNECT = ROOT / "opt" / "connect"
TESTS = ROOT / "tests"


def load_path(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))

CM: Any = load_path("challenge_mirror", CONNECT / "challenge_mirror.py")
CL: Any = load_path("challenge_lease", CONNECT / "challenge_lease.py")
MH: Any = load_path("mirror_host", CONNECT / "mirror_host.py")
SESSION: Any = load_path(
    "camoufox_session_auto_mirror", CONNECT / "camoufox-session.py"
)
# Reuse the fake frame/page helpers from the phase-1 mirror tests.
HELPERS: Any = load_path(
    "test_challenge_mirror_helpers", TESTS / "test_challenge_mirror.py"
)

FakeFrame = HELPERS.FakeFrame
FakePage = HELPERS.FakePage
hydrated_raw = HELPERS.hydrated_raw

#: 16-hex path token produced by ``MirrorServer`` by default.
TOKEN_RE = re.compile(r"^http://127\.0\.0\.1:(\d+)/([0-9a-f]{8,64})/$")


def surface_for(frame_id: str = "frame-1") -> dict[str, Any]:
    return CM.sanitize_surface(
        hydrated_raw(),
        frame_id=frame_id,
        frame_index=1,
        frame_url="https://newassets.hcaptcha.com/captcha/v1/x",
        frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
        viewport={"w": 1024, "h": 768},
    )


def textured_raw() -> dict[str, Any]:
    """Hydrated surface plus one canvas node at a stable box."""
    raw = hydrated_raw()
    raw["root"]["children"].append({
        "node_id": "0.90",
        "tag": "canvas",
        "rect": {"x": 20, "y": 30, "w": 120, "h": 60},
        "attrs": {},
        "style": {"display": "block", "visibility": "visible", "opacity": 1},
    })
    return raw


def textured_surface(frame_id: str = "frame-1") -> dict[str, Any]:
    return CM.sanitize_surface(
        textured_raw(),
        frame_id=frame_id,
        frame_index=1,
        frame_url="https://newassets.hcaptcha.com/captcha/v1/x",
        frame_box={"x": 100, "y": 200, "w": 300, "h": 200},
        viewport={"w": 1024, "h": 768},
    )


def http_get(url: str) -> tuple[int, dict[str, str], bytes]:
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.status, dict(response.headers), response.read()


def http_get_json(url: str) -> tuple[int, dict]:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def http_post(url: str, payload: dict, *, origin: str | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if origin is not None:
        headers["Origin"] = origin
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


class RecordingBridge:
    """Bridge stand-in that records the payload the host forwarded."""

    def __init__(self, reply: dict) -> None:
        self.reply = reply
        self.payloads: list[tuple[str, dict]] = []
        self.closed = False

    def call(self, kind: str, payload: dict, *, timeout_s: float | None = None) -> Any:
        self.payloads.append((kind, dict(payload)))
        return self.reply

    def close(self) -> None:
        self.closed = True


class AutoOpenPolicyTests(unittest.TestCase):
    def test_default_is_on(self) -> None:
        self.assertTrue(MH.auto_open_enabled({}))
        # Unset and an explicitly empty value both mean the default.
        self.assertTrue(MH.auto_open_enabled({"CAMOUFOX_MIRROR_AUTO_OPEN": ""}))

    def test_disable_values(self) -> None:
        for value in ("0", "false", "no", "off", "FALSE", " Off "):
            with self.subTest(value=value):
                self.assertFalse(
                    MH.auto_open_enabled({"CAMOUFOX_MIRROR_AUTO_OPEN": value})
                )

    def test_enable_values(self) -> None:
        for value in ("1", "true", "yes", "on", "TRUE"):
            with self.subTest(value=value):
                self.assertTrue(
                    MH.auto_open_enabled({"CAMOUFOX_MIRROR_AUTO_OPEN": value})
                )

    def test_display_detection(self) -> None:
        self.assertTrue(
            MH.display_available({"DISPLAY": ":0"}, platform="linux")
        )
        self.assertTrue(
            MH.display_available({"WAYLAND_DISPLAY": "wayland-0"},
                                 platform="linux")
        )
        self.assertTrue(
            MH.display_available(
                {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
                platform="linux",
            )
        )
        self.assertFalse(MH.display_available({}, platform="linux"))
        # A Windows/macOS host has a window server without these variables.
        self.assertTrue(MH.display_available({}, platform="darwin"))
        self.assertTrue(MH.display_available({}, platform="win32"))


class BridgeTests(unittest.TestCase):
    def test_call_waits_for_the_owner_thread(self) -> None:
        bridge = MH.DaemonBridge(timeout_s=2.0)
        seen: list[tuple[str, dict]] = []

        def owner() -> None:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not seen:
                bridge.drain(lambda kind, payload: seen.append((kind, payload))
                             or {"ok": True, "thread": threading.get_ident()})
                time.sleep(0.01)

        worker = threading.Thread(target=owner)
        worker.start()
        try:
            result = bridge.call("input", {"page_id": 7})
        finally:
            worker.join(timeout=2.0)
        self.assertTrue(result["ok"])
        self.assertEqual(seen[0][0], "input")
        self.assertEqual(seen[0][1], {"page_id": 7})
        # The handler ran on the owner thread, not the calling thread.
        self.assertNotEqual(result["thread"], threading.get_ident())

    def test_timeout_raises_instead_of_hanging(self) -> None:
        bridge = MH.DaemonBridge(timeout_s=0.15)
        started = time.monotonic()
        with self.assertRaises(MH.DaemonBridgeTimeout):
            bridge.call("input", {})
        self.assertLess(time.monotonic() - started, 2.0)

    def test_expired_item_is_not_executed_late(self) -> None:
        bridge = MH.DaemonBridge(timeout_s=0.1)
        with self.assertRaises(MH.DaemonBridgeTimeout):
            bridge.call("input", {})
        time.sleep(0.15)
        calls: list[str] = []
        drained = bridge.drain(lambda kind, _payload: calls.append(kind))
        self.assertEqual(drained, 1)  # the item was retired, not run
        self.assertEqual(calls, [])
        self.assertEqual(bridge.pending(), 0)

    def test_expired_texture_item_is_not_executed_late(self) -> None:
        bridge = MH.DaemonBridge(timeout_s=0.1)
        with self.assertRaises(MH.DaemonBridgeTimeout):
            bridge.call("texture", {"node_id": "0.1"})
        time.sleep(0.15)
        calls: list[str] = []
        drained = bridge.drain(lambda kind, _payload: calls.append(kind))
        self.assertEqual(drained, 1)  # retired, not executed
        self.assertEqual(calls, [])
        self.assertEqual(bridge.pending(), 0)

    def test_close_wakes_pending_callers(self) -> None:
        bridge = MH.DaemonBridge(timeout_s=5.0)
        error: list[BaseException] = []

        def caller() -> None:
            try:
                bridge.call("input", {})
            except BaseException as exc:  # noqa: BLE001
                error.append(exc)

        thread = threading.Thread(target=caller)
        thread.start()
        deadline = time.monotonic() + 2.0
        while bridge.pending() == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        bridge.close()
        thread.join(timeout=2.0)
        self.assertTrue(error)
        self.assertIsInstance(error[0], MH.DaemonBridgeClosed)

    def test_handler_exception_reaches_the_caller(self) -> None:
        bridge = MH.DaemonBridge(timeout_s=2.0)
        error: list[BaseException] = []

        def caller() -> None:
            try:
                bridge.call("input", {})
            except BaseException as exc:  # noqa: BLE001
                error.append(exc)

        thread = threading.Thread(target=caller)
        thread.start()
        deadline = time.monotonic() + 2.0
        while bridge.pending() == 0 and time.monotonic() < deadline:
            time.sleep(0.01)

        def boom(_kind: str, _payload: dict) -> None:
            raise RuntimeError("owner failed")

        bridge.drain(boom)
        thread.join(timeout=2.0)
        self.assertTrue(error)
        self.assertIn("owner failed", str(error[0]))


class MirrorHostTests(unittest.TestCase):
    def host(self, **kwargs: Any) -> Any:
        options = {
            "auto_open": True,
            "display": True,
            "opener": lambda url: True,
            # Most tests have no daemon worker; a fresh-surface bridge call
            # would simply block until the timeout.
            "refresh_surface": False,
        }
        options.update(kwargs)
        return MH.MirrorHost(**options)

    def test_open_once_and_duplicate_reuse(self) -> None:
        opened: list[str] = []
        host = self.host(opener=lambda url: opened.append(url) or True)
        try:
            surface = surface_for()
            first = host.open(7, "frame-1", surface=surface)
            self.assertTrue(first["mirror_opened"])
            self.assertTrue(first["mirror_token_required"])
            match = TOKEN_RE.match(first["mirror_url"])
            self.assertIsNotNone(match, first["mirror_url"])
            self.assertEqual(int(match.group(1)), first["mirror_port"])
            # Exactly one opener call for the first mirror.
            self.assertEqual(len(opened), 1)
            self.assertEqual(opened[0], first["mirror_url"])
            second = host.open(7, "frame-1", surface=surface_for())
            # The window is still open; reuse reports the stored state.
            self.assertTrue(second["mirror_opened"])
            self.assertEqual(second["mirror_url"], first["mirror_url"])
            self.assertEqual(second["mirror_port"], first["mirror_port"])
            self.assertEqual(len(opened), 1)
            self.assertEqual(len(host), 1)
        finally:
            host.close_all()

    def test_env_disabled_still_returns_url(self) -> None:
        opened: list[str] = []
        host = self.host(auto_open=False,
                         opener=lambda url: opened.append(url) or True)
        try:
            fields = host.open(7, "frame-1", surface=surface_for())
            self.assertFalse(fields["mirror_opened"])
            self.assertEqual(opened, [])
            self.assertIsNotNone(TOKEN_RE.match(fields["mirror_url"]))
        finally:
            host.close_all()

    def test_event_surface_id_is_forwarded_not_the_swapped_cache(self) -> None:
        """A parallel GET may swap the cache; the event keeps its own id."""
        bridge = RecordingBridge({"ok": True})
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False,
        )
        try:
            event_surface = surface_for()
            other = surface_for()
            other["surface_id"] = "b" * 16
            fields = host.open(7, "frame-1", surface=event_surface)
            del fields
            key = ("default", 7, "frame-1")
            # Simulate the GET that accepted an earlier render and then moved
            # the cache to surface B before this POST reached the host.
            host._mirrors[key].surface = other
            reply = host._forward(
                key,
                {"kind": "click", "node_id": "0.0",
                 "surface_id": event_surface["surface_id"]},
            )
            self.assertTrue(reply["ok"])
            kind, payload = bridge.payloads[-1]
            self.assertEqual(kind, "input")
            self.assertEqual(payload["surface_id"], event_surface["surface_id"])
            self.assertNotEqual(payload["surface_id"], other["surface_id"])
        finally:
            host.close_all()

    def test_reply_surface_replaces_the_cached_dom(self) -> None:
        fresh = surface_for()
        fresh["surface_id"] = "c" * 16
        fresh["nodes"][0]["children"][0]["node_id"] = "9"
        bridge = RecordingBridge({
            "ok": True,
            "surface_id": fresh["surface_id"],
            "surface": fresh,
            "_surface": fresh,
        })
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False,
        )
        try:
            initial = surface_for()
            host.open(7, "frame-1", surface=initial)
            key = ("default", 7, "frame-1")
            reply = host._forward(
                key,
                {"kind": "click", "node_id": "0.0",
                 "surface_id": initial["surface_id"]},
            )
            self.assertEqual(reply["surface"]["surface_id"], fresh["surface_id"])
            self.assertEqual(
                host._surface_for(key)["surface_id"], fresh["surface_id"]
            )
        finally:
            host.close_all()

    def test_surface_revision_is_stamped_and_bumped_per_input(self) -> None:
        initial = surface_for()
        fresh = surface_for()
        bridge = RecordingBridge({
            "ok": True,
            "surface_id": fresh["surface_id"],
            "surface": fresh,
            "_surface": fresh,
        })
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False,
        )
        try:
            host.open(7, "frame-1", surface=initial)
            key = ("default", 7, "frame-1")
            self.assertEqual(initial["surface_rev"], 1)
            reply = host._forward(
                key,
                {"kind": "click", "node_id": "0.0",
                 "surface_id": initial["surface_id"]},
            )
            # A fresh DOM is returned even when the surface_id is unchanged
            # (label-only update); the revision tells the client which
            # textures still belong to the rendered surface.
            self.assertIn("surface", reply)
            self.assertFalse(reply["surface_changed"])
            self.assertEqual(reply["surface"]["surface_rev"], 2)
            self.assertEqual(reply["surface_rev"], 2)
        finally:
            host.close_all()

    def test_http_stale_event_returns_the_current_surface(self) -> None:
        bridge = RecordingBridge({"ok": True})
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False,
        )
        try:
            event_surface = surface_for()
            other = surface_for()
            other["surface_id"] = "d" * 16
            fields = host.open(7, "frame-1", surface=event_surface)
            key = ("default", 7, "frame-1")
            host._mirrors[key].surface = other
            code, body = http_post(
                fields["mirror_url"] + "input",
                {"kind": "click", "node_id": "0.0",
                 "surface_id": event_surface["surface_id"]},
            )
            self.assertEqual(code, 409)
            self.assertEqual(body["error_code"], "stale_surface")
            self.assertEqual(body["surface"]["surface_id"],
                             other["surface_id"])
            self.assertEqual(bridge.payloads, [])
        finally:
            host.close_all()

    def test_headless_does_not_open(self) -> None:
        opened: list[str] = []
        host = self.host(display=False,
                         opener=lambda url: opened.append(url) or True)
        try:
            fields = host.open(7, "frame-1", surface=surface_for())
            self.assertFalse(fields["mirror_opened"])
            self.assertEqual(opened, [])
            self.assertIsNotNone(TOKEN_RE.match(fields["mirror_url"]))
        finally:
            host.close_all()

    def test_opener_failure_keeps_the_surface(self) -> None:
        def broken(_url: str) -> bool:
            raise RuntimeError("no desktop")

        host = self.host(opener=broken)
        try:
            fields = host.open(7, "frame-1", surface=surface_for())
            self.assertFalse(fields["mirror_opened"])
            status, _headers, body = http_get(fields["mirror_url"])
            self.assertEqual(status, 200)
            self.assertIn(b"CHALLENGE MIRROR", body)
        finally:
            host.close_all()

    def test_non_loopback_bind_is_refused(self) -> None:
        host = self.host(auto_open=False, bind_host="0.0.0.0")
        with self.assertRaises(ValueError):
            host.open(7, "frame-1", surface=surface_for())
        self.assertEqual(len(host), 0)

    def test_wrong_token_and_origin_are_rejected(self) -> None:
        host = self.host(auto_open=False)
        try:
            fields = host.open(7, "frame-1", surface=surface_for())
            port = fields["mirror_port"]
            with self.assertRaises(urllib.error.HTTPError) as caught:
                http_get(f"http://127.0.0.1:{port}/deadbeefdeadbeef/")
            self.assertEqual(caught.exception.code, 404)
            status, _headers, body = http_get(fields["mirror_url"])
            self.assertEqual(status, 200)
            self.assertIn(b"CHALLENGE MIRROR", body)
            surface_id = surface_for()["surface_id"]
            code, _reply = http_post(
                fields["mirror_url"] + "input",
                {"kind": "click", "node_id": "0.0", "surface_id": surface_id},
                origin="http://evil.test",
            )
            self.assertEqual(code, 403)
        finally:
            host.close_all()

    def test_no_cookie_headers(self) -> None:
        host = self.host(auto_open=False)
        try:
            fields = host.open(7, "frame-1", surface=surface_for())
            _status, headers, _body = http_get(fields["mirror_url"])
            lowered = {name.lower() for name in headers}
            self.assertNotIn("set-cookie", lowered)
            self.assertNotIn("cookie", lowered)
        finally:
            host.close_all()

    def test_close_and_page_close_stop_the_server(self) -> None:
        host = self.host(auto_open=False)
        fields = host.open(7, "frame-1", surface=surface_for())
        url = fields["mirror_url"]
        self.assertEqual(len(host.active()), 1)
        self.assertEqual(host.close(7), 1)
        self.assertEqual(len(host), 0)
        with self.assertRaises(urllib.error.URLError):
            http_get(url)
        # Page-based close stops every frame of that page.
        host.open(7, "frame-1", surface=surface_for())
        host.open(7, "frame-2", surface=surface_for("frame-2"))
        self.assertEqual(len(host), 2)
        self.assertEqual(host.reap({8}), 2)
        self.assertEqual(len(host), 0)
        host.close_all()

    def test_idle_ttl_expires_a_mirror(self) -> None:
        now = [0.0]
        host = self.host(auto_open=False, clock=lambda: now[0], ttl_s=30.0)
        try:
            host.open(7, "frame-1", surface=surface_for())
            now[0] = 10.0
            self.assertEqual(host.pump(), 0)
            now[0] = 31.0
            self.assertEqual(host.pump(), 1)
            self.assertEqual(len(host), 0)
        finally:
            host.close_all()

    def test_input_runs_through_the_bridge_thread(self) -> None:
        host = self.host(auto_open=False)
        stop = threading.Event()
        seen: list[str] = []
        replies: list[dict] = []

        def owner() -> None:
            def handler(kind: str, payload: dict) -> dict:
                seen.append(kind)
                return {
                    "ok": True,
                    "x": 1,
                    "y": 2,
                    "surface_id": payload["surface_id"],
                    "_surface": surface_for(),
                }

            while not stop.is_set():
                host.bridge.drain(handler)
                replies.append({"pending": host.bridge.pending()})
                stop.wait(0.01)

        worker = threading.Thread(target=owner, name="fake-daemon")
        worker.start()
        try:
            surface = surface_for()
            fields = host.open(7, "frame-1", surface=surface)
            code, reply = http_post(
                fields["mirror_url"] + "input",
                {"kind": "click", "node_id": "0.0",
                 "surface_id": surface["surface_id"]},
            )
            self.assertEqual(code, 200, reply)
            self.assertTrue(reply["ok"])
            self.assertEqual(reply["surface_id"], surface["surface_id"])
            self.assertEqual(seen, ["input"])
        finally:
            stop.set()
            worker.join(timeout=2.0)
            host.close_all()

    def test_surface_provider_refreshes_on_the_owner_thread(self) -> None:
        base = surface_for()
        fresh = dict(base)
        fresh["surface_id"] = "f" * 16
        host = self.host(auto_open=False, refresh_surface=True)
        stop = threading.Event()
        seen: list[str] = []

        def owner() -> None:
            def handler(kind: str, _payload: dict) -> dict:
                seen.append(kind)
                return fresh if kind == "surface" else {"ok": True}

            while not stop.is_set():
                host.bridge.drain(handler)
                stop.wait(0.01)

        worker = threading.Thread(target=owner, name="fake-daemon")
        worker.start()
        try:
            fields = host.open(7, "frame-1", surface=base)
            status, _headers, body = http_get(fields["mirror_url"])
            self.assertEqual(status, 200)
            self.assertIn(fresh["surface_id"].encode(), body)
            self.assertEqual(seen, ["surface"])
        finally:
            stop.set()
            worker.join(timeout=2.0)
            host.close_all()

    def test_texture_request_is_forwarded_and_cached(self) -> None:
        surface = textured_surface()
        texture = HELPERS.texture_payload()
        bridge = RecordingBridge({
            "ok": True,
            "node_id": "0.90",
            "surface_id": surface["surface_id"],
            "texture": texture,
        })
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False, texture_fps=4.0,
        )
        try:
            fields = host.open(7, "frame-1", surface=surface)
            status, reply = http_get_json(
                fields["mirror_url"] + "texture?node_id=0.90&surface_id="
                + surface["surface_id"]
            )
            self.assertEqual(status, 200, reply)
            self.assertTrue(reply["ok"])
            self.assertEqual(reply["texture"]["source"], "compositor")
            kind, payload = bridge.payloads[-1]
            self.assertEqual(kind, "texture")
            self.assertEqual(payload["node_id"], "0.90")
            self.assertEqual(payload["surface_id"], surface["surface_id"])
            self.assertEqual(payload["surface"]["surface_id"],
                             surface["surface_id"])
            self.assertEqual(payload["frame_id"], "frame-1")
            # The returned texture is kept in the cached DOM for a later GET.
            key = ("default", 7, "frame-1")
            node = CM.find_node(host._mirrors[key].surface["nodes"], "0.90")
            self.assertEqual(node["texture"]["data_url"],
                             texture["data_url"])
            self.assertNotIn("texture_error", node)
        finally:
            host.close_all()

    def test_texture_reply_carries_the_surface_revision(self) -> None:
        surface = textured_surface()
        bridge = RecordingBridge({
            "ok": True,
            "node_id": "0.90",
            "surface_id": surface["surface_id"],
            "texture": HELPERS.texture_payload(),
        })
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False, texture_fps=4.0,
        )
        try:
            fields = host.open(7, "frame-1", surface=surface)
            status, reply = http_get_json(
                fields["mirror_url"] + "texture?node_id=0.90&surface_id="
                + surface["surface_id"] + "&rev=1"
            )
            self.assertEqual(status, 200, reply)
            # The texture was captured for generation 1; the client compares
            # this with its own surface before painting.
            self.assertEqual(reply["surface_rev"], 1)
            self.assertEqual(host._mirrors[("default", 7, "frame-1")].rev, 1)
        finally:
            host.close_all()

    def test_texture_refresh_is_rate_limited(self) -> None:
        surface = textured_surface()
        bridge = RecordingBridge({
            "ok": True, "node_id": "0.90",
            "surface_id": surface["surface_id"],
            "texture": HELPERS.texture_payload(),
        })
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False, texture_fps=4.0,
        )
        try:
            fields = host.open(7, "frame-1", surface=surface)
            url = fields["mirror_url"] + "texture?node_id=0.90"
            first, _body = http_get_json(url)
            second, body = http_get_json(url)
            self.assertEqual(first, 200)
            self.assertEqual(second, 429)
            self.assertEqual(body["error_code"], "texture_rate_limited")
            self.assertGreater(body["retry_after_ms"], 0)
            # Only the first request reached the daemon.
            self.assertEqual(
                [kind for kind, _payload in bridge.payloads], ["texture"]
            )
        finally:
            host.close_all()

    def test_texture_request_for_a_stale_surface_returns_the_cached_one(
        self,
    ) -> None:
        surface = textured_surface()
        bridge = RecordingBridge({"ok": True})
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False,
        )
        try:
            fields = host.open(7, "frame-1", surface=surface)
            status, body = http_get_json(
                fields["mirror_url"]
                + "texture?node_id=0.90&surface_id=" + "a" * 16
            )
            self.assertEqual(status, 409, body)
            self.assertEqual(body["error_code"], "stale_surface")
            self.assertEqual(body["surface"]["surface_id"],
                             surface["surface_id"])
            self.assertEqual(bridge.payloads, [])
        finally:
            host.close_all()

    def test_ttl_stops_texture_refresh(self) -> None:
        now = [1000.0]
        surface = textured_surface()
        bridge = RecordingBridge({"ok": True})
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False, ttl_s=10.0,
            clock=lambda: now[0],
        )
        key = ("default", 7, "frame-1")
        host.open(7, "frame-1", surface=surface)
        now[0] += 11.0
        self.assertEqual(host.pump(), 1)
        reply = host._texture_for(key, "0.90", surface["surface_id"])
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "mirror_closed")
        self.assertEqual(bridge.payloads, [])
        host.close_all()

    def test_texture_request_after_close_reports_mirror_closed(self) -> None:
        surface = textured_surface()
        bridge = RecordingBridge({"ok": True})
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            bridge=bridge, refresh_surface=False,
        )
        key = ("default", 7, "frame-1")
        host.open(7, "frame-1", surface=surface)
        host.close(7, "frame-1")
        reply = host._texture_for(key, "0.90", surface["surface_id"])
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "mirror_closed")
        host.close_all()

    def test_input_timeout_is_reported(self) -> None:
        bridge = MH.DaemonBridge(timeout_s=0.2)
        host = self.host(auto_open=False, bridge=bridge)
        try:
            surface = surface_for()
            fields = host.open(7, "frame-1", surface=surface)
            code, reply = http_post(
                fields["mirror_url"] + "input",
                {"kind": "click", "node_id": "0.0",
                 "surface_id": surface["surface_id"]},
            )
            self.assertEqual(code, 400)
            self.assertEqual(reply["error_code"], "mirror_timeout")
        finally:
            host.close_all()


class DaemonMirrorTests(unittest.TestCase):
    """The daemon starts a mirror after L4/L5 and stops it on lifecycle."""

    def setUp(self) -> None:
        self.opened: list[str] = []
        self.host = MH.MirrorHost(
            opener=lambda url: self.opened.append(url) or True,
            auto_open=True,
            display=True,
        )
        self.frame = FakeFrame(
            "https://newassets.hcaptcha.com/captcha/v1/x",
            {"x": 100, "y": 200, "width": 300, "height": 200},
            raw=hydrated_raw(),
        )
        self.page = FakePage([FakeFrame("about:blank", main=True), self.frame])
        self.watcher = CL.ContextChallengeWatcher(
            "default", now=lambda: 1000.0
        )
        self.watcher.bind_page(7, self.page)
        self.session = SimpleNamespace(
            pending_dialog=None,
            capabilities=None,
            profile_name="test",
            contexts={"default": SimpleNamespace(
                id="default", challenge_watcher=self.watcher
            )},
            current_context_id="default",
            pages={7: self.page},
            active_id=7,
            mirror_host=self.host,
            mirror_leases={},
        )

    def tearDown(self) -> None:
        self.host.close_all()

    def dispatch_surface(self) -> dict[str, Any]:
        result = SimpleNamespace(ok=True, committed=True)
        sampler = SimpleNamespace(
            last=SimpleNamespace(selected_row={"frame_index": 1})
        )
        logs: list[str] = []
        with mock.patch.object(SESSION, "_page_for",
                               return_value=(7, self.page)), \
                mock.patch.object(SESSION, "touch_activity", lambda: None), \
                mock.patch.object(
                    SESSION, "_readiness_wait",
                    lambda *a, **k: (result, sampler),
                ), \
                mock.patch.object(
                    SESSION, "_readiness_fields", lambda _result: {}
                ), \
                mock.patch.object(SESSION, "log",
                                  lambda text: logs.append(str(text))):
            self.logs = logs
            return SESSION.cmd_challenge_surface(
                self.session,
                {"cmd": "challenge-surface", "id": 7,
                 "frame_id": "frame-1"},
            )

    def surface_state(self) -> tuple[dict[str, Any], str, tuple[str, int, str]]:
        surface = CM.capture_surface(
            self.page, self.frame, frame_id="frame-1", frame_index=1
        )
        token = self.watcher.issue_surface_lease(
            7, surface["surface_id"], frame_id="frame-1"
        )
        key = ("default", 7, "frame-1")
        self.session.mirror_leases[key] = {
            "lease_token": token,
            "challenge_id": None,
            "scope": "surface",
            "page_id": 7,
            "frame_id": "frame-1",
            "surface_id": surface["surface_id"],
        }
        return surface, token, key

    def test_surface_starts_one_mirror_and_reports_fields(self) -> None:
        reply = self.dispatch_surface()
        self.assertTrue(reply["ok"], reply)
        for field in (
            "mirror_url", "mirror_opened", "mirror_port",
            "mirror_token_required",
        ):
            self.assertIn(field, reply)
        self.assertTrue(reply["mirror_opened"])
        self.assertTrue(reply["mirror_token_required"])
        self.assertIsNotNone(TOKEN_RE.match(reply["mirror_url"]))
        self.assertEqual(len(self.opened), 1)
        # The URL path token must not be written to the daemon log.
        token = TOKEN_RE.match(reply["mirror_url"]).group(2)
        self.assertNotIn(token, " ".join(self.logs))
        self.assertNotIn(reply["mirror_url"], " ".join(self.logs))

    def test_duplicate_surface_reuses_the_server(self) -> None:
        first = self.dispatch_surface()
        second = self.dispatch_surface()
        self.assertEqual(first["mirror_url"], second["mirror_url"])
        self.assertEqual(first["mirror_port"], second["mirror_port"])
        self.assertTrue(second["mirror_opened"])
        self.assertEqual(len(self.opened), 1)
        self.assertEqual(len(self.host), 1)

    def test_solved_stops_the_mirror(self) -> None:
        self.dispatch_surface()
        self.assertEqual(len(self.host), 1)
        ticket = SimpleNamespace(
            id="ch-1", page_id=7, phase="ready", committed=True,
            token_present=True, opener_page_id=None,
        )
        stub = SimpleNamespace(
            get=lambda _ticket_id: ticket,
            page_closed=lambda _page_id: None,
            solve=lambda *_a, **_k: {"ok": True, "resolved": True,
                                     "state": "resolved"},
        )
        session = SimpleNamespace(
            contexts={"default": SimpleNamespace(
                id="default", challenge_watcher=stub
            )},
            current_context_id="default",
            pages={},
            mirror_host=self.host,
            mirror_leases=self.session.mirror_leases,
        )
        with mock.patch.object(SESSION, "_drain_challenge_events",
                               lambda _session: None), \
                mock.patch.object(SESSION, "_sync_pages",
                                  lambda _session: []):
            reply = SESSION.cmd_challenge_solved(
                session, {"cmd": "challenge-solved",
                          "challenge_id": "ch-1", "lease_token": "x"}
            )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(len(self.host), 0)

    def test_cancel_and_dismiss_stop_the_mirror(self) -> None:
        ticket = SimpleNamespace(id="ch-1", page_id=7)
        for dismiss in (False, True):
            with self.subTest(dismiss=dismiss):
                self.dispatch_surface()
                self.assertEqual(len(self.host), 1)
                stub = SimpleNamespace(
                    get=lambda _ticket_id: ticket,
                    cancel=lambda *_a, **_k: {"ok": True, "state": "abandoned"},
                    dismiss=lambda *_a, **_k: {"ok": True,
                                               "state": "abandoned"},
                )
                session = SimpleNamespace(
                    contexts={"default": SimpleNamespace(
                        id="default", challenge_watcher=stub
                    )},
                    current_context_id="default",
                    mirror_host=self.host,
                    mirror_leases=self.session.mirror_leases,
                )
                reply = SESSION.cmd_cancel_challenge(
                    session, {"cmd": "cancel-challenge",
                              "challenge_id": "ch-1",
                              "dismiss": dismiss}
                )
                self.assertTrue(reply["ok"], reply)
                self.assertEqual(reply["dismissed"], dismiss)
                self.assertEqual(len(self.host), 0)

    def test_daemon_input_path_uses_trusted_mouse(self) -> None:
        surface = CM.capture_surface(
            self.page, self.frame, frame_id="frame-1", frame_index=1
        )
        token = self.watcher.issue_surface_lease(
            7, surface["surface_id"], frame_id="frame-1"
        )
        self.assertIsNotNone(token)
        self.session.mirror_leases[("default", 7, "frame-1")] = {
            "lease_token": token,
            "challenge_id": None,
            "scope": "surface",
            "page_id": 7,
            "frame_id": "frame-1",
            "surface_id": surface["surface_id"],
        }
        reply = SESSION._mirror_apply_input(
            self.session,
            {
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {
                    "kind": "click", "node_id": "0.0",
                    "rel_x": 5, "rel_y": 6,
                    "surface_id": surface["surface_id"],
                },
            },
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.page.mouse.calls, [("click", 115.0, 226.0)])
        self.assertIn("_surface", reply)
        # Wrong lease and a stale surface are rejected before any input.
        self.session.mirror_leases[("default", 7, "frame-1")][
            "lease_token"
        ] = "deadbeefdeadbeef"
        denied = SESSION._mirror_apply_input(
            self.session,
            {
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0"},
            },
        )
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error_code"], "challenge_lease_invalid")
        stale = SESSION._mirror_apply_input(
            self.session,
            {
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": "0" * 16,
                "event": {"kind": "click", "node_id": "0.0"},
            },
        )
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["error_code"], "stale_surface")

    def test_human_lease_tolerates_a_stale_surface_with_a_frame_point(
        self,
    ) -> None:
        surface, _token, _key = self.surface_state()
        # The widget moved its button after the client rendered surface A.
        self.frame.raw["root"]["children"][0]["rect"]["x"] = 12.0
        reply = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0",
                          "frame_rel_x": 5, "frame_rel_y": 6},
            },
        )
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["human_lease"])
        self.assertTrue(reply["stale_surface_tolerated"])
        # The node id is ignored: the human point is frame box (100,200) +
        # (5,6), not the moved node's centre.
        self.assertEqual(self.page.mouse.calls, [("click", 105.0, 206.0)])
        self.page.mouse.calls.clear()
        # A genuinely detached node id falls back to the frame-relative point
        # instead of aborting: frame box (100,200) + (5,6).
        detached = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.99",
                          "frame_rel_x": 5, "frame_rel_y": 6},
            },
        )
        self.assertTrue(detached["ok"], detached)
        self.assertEqual(detached["mapping"], "frame_rel")
        self.assertEqual(self.page.mouse.calls, [("click", 105.0, 206.0)])
        # The fresh surface comes back for the client's keyed patch.
        self.assertIn("surface", reply)
        self.assertNotEqual(reply["surface"]["surface_id"],
                            surface["surface_id"])

    def test_mirror_human_lease_diagnoses_a_covered_target(self) -> None:
        surface, _token, _key = self.surface_state()
        self.frame.target_state.update({
            "hit": False,
            "hit_found": True,
            "matched": False,
            "covered_by": "div.overlay",
            "target_info": {"tag": "div", "class": "button",
                            "text": "Weiter"},
            "hit_info": {"tag": "div", "class": "overlay"},
        })
        reply = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0",
                          "rel_x": 5, "rel_y": 6},
            },
        )
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["human_lease"])
        self.assertEqual(reply["diagnostics"]["covered_by"], "div.overlay")
        self.assertEqual(reply["diagnostics"]["target"]["text"], "Weiter")
        self.assertEqual(self.page.mouse.calls, [("click", 115.0, 226.0)])

    def test_direct_agent_input_stays_target_guarded(self) -> None:
        surface, token, _key = self.surface_state()
        self.frame.target_state.update({
            "hit": False,
            "hit_found": True,
            "matched": False,
            "covered_by": "div.overlay",
            "target_info": {"tag": "div", "class": "overlay"},
            "hit_info": {"tag": "div", "class": "overlay"},
        })
        with mock.patch.object(SESSION, "_page_for",
                               return_value=(7, self.page)):
            reply = SESSION.cmd_challenge_input(
                self.session,
                {"cmd": "challenge-input", "id": 7,
                 "surface_id": surface["surface_id"], "kind": "click",
                 "node_id": "0.0", "rel_x": 5, "rel_y": 6,
                 "lease_token": token},
            )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "target_covered")
        self.assertEqual(self.page.mouse.calls, [])

    def test_current_surface_frame_point_ignores_the_node_path(self) -> None:
        surface, _token, _key = self.surface_state()
        # The node moved after the client rendered it; a reused path must not
        # redirect the human click.  No HTTP marker is involved.
        self.frame.raw["root"]["children"][0]["rect"]["x"] = 200.0
        reply = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0",
                          "frame_rel_x": 5, "frame_rel_y": 6,
                          # No HTTP marker: the rule must come from the human
                          # pointer event itself.
                          },
            },
        )
        self.assertTrue(reply["ok"], reply)
        # The surface_id changes (moved node), so this is also the stale path;
        # the important part is the frame point and the discarded node id.
        self.assertIs(reply["node_id_ignored"], True)
        self.assertEqual(reply["mapping"], "frame_rel")
        self.assertEqual(self.page.mouse.calls, [("click", 105.0, 206.0)])

    def test_http_stale_frame_rel_event_reaches_the_real_frame(self) -> None:
        """The full POST path, not just the daemon helper.

        The provider recaptures on every POST (``refresh_surface=True``), so a
        DOM change after the client rendered surface A makes the request
        stale at the HTTP layer.  The frame-relative human event must still be
        forwarded, use surface B's frame box (not the stale node centre) and
        click the real page exactly once.
        """
        surface, _token, _key = self.surface_state()
        host = MH.MirrorHost(
            auto_open=False, display=False, opener=lambda _url: True,
            refresh_surface=True,
        )
        stop = threading.Event()
        seen: list[str] = []

        def owner() -> None:
            def handler(kind: str, payload: dict) -> dict:
                seen.append(kind)
                if kind == "surface":
                    return SESSION._mirror_current_surface(
                        self.session, payload
                    )
                if kind == "input":
                    return SESSION._mirror_apply_input(self.session, payload)
                return {"ok": False, "error_code": "unexpected_kind"}

            while not stop.is_set():
                host.bridge.drain(handler)
                stop.wait(0.01)

        worker = threading.Thread(target=owner, name="fake-daemon")
        worker.start()
        try:
            fields = host.open(7, "frame-1", surface=surface)
            # The widget moved its button far right after the A render.
            self.frame.raw["root"]["children"][0]["rect"]["x"] = 200.0
            code, reply = http_post(
                fields["mirror_url"] + "input",
                {"kind": "click", "node_id": "0.0",
                 "rel_x": 5, "rel_y": 6,
                 "frame_rel_x": 5, "frame_rel_y": 6,
                 "surface_id": surface["surface_id"]},
            )
            self.assertEqual(code, 200, reply)
            self.assertTrue(reply["ok"], reply)
            self.assertEqual(reply["mapping"], "frame_rel")
            self.assertNotEqual(reply["surface_id"], surface["surface_id"])
            # frame box (100,200) + (5,6): the stale node centre (350,240)
            # was discarded.
            self.assertEqual(self.page.mouse.calls, [("click", 105.0, 206.0)])

            # The same rule applies when the client already has the current
            # surface_id: the node id is still only a path, never the target.
            self.page.mouse.calls.clear()
            code, current_reply = http_post(
                fields["mirror_url"] + "input",
                {"kind": "click", "node_id": "0.0",
                 "frame_rel_x": 20, "frame_rel_y": 30,
                 "surface_id": reply["surface_id"]},
            )
            self.assertEqual(code, 200, current_reply)
            self.assertIs(current_reply["node_id_ignored"], True)
            self.assertEqual(
                self.page.mouse.calls, [("click", 120.0, 230.0)]
            )

            # A stale event without the frame point stays fail closed.
            self.page.mouse.calls.clear()
            code, reply = http_post(
                fields["mirror_url"] + "input",
                {"kind": "click", "node_id": "0.0",
                 "surface_id": surface["surface_id"]},
            )
            self.assertEqual(code, 409, reply)
            self.assertEqual(reply["error_code"], "stale_surface")
            self.assertEqual(self.page.mouse.calls, [])

            # A frame point outside the committed box is rejected before the
            # mouse event; no blind click outside the challenge.
            code, reply = http_post(
                fields["mirror_url"] + "input",
                {"kind": "click", "node_id": "0.0",
                 "frame_rel_x": 5000, "frame_rel_y": 6,
                 "surface_id": surface["surface_id"]},
            )
            self.assertEqual(code, 400, reply)
            self.assertEqual(reply["error_code"], "outside_frame")
            self.assertEqual(self.page.mouse.calls, [])
            self.assertIn("surface", seen)
            self.assertIn("input", seen)
        finally:
            stop.set()
            worker.join(timeout=2.0)
            host.close_all()

    def test_input_reply_carries_a_text_only_surface_change(self) -> None:
        surface, _token, _key = self.surface_state()
        # Same geometry/node ids, only the label changes: surface_id stays the
        # same, but the client must still see the new "Weiter" button.
        self.frame.raw["root"]["children"][0]["text"] = "Weiter"
        reply = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0"},
            },
        )
        self.assertTrue(reply["ok"], reply)
        self.assertFalse(reply["surface_changed"])
        self.assertIn("surface", reply)
        node = CM.find_node(reply["surface"]["nodes"], "0.0")
        assert node is not None
        self.assertEqual(node["text"], "Weiter")

    def test_stale_event_does_not_click_after_a_surface_change(self) -> None:
        surface, _token, _key = self.surface_state()
        # The DOM changed (moved node) after the client rendered surface A.
        self.frame.raw["root"]["children"][0]["rect"]["x"] = 12.0
        reply = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0",
                          "rel_x": 5, "rel_y": 6},
            },
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "stale_surface")
        self.assertEqual(self.page.mouse.calls, [])
        # The reply carries the current surface for the client to render.
        self.assertIn("surface", reply)
        self.assertNotEqual(reply["surface"]["surface_id"],
                            surface["surface_id"])

    def test_new_surface_reply_then_next_click_uses_new_node_id(self) -> None:
        surface, first_token, key = self.surface_state()
        clicked: list[str] = []
        original_click = self.page.mouse.click

        def click_and_change(x: float, y: float) -> None:
            original_click(x, y)
            clicked.append("first")
            if len(clicked) == 1:
                # The first click advances the widget: a new node appears at
                # index 0, so the button becomes node 0.1 in the fresh surface.
                self.frame.raw["root"]["children"].insert(0, {
                    "tag": "div",
                    "rect": {"x": 0, "y": 0, "w": 10, "h": 10},
                    "attrs": {},
                    "style": {"display": "block"},
                })

        self.page.mouse.click = click_and_change
        first = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0",
                          "rel_x": 5, "rel_y": 6},
            },
        )
        self.assertTrue(first["ok"], first)
        self.assertTrue(first.get("surface_changed"))
        fresh = first["surface"]
        self.assertNotEqual(fresh["surface_id"], surface["surface_id"])
        self.assertIsNotNone(CM.find_node(fresh["nodes"], "0.1"))
        # The new lease is issued on the first event of the new surface, not
        # before the client rendered it.
        self.assertEqual(
            self.session.mirror_leases[key]["surface_id"],
            surface["surface_id"],
        )
        second = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": fresh["surface_id"],
                "event": {"kind": "click", "node_id": "0.1",
                          "rel_x": 5, "rel_y": 6},
            },
        )
        self.assertTrue(second["ok"], second)
        self.assertEqual(len(self.page.mouse.calls), 2)
        self.assertEqual(self.session.mirror_leases[key]["surface_id"],
                         fresh["surface_id"])
        self.assertNotEqual(self.session.mirror_leases[key]["lease_token"],
                            first_token)

    def test_input_from_inactive_context_fails_closed(self) -> None:
        surface, _token, _key = self.surface_state()
        reply = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "other",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0"},
            },
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "mirror_context_mismatch")
        self.assertEqual(self.page.mouse.calls, [])

    def test_context_switch_stops_the_old_context_mirrors(self) -> None:
        self.host.open(7, "frame-1", surface=surface_for(),
                       context_id="old")
        self.host.open(7, "frame-1", surface=surface_for(),
                       context_id="new")
        self.assertEqual(len(self.host), 2)
        state = SimpleNamespace(
            id="new", context=object(), pages={}, next_page_id=1,
            active_id=None, page_cache=[], page_events=[], console={},
            console_attached=set(), download_attached=set(),
            cookies_dirty=False, cookies_saved_at=0.0, cookie_jar=None,
            bidi_state="unknown",
        )
        session = SimpleNamespace(
            current_context_id="old",
            mirror_host=self.host,
            mirror_leases={},
        )
        for name in (
            "context", "pages", "next_page_id", "active_id", "page_cache",
            "page_events", "console", "console_attached", "download_attached",
            "cookies_dirty", "cookies_saved_at", "cookie_jar", "bidi_state",
        ):
            setattr(session, name, None)
        SESSION._apply_context(session, state)
        self.assertEqual(
            [row["frame_id"] for row in self.host.active()], ["frame-1"]
        )
        self.assertEqual(
            [row["frame_id"] for row in self.host.active(context_id="new")],
            ["frame-1"],
        )
        self.assertEqual(self.host.active(context_id="old"), [])

    def test_surface_refresh_reissues_a_changed_surface_lease(self) -> None:
        surface = CM.capture_surface(
            self.page, self.frame, frame_id="frame-1", frame_index=1
        )
        token = self.watcher.issue_surface_lease(
            7, surface["surface_id"], frame_id="frame-1"
        )
        key = ("default", 7, "frame-1")
        self.session.mirror_leases[key] = {
            "lease_token": token,
            "challenge_id": None,
            "scope": "surface",
            "page_id": 7,
            "frame_id": "frame-1",
            "surface_id": surface["surface_id"],
        }
        # A moved node changes the surface identity (not its text).
        self.frame.raw["root"]["children"][0]["rect"]["x"] = 12.0
        fresh = SESSION._mirror_current_surface(
            self.session, {"page_id": 7, "frame_id": "frame-1"}
        )
        self.assertNotEqual(fresh["surface_id"], surface["surface_id"])
        state = self.session.mirror_leases[key]
        self.assertEqual(state["surface_id"], fresh["surface_id"])
        self.assertNotEqual(state["lease_token"], token)
        self.assertIsNone(
            self.watcher.check_input(
                7, state["lease_token"], None, fresh["surface_id"]
            )
        )

    def test_page_close_reaps_the_mirror(self) -> None:
        self.dispatch_surface()
        self.assertEqual(len(self.host), 1)
        self.assertEqual(SESSION._reap_mirrors(self.session, set()), 1)
        self.assertEqual(len(self.host), 0)
        self.assertEqual(self.session.mirror_leases, {})

    def test_sync_pages_reaps_a_page_that_vanished(self) -> None:
        session = SESSION.Session()
        session.mirror_host = self.host
        session.context = SimpleNamespace(pages=[])
        session.pages = {7: object()}
        session.contexts = {}
        session.mirror_leases = {}
        self.host.open(7, "frame-1", surface=surface_for())
        self.assertEqual(len(self.host), 1)
        SESSION._sync_pages(session)
        self.assertEqual(len(self.host), 0)

    # -- compositor textures --------------------------------------------
    def add_canvas(self) -> dict[str, Any]:
        node = {
            "node_id": "0.90",
            "tag": "canvas",
            "rect": {"x": 20, "y": 30, "w": 120, "h": 60},
            "attrs": {},
            "style": {"display": "block", "visibility": "visible",
                      "opacity": 1},
        }
        self.frame.raw["root"]["children"].append(node)
        return node

    def textured_state(self) -> dict[str, Any]:
        self.add_canvas()
        surface = SESSION._mirror_current_surface(
            self.session,
            {"context_id": "default", "page_id": 7, "frame_id": "frame-1"},
        )
        return surface

    def test_surface_capture_includes_a_compositor_texture(self) -> None:
        surface = self.textured_state()
        node = CM.find_node(surface["nodes"], "0.90")
        assert node is not None
        self.assertIn("texture", node)
        self.assertEqual(node["texture"]["source"], "compositor")
        self.assertTrue(node["texture"]["data_url"].startswith(
            CM.TEXTURE_DATA_PREFIX
        ))
        self.assertGreaterEqual(len(self.page.screenshot_calls), 1)
        call = self.page.screenshot_calls[0]
        self.assertEqual(call["clip"], {"x": 120.0, "y": 230.0,
                                        "width": 120.0, "height": 60.0})
        self.assertNotIn("full_page", call)

    def test_texture_bridge_returns_a_clipped_texture(self) -> None:
        surface = self.textured_state()
        node = CM.find_node(surface["nodes"], "0.90")
        assert node is not None
        before = len(self.page.screenshot_calls)
        reply = SESSION._mirror_texture(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "node_id": "0.90",
                "surface_id": surface["surface_id"],
                "surface": surface,
            },
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["node_id"], "0.90")
        self.assertEqual(reply["surface_id"], surface["surface_id"])
        self.assertTrue(reply["texture"]["data_url"].startswith(
            CM.TEXTURE_DATA_PREFIX
        ))
        self.assertEqual(len(self.page.screenshot_calls), before + 1)
        self.assertEqual(self.page.screenshot_calls[-1]["clip"],
                         {"x": 120.0, "y": 230.0,
                          "width": 120.0, "height": 60.0})

    def test_texture_bridge_rejects_non_opaque_and_stale_requests(self) -> None:
        surface = self.textured_state()
        button = CM.find_node(surface["nodes"], "0.0")
        assert button is not None
        reply = SESSION._mirror_texture(
            self.session,
            {"context_id": "default", "page_id": 7, "frame_id": "frame-1",
             "node_id": "0.0", "surface": surface,
             "surface_id": surface["surface_id"]},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "texture_invalid")
        stale = SESSION._mirror_texture(
            self.session,
            {"context_id": "default", "page_id": 7, "frame_id": "frame-1",
             "node_id": "0.90", "surface": surface,
             "surface_id": "0" * 16},
        )
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["error_code"], "stale_surface")

    def test_texture_bridge_fails_closed_on_a_changed_frame(self) -> None:
        surface = self.textured_state()
        before = len(self.page.screenshot_calls)
        self.frame.url = "https://example.test/ordinary"
        reply = SESSION._mirror_texture(
            self.session,
            {"context_id": "default", "page_id": 7, "frame_id": "frame-1",
             "node_id": "0.90", "surface": surface,
             "surface_id": surface["surface_id"]},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "texture_surface_stale")
        self.assertEqual(reply["texture_error"], "texture_surface_stale")
        self.assertEqual(len(self.page.screenshot_calls), before)

    def test_texture_refresh_rejects_a_moved_frame_without_a_screenshot(
        self,
    ) -> None:
        surface = self.textured_state()
        before = len(self.page.screenshot_calls)
        moved = {"x": 105, "y": 200, "width": 300, "height": 200}
        self.frame.root_box = dict(moved)
        self.frame.box = dict(moved)
        self.frame.handle.box = self.frame.box
        payload = {
            "context_id": "default", "page_id": 7, "frame_id": "frame-1",
            "node_id": "0.90", "surface_id": surface["surface_id"],
            "surface": surface,
        }
        stale = SESSION._mirror_texture(self.session, payload)
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["error_code"], "texture_surface_stale")
        self.assertEqual(stale["texture_error"], "texture_surface_stale")
        # No screenshot may be taken from a stale clip.
        self.assertEqual(len(self.page.screenshot_calls), before)
        # The identical box makes the same surface fresh again.
        original = {"x": 100, "y": 200, "width": 300, "height": 200}
        self.frame.root_box = dict(original)
        self.frame.box = dict(original)
        self.frame.handle.box = self.frame.box
        fresh = SESSION._mirror_texture(self.session, payload)
        self.assertTrue(fresh["ok"], fresh)
        self.assertEqual(len(self.page.screenshot_calls), before + 1)

    def test_texture_bridge_reports_a_failed_capture(self) -> None:
        surface = self.textured_state()
        self.page.screenshot_error = RuntimeError("gpu lost")
        reply = SESSION._mirror_texture(
            self.session,
            {"context_id": "default", "page_id": 7, "frame_id": "frame-1",
             "node_id": "0.90", "surface": surface,
             "surface_id": surface["surface_id"]},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "texture_unavailable")
        self.assertEqual(reply["texture_error"], "screenshot_failed")

    def test_input_reply_stays_dom_only(self) -> None:
        self.add_canvas()
        surface, _token, _key = self.surface_state()
        node = CM.find_node(surface["nodes"], "0.90")
        assert node is not None
        self.assertNotIn("texture", node)
        before = len(self.page.screenshot_calls)
        reply = SESSION._mirror_apply_input(
            self.session,
            {
                "context_id": "default",
                "page_id": 7,
                "frame_id": "frame-1",
                "surface_id": surface["surface_id"],
                "event": {"kind": "click", "node_id": "0.0",
                          "rel_x": 5, "rel_y": 6},
            },
        )
        self.assertTrue(reply["ok"], reply)
        # An input never waits for compositor screenshots.
        self.assertEqual(len(self.page.screenshot_calls), before)
        fresh = reply["_surface"]
        fresh_node = CM.find_node(fresh["nodes"], "0.90")
        assert fresh_node is not None
        self.assertNotIn("texture", fresh_node)
        self.assertNotIn("texture_error", fresh_node)
        # The geometry bind is kept for the next texture refresh.
        self.assertIn("frame_bind", fresh)

    def test_texture_bridge_rejects_an_inactive_context(self) -> None:
        surface = self.textured_state()
        reply = SESSION._mirror_texture(
            self.session,
            {"context_id": "other", "page_id": 7, "frame_id": "frame-1",
             "node_id": "0.90", "surface": surface,
             "surface_id": surface["surface_id"]},
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error_code"], "mirror_context_mismatch")



if __name__ == "__main__":
    unittest.main()
