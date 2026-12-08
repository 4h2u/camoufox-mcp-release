"""Unit and stdio tests for the mini challenge-mirror MCP.

No browser, no Cloudflare, no vendor script and no external network.  A fake
loopback mirror serves the same three HTTP endpoints as the real mirror; the
real ``opt/connect/captcha_mcp.py`` child process is driven over stdio for
every tool test.
"""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONNECT = ROOT / "opt" / "connect"
if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import captcha_mcp as CM  # noqa: E402

from support.captcha_mcp_client import CaptchaMcpProcess  # noqa: E402
from support.captcha_mirror import FakeCaptchaMirror, TOKEN  # noqa: E402


def _chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def make_png(width: int, height: int, pixel) -> bytes:
    """Encode an RGB PNG; ``pixel(x, y)`` returns ``(r, g, b)``."""
    rows = []
    for y in range(height):
        row = bytearray(b"\x00")
        for x in range(width):
            row.extend(pixel(x, y))
        rows.append(bytes(row))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", header)
        + _chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
        + _chunk(b"IEND", b"")
    )


class McpTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.mirror = FakeCaptchaMirror().start()
        self.addCleanup(self.mirror.close)
        self.mcp = CaptchaMcpProcess()
        self.addCleanup(self.mcp.close)
        self._timers: list[threading.Timer] = []

    def later(self, delay: float, function, *args) -> threading.Timer:
        timer = threading.Timer(delay, function, args=args)
        timer.daemon = True
        timer.start()
        self._timers.append(timer)
        self.addCleanup(timer.cancel)
        return timer

    def call(self, name: str, arguments: dict) -> tuple[dict, dict]:
        result = self.mcp.call(name, arguments)
        payload = result.get("structuredContent") or {}
        return result, payload

    def ok(self, name: str, arguments: dict) -> dict:
        result, payload = self.call(name, arguments)
        self.assertFalse(result.get("isError"), payload)
        self.assertTrue(payload.get("ok"), payload)
        return payload

    def error(self, name: str, arguments: dict) -> tuple[dict, dict]:
        result, payload = self.call(name, arguments)
        self.assertTrue(result.get("isError"), payload)
        self.assertFalse(payload.get("ok"), payload)
        return result, payload

    def attach(self, **kwargs) -> dict:
        return self.ok("captcha_attach", {"url": self.mirror.url, **kwargs})

    def result_text(self, result: dict) -> str:
        return "\n".join(
            item.get("text", "")
            for item in result.get("content") or []
            if item.get("type") == "text"
        )


# ---------------------------------------------------------------------------
# Protocol
# ---------------------------------------------------------------------------


class ProtocolTests(McpTestCase):
    def test_initialize_and_tools_list(self) -> None:
        response = self.mcp.request(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {}},
        )
        result = response["result"]
        self.assertEqual(result["protocolVersion"], "2025-06-18")
        self.assertEqual(result["serverInfo"]["name"], "captcha-mcp")
        self.assertIn("tools", result["capabilities"])

        listed = self.mcp.request("tools/list")["result"]["tools"]
        names = {tool["name"] for tool in listed}
        self.assertEqual(
            names,
            {
                "captcha_attach",
                "captcha_state",
                "captcha_capture",
                "captcha_act",
                "captcha_grid",
                "captcha_analyze",
                "captcha_solve_round",
                "captcha_round",
                "captcha_verify",
                "captcha_diff",
                "captcha_wait",
                "captcha_release",
            },
        )
        for tool in listed:
            self.assertEqual(tool["inputSchema"]["type"], "object")

    def test_ping_and_unknown_method(self) -> None:
        self.assertEqual(self.mcp.request("ping")["result"], {})
        response = self.mcp.request("nope/nope")
        self.assertEqual(response["error"]["code"], -32601)

    def test_unknown_tool_is_a_protocol_error(self) -> None:
        response = self.mcp.request(
            "tools/call", {"name": "no_such_tool", "arguments": {}}
        )
        self.assertEqual(response["error"]["code"], -32602)

    def test_content_length_framing_roundtrip(self) -> None:
        response = self.mcp.request(
            "initialize", {"protocolVersion": "2025-06-18"}, framed=True
        )
        self.assertEqual(response["id"], 1)
        self.assertEqual(response["result"]["serverInfo"]["name"], "captcha-mcp")
        # The next line-delimited request still works.
        self.assertEqual(self.mcp.request("ping")["result"], {})

    def test_bin_entry_point(self) -> None:
        request = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18"},
            }
        )
        completed = subprocess.run(
            [sys.executable, str(ROOT / "bin" / "captcha-mcp")],
            input=request + "\n",
            capture_output=True,
            text=True,
            timeout=10.0,
            cwd=str(ROOT),
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        response = json.loads(completed.stdout.strip().splitlines()[0])
        self.assertEqual(response["result"]["serverInfo"]["name"], "captcha-mcp")

    def test_notification_gets_no_response(self) -> None:
        self.mcp.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        response = self.mcp.request("ping")
        self.assertEqual(response["result"], {})


# ---------------------------------------------------------------------------
# Attach / state
# ---------------------------------------------------------------------------


class AttachStateTests(McpTestCase):
    def test_attach_returns_prompt_controls_and_media(self) -> None:
        payload = self.attach(ttl_ms=60_000)
        handle = payload["handle"]
        self.assertRegex(handle["ticket_id"], r"^[0-9a-f]{16}$")
        self.assertEqual(handle["surface_rev"], 0)
        self.assertEqual(handle["frame_epoch"], 0)
        self.assertFalse(handle["committed"])
        self.assertGreater(handle["lease_rem_ms"], 50_000)
        self.assertIn("bicycle", payload["prompt"])
        roles = {item["role"] for item in payload["controls"]}
        self.assertIn("button", roles)
        self.assertIn("textbox", roles)
        canvas = [
            item for item in payload["media_nodes"] if item["tag"] == "canvas"
        ]
        self.assertEqual(len(canvas), 1)
        self.assertEqual(canvas[0]["node_id"], "0.1")
        self.assertTrue(canvas[0]["box"]["w"] > 0)
        self.assertTrue(Path(payload["scratch_dir"]).is_dir())
        self.assertEqual(
            os.stat(payload["scratch_dir"]).st_mode & 0o777, 0o700
        )
        self.assertFalse(payload["policy"]["auto_solve"])

    def test_no_token_in_any_attach_state_capture_act_response(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.mirror.label = "Continue"
        results = [
            self.mcp.call("captcha_state", {"ticket": ticket}),
            self.mcp.call("captcha_capture", {"ticket": ticket}),
            self.mcp.call("captcha_grid", {"ticket": ticket}),
            self.mcp.call(
                "captcha_round", {"ticket": ticket, "action": "status"}
            ),
            self.mcp.call(
                "captcha_act",
                {
                    "ticket": ticket,
                    "expected_surface_id": attached["surface"]["surface_id"],
                    "action": {"kind": "click", "node_id": "0.2"},
                },
            ),
        ]
        for result in results:
            self.assertNotIn(TOKEN, json.dumps(result))
            self.assertNotIn(TOKEN, result.get("content", [{}])[-1].get("text", ""))

    def test_state_reflects_prompt_and_revision_change(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.mirror.rotate_prompt("Please select the traffic lights")
        payload = self.ok("captcha_state", {"ticket": ticket})
        self.assertEqual(payload["prompt"], "Please select the traffic lights")
        self.assertEqual(payload["handle"]["surface_rev"], 1)
        self.assertTrue(payload["change"]["prompt_changed"])
        self.assertTrue(payload["change"]["rev_advanced"])
        self.assertEqual(payload["handle"]["frame_epoch"], 0)
        labels = [item["label"] for item in payload["controls"]]
        self.assertIn("Next", labels)
        self.assertGreaterEqual(payload["journal"]["controls"], 3)
        self.assertGreaterEqual(len(payload["journal"]["prompt_history"]), 2)

    def test_frame_epoch_advances_on_frame_change(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        original = self.mirror.surface

        def patched() -> dict:
            value = original()
            value["frame_id"] = "frame-1"
            return value

        self.mirror.surface = patched  # type: ignore[method-assign]
        self.addCleanup(setattr, self.mirror, "surface", original)
        payload = self.ok("captcha_state", {"ticket": ticket})
        self.assertEqual(payload["frame_epoch"], 1)
        self.assertEqual(payload["handle"]["frame_epoch"], 1)

    def test_state_reports_enabled_from_aria_disabled(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        surface = self.mirror.surface()
        surface["nodes"][0]["children"][2]["attrs"]["aria-disabled"] = "true"
        # Rebuild through the fake's own node list is not possible; patch the
        # served HTML surface directly for this protocol check.
        original = self.mirror.surface

        def patched() -> dict:
            value = original()
            value["nodes"][0]["children"][2]["attrs"]["aria-disabled"] = "true"
            return value

        self.mirror.surface = patched  # type: ignore[method-assign]
        self.addCleanup(setattr, self.mirror, "surface", original)
        payload = self.ok("captcha_state", {"ticket": ticket})
        button = [
            item for item in payload["controls"] if item["node_id"] == "0.2"
        ][0]
        self.assertFalse(button["enabled"])

    def test_loopback_url_rejections(self) -> None:
        bad = [
            "https://127.0.0.1:1234/abcdef12/",
            f"http://example.com:{self.mirror.port}/{TOKEN}/",
            f"http://localhost:{self.mirror.port}/{TOKEN}/",
            f"http://[::1]:{self.mirror.port}/{TOKEN}/",
            f"http://user:pass@127.0.0.1:{self.mirror.port}/{TOKEN}/",
            f"http://127.0.0.1:{self.mirror.port}/not-a-token/",
            f"http://127.0.0.1:{self.mirror.port}/{TOKEN}/?x=1",
            f"http://127.0.0.1:{self.mirror.port}/{TOKEN}/extra",
        ]
        for url in bad:
            with self.subTest(url=url):
                _, payload = self.error("captcha_attach", {"url": url})
                self.assertIn(
                    payload["error"]["code"],
                    {"url_invalid", "url_not_loopback"},
                )

    def test_unreachable_loopback_is_reported(self) -> None:
        # Bind and close a port, then use its number.
        import socket

        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        _, payload = self.error(
            "captcha_attach",
            {"url": f"http://127.0.0.1:{port}/{TOKEN}/"},
        )
        self.assertEqual(payload["error"]["code"], "mirror_unavailable")

    def test_ttl_bounds(self) -> None:
        _, payload = self.error("captcha_attach", {"url": self.mirror.url, "ttl_ms": 10})
        self.assertEqual(payload["error"]["code"], "bad_argument")


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------


class CaptureTests(McpTestCase):
    def test_single_frame_capture_and_sheet(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        payload = self.ok("captcha_capture", {"ticket": ticket})
        self.assertEqual(payload["mode"], "single")
        self.assertEqual(payload["frame_count"], 1)
        frame = payload["frames"][0]
        self.assertTrue(os.path.isfile(frame["path"]))
        self.assertEqual(os.stat(frame["path"]).st_mode & 0o777, 0o600)
        self.assertRegex(frame["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(frame["node_id"], "0.1")
        self.assertTrue(os.path.isfile(payload["sheet_path"]))
        self.assertIn(payload["sheet_kind"], ("png", "html"))

    def test_burst_dedup_and_contact_sheet(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.mirror.texture_mode = "repeat"
        payload = self.ok(
            "captcha_capture",
            {
                "ticket": ticket,
                "mode": "burst",
                "duration_ms": 550,
                "fps": 10,
                "sheet": True,
            },
        )
        self.assertGreaterEqual(payload["frames_total"], 5)
        self.assertGreater(payload["duplicates"], 0)
        self.assertLessEqual(payload["frame_count"], payload["frames_total"])
        hashes = [frame["sha256"] for frame in payload["frames"]]
        self.assertEqual(len(hashes), len(set(hashes)))
        self.assertTrue(os.path.isfile(payload["sheet_path"]))
        times = [frame["t_ms"] for frame in payload["frames"]]
        self.assertEqual(times, sorted(times))

    def test_single_capture_waits_out_hidden_frame(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.mirror.fail_next_textures(2)
        payload = self.ok(
            "captcha_capture",
            {"ticket": ticket, "timeout_ms": 2_000},
        )
        self.assertEqual(payload["frame_count"], 1)
        self.assertTrue(os.path.isfile(payload["frames"][0]["path"]))

    def test_single_capture_times_out_on_permanently_hidden_frame(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.mirror.fail_next_textures(10**9)
        _, payload = self.error(
            "captcha_capture",
            {"ticket": ticket, "timeout_ms": 200},
        )
        self.assertIn(
            payload["error"]["code"], {"capture_failed", "texture_unavailable"}
        )

    def test_inline_single_only(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        result = self.mcp.call(
            "captcha_capture", {"ticket": ticket, "inline_single": True}
        )
        payload = result["structuredContent"]
        self.assertFalse(result["isError"], payload)
        self.assertIn("image_base64", payload)
        self.assertTrue(
            any(item.get("type") == "image" for item in result["content"])
        )
        self.assertNotIn("image_base64", self.result_text(result))

        second = self.ok("captcha_capture", {"ticket": ticket})
        self.assertNotIn("image_base64", second)
        self.assertNotIn(
            "base64", json.dumps(second.get("frames", []))
        )
        _, error = self.error(
            "captcha_capture",
            {"ticket": ticket, "mode": "burst", "inline_single": True},
        )
        self.assertEqual(error["error"]["code"], "bad_argument")

    def test_capture_rejects_bad_node_and_parameters(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        _, missing = self.error(
            "captcha_capture", {"ticket": ticket, "node_id": "0.9"}
        )
        self.assertEqual(missing["error"]["code"], "node_not_found")
        _, button = self.error(
            "captcha_capture", {"ticket": ticket, "node_id": "0.2"}
        )
        self.assertEqual(button["error"]["code"], "node_not_media")
        _, fps = self.error(
            "captcha_capture", {"ticket": ticket, "fps": 99}
        )
        self.assertEqual(fps["error"]["code"], "bad_argument")
        _, duration = self.error(
            "captcha_capture",
            {"ticket": ticket, "mode": "burst", "duration_ms": 9_000},
        )
        self.assertEqual(duration["error"]["code"], "bad_argument")


# ---------------------------------------------------------------------------
# Act
# ---------------------------------------------------------------------------


class ActTests(McpTestCase):
    def _act(self, attached: dict, action: dict, **kwargs) -> dict:
        return self.ok(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": action,
                **kwargs,
            },
        )

    def _non_verify_button(self) -> None:
        """Use a neutral button label; "Verify" is now gated by proof."""
        self.mirror.label = "Continue"

    def _two_round_proof(self, attached: dict) -> dict:
        """Confirm two rounds with real control-transition proofs.

        The legacy proof tests below still exercise the one-round proof gate,
        but a verify/submit action now additionally requires two confirmed
        rounds.  Each click changes ``Continue`` -> ``Next``, so both rounds
        carry a stable control transition on the same surface.
        """
        ticket = attached["handle"]["ticket_id"]
        self.mirror.label = "Continue"
        first = self._act(attached, {"kind": "click", "node_id": "0.2"})
        self.assertTrue(first["stable_control_transition"])
        self.ok("captcha_round", {"ticket": ticket, "action": "next"})
        self.mirror.label = "Continue"
        second = self._act(attached, {"kind": "click", "node_id": "0.2"})
        self.assertTrue(second["stable_control_transition"])
        self.ok("captcha_round", {"ticket": ticket, "action": "next"})
        return second

    def test_click_reports_stable_control_transition(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        payload = self._act(attached, {"kind": "click", "node_id": "0.2"})
        self.assertEqual(self.mirror.clicks, 1)
        self.assertTrue(payload["effective"])
        self.assertTrue(payload["stable_control_transition"])
        self.assertIn("0.2", payload["dom_delta"]["controls_changed"])
        self.assertEqual(payload["events"][0]["kind"], "click")
        self.assertTrue(os.path.isfile(payload["before_path"]))
        self.assertTrue(os.path.isfile(payload["after_path"]))
        self.assertEqual(payload["handle"]["surface_rev"], 1)
        self.assertTrue(payload["committed"] is False)
        self.assertFalse(payload["surface_changed"])
        self.assertEqual(
            payload["surface_id"], attached["surface"]["surface_id"]
        )
        self.assertEqual(
            payload["previous_surface_id"], attached["surface"]["surface_id"]
        )
        event = self.mirror.events[-1]
        # Node 0.2 is at (8,140) inside frame_root_box (100,50); its center
        # becomes the frame-relative point (53, 154), not a page coordinate.
        self.assertAlmostEqual(event["rel_x"], 53.0)
        self.assertAlmostEqual(event["rel_y"], 154.0)

    def test_drag_reaches_canvas_and_changes_roi(self) -> None:
        attached = self.attach()
        self.mirror.texture_mode = "after_click"
        payload = self._act(
            attached,
            {
                "kind": "drag",
                "frame_x": 150.0,
                "frame_y": 100.0,
                "to_x": 330.0,
                "to_y": 200.0,
            },
        )
        self.assertTrue(payload["effective"])
        self.assertTrue(payload["stable_roi_change"])
        self.assertGreater(payload["roi_delta_pct"], 50.0)
        self.assertIsNotNone(payload["changed_bbox"])
        self.assertEqual([event["kind"] for event in payload["events"]][0], "down")
        self.assertEqual([event["kind"] for event in payload["events"]][-1], "up")
        self.assertTrue(self.mirror.drags)

    def test_type_focuses_and_never_echoes_text(self) -> None:
        attached = self.attach()
        secret = "S3CR3T-value"
        payload = self._act(
            attached,
            {"kind": "type", "node_id": "0.3", "text": secret},
        )
        self.assertEqual(self.mirror.texts, [secret])
        self.assertEqual(self.mirror.clicks, 1)
        self.assertEqual(payload["action"]["text_len"], len(secret))
        serialized = self.mcp.call(
            "captcha_state", {"ticket": attached["handle"]["ticket_id"]}
        )
        self.assertNotIn(secret, json.dumps(serialized))
        self.assertNotIn(secret, json.dumps(payload))
        # The focus click changes Verify -> Next, so the DOM verdict is real;
        # the typed value itself is never in the surface or the response.
        self.assertTrue(payload["effective"])

    def test_stale_surface_fails_closed(self) -> None:
        attached = self.attach()
        old_surface = attached["surface"]["surface_id"]
        self.mirror.rotate_structure()
        result, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": old_surface,
                "action": {"kind": "click", "node_id": "0.2"},
            },
        )
        self.assertEqual(payload["error"]["code"], "stale_surface")
        self.assertIsNotNone(payload["handle"])
        self.assertEqual(self.mirror.clicks, 0)
        self.assertTrue(payload["surface_changed"])
        self.assertFalse(payload["effective"])
        self.assertTrue(
            payload["error"]["details"]["blocked_before_post"]
        )
        self.assertNotIn(self.mirror.url, result.get("content")[0].get("text", ""))

    def test_stale_race_between_precheck_and_post_fails_closed(self) -> None:
        # The real mirror re-authorizes a human pointer with frame_rel on a
        # stale surface and returns 200.  The fake does the same here: the
        # structure rotates at POST time, after the MCP's pre-check GET.
        self._non_verify_button()
        self.mirror.tolerate_stale_pointer = True
        self.mirror.rotate_before_input = True
        attached = self.attach()
        old_surface = attached["surface"]["surface_id"]
        result, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": old_surface,
                "action": {"kind": "click", "node_id": "0.2"},
            },
        )
        self.assertTrue(result["isError"])
        self.assertIn(
            payload["error"]["code"], {"stale_surface", "surface_changed"}
        )
        self.assertTrue(payload["surface_changed"])
        self.assertFalse(payload["effective"])
        self.assertTrue(payload["stale_surface_tolerated"])
        self.assertNotEqual(payload["surface_id"], old_surface)
        self.assertIn("failed_event", payload)
        self.assertTrue(os.path.isfile(payload["after_path"]))
        # The fake applied the click to the new surface; the MCP still refuses
        # to report it as a verified action.
        self.assertEqual(self.mirror.clicks, 1)
        self.assertGreaterEqual(payload["handle"]["surface_rev"], 1)

    def test_surface_change_after_presamples_blocks_the_post(self) -> None:
        # Rotate after the second pre-sample reply: the top-level expected
        # check already passed, so only the immediate pre-POST re-check can
        # stop the click.
        self._non_verify_button()
        self.mirror.rotate_after_texture_number = 2
        attached = self.attach()
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
            },
        )
        self.assertEqual(payload["error"]["code"], "stale_surface")
        self.assertTrue(payload["surface_changed"])
        self.assertFalse(payload["effective"])
        self.assertEqual(self.mirror.clicks, 0)
        self.assertTrue(
            payload["error"]["details"]["blocked_before_post"]
        )

    def test_strict_409_after_precheck_reports_new_surface(self) -> None:
        self._non_verify_button()
        self.mirror.rotate_before_input = True
        attached = self.attach()
        old_surface = attached["surface"]["surface_id"]
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": old_surface,
                "action": {"kind": "click", "node_id": "0.2"},
            },
        )
        self.assertEqual(payload["error"]["code"], "stale_surface")
        self.assertTrue(payload["surface_changed"])
        self.assertFalse(payload["effective"])
        self.assertEqual(self.mirror.clicks, 0)
        self.assertNotEqual(payload["surface_id"], old_surface)
        self.assertGreaterEqual(payload["handle"]["surface_rev"], 1)

    def test_action_induced_surface_change_is_not_success(self) -> None:
        self._non_verify_button()
        self.mirror.change_surface_on_click = True
        attached = self.attach()
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
            },
        )
        self.assertEqual(payload["error"]["code"], "surface_changed")
        self.assertTrue(payload["surface_changed"])
        self.assertFalse(payload["effective"])
        self.assertFalse(payload["stale_surface_tolerated"])
        self.assertEqual(self.mirror.clicks, 1)

    def test_tolerant_mirror_without_race_still_succeeds(self) -> None:
        self._non_verify_button()
        self.mirror.tolerate_stale_pointer = True
        attached = self.attach()
        payload = self._act(attached, {"kind": "click", "node_id": "0.2"})
        self.assertFalse(payload["surface_changed"])
        self.assertFalse(payload["stale_surface_tolerated"])
        self.assertTrue(payload["effective"])

    def test_act_waits_out_hidden_frame_and_returns_proof(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        # The frame is hidden for the first two after-action texture polls,
        # exactly like a re-rendering challenge.  The tool must wait, not
        # return `after_path: null`.
        self.mirror.hide_textures_after_input = 2
        payload = self._act(
            attached,
            {"kind": "click", "node_id": "0.2"},
            proof_timeout_ms=3_000,
        )
        self.assertTrue(payload["effective"])
        self.assertTrue(payload["applied"])
        self.assertFalse(payload["proof_missing"])
        self.assertFalse(payload["surface_changed"])
        self.assertTrue(os.path.isfile(payload["after_path"]))
        proof = payload["proof"]
        for key in (
            "after_path",
            "after_sha256",
            "changed_bbox",
            "roi_delta_pct",
            "prompt",
            "controls",
        ):
            self.assertIn(key, proof)
        self.assertEqual(proof["after_path"], payload["after_path"])
        self.assertTrue(payload["proof_ready"])
        self.assertEqual(
            payload["previous_surface_id"], payload["surface_id"]
        )
        self.assertEqual(self.mirror.clicks, 1)
        # state exposes the same proof for the verify gate.
        state = self.ok(
            "captcha_state", {"ticket": attached["handle"]["ticket_id"]}
        )
        self.assertTrue(state["proof_ready"])
        self.assertEqual(
            state["proof"]["after_path"], payload["after_path"]
        )

    def test_hidden_frame_with_surface_change_keeps_new_surface_proof(
        self,
    ) -> None:
        self._non_verify_button()
        attached = self.attach()
        old_surface = attached["surface"]["surface_id"]
        self.mirror.change_surface_on_click = True
        self.mirror.hide_textures_after_input = 2
        result, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": old_surface,
                "action": {"kind": "click", "node_id": "0.2"},
                "proof_timeout_ms": 3_000,
            },
        )
        self.assertTrue(result["isError"])
        self.assertEqual(payload["error"]["code"], "surface_changed")
        self.assertTrue(payload["surface_changed"])
        self.assertFalse(payload["effective"])
        self.assertTrue(payload["applied_but_unproven"])
        self.assertNotEqual(payload["surface_id"], old_surface)
        self.assertNotEqual(payload["previous_surface_id"], payload["surface_id"])
        # Regression: a surface change is never OK without the new after-frame.
        self.assertTrue(os.path.isfile(payload["after_path"]))
        self.assertFalse(payload["proof_missing"])
        self.assertIsNotNone(payload["proof"])
        self.assertEqual(
            payload["proof"]["surface_id"], payload["surface_id"]
        )
        self.assertFalse(payload["proof_ready"])
        self.assertEqual(self.mirror.clicks, 1)

    def test_missing_after_frame_is_after_frame_missing(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        # The frame never becomes visible again inside the proof window.
        self.mirror.hide_textures_after_input = 10**9
        result, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
                "proof_timeout_ms": 300,
            },
        )
        self.assertTrue(result["isError"])
        self.assertEqual(payload["error_code"], "after_frame_missing")
        self.assertEqual(payload["error"]["code"], "after_frame_missing")
        self.assertTrue(payload["proof_missing"])
        self.assertTrue(payload["applied_but_unproven"])
        self.assertFalse(payload["effective"])
        self.assertIsNone(payload["after_path"])
        self.assertIsNone(payload["proof"])
        self.assertFalse(payload["proof_ready"])
        self.assertTrue(os.path.isfile(payload["before_path"]))
        # The click really was posted; only the visual proof is missing.
        self.assertEqual(self.mirror.clicks, 1)

    def test_verify_button_requires_proof_and_sends_no_post(self) -> None:
        attached = self.attach()
        result, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
            },
        )
        self.assertTrue(result["isError"])
        self.assertEqual(payload["error"]["code"], "proof_required")
        self.assertEqual(payload["error_code"], "proof_required")
        self.assertTrue(payload["proof_required"])
        self.assertFalse(payload["proof_ready"])
        self.assertEqual(self.mirror.clicks, 0)
        self.assertEqual(self.mirror.input_count, 0)

    def test_require_proof_flag_gates_any_control(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
                "require_proof": True,
            },
        )
        self.assertEqual(payload["error"]["code"], "proof_required")
        self.assertEqual(self.mirror.clicks, 0)

    def test_verify_button_accepts_proof_from_same_surface(self) -> None:
        self.mirror.texture_mode = "after_click"
        attached = self.attach()
        drag = self._two_round_proof(attached)
        proof_path = drag["after_path"]
        self.assertTrue(drag["proof_ready"])
        # Same surface, now labelled with an explicit German verify verb.
        self.mirror.label = "Antworten überprüfen"
        clicks_before = self.mirror.clicks
        payload = self._act(
            attached,
            {"kind": "click", "node_id": "0.2"},
            proof_path=proof_path,
        )
        self.assertTrue(payload["verify"]["gated"])
        self.assertEqual(payload["verify"]["proof"]["proof_path"], proof_path)
        self.assertEqual(self.mirror.clicks, clicks_before + 1)

    def test_verify_button_rejects_proof_from_another_surface(self) -> None:
        self.mirror.texture_mode = "after_click"
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        drag = self._act(
            attached,
            {
                "kind": "drag",
                "frame_x": 50.0,
                "frame_y": 50.0,
                "to_x": 250.0,
                "to_y": 150.0,
            },
        )
        proof_path = drag["after_path"]
        # The challenge rotates after the proof; the old evidence is stale.
        self.mirror.rotate_structure()
        self.mirror.label = "Antworten überprüfen"
        state = self.ok("captcha_state", {"ticket": ticket})
        clicks_before = self.mirror.clicks
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": ticket,
                "expected_surface_id": state["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
                "proof_path": proof_path,
            },
        )
        self.assertEqual(payload["error"]["code"], "proof_stale")
        self.assertEqual(self.mirror.clicks, clicks_before)

    def test_aborted_drag_releases_the_pointer(self) -> None:
        # Surface rotates when the first move is posted, after down was
        # accepted: the tool must fail the action but still emit an up event.
        self.mirror.tolerate_stale_pointer = True
        self.mirror.rotate_on_input_number = 2
        attached = self.attach()
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "drag",
                    "frame_x": 50.0,
                    "frame_y": 50.0,
                    "to_x": 250.0,
                    "to_y": 150.0,
                },
            },
        )
        self.assertIn(
            payload["error"]["code"], {"stale_surface", "surface_changed"}
        )
        self.assertTrue(payload["surface_changed"])
        self.assertFalse(payload["effective"])
        kinds = [event["kind"] for event in self.mirror.events]
        self.assertEqual(kinds[0], "down")
        self.assertEqual(kinds[-1], "up")
        self.assertTrue(
            any(
                event.get("release_after_error")
                for event in payload["events"]
            )
        )

    def test_mirror_input_failure_is_reported(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        self.mirror.fail_next_input = True
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
            },
        )
        self.assertEqual(payload["error"]["code"], "action_failed")
        self.assertIsNotNone(payload["handle"])

    def test_animation_is_masked_and_does_not_claim_effective(self) -> None:
        attached = self.attach()
        self.mirror.texture_mode = "changing"
        payload = self._act(
            attached, {"kind": "key", "node_id": "0.3", "key": "Tab"}
        )
        self.assertEqual(self.mirror.keys, ["Tab"])
        self.assertFalse(payload["stable_roi_change"])
        self.assertFalse(payload["stable_control_transition"])
        self.assertFalse(payload["effective"])
        self.assertFalse(payload["proof_ready"])
        self.assertFalse(payload["proof"]["changed"])
        self.assertFalse(payload["proof"]["effective"])

    def test_animation_delta_is_not_a_valid_verify_proof(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        self.mirror.texture_mode = "changing"
        key = self._act(
            attached, {"kind": "key", "node_id": "0.3", "key": "Tab"}
        )
        # The two frames differ by ambient animation, not by a verified
        # control/ROI change, so the proof must stay closed.
        self.assertNotEqual(key["before_sha256"], key["after_sha256"])
        self.assertFalse(key["effective"])
        self.assertFalse(key["proof_ready"])
        self.mirror.label = "Antworten überprüfen"
        inputs_before = self.mirror.input_count
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
                "proof_path": key["after_path"],
            },
        )
        self.assertEqual(payload["error"]["code"], "proof_not_effective")
        self.assertTrue(payload["proof_not_effective"])
        self.assertEqual(self.mirror.input_count, inputs_before)
        self.assertEqual(self.mirror.clicks, 0)

    def test_key_on_verify_control_requires_proof(self) -> None:
        attached = self.attach()
        self.mirror.label = "Antworten überprüfen"
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "key",
                    "node_id": "0.2",
                    "key": "Enter",
                },
            },
        )
        self.assertEqual(payload["error"]["code"], "proof_required")
        self.assertEqual(self.mirror.input_count, 0)

    def test_type_on_verify_control_requires_proof(self) -> None:
        attached = self.attach()
        self.mirror.label = "Antworten überprüfen"
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "type",
                    "node_id": "0.2",
                    "text": "yes",
                },
            },
        )
        self.assertEqual(payload["error"]["code"], "proof_required")
        self.assertEqual(self.mirror.input_count, 0)

    def test_key_on_verify_control_with_proof_posts(self) -> None:
        self.mirror.texture_mode = "after_click"
        attached = self.attach()
        drag = self._two_round_proof(attached)
        self.mirror.label = "Antworten überprüfen"
        inputs_before = self.mirror.input_count
        payload = self.ok(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "key",
                    "node_id": "0.2",
                    "key": "Enter",
                },
                "proof_path": drag["after_path"],
            },
        )
        self.assertTrue(payload["verify"]["gated"])
        self.assertEqual(payload["events"][-1]["kind"], "key")
        self.assertEqual(self.mirror.input_count, inputs_before + 1)

    def test_single_post_sample_never_claims_animation_as_proof(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        # Ambient animation, but only post1 is delivered: post2 must not be
        # duplicated as post1, otherwise the empty post ambient mask would
        # make the animation look like a stable ROI change.
        self.mirror.texture_mode = "changing"
        self.mirror.hide_post_input_textures_from = 2
        payload = self._act(
            attached,
            {"kind": "key", "node_id": "0.3", "key": "Tab"},
            proof_timeout_ms=800,
        )
        self.assertIsNotNone(payload["after_path"])
        self.assertEqual(len(payload["after_samples"]), 1)
        self.assertNotEqual(payload["before_sha256"], payload["after_sha256"])
        self.assertFalse(payload["stable_roi_change"])
        self.assertFalse(payload["effective"])
        self.assertFalse(payload["proof_ready"])
        self.assertFalse(payload["proof"]["samples_complete"])
        self.assertFalse(payload["proof"]["effective"])

        self.mirror.label = "Antworten überprüfen"
        inputs_before = self.mirror.input_count
        _, gate = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
                "proof_path": payload["after_path"],
            },
        )
        self.assertEqual(gate["error"]["code"], "proof_not_effective")
        self.assertEqual(self.mirror.input_count, inputs_before)

    def test_roi_only_step_is_not_a_verify_proof(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        # Identical post frames (a single stable step after the input), no
        # control/prompt transition: the ROI delta may still make the action
        # effective, but it must not open the verify gate.
        self.mirror.texture_mode = "after_input"
        key = self._act(
            attached, {"kind": "key", "node_id": "0.3", "key": "Tab"}
        )
        self.assertTrue(key["stable_roi_change"])
        self.assertFalse(key["stable_control_transition"])
        self.assertTrue(key["effective"])
        self.assertTrue(key["proof"]["samples_complete"])
        self.assertFalse(key["proof_ready"])
        self.assertFalse(key["proof"]["stable_control_transition"])
        self.mirror.label = "Antworten überprüfen"
        inputs_before = self.mirror.input_count
        _, gate = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
                "proof_path": key["after_path"],
            },
        )
        self.assertEqual(gate["error"]["code"], "proof_not_effective")
        self.assertEqual(self.mirror.input_count, inputs_before)
        self.assertEqual(self.mirror.clicks, 0)

    def test_control_transition_is_a_verify_proof(self) -> None:
        attached = self.attach()
        action = self._two_round_proof(attached)
        self.assertTrue(action["stable_control_transition"])
        self.assertTrue(action["proof_ready"])
        self.mirror.label = "Antworten überprüfen"
        clicks_before = self.mirror.clicks
        payload = self._act(
            attached,
            {"kind": "click", "node_id": "0.2"},
            proof_path=action["after_path"],
        )
        self.assertTrue(payload["verify"]["gated"])
        self.assertEqual(self.mirror.clicks, clicks_before + 1)

    def test_verify_click_point_overrides_foreign_node_id(self) -> None:
        attached = self.attach()
        self.mirror.label = "Antworten überprüfen"
        # node_id says textbox, but the posted frame point (53,154) is the
        # verify button.  The mirror maps the pointer, not node_id.
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "click",
                    "node_id": "0.3",
                    "frame_x": 53.0,
                    "frame_y": 154.0,
                },
            },
        )
        self.assertEqual(payload["error"]["code"], "proof_required")
        self.assertEqual(self.mirror.input_count, 0)

    def test_verify_click_point_on_canvas_is_not_gated(self) -> None:
        attached = self.attach()
        self.mirror.label = "Antworten überprüfen"
        # A verify node_id is irrelevant when the actual posted point is the
        # canvas; the mirror activates what the pointer touches.
        payload = self._act(
            attached,
            {
                "kind": "click",
                "node_id": "0.2",
                "frame_x": 68.0,
                "frame_y": 80.0,
            },
        )
        self.assertEqual(payload["action"]["node_id"], "0.2")
        self.assertEqual(self.mirror.input_count, 1)

    def test_verify_drag_start_on_button_requires_proof(self) -> None:
        attached = self.attach()
        self.mirror.label = "Antworten überprüfen"
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "drag",
                    "frame_x": 53.0,
                    "frame_y": 154.0,
                    "to_x": 250.0,
                    "to_y": 150.0,
                },
            },
        )
        self.assertEqual(payload["error"]["code"], "proof_required")
        self.assertEqual(self.mirror.input_count, 0)

    def test_verify_drag_end_on_button_requires_proof(self) -> None:
        attached = self.attach()
        self.mirror.label = "Antworten überprüfen"
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "drag",
                    "frame_x": 68.0,
                    "frame_y": 80.0,
                    "to_x": 53.0,
                    "to_y": 154.0,
                },
            },
        )
        self.assertEqual(payload["error"]["code"], "proof_required")
        self.assertEqual(self.mirror.input_count, 0)

    def test_committed_is_propagated_from_mirror(self) -> None:
        self._non_verify_button()
        self.mirror.commit_on_click = True
        attached = self.attach()
        payload = self._act(attached, {"kind": "click", "node_id": "0.2"})
        self.assertTrue(payload["committed"])
        self.assertTrue(payload["handle"]["committed"])

    def test_embedded_texture_is_not_echoed_in_act_result(self) -> None:
        self._non_verify_button()
        attached = self.attach()
        original = self.mirror.surface
        encoded = make_png(4, 3, lambda x, y: (1, 2, 3))
        data_url = "data:image/png;base64," + base64.b64encode(encoded).decode()

        def patched() -> dict:
            value = original()
            value["nodes"][0]["children"][1]["texture"] = {
                "data_url": data_url,
                "mime": "image/png",
                "source": "compositor",
                "w": 4,
                "h": 3,
                "clip_offset": {"x": 0, "y": 0},
                "clip_size": {"w": 4, "h": 3},
                "updated_at": 1.0,
            }
            return value

        self.mirror.surface = patched  # type: ignore[method-assign]
        self.addCleanup(setattr, self.mirror, "surface", original)
        payload = self._act(attached, {"kind": "click", "node_id": "0.2"})
        serialized = json.dumps(payload)
        self.assertNotIn("data:image/png", serialized)
        self.assertNotIn("base64", serialized)

    def test_unknown_ticket_and_unknown_node(self) -> None:
        _, unknown = self.error(
            "captcha_act",
            {
                "ticket": "0" * 16,
                "expected_surface_id": "a" * 16,
                "action": {"kind": "click"},
            },
        )
        self.assertEqual(unknown["error"]["code"], "ticket_unknown")
        attached = self.attach()
        _, node = self.error(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "9.9"},
            },
        )
        self.assertEqual(node["error"]["code"], "node_not_found")


# ---------------------------------------------------------------------------
# Grid cells
# ---------------------------------------------------------------------------


class GridTests(McpTestCase):
    def _drag_cell(
        self,
        attached: dict,
        *,
        from_cell: dict,
        to_cell: dict,
        rows: int = 4,
        cols: int = 5,
    ) -> tuple[dict, dict]:
        ticket = attached["handle"]["ticket_id"]
        target = attached["surface"]["surface_id"]
        payload = self.ok(
            "captcha_act",
            {
                "ticket": ticket,
                "expected_surface_id": target,
                "action": {
                    "kind": "drag_cell",
                    "node_id": "0.1",
                    "grid": {
                        "x": 0,
                        "y": 0,
                        "w": 120,
                        "h": 80,
                        "rows": rows,
                        "cols": cols,
                    },
                    "from_cell": from_cell,
                    "to_cell": to_cell,
                },
            },
        )
        return payload, attached

    def test_grid_math_is_zero_based_and_exact(self) -> None:
        canvas = {"x": 0.0, "y": 0.0, "w": 500.0, "h": 470.0}
        grid = CM._parse_grid(
            {
                "grid": {
                    "x": 0,
                    "y": 0,
                    "w": 500,
                    "h": 470,
                    "rows": 4,
                    "cols": 5,
                }
            },
            canvas,
            "canvas",
        )
        self.assertEqual(CM._grid_cell_center(grid, 0, 0), (50.0, 58.75))
        self.assertEqual(CM._grid_cell_center(grid, 2, 4), (450.0, 293.75))
        self.assertEqual(CM._grid_cell_center(grid, 3, 4), (450.0, 411.25))
        # 5 columns x 4 rows: (row 2, col 4) and (row 1, col 4) are valid.
        self.assertEqual(CM._cell_arg({"row": 2, "col": 4}, "to_cell", 4, 5),
                         {"row": 2, "col": 4})
        with self.assertRaises(CM.CaptchaError) as raised:
            CM._cell_arg({"row": 4, "col": 0}, "to_cell", 4, 5)
        self.assertEqual(raised.exception.code, "cell_out_of_range")
        with self.assertRaises(CM.CaptchaError) as raised:
            CM._cell_arg({"row": 0, "col": 5}, "to_cell", 4, 5)
        self.assertEqual(raised.exception.code, "cell_out_of_range")

    def test_drag_cell_uses_exact_cell_centers_and_proof(self) -> None:
        attached = self.attach()
        payload = self.ok(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "drag_cell",
                    "node_id": "0.1",
                    "grid": {
                        "x": 0,
                        "y": 0,
                        "w": 120,
                        "h": 80,
                        "rows": 4,
                        "cols": 5,
                    },
                    "from_cell": {"row": 2, "col": 4},
                    "to_cell": {"row": 1, "col": 4},
                },
            },
        )
        # Canvas frame box is (8,40,120,80): cell 24x20, so the centers are
        # x = 8 + (4 + 0.5) * 24 = 116 and y = 40 + (row + 0.5) * 20.
        down = [event for event in self.mirror.events if event["kind"] == "down"][-1]
        up = [event for event in self.mirror.events if event["kind"] == "up"][-1]
        self.assertEqual(
            (down["kind"], down["rel_x"], down["rel_y"]),
            ("down", 116.0, 90.0),
        )
        self.assertEqual(
            (up["kind"], up["rel_x"], up["rel_y"]),
            ("up", 116.0, 70.0),
        )
        self.assertEqual(payload["cell_center"],
                         {"x": 116.0, "y": 70.0, "row": 1, "col": 4})
        self.assertEqual(payload["target_cell"], {"row": 1, "col": 4})
        self.assertEqual(payload["source_cell"], {"row": 2, "col": 4})
        self.assertTrue(os.path.isfile(payload["after_path"]))
        proof = payload["proof"]
        self.assertEqual(proof["cell_center"], payload["cell_center"])
        self.assertEqual(proof["target_cell"], payload["target_cell"])
        self.assertEqual(payload["action"]["kind"], "drag_cell")
        self.assertEqual(self.mirror.drags[-1], [116.0, 116.0])

    def test_drag_cell_from_point_is_a_single_mixed_drag(self) -> None:
        attached = self.attach()
        downs_before = len(
            [event for event in self.mirror.events if event["kind"] == "down"]
        )
        drags_before = len(self.mirror.drags)
        payload = self.ok(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "drag_cell",
                    "node_id": "0.1",
                    "grid": {
                        "x": 0,
                        "y": 0,
                        "w": 120,
                        "h": 80,
                        "rows": 4,
                        "cols": 5,
                    },
                    # The move tile sits outside the declared grid but inside
                    # the canvas (canvas box is (8,40,120,80)).
                    "from_point": {"x": 9, "y": 41},
                    "to_cell": {"row": 3, "col": 2},
                },
            },
        )
        downs = [event for event in self.mirror.events if event["kind"] == "down"]
        ups = [event for event in self.mirror.events if event["kind"] == "up"]
        # Exactly one drag: one down at the source point, one up on the cell.
        self.assertEqual(len(downs), downs_before + 1)
        self.assertEqual(len(self.mirror.drags), drags_before + 1)
        self.assertEqual(
            (downs[-1]["rel_x"], downs[-1]["rel_y"]), (9.0, 41.0)
        )
        # Cell 24x20 from (8,40): target (row 3, col 2) is (68, 110).
        self.assertEqual(
            (ups[-1]["rel_x"], ups[-1]["rel_y"]), (68.0, 110.0)
        )
        self.assertEqual(self.mirror.drags[-1], [9.0, 68.0])
        self.assertEqual(payload["source_point"], {"x": 9.0, "y": 41.0})
        self.assertIsNone(payload["source_cell"])
        self.assertEqual(payload["from_center"], {"x": 9.0, "y": 41.0})
        self.assertEqual(payload["to_center"], {"x": 68.0, "y": 110.0})
        self.assertEqual(
            payload["cell_center"],
            {"x": 68.0, "y": 110.0, "row": 3, "col": 2},
        )
        self.assertEqual(payload["target_cell"], {"row": 3, "col": 2})
        self.assertEqual(payload["action"]["source_point"],
                         {"x": 9.0, "y": 41.0})
        proof = payload["proof"]
        self.assertEqual(proof["kind"], "drag_cell")
        self.assertEqual(proof["cell_center"], payload["cell_center"])
        self.assertEqual(proof["target_cell"], payload["target_cell"])
        self.assertEqual(proof["source_point"], {"x": 9.0, "y": 41.0})
        self.assertIsNone(proof["source_cell"])

    def test_drag_cell_from_point_clamps_to_canvas_but_not_frame(self) -> None:
        canvas_box = {"x": 8.0, "y": 40.0, "w": 120.0, "h": 80.0}
        # A border tile just outside the canvas is clamped onto the canvas.
        self.assertEqual(
            CM._drag_source_point(
                {"x": 2, "y": 30}, "from_point", canvas_box, 320.0, 220.0
            ),
            (8.0, 40.0),
        )
        self.assertEqual(
            CM._drag_source_point(
                {"x": 140, "y": 130}, "from_point", canvas_box, 320.0, 220.0
            ),
            (128.0, 120.0),
        )
        with self.assertRaises(CM.CaptchaError) as raised:
            CM._drag_source_point(
                {"x": 400, "y": 10}, "from_point", canvas_box, 320.0, 220.0
            )
        self.assertEqual(raised.exception.code, "outside_frame")

    def test_drag_cell_requires_exactly_one_source(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        target = attached["surface"]["surface_id"]
        base = {
            "kind": "drag_cell",
            "node_id": "0.1",
            "grid": {
                "x": 0,
                "y": 0,
                "w": 120,
                "h": 80,
                "rows": 4,
                "cols": 5,
            },
            "to_cell": {"row": 1, "col": 1},
        }
        inputs_before = self.mirror.input_count
        for action in (
            {
                **base,
                "from_cell": {"row": 0, "col": 0},
                "from_point": {"x": 9, "y": 41},
            },
            base,
        ):
            _, payload = self.error(
                "captcha_act",
                {
                    "ticket": ticket,
                    "expected_surface_id": target,
                    "action": action,
                },
            )
            self.assertEqual(payload["error"]["code"], "bad_argument")
        self.assertEqual(self.mirror.input_count, inputs_before)
        # A point outside the committed frame fails before any POST.
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": ticket,
                "expected_surface_id": target,
                "action": {**base, "from_point": {"x": 400, "y": 10}},
            },
        )
        self.assertEqual(payload["error"]["code"], "outside_frame")
        self.assertEqual(self.mirror.input_count, inputs_before)

    def test_drag_cell_rejects_out_of_range_and_off_canvas(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        target = attached["surface"]["surface_id"]
        base = {
            "kind": "drag_cell",
            "node_id": "0.1",
            "grid": {
                "x": 0,
                "y": 0,
                "w": 120,
                "h": 80,
                "rows": 4,
                "cols": 5,
            },
        }
        for from_cell, to_cell in (
            ({"row": 4, "col": 0}, {"row": 0, "col": 0}),
            ({"row": 0, "col": 0}, {"row": 0, "col": 5}),
            ({"row": -1, "col": 0}, {"row": 0, "col": 0}),
        ):
            _, payload = self.error(
                "captcha_act",
                {
                    "ticket": ticket,
                    "expected_surface_id": target,
                    "action": {
                        **base,
                        "from_cell": from_cell,
                        "to_cell": to_cell,
                    },
                },
            )
            self.assertEqual(payload["error"]["code"], "cell_out_of_range")
            self.assertEqual(self.mirror.input_count, 0)
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": ticket,
                "expected_surface_id": target,
                "action": {
                    **base,
                    "grid": {**base["grid"], "w": 240},
                    "from_cell": {"row": 0, "col": 0},
                    "to_cell": {"row": 1, "col": 1},
                },
            },
        )
        self.assertEqual(payload["error"]["code"], "grid_outside_canvas")
        self.assertEqual(self.mirror.input_count, 0)

    def test_captcha_grid_is_read_only_and_labels_cells(self) -> None:
        attached = self.attach()
        inputs_before = self.mirror.input_count
        payload = self.ok(
            "captcha_grid",
            {
                "ticket": attached["handle"]["ticket_id"],
                "rows": 4,
                "cols": 5,
            },
        )
        self.assertEqual(payload["canvas"],
                         {"x": 8.0, "y": 40.0, "w": 120.0, "h": 80.0})
        self.assertEqual(payload["grid"]["rows"], 4)
        self.assertEqual(payload["grid"]["cols"], 5)
        self.assertEqual(payload["cell_count"], 20)
        self.assertEqual(payload["cells"][0]["number"], 0)
        self.assertEqual(payload["cells"][0]["center"], {"x": 20.0, "y": 50.0})
        self.assertEqual(payload["cells"][-1]["number"], 19)
        self.assertEqual(payload["cells"][-1]["center"],
                         {"x": 116.0, "y": 110.0})
        self.assertTrue(payload["read_only"])
        self.assertIsNone(payload["action"])
        self.assertEqual(self.mirror.input_count, inputs_before)
        self.assertTrue(os.path.isfile(payload["overlay_path"]))
        self.assertIn(payload["overlay_kind"], {"png", "svg"})
        state = self.ok(
            "captcha_state", {"ticket": attached["handle"]["ticket_id"]}
        )
        self.assertEqual(state["rounds_completed"], 0)
        self.assertEqual(state["phase"], "round1")
        self.assertFalse(state["can_verify"])


# ---------------------------------------------------------------------------
# Two rounds
# ---------------------------------------------------------------------------


class RoundTests(McpTestCase):
    def _rounds(self) -> dict:
        self.mirror.enable_rounds(
            pages=2,
            prompt="Please select all bicycles",
            next_label="Nächste Herausforderung",
            verify_label="Antworten überprüfen",
        )
        return self.attach()

    def _drag_round(self, attached: dict) -> dict:
        return self.ok(
            "captcha_act",
            {
                "ticket": attached["handle"]["ticket_id"],
                "expected_surface_id": attached["surface"]["surface_id"],
                "action": {
                    "kind": "drag_cell",
                    "node_id": "0.1",
                    "grid": {
                        "x": 0,
                        "y": 0,
                        "w": 120,
                        "h": 80,
                        "rows": 4,
                        "cols": 5,
                    },
                    "from_cell": {"row": 2, "col": 4},
                    "to_cell": {"row": 1, "col": 4},
                },
            },
        )

    def _refresh_attached(self, attached: dict) -> dict:
        state = self.ok(
            "captcha_state", {"ticket": attached["handle"]["ticket_id"]}
        )
        return {
            **attached,
            "surface": {"surface_id": state["surface_id"]},
        }

    def test_page_one_of_two_and_no_auto_next(self) -> None:
        attached = self._rounds()
        self.assertIn("page 1 of 2", attached["prompt"])
        labels = [item["label"] for item in attached["controls"]]
        self.assertIn("Nächste Herausforderung", labels)
        state = self.ok(
            "captcha_state", {"ticket": attached["handle"]["ticket_id"]}
        )
        self.assertEqual(state["rounds_completed"], 0)
        self.assertEqual(state["round_proofs"], [])
        self.assertEqual(state["phase"], "round1")
        self.assertFalse(state["can_verify"])
        # Acting never advances the round by itself.
        self._drag_round(attached)
        state = self.ok(
            "captcha_state", {"ticket": attached["handle"]["ticket_id"]}
        )
        self.assertEqual(state["rounds_completed"], 0)
        self.assertEqual(state["phase"], "round1")

    def test_round_next_requires_a_proven_round(self) -> None:
        attached = self._rounds()
        inputs_before = self.mirror.input_count
        _, payload = self.error(
            "captcha_round",
            {
                "ticket": attached["handle"]["ticket_id"],
                "action": "next",
            },
        )
        self.assertEqual(payload["error"]["code"], "round_proof_required")
        self.assertEqual(payload["rounds_completed"], 0)
        self.assertEqual(self.mirror.input_count, inputs_before)

    def test_ineffective_drag_cell_is_not_a_round_proof(self) -> None:
        attached = self._rounds()
        # The drag is posted and carries its cell metadata, but it does not
        # change the board.  A cell center names the target; it is not
        # evidence that the tile moved.
        self.mirror.drag_effect = False
        drag = self._drag_round(attached)
        self.assertTrue(drag["applied"])
        self.assertIsNotNone(drag["cell_center"])
        self.assertFalse(drag["effective"])
        self.assertFalse(drag["proof_ready"])
        inputs_before = self.mirror.input_count
        _, payload = self.error(
            "captcha_round",
            {
                "ticket": attached["handle"]["ticket_id"],
                "action": "next",
            },
        )
        self.assertEqual(payload["error"]["code"], "round_proof_required")
        self.assertEqual(payload["rounds_completed"], 0)
        self.assertEqual(self.mirror.input_count, inputs_before)

    def test_effective_drag_cell_is_a_round_proof(self) -> None:
        attached = self._rounds()
        drag = self._drag_round(attached)
        self.assertTrue(drag["effective"])
        self.assertTrue(drag["stable_roi_change"])
        # A pixel-only drag proves an image round, but not a verify/submit
        # click: that gate also needs a stable control/prompt transition.
        self.assertFalse(drag["proof_ready"])
        confirmed = self.ok(
            "captcha_round",
            {
                "ticket": attached["handle"]["ticket_id"],
                "action": "next",
            },
        )
        self.assertEqual(confirmed["rounds_completed"], 1)
        self.assertTrue(confirmed["advanced"])

    def test_act_blocks_verify_control_before_two_rounds(self) -> None:
        attached = self._rounds()
        ticket = attached["handle"]["ticket_id"]
        self._drag_round(attached)
        self.ok("captcha_round", {"ticket": ticket, "action": "next"})
        attached2 = self._refresh_attached(attached)
        # Make a normal prompt transition on page 2 so the one-round proof
        # gate itself passes; only the round gate may reject the verify click.
        action = self.ok(
            "captcha_act",
            {
                "ticket": ticket,
                "expected_surface_id": attached2["surface"]["surface_id"],
                "action": {
                    "kind": "type",
                    "node_id": "0.3",
                    "text": "not-a-challenge-answer",
                },
            },
        )
        self.assertTrue(action["proof_ready"])
        inputs_before = self.mirror.input_count
        _, payload = self.error(
            "captcha_act",
            {
                "ticket": ticket,
                "expected_surface_id": attached2["surface"]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
                "proof_path": action["after_path"],
            },
        )
        self.assertEqual(payload["error"]["code"], "two_rounds_required")
        self.assertTrue(payload["two_rounds_required"])
        self.assertTrue(
            payload["error"]["details"]["blocked_before_post"]
        )
        self.assertEqual(payload["rounds_completed"], 1)
        self.assertEqual(self.mirror.input_count, inputs_before)

    def test_two_rounds_gate_and_verify_post(self) -> None:
        attached = self._rounds()
        ticket = attached["handle"]["ticket_id"]
        # Round 1 proof, no round 2: verify must fail closed without a POST.
        first = self._drag_round(attached)
        self.assertEqual(first["cell_center"]["row"], 1)
        inputs_before = self.mirror.input_count
        _, blocked = self.error("captcha_verify", {"ticket": ticket})
        self.assertEqual(blocked["error"]["code"], "two_rounds_required")
        self.assertFalse(blocked["posted"])
        self.assertEqual(self.mirror.input_count, inputs_before)
        # An explicit next confirms round 1 and presses the visible control.
        confirmed = self.ok(
            "captcha_round", {"ticket": ticket, "action": "next"}
        )
        self.assertEqual(confirmed["rounds_completed"], 1)
        self.assertEqual(confirmed["phase"], "round2")
        self.assertTrue(confirmed["advanced"])
        self.assertEqual(len(confirmed["round_proofs"]), 1)
        self.assertEqual(
            confirmed["round_proofs"][0]["cell_center"]["row"], 1
        )
        # The proof cannot be reused for round 2.
        _, consumed = self.error(
            "captcha_round", {"ticket": ticket, "action": "next"}
        )
        self.assertEqual(consumed["error"]["code"], "round_proof_consumed")
        # Page 2 has a verify control; one round is still not enough.
        attached2 = self._refresh_attached(attached)
        self.assertNotEqual(attached2["surface"]["surface_id"],
                            attached["surface"]["surface_id"])
        state = self.ok("captcha_state", {"ticket": ticket})
        self.assertEqual(state["rounds_completed"], 1)
        self.assertEqual(state["phase"], "round2")
        self.assertFalse(state["can_verify"])
        inputs_before = self.mirror.input_count
        _, blocked = self.error("captcha_verify", {"ticket": ticket})
        self.assertEqual(blocked["error"]["code"], "two_rounds_required")
        self.assertEqual(self.mirror.input_count, inputs_before)
        # Round 2 proof, then an explicit confirmation.
        second = self._drag_round(attached2)
        self.assertTrue(second["cell_center"])
        confirmed = self.ok(
            "captcha_round", {"ticket": ticket, "action": "next"}
        )
        self.assertEqual(confirmed["rounds_completed"], 2)
        self.assertEqual(confirmed["phase"], "verify")
        self.assertFalse(confirmed["advanced"])
        self.assertEqual(len(confirmed["round_proofs"]), 2)
        state = self.ok("captcha_state", {"ticket": ticket})
        self.assertEqual(state["rounds_completed"], 2)
        self.assertTrue(state["can_verify"])
        self.assertEqual(len(state["round_proofs"]), 2)
        # Verify posts exactly once; a 200 without a token is only pending.
        clicks_before = self.mirror.clicks
        payload = self.ok(
            "captcha_verify",
            {
                "ticket": ticket,
                "proof_paths": [
                    record["after_path"]
                    for record in state["round_proofs"]
                ],
            },
        )
        self.assertTrue(payload["posted"])
        self.assertTrue(payload["verify"]["gated"])
        self.assertEqual(self.mirror.clicks, clicks_before + 1)
        self.assertEqual(payload["phase"], "verify_pending")
        self.assertFalse(payload["solved"])
        self.assertFalse(payload["token_ready"])
        self.assertFalse(payload["can_verify"])
        self.assertTrue(os.path.isfile(payload["after_path"]))
        state = self.ok("captcha_state", {"ticket": ticket})
        self.assertEqual(state["phase"], "verify_pending")
        self.assertFalse(state["can_verify"])
        inputs_before = self.mirror.input_count
        _, again = self.error("captcha_verify", {"ticket": ticket})
        self.assertEqual(again["error"]["code"], "verify_already_sent")
        self.assertEqual(self.mirror.input_count, inputs_before)

    def test_verify_solved_only_on_explicit_mirror_signal(self) -> None:
        self.mirror.commit_on_verify = True
        attached = self._rounds()
        ticket = attached["handle"]["ticket_id"]
        self._drag_round(attached)
        self.ok("captcha_round", {"ticket": ticket, "action": "next"})
        attached2 = self._refresh_attached(attached)
        self._drag_round(attached2)
        self.ok("captcha_round", {"ticket": ticket, "action": "next"})
        payload = self.ok("captcha_verify", {"ticket": ticket})
        self.assertTrue(payload["posted"])
        self.assertTrue(payload["token_ready"])
        self.assertEqual(payload["phase"], "solved")
        self.assertTrue(payload["solved"])
        state = self.ok("captcha_state", {"ticket": ticket})
        self.assertEqual(state["phase"], "solved")
        self.assertTrue(state["solved"])
        self.assertFalse(state["can_verify"])


# ---------------------------------------------------------------------------
# Diff
# ---------------------------------------------------------------------------


class DiffTests(McpTestCase):
    def _write(self, name: str, data: bytes) -> str:
        directory = tempfile.mkdtemp(prefix="captcha-diff-")
        self.addCleanup(lambda: __import__("shutil").rmtree(directory, ignore_errors=True))
        path = os.path.join(directory, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_identical_frames(self) -> None:
        data = make_png(20, 10, lambda x, y: (x * 10 % 256, y * 20 % 256, 40))
        left = self._write("a.png", data)
        right = self._write("b.png", data)
        payload = self.ok("captcha_diff", {"frame_a": left, "frame_b": right})
        self.assertEqual(payload["roi_delta_pct"], 0.0)
        self.assertIsNone(payload["changed_bbox"])
        self.assertEqual(payload["dhash_a"], payload["dhash_b"])
        self.assertEqual(payload["dhash_distance"], 0)
        self.assertRegex(payload["dhash_a"], r"^[0-9a-f]{16}$")

    def test_half_frame_change_and_bbox(self) -> None:
        left = self._write(
            "left.png",
            make_png(
                20,
                10,
                lambda x, y: (200, 30, 30) if x < 10 else (30, 30, 200),
            ),
        )
        right = self._write(
            "right.png",
            make_png(
                20,
                10,
                lambda x, y: (30, 200, 30) if x < 10 else (30, 30, 200),
            ),
        )
        payload = self.ok("captcha_diff", {"frame_a": left, "frame_b": right})
        self.assertAlmostEqual(payload["roi_delta_pct"], 50.0, places=1)
        self.assertEqual(
            payload["changed_bbox"], {"x": 0, "y": 0, "w": 10, "h": 10}
        )

    def test_roi_limits_the_diff(self) -> None:
        left = self._write(
            "left.png",
            make_png(20, 10, lambda x, y: (200, 30, 30)),
        )
        right = self._write(
            "right.png",
            make_png(
                20, 10, lambda x, y: (30, 200, 30) if x < 10 else (200, 30, 30)
            ),
        )
        payload = self.ok(
            "captcha_diff",
            {
                "frame_a": left,
                "frame_b": right,
                "roi": {"x": 10, "y": 0, "w": 10, "h": 10},
            },
        )
        self.assertEqual(payload["roi_delta_pct"], 0.0)
        self.assertIsNone(payload["changed_bbox"])

    def test_size_mismatch_and_missing_file(self) -> None:
        left = self._write("left.png", make_png(10, 10, lambda x, y: (1, 2, 3)))
        right = self._write("right.png", make_png(11, 10, lambda x, y: (1, 2, 3)))
        _, payload = self.error(
            "captcha_diff", {"frame_a": left, "frame_b": right}
        )
        self.assertEqual(payload["error"]["code"], "size_mismatch")
        _, missing = self.error(
            "captcha_diff", {"frame_a": left, "frame_b": "/nonexistent/frame.png"}
        )
        self.assertEqual(missing["error"]["code"], "frame_missing")


# ---------------------------------------------------------------------------
# Wait
# ---------------------------------------------------------------------------


class WaitTests(McpTestCase):
    def test_wait_for_revision_advance(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.mirror.texture_mode = "static"
        self.later(0.25, self.mirror.rotate_prompt, "Please pick a bus")
        payload = self.ok(
            "captcha_wait",
            {
                "ticket": ticket,
                "until": "rev_advance",
                "timeout_ms": 4000,
                "quiet_ms": 100,
            },
        )
        self.assertTrue(payload["matched"])
        self.assertFalse(payload["timed_out"])
        self.assertGreater(payload["handle"]["surface_rev"], 0)
        self.assertFalse(payload["surface_changed"])

    def test_wait_reports_surface_change(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        old_surface = attached["surface"]["surface_id"]
        self.later(0.2, self.mirror.rotate_structure)
        payload = self.ok(
            "captcha_wait",
            {
                "ticket": ticket,
                "until": "rev_advance",
                "timeout_ms": 4000,
            },
        )
        self.assertTrue(payload["matched"])
        self.assertTrue(payload["surface_changed"])
        self.assertNotEqual(payload["surface_id"], old_surface)
        self.assertEqual(payload["baseline"]["surface_id"], old_surface)

    def test_wait_for_prompt_change(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.later(0.2, self.mirror.rotate_prompt, "Pick a train")
        payload = self.ok(
            "captcha_wait",
            {
                "ticket": ticket,
                "until": "prompt_change",
                "timeout_ms": 4000,
            },
        )
        self.assertTrue(payload["matched"])
        self.assertEqual(payload["prompt"], "Pick a train")
        self.assertTrue(payload["transitions"])

    def test_wait_for_controls_change(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.later(0.2, self.mirror.rotate_prompt, "Pick a boat")
        payload = self.ok(
            "captcha_wait",
            {
                "ticket": ticket,
                "until": "controls_change",
                "timeout_ms": 4000,
            },
        )
        self.assertTrue(payload["matched"])

    def test_wait_resolved_requires_an_explicit_signal(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        payload = self.ok(
            "captcha_wait",
            {"ticket": ticket, "until": "resolved", "timeout_ms": 400},
        )
        self.assertFalse(payload["matched"])
        self.assertTrue(payload["timed_out"])
        self.assertFalse(payload["committed"])

        self.mirror.label = "Continue"
        self.mirror.commit_on_click = True
        act = self.ok(
            "captcha_act",
            {
                "ticket": ticket,
                "expected_surface_id": self.ok("captcha_state", {"ticket": ticket})[
                    "surface"
                ]["surface_id"],
                "action": {"kind": "click", "node_id": "0.2"},
            },
        )
        self.assertTrue(act["committed"])
        payload = self.ok(
            "captcha_wait",
            {"ticket": ticket, "until": "resolved", "timeout_ms": 1000},
        )
        self.assertTrue(payload["matched"])
        self.assertTrue(payload["committed"])


# ---------------------------------------------------------------------------
# Release / TTL
# ---------------------------------------------------------------------------


class ReleaseTests(McpTestCase):
    def test_release_removes_scratch_and_ends_ticket(self) -> None:
        attached = self.attach()
        ticket = attached["handle"]["ticket_id"]
        self.ok("captcha_capture", {"ticket": ticket})
        scratch = attached["scratch_dir"]
        self.assertTrue(os.path.isdir(scratch))
        payload = self.ok("captcha_release", {"ticket": ticket, "purge": True})
        self.assertTrue(payload["released"])
        self.assertFalse(payload["browser_closed"])
        self.assertFalse(os.path.exists(scratch))
        self.assertGreaterEqual(payload["frames_removed"], 1)
        _, state = self.error("captcha_state", {"ticket": ticket})
        self.assertEqual(state["error"]["code"], "ticket_unknown")

    def test_release_retains_proof_until_ttl_by_default(self) -> None:
        attached = self.attach(ttl_ms=60_000)
        ticket = attached["handle"]["ticket_id"]
        captured = self.ok("captcha_capture", {"ticket": ticket})
        scratch = attached["scratch_dir"]
        frame = captured["frames"][0]["path"]
        payload = self.ok("captcha_release", {"ticket": ticket})
        self.assertTrue(payload["released"])
        self.assertFalse(payload["scratch_removed"])
        self.assertEqual(payload["frames_removed"], 0)
        self.assertGreaterEqual(payload["frames_retained"], 1)
        self.assertGreater(payload["retained_until_ms"], 0)
        self.assertTrue(os.path.isfile(frame))
        self.assertTrue(os.path.isdir(scratch))
        # The ticket itself is gone; only the evidence is retained.
        _, state = self.error("captcha_state", {"ticket": ticket})
        self.assertEqual(state["error"]["code"], "ticket_unknown")

    def test_ttl_expiry_wipes_frames(self) -> None:
        attached = self.attach(ttl_ms=1000)
        ticket = attached["handle"]["ticket_id"]
        self.ok("captcha_capture", {"ticket": ticket})
        scratch = attached["scratch_dir"]
        # The background TTL reaper wipes the directory without a tool call.
        deadline = time.monotonic() + 3.0
        while os.path.exists(scratch) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(os.path.exists(scratch))
        _, payload = self.error("captcha_state", {"ticket": ticket})
        self.assertEqual(payload["error"]["code"], "ticket_expired")
        self.assertFalse(os.path.exists(scratch))

    def test_unknown_release(self) -> None:
        _, payload = self.error("captcha_release", {"ticket": "f" * 16})
        self.assertEqual(payload["error"]["code"], "ticket_unknown")


# ---------------------------------------------------------------------------
# Safety and unit-level invariants
# ---------------------------------------------------------------------------


class SafetyTests(McpTestCase):
    def test_source_has_no_vendor_script_or_solver(self) -> None:
        source = (CONNECT / "captcha_mcp.py").read_text(encoding="utf-8")
        lowered = source.lower()
        for forbidden in (
            "hcaptcha",
            "recaptcha",
            "turnstile",
            "sitekey",
            "playwright",
            "element.click",
            "dispatchevent",
            "solve_captcha",
        ):
            self.assertNotIn(forbidden, lowered)
        self.assertNotIn("browser.close", lowered)
        self.assertNotIn("cookiejar", lowered)
        self.assertNotIn("set-cookie", lowered)

    def test_attach_policy_declares_no_auto_solve(self) -> None:
        payload = self.attach()
        self.assertFalse(payload["policy"]["challenge_js"])
        self.assertFalse(payload["policy"]["cookies"])
        self.assertFalse(payload["policy"]["auto_solve"])
        self.assertTrue(payload["policy"]["loopback_only"])

    def test_parse_mirror_url_edge_cases(self) -> None:
        self.assertEqual(
            CM.parse_mirror_url(f"http://127.0.0.1:8080/{TOKEN}/"),
            ("127.0.0.1", 8080, TOKEN),
        )
        self.assertEqual(
            CM.parse_mirror_url(f"http://127.0.0.1:1/{TOKEN}"),
            ("127.0.0.1", 1, TOKEN),
        )
        for bad in (
            f"http://127.0.0.1:8080/{TOKEN.upper()}/",
            f"http://127.0.0.1:0/{TOKEN}/",
            f"http://127.0.0.1:8080/{TOKEN}/../x",
            "http://127.0.0.1:8080/abc/",
            "https://127.0.0.1:8080/" + TOKEN + "/",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(CM.CaptchaError):
                    CM.parse_mirror_url(bad)

    def test_ambient_mask_removes_animation(self) -> None:
        if CM.np is None:
            self.skipTest("numpy unavailable")
        import numpy as np

        pre1 = np.zeros((20, 20, 3), dtype=np.uint8)
        pre2 = np.full((20, 20, 3), 40, dtype=np.uint8)
        post1 = np.full((20, 20, 3), 80, dtype=np.uint8)
        post2 = np.full((20, 20, 3), 120, dtype=np.uint8)
        diff = CM._ambient_change(pre1, pre2, post1, post2, threshold=8)
        self.assertEqual(diff["roi_delta_pct"], 0.0)
        self.assertFalse(diff["changed_bbox"])

    def test_persistent_region_survives_ambient_mask(self) -> None:
        if CM.np is None:
            self.skipTest("numpy unavailable")
        import numpy as np

        base = np.zeros((20, 20, 3), dtype=np.uint8)
        pre2 = base.copy()
        post1 = base.copy()
        post2 = base.copy()
        post1[2:8, 3:9] = 255
        post2[2:8, 3:9] = 255
        diff = CM._ambient_change(base, pre2, post1, post2, threshold=8)
        self.assertGreater(diff["roi_delta_pct"], 5.0)
        self.assertEqual(
            diff["changed_bbox"], {"x": 3, "y": 2, "w": 6, "h": 6}
        )

    def test_pure_python_png_fallback(self) -> None:
        if CM.np is None:
            self.skipTest("numpy unavailable")
        from unittest import mock

        data = make_png(10, 8, lambda x, y: (x * 20, y * 30, 40))
        with mock.patch.object(CM.shutil, "which", return_value=None):
            pixels = CM.decode_png(data)
        self.assertEqual(pixels.shape, (8, 10, 3))
        self.assertEqual(tuple(int(value) for value in pixels[0, 0]), (0, 0, 40))

    def test_frame_point_uses_frame_root_origin(self) -> None:
        surface = self.mirror.surface()
        x, y = CM._frame_point(surface, node_id="0.1")
        # Page point is 100+8+60, 50+40+40; frame-relative removes 100/50.
        self.assertAlmostEqual(x, 68.0)
        self.assertAlmostEqual(y, 80.0)
        frame_x, frame_y = CM._frame_point(
            surface, frame_x=10.5, frame_y=20.5
        )
        self.assertEqual((frame_x, frame_y), (10.5, 20.5))
        with self.assertRaises(CM.CaptchaError):
            CM._frame_point(surface, frame_x=9999, frame_y=9999)

    def test_action_rate_limit(self) -> None:
        ticket = CM.Ticket(
            ticket_id="a" * 16,
            host="127.0.0.1",
            port=1,
            token="b" * 16,
            scratch_dir="/tmp",
        )
        for _ in range(CM.MAX_ACTIONS_PER_SECOND):
            ticket.note_action_rate()
        with self.assertRaises(CM.CaptchaError) as caught:
            ticket.note_action_rate()
        self.assertEqual(caught.exception.code, "rate_limited")
        self.assertGreater(
            caught.exception.details["retry_after_ms"], 0
        )

    def test_contact_sheet_html_fallback(self) -> None:
        from unittest import mock

        attached = self.attach()
        store_ticket = CM.Ticket(
            ticket_id="a" * 16,
            host="127.0.0.1",
            port=1,
            token="b" * 16,
            scratch_dir=attached["scratch_dir"],
        )
        frame = os.path.join(attached["scratch_dir"], "frame-000-x.png")
        with open(frame, "wb") as handle:
            handle.write(b"not decoded by the HTML fallback")
        with mock.patch.object(CM.shutil, "which", return_value=None):
            info = CM._build_sheet(
                store_ticket,
                [{"path": frame, "index": 0, "t_ms": 1.0}],
            )
        self.assertEqual(info["kind"], "html")
        self.assertTrue(os.path.isfile(info["path"]))
        self.assertIn("frame-000-x.png", Path(info["path"]).read_text())


if __name__ == "__main__":
    unittest.main()
