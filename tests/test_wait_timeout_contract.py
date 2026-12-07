"""The wait timeout contract: canonical `timeout` in milliseconds.

`timeout: 45` means 45 ms, `timeout: 45000` means 45 s, and the unknown
`timeout_ms` field is rejected instead of silently falling back to 15 s.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / "opt" / "connect" / "camoufox-session.py"
MCP = ROOT / "opt" / "connect" / "camoufox-mcp.py"


def load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


MOD: Any = load_module("camoufox_session_wait_contract", SESSION)
MCP_MOD: Any = load_module("camoufox_mcp_wait_contract", MCP)


class FakeWaitPage:
    def __init__(self, *, raises: bool = False) -> None:
        self.url = "https://example.test/app"
        self.raises = raises
        self.timeouts: list[int] = []
        self.closed = False

    def title(self) -> str:
        return "App"

    def on(self, _event: str, _handler: object) -> None:
        pass

    def remove_listener(self, _event: str, _handler: object) -> None:
        pass

    def wait_for_selector(self, _selector: str, **_kwargs: Any) -> None:
        self.timeouts.append(int(_kwargs.get("timeout") or 0))
        if self.raises:
            raise TimeoutError("Timeout 45ms exceeded")


class FakeContext:
    def __init__(self, page: FakeWaitPage) -> None:
        self.pages = [page]

    def on(self, _event: str, _handler: object) -> None:
        pass


def make_session(page: FakeWaitPage) -> Any:
    session = MOD.Session()
    context = FakeContext(page)
    session.context = context
    session.contexts["default"] = MOD.ContextState("default", "default", context)
    session.current_context_id = "default"
    session.pages = {1: page}
    session.active_id = 1
    session.next_page_id = 2
    return session


class TimeoutParsingTests(unittest.TestCase):
    def test_timeout_is_milliseconds(self) -> None:
        self.assertEqual(MOD._timeout_ms({"timeout": 45}), 45.0)
        self.assertEqual(MOD._timeout_ms({"timeout": 45000}), 45000.0)

    def test_timeout_ms_is_rejected_with_a_clear_message(self) -> None:
        with self.assertRaises(ValueError) as caught:
            MOD._timeout_ms({"timeout_ms": 45000})
        self.assertIn("timeout_ms", str(caught.exception))
        self.assertIn("timeout in milliseconds", str(caught.exception))

    def test_timeout_range_still_enforced(self) -> None:
        for raw in (0, -1, 300_001):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    MOD._timeout_ms({"timeout": raw})


class WaitCommandTests(unittest.TestCase):
    def test_timeout_45_means_45_milliseconds(self) -> None:
        page = FakeWaitPage(raises=True)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "selector", "selector": "#missing",
             "timeout": 45},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertIn("0.045s", str(reply.get("error")), reply)
        self.assertLessEqual(reply.get("elapsed_ms"), 1000, reply)
        self.assertTrue(page.timeouts)

    def test_timeout_45000_is_not_truncated_to_milliseconds(self) -> None:
        page = FakeWaitPage(raises=False)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "selector", "selector": "#ready",
             "timeout": 45000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertTrue(page.timeouts)
        # _wait_chunked slices into at most 10 s, so this also proves the
        # value was not read as 45000 ms -> 45 ms.
        self.assertGreaterEqual(page.timeouts[0], 50)

    def test_wait_rejects_timeout_ms(self) -> None:
        page = FakeWaitPage()
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "selector", "selector": "#x",
             "timeout_ms": 45000},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertIn("timeout_ms", str(reply.get("error")), reply)
        self.assertEqual(page.timeouts, [])

    def test_mcp_schema_documents_milliseconds_and_has_no_alias(self) -> None:
        schema = MCP_MOD.TOOLS["wait_for"]["schema"]
        self.assertIn("timeout", schema["properties"])
        self.assertNotIn("timeout_ms", schema["properties"])
        description = schema["properties"]["timeout"]["description"].lower()
        self.assertIn("milliseconds", description)
        tool_description = MCP_MOD.TOOLS["wait_for"]["description"].lower()
        self.assertIn("timeout_ms", tool_description)

    def test_mcp_wait_for_rejects_timeout_ms_before_the_daemon(self) -> None:
        with self.assertRaises(ValueError) as caught:
            MCP_MOD.wait_for(
                {"for": "selector", "selector": "#x", "timeout_ms": 45}
            )
        self.assertIn("timeout in milliseconds", str(caught.exception))

    def test_mcp_navigation_rejects_timeout_ms(self) -> None:
        for function in (MCP_MOD._nav_phase_args,):
            with self.assertRaises(ValueError) as caught:
                function(
                    {"url": "https://example.test/", "timeout_ms": 45}, {}
                )
            self.assertIn("timeout in milliseconds", str(caught.exception))

    def test_mcp_navigation_accepts_positive_float_timeout(self) -> None:
        msg: dict = {}
        MCP_MOD._nav_phase_args({"url": "https://example.test/", "timeout": 12000.5}, msg)
        self.assertEqual(msg["timeout"], 12000.5)
        self.assertAlmostEqual(MCP_MOD._nav_call_timeout(msg), 52.0005)
        for bad in (-1, -0.5, "12000", True):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    MCP_MOD._nav_phase_args(
                        {"url": "https://example.test/", "timeout": bad}, {}
                    )

    def test_mcp_new_page_returns_a_structured_phase_snapshot(self) -> None:
        original = MCP_MOD.daemon
        reply = {
            "ok": True,
            "id": 3,
            "url": "https://example.test/login",
            "title": "Sign in",
            "phase": "login_wall",
            "first_status": 403,
            "status": 200,
            "waited_ms": 3400,
            "transitions": [
                {"phase": "managed_challenge", "final_status": 403},
                {"phase": "login_wall", "final_status": 200},
            ],
        }
        MCP_MOD.daemon = lambda _msg, timeout=90.0: reply
        try:
            result = MCP_MOD.new_page({"url": "https://example.test/login"})
        finally:
            MCP_MOD.daemon = original
        structured = result.get("structuredContent") or {}
        self.assertEqual(structured.get("phase"), "login_wall", result)
        self.assertEqual(structured.get("first_status"), 403, result)
        self.assertEqual(structured.get("status"), 200, result)
        self.assertIn("phase login_wall", result["content"][0]["text"])

    def test_mcp_new_page_forwards_the_phase_reason_and_deadline(self) -> None:
        original = MCP_MOD.daemon
        reply = {
            "ok": True,
            "id": 4,
            "url": "https://example.test/app",
            "title": "Loading",
            "phase": "unknown",
            "reason": "loading:loading",
            "committed": False,
            "quiet_ms": 0,
            "generation": 1,
            "first_status": 200,
            "status": 200,
            "waited_ms": 8000,
            "deadline_exceeded": True,
            "transitions": [
                {"phase": "unknown", "final_status": 200, "reason": "loading:loading"},
            ],
        }
        MCP_MOD.daemon = lambda _msg, timeout=90.0: reply
        try:
            result = MCP_MOD.new_page(
                {"url": "https://example.test/app", "until": "ready"}
            )
        finally:
            MCP_MOD.daemon = original
        structured = result.get("structuredContent") or {}
        self.assertEqual(structured.get("phase"), "unknown", result)
        self.assertFalse(structured.get("committed"), result)
        self.assertEqual(structured.get("quiet_ms"), 0, result)
        self.assertEqual(structured.get("generation"), 1, result)
        self.assertEqual(structured.get("reason"), "loading:loading", result)
        self.assertTrue(structured.get("deadline_exceeded"), result)
        self.assertEqual(len(structured.get("transitions") or []), 1, result)
        self.assertIn("provisional", result["content"][0]["text"])

    def test_mcp_wait_for_phase_forwards_and_reports_commitment(self) -> None:
        original = MCP_MOD.daemon
        seen: dict = {}

        def fake_daemon(message: dict, timeout: float = 90.0) -> dict:
            seen.update(message)
            return {
                "ok": True,
                "id": 1,
                "elapsed_ms": 800,
                "phase": "interactive_challenge",
                "committed": True,
                "quiet_ms": 800,
                "generation": 2,
                "detected": ["hcaptcha"],
                "iframes": ["https://newassets.hcaptcha.com"],
                "token": False,
            }

        MCP_MOD.daemon = fake_daemon
        try:
            result = MCP_MOD.wait_for(
                {
                    "id": 1,
                    "for": "phase",
                    "phase": "interactive_challenge",
                    "timeout": 5000,
                }
            )
        finally:
            MCP_MOD.daemon = original
        self.assertEqual(seen.get("for"), "phase", seen)
        self.assertEqual(seen.get("phase"), "interactive_challenge", seen)
        self.assertEqual(seen.get("timeout"), 5000, seen)
        text = result["content"][0]["text"]
        self.assertIn("phase interactive_challenge", text)
        self.assertIn("hcaptcha", text)
        self.assertNotIn("provisional", text)

    def test_mcp_action_label_treats_missing_commitment_as_provisional(self) -> None:
        self.assertIn("provisional", MCP_MOD._phase_suffix({"phase": "ready"}))
        self.assertIn(
            "provisional",
            MCP_MOD._phase_suffix({"phase": "ready", "committed": False}),
        )
        self.assertNotIn(
            "provisional",
            MCP_MOD._phase_suffix({"phase": "ready", "committed": True}),
        )
        self.assertEqual(MCP_MOD._phase_suffix({}), "")

    def test_mcp_wait_for_settled_is_forwarded(self) -> None:
        original = MCP_MOD.daemon
        seen: dict = {}

        def fake_daemon(message: dict, timeout: float = 90.0) -> dict:
            seen.update(message)
            return {
                "ok": True,
                "id": 1,
                "elapsed_ms": 900,
                "phase": "login_wall",
                "committed": True,
                "quiet_ms": 800,
                "detected": [],
            }

        MCP_MOD.daemon = fake_daemon
        try:
            result = MCP_MOD.wait_for({"id": 1, "for": "settled", "timeout": 5000})
        finally:
            MCP_MOD.daemon = original
        self.assertEqual(seen.get("for"), "settled", seen)
        self.assertIn("phase login_wall", result["content"][0]["text"])

    def test_mcp_wait_for_labels_a_provisional_phase(self) -> None:
        original = MCP_MOD.daemon

        MCP_MOD.daemon = lambda _msg, timeout=90.0: {
            "ok": False,
            "id": 1,
            "elapsed_ms": 1000,
            "phase": "login_wall",
            "committed": False,
            "detected": [],
            "error": "timeout after 1s waiting for phase 'ready'",
        }
        try:
            result = MCP_MOD.wait_for(
                {"id": 1, "for": "phase", "phase": "ready", "timeout": 1000}
            )
        finally:
            MCP_MOD.daemon = original
        self.assertTrue(result.get("isError"), result)
        self.assertIn("provisional", result["content"][0]["text"])

    def test_mcp_list_pages_includes_phase(self) -> None:
        original = MCP_MOD.daemon
        MCP_MOD.daemon = lambda _msg, timeout=90.0: {
            "ok": True,
            "active": 3,
            "pages": [
                {"id": 3, "title": "Sign in",
                 "url": "https://example.test/login", "phase": "login_wall"},
            ],
        }
        try:
            result = MCP_MOD.list_pages({})
        finally:
            MCP_MOD.daemon = original
        self.assertIn("[phase login_wall]", result["content"][0]["text"])

    def test_socket_and_watchdog_budgets_include_the_default_challenge_wait(self) -> None:
        with mock.patch.dict("os.environ", {}, clear=False):
            import os

            os.environ.pop("CAMOUFOX_CHALLENGE_WAIT_MS", None)
            self.assertEqual(MOD.phase_wait_grace_s(), 8.0)
            self.assertGreaterEqual(MCP_MOD._nav_call_timeout({}), 48.0)


if __name__ == "__main__":
    unittest.main()
