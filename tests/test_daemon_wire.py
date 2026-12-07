"""Daemon-wire failures must become clear errors, never a hung MCP call.

Three layers are tested separately:

* transport failures in the fake AF_UNIX daemon (bad JSON, bad framing, close,
  stall) through the real MCP subprocess;
* MCP transport of daemon denial replies (clearly marked echo fixtures);
* the real daemon's ``_dispatch`` parser and policy gates without a browser.

The last layer is what actually produces ``capability_denied``,
``slot_token_required`` and ``dialog open``; the fake-daemon cases only pin
that ``tools/call`` surfaces such a reply instead of hanging.
"""

import importlib.util
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

try:  # discovered with tests/ on sys.path
    from support.fake_daemon import FakeDaemon
    from support.mcp_stdio import McpProcess
except ImportError:  # imported as tests.<module>
    from tests.support.fake_daemon import FakeDaemon
    from tests.support.mcp_stdio import McpProcess

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / "opt" / "connect" / "camoufox-session.py"


def load_daemon() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_session_wire", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _McpCallMixin:
    """Start one MCP process against one fake daemon and call one tool."""

    _mcp: McpProcess | None

    def start(
        self,
        daemon: FakeDaemon,
        *,
        env: dict[str, str] | None = None,
    ) -> McpProcess:
        self.addCleanup(daemon.close)
        self._mcp = McpProcess(daemon.path, env=env)
        self.addCleanup(self._mcp.close)
        return self._mcp

    def call_tool(
        self, daemon: FakeDaemon, name: str, arguments: dict[str, Any]
    ) -> tuple[dict[str, Any], float]:
        mcp = self.start(daemon)
        started = time.monotonic()
        response = mcp.request(
            "tools/call", {"name": name, "arguments": arguments}, timeout=6.0
        )
        elapsed = time.monotonic() - started
        self.assertNotIn("error", response, response)
        return response["result"], elapsed

    def assert_error_contains(
        self,
        daemon: FakeDaemon,
        name: str,
        arguments: dict[str, Any],
        needle: str,
    ) -> dict[str, Any]:
        result, elapsed = self.call_tool(daemon, name, arguments)
        self.assertLess(elapsed, 5.0, "MCP call hung on a broken daemon")
        self.assertTrue(result.get("isError"), result)
        text = result["content"][0]["text"]
        self.assertIn(needle, text)
        return result


class WireTransportTests(_McpCallMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._mcp = None

    def test_bad_json_reply(self) -> None:
        self.assert_error_contains(
            FakeDaemon(mode="bad_json").start(),
            "list_pages",
            {},
            "not JSON",
        )

    def test_non_object_reply(self) -> None:
        self.assert_error_contains(
            FakeDaemon(mode="non_object").start(),
            "list_pages",
            {},
            "not an object",
        )

    def test_partial_line_is_not_accepted(self) -> None:
        # The frame is truncated and also unterminated; framing is checked
        # before JSON parsing, so the newline error is the clear one.
        self.assert_error_contains(
            FakeDaemon(mode="partial").start(),
            "list_pages",
            {},
            "without a newline",
        )

    def test_complete_json_without_newline_is_rejected(self) -> None:
        # The fixture sends a valid object and then EOF.  NDJSON requires the
        # terminator, so this is an incomplete frame, not a legal reply.
        self.assert_error_contains(
            FakeDaemon(mode="no_newline").start(),
            "list_pages",
            {},
            "without a newline",
        )

    def test_newline_terminated_reply_is_accepted(self) -> None:
        result, _elapsed = self.call_tool(
            FakeDaemon(mode="normal").start(), "list_pages", {}
        )
        self.assertFalse(result.get("isError"), result)
        self.assertIn("0 pages", result["content"][0]["text"])

    def test_close_mid_read(self) -> None:
        self.assert_error_contains(
            FakeDaemon(mode="close").start(),
            "list_pages",
            {},
            "closed without a reply",
        )

    def test_stalled_daemon_hits_the_stall_window(self) -> None:
        daemon = FakeDaemon(mode="timeout", timeout_s=5.0).start()
        mcp = self.start(daemon, env={"CAMOUFOX_MCP_STALL": "0.25"})
        started = time.monotonic()
        response = mcp.request(
            "tools/call", {"name": "list_pages", "arguments": {}}, timeout=6.0
        )
        elapsed = time.monotonic() - started
        result = response["result"]
        self.assertGreaterEqual(elapsed, 0.15, "the stall window was not honoured")
        self.assertLess(elapsed, 1.5, "the call waited for the daemon's own close")
        self.assertTrue(result.get("isError"), result)
        text = result["content"][0]["text"]
        self.assertIn("stalled", text)
        # The message keeps the real window instead of rounding it to "0s".
        self.assertIn("0.25s", text)
        self.assertEqual(len(daemon.received), 1)

    def test_unknown_cmd_reply_is_surfaced(self) -> None:
        daemon = FakeDaemon(default_reply=None).start()
        self.assert_error_contains(daemon, "list_pages", {}, "unknown cmd")


class DenialReplyTransportTests(_McpCallMixin, unittest.TestCase):
    """Echo fixtures: pin MCP transport, not daemon policy.

    The reply literals below are the shapes the real ``_dispatch`` produces
    (verified in :class:`RealDaemonDispatchTests`); this class only checks that
    ``tools/call`` turns them into a clear ``isError`` result.
    """

    def setUp(self) -> None:
        self._mcp = None

    def test_capability_denied_reply_is_surfaced(self) -> None:
        daemon = FakeDaemon(
            replies={
                "list": {
                    "ok": False,
                    "error": "capability_denied",
                    "detail": "command 'list' is not allowed for context 'default'",
                    "command": "list",
                    "context": "default",
                    "reason": "allowlist",
                }
            }
        ).start()
        result = self.assert_error_contains(
            daemon, "list_pages", {}, "capability_denied"
        )
        self.assertIn("not allowed", result["content"][0]["text"])

    def test_slot_denied_reply_is_surfaced(self) -> None:
        daemon = FakeDaemon(
            replies={"close": {"ok": False, "error": "slot_context_denied"}}
        ).start()
        self.assert_error_contains(
            daemon, "close_page", {"id": 1}, "slot_context_denied"
        )

    def test_dialog_block_reply_is_surfaced(self) -> None:
        daemon = FakeDaemon(
            replies={
                "eval": {
                    "ok": False,
                    "error": (
                        "dialog open: alert: hi; "
                        "use dialog-accept/dialog-dismiss"
                    ),
                }
            }
        ).start()
        self.assert_error_contains(
            daemon, "get_page_text", {"id": 1}, "dialog-accept"
        )


class McpProtocolErrorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.daemon = FakeDaemon().start()
        self.addCleanup(self.daemon.close)
        self.mcp = McpProcess(self.daemon.path)
        self.addCleanup(self.mcp.close)

    def test_bad_json_request_gets_a_parse_error(self) -> None:
        self.mcp.send_raw("this is not json")
        response = self.mcp.read_any(timeout=5.0)
        self.assertIsNone(response["id"])
        self.assertEqual(response["error"]["code"], -32700)
        self.assertIn("parse error", response["error"]["message"])

    def test_non_object_request_is_an_invalid_request(self) -> None:
        self.mcp.send_raw("[]")
        response = self.mcp.read_any(timeout=5.0)
        self.assertEqual(response["error"]["code"], -32600)
        self.assertIn("invalid request", response["error"]["message"])

    def test_unknown_method_is_method_not_found(self) -> None:
        response = self.mcp.request("no/such/method")
        self.assertEqual(response["error"]["code"], -32601)
        self.assertEqual(self.daemon.received, [])


class RealDaemonDispatchTests(unittest.TestCase):
    """The daemon's own parser and policy gates, without a browser."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_daemon()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="camoufox-daemon-dispatch-")
        self.addCleanup(self.tmp.cleanup)
        self._activity = self.mod.ACTIVITY_FILE
        self.mod.ACTIVITY_FILE = Path(self.tmp.name) / "last_activity"
        self.addCleanup(self._restore_activity)
        self.session = SimpleNamespace(
            capabilities=None,
            pending_dialog=None,
            profile_name="default",
        )
        self.addCleanup(self._reset_session)

    def _restore_activity(self) -> None:
        self.mod.ACTIVITY_FILE = self._activity

    def _reset_session(self) -> None:
        self.session.capabilities = None
        self.session.pending_dialog = None

    def test_bad_json_is_a_bad_request(self) -> None:
        reply = self.mod._dispatch(self.session, b"not json")
        self.assertFalse(reply["ok"])
        self.assertIn("bad request", reply["error"])

    def test_non_object_is_rejected(self) -> None:
        reply = self.mod._dispatch(self.session, b"[]")
        self.assertFalse(reply["ok"])
        self.assertIn("must be a JSON object", reply["error"])

    def test_unknown_command_names_the_command(self) -> None:
        with mock.patch.dict(os.environ, {"CAMOUFOX_REQUIRE_SLOT": "0"}):
            reply = self.mod._dispatch(self.session, b'{"cmd": "frobnicate"}')
        self.assertFalse(reply["ok"])
        self.assertIn("unknown cmd 'frobnicate'", reply["error"])
        self.assertFalse(
            json.dumps(reply).startswith("["),
            "the reply must be one JSON object, not a list",
        )

    def test_capability_policy_denial_comes_from_dispatch(self) -> None:
        self.session.capabilities = self.mod.CapabilityPolicy.from_spec(
            {"default": "readonly"}
        )
        reply = self.mod._dispatch(
            self.session, b'{"cmd": "open", "url": "https://example.invalid/"}'
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "capability_denied")
        self.assertIn("open", reply["detail"])
        self.assertEqual(reply["command"], "open")

    def test_slot_requirement_comes_from_dispatch(self) -> None:
        with mock.patch.dict(os.environ, {"CAMOUFOX_REQUIRE_SLOT": "1"}):
            reply = self.mod._dispatch(
                self.session, b'{"cmd": "open", "url": "https://example.invalid/"}'
            )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "slot_token_required")

    def test_dialog_block_comes_from_dispatch(self) -> None:
        self.session.pending_dialog = {
            "type": "alert",
            "message": "hi",
            "page_id": 1,
        }
        reply = self.mod._dispatch(
            self.session, b'{"cmd": "eval", "id": 1, "expr": "1"}'
        )
        self.assertFalse(reply["ok"])
        self.assertIn("dialog open: alert: hi", reply["error"])
        self.assertIn("dialog-accept/dialog-dismiss", reply["error"])


if __name__ == "__main__":
    unittest.main()
