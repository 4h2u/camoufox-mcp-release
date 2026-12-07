"""Real MCP stdio process against a fake AF_UNIX daemon.

Every test starts ``opt/connect/camoufox-mcp.py`` as a subprocess and talks
line-delimited JSON-RPC to it.  The daemon is a real UNIX socket served by
:class:`tests.support.fake_daemon.FakeDaemon`; no browser, network or
monkeypatch is involved.

The two protocol eras are exercised separately: a legacy ``initialize``
handshake and the stateless 2026-07-28 ``server/discover`` path.
"""

import unittest

try:  # discovered with tests/ on sys.path
    from support.fake_daemon import FakeDaemon
    from support.mcp_stdio import McpProcess
except ImportError:  # imported as tests.<module>
    from tests.support.fake_daemon import FakeDaemon
    from tests.support.mcp_stdio import McpProcess

LATEST = "2026-07-28"
LEGACY = "2025-06-18"

SESSIONS = {
    "ok": True,
    "current": "default",
    "sessions": [
        {
            "id": "default",
            "name": "default",
            "pages": 1,
            "active": 1,
            "current": True,
            "created_at": 1.5,
        }
    ],
}

PAGES = {
    "ok": True,
    "pages": [{"id": 1, "title": "Alpha", "url": "about:blank"}],
    "active": 1,
}

EVAL = {
    "ok": True,
    "result": {"title": "Alpha", "url": "about:blank", "text": "hello"},
    "source": "fake",
}


class FakeDaemonFixtureTests(unittest.TestCase):
    """The test helper's own contract, not camoufox-mcp behavior.

    Kept next to the roundtrip because every wire test depends on it: the
    socket is private and a per-command callable receives the decoded request.
    """

    def setUp(self) -> None:
        self.daemon = FakeDaemon().start()
        self.addCleanup(self.daemon.close)

    def test_fake_daemon_socket_is_private(self) -> None:
        self.assertEqual(self.daemon.socket_mode_bits, 0o600)

    def test_per_command_callable_reply_sees_the_request(self) -> None:
        seen: list[dict] = []

        def reply(message: dict) -> dict:
            seen.append(message)
            return {
                "ok": True,
                "pages": [{"id": 2, "title": "Beta", "url": "about:blank"}],
                "active": 2,
            }

        self.daemon.replies["list"] = reply
        mcp = McpProcess(self.daemon.path)
        self.addCleanup(mcp.close)
        response = mcp.request(
            "tools/call", {"name": "list_pages", "arguments": {}}
        )
        result = response["result"]
        self.assertFalse(result.get("isError"), result)
        self.assertIn("[2] Beta", result["content"][0]["text"])
        self.assertEqual(seen, [{"cmd": "list"}])


class McpStdioRoundtripTests(unittest.TestCase):
    def setUp(self) -> None:
        self.daemon = FakeDaemon(
            replies={"sessions": SESSIONS, "list": PAGES, "eval": EVAL}
        ).start()
        self.addCleanup(self.daemon.close)
        self._mcp: McpProcess | None = None

    def start(self, **env: str) -> McpProcess:
        if self._mcp is not None:
            self._mcp.close()
        self._mcp = McpProcess(self.daemon.path, env=env)
        self.addCleanup(self._mcp.close)
        return self._mcp

    def result(self, response: dict) -> dict:
        self.assertNotIn("error", response, response)
        return response["result"]

    def tool_result(self, response: dict) -> dict:
        result = self.result(response)
        self.assertFalse(result.get("isError"), result)
        return result

    def test_legacy_initialize_tools_list_and_list_pages(self) -> None:
        mcp = self.start()
        initialized = self.result(
            mcp.request(
                "initialize",
                {
                    "protocolVersion": LEGACY,
                    "capabilities": {},
                    "clientInfo": {"name": "wire-test", "version": "1"},
                },
            )
        )
        self.assertEqual(initialized["protocolVersion"], LEGACY)
        self.assertEqual(initialized["resultType"], "complete")
        self.assertEqual(initialized["serverInfo"]["name"], "camoufox")
        self.assertIn("tools", initialized["capabilities"])
        self.assertEqual(
            initialized["_meta"]["io.modelcontextprotocol/protocolVersion"], LEGACY
        )
        # Handshake and discovery are local, never daemon requests.
        self.assertEqual(self.daemon.received, [])

        listed = self.result(mcp.request("tools/list", {}))
        self.assertEqual(listed["resultType"], "complete")
        names = {tool["name"] for tool in listed["tools"]}
        self.assertIn("session_list", names)
        self.assertIn("list_pages", names)
        by_name = {tool["name"]: tool for tool in listed["tools"]}
        self.assertIn("outputSchema", by_name["session_list"])
        self.assertEqual(self.daemon.received, [])

        called = self.tool_result(
            mcp.request(
                "tools/call",
                {"name": "list_pages", "arguments": {}},
            )
        )
        self.assertIn("1 pages (active: 1)", called["content"][0]["text"])
        self.assertIn("[1] Alpha (about:blank)", called["content"][0]["text"])
        self.assertEqual(
            called["_meta"]["io.modelcontextprotocol/protocolVersion"], LEGACY
        )
        self.assertEqual(len(self.daemon.received), 1)
        self.assertEqual(self.daemon.received[0]["cmd"], "list")

    def test_stateless_discover_and_session_list(self) -> None:
        mcp = self.start()
        discovered = self.result(mcp.request("server/discover", {}))
        self.assertEqual(discovered["protocolVersion"], LATEST)
        self.assertIn(LATEST, discovered["supportedVersions"])
        self.assertIn(LEGACY, discovered["supportedVersions"])
        self.assertEqual(discovered["resultType"], "complete")
        self.assertEqual(self.daemon.received, [])

        called = self.tool_result(
            mcp.request(
                "tools/call",
                {"name": "session_list", "arguments": {}},
            )
        )
        structured = called["structuredContent"]
        self.assertTrue(structured["ok"])
        self.assertEqual(structured["current"], "default")
        self.assertEqual(structured["sessions"][0]["id"], "default")
        self.assertEqual(structured["sessions"][0]["pages"], 1)
        self.assertEqual(
            called["_meta"]["io.modelcontextprotocol/protocolVersion"], LATEST
        )
        self.assertEqual(len(self.daemon.received), 1)
        self.assertEqual(self.daemon.received[0]["cmd"], "sessions")

    def test_stateless_tool_call_without_initialize_uses_latest(self) -> None:
        mcp = self.start()
        called = self.tool_result(
            mcp.request(
                "tools/call",
                {
                    "name": "get_page_text",
                    "arguments": {"id": 1},
                },
            )
        )
        self.assertIn("[1] Alpha", called["content"][0]["text"])
        self.assertIn("hello", called["content"][0]["text"])
        self.assertEqual(
            called["_meta"]["io.modelcontextprotocol/protocolVersion"], LATEST
        )
        self.assertEqual(len(self.daemon.received), 1)
        self.assertEqual(self.daemon.received[0]["cmd"], "eval")
        self.assertEqual(self.daemon.received[0]["id"], 1)

    def test_each_tool_call_is_exactly_one_daemon_request(self) -> None:
        mcp = self.start()
        cases = (
            ("list_pages", {}, "list"),
            ("session_list", {}, "sessions"),
            ("get_page_text", {"id": 1}, "eval"),
        )
        for name, arguments, expected in cases:
            before = len(self.daemon.received)
            response = mcp.request(
                "tools/call", {"name": name, "arguments": arguments}
            )
            self.tool_result(response)
            self.assertEqual(
                len(self.daemon.received),
                before + 1,
                f"{name} did not send exactly one daemon request",
            )
            self.assertEqual(self.daemon.received[-1]["cmd"], expected)

    def test_notification_gets_no_response(self) -> None:
        mcp = self.start()
        mcp.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(mcp.poll_any(timeout=0.2))
        self.assertEqual(self.result(mcp.request("ping")), {})
        self.assertEqual(self.daemon.received, [])


if __name__ == "__main__":
    unittest.main()
