"""Tool calls through the real MCP stdio server, checked against daemon commands.

Every tool call goes through ``tools/call`` in a real ``camoufox-mcp.py``
subprocess (the same path as a client), not through a handler imported into the
test process.  That covers the toolset gate, generic ``session_id``/``session``
binding, output budgeting, untrusted-result fencing and the per-call daemon
round-trip.

The command matrix is derived from the server's own ``tools/list`` reply: every
advertised tool must have a row here or be listed in ``EXCLUDED`` with a reason.
``fetch`` is not a tool in this release; page reads are
``list_pages``/``get_page_text``/``capture_network``, covered below.  Recipe
management is excluded: ``recipe_save``/``list``/``delete`` are local store
operations with no daemon command, and ``recipe_run`` is a multi-step replay.
"""

import re
import unittest
from pathlib import Path
from typing import Any

try:  # discovered with tests/ on sys.path
    from support.fake_daemon import FakeDaemon
    from support.mcp_stdio import McpProcess
except ImportError:  # imported as tests.<module>
    from tests.support.fake_daemon import FakeDaemon
    from tests.support.mcp_stdio import McpProcess

#: tool -> (arguments, expected cmd sequence, exact fields, substring fields)
CASES: dict[str, tuple[dict[str, Any], list[str], dict[str, Any], dict[str, str]]] = {
    "list_pages": ({}, ["list"], {}, {}),
    "session_create": (
        {"id": "agentx", "name": "agentx"},
        ["session-create"],
        {"id": "agentx", "name": "agentx"},
        {},
    ),
    "session_list": ({}, ["sessions"], {}, {}),
    "session_close": (
        {"session_id": "agentx"},
        ["session-close"],
        {"session_id": "agentx"},
        {},
    ),
    "new_page": (
        {"url": "https://example.invalid/"},
        ["open"],
        {"url": "https://example.invalid/"},
        {},
    ),
    "navigate_page": (
        {"id": 1, "url": "https://example.invalid/next"},
        ["goto"],
        {"id": 1, "url": "https://example.invalid/next"},
        {},
    ),
    "close_page": ({"id": 1}, ["close"], {"id": 1}, {}),
    "get_page_text": (
        {"id": 1},
        ["eval"],
        {"id": 1},
        {"expr": "innerText"},
    ),
    "screenshot_page": ({"id": 1}, ["screenshot"], {"id": 1}, {}),
    "import_cookies": (
        {"path": "/tmp/cookies.sqlite", "host_contains": "example.invalid"},
        ["cookies-import"],
        {"path": "/tmp/cookies.sqlite", "host_contains": "example.invalid"},
        {},
    ),
    "click_element": (
        {"id": 1, "ref": "e12"},
        ["click"],
        {"id": 1, "ref": "e12"},
        {},
    ),
    "act": (
        {"id": 1, "action": "click", "selector": "#go"},
        ["act"],
        {"id": 1, "action": "click", "selector": "#go"},
        {},
    ),
    "type_text": (
        {"id": 1, "text": "hello", "delay": 0},
        ["type"],
        {"id": 1, "text": "hello", "delay": 0},
        {},
    ),
    "press_key": (
        {"id": 1, "key": "Enter"},
        ["key"],
        {"id": 1, "key": "Enter"},
        {},
    ),
    "eval_page": (
        {"id": 1, "expr": "1 + 1"},
        ["eval"],
        {"id": 1, "expr": "1 + 1"},
        {},
    ),
    "wait_for": (
        {"id": 1, "for": "selector", "selector": "#ready", "timeout": 500},
        ["wait"],
        {"id": 1, "for": "selector", "selector": "#ready", "timeout": 500},
        {},
    ),
    "capture_network": ({}, ["network"], {}, {}),
    "save_artifacts": (
        {"id": 1, "label": "run"},
        ["artifacts"],
        {"id": 1, "label": "run"},
        {},
    ),
    "console_messages": ({"id": 1, "limit": 5}, ["console"], {"id": 1, "limit": 5}, {}),
    "console_clear": ({"id": 1}, ["console-clear"], {"id": 1}, {}),
    "downloads_list": ({"limit": 3}, ["downloads"], {"limit": 3}, {}),
    "storage_list": (
        {"id": 1, "kind": "local"},
        ["storage-list"],
        {"id": 1, "kind": "local"},
        {},
    ),
    "storage_set": (
        {"id": 1, "kind": "local", "key": "k", "value": "v"},
        ["storage-set"],
        {"id": 1, "kind": "local", "key": "k", "value": "v"},
        {},
    ),
    "storage_delete": (
        {"id": 1, "kind": "local", "key": "k"},
        ["storage-delete"],
        {"id": 1, "kind": "local", "key": "k"},
        {},
    ),
    "storage_clear": (
        {"id": 1, "kind": "local"},
        ["storage-clear"],
        {"id": 1, "kind": "local"},
        {},
    ),
    "net_policy_get": ({}, ["net-policy-get"], {}, {}),
    "net_policy_set": (
        {"allowed_origins": ["https://example.invalid"], "block_resources": ["image"]},
        ["net-policy"],
        {
            "allowed_origins": ["https://example.invalid"],
            "block_resources": ["image"],
        },
        {},
    ),
    "dialog_accept": ({}, ["dialog-accept"], {}, {}),
    "dialog_dismiss": ({}, ["dialog-dismiss"], {}, {}),
    "snapshot": ({"id": 1}, ["snapshot"], {"id": 1}, {}),
    "registry": ({}, ["registry"], {}, {}),
    "registry_prune": ({}, ["registry-prune"], {}, {}),
    "solve_turnstile": ({"id": 1}, ["solve-turnstile"], {"id": 1}, {}),
    "frame_click": (
        {"id": 1, "selector": "#in-frame"},
        ["frame-click"],
        {"id": 1, "selector": "#in-frame"},
        {},
    ),
    "frames_dom": ({"id": 1}, ["frames-dom"], {"id": 1}, {}),
    "challenge_frames": (
        {"id": 1, "frame_url": "hcaptcha", "include_hidden": True},
        ["challenge-frames"],
        {"id": 1, "frame_url": "hcaptcha", "include_hidden": True},
        {},
    ),
    "challenge_surface": (
        {"id": 1, "frame_id": "frame-1", "max_nodes": 200},
        ["challenge-surface"],
        {"id": 1, "frame_id": "frame-1", "max_nodes": 200},
        {},
    ),
    "challenge_input": (
        {
            "id": 1,
            "frame_id": "frame-1",
            "node_id": "0.1",
            "kind": "click",
            "rel_x": 4,
            "rel_y": 5,
            "surface_id": "abc123",
            "lease_token": "lease-token-123",
        },
        ["challenge-input"],
        {
            "id": 1,
            "frame_id": "frame-1",
            "node_id": "0.1",
            "kind": "click",
            "rel_x": 4,
            "rel_y": 5,
            "surface_id": "abc123",
            "lease_token": "lease-token-123",
        },
        {},
    ),
    "challenge_target": (
        {
            "id": 1,
            "frame_id": "frame-1",
            "node_id": "0.1",
            "rel_x": 4,
            "rel_y": 5,
            "surface_id": "abc123",
        },
        ["challenge-target"],
        {
            "id": 1,
            "frame_id": "frame-1",
            "node_id": "0.1",
            "rel_x": 4,
            "rel_y": 5,
            "surface_id": "abc123",
        },
        {},
    ),
    "wait_session": (
        {"for": "challenge", "opener_id": 1, "timeout": 500},
        ["wait-session"],
        {"for": "challenge", "opener_id": 1, "timeout": 500},
        {},
    ),
    "list_challenges": (
        {"opener_id": 1, "include_resolved": True},
        ["list-challenges"],
        {"opener_id": 1, "include_resolved": True},
        {},
    ),
    "attach_challenge": (
        {
            "challenge_id": "ch-1",
            "page_id": 2,
            "mirror_url": "http://127.0.0.1:9999/token/",
            "viewport": {"w": 800, "h": 600},
        },
        ["attach-challenge"],
        {
            "challenge_id": "ch-1",
            "page_id": 2,
            "mirror_url": "http://127.0.0.1:9999/token/",
            "viewport": {"w": 800, "h": 600},
        },
        {},
    ),
    "challenge_solved": (
        {"challenge_id": "ch-1", "lease_token": "lease-token-123"},
        ["challenge-solved"],
        {"challenge_id": "ch-1", "lease_token": "lease-token-123"},
        {},
    ),
    "cancel_challenge": (
        {"challenge_id": "ch-1", "reason": "false positive"},
        ["cancel-challenge"],
        {"challenge_id": "ch-1", "reason": "false positive"},
        {},
    ),
    "dismiss_challenge": (
        {"challenge_id": "ch-1", "reason": "false positive"},
        ["cancel-challenge"],
        {"challenge_id": "ch-1", "reason": "false positive", "dismiss": True},
        {},
    ),
    "trace_start": ({"id": 1}, ["trace-start"], {"id": 1}, {}),
    "trace_stop": ({"id": 1}, ["trace-stop"], {"id": 1}, {}),
    "save_pdf": ({"id": 1}, ["pdf"], {"id": 1}, {}),
}

#: Tools that are not a single daemon command, with the reason.
EXCLUDED: dict[str, str] = {
    "recipe_save": "persistent recipe store, not a daemon command",
    "recipe_list": "persistent recipe store, not a daemon command",
    "recipe_delete": "persistent recipe store, not a daemon command",
    "recipe_run": (
        "replays a multi-step recipe through several daemon commands and owns "
        "the tab it opens"
    ),
}


class _McpTestBase(unittest.TestCase):
    def daemon_process(
        self,
        *,
        env: dict[str, str] | None = None,
        replies: dict[str, Any] | None = None,
    ) -> tuple[FakeDaemon, McpProcess]:
        daemon = FakeDaemon(replies=replies).start()
        self.addCleanup(daemon.close)
        mcp = McpProcess(daemon.path, env=env)
        self.addCleanup(mcp.close)
        return daemon, mcp

    @staticmethod
    def result(response: dict[str, Any]) -> dict[str, Any]:
        if "error" in response:
            raise AssertionError(f"JSON-RPC error: {response['error']!r}")
        return response["result"]

    def tool_call(
        self, mcp: McpProcess, name: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        response = mcp.request(
            "tools/call", {"name": name, "arguments": arguments}, timeout=8.0
        )
        return self.result(response)


class ToolCommandMatrixTests(_McpTestBase):
    def setUp(self) -> None:
        self.daemon, self.mcp = self.daemon_process()

    def test_every_advertised_tool_is_declared_or_excluded_with_a_reason(self) -> None:
        listed = self.result(self.mcp.request("tools/list", {}, timeout=8.0))
        advertised = {tool["name"] for tool in listed["tools"]}
        declared = set(CASES)
        excluded = set(EXCLUDED)
        self.assertEqual(
            declared & excluded,
            set(),
            "a tool cannot be both covered and excluded",
        )
        self.assertEqual(
            declared | excluded,
            advertised,
            "tools/list changed; add a command row or an exclusion with a reason",
        )
        for name, reason in EXCLUDED.items():
            self.assertTrue(reason.strip(), f"{name} has no exclusion reason")

    def test_each_declared_tool_sends_exactly_its_command_over_stdio(self) -> None:
        for name, (arguments, commands, fields, substrings) in CASES.items():
            with self.subTest(tool=name):
                self.daemon.received.clear()
                result = self.tool_call(self.mcp, name, dict(arguments))
                self.assertFalse(
                    result.get("isError"),
                    f"{name} returned an error: {result!r}",
                )
                sent = [request["cmd"] for request in self.daemon.received]
                self.assertEqual(
                    sent,
                    commands,
                    f"{name} sent {sent!r}, expected {commands!r}",
                )
                self.assertEqual(len(self.daemon.received), len(commands))
                request = self.daemon.received[0]
                for key, value in fields.items():
                    self.assertEqual(request.get(key), value, f"{name}.{key}")
                for key, needle in substrings.items():
                    self.assertIn(needle, str(request.get(key, "")), f"{name}.{key}")


class McpCallContractTests(_McpTestBase):
    def test_toolset_gate_rejects_before_any_daemon_request(self) -> None:
        daemon, mcp = self.daemon_process(env={"CAMOUFOX_TOOLSET": "readonly"})
        response = mcp.request(
            "tools/call",
            {
                "name": "navigate_page",
                "arguments": {"id": 1, "url": "https://example.invalid/"},
            },
        )
        self.assertEqual(response["error"]["code"], -32602)
        self.assertIn("navigate_page", response["error"]["message"])
        self.assertIn("readonly", response["error"]["message"])
        self.assertIn("CAMOUFOX_TOOLSET", response["error"]["message"])
        self.assertEqual(daemon.received, [])

        listed = self.result(mcp.request("tools/list", {}))
        names = {tool["name"] for tool in listed["tools"]}
        self.assertIn("list_pages", names)
        self.assertNotIn("navigate_page", names)

        allowed = self.tool_call(mcp, "list_pages", {})
        self.assertFalse(allowed.get("isError"), allowed)
        self.assertEqual([request["cmd"] for request in daemon.received], ["list"])

    def test_session_id_and_alias_bind_every_tool_call(self) -> None:
        daemon, mcp = self.daemon_process(env={"CF_SESSION": "slot-env"})
        cases = (
            ({}, "slot-env"),
            ({"session_id": "slot-arg"}, "slot-arg"),
            ({"session": "slot-alias"}, "slot-alias"),
        )
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                before = len(daemon.received)
                result = self.tool_call(mcp, "list_pages", dict(arguments))
                self.assertFalse(result.get("isError"), result)
                self.assertEqual(len(daemon.received), before + 1)
                self.assertEqual(daemon.received[-1]["session_id"], expected)

        # A tool that resolves the page itself still carries the context.
        result = self.tool_call(
            mcp, "get_page_text", {"id": 1, "session": "slot-eval"}
        )
        self.assertFalse(result.get("isError"), result)
        self.assertEqual(daemon.received[-1]["cmd"], "eval")
        self.assertEqual(daemon.received[-1]["session_id"], "slot-eval")

    def test_undeclared_extra_field_cannot_change_the_daemon_command(self) -> None:
        daemon, mcp = self.daemon_process()
        listed = self.result(mcp.request("tools/list", {}))
        by_name = {tool["name"]: tool for tool in listed["tools"]}
        schema = by_name["new_page"]["inputSchema"]
        self.assertIs(schema["additionalProperties"], False)
        self.assertNotIn("proxy", schema["properties"])

        # camoufox-mcp does not run a generic JSON-Schema validator, so the
        # contract is: an undeclared field may not reach or alter the daemon
        # command.  The handler whitelists what it forwards.
        result = self.tool_call(
            mcp,
            "new_page",
            {
                "url": "https://example.invalid/",
                "proxy": "http://127.0.0.1:9",
                "bogus": True,
            },
        )
        self.assertFalse(result.get("isError"), result)
        self.assertEqual(
            daemon.received[-1],
            {"cmd": "open", "url": "https://example.invalid/"},
        )

    def test_output_budget_stores_an_oversized_answer_and_returns_a_preview(self) -> None:
        body = "ordinary page text " * 300
        daemon, mcp = self.daemon_process(
            env={"CAMOUFOX_OUTPUT_MAX_BYTES": "300"},
            replies={
                "eval": {
                    "ok": True,
                    "result": {
                        "title": "Large",
                        "url": "about:blank",
                        "text": body,
                    },
                    "source": "fake",
                }
            },
        )
        result = self.tool_call(mcp, "get_page_text", {"id": 1})
        self.assertFalse(result.get("isError"), result)
        text = result["content"][0]["text"]
        self.assertIn("[camoufox output]", text)
        self.assertIn("truncated=true", text)
        self.assertIn("artifact:", text)
        self.assertEqual([request["cmd"] for request in daemon.received], ["eval"])

        match = re.search(r"artifact: (.+?) \(0600\)", text)
        self.assertIsNotNone(match, text[:500])
        artifact = Path(match.group(1))
        self.assertTrue(artifact.is_file(), artifact)
        self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)
        stored = artifact.read_text(encoding="utf-8")
        self.assertIn(body[:2000], stored)
        self.assertGreater(len(stored.encode("utf-8")), 300)

    def test_content_tools_are_fenced_and_other_tools_are_not(self) -> None:
        daemon, mcp = self.daemon_process()
        listed = self.tool_call(mcp, "list_pages", {})
        self.assertIs(listed.get("untrusted"), True)
        self.assertEqual(listed.get("kind"), "list_pages")
        nonce = listed.get("nonce", "")
        self.assertRegex(nonce, r"^[0-9a-f]{12}$")
        self.assertEqual(listed["frame"]["open"], f"<untrusted-{nonce}>")
        self.assertEqual(listed["frame"]["close"], f"</untrusted-{nonce}>")
        text = listed["content"][0]["text"]
        self.assertTrue(text.startswith(listed["frame"]["open"]), text[:80])
        self.assertTrue(text.rstrip().endswith(listed["frame"]["close"]))
        self.assertIn("Externer Seiteninhalt", text)

        plain = self.tool_call(mcp, "new_page", {"url": "https://example.invalid/"})
        self.assertNotIn("untrusted", plain)
        self.assertEqual([request["cmd"] for request in daemon.received][-1], "open")

    def test_unknown_tool_is_rejected_without_a_daemon_request(self) -> None:
        daemon, mcp = self.daemon_process()
        response = mcp.request(
            "tools/call", {"name": "does_not_exist", "arguments": {}}
        )
        self.assertEqual(response["error"]["code"], -32602)
        self.assertIn("unknown tool", response["error"]["message"])
        self.assertEqual(daemon.received, [])


if __name__ == "__main__":
    unittest.main()
