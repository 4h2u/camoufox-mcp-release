"""Tests for ``CAMOUFOX_TOOLSET`` filtering of the MCP tool surface.

``full`` is the compatibility default.  ``core`` and ``readonly`` are strict
subsets: ``tools/list`` only advertises those tools and ``tools/call`` rejects
everything else before a daemon command is built.  An unknown value is a clear
protocol error, never a silent fallback to full access.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MCP_PATH = ROOT / "opt" / "connect" / "camoufox-mcp.py"


def load_mcp() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_mcp_toolset", MCP_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MCP_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MCP: Any = load_mcp()

CORE_EXPECTED = {
    "new_page",
    "list_pages",
    "eval_page",
    "screenshot_page",
    "snapshot",
    "close_page",
    "wait_for",
    "session_list",
}

READONLY_EXPECTED = {
    "list_pages",
    "session_list",
    "get_page_text",
    "snapshot",
    "capture_network",
    "console_messages",
    "downloads_list",
    "storage_list",
    "net_policy_get",
    "frames_dom",
    "challenge_frames",
    "challenge_surface",
    "challenge_target",
    "wait_session",
    "list_challenges",
    "registry",
}

RECIPE_TOOLS = {
    "recipe_save",
    "recipe_list",
    "recipe_run",
    "recipe_delete",
}

MUTATING = {
    "new_page",
    "navigate_page",
    "close_page",
    "session_create",
    "session_close",
    "eval_page",
    "click_element",
    "act",
    "type_text",
    "press_key",
    "import_cookies",
    "save_artifacts",
    "console_clear",
    "storage_set",
    "storage_delete",
    "storage_clear",
    "net_policy_set",
    "dialog_accept",
    "dialog_dismiss",
    "registry_prune",
    "solve_turnstile",
    "frame_click",
    "challenge_input",
    "attach_challenge",
    "challenge_solved",
    "cancel_challenge",
    "dismiss_challenge",
    "trace_start",
    "trace_stop",
    "save_pdf",
    "screenshot_page",
}


class ToolsetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._env = mock.patch.dict(
            os.environ,
            {"CAMOUFOX_HOME": self._tmp.name, "CAMOUFOX_TOOLSET": "full"},
        )
        self._env.start()
        self.messages: list[dict] = []
        self._send = MCP.send
        MCP.send = lambda message: self.messages.append(message)
        self._daemon = MCP.daemon

    def tearDown(self) -> None:
        MCP.daemon = self._daemon
        MCP.send = self._send
        self._env.stop()
        self._tmp.cleanup()

    def names(self, toolset: str) -> list[str]:
        os.environ["CAMOUFOX_TOOLSET"] = toolset
        return [tool["name"] for tool in MCP.tools_list()["tools"]]

    def last(self) -> dict:
        if not self.messages:
            raise AssertionError("no JSON-RPC reply was sent")
        return self.messages[-1]

    def test_configuration_sets_reference_real_tools(self) -> None:
        self.assertLessEqual(CORE_EXPECTED, set(MCP.TOOLS))
        self.assertLessEqual(READONLY_EXPECTED, set(MCP.TOOLS))
        self.assertLessEqual(RECIPE_TOOLS, set(MCP.TOOLS))
        self.assertEqual(set(MCP.TOOLSETS["core"]), CORE_EXPECTED)
        self.assertEqual(set(MCP.TOOLSETS["readonly"]), READONLY_EXPECTED)
        self.assertEqual(set(MCP.TOOLSETS["full"]), set(MCP.TOOLS))

    def test_recipe_tools_are_full_only(self) -> None:
        self.assertLessEqual(RECIPE_TOOLS, set(self.names("full")))
        self.assertFalse(RECIPE_TOOLS & set(self.names("core")))
        self.assertFalse(RECIPE_TOOLS & set(self.names("readonly")))

    def test_full_is_the_default(self) -> None:
        os.environ.pop("CAMOUFOX_TOOLSET", None)
        self.assertEqual(
            [tool["name"] for tool in MCP.tools_list()["tools"]],
            list(MCP.TOOLS),
        )
        self.assertEqual(MCP.active_toolset()[0], "full")

    def test_empty_value_means_full(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "  "
        self.assertEqual(MCP.active_toolset()[0], "full")
        self.assertEqual(
            [tool["name"] for tool in MCP.tools_list()["tools"]],
            list(MCP.TOOLS),
        )

    def test_case_and_whitespace_are_ignored(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "  CoRe "
        self.assertEqual(MCP.active_toolset()[0], "core")

    def test_core_filter_is_exact_and_ordered(self) -> None:
        names = self.names("core")
        self.assertEqual(names, [name for name in MCP.TOOLS if name in CORE_EXPECTED])
        self.assertEqual(set(names), CORE_EXPECTED)
        for name in ("new_page", "list_pages", "eval_page", "screenshot_page",
                     "snapshot", "close_page", "wait_for", "session_list"):
            self.assertIn(name, names)

    def test_readonly_filter_is_exact_and_has_no_mutating_tool(self) -> None:
        names = self.names("readonly")
        self.assertEqual(set(names), READONLY_EXPECTED)
        self.assertEqual(names, [name for name in MCP.TOOLS if name in READONLY_EXPECTED])
        self.assertFalse(set(names) & MUTATING)
        for name in ("list_pages", "get_page_text", "snapshot", "capture_network",
                     "console_messages", "registry"):
            self.assertIn(name, names)

    def test_full_preserves_the_historical_order(self) -> None:
        self.assertEqual(self.names("full"), list(MCP.TOOLS))

    def test_unknown_toolset_breaks_tools_list(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "bogus"
        MCP.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        message = self.last()
        self.assertNotIn("result", message)
        self.assertEqual(message["error"]["code"], -32602)
        self.assertIn("CAMOUFOX_TOOLSET", message["error"]["message"])
        self.assertIn("bogus", message["error"]["message"])
        self.assertIn("full, core, readonly", message["error"]["message"])

    def test_unknown_toolset_breaks_tool_calls(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "bogus"
        MCP.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "list_pages", "arguments": {}},
        })
        message = self.last()
        self.assertEqual(message["error"]["code"], -32602)
        self.assertIn("CAMOUFOX_TOOLSET", message["error"]["message"])

    def test_unknown_tool_is_still_unknown(self) -> None:
        MCP.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "does_not_exist", "arguments": {}},
        })
        self.assertEqual(self.last()["error"]["code"], -32602)
        self.assertIn("unknown tool", self.last()["error"]["message"])

    def test_tool_outside_the_toolset_is_rejected_before_dispatch(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "core"

        def explode(message: dict, timeout: float = 90.0) -> dict:
            raise AssertionError("the daemon must not be called for a hidden tool")

        MCP.daemon = explode
        MCP.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "type_text", "arguments": {"text": "x"}},
        })
        message = self.last()
        self.assertEqual(message["error"]["code"], -32602)
        self.assertIn("type_text", message["error"]["message"])
        self.assertIn("core", message["error"]["message"])
        self.assertIn("CAMOUFOX_TOOLSET", message["error"]["message"])

    def test_allowed_tool_in_the_toolset_still_works(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "core"
        MCP.daemon = lambda message, timeout=90.0: {
            "ok": True, "pages": [], "active": None
        }
        MCP.handle({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "list_pages", "arguments": {}},
        })
        message = self.last()
        self.assertIn("result", message)
        self.assertFalse(message["result"]["isError"])
        text = message["result"]["content"][0]["text"]
        self.assertIn("0 pages", text)

    def test_readonly_list_has_no_screenshot_file_writer(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "readonly"
        MCP.handle({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "screenshot_page", "arguments": {"id": 1}},
        })
        self.assertEqual(self.last()["error"]["code"], -32602)
        self.assertIn("screenshot_page", self.last()["error"]["message"])


if __name__ == "__main__":
    unittest.main()
