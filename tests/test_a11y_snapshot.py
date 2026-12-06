"""Tests for the compact accessibility outline and its snapshot tool path.

The outline is built from the existing daemon snapshot reply, so no browser or
daemon is needed.  ``format="dom"`` must stay byte-for-byte the historical
answer; only ``format="a11y"`` is new.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
A11Y_PATH = ROOT / "opt" / "connect" / "a11y_snapshot.py"
MCP_PATH = ROOT / "opt" / "connect" / "camoufox-mcp.py"


def load_path(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


A11Y: Any = load_path("camoufox_a11y_snapshot", A11Y_PATH)
MCP: Any = load_path("camoufox_mcp_a11y", MCP_PATH)


def snapshot_reply(nodes: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    reply = {
        "ok": True,
        "id": 1,
        "url": "https://example.test/form",
        "title": "Sign in",
        "count": len(nodes),
        "epoch": 3,
        "truncated": False,
        "nodes": nodes,
    }
    reply.update(extra)
    return reply


NODES = [
    {"ref": "e1", "tag": "button", "role": "button", "name": "Save",
     "bbox": [4, 8, 40, 20], "epoch": 3, "disabled": False},
    {"ref": "e2", "tag": "input", "role": "textbox", "name": "Email",
     "bbox": [], "epoch": 3, "disabled": False,
     "value_present": True, "value_len": 12},
    {"ref": "e3", "tag": "input", "role": "textbox", "name": "Password",
     "bbox": [], "epoch": 3, "disabled": False,
     "sensitive": True, "value_present": True, "value_len": 9},
]


class OutlineTests(unittest.TestCase):
    def test_roles_names_refs_and_states(self) -> None:
        text = A11Y.build_outline(snapshot_reply(NODES))
        lines = text.splitlines()
        self.assertEqual(lines[0], "a11y snapshot: 3 elements")
        self.assertIn("title: Sign in", lines)
        self.assertIn("url: https://example.test/form", lines)
        self.assertIn('[e1] button "Save"', lines)
        self.assertIn('[e2] textbox "Email" value_present value_len=12', lines)

    def test_password_field_has_no_value_or_length(self) -> None:
        text = A11Y.build_outline(snapshot_reply(NODES))
        line = next(line for line in text.splitlines() if line.startswith("[e3]"))
        self.assertEqual(line, '[e3] textbox "Password" sensitive')
        self.assertNotIn("value_len", line)
        self.assertNotIn("value_present", line)

    def test_unknown_node_members_are_not_copied(self) -> None:
        node = {
            "ref": "e4",
            "role": "textbox",
            "name": "Card",
            "value": "4111111111111111",
            "token": "abc123",
            "password": "hunter2",
            "haspopup": "menu",
            "checked": "yes",
        }
        text = A11Y.build_outline(snapshot_reply([node]))
        for secret in ("4111111111111111", "abc123", "hunter2"):
            self.assertNotIn(secret, text)
        self.assertNotIn("haspopup", text)
        self.assertNotIn("checked", text)

    def test_select_and_editable_content_is_never_a_name(self) -> None:
        nodes = [
            {"ref": "e1", "tag": "select", "role": "combobox",
             "name": "Secret option text", "name_source": "text"},
            {"ref": "e2", "tag": "textarea", "role": "textbox",
             "name": "typed draft", "name_source": "text"},
            {"ref": "e3", "tag": "div", "role": "textbox",
             "name": "contenteditable body", "name_source": "text",
             "editable": True},
        ]
        text = A11Y.build_outline(snapshot_reply(nodes))
        for secret in ("Secret option text", "typed draft", "contenteditable body"):
            self.assertNotIn(secret, text)
        self.assertIn('[e1] combobox ""', text)
        self.assertIn('[e2] textbox ""', text)
        self.assertIn('[e3] textbox ""', text)

    def test_attribute_name_on_a_select_survives(self) -> None:
        node = {"ref": "e4", "tag": "select", "role": "combobox",
                "name": "Country", "name_source": "attribute"}
        text = A11Y.build_outline(snapshot_reply([node]))
        self.assertIn('[e4] combobox "Country"', text)

    def test_editable_tag_without_source_is_still_stripped(self) -> None:
        node = {"ref": "e5", "tag": "div", "role": "textbox",
                "name": "old daemon text", "editable": True}
        text = A11Y.build_outline(snapshot_reply([node]))
        self.assertNotIn("old daemon text", text)
        self.assertIn('[e5] textbox ""', text)

    def test_custom_textbox_without_source_is_stripped(self) -> None:
        node = {"ref": "e6", "tag": "div", "role": "textbox",
                "name": "custom editable body"}
        text = A11Y.build_outline(snapshot_reply([node]))
        self.assertNotIn("custom editable body", text)
        self.assertIn('[e6] textbox ""', text)

    def test_empty_snapshot(self) -> None:
        text = A11Y.build_outline(snapshot_reply([]))
        self.assertIn("0 elements", text)
        self.assertIn("(no accessible elements)", text)
        self.assertNotIn("[e", text)

    def test_non_dict_reply_is_an_empty_outline(self) -> None:
        for value in (None, [], "nope", 7):
            text = A11Y.build_outline(value)
            self.assertIn("0 elements", text)

    def test_nodes_without_a_valid_ref_are_skipped(self) -> None:
        nodes = [
            {"ref": "e1", "role": "button", "name": "ok"},
            {"ref": "not-a-ref", "role": "button", "name": "bad"},
            {"ref": "e123456", "role": "button", "name": "too-long"},
            {"role": "button", "name": "missing"},
            "not-a-node",
        ]
        text = A11Y.build_outline(snapshot_reply(nodes))
        self.assertIn('[e1] button "ok"', text)
        for bad in ("bad", "too-long", "missing", "not-a-node"):
            self.assertNotIn(bad, text)
        self.assertIn("1 elements", text)

    def test_name_is_single_line_and_quoted(self) -> None:
        node = {"ref": "e9", "role": "button", "name": 'Say "hi"\nnow'}
        text = A11Y.build_outline(snapshot_reply([node]))
        self.assertIn('[e9] button "Say \\"hi\\" now"', text)
        self.assertEqual(len([line for line in text.splitlines() if line.startswith("[e9]")]), 1)

    def test_role_falls_back_to_generic(self) -> None:
        node = {"ref": "e5", "role": "!!!", "name": ""}
        text = A11Y.build_outline(snapshot_reply([node]))
        self.assertIn('[e5] generic ""', text)

    def test_boolean_states_only_copy_known_true_values(self) -> None:
        node = {"ref": "e6", "role": "checkbox", "name": "Agree",
                "checked": True, "disabled": False, "selected": True}
        text = A11Y.build_outline(snapshot_reply([node]))
        line = next(line for line in text.splitlines() if line.startswith("[e6]"))
        self.assertIn("checked", line)
        self.assertIn("selected", line)
        self.assertNotIn("disabled", line)

    def test_heading_level_is_reported_in_range(self) -> None:
        good = {"ref": "e7", "role": "heading", "name": "Title", "level": 2}
        bad = {"ref": "e8", "role": "heading", "name": "Title", "level": 99}
        text = A11Y.build_outline(snapshot_reply([good, bad]))
        self.assertIn('[e7] heading "Title" level=2', text)
        self.assertNotIn("level=99", text)

    def test_frame_and_shadow_markers(self) -> None:
        node = {"ref": "e10", "role": "link", "name": "Home",
                "frame_index": 1, "shadow": True}
        text = A11Y.build_outline(snapshot_reply([node]))
        self.assertIn('[e10] link "Home" frame=1 shadow-root', text)

    def test_truncated_snapshot_is_marked(self) -> None:
        text = A11Y.build_outline(snapshot_reply(NODES, truncated=True))
        self.assertIn("node limit reached", text)


class SnapshotToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.reply = snapshot_reply(NODES)
        self.calls: list[dict] = []
        self._daemon = MCP.daemon
        self._tmp = tempfile.TemporaryDirectory()
        self._env = mock.patch.dict(
            os.environ,
            {"CAMOUFOX_HOME": self._tmp.name, "CAMOUFOX_TOOLSET": "full"},
        )
        self._env.start()

        def fake_daemon(message: dict, timeout: float = 90.0) -> dict:
            self.calls.append(message)
            return self.reply

        MCP.daemon = fake_daemon

    def tearDown(self) -> None:
        MCP.daemon = self._daemon
        self._env.stop()
        self._tmp.cleanup()

    def test_dom_is_the_default_and_unchanged(self) -> None:
        default = MCP.snapshot_page({"id": 1})
        explicit = MCP.snapshot_page({"id": 1, "format": "dom"})
        self.assertEqual(default, explicit)
        parsed = json.loads(default["content"][0]["text"])
        self.assertEqual(parsed["nodes"], NODES)
        self.assertFalse(default["isError"])

    def test_schema_exposes_the_format_enum(self) -> None:
        tool = next(
            item for item in MCP.tools_list()["tools"] if item["name"] == "snapshot"
        )
        prop = tool["inputSchema"]["properties"]["format"]
        self.assertEqual(prop["enum"], ["dom", "a11y"])
        self.assertEqual(prop["default"], "dom")

    def test_a11y_returns_an_outline(self) -> None:
        result = MCP.snapshot_page({"id": 1, "format": "a11y"})
        text = result["content"][0]["text"]
        self.assertTrue(text.startswith("a11y snapshot: 3 elements"))
        self.assertIn('[e1] button "Save"', text)
        self.assertFalse(result["isError"])
        self.assertNotIn('"nodes"', text)

    def test_format_is_not_forwarded_to_the_daemon(self) -> None:
        MCP.snapshot_page({"id": 1, "format": "a11y"})
        self.assertEqual(self.calls[-1]["cmd"], "snapshot")
        self.assertNotIn("format", self.calls[-1])

    def test_unknown_format_is_rejected(self) -> None:
        for value in ("xml", "", None, 1):
            with self.assertRaises(ValueError, msg=repr(value)):
                MCP.snapshot_page({"id": 1, "format": value})
        self.assertEqual(self.calls, [])

    def test_a11y_error_reply_is_a_tool_error(self) -> None:
        MCP.daemon = lambda message, timeout=90.0: {
            "ok": False, "id": 1, "error": "stale ref: take a new snapshot"
        }
        result = MCP.snapshot_page({"id": 1, "format": "a11y"})
        self.assertTrue(result["isError"])
        self.assertIn("stale ref", result["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
