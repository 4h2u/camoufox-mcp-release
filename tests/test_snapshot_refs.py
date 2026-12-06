"""Snapshot refs. Imports camoufox-session without starting it."""
import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_snapshot", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()

INJECTION = (
    'e1"]',
    "e1;alert(1)",
    "",
    "e1'",
    "e1\\",
    " e1",
    "e1 ",
    "E1",
    "e",
    "e123456",
    "ref=e1",
    "e1\n",
    "e1];document.querySelector('body')",
)


class EvalPage:
    def __init__(self, found: bool = True) -> None:
        self.found = found
        self.calls: list[object] = []

    def evaluate(self, script: str, arg: object = None) -> bool:
        self.calls.append(arg)
        return self.found


class RefHelperTests(unittest.TestCase):
    def test_valid_ref_accepts_only_e_plus_digits(self) -> None:
        self.assertTrue(MOD.valid_ref("e1"))
        self.assertTrue(MOD.valid_ref("e0"))
        self.assertTrue(MOD.valid_ref("e00001"))
        self.assertTrue(MOD.valid_ref("e99999"))
        self.assertFalse(MOD.valid_ref("e123456"))
        self.assertFalse(MOD.valid_ref(None))
        self.assertFalse(MOD.valid_ref(1))
        self.assertFalse(MOD.valid_ref("e1")) if False else None
        for ref in INJECTION:
            self.assertFalse(MOD.valid_ref(ref), ref)

    def test_ref_selector_is_a_quoted_attribute(self) -> None:
        self.assertEqual(MOD.ref_selector("e1"), '[data-camoufox-ref="e1"]')
        self.assertEqual(MOD.ref_selector("e12"), '[data-camoufox-ref="e12"]')
        for ref in INJECTION:
            with self.assertRaises(ValueError):
                MOD.ref_selector(ref)

    def test_resolve_ref_does_not_query_injections(self) -> None:
        page = EvalPage()
        for ref in INJECTION:
            selector, err = MOD.resolve_ref(page, ref)
            self.assertIsNone(selector)
            self.assertEqual(err, {"ok": False, "error": "invalid ref"})
            self.assertNotIn("alert", err["error"])
            self.assertNotIn('"', err["error"])
        self.assertEqual(page.calls, [])

    def test_resolve_ref_stale_uses_safe_selector(self) -> None:
        page = EvalPage(found=False)
        selector, err = MOD.resolve_ref(page, "e2")
        self.assertIsNone(selector)
        self.assertEqual(err, {"ok": False, "error": "stale ref: take a new snapshot"})
        self.assertEqual(page.calls, ['[data-camoufox-ref="e2"]'])

    def test_resolve_ref_hit(self) -> None:
        page = EvalPage(found=True)
        selector, err = MOD.resolve_ref(page, "e9")
        self.assertEqual(selector, '[data-camoufox-ref="e9"]')
        self.assertIsNone(err)

    def test_normalize_name(self) -> None:
        self.assertEqual(MOD.normalize_name("  a \t\n b  "), "a b")
        self.assertEqual(MOD.normalize_name("x" * 90), "x" * 80)
        self.assertEqual(len(MOD.normalize_name("  " + "y" * 100)), 80)
        self.assertEqual(MOD.normalize_name(""), "")
        self.assertEqual(MOD.normalize_name("   "), "")
        self.assertEqual(MOD.normalize_name(None), "")

    def test_role_for_tag(self) -> None:
        self.assertEqual(MOD.role_for_tag("a"), "link")
        self.assertEqual(MOD.role_for_tag("BUTTON"), "button")
        self.assertEqual(MOD.role_for_tag("input"), "textbox")
        self.assertEqual(MOD.role_for_tag("select"), "combobox")
        self.assertEqual(MOD.role_for_tag("textarea"), "textbox")
        self.assertEqual(MOD.role_for_tag("summary"), "button")
        self.assertEqual(MOD.role_for_tag("details"), "group")
        self.assertEqual(MOD.role_for_tag("div"), "")
        self.assertEqual(MOD.role_for_tag("label"), "")
        self.assertEqual(MOD.role_for_tag(""), "")
        self.assertEqual(MOD.role_for_tag(None), "")

    def test_limits(self) -> None:
        self.assertEqual(MOD.snapshot_limits({}), (300, 32))
        self.assertEqual(MOD.snapshot_limits({"max_nodes": 900, "max_depth": 3}), (800, 3))
        self.assertEqual(MOD.snapshot_limits({"max_nodes": 1, "max_depth": 1000}), (1, 256))
        err = MOD.snapshot_limits({"max_nodes": True})
        self.assertEqual(err["ok"], False)
        self.assertIn("integer", err["error"])
        err = MOD.snapshot_limits({"max_depth": "12"})
        self.assertIn("integer", err["error"])
        err = MOD.snapshot_limits({"max_nodes": 0})
        self.assertEqual(err["ok"], False)

    def test_public_node_uses_helpers(self) -> None:
        node = MOD._public_node(
            {
                "ref": "e1",
                "tag": "BUTTON",
                "role": "",
                "name": "  Save\n now  ",
                "disabled": False,
                "bbox": [10, 20, 30, 40],
                "value": "nope",
            },
            7,
        )
        self.assertEqual(node["name"], "Save now")
        self.assertEqual(node["role"], "button")
        self.assertEqual(node["tag"], "button")
        self.assertEqual(node["epoch"], 7)
        self.assertEqual(node["bbox"], [10, 20, 30, 40])
        self.assertNotIn("value", node)
        self.assertIsNone(MOD._public_node({"ref": 'e1"]', "tag": "a"}, 0))

        field = MOD._public_node(
            {
                "ref": "e2",
                "tag": "input",
                "name": "q",
                "secret": False,
                "value_present": True,
                "value_len": 50,
                "disabled": True,
                "bbox": [0, 0, 1, 1],
            },
            1,
        )
        self.assertNotIn("value", field)
        self.assertTrue(field["value_present"])
        self.assertEqual(field["value_len"], 50)
        self.assertTrue(field["disabled"])
        self.assertEqual(field["epoch"], 1)

    def test_public_node_marks_editable_and_name_source(self) -> None:
        node = MOD._public_node(
            {"ref": "e3", "tag": "div", "role": "textbox", "name": "draft",
             "name_source": "text", "editable": True},
            1,
        )
        self.assertEqual(node["name_source"], "text")
        self.assertTrue(node["editable"])
        self.assertEqual(node["name"], "draft")

    def test_epoch_starts_at_zero(self) -> None:
        session = MOD.Session()
        self.assertEqual(session.ref_epoch, 0)
        self.assertEqual(MOD.bump_ref_epoch(session), 1)
        self.assertEqual(MOD.bump_ref_epoch(session), 2)


class FormValueTests(unittest.TestCase):
    """A snapshot must never carry a form value (password, CSRF, typed text)."""

    def test_text_field_returns_presence_and_length_only(self) -> None:
        node = MOD._public_node(
            {
                "ref": "e1", "tag": "input", "name": "email", "secret": False,
                "value_present": True, "value_len": 7,
                "value": "a@b.co",  # a stale/leaky producer must not win
            },
            1,
        )
        self.assertNotIn("value", node)
        self.assertEqual(node["value_present"], True)
        self.assertEqual(node["value_len"], 7)

    def test_password_field_has_no_value_and_no_length(self) -> None:
        node = MOD._public_node(
            {
                "ref": "e2", "tag": "input", "name": "password", "secret": True,
                "value_present": True, "value_len": 11,
                "value": "hunter2",
            },
            1,
        )
        self.assertNotIn("value", node)
        self.assertNotIn("value_len", node)
        self.assertNotIn("value_present", node)
        self.assertTrue(node["sensitive"])

    def test_hidden_field_is_treated_as_secret(self) -> None:
        node = MOD._public_node(
            {"ref": "e3", "tag": "input", "name": "csrf", "secret": True}, 1
        )
        self.assertTrue(node["sensitive"])
        self.assertNotIn("value_len", node)

    def test_empty_text_field_is_not_present(self) -> None:
        node = MOD._public_node(
            {"ref": "e4", "tag": "input", "secret": False,
             "value_present": False, "value_len": 0},
            1,
        )
        self.assertFalse(node["value_present"])
        self.assertEqual(node["value_len"], 0)

    def test_snapshot_js_never_returns_a_value(self) -> None:
        self.assertNotIn("value:", MOD.SNAPSHOT_JS)
        self.assertNotIn("value :", MOD.SNAPSHOT_JS)
        self.assertIn("value_present", MOD.SNAPSHOT_JS)
        # The only reads of el.value are the presence computation.
        self.assertIn("String(el.value || '')", MOD.SNAPSHOT_JS)


class FrameElementTests(unittest.TestCase):
    """frames_dom sanitizes in Python as well, even if the JS regressed."""

    def test_value_key_is_dropped(self) -> None:
        item = MOD._public_frame_element(
            {"tag": "input", "type": "text", "name": "q",
             "value": "typed text", "value_present": True, "value_len": 10}
        )
        self.assertNotIn("value", item)
        self.assertEqual(item["value_len"], 10)
        self.assertTrue(item["value_present"])

    def test_password_element_keeps_no_length(self) -> None:
        item = MOD._public_frame_element(
            {"tag": "input", "type": "password", "secret": True,
             "value": "hunter2", "value_present": True, "value_len": 7}
        )
        self.assertNotIn("value", item)
        self.assertNotIn("value_len", item)
        self.assertNotIn("value_present", item)
        self.assertTrue(item["sensitive"])

    def test_non_form_element_passes_through(self) -> None:
        item = MOD._public_frame_element({"tag": "button", "name": "Save"})
        self.assertEqual(item, {"tag": "button", "name": "Save"})

    def test_frames_js_does_not_use_value_as_name(self) -> None:
        source = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"
        text = source.read_text(encoding="utf-8")
        self.assertNotIn("(el.innerText||el.value", text)
        self.assertNotIn("el.innerText||el.value", text)


class FrameElementWhitelistTests(unittest.TestCase):
    """Only whitelisted keys leave the daemon for a frame element."""

    def test_foreign_keys_are_dropped(self) -> None:
        item = MOD._public_frame_element(
            {
                "tag": "input",
                "type": "password",
                "name": "pw",
                "password": "x",
                "value2": "geheim",
                "value": "geheim",
                "value_present": True,
                "value_len": 5,
            }
        )
        self.assertEqual(item["sensitive"], True)
        self.assertTrue(item["secret"])
        self.assertNotIn("value", item)
        self.assertNotIn("value2", item)
        self.assertNotIn("password", item)
        self.assertNotIn("value_len", item)
        self.assertNotIn("value_present", item)

    def test_text_field_keeps_presence_and_length_only(self) -> None:
        item = MOD._public_frame_element(
            {"tag": "input", "type": "text", "name": "q",
             "value2": "geheim", "value_present": True, "value_len": 6}
        )
        self.assertNotIn("value2", item)
        self.assertTrue(item["value_present"])
        self.assertEqual(item["value_len"], 6)

    def test_unknown_coordinates_are_ignored(self) -> None:
        item = MOD._public_frame_element(
            {"tag": "button", "x": "10", "y": 20.4, "w": 3, "h": 4, "data": "x"}
        )
        self.assertNotIn("x", item)
        self.assertEqual(item["y"], 20)
        self.assertNotIn("data", item)


class FrameDomReplyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._page_for = MOD._page_for
        self._match_frames = MOD._match_frames
        frame = FrameStub()
        page = SimpleNamespace()
        MOD._page_for = lambda session, msg: (1, page)
        MOD._match_frames = lambda page, msg: [frame]
        self.frame = frame

    def tearDown(self) -> None:
        MOD._page_for = self._page_for
        MOD._match_frames = self._match_frames

    def test_reply_has_no_values_and_sanitized_url(self) -> None:
        reply = MOD.cmd_frames_dom(SimpleNamespace(), {"id": 1})
        self.assertTrue(reply["ok"])
        text = repr(reply)
        self.assertNotIn("geheim", text)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("value2", text)
        self.assertNotIn("u:p@", reply["frames"][0]["url"])
        self.assertNotIn("token=abc", reply["frames"][0]["url"])
        elements = reply["frames"][0]["elements"]
        password = next(item for item in elements if item.get("type") == "password")
        self.assertTrue(password["sensitive"])
        self.assertNotIn("value_len", password)
        text_field = next(item for item in elements if item.get("name") == "search")
        self.assertEqual(text_field["value_len"], 6)
        self.assertNotIn("value", text_field)


class FrameStub:
    url = "https://u:p@ex.example/frame?token=abc#frag"

    def __init__(self) -> None:
        self.name = "frame"

    def evaluate(self, script: str) -> list[dict]:
        return [
            {"tag": "input", "type": "password", "name": "pw", "secret": True,
             "password": "hunter2", "value2": "geheim", "value_len": 7},
            {"tag": "input", "type": "text", "name": "search", "secret": False,
             "value": "geheim", "value2": "geheim", "value_present": True,
             "value_len": 6},
        ]


class SnapshotReplyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._page_for = MOD._page_for
        MOD._page_for = lambda session, msg: (1, SnapshotPage())

    def tearDown(self) -> None:
        MOD._page_for = self._page_for

    def test_url_and_nodes_are_sanitized(self) -> None:
        reply = MOD.cmd_snapshot(SimpleNamespace(), {"id": 1})
        self.assertTrue(reply["ok"])
        self.assertNotIn("u:p@", reply["url"])
        self.assertNotIn("token=abc", reply["url"])
        node = reply["nodes"][0]
        self.assertNotIn("value", node)
        self.assertEqual(node["value_len"], 4)


class SnapshotPage:
    url = "https://u:p@ex.example/page?token=abc"

    def evaluate(self, script: str, arg: object = None) -> dict:
        return {
            "truncated": False,
            "nodes": [
                {"ref": "e1", "tag": "input", "name": "q", "secret": False,
                 "value_present": True, "value_len": 4, "value": "geheim",
                 "value2": "geheim"},
            ],
        }

    def title(self) -> str:
        return "Example"


if __name__ == "__main__":
    unittest.main()
