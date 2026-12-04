"""Snapshot refs. Imports camoufox-session without starting it."""
import importlib.util
import unittest
from pathlib import Path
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
                "value": "v" * 50,
                "disabled": True,
                "bbox": [0, 0, 1, 1],
            },
            1,
        )
        self.assertEqual(len(field["value"]), 40)
        self.assertTrue(field["disabled"])
        self.assertEqual(field["epoch"], 1)

    def test_epoch_starts_at_zero(self) -> None:
        session = MOD.Session()
        self.assertEqual(session.ref_epoch, 0)
        self.assertEqual(MOD.bump_ref_epoch(session), 1)
        self.assertEqual(MOD.bump_ref_epoch(session), 2)


if __name__ == "__main__":
    unittest.main()
