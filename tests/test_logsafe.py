"""Tests for ``opt/connect/logsafe.py`` (no browser, no daemon)."""

import importlib.util
import unittest
from pathlib import Path
from typing import Any

MODULE_PATH = Path(__file__).resolve().parents[1] / "opt" / "connect" / "logsafe.py"


def load_logsafe() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_logsafe", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MODULE_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_logsafe()
STRIP = MOD.strip_control_sequences


class StripControlSequenceTests(unittest.TestCase):
    def test_osc_title_with_bel(self) -> None:
        self.assertEqual(STRIP("\x1b]0;evil title\x07hello"), "hello")

    def test_osc_with_st_terminator(self) -> None:
        self.assertEqual(STRIP("a\x1b]2;tab title\x1b\\b"), "ab")

    def test_unterminated_osc_is_dropped(self) -> None:
        self.assertEqual(STRIP("before\x1b]0;never ends"), "before")

    def test_csi_colour(self) -> None:
        self.assertEqual(STRIP("\x1b[31mred\x1b[0m text"), "red text")
        self.assertEqual(STRIP("\x1b[1;32mok\x1b[m"), "ok")

    def test_dcs_sos_pm_apc(self) -> None:
        samples = [
            "a\x1bP1;2;3qpayload\x1b\\b",
            "a\x1bXpayload\x1b\\b",
            "a\x1b^payload\x1b\\b",
            "a\x1b_payload\x1b\\b",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(STRIP(sample), "ab")

    def test_two_character_escape(self) -> None:
        self.assertEqual(STRIP("a\x1b7b"), "ab")
        self.assertEqual(STRIP("a\x1b(Bb"), "ab")

    def test_c0_and_c1(self) -> None:
        self.assertEqual(STRIP("a\x00\x07\x08\x0bb\x0cc\x7fd\x85e\x9bf"), "abcdef")

    def test_carriage_return_is_dropped(self) -> None:
        self.assertEqual(STRIP("line1\r\nline2"), "line1\nline2")

    def test_keeps_newline_and_tab(self) -> None:
        self.assertEqual(STRIP("a\tb\nc"), "a\tb\nc")

    def test_unicode_line_separators(self) -> None:
        self.assertEqual(STRIP("a\u2028b\u2029c"), "a\nb\nc")

    def test_plain_text_unchanged(self) -> None:
        text = "Hallo Welt — 100 % / ? & <tag> \"quote\""
        self.assertEqual(STRIP(text), text)

    def test_idempotent(self) -> None:
        raw = "\x1b]0;x\x07\x1b[31mred\x1b[0m\u2028next\x00"
        once = STRIP(raw)
        self.assertEqual(STRIP(once), once)

    def test_non_string_input(self) -> None:
        self.assertEqual(STRIP(None), "")
        self.assertEqual(STRIP(123), "123")
        self.assertEqual(STRIP(""), "")


class StripObjectTests(unittest.TestCase):
    def test_nested_strings_are_stripped_without_mutation(self) -> None:
        raw = {"text": "\x1b[31mred\x1b[0m", "list": ["\x1b]0;x\x07y"]}
        out = MOD.strip_control_sequences_obj(raw)
        self.assertEqual(out, {"text": "red", "list": ["y"]})
        self.assertEqual(raw["text"], "\x1b[31mred\x1b[0m")

    def test_dict_keys_are_stripped(self) -> None:
        raw = {
            "\x1b]0;evil\x07key": "value",
            "nested": {"\x1b[31mred\x1b[0m": 1},
        }
        out = MOD.strip_control_sequences_obj(raw)
        self.assertEqual(out, {"key": "value", "nested": {"red": 1}})
        self.assertIn("\x1b", next(iter(raw)))

    def test_depth_limit_is_not_a_raw_bypass(self) -> None:
        raw: dict = {"payload": "\x1b]0;evil\x07"}
        for _ in range(MOD._MAX_DEPTH + 2):
            raw = {"nested": raw}
        out = MOD.strip_control_sequences_obj(raw)
        rendered = repr(out)
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\x07", rendered)
        self.assertIn("<max-depth>", rendered)

    def test_non_string_leaves_are_unchanged(self) -> None:
        raw = {"n": 1, "ok": True, "none": None, "f": 1.5}
        self.assertEqual(MOD.strip_control_sequences_obj(raw), raw)


if __name__ == "__main__":
    unittest.main()
