"""The ``verify`` daemon command and masked read-back.

No browser: the fake page answers the three fixed verification scripts and
records nothing else.
"""

import importlib.util
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_session_verify", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_session()


class FakePage:
    def __init__(self, url: str = "https://example.test/done") -> None:
        self.url = url
        self.page_text = "Welcome back, the order is confirmed."
        self.selector_counts = {"#done": 1, "#missing": 0, "#bad": -1}
        self.fields: dict[str, dict[str, object]] = {}

    def title(self) -> str:
        return "Fake"

    def on(self, _event: str, _handler: object) -> None:
        pass

    def evaluate(self, script: str, arg: object = None) -> object:
        if script == MOD.VERIFY_SELECTOR_JS:
            return self.selector_counts.get(str(arg), 0)
        if script == MOD.VERIFY_TEXT_JS:
            return str(arg) in self.page_text
        if script == MOD.VERIFY_FIELD_JS:
            assert isinstance(arg, dict)
            selector = str(arg.get("selector") or "")
            return self.fields.get(selector, {"found": False})
        return None


class FakeContext:
    def __init__(self, page: FakePage) -> None:
        self.pages = [page]

    def on(self, *_args: object) -> None:
        pass


def make_session(page: FakePage) -> Any:
    session = MOD.Session()
    session.context = FakeContext(page)
    session.contexts["default"] = MOD.ContextState("default", "default", session.context)
    return session


class VerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.page = FakePage()
        self.session = make_session(self.page)

    def test_success_has_required_contract(self) -> None:
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1,
            "url_substr": "/done", "selector": "#done", "text": "order is confirmed",
        })
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["matched"])
        self.assertIn("expected", reply)
        self.assertIn("actual", reply)
        self.assertEqual(reply["actual"]["selector_count"], 1)
        self.assertTrue(reply["actual"]["text_found"])
        self.assertTrue(reply["checks"]["url"]["matched"])

    def test_url_mismatch_is_a_result_not_an_error(self) -> None:
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1, "url_substr": "/login",
        })
        self.assertFalse(reply["ok"])
        self.assertFalse(reply["matched"])
        self.assertNotIn("error", reply)
        self.assertEqual(reply["expected"]["url_substr"], "/login")
        self.assertEqual(reply["checks"]["url"]["matched"], False)

    def test_selector_and_text_mismatch(self) -> None:
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1, "selector": "#missing", "text": "not there",
        })
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["checks"]["selector"]["actual"], 0)
        self.assertFalse(reply["actual"]["text_found"])

    def test_invalid_selector_is_an_error(self) -> None:
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1, "selector": "#bad",
        })
        self.assertEqual(reply["error"], "invalid selector")
        self.assertFalse(reply["ok"])

    def test_requires_at_least_one_check(self) -> None:
        reply = MOD.cmd_verify(self.session, {"cmd": "verify", "id": 1})
        self.assertFalse(reply["ok"])
        self.assertIn("url_substr", reply["error"])

    def test_url_in_reply_is_redacted(self) -> None:
        self.page.url = "https://example.test/done?token=supersecret"
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1, "url_substr": "token=supersecret",
        })
        self.assertTrue(reply["ok"])
        self.assertNotIn("supersecret", reply["actual"]["url"])
        self.assertNotIn("supersecret", reply["expected"]["url_substr"])
        self.assertIn("token=<redacted>", reply["actual"]["url"])


class ReadBackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.page = FakePage()
        self.session = make_session(self.page)
        self.page.fields = {
            "#email": {
                "found": True, "tag": "input", "type": "email", "name": "email",
                "secret": False, "value_present": True, "value_len": 7,
                "disabled": False, "checked": None,
            },
            "#password": {
                "found": True, "tag": "input", "type": "password", "name": "password",
                "secret": True, "value_present": True, "value_len": 11,
                "disabled": False, "checked": None,
            },
        }

    def test_read_back_is_masked_and_never_returns_values(self) -> None:
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1, "read_back": ["#email", "#password"],
        })
        self.assertTrue(reply["ok"], reply)
        fields = reply["actual"]["read_back"]
        self.assertEqual(len(fields), 2)
        for field in fields:
            self.assertNotIn("value", field)
            self.assertEqual(field["masked"], "***")
            self.assertTrue(field["value_present"])
        email, password = fields
        self.assertEqual(email["value_len"], 7)
        self.assertNotIn("value_len", password)
        self.assertTrue(password["sensitive"])
        self.assertNotIn("hunter2", str(reply))

    def test_read_back_dict_targets(self) -> None:
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1,
            "read_back": [{"selector": "#email"}],
        })
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["actual"]["read_back"][0]["for"], "#email")

    def test_missing_read_back_field_fails_verification(self) -> None:
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1, "read_back": ["#unknown"],
        })
        self.assertFalse(reply["ok"])
        self.assertFalse(reply["actual"]["read_back"][0]["found"])

    def test_empty_read_back_list_is_rejected(self) -> None:
        reply = MOD.cmd_verify(self.session, {
            "cmd": "verify", "id": 1, "read_back": [],
        })
        self.assertFalse(reply["ok"])
        self.assertIn("read_back", reply["error"])


if __name__ == "__main__":
    unittest.main()
