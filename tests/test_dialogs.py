"""Dialog policy. Imports camoufox-session without starting it."""
import importlib.util
import json
import os
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_dialogs", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()


class StubDialog:
    def __init__(self, kind: str, message: str = "msg") -> None:
        self.type = kind
        self.message = message
        self.calls: list[tuple] = []

    def accept(self, prompt_text: str | None = None) -> None:
        self.calls.append(("accept", prompt_text))

    def dismiss(self) -> None:
        self.calls.append(("dismiss",))


class DialogActionTests(unittest.TestCase):
    def test_matrix(self) -> None:
        cases = [
            ("auto", "alert", "accept"),
            ("auto", "beforeunload", "accept"),
            ("auto", "confirm", "dismiss"),
            ("auto", "prompt", "dismiss"),
            ("auto", "mystery", "dismiss"),
            ("gate", "alert", "gate"),
            ("gate", "beforeunload", "gate"),
            ("gate", "confirm", "gate"),
            ("gate", "prompt", "gate"),
            ("gate", "mystery", "gate"),
        ]
        for policy, kind, expected in cases:
            with self.subTest(policy=policy, kind=kind):
                self.assertEqual(MOD.dialog_action(policy, kind), expected)

    def test_unknown_policy_does_not_gate(self) -> None:
        self.assertEqual(MOD.dialog_action("typo", "confirm"), "dismiss")
        self.assertEqual(MOD.dialog_action("", "alert"), "accept")


class StubDialogTests(unittest.TestCase):
    def test_accept_and_dismiss_calls(self) -> None:
        session = MOD.Session()
        session.dialog_policy = "auto"
        page = object()

        alert = StubDialog("alert", "hello")
        self.assertEqual(MOD.handle_page_dialog(session, page, alert), "accept")
        self.assertEqual(alert.calls, [("accept", None)])
        self.assertIsNone(session.pending_dialog)
        self.assertEqual(session.dialog_log[-1]["action"], "accept")
        self.assertEqual(session.dialog_log[-1]["type"], "alert")
        self.assertEqual(session.dialog_log[-1]["message"], "hello")

        confirm = StubDialog("confirm", "sure?")
        self.assertEqual(MOD.handle_page_dialog(session, page, confirm), "dismiss")
        self.assertEqual(confirm.calls, [("dismiss",)])

        prompt = StubDialog("prompt", "name?")
        self.assertEqual(MOD.handle_page_dialog(session, page, prompt), "dismiss")
        self.assertEqual(prompt.calls, [("dismiss",)])

        unknown = StubDialog("mystery", "x")
        self.assertEqual(MOD.handle_page_dialog(session, page, unknown), "dismiss")
        self.assertEqual(unknown.calls, [("dismiss",)])

        session.dialog_policy = "gate"
        parked = StubDialog("confirm", "stay?")
        self.assertEqual(MOD.handle_page_dialog(session, page, parked), "gate")
        self.assertEqual(parked.calls, [])
        self.assertIs(session.pending_dialog["dialog"], parked)
        self.assertEqual(session.pending_dialog["type"], "confirm")
        self.assertEqual(session.pending_dialog["message"], "stay?")

        accepted = MOD.cmd_dialog_accept(session, {"prompt_text": "Ada"})
        self.assertTrue(accepted["ok"])
        self.assertEqual(parked.calls, [("accept", "Ada")])
        self.assertIsNone(session.pending_dialog)
        self.assertEqual(session.dialog_log[-1]["action"], "accept")

        again = StubDialog("alert", "again")
        session.pending_dialog = {
            "dialog": again,
            "page_id": 4,
            "type": "alert",
            "message": "again",
        }
        dismissed = MOD.cmd_dialog_dismiss(session, {})
        self.assertTrue(dismissed["ok"])
        self.assertEqual(again.calls, [("dismiss",)])
        self.assertIsNone(session.pending_dialog)
        self.assertEqual(dismissed["page_id"], 4)
        self.assertEqual(session.dialog_log[-1]["action"], "dismiss")

    def test_accept_without_text_calls_accept_bare(self) -> None:
        session = MOD.Session()
        stub = StubDialog("prompt", "name?")
        session.pending_dialog = {
            "dialog": stub,
            "page_id": 1,
            "type": "prompt",
            "message": "name?",
        }
        reply = MOD.cmd_dialog_accept(session, {})
        self.assertTrue(reply["ok"])
        self.assertEqual(stub.calls, [("accept", None)])

    def test_failed_answer_keeps_pending(self) -> None:
        class Boom:
            type = "alert"
            message = "nope"

            def accept(self, prompt_text: str | None = None) -> None:
                raise RuntimeError("already closed")

            def dismiss(self) -> None:
                raise RuntimeError("already closed")

        session = MOD.Session()
        dialog = Boom()
        session.pending_dialog = {
            "dialog": dialog,
            "page_id": 1,
            "type": "alert",
            "message": "nope",
        }
        reply = MOD.cmd_dialog_accept(session, {})
        self.assertFalse(reply["ok"])
        self.assertIs(session.pending_dialog["dialog"], dialog)
        reply = MOD.cmd_dialog_dismiss(session, {})
        self.assertFalse(reply["ok"])
        self.assertIs(session.pending_dialog["dialog"], dialog)


class DispatchGateTests(unittest.TestCase):
    def test_blocks_other_commands_and_answers(self) -> None:
        session = MOD.Session()
        stub = StubDialog("confirm", "sure?")
        session.pending_dialog = {
            "dialog": stub,
            "page_id": 2,
            "type": "confirm",
            "message": "sure?",
        }
        blocked = MOD._dispatch(session, b'{"cmd":"goto","url":"https://example.com"}\n')
        self.assertEqual(
            blocked,
            {
                "ok": False,
                "error": "dialog open: confirm: sure?; use dialog-accept/dialog-dismiss",
            },
        )
        self.assertEqual(stub.calls, [])
        probe = MOD._dispatch(session, b'{"cmd":"probe","op":"nope"}\n')
        self.assertNotIn("dialog open", str(probe.get("error")))
        listed = MOD._dispatch(session, b'{"cmd":"list"}\n')
        self.assertNotIn("dialog open", str(listed.get("error")))
        dismissed = MOD._dispatch(session, b'{"cmd":"dialog-dismiss"}\n')
        self.assertTrue(dismissed["ok"])
        self.assertEqual(stub.calls, [("dismiss",)])
        self.assertIsNone(session.pending_dialog)
        after = MOD._dispatch(session, b'{"cmd":"dialog-accept"}\n')
        self.assertEqual(after, {"ok": False, "error": "no dialog open"})


class ProbeDialogTests(unittest.TestCase):
    def test_health_exposes_dialog_state_without_dialog_object(self) -> None:
        session = MOD.Session()
        session.dialog_policy = "gate"
        session.dialog_log = [
            {
                "ts": index,
                "page_id": 1,
                "type": "alert",
                "message": "m",
                "action": "accept",
            }
            for index in range(7)
        ]
        session.pending_dialog = {
            "dialog": StubDialog("confirm", "ok?"),
            "page_id": 3,
            "type": "confirm",
            "message": "ok?",
        }
        body = MOD.health(session)
        self.assertEqual(body["ok"], True)
        self.assertIn("features", body)
        self.assertEqual(body["dialog_policy"], "gate")
        self.assertEqual(
            body["pending_dialog"],
            {"type": "confirm", "message": "ok?", "page_id": 3},
        )
        self.assertEqual([row["ts"] for row in body["dialog_log"]], [2, 3, 4, 5, 6])
        json.dumps(body)

    def test_log_caps_at_50(self) -> None:
        session = MOD.Session()
        for index in range(60):
            MOD._log_dialog(session, 1, "alert", str(index), "accept")
        self.assertEqual(len(session.dialog_log), 50)
        self.assertEqual(session.dialog_log[0]["message"], "10")
        self.assertEqual(session.dialog_log[-1]["message"], "59")

    def test_policy_from_env(self) -> None:
        old = os.environ.get("CAMOUFOX_DIALOG_POLICY")
        os.environ["CAMOUFOX_DIALOG_POLICY"] = "  Gate  "
        try:
            gated = MOD.Session()
            os.environ["CAMOUFOX_DIALOG_POLICY"] = ""
            defaulted = MOD.Session()
        finally:
            if old is None:
                os.environ.pop("CAMOUFOX_DIALOG_POLICY", None)
            else:
                os.environ["CAMOUFOX_DIALOG_POLICY"] = old
        self.assertEqual(gated.dialog_policy, "gate")
        self.assertEqual(defaulted.dialog_policy, "auto")
        self.assertIsNone(defaulted.pending_dialog)
        self.assertEqual(defaulted.dialog_log, [])


if __name__ == "__main__":
    unittest.main()
