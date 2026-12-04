"""Web-storage commands. Imports camoufox-session without starting it."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_storage", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()


class StubState:
    def __init__(self) -> None:
        self.paths: list[str] = []

    def storage_state(self, path: str | None = None) -> dict:
        self.paths.append(str(path))
        Path(str(path)).write_text('{"cookies":[]}\n', encoding="utf-8")
        return {}


class StubPage:
    def __init__(self, url: str = "https://shop.example:8443/cart") -> None:
        self.url = url
        self.calls: list[tuple[object, object]] = []
        self.context = StubState()
        self.fail = False

    def on(self, event: str, fn) -> None:
        return None

    def title(self) -> str:
        return "cart"

    def evaluate(self, expr, arg=None):
        self.calls.append((expr, arg))
        if self.fail:
            raise RuntimeError("quota")
        spec = json.loads(arg)
        if spec["op"] == "list":
            if spec.get("include"):
                return [{"key": "k", "value": "v" * 5000, "len": 5000}]
            return [{"key": "k", "len": 5000}]
        return True


class StubContext:
    def __init__(self, page: StubPage) -> None:
        self.pages = [page]


def session_with(page: StubPage):
    session = MOD.Session()
    session.context = StubContext(page)
    return session


class ValidationTests(unittest.TestCase):
    def test_kind(self) -> None:
        session = MOD.Session()
        commands = (
            MOD.cmd_storage_list,
            MOD.cmd_storage_set,
            MOD.cmd_storage_delete,
            MOD.cmd_storage_clear,
        )
        for cmd in commands:
            with self.subTest(cmd=cmd.__name__):
                reply = cmd(session, {"id": 1, "kind": "cookie", "key": "k", "value": "v"})
                self.assertFalse(reply["ok"])
                self.assertEqual(reply["error"], "kind must be 'local' or 'session'")
        wired = MOD._dispatch(session, b'{"cmd":"storage-list","id":1,"kind":"indexeddb"}\n')
        self.assertEqual(wired["error"], "kind must be 'local' or 'session'")

    def test_key(self) -> None:
        session = MOD.Session()
        rejected = ("", "k" * 257, "a\nb", "a\x00b", "a\x7fb", "a\u0085b")
        for key in rejected:
            with self.subTest(key=repr(key)):
                reply = MOD.cmd_storage_set(session, {"id": 1, "key": key, "value": "v"})
                self.assertFalse(reply["ok"])
                if key in ("", "k" * 257):
                    self.assertIn("1..256", reply["error"])
                else:
                    self.assertIn("control", reply["error"])
                self.assertFalse(MOD.cmd_storage_delete(session, {"id": 1, "key": key})["ok"])

    def test_value_length(self) -> None:
        session = MOD.Session()
        too_long = MOD.cmd_storage_set(session, {"id": 1, "key": "k", "value": "x" * 100001})
        self.assertFalse(too_long["ok"])
        self.assertIn("100000", too_long["error"])
        self.assertFalse(MOD.cmd_storage_set(session, {"id": 1, "key": "k", "value": 1})["ok"])
        page = StubPage()
        accepted = MOD.cmd_storage_set(
            session_with(page),
            {"id": 1, "key": "k" * 256, "value": "x" * 100000},
        )
        self.assertTrue(accepted["ok"])
        spec = json.loads(page.calls[-1][1])
        self.assertEqual(len(spec["key"]), 256)
        self.assertEqual(len(spec["value"]), 100000)


class EvalArgTests(unittest.TestCase):
    def test_json_safe_arguments(self) -> None:
        page = StubPage()
        session = session_with(page)
        first = 'a"b\\c'
        second = "x'y</script>"
        stored = MOD.cmd_storage_set(session, {"id": 1, "key": first, "value": 'v"w\\z'})
        deleted = MOD.cmd_storage_delete(session, {"id": 1, "kind": "session", "key": second})
        self.assertTrue(stored["ok"])
        self.assertTrue(deleted["ok"])
        self.assertEqual(stored["origin"], "https://shop.example:8443")
        self.assertEqual(stored["kind"], "local")
        self.assertEqual(deleted["kind"], "session")
        self.assertEqual(page.calls[0][0], page.calls[1][0])
        self.assertNotIn(first, page.calls[0][0])
        self.assertNotIn(second, page.calls[1][0])
        spec = json.loads(page.calls[0][1])
        other = json.loads(page.calls[1][1])
        self.assertEqual(spec["op"], "set")
        self.assertEqual(spec["key"], first)
        self.assertEqual(spec["value"], 'v"w\\z')
        self.assertEqual(spec["kind"], "local")
        self.assertEqual(other["op"], "delete")
        self.assertEqual(other["key"], second)
        self.assertEqual(other["kind"], "session")
        self.assertNotEqual(page.calls[0][0], page.calls[0][1])

    def test_list_returns_keys_and_lengths_only(self) -> None:
        page = StubPage()
        session = session_with(page)
        listed = MOD.cmd_storage_list(session, {"id": 1})
        self.assertTrue(listed["ok"])
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["keys"], [{"key": "k", "len": 5000}])
        # There is no switch that returns a value: asking for one is ignored.
        asked = MOD.cmd_storage_list(session, {"id": 1, "include_values": True})
        self.assertEqual(asked["keys"], [{"key": "k", "len": 5000}])
        self.assertNotIn("value", asked["keys"][0])
        page.fail = True
        failed = MOD.cmd_storage_clear(session, {"id": 1})
        self.assertFalse(failed["ok"])
        self.assertIn("quota", failed["error"])
        self.assertIsInstance(failed, dict)

    def test_value_commands_are_gone(self) -> None:
        # The public daemon has no storage-get / storage-state-save command.
        self.assertFalse(hasattr(MOD, "cmd_storage_get"))
        self.assertFalse(hasattr(MOD, "cmd_storage_state_save"))
        session = MOD.Session()
        for command in ("storage-get", "storage-state-save"):
            reply = MOD._dispatch(session, json.dumps({"cmd": command}).encode() + b"\n")
            self.assertFalse(reply.get("ok"), reply)


if __name__ == "__main__":
    unittest.main()
