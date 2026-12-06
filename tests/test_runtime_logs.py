"""No control sequences or secrets in daemon output, logs and monitor events.

No browser, no daemon process: the modules are loaded directly.
"""

import contextlib
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / "opt" / "connect" / "camoufox-session.py"


def load_session() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_session_logs", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_session()


class DaemonTextTests(unittest.TestCase):
    def test_probe_error_strips_controls_and_redacts(self) -> None:
        exc = ValueError(
            "\x1b[31mboom\x1b[0m \x1b]0;title\x07 "
            "https://ex.example/cb?token=supersecret123"
        )
        text = MOD._probe_err(exc)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertIn("boom", text)
        self.assertNotIn("supersecret123", text)
        self.assertIn("token=<redacted>", text)

    def test_log_writes_no_control_sequences_and_no_secret(self) -> None:
        buffer = io.StringIO()
        with contextlib.redirect_stderr(buffer):
            MOD.log("\x1b]0;pwned\x07 page \x1b[31mred\x1b[0m "
                    "https://ex.example/x?access_token=abc123def456")
        line = buffer.getvalue()
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\x07", line)
        self.assertIn("page red", line)
        self.assertNotIn("abc123def456", line)

    def test_normalize_name_strips_and_collapses(self) -> None:
        self.assertEqual(MOD.normalize_name("\x1b[31m Save \n now \x1b[0m"), "Save now")
        self.assertEqual(MOD.normalize_name("\x1b]0;x\x07"), "")

    def test_console_text_is_stripped_even_without_redaction(self) -> None:
        text = MOD._public_console_text("a\x1b[31mb\x07c", False)
        self.assertEqual(text, "abc")

    def test_console_text_with_redaction_strips_too(self) -> None:
        text = MOD._public_console_text(
            "a\x1b[31mb\x07 Authorization: bearer " + "A" * 70, True
        )
        self.assertNotIn("\x1b", text)
        self.assertNotIn("A" * 70, text)


class FakeSnapshotPage:
    def __init__(self) -> None:
        self.url = "https://example.test/\x1b]0;evil\x07app"

    def title(self) -> str:
        return "\x1b[31mExample\x1b[0m \x1b]0;pwned\x07"

    def on(self, _event: str, _handler: object) -> None:
        pass

    def evaluate(self, script: str, _arg: object = None) -> object:
        if script == MOD.SNAPSHOT_JS:
            return {
                "nodes": [{
                    "ref": "e1", "tag": "button",
                    "name": "\x1b[32mSave\x1b[0m",
                    "bbox": [0, 0, 10, 10], "disabled": False,
                }],
                "truncated": False,
            }
        return None


class FakeSnapshotContext:
    def __init__(self, page: FakeSnapshotPage) -> None:
        self.pages = [page]

    def on(self, *_args: object) -> None:
        pass


class SnapshotTextTests(unittest.TestCase):
    def test_snapshot_title_url_and_node_names_have_no_controls(self) -> None:
        page = FakeSnapshotPage()
        session = MOD.Session()
        session.context = FakeSnapshotContext(page)
        session.contexts["default"] = MOD.ContextState(
            "default", "default", session.context
        )
        reply = MOD.cmd_snapshot(session, {"cmd": "snapshot", "id": 1})
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["title"], "Example")
        self.assertNotIn("\x1b", reply["url"])
        self.assertNotIn("\x07", reply["url"])
        self.assertEqual(reply["nodes"][0]["name"], "Save")


class ArtifactConsoleTests(unittest.TestCase):
    def test_console_artifact_line_is_stripped_and_redacted(self) -> None:
        line = MOD._artifact_console_line({
            "ts": "\x1b]0;evil\x07",
            "type": "log",
            "text": "Authorization: bearer " + "A" * 70 + " \x1b]0;x\x07done",
        })
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\x07", line)
        self.assertNotIn("A" * 70, line)
        self.assertIn("<redacted>", line)
        self.assertIn("done", line)

    def test_non_dict_console_item_does_not_crash(self) -> None:
        line = MOD._artifact_console_line("plain \x1b]0;x\x07text")
        self.assertNotIn("\x1b", line)


class MonitorEventTests(unittest.TestCase):
    def test_event_text_is_stripped_before_it_reaches_the_db(self) -> None:
        sys.path.insert(0, str(ROOT / "monitor"))
        import monitor  # noqa: WPS433

        with tempfile.TemporaryDirectory() as tmp:
            registry = monitor.Registry(str(Path(tmp) / "monitor.db"))
            registry.event("tab", "\x1b]0;evil\x07opened \x1b[31mred\x1b[0m")
            rows = registry.events()
        self.assertTrue(rows, "event was not stored")
        text = rows[0]["text"]
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertIn("opened red", text)


if __name__ == "__main__":
    unittest.main()
