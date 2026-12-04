"""Console query and download capture. Imports camoufox-session without starting it."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_console", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()


class ConsoleLevelTests(unittest.TestCase):
    def test_valid_and_empty(self) -> None:
        self.assertEqual(MOD.console_levels("Error"), {"error"})
        self.assertEqual(MOD.console_levels(["log", "warning", "warning"]), {"log", "warning"})
        self.assertEqual(MOD.console_levels(None), set())
        self.assertEqual(MOD.console_levels(""), set())
        self.assertEqual(MOD.console_levels([]), set())

    def test_unknown_raises(self) -> None:
        for bad in ("trace", ["log", "nope"], 1, ["warn"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                MOD.console_levels(bad)

    def test_mapping(self) -> None:
        self.assertEqual(MOD.console_level("warning"), "warning")
        self.assertEqual(MOD.console_level("error"), "error")
        self.assertEqual(MOD.console_level("info"), "info")
        self.assertEqual(MOD.console_level("debug"), "debug")
        self.assertEqual(MOD.console_level("log"), "log")
        self.assertEqual(MOD.console_level("dir"), "log")
        self.assertEqual(MOD.console_level("assert"), "log")


class RedactTests(unittest.TestCase):
    def test_authorization_and_bearer(self) -> None:
        auth = MOD.redact_console_text("Authorization: super-secret-value")
        self.assertNotIn("super-secret-value", auth)
        self.assertIn("Authorization:", auth)
        self.assertIn("<redacted>", auth)
        headed = MOD.redact_console_text("Authorization: bearer " + ("A" * 60))
        self.assertNotIn("A" * 60, headed)
        self.assertIn("<redacted>", headed)
        bearer = MOD.redact_console_text("see bearer abc.def.ghi now")
        self.assertNotIn("abc.def.ghi", bearer)
        self.assertIn("bearer <redacted>", bearer)

    def test_long_token_run_and_plain_text(self) -> None:
        token = "A" * 60
        red = MOD.redact_console_text(f"token {token}")
        self.assertNotIn(token, red)
        self.assertIn("<redacted:60>", red)
        self.assertIn("A" * 59, MOD.redact_console_text("A" * 59))
        plain = "Ein normaler Satz. Siehe https://example.com/path?q=hello"
        self.assertEqual(MOD.redact_console_text(plain), plain)


class SanitizeTests(unittest.TestCase):
    def test_basename_and_cap(self) -> None:
        self.assertEqual(MOD.sanitize_download_name("../x"), "x")
        self.assertEqual(MOD.sanitize_download_name("a/b"), "b")
        self.assertEqual(MOD.sanitize_download_name("a\\b"), "b")
        self.assertEqual(MOD.sanitize_download_name(""), "download")
        self.assertEqual(MOD.sanitize_download_name(".."), "download")
        self.assertEqual(MOD.sanitize_download_name("b" * 200), "b" * 120)
        self.assertEqual(len(MOD.sanitize_download_name("b" * 200)), 120)


class DownloadDestTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old = MOD.ARTIFACTS
        self.tmp = tempfile.TemporaryDirectory()
        MOD.ARTIFACTS = Path(self.tmp.name) / "artifacts"

    def tearDown(self) -> None:
        MOD.ARTIFACTS = self._old
        self.tmp.cleanup()

    def test_collision_ordinal_stays_under_artifacts(self) -> None:
        stamp = "20260101-000000"
        first = MOD.download_dest("report.pdf", stamp)
        first.write_bytes(b"x")
        second = MOD.download_dest("report.pdf", stamp)
        self.assertEqual(first.name, f"{stamp}_report.pdf")
        self.assertEqual(second.name, f"{stamp}_report.pdf-2")
        root = MOD.ARTIFACTS.resolve()
        self.assertIn(root, first.resolve().parents)
        self.assertIn(root, second.resolve().parents)
        escaped = MOD.download_dest("../x", stamp)
        self.assertEqual(escaped.name, f"{stamp}_x")
        self.assertIn(root, escaped.resolve().parents)
        with self.assertRaises(ValueError):
            MOD.assert_artifact_path(Path("/etc/passwd"))


class StubPage:
    def __init__(self) -> None:
        self.handlers: dict[str, list] = {}

    def on(self, event: str, fn) -> None:
        self.handlers.setdefault(event, []).append(fn)


class StubDownload:
    def __init__(self, name: str, fail: bool = False) -> None:
        self.suggested_filename = name
        self.url = "https://example.com/files/a.bin"
        self.fail = fail

    def save_as(self, path) -> None:
        if self.fail:
            raise OSError("disk full")
        Path(path).write_bytes(b"xyz")


class CaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old = MOD.ARTIFACTS
        self.tmp = tempfile.TemporaryDirectory()
        MOD.ARTIFACTS = Path(self.tmp.name) / "artifacts"

    def tearDown(self) -> None:
        MOD.ARTIFACTS = self._old
        self.tmp.cleanup()

    def test_capture_save_and_failure_do_not_raise(self) -> None:
        session = MOD.Session()
        page = StubPage()
        session.pages[3] = page
        MOD._attach_downloads(session, page)
        MOD._attach_downloads(session, page)
        self.assertEqual(len(page.handlers["download"]), 1)
        page.handlers["download"][0](StubDownload("../secret.bin"))
        self.assertEqual(len(session.downloads), 1)
        saved = session.downloads[0]
        self.assertTrue(saved["ok"])
        self.assertEqual(saved["page_id"], 3)
        self.assertEqual(saved["filename"], "secret.bin")
        self.assertEqual(saved["bytes"], 3)
        self.assertIn(MOD.ARTIFACTS.resolve(), Path(saved["path"]).resolve().parents)
        page.handlers["download"][0](StubDownload("a.bin", fail=True))
        self.assertFalse(session.downloads[-1]["ok"])
        self.assertIn("disk full", session.downloads[-1]["error"])
        for _ in range(MOD.DOWNLOAD_CAP):
            page.handlers["download"][0](StubDownload("a.bin", fail=True))
        self.assertEqual(len(session.downloads), MOD.DOWNLOAD_CAP)

    def test_prune_download_attached_without_console_bucket(self) -> None:
        session = MOD.Session()
        page = StubPage()
        session.pages[1] = page
        live = MOD._page_key(page)
        session.download_attached.add(live)
        session.download_attached.add("stale")
        MOD._prune_console(session, [1])
        self.assertEqual(session.download_attached, {live})


class CommandTests(unittest.TestCase):
    def test_console_filter_redact_clear_and_downloads(self) -> None:
        session = MOD.Session()
        session.console["k"] = [
            {"ts": 1, "type": "error", "text": "Authorization: secret"},
            {"ts": 2, "type": "debug", "text": "ok"},
            {"ts": 3, "type": "dir", "text": "grouped"},
            {"ts": 4, "type": "log", "text": "Z" * 5000},
        ]
        reply = MOD.cmd_console(session, {"level": "error"})
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["count"], 1)
        self.assertIsNone(reply["id"])
        self.assertEqual(reply["entries"][0]["type"], "error")
        self.assertNotIn("secret", reply["entries"][0]["text"])
        kinds = [row["type"] for row in MOD.cmd_console(session, {})["entries"]]
        self.assertEqual(kinds, ["error", "debug", "log", "log"])
        shown = MOD.cmd_console(session, {"redact": False, "limit": 1})
        self.assertEqual(len(shown["entries"][0]["text"]), 4000)
        self.assertFalse(MOD.cmd_console(session, {"level": "nope"})["ok"])
        self.assertFalse(MOD.cmd_console(session, {"limit": True})["ok"])
        self.assertFalse(MOD.cmd_console(session, {"limit": 501})["ok"])
        cleared = MOD.cmd_console_clear(session, {})
        self.assertTrue(cleared["ok"])
        self.assertEqual(session.console, {})
        session.downloads = [{"ts": i, "page_id": 1, "url": "u", "filename": "f", "path": "p", "bytes": i, "ok": True, "error": None} for i in range(3)]
        listed = MOD.cmd_downloads(session, {"limit": 2})
        self.assertTrue(listed["ok"])
        self.assertEqual(len(listed["downloads"]), 2)
        self.assertEqual(listed["downloads"][0]["bytes"], 1)
        self.assertFalse(MOD.cmd_downloads(session, {"limit": 51})["ok"])
        self.assertEqual(len(MOD.cmd_downloads(session, {})["downloads"]), 3)


if __name__ == "__main__":
    unittest.main()
