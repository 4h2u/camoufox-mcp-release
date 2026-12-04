"""Session registry. Imports camoufox-session without starting it."""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_registry", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()


@contextlib.contextmanager
def env(**values: str | None):
    old = {key: os.environ.get(key) for key in values}
    try:
        for key, value in values.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        yield
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class RegistryFilenameTests(unittest.TestCase):
    def test_sanitizes_slashes_empty_and_length(self) -> None:
        slash = MOD.registry_filename("a/b\\c")
        self.assertNotIn("/", slash)
        self.assertNotIn("\\", slash)
        self.assertEqual(slash, "a_b_c.json")
        self.assertLessEqual(len(slash), 64)

        escaped = MOD.registry_filename("../etc/passwd")
        self.assertNotIn("/", escaped)
        base = Path("reg-check")
        self.assertEqual((base / escaped).parent, base)
        self.assertEqual(MOD.registry_filename(".."), "session.json")
        self.assertEqual(MOD.registry_filename("."), "session.json")
        self.assertEqual(MOD.registry_filename(""), "session.json")
        self.assertEqual(MOD.registry_filename("   "), "session.json")
        self.assertEqual(MOD.registry_filename(None), "session.json")

        self.assertEqual(MOD.registry_filename("a.b_c-d"), "a.b_c-d.json")
        long = MOD.registry_filename("p" * 200)
        self.assertLessEqual(len(long), 64)
        self.assertTrue(long.endswith(".json"))
        self.assertRegex(long, r"^[A-Za-z0-9_.-]+$")
        self.assertEqual(len(long), 64)


class RegistryRoundtripTests(unittest.TestCase):
    def test_write_read_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sock = root / "session.sock"
            sock.touch()
            profile = root / "profile"
            with (
                mock.patch.object(MOD, "ROOT", root),
                mock.patch.object(MOD, "SOCK_PATH", sock),
                mock.patch.object(MOD, "PROFILE", profile),
                env(
                    CAMOUFOX_PROFILE="alpha",
                    CAMOUFOX_IDLE_TIMEOUT="30",
                    CAMOUFOX_HEADLESS="0",
                    CAMOUFOX_REGISTRY_DIR=str(root / "reg"),
                ),
            ):
                session = MOD.Session()
                path = MOD.write_registry(session)
                self.assertEqual(path, root / "reg" / "alpha" / "alpha.json")
                raw = json.loads(path.read_text(encoding="utf-8"))
                entries = MOD.read_registry()
                reply = MOD._dispatch(session, b'{"cmd":"registry"}\n')
            self.assertEqual(raw["name"], "alpha")
            self.assertEqual(raw["profile"], "alpha")
            self.assertEqual(raw["socket"], str(sock))
            self.assertEqual(raw["pid"], os.getpid())
            self.assertEqual(raw["version"], MOD.DAEMON_VERSION)
            self.assertEqual(raw["started_at"], session.started_at)
            self.assertEqual(raw["idle_timeout"], 30.0)
            self.assertIs(raw["headless"], False)
            self.assertEqual(len(entries), 1)
            self.assertFalse(entries[0]["stale"])
            self.assertTrue(entries[0]["socket_present"])
            self.assertEqual(reply, {"ok": True, "entries": entries})
            MOD.remove_registry(session)
            self.assertFalse(path.exists())


class RegistryStaleTests(unittest.TestCase):
    def test_missing_socket_is_stale_existing_file_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = root / "reg"
            (reg / "alpha").mkdir(parents=True)
            live = root / "live.sock"
            live.touch()
            (reg / "alpha" / "live.json").write_text(json.dumps({
                "name": "live",
                "socket": str(live),
                "started_at": 2,
                "pid": 1,
            }))
            (reg / "alpha" / "dead.json").write_text(json.dumps({
                "name": "dead",
                "socket": str(root / "missing.sock"),
                "started_at": 1,
                "pid": os.getpid(),
            }))
            (reg / "alpha" / "broken.json").write_text("{not json")
            with mock.patch.object(MOD, "ROOT", root), env(CAMOUFOX_REGISTRY_DIR=str(reg)):
                buf = io.StringIO()
                with contextlib.redirect_stderr(buf):
                    entries = MOD.read_registry()
            by_name = {entry["name"]: entry for entry in entries}
            self.assertEqual([entry["name"] for entry in entries], ["dead", "live"])
            self.assertFalse(by_name["live"]["stale"])
            self.assertTrue(by_name["live"]["socket_present"])
            self.assertNotEqual(by_name["live"]["pid"], os.getpid())
            self.assertTrue(by_name["dead"]["stale"])
            self.assertFalse(by_name["dead"]["socket_present"])
            self.assertNotIn("broken", by_name)
            self.assertIn("broken.json", buf.getvalue())


class RegistryPruneTests(unittest.TestCase):
    def test_prune_removes_only_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = root / "reg"
            (reg / "alpha").mkdir(parents=True)
            live = root / "live.sock"
            live.touch()
            (reg / "alpha" / "live.json").write_text(json.dumps({
                "name": "live",
                "socket": str(live),
                "started_at": 2,
            }))
            (reg / "alpha" / "dead.json").write_text(json.dumps({
                "name": "dead",
                "socket": str(root / "missing.sock"),
                "started_at": 1,
            }))
            (reg / "alpha" / "broken.json").write_text("{not json")
            with mock.patch.object(MOD, "ROOT", root), env(CAMOUFOX_REGISTRY_DIR=str(reg)):
                buf = io.StringIO()
                with contextlib.redirect_stderr(buf):
                    reply = MOD.cmd_registry_prune(MOD.Session(), {})
            self.assertEqual(reply["ok"], True)
            self.assertEqual(reply["removed"], [str(reg / "alpha" / "dead.json")])
            self.assertTrue((reg / "alpha" / "live.json").is_file())
            self.assertFalse((reg / "alpha" / "dead.json").exists())
            self.assertTrue((reg / "alpha" / "broken.json").is_file())
            self.assertIn("broken.json", buf.getvalue())
            with mock.patch.object(MOD, "ROOT", root), env(CAMOUFOX_REGISTRY_DIR=str(reg)):
                again = MOD.registry_prune()
            self.assertEqual(again, [])


if __name__ == "__main__":
    unittest.main()
