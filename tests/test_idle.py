"""Idle eviction. Imports camoufox-session without starting it."""
import contextlib
import importlib.util
import io
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_idle", SESSION)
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


def write_guard(path: Path, rows: list[tuple[str, str, int]]) -> None:
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE guard_account (account TEXT PRIMARY KEY, profile TEXT NOT NULL)"
    )
    conn.execute(
        """
        CREATE TABLE guard_lease (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          account TEXT NOT NULL,
          active INTEGER NOT NULL
        )
        """
    )
    for account, profile, active in rows:
        conn.execute(
            "INSERT INTO guard_account (account, profile) VALUES (?, ?)",
            (account, profile),
        )
        conn.execute(
            "INSERT INTO guard_lease (account, active) VALUES (?, ?)",
            (account, active),
        )
    conn.commit()
    conn.close()


class IdleDueTests(unittest.TestCase):
    def test_off_recent_boundary_and_past(self) -> None:
        self.assertFalse(MOD.idle_due(0, 10_000, 0))
        self.assertFalse(MOD.idle_due(0, 10_000, -5))
        self.assertFalse(MOD.idle_due(100, 100, 60))
        self.assertFalse(MOD.idle_due(100, 159.9, 60))
        self.assertTrue(MOD.idle_due(100, 160, 60))
        self.assertTrue(MOD.idle_due(100, 10_000, 60))


class ProfileLeasedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "session-guard.db"
        write_guard(
            self.db,
            [
                ("example:alpha", "alpha", 1),
                ("example:session", "session", 1),
                ("example:other", "beta", 1),
            ],
        )
        self.inactive = Path(self.tmp.name) / "inactive.db"
        write_guard(self.inactive, [("example:alpha", "alpha", 0)])

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_matching_active_lease(self) -> None:
        self.assertTrue(MOD.profile_leased("alpha", self.db))
        self.assertTrue(MOD.profile_leased("session", self.db))

    def test_other_account_is_not_leased(self) -> None:
        self.assertFalse(MOD.profile_leased("gamma", self.db))

    def test_inactive_lease(self) -> None:
        self.assertFalse(MOD.profile_leased("alpha", self.inactive))

    def test_missing_db(self) -> None:
        missing = Path(self.tmp.name) / "missing.db"
        self.assertFalse(MOD.profile_leased("alpha", missing))
        self.assertFalse(MOD.profile_leased("session", None))

    def test_unreadable_db_is_treated_as_leased(self) -> None:
        junk = Path(self.tmp.name) / "junk.db"
        junk.write_text("not a database")
        self.assertTrue(MOD.profile_leased("alpha", junk))


class ParseIdleTimeoutTests(unittest.TestCase):
    def test_values(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(MOD.parse_idle_timeout("0"), 0.0)
            self.assertEqual(MOD.parse_idle_timeout("60"), 60.0)
            self.assertEqual(MOD.parse_idle_timeout("86400"), 86400.0)
            self.assertEqual(MOD.parse_idle_timeout(None), 0.0)
            self.assertEqual(MOD.parse_idle_timeout(""), 0.0)
        self.assertEqual(buf.getvalue(), "")

    def test_invalid_and_negative_become_zero(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(MOD.parse_idle_timeout("nope"), 0.0)
            self.assertEqual(MOD.parse_idle_timeout("-1"), 0.0)
            self.assertEqual(MOD.parse_idle_timeout("86401"), 0.0)
        self.assertEqual(buf.getvalue().count("using 0"), 3)

    def test_session_reads_env(self) -> None:
        with env(CAMOUFOX_IDLE_TIMEOUT="60", CAMOUFOX_PROFILE="alpha"):
            session = MOD.Session()
        self.assertEqual(session.idle_timeout, 60.0)
        self.assertEqual(session.profile_name, "alpha")
        with env(CAMOUFOX_PROFILE=None, CAMOUFOX_IDLE_TIMEOUT="nope"):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                bare = MOD.Session()
        self.assertEqual(bare.profile_name, "session")
        self.assertEqual(bare.idle_timeout, 0.0)
        self.assertIn("using 0", buf.getvalue())


def due_session(guard_db: Path) -> Any:
    session = MOD.Session()
    session.ready = True
    session.starting = False
    session.idle_timeout = 30.0
    session.last_activity = time.time() - 120
    session.current_cmd = None
    session.pending_dialog = None
    session.profile_name = "alpha"
    session.guard_db = guard_db
    session.idle_evict.clear()
    session.stop.clear()
    return session


class IdleEvictTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.missing = Path(self.tmp.name) / "missing.db"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_request_respects_guards(self) -> None:
        session = due_session(self.missing)
        MOD.request_idle_eviction(session)
        self.assertTrue(session.idle_evict.is_set())

        session.idle_evict.clear()
        session.current_cmd = "eval"
        MOD.request_idle_eviction(session)
        self.assertFalse(session.idle_evict.is_set())

        session.current_cmd = None
        session.pending_dialog = {"type": "alert"}
        MOD.request_idle_eviction(session)
        self.assertFalse(session.idle_evict.is_set())

        session.pending_dialog = None
        session.ready = False
        MOD.request_idle_eviction(session)
        self.assertFalse(session.idle_evict.is_set())

        session.ready = True
        session.starting = True
        MOD.request_idle_eviction(session)
        self.assertFalse(session.idle_evict.is_set())

        session.starting = False
        session.idle_timeout = 0
        MOD.request_idle_eviction(session)
        self.assertFalse(session.idle_evict.is_set())

        session.idle_timeout = 30.0
        session.last_activity = time.time()
        MOD.request_idle_eviction(session)
        self.assertFalse(session.idle_evict.is_set())

    def test_leased_profile_is_not_requested(self) -> None:
        db = Path(self.tmp.name) / "guard.db"
        write_guard(db, [("example:alpha", "alpha", 1)])
        session = due_session(db)
        MOD.request_idle_eviction(session)
        self.assertFalse(session.idle_evict.is_set())

    def test_perform_saves_then_stops(self) -> None:
        session = due_session(self.missing)
        session.contexts = {"default": object(), "slot": object()}
        calls: list[tuple[str, str]] = []
        orig_state = MOD.save_context_state
        orig_cookies = MOD.save_cookies

        def save_state(_state: object, why: str = "context") -> int:
            calls.append(("state", why))
            return 1

        def save_cookies(_session: object, why: str = "") -> int:
            calls.append(("cookies", why))
            return 0

        MOD.save_context_state = save_state
        MOD.save_cookies = save_cookies
        try:
            MOD.perform_idle_eviction(session)
        finally:
            MOD.save_context_state = orig_state
            MOD.save_cookies = orig_cookies
        self.assertTrue(session.stop.is_set())
        self.assertEqual(
            calls,
            [("state", "idle"), ("state", "idle"), ("cookies", "shutdown")],
        )

    def test_perform_skips_running_command(self) -> None:
        session = due_session(self.missing)
        session.current_cmd = "goto"
        session.idle_evict.set()
        MOD.perform_idle_eviction(session)
        self.assertFalse(session.stop.is_set())
        self.assertFalse(session.idle_evict.is_set())

    def test_health_reports_idle_fields(self) -> None:
        session = due_session(self.missing)
        session.last_activity = time.time() - 5
        body = MOD.health(session)
        self.assertEqual(body["idle_timeout"], 30.0)
        self.assertGreaterEqual(body["idle_since_s"], 5)
        self.assertLess(body["idle_since_s"], 30)
        self.assertIs(body["leased"], False)


if __name__ == "__main__":
    unittest.main()
