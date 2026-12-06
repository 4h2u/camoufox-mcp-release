"""Context admission cap, idle reaper, tombstones and close races.

No browser and no daemon: a fake Playwright context is enough for the
lifecycle decisions.
"""
import importlib.util
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_session_lifecycle", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()


class FakeContext:
    def __init__(self) -> None:
        self.pages: list[object] = []
        self.closed = 0
        self.close_started = threading.Event()
        self.close_release = threading.Event()
        self.block_close = False

    def on(self, _event: str, _handler: object) -> None:
        pass

    def route(self, _pattern: str, _handler: object) -> None:
        pass

    def set_default_timeout(self, _ms: int) -> None:
        pass

    def cookies(self) -> list[dict]:
        return []

    def storage_state(self) -> dict:
        return {"cookies": [], "origins": []}

    def close(self) -> None:
        self.closed += 1
        if self.block_close:
            self.close_started.set()
            self.close_release.wait(2)


class FakeBrowser:
    def __init__(self) -> None:
        self.created = 0

    def new_context(self, **_kwargs: object) -> FakeContext:
        self.created += 1
        return FakeContext()


def isolated(testcase: unittest.TestCase) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    testcase.addCleanup(tmp.cleanup)
    root = Path(tmp.name) / "session"
    testcase.addCleanup(setattr, MOD, "ROOT", MOD.ROOT)
    testcase.addCleanup(setattr, MOD, "CONTEXT_INDEX", MOD.CONTEXT_INDEX)
    MOD.ROOT = root
    MOD.CONTEXT_INDEX = root / "contexts" / "index.json"
    return tmp


def make_session(*cids: str, max_contexts: int = 16, idle: float = 0.0) -> Any:
    session = MOD.Session()
    session.max_contexts = max_contexts
    session.context_idle_s = idle
    context = FakeContext()
    session.context = context
    session.contexts["default"] = MOD.ContextState("default", "default", context)
    for cid in cids:
        session.contexts[cid] = MOD.ContextState(cid, cid, FakeContext())
    return session


class AdmissionCapTests(unittest.TestCase):
    def setUp(self) -> None:
        isolated(self)

    def test_default_and_invalid_values(self) -> None:
        self.assertEqual(MOD.parse_max_contexts(None), 16)
        self.assertEqual(MOD.parse_max_contexts(""), 16)
        self.assertEqual(MOD.parse_max_contexts("4"), 4)
        self.assertEqual(MOD.parse_max_contexts("nope"), 16)
        self.assertEqual(MOD.parse_max_contexts("0"), 16)

    def test_hard_rejection_at_the_cap(self) -> None:
        browser = FakeBrowser()
        session = MOD.Session()
        session.context = type("C", (), {"browser": browser})()
        session.max_contexts = 2
        self.assertTrue(MOD.cmd_session_create(session, {"id": "a"})["ok"])
        self.assertTrue(MOD.cmd_session_create(session, {"id": "b"})["ok"])
        denied = MOD.cmd_session_create(session, {"id": "c"})
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error"], "context_limit")
        self.assertEqual(denied["limit"], 2)
        self.assertIn("CAMOUFOX_MAX_CONTEXTS=2", denied["detail"])
        self.assertEqual(browser.created, 2)
        self.assertNotIn("c", session.contexts)


class IdleReaperTests(unittest.TestCase):
    def setUp(self) -> None:
        isolated(self)

    def test_only_empty_idle_non_default_contexts_are_due(self) -> None:
        now = 10_000.0
        session = make_session("old", "busy", "recent", idle=60)
        session.contexts["old"].last_activity = now - 61
        session.contexts["busy"].last_activity = now - 500
        session.contexts["busy"].context.pages.append(object())
        session.contexts["recent"].last_activity = now - 5
        session.contexts["default"].last_activity = now - 500
        self.assertEqual(MOD.reap_contexts(session, now), ["old"])

    def test_stale_page_cache_does_not_count_as_a_live_page(self) -> None:
        now = 10_000.0
        session = make_session("stale", idle=60)
        session.contexts["stale"].last_activity = now - 61
        session.contexts["stale"].pages[1] = object()
        session.contexts["stale"].page_cache = [{"id": 1, "url": "https://example.com/"}]
        self.assertEqual(MOD.reap_contexts(session, now), ["stale"])

    def test_reaper_closes_and_tombstones(self) -> None:
        now = 10_000.0
        session = make_session("old", idle=60)
        session.contexts["old"].last_activity = now - 61
        reply = MOD.perform_context_reap(session)
        self.assertTrue(reply and reply.get("ok"), reply)
        self.assertNotIn("old", session.contexts)
        self.assertTrue(MOD.context_tombstoned("old"))
        self.assertEqual(session.reaped_contexts, 1)

    def test_zero_disables_the_reaper(self) -> None:
        session = make_session("old")
        session.contexts["old"].last_activity = 0
        self.assertEqual(MOD.reap_contexts(session, 10_000), [])

    def test_default_idle_window_is_30_minutes(self) -> None:
        session = make_session("old")
        session.context_idle_s = MOD.parse_context_idle(None)
        session.contexts["old"].last_activity = 0
        self.assertEqual(session.context_idle_s, 1800.0)
        self.assertEqual(MOD.reap_contexts(session, 1000), [])
        self.assertEqual(MOD.reap_contexts(session, 1801), ["old"])
        self.assertEqual(MOD.parse_context_idle("0"), 0.0)


class TombstoneTests(unittest.TestCase):
    def setUp(self) -> None:
        isolated(self)

    def test_closed_id_is_a_tombstone_not_a_fresh_context(self) -> None:
        MOD.unindex_context("gone", {"server": "http://127.0.0.1:9"}, name="gone")
        self.assertTrue(MOD.context_tombstoned("gone"))
        reply = MOD.context_unknown_reply("gone")
        self.assertEqual(reply["status"], 410)
        self.assertEqual(reply["error"], "session_closed")
        self.assertIn("explicitly with session-create", reply["detail"])
        session = make_session()
        self.assertIsNone(MOD.restore_context(session, "gone"))

    def test_unknown_id_is_404(self) -> None:
        self.assertFalse(MOD.context_tombstoned("nope"))
        self.assertEqual(MOD.context_unknown_reply("nope")["status"], 404)

    def test_handle_request_does_not_resurrect_a_tombstone(self) -> None:
        MOD.unindex_context("gone", name="gone")
        session = make_session()
        reply = MOD.handle_request(
            session, json.dumps({"cmd": "list", "session_id": "gone"}).encode())
        self.assertEqual(reply.get("status"), 410)
        self.assertNotIn("gone", session.contexts)

    def test_explicit_create_after_close_clears_the_tombstone(self) -> None:
        # Recreate through the real command, not by poking the index: a crash
        # after create but before the first navigation must not leave a live
        # context whose id still answers 410.
        browser = FakeBrowser()
        session = MOD.Session()
        session.context = SimpleNamespace(browser=browser)
        session.max_contexts = 16
        MOD.unindex_context("slot", name="slot")
        self.assertTrue(MOD.context_tombstoned("slot"))
        reply = MOD.cmd_session_create(session, {"id": "slot"})
        self.assertTrue(reply.get("ok"), reply)
        self.assertFalse(MOD.context_tombstoned("slot"))
        self.assertIn("slot", session.contexts)


class CloseRaceTests(unittest.TestCase):
    def setUp(self) -> None:
        isolated(self)

    def test_two_closes_touch_the_context_once(self) -> None:
        session = make_session("slot")
        context = session.contexts["slot"].context
        context.block_close = True
        results: list[dict] = []

        def close() -> None:
            results.append(MOD.cmd_session_close(
                session, {"cmd": "session-close", "session_id": "slot"}))

        first = threading.Thread(target=close)
        first.start()
        self.assertTrue(context.close_started.wait(2), "first close did not start")
        second = threading.Thread(target=close)
        second.start()
        second.join(2)
        context.close_release.set()
        first.join(2)
        self.assertEqual(context.closed, 1)
        ok = [item for item in results if item.get("ok")]
        rejected = [item for item in results if not item.get("ok")]
        self.assertEqual(len(ok), 1, results)
        self.assertEqual(len(rejected), 1, results)
        self.assertIn(rejected[0].get("error"), ("session_closing", "session_closed"))
        self.assertNotIn("slot", session.contexts)


if __name__ == "__main__":
    unittest.main()
