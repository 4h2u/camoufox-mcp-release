"""Monitor state with a tab: no NameError, and a health label per tab.

Regression test for `/api/state` calling a helper that no longer exists: every
tab must get a `health` value from `_tab_health`, and `state()` must return a
snapshot without raising.
"""

import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitor"))
import monitor  # noqa: E402


class TabHealthTests(unittest.TestCase):
    def test_blank(self) -> None:
        for url in ("", "about:blank", "about:newtab"):
            self.assertEqual(monitor._tab_health(url, ""), "blank", url)

    def test_loading(self) -> None:
        for title in ("", "Loading", "lädt", "Bitte warten"):
            self.assertEqual(
                monitor._tab_health("https://example.com/", title), "loading", title
            )

    def test_login_wall(self) -> None:
        for url in (
            "https://example.com/login",
            "https://example.com/signin",
            "https://example.com/register?next=/home",
        ):
            self.assertEqual(
                monitor._tab_health(url, "Example"), "login_wall", url
            )

    def test_challenge(self) -> None:
        self.assertEqual(
            monitor._tab_health("https://example.com/", "Just a moment..."),
            "challenge",
        )
        self.assertEqual(
            monitor._tab_health("https://example.com/", "Attention Required!"),
            "challenge",
        )

    def test_ok(self) -> None:
        self.assertEqual(
            monitor._tab_health("https://example.com/dashboard", "Dashboard"), "ok"
        )
        # A path that merely contains the word is not a login wall.
        self.assertEqual(
            monitor._tab_health("https://example.com/login-help", "Help"), "ok"
        )

    def test_daemon_phase_mapping_is_not_all_challenge(self) -> None:
        self.assertEqual(
            monitor._tab_health("https://example.com/", "Access denied", "blocked"),
            "blocked",
        )
        self.assertEqual(
            monitor._tab_health("https://example.com/", "Too many requests", "rate_limited"),
            "rate_limited",
        )
        self.assertEqual(
            monitor._tab_health("https://example.com/", "Oops", "nav_error"),
            "error",
        )
        self.assertEqual(
            monitor._tab_health("https://example.com/", "Loading", "unknown"),
            "loading",
        )
        self.assertEqual(
            monitor._tab_health("https://example.com/", "Just a moment", "managed_challenge"),
            "challenge",
        )


def daemon() -> dict:
    return {
        "id": "main",
        "name": "session",
        "kind": "main",
        "socket": "/tmp/cf-test/session.sock",
        "ok": True,
        "ready": True,
        "pages": [
            {"id": 3, "title": "Dashboard", "url": "https://example.com/dashboard",
             "context": "ctx-a"},
            {"id": 4, "title": "Just a moment...", "url": "https://example.org/",
             "context": "default"},
        ],
        # Per-context active page ids: ctx-a -> 3, default -> 4. The daemon-wide
        # `active` only remembers the last context and must not win here.
        "contexts": [
            {"id": "ctx-a", "active": 3},
            {"id": "default", "active": 4},
        ],
        "active": 3,
        "headless": True,
        "version": "test",
        "accounts": [],
    }


class StateWithTabTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = monitor.Registry(str(Path(self.tmp.name) / "monitor.db"))
        self._daemon_snapshot = monitor.daemon_snapshot
        self._daemons_snapshot = monitor.daemons_snapshot
        monitor.daemon_snapshot = lambda force=False: (
            {"ok": True, "ready": True, "active": 3}, None, time.time()
        )
        monitor.daemons_snapshot = lambda force=False: [daemon()]

    def tearDown(self) -> None:
        monitor.daemon_snapshot = self._daemon_snapshot
        monitor.daemons_snapshot = self._daemons_snapshot
        self.tmp.cleanup()

    def test_state_returns_tabs_with_health(self) -> None:
        data = monitor.state(self.registry)
        health = {tab["id"]: tab["health"] for tab in data["tabs"]}
        self.assertEqual(health, {3: "ok", 4: "challenge"})
        self.assertEqual(data["counts"]["tabs"], 2)
        self.assertTrue(data["daemon"]["ok"])

    def test_active_tab_is_per_context(self) -> None:
        data = monitor.state(self.registry)
        active = {tab["id"]: tab["active"] for tab in data["tabs"]}
        # Both contexts mark their own active page; the global active id (3)
        # must not leave the tab in `default` (4) unmarked.
        self.assertEqual(active, {3: True, 4: True})

    def test_global_active_is_the_fallback_without_contexts(self) -> None:
        monitor.daemons_snapshot = lambda force=False: [
            {**daemon(), "contexts": [], "active": 4}
        ]
        data = monitor.state(self.registry)
        active = {tab["id"]: tab["active"] for tab in data["tabs"]}
        self.assertEqual(active, {3: False, 4: True})

    def test_state_has_no_account_token_fields(self) -> None:
        data = monitor.state(self.registry)
        for account in data["accounts"]:
            self.assertNotIn("token", account)
            self.assertNotIn("login", account)


if __name__ == "__main__":
    unittest.main()
