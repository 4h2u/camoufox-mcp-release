import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "multiagent"))
from session_guard import Guard, GuardError  # noqa: E402


class SessionGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.guard = Guard(Path(self.tmp.name) / "guard.db")
        self.guard.register("example:alt", "alpha", kind="user")
        self.guard.register("example:bot", "countbot", kind="bot")
        self.guard.register("example:second", "second-profile", kind="bot")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_one_lease_per_account(self) -> None:
        lease = self.guard.acquire("example:bot", "agent-a", "count")
        self.assertTrue(lease["lease"]["id"])
        with self.assertRaises(GuardError):
            self.guard.acquire("example:bot", "agent-b", "count")
        same = self.guard.acquire("example:bot", "agent-a", "count")
        self.assertTrue(same["reused"])
        self.guard.release("example:bot", "agent-a")

    def test_user_account_cannot_automate(self) -> None:
        self.guard.acquire("example:alt", "agent", "test")
        with self.assertRaises(GuardError):
            self.guard.check_action("example:alt", "post", "agent")
        with self.assertRaises(GuardError):
            self.guard.check_action("example:alt", "login", "agent")
        self.guard.release("example:alt", "agent")

    def test_bot_can_automate_inside_lease(self) -> None:
        self.guard.acquire("example:bot", "agent", "count")
        self.assertTrue(self.guard.check_action("example:bot", "post", "agent")["lease"])
        self.guard.release("example:bot", "agent")

    def test_stop_refused_while_leased(self) -> None:
        self.guard.acquire("example:bot", "agent", "count")
        with self.assertRaises(GuardError):
            self.guard.profile_action("countbot", "stop")
        self.guard.release("example:bot", "agent")
        self.assertTrue(self.guard.profile_action("countbot", "stop")["ok"])

    def test_auth_failure_requires_human(self) -> None:
        self.guard.acquire("example:bot", "agent", "count")
        self.guard.auth_failure("example:bot", reason="401")
        with self.assertRaises(GuardError):
            self.guard.acquire("example:bot", "agent", "count")
        with self.assertRaises(GuardError):
            self.guard.check_action("example:bot", "post", "agent")
        # the human must still be able to open the browser to log in
        self.assertTrue(self.guard.profile_action("countbot", "start")["ok"])
        self.guard.human_ready("example:bot")
        self.guard.acquire("example:bot", "agent", "count")

    def test_blocked_account_cannot_touch_its_profile(self) -> None:
        self.guard.block("example:bot", reason="operational stop")
        for action in ("start", "stop", "restart"):
            with self.assertRaises(GuardError):
                self.guard.profile_action("countbot", action)
        self.guard.human_ready("example:bot")
        self.assertTrue(self.guard.profile_action("countbot", "start")["ok"])

    def test_parallel_accounts_keep_their_leases(self) -> None:
        self.guard.acquire("example:bot", "agent-a", "counting")
        self.guard.acquire("example:second", "agent-b", "moderation")
        status = self.guard.status()
        leased = {
            row["account"]: row["lease"]["owner"]
            for row in status["accounts"]
            if row.get("lease")
        }
        self.assertEqual(leased["example:bot"], "agent-a")
        self.assertEqual(leased["example:second"], "agent-b")
        # both leased profiles refuse stop
        with self.assertRaises(GuardError):
            self.guard.profile_action("countbot", "stop")
        with self.assertRaises(GuardError):
            self.guard.profile_action("second-profile", "stop")
        # releasing one lease allows only that profile to stop
        self.guard.release("example:bot", "agent-a")
        self.assertTrue(self.guard.profile_action("countbot", "stop")["ok"])
        self.assertEqual(self.guard.status("example:second")["lease"]["owner"], "agent-b")
        with self.assertRaises(GuardError):
            self.guard.profile_action("second-profile", "stop")

    def test_switching_identity_in_one_script_is_not_silent(self) -> None:
        self.guard.acquire("example:bot", "same-owner", "counting")
        self.guard.acquire("example:second", "same-owner", "moderation")
        # The guard permits parallel leases, but each account keeps its own lease.
        self.assertEqual(self.guard.status("example:bot")["lease"]["owner"], "same-owner")
        self.assertEqual(self.guard.status("example:second")["lease"]["owner"], "same-owner")
        # A token for one account cannot be used under the other lease.
        with self.assertRaises(GuardError):
            self.guard.check_action("example:second", "post", "other-owner")

    def test_context_account_has_no_profile_actions(self) -> None:
        self.guard.register("example:ctx", context="alt-ctx", kind="user")
        status = self.guard.status("example:ctx")
        self.assertEqual(status["mode"], "context")
        self.assertEqual(status["context"], "alt-ctx")
        self.assertEqual(status["profile"], "ctx:alt-ctx")
        with self.assertRaises(GuardError):
            self.guard.profile_action("ctx:alt-ctx", "stop")

    def test_bind_context_moves_profile_account(self) -> None:
        self.guard.bind_context("example:alt", "alt-ctx")
        status = self.guard.status("example:alt")
        self.assertEqual(status["mode"], "context")
        self.assertEqual(status["context"], "alt-ctx")
        self.guard.bind_context("example:alt", "alt-ctx-2")
        self.assertEqual(self.guard.status("example:alt")["context"], "alt-ctx-2")

    def test_profile_can_hold_multiple_sites(self) -> None:
        # Ein Browser-Profil ist voller Site-Logins; Cookie-Konten teilen es.
        self.guard.register("example:main", "alpha", kind="user", label="Example")
        rows = {item["account"]: item for item in self.guard.status()["accounts"]}
        self.assertEqual(rows["example:alt"]["profile"], "alpha")
        self.assertEqual(rows["example:main"]["profile"], "alpha")


if __name__ == "__main__":
    unittest.main()
