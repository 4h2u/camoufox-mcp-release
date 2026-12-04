"""Orchestrator: checkout-safe monitor path and idempotent `up` after `down`.

`down` releases slots but keeps their directory; a second `up` must pass
`--reuse` instead of failing with "Slot existiert". The monitor helper must be
importable from a checkout (no CAMOUFOX_HOME) as well as from an install.
"""

import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "orchestrator_for_tests", ROOT / "multiagent" / "orchestrator.py"
)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def entry(name: str = "scout-1", profile: str = "") -> dict:
    return {
        "name": name,
        "model": "agent",
        "mode": "context",
        "profile": profile,
        "command": ["python3", "-c", "pass"],
        "register": False,
    }


class MonitorPathTests(unittest.TestCase):
    def test_monitor_path_contains_agent_client(self) -> None:
        self.assertTrue(Path(MOD.MONITOR_PATH).is_dir())
        self.assertTrue((Path(MOD.MONITOR_PATH) / "agent_client.py").is_file())

    def test_checkout_monitor_wins_over_missing_home(self) -> None:
        with mock.patch.dict(os.environ, {"CAMOUFOX_HOME": "/nonexistent/cf-home"}):
            path = MOD._monitor_path()
        self.assertEqual(path, ROOT / "monitor")

    def test_home_monitor_is_used_when_present(self) -> None:
        with mock.patch.dict(os.environ, {"CAMOUFOX_HOME": str(ROOT)}):
            self.assertEqual(MOD._monitor_path(), ROOT / "monitor")


class AllocArgvTests(unittest.TestCase):
    def test_fresh_slot_has_no_reuse(self) -> None:
        with mock.patch.object(MOD, "slot_exists", return_value=False):
            argv = MOD.alloc_argv(entry())
        self.assertNotIn("--reuse", argv)
        self.assertIn("--model", argv)

    def test_released_slot_is_reused(self) -> None:
        # `down` leaves the slot directory behind; `up` must ask for --reuse.
        with mock.patch.object(MOD, "slot_exists", return_value=True):
            argv = MOD.alloc_argv(entry())
        self.assertIn("--reuse", argv)

    def test_profile_is_passed_through(self) -> None:
        with mock.patch.object(MOD, "slot_exists", return_value=False):
            argv = MOD.alloc_argv(entry(profile="alpha"))
        index = argv.index("--profile")
        self.assertEqual(argv[index + 1], "alpha")


class UpAfterDownTests(unittest.TestCase):
    def test_second_up_reuses_the_slot(self) -> None:
        calls: list[list[str]] = []

        def fake_run(argv, dry_run):
            calls.append(argv)
            return None

        with mock.patch.object(MOD, "slot_exists", return_value=True), \
                mock.patch.object(MOD, "run_slot", side_effect=fake_run), \
                mock.patch.object(MOD, "announce"):
            MOD.cmd_up([entry()], dry_run=True)
        self.assertTrue(calls)
        self.assertIn("--reuse", calls[0])


if __name__ == "__main__":
    unittest.main()
