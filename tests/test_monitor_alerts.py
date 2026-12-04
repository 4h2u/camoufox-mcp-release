import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitor"))
import monitor  # noqa: E402


class AlertTests(unittest.TestCase):
    def test_busy_daemon(self) -> None:
        daemons = [{"id": "main", "ok": True, "current_cmd": "eval", "cmd_age_ms": 21000}]
        alerts = monitor._alerts(daemons)
        self.assertTrue(any(item["kind"] == "daemon_busy" for item in alerts))

    def test_healthy_no_alerts(self) -> None:
        daemons = [{"id": "main", "ok": True, "current_cmd": None, "cmd_age_ms": 100}]
        self.assertEqual(monitor._alerts(daemons), [])

    def test_offline_daemon_is_not_busy(self) -> None:
        daemons = [{"id": "main", "ok": False, "current_cmd": "eval", "cmd_age_ms": 21000}]
        self.assertEqual(monitor._alerts(daemons), [])


if __name__ == "__main__":
    unittest.main()
