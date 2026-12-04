import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "monitor"))
import monitor  # noqa: E402


HOSTS = ("api.example.test", "/api/v2")
BOT_MARKERS = ("BOT_TOKEN_FILE",)


class UserWriteGateTest(unittest.TestCase):
    def _tmp(self, body: str) -> Path:
        handle, name = tempfile.mkstemp(suffix=".py")
        Path(name).write_text(body)
        return Path(name)

    def test_post_to_configured_host_is_blocked(self):
        path = self._tmp('c.request("POST", "/api/v2/messages", body=b"3")\n')
        self.assertIn("POST", monitor.user_write_risk(path, HOSTS))

    def test_requests_post_is_blocked(self):
        path = self._tmp('import requests\nrequests.post("https://api.example.test/v2/messages")\n')
        self.assertTrue(monitor.user_write_risk(path, HOSTS))

    def test_read_only_is_allowed(self):
        path = self._tmp('c.request("GET", "/api/v2/me")\n')
        self.assertEqual(monitor.user_write_risk(path, HOSTS), "")

    def test_non_configured_post_is_allowed(self):
        path = self._tmp('c.request("POST", "https://example.com/api/data")\n')
        self.assertEqual(monitor.user_write_risk(path, HOSTS), "")

    def test_bot_token_script_is_exempt(self):
        path = self._tmp('TOKEN_FILE = os.environ["BOT_TOKEN_FILE"]\n'
                         'c.request("POST", "/api/v2/messages")\n')
        self.assertTrue(monitor.script_uses_bot_token(path, BOT_MARKERS))

    def test_user_script_is_not_bot_path(self):
        path = self._tmp('c.request("GET", "/api/v2/me")\n')
        self.assertFalse(monitor.script_uses_bot_token(path, BOT_MARKERS))


if __name__ == "__main__":
    unittest.main()
