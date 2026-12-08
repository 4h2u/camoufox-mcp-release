"""Opt-in live smoke test for the mini captcha MCP against a real mirror.

Disabled by default.  Point it at an existing loopback mirror URL and set
``CAPTCHA_MCP_LIVE=1``.  The test only attaches, reads state, captures one
frame and releases; it never clicks a live challenge.

    CAPTCHA_MCP_LIVE=1 CAPTCHA_MCP_URL='http://127.0.0.1:PORT/TOKEN/' \\
      python3 -m unittest tests/live/test_captcha_mcp_live.py -v
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for candidate in (ROOT / "opt" / "connect", ROOT / "tests"):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from support.captcha_mcp_client import CaptchaMcpProcess  # noqa: E402

LIVE = os.environ.get("CAPTCHA_MCP_LIVE") == "1"
URL = os.environ.get("CAPTCHA_MCP_URL", "")


@unittest.skipUnless(
    LIVE and URL,
    "set CAPTCHA_MCP_LIVE=1 and CAPTCHA_MCP_URL to run the live mirror smoke",
)
class CaptchaMcpLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mcp = CaptchaMcpProcess(timeout=20.0)
        self.addCleanup(self.mcp.close)

    def call(self, name: str, arguments: dict) -> dict:
        result = self.mcp.call(name, arguments)
        payload = result.get("structuredContent") or {}
        self.assertFalse(result.get("isError"), payload)
        return payload

    def test_attach_state_capture_release(self) -> None:
        attached = self.call("captcha_attach", {"url": URL, "ttl_ms": 60_000})
        ticket = attached["handle"]["ticket_id"]
        scratch = attached["scratch_dir"]
        self.assertTrue(Path(scratch).is_dir())
        self.assertTrue(attached["surface"]["surface_id"])
        state = self.call("captcha_state", {"ticket": ticket})
        self.assertEqual(
            state["surface_id"], attached["surface"]["surface_id"]
        )
        captured = self.call(
            "captcha_capture",
            {"ticket": ticket, "mode": "single", "sheet": False},
        )
        self.assertGreaterEqual(captured["frame_count"], 1)
        self.assertTrue(Path(captured["frames"][0]["path"]).is_file())
        released = self.call(
            "captcha_release", {"ticket": ticket, "purge": True}
        )
        self.assertTrue(released["released"])
        self.assertFalse(released["browser_closed"])
        self.assertFalse(Path(scratch).exists())


if __name__ == "__main__":
    unittest.main()
