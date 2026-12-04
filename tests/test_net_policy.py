"""Network policy: origin matching, decisions, validation, persistence."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_netpolicy", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()


class OriginMatchTests(unittest.TestCase):
    def test_exact_origin(self) -> None:
        self.assertTrue(MOD.origin_match("https://example.com", "https://example.com/a?b=1"))
        self.assertTrue(MOD.origin_match("https://example.com:443", "https://example.com/x"))
        self.assertTrue(MOD.origin_match("http://example.com", "http://example.com/"))

    def test_port_mismatch(self) -> None:
        self.assertFalse(MOD.origin_match("https://example.com", "https://example.com:8443/a"))
        self.assertFalse(MOD.origin_match("https://example.com:8443", "https://example.com/a"))
        self.assertTrue(MOD.origin_match("https://example.com:8443", "https://example.com:8443/a"))

    def test_wildcards(self) -> None:
        self.assertTrue(MOD.origin_match("*", "https://anything.invalid/x"))
        self.assertTrue(MOD.origin_match("https://*.example.com", "https://sub.example.com/a"))
        self.assertTrue(MOD.origin_match("https://*.example.com", "https://a.b.example.com/a"))
        self.assertFalse(MOD.origin_match("https://*.example.com", "https://example.com/a"))
        self.assertTrue(MOD.origin_match("http://localhost:*", "http://localhost:3000/x"))
        self.assertTrue(MOD.origin_match("http://localhost:*", "http://localhost/x"))

    def test_invalid_patterns(self) -> None:
        for pattern in ("ftp://example.com", "https://example.com/path", "https://exa mple.com",
                        "https://user:pw@example.com", "https://example.com:99999", ""):
            self.assertFalse(MOD.origin_match(pattern, "https://example.com/"), pattern)


class PolicyDecisionTests(unittest.TestCase):
    def policy(self, **kwargs: Any) -> dict:
        base = {"allowed_origins": [], "blocked_origins": [], "block_resources": []}
        base.update(kwargs)
        return base

    def test_empty_allows(self) -> None:
        self.assertEqual(MOD.policy_decision("https://x.test/a", "image", self.policy()), "allow")

    def test_blocklist_wins(self) -> None:
        policy = self.policy(allowed_origins=["https://x.test"], blocked_origins=["https://x.test"])
        self.assertEqual(MOD.policy_decision("https://x.test/a", "document", policy), "block")

    def test_allowlist_restricts(self) -> None:
        policy = self.policy(allowed_origins=["https://x.test"])
        self.assertEqual(MOD.policy_decision("https://x.test/a", "document", policy), "allow")
        self.assertEqual(MOD.policy_decision("https://y.test/a", "document", policy), "block")

    def test_resource_block(self) -> None:
        policy = self.policy(block_resources=["image", "font"])
        self.assertEqual(MOD.policy_decision("https://x.test/a.png", "image", policy), "block")
        self.assertEqual(MOD.policy_decision("https://x.test/a.js", "script", policy), "allow")


class ValidationTests(unittest.TestCase):
    def test_defaults(self) -> None:
        policy = MOD.validate_net_policy({})
        self.assertEqual(policy["allowed_origins"], [])
        self.assertFalse(MOD.net_policy_active(policy))

    def test_none_is_empty(self) -> None:
        policy = MOD.validate_net_policy({"allowed_origins": None, "blocked_origins": None})
        self.assertEqual(policy["blocked_origins"], [])

    def test_errors(self) -> None:
        with self.assertRaises(ValueError):
            MOD.validate_net_policy({"allowed_origins": "https://x.test"})
        with self.assertRaises(ValueError):
            MOD.validate_net_policy({"blocked_origins": ["ftp://x.test"]})
        with self.assertRaises(ValueError):
            MOD.validate_net_policy({"block_resources": ["video"]})
        with self.assertRaises(ValueError):
            MOD.validate_net_policy({"block_resources": [1]})


class PersistenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_root = MOD.ROOT
        self.tmp = tempfile.TemporaryDirectory()
        MOD.ROOT = Path(self.tmp.name)
        self.state = type("State", (), {})()
        self.state.id = "ctx1"
        self.state.net_policy = {"allowed_origins": ["https://x.test"],
                                 "blocked_origins": [], "block_resources": ["image"]}

    def tearDown(self) -> None:
        MOD.ROOT = self._old_root
        self.tmp.cleanup()

    def test_roundtrip(self) -> None:
        MOD.write_net_policy(self.state)
        loaded = MOD.read_net_policy("ctx1")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["allowed_origins"], ["https://x.test"])
        self.assertEqual(loaded["block_resources"], ["image"])

    def test_missing_returns_none(self) -> None:
        self.assertIsNone(MOD.read_net_policy("nope"))


if __name__ == "__main__":
    unittest.main()
