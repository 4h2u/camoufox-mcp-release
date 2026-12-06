"""Tests for the pre-navigation origin policy (no Playwright, stdlib only)."""

import ast
import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any

MODULE_PATH = (
    Path(__file__).resolve().parents[1] / "opt" / "connect" / "origin_policy.py"
)


def load_module() -> Any:
    """Load ``opt/connect/origin_policy.py`` by path (it is not a package)."""
    spec = importlib.util.spec_from_file_location("origin_policy_under_test", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MODULE_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_module()


class ApiTests(unittest.TestCase):
    def test_error_is_value_error(self) -> None:
        self.assertTrue(issubclass(MOD.OriginPolicyError, ValueError))

    def test_policy_construction_and_repr(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://a.test"], blocked=["https://b.test"])
        self.assertEqual(repr(policy), "OriginPolicy(allowed=1, blocked=1)")
        self.assertIs(policy.check("https://a.test/x"), True)
        self.assertIs(policy.allows("https://b.test/x"), False)


class ExactMatchTests(unittest.TestCase):
    def test_exact_origin_ignores_path_query_and_fragment(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://example.com"])
        self.assertTrue(policy.check("https://example.com/a/b?c=1#frag"))

    def test_other_host_is_denied(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://example.com"])
        self.assertFalse(policy.allows("https://evil.test/"))
        with self.assertRaises(MOD.OriginPolicyError):
            policy.check("https://evil.test/")

    def test_other_scheme_is_denied(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://example.com"])
        self.assertFalse(policy.allows("http://example.com/"))
        self.assertTrue(MOD.OriginPolicy(allowed=["http://example.com"]).allows(
            "http://example.com/"
        ))

    def test_host_is_case_insensitive(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://Example.COM"])
        self.assertTrue(policy.allows("https://EXAMPLE.com/"))

    def test_scheme_less_entry_defaults_to_https(self) -> None:
        policy = MOD.OriginPolicy(allowed=["example.com"])
        self.assertTrue(policy.allows("https://example.com/"))
        self.assertFalse(policy.allows("http://example.com/"))


class SubdomainWildcardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = MOD.OriginPolicy(allowed=["https://*.example.com"])

    def test_single_and_nested_subdomains_match(self) -> None:
        self.assertTrue(self.policy.allows("https://a.example.com/"))
        self.assertTrue(self.policy.allows("https://a.b.example.com/x"))

    def test_apex_is_not_matched(self) -> None:
        self.assertFalse(self.policy.allows("https://example.com/"))

    def test_lookalike_hosts_are_not_matched(self) -> None:
        self.assertFalse(self.policy.allows("https://notexample.com/"))
        self.assertFalse(self.policy.allows("https://example.com.evil.test/"))
        self.assertFalse(self.policy.allows("https://aexample.com/"))

    def test_wildcard_respects_scheme(self) -> None:
        self.assertFalse(self.policy.allows("http://a.example.com/"))

    def test_global_wildcard(self) -> None:
        policy = MOD.OriginPolicy(allowed=["*"])
        self.assertTrue(policy.allows("https://anything.test:8443/x"))
        self.assertTrue(policy.allows("http://anything.test/"))

    def test_scheme_scoped_global_wildcard(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://*"])
        self.assertTrue(policy.allows("https://anything.test:8443/"))
        self.assertFalse(policy.allows("http://anything.test/"))


class BlockTests(unittest.TestCase):
    def test_block_wins_over_allow(self) -> None:
        policy = MOD.OriginPolicy(
            allowed=["https://*.example.com"],
            blocked=["https://ads.example.com"],
        )
        self.assertFalse(policy.allows("https://ads.example.com/x"))
        self.assertTrue(policy.allows("https://www.example.com/x"))
        with self.assertRaises(MOD.OriginPolicyError) as ctx:
            policy.check("https://ads.example.com/x")
        self.assertIn("blocked", str(ctx.exception))

    def test_blocked_only_with_empty_allowed(self) -> None:
        policy = MOD.OriginPolicy(blocked=["https://tracker.test"])
        self.assertFalse(policy.allows("https://tracker.test/pixel"))
        self.assertTrue(policy.allows("https://other.test/"))

    def test_scheme_less_block_entry_is_https_only(self) -> None:
        policy = MOD.OriginPolicy(blocked=["tracker.test"])
        self.assertFalse(policy.allows("https://tracker.test/"))
        self.assertTrue(policy.allows("http://tracker.test/"))

    def test_block_is_port_specific(self) -> None:
        policy = MOD.OriginPolicy(blocked=["https://example.com:8443"])
        self.assertFalse(policy.allows("https://example.com:8443/"))
        self.assertTrue(policy.allows("https://example.com/"))
        self.assertTrue(policy.allows("https://example.com:9443/"))

    def test_blocked_apex_does_not_block_subdomains(self) -> None:
        policy = MOD.OriginPolicy(blocked=["https://example.com"])
        self.assertFalse(policy.allows("https://example.com/"))
        self.assertTrue(policy.allows("https://a.example.com/"))


class EmptyPolicyTests(unittest.TestCase):
    def test_empty_policy_allows_any_http_origin(self) -> None:
        policy = MOD.OriginPolicy()
        for url in (
            "https://anything.test/",
            "https://example.com:8443/x",
            "https://a.b.c.example.test/",
        ):
            with self.subTest(url=url):
                self.assertTrue(policy.check(url))

    def test_empty_policy_blocks_private_targets_by_default(self) -> None:
        # P0-B: an empty allowlist means "any public host", not "any host".
        policy = MOD.OriginPolicy()
        for url in ("http://localhost:3000/app", "http://127.0.0.1/",
                    "http://192.168.1.10/", "http://[::1]/"):
            with self.subTest(url=url):
                self.assertFalse(policy.allows(url))
        self.assertTrue(MOD.OriginPolicy(block_private=False).allows(
            "http://localhost:3000/app"))

    def test_empty_policy_still_rejects_unsupported_schemes(self) -> None:
        policy = MOD.OriginPolicy()
        for url in ("ftp://example.com/", "file:///etc/passwd", "javascript:alert(1)"):
            with self.subTest(url=url):
                self.assertFalse(policy.allows(url))
                with self.assertRaises(MOD.OriginPolicyError):
                    policy.check(url)


class InvalidUrlTests(unittest.TestCase):
    INVALID_URLS = (
        "",
        "example.com",
        "not a url",
        "https://",
        "https://exa mple.com/",
        "https://example.com:99999/",
        "https://example.com:abc/",
        "https://user:pw@example.com/",
        "https://[::1]/",
        "https://example.com\\@evil.test/",
        "//example.com/",
        "ftp://example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
    )

    def test_invalid_urls_raise(self) -> None:
        policy = MOD.OriginPolicy()
        for url in self.INVALID_URLS:
            with self.subTest(url=url):
                with self.assertRaises(MOD.OriginPolicyError):
                    policy.check(url)

    def test_allows_returns_false_for_invalid_urls(self) -> None:
        policy = MOD.OriginPolicy(allowed=["*"])
        for url in self.INVALID_URLS:
            with self.subTest(url=url):
                self.assertFalse(policy.allows(url))

    def test_non_string_url_raises(self) -> None:
        policy = MOD.OriginPolicy()
        for value in (None, 123, b"https://example.com/"):
            with self.subTest(value=value):
                with self.assertRaises(MOD.OriginPolicyError):
                    policy.check(value)


class PortTests(unittest.TestCase):
    def test_entry_without_port_matches_default_port_only(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://example.com"])
        self.assertTrue(policy.allows("https://example.com/"))
        self.assertTrue(policy.allows("https://example.com:443/"))
        self.assertFalse(policy.allows("https://example.com:8443/"))
        self.assertFalse(policy.allows("https://example.com:80/"))

    def test_explicit_port_must_match_exactly(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://example.com:8443"])
        self.assertTrue(policy.allows("https://example.com:8443/"))
        self.assertFalse(policy.allows("https://example.com/"))
        self.assertFalse(policy.allows("https://example.com:443/"))
        self.assertFalse(policy.allows("https://example.com:9443/"))

    def test_http_default_port(self) -> None:
        policy = MOD.OriginPolicy(allowed=["http://example.com"])
        self.assertTrue(policy.allows("http://example.com/"))
        self.assertTrue(policy.allows("http://example.com:80/"))
        self.assertFalse(policy.allows("http://example.com:8080/"))

    def test_scheme_less_entry_with_port_defaults_to_https(self) -> None:
        policy = MOD.OriginPolicy(allowed=["example.com:8443"])
        self.assertTrue(policy.allows("https://example.com:8443/"))
        self.assertFalse(policy.allows("https://example.com/"))
        self.assertFalse(policy.allows("http://example.com:8443/"))

    def test_wildcard_port(self) -> None:
        policy = MOD.OriginPolicy(allowed=["http://localhost:*"])
        self.assertTrue(policy.allows("http://localhost/"))
        self.assertTrue(policy.allows("http://localhost:3000/"))
        self.assertTrue(policy.allows("http://localhost:65535/"))
        self.assertFalse(policy.allows("https://localhost:3000/"))

    def test_scheme_scoped_wildcard_with_explicit_port(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://*:8443"])
        self.assertTrue(policy.allows("https://example.com:8443/"))
        self.assertFalse(policy.allows("https://example.com/"))
        self.assertFalse(policy.allows("http://example.com:8443/"))


class FromNetPolicyTests(unittest.TestCase):
    def test_reads_origins_and_ignores_resource_blocks(self) -> None:
        blob = {
            "allowed_origins": ["https://api.example.com"],
            "blocked_origins": ["https://ads.example.com"],
            "block_resources": ["image", "font"],
        }
        policy = MOD.OriginPolicy.from_net_policy(blob)
        self.assertTrue(policy.allows("https://api.example.com/v1"))
        self.assertFalse(policy.allows("https://ads.example.com/pixel"))
        self.assertFalse(policy.allows("https://other.example.com/"))

    def test_missing_keys_mean_empty(self) -> None:
        policy = MOD.OriginPolicy.from_net_policy({})
        self.assertTrue(policy.allows("https://anything.test/"))
        self.assertEqual(repr(policy), "OriginPolicy(allowed=0, blocked=0)")

    def test_none_values_mean_empty(self) -> None:
        policy = MOD.OriginPolicy.from_net_policy(
            {"allowed_origins": None, "blocked_origins": None, "block_resources": None}
        )
        self.assertTrue(policy.allows("https://anything.test/"))

    def test_block_wins(self) -> None:
        policy = MOD.OriginPolicy.from_net_policy(
            {"allowed_origins": ["https://example.com"], "blocked_origins": ["https://example.com"]}
        )
        self.assertFalse(policy.allows("https://example.com/"))

    def test_scheme_less_entries_default_to_https(self) -> None:
        policy = MOD.OriginPolicy.from_net_policy({"allowed_origins": ["example.com"]})
        self.assertTrue(policy.allows("https://example.com/"))
        self.assertFalse(policy.allows("http://example.com/"))

    def test_non_mapping_policy_raises(self) -> None:
        for value in (None, [], "x", 1):
            with self.subTest(value=value):
                with self.assertRaises(MOD.OriginPolicyError):
                    MOD.OriginPolicy.from_net_policy(value)

    def test_bad_origin_lists_raise(self) -> None:
        for blob in (
            {"allowed_origins": "https://example.com"},
            {"allowed_origins": [1]},
            {"blocked_origins": {"a": 1}},
        ):
            with self.subTest(blob=blob):
                with self.assertRaises(MOD.OriginPolicyError):
                    MOD.OriginPolicy.from_net_policy(blob)

    def test_invalid_entry_raises(self) -> None:
        with self.assertRaises(MOD.OriginPolicyError):
            MOD.OriginPolicy.from_net_policy({"allowed_origins": ["https://example.com/path"]})

    def test_block_resources_do_not_deny_navigation(self) -> None:
        policy = MOD.OriginPolicy.from_net_policy({"block_resources": ["document"]})
        self.assertTrue(policy.allows("https://example.com/"))


class EntryValidationTests(unittest.TestCase):
    INVALID_ENTRIES = (
        "",
        "   ",
        "https://example.com/path",
        "https://example.com/",
        "https://example.com?x=1",
        "https://example.com#frag",
        "https://user:pw@example.com",
        "ftp://example.com",
        "https://example.com:0",
        "https://example.com:99999",
        "https://example.com:abc",
        "https://exa mple.com",
        "https://*.*.com",
        "https://*.",
        "https://exam_ple..com",
        42,
    )

    def test_invalid_entries_raise(self) -> None:
        for entry in self.INVALID_ENTRIES:
            with self.subTest(entry=entry):
                with self.assertRaises(MOD.OriginPolicyError):
                    MOD.OriginPolicy(allowed=[entry])

    def test_invalid_blocked_entry_raises(self) -> None:
        with self.assertRaises(MOD.OriginPolicyError):
            MOD.OriginPolicy(blocked=["https://example.com/path"])

    def test_bare_string_is_treated_as_one_entry(self) -> None:
        policy = MOD.OriginPolicy(allowed="example.com")
        self.assertTrue(policy.allows("https://example.com/"))

    def test_idna_entry_and_target_match(self) -> None:
        policy = MOD.OriginPolicy(allowed=["https://münchen.example"])
        self.assertTrue(policy.allows("https://xn--mnchen-3ya.example/"))


class StdlibOnlyTests(unittest.TestCase):
    def test_imports_are_stdlib_and_not_playwright(self) -> None:
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("playwright", imported)
        allowed = set(sys.stdlib_module_names) | {"__future__"}
        self.assertTrue(imported <= allowed, f"non-stdlib imports: {imported - allowed}")


if __name__ == "__main__":
    unittest.main()
