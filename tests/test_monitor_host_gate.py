"""Host and Origin gate for the local monitor.

The monitor has no authentication; a browser page must not be able to drive it
via DNS rebinding or CSRF. These tests exercise the policy functions and a real
loopback HTTP server (temp DB, no daemon, no browser, no credentials).
"""

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitor"))
import monitor  # noqa: E402

os.environ["MONITOR_QUIET"] = "1"


class SplitAndPolicyTests(unittest.TestCase):
    def test_split_host_port(self) -> None:
        cases = {
            "127.0.0.1": ("127.0.0.1", None),
            "127.0.0.1:8788": ("127.0.0.1", 8788),
            "LOCALHOST:9999": ("localhost", 9999),
            "localhost.": ("localhost", None),
            "[::1]": ("::1", None),
            "[::1]:8788": ("::1", 8788),
            " [::1]:8788 ": ("::1", 8788),
            "evil.example:8788": ("evil.example", 8788),
            "": ("", None),
            "::1": ("", None),
            "host:abc": ("", None),
            "host:0": ("", None),
            "a/b": ("", None),
            "user@host": ("", None),
        }
        for raw, expected in cases.items():
            self.assertEqual(monitor.split_host_port(raw), expected, raw)

    def test_default_allowlist_has_no_wildcards(self) -> None:
        self.assertEqual(
            monitor.resolve_allowed_hosts(),
            frozenset({"127.0.0.1", "localhost", "::1"}),
        )
        self.assertNotIn("*", monitor.resolve_allowed_hosts())

    def test_bind_host_is_added(self) -> None:
        allowed = monitor.resolve_allowed_hosts("192.168.1.9")
        self.assertIn("192.168.1.9", allowed)
        self.assertIn("127.0.0.1", allowed)

    def test_wildcard_bind_does_not_become_an_allowed_host(self) -> None:
        for bind in ("0.0.0.0", "::", "*"):
            allowed = monitor.resolve_allowed_hosts(bind)
            self.assertNotIn(bind, allowed, bind)
            self.assertIn("localhost", allowed, bind)

    def test_env_entries_are_exact_hosts(self) -> None:
        allowed = monitor.resolve_allowed_hosts(
            "127.0.0.1", "monitor.example.com, 10.0.0.5:9999, [fd00::1]:80"
        )
        self.assertIn("monitor.example.com", allowed)
        self.assertIn("10.0.0.5", allowed)
        self.assertIn("fd00::1", allowed)

    def test_env_wildcards_and_urls_are_rejected(self) -> None:
        for raw in ("*.example.com", "https://monitor.example.com", "a/b", "*"):
            with self.assertRaises(ValueError, msg=raw):
                monitor.resolve_allowed_hosts("127.0.0.1", raw)

    def test_host_is_allowed(self) -> None:
        allowed = monitor.resolve_allowed_hosts()
        for raw in (
            "127.0.0.1",
            "127.0.0.1:8788",
            "localhost",
            "LOCALHOST:8788",
            "[::1]",
            "[::1]:8788",
            "127.0.0.1.",
        ):
            self.assertTrue(monitor.host_is_allowed(raw, allowed), raw)
        for raw in (
            "",
            "evil.example",
            "evil.example:8788",
            "127.0.0.1.evil.example",
            "notlocalhost",
            "localhost@evil.example",
        ):
            self.assertFalse(monitor.host_is_allowed(raw, allowed), raw)

    def test_origin_is_allowed(self) -> None:
        allowed = monitor.resolve_allowed_hosts()
        for origin in (
            "http://127.0.0.1:8788",
            "http://localhost:8788",
            "http://[::1]:8788",
            "http://127.0.0.1",  # default port: reverse proxy on 80
            "https://localhost",  # default port: reverse proxy on 443
        ):
            self.assertTrue(monitor.origin_is_allowed(origin, allowed, 8788), origin)
        for origin in (
            "https://evil.example",
            "http://127.0.0.1:9999",
            "http://127.0.0.1.evil.example:8788",
            "null",
            "",
            "http://127.0.0.1:8788/path",
            "http://user:pass@127.0.0.1:8788",
            "ftp://127.0.0.1:8788",
        ):
            self.assertFalse(monitor.origin_is_allowed(origin, allowed, 8788), origin)

    def test_origin_for_proxy_host(self) -> None:
        allowed = monitor.resolve_allowed_hosts("127.0.0.1", "monitor.example.com")
        self.assertTrue(
            monitor.origin_is_allowed("https://monitor.example.com", allowed, 8788)
        )
        self.assertTrue(
            monitor.origin_is_allowed("http://monitor.example.com:80", allowed, 8788)
        )
        self.assertFalse(
            monitor.origin_is_allowed("https://monitor.example.com:8443", allowed, 8788)
        )

    def test_fetch_site(self) -> None:
        for value in (None, "", "same-origin", "same-site", "none"):
            self.assertTrue(monitor.fetch_site_is_allowed(value), value)
        self.assertFalse(monitor.fetch_site_is_allowed("cross-site"))
        self.assertFalse(monitor.fetch_site_is_allowed("Cross-Site"))


class _ServerCase(unittest.TestCase):
    handler: type = monitor.Handler

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.handler.registry = monitor.Registry(str(Path(cls.tmp.name) / "monitor.db"))
        cls.httpd = monitor.Server(("127.0.0.1", 0), cls.handler)
        cls.port = int(cls.httpd.server_address[1])
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)
        cls.tmp.cleanup()

    def request(
        self,
        method: str,
        path: str,
        *,
        host: str | None = None,
        headers: dict | None = None,
        body: dict | None = None,
        port: int | None = None,
    ) -> tuple[int, dict[str, str], dict]:
        hdrs = dict(headers or {})
        if host is not None:
            hdrs["Host"] = host
        payload = json.dumps(body).encode() if body is not None else None
        if payload is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=5)
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            parsed = json.loads(raw.decode() or "{}")
            return resp.status, dict(resp.getheaders()), parsed
        finally:
            conn.close()

    def get(self, path: str = "/api/health", **kwargs) -> tuple[int, dict, dict]:
        return self.request("GET", path, **kwargs)

    def post(self, path: str = "/api/refresh", **kwargs) -> tuple[int, dict, dict]:
        return self.request("POST", path, **kwargs)


class HostGateLiveTests(_ServerCase):
    def test_allowed_host_with_port(self) -> None:
        status, _headers, payload = self.get(host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_allowed_host_without_port(self) -> None:
        status, _headers, payload = self.get(host="127.0.0.1")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_localhost_is_allowed(self) -> None:
        status, _headers, payload = self.get(host=f"localhost:{self.port}")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_ipv6_loopback_is_allowed(self) -> None:
        status, _headers, payload = self.get(host=f"[::1]:{self.port}")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_foreign_host_is_rejected(self) -> None:
        status, headers, payload = self.get(host=f"evil.example:{self.port}")
        self.assertEqual(status, 403)
        self.assertFalse(payload["ok"])
        self.assertIn("Host", payload["error"])
        self.assertEqual(headers.get("Content-Type"), "application/json; charset=utf-8")

    def test_foreign_host_with_bad_suffix_is_rejected(self) -> None:
        status, _headers, _payload = self.get(host=f"127.0.0.1.evil.example:{self.port}")
        self.assertEqual(status, 403)

    def test_forwarded_host_is_not_trusted(self) -> None:
        status, _headers, payload = self.get(
            host=f"evil.example:{self.port}",
            headers={"X-Forwarded-Host": f"127.0.0.1:{self.port}"},
        )
        self.assertEqual(status, 403)
        self.assertIn("Host", payload["error"])

    def test_missing_host_is_rejected(self) -> None:
        status, _headers, payload = self.get(host="")
        self.assertEqual(status, 403)
        self.assertIn("Host", payload["error"])

    def test_state_is_protected_by_host_gate(self) -> None:
        status, _headers, payload = self.get("/api/state", host=f"evil.example:{self.port}")
        self.assertEqual(status, 403)
        self.assertFalse(payload["ok"])

    def test_get_without_origin_is_allowed(self) -> None:
        status, _headers, _payload = self.get(host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 200)


class OriginGateLiveTests(_ServerCase):
    def test_post_same_origin_is_allowed(self) -> None:
        status, _headers, payload = self.post(
            host=f"127.0.0.1:{self.port}",
            headers={"Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_post_localhost_origin_is_allowed(self) -> None:
        status, _headers, payload = self.post(
            host=f"localhost:{self.port}",
            headers={"Origin": f"http://localhost:{self.port}"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_post_foreign_origin_is_rejected(self) -> None:
        status, _headers, payload = self.post(
            host=f"127.0.0.1:{self.port}",
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertIn("Origin", payload["error"])

    def test_post_wrong_port_origin_is_rejected(self) -> None:
        status, _headers, payload = self.post(
            host=f"127.0.0.1:{self.port}",
            headers={"Origin": "http://127.0.0.1:1"},
        )
        self.assertEqual(status, 403)
        self.assertIn("Origin", payload["error"])

    def test_post_null_origin_is_rejected(self) -> None:
        status, _headers, _payload = self.post(
            host=f"127.0.0.1:{self.port}", headers={"Origin": "null"}
        )
        self.assertEqual(status, 403)

    def test_post_cross_site_fetch_metadata_is_rejected(self) -> None:
        status, _headers, payload = self.post(
            host=f"127.0.0.1:{self.port}",
            headers={
                "Origin": f"http://127.0.0.1:{self.port}",
                "Sec-Fetch-Site": "cross-site",
            },
        )
        self.assertEqual(status, 403)
        self.assertIn("Cross-Site", payload["error"])

    def test_post_without_origin_is_allowed(self) -> None:
        status, _headers, payload = self.post(host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_post_foreign_host_is_rejected_even_without_origin(self) -> None:
        status, _headers, payload = self.post(host=f"evil.example:{self.port}")
        self.assertEqual(status, 403)
        self.assertIn("Host", payload["error"])

    def test_register_without_origin_creates_agent(self) -> None:
        status, _headers, payload = self.post(
            "/api/agents/register",
            host=f"127.0.0.1:{self.port}",
            body={"name": "gate-test", "task": "host-origin-gate", "kind": "ai-agent"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["id"])
        self.assertTrue(payload["token"])

    def test_register_with_foreign_origin_creates_nothing(self) -> None:
        status, _headers, _payload = self.post(
            "/api/agents/register",
            host=f"127.0.0.1:{self.port}",
            headers={"Origin": "https://evil.example"},
            body={"name": "evil-agent", "task": "csrf"},
        )
        self.assertEqual(status, 403)

    def test_options_has_no_cors(self) -> None:
        status, headers, _payload = self.request(
            "OPTIONS", "/api/refresh", host=f"127.0.0.1:{self.port}"
        )
        self.assertEqual(status, 405)
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_options_from_foreign_host_is_rejected(self) -> None:
        status, _headers, payload = self.request(
            "OPTIONS", "/api/refresh", host=f"evil.example:{self.port}"
        )
        self.assertEqual(status, 403)
        self.assertIn("Host", payload["error"])


class _OverrideHandler(monitor.Handler):
    allowed_hosts = monitor.resolve_allowed_hosts(
        "127.0.0.1", "monitor.example.com,10.0.0.5:8788"
    )


class AllowedHostsOverrideLiveTests(_ServerCase):
    handler = _OverrideHandler

    def test_configured_proxy_host_is_allowed(self) -> None:
        status, _headers, payload = self.get(host=f"monitor.example.com:{self.port}")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_second_configured_host_is_allowed(self) -> None:
        status, _headers, payload = self.get(host="10.0.0.5:8788")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_default_hosts_remain_allowed(self) -> None:
        status, _headers, _payload = self.get(host=f"localhost:{self.port}")
        self.assertEqual(status, 200)

    def test_unlisted_host_is_still_rejected(self) -> None:
        status, _headers, _payload = self.get(host=f"other.example:{self.port}")
        self.assertEqual(status, 403)

    def test_proxy_origin_is_allowed(self) -> None:
        status, _headers, payload = self.post(
            host=f"monitor.example.com:{self.port}",
            headers={"Origin": "https://monitor.example.com"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])


if __name__ == "__main__":
    unittest.main()
