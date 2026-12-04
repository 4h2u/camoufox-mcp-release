import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from authgrab import CookieStore, SiteAdapter, grab
from authgrab.grabber import token_presence
from authgrab.registry import load_sites


class FakeSession:
    """A session whose eval only ever returns the presence marker."""

    def __init__(self, token=""):
        self.token = token
        self.calls = []

    def pages(self):
        return [{"id": 7, "url": "https://example.net/home"}]

    def page_for(self, domains):
        return self.pages()[0]

    def evaluate(self, expr, page_id=None, timeout=30.0):
        self.calls.append(expr)
        return "yes" if self.token else "no"


class CookieTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = Path(self.tmp.name) / "cookies.sqlite"
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE moz_cookies (host TEXT, isSecure INTEGER, expiry INTEGER)"
        )
        conn.executemany(
            "INSERT INTO moz_cookies VALUES (?, ?, ?)",
            [
                (".example.net", 1, 0),
                ("example.net", 1, 4102444800),
                ("api.example.net", 0, 0),
                ("example.com", 1, 0),
            ],
        )
        conn.commit()
        conn.close()
        self.store = CookieStore(path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_domains_are_grouped_without_values(self):
        rows = self.store.domains()
        site = next(item for item in rows if item.host == "example.net")
        self.assertEqual(site.count, 2)
        self.assertEqual(site.session, 1)
        self.assertFalse(hasattr(site, "value"))

    def test_grab_filters_domains_and_returns_no_token_value(self):
        adapter = SiteAdapter("test", ("example.net",), token_keys=("token",))
        result = grab(FakeSession("secret"), self.store, adapter)
        self.assertTrue(result["token_present"])
        self.assertNotIn("token", result)
        self.assertEqual(
            {item["host"] for item in result["cookies"]},
            {"example.net", "api.example.net"},
        )

    def test_presence_probe_never_asks_for_the_value(self):
        adapter = SiteAdapter("test", ("example.net",), token_keys=("token",))
        session = FakeSession("secret")
        present, source = token_presence(session, adapter)
        self.assertTrue(present)
        self.assertIn("localStorage", source)
        # The evaluate expression must reduce the value to a marker.
        self.assertTrue(session.calls)
        self.assertNotIn("secret", " ".join(session.calls))
        self.assertIn("'yes'", session.calls[0])

    def test_absent_token_is_reported_as_false(self):
        adapter = SiteAdapter("test", ("example.net",), token_keys=("token",))
        present, source = token_presence(FakeSession(""), adapter)
        self.assertFalse(present)
        self.assertEqual(source, "")
        self.assertFalse(grab(FakeSession(""), self.store, adapter)["token_present"])


class CliTests(unittest.TestCase):
    """The CLI must not keep dead branches for removed options."""

    def test_list_runs(self) -> None:
        from authgrab.cli import main
        self.assertEqual(main(["list"]), 0)

    def test_presence_without_socket_fails_cleanly(self) -> None:
        from authgrab.cli import main
        with self.assertRaises(SystemExit) as ctx:
            main(["presence", "--site", "example",
                  "--socket", "/nonexistent/session.sock"])
        self.assertEqual(ctx.exception.code, 2)

    def test_no_reveal_option(self) -> None:
        from authgrab.cli import main
        with self.assertRaises(SystemExit) as ctx:
            main(["presence", "--site", "example", "--reveal"])
        self.assertEqual(ctx.exception.code, 2)


class ConfigTests(unittest.TestCase):
    def test_custom_site_from_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            path.write_text(
                json.dumps(
                    {
                        "sites": [
                            {
                                "name": "example",
                                "domains": ["example.com"],
                                "token_keys": ["session"],
                                "strategies": ["local_storage"],
                            }
                        ]
                    }
                )
            )
            sites = load_sites(path)
        example = next(item for item in sites if item.name == "example")
        self.assertTrue(example.matches("app.example.com"))
        self.assertEqual(example.token_keys, ("session",))


if __name__ == "__main__":
    unittest.main()
