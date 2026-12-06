"""Path jail and URL redaction. Imports camoufox-session without starting it."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_jail", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()

class ResolveInputPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_root = MOD.ROOT
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "session"
        self.inbox = self.root / "inbox"
        self.inbox.mkdir(parents=True)
        self.outside = self.base / "outside"
        self.outside.mkdir()
        MOD.ROOT = self.root
        self.allow = [self.root, self.inbox]

    def tearDown(self) -> None:
        MOD.ROOT = self._old_root
        self.tmp.cleanup()

    def test_allowed_including_equality(self) -> None:
        target = self.inbox / "ok.txt"
        target.write_text("ok", encoding="utf-8")
        got = MOD.resolve_input_path(str(target), allow_dirs=self.allow)
        self.assertEqual(got, target.resolve())
        self.assertEqual(MOD.resolve_input_path(str(self.root), allow_dirs=self.allow), self.root.resolve())
        self.assertEqual(MOD.resolve_input_path(str(self.inbox), allow_dirs=self.allow), self.inbox.resolve())

    def test_relative_under_root(self) -> None:
        target = self.inbox / "rel.txt"
        target.write_text("rel", encoding="utf-8")
        got = MOD.resolve_input_path("inbox/rel.txt", allow_dirs=self.allow)
        self.assertEqual(got, target.resolve())
        self.assertTrue(str(got).startswith(str(self.root.resolve())))

    def test_dotdot_escape(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            MOD.resolve_input_path("../outside/secret.txt", allow_dirs=self.allow)
        self.assertEqual(str(ctx.exception), "path outside allowed input directories")
        with self.assertRaises(ValueError) as ctx:
            MOD.resolve_input_path(str(self.outside / "secret.txt"), allow_dirs=self.allow)
        self.assertEqual(str(ctx.exception), "path outside allowed input directories")

    def test_symlink_escape(self) -> None:
        secret = self.outside / "secret.txt"
        secret.write_text("nope", encoding="utf-8")
        link = self.inbox / "link.txt"
        link.symlink_to(secret)
        with self.assertRaises(ValueError) as ctx:
            MOD.resolve_input_path(str(link), allow_dirs=self.allow)
        self.assertEqual(str(ctx.exception), "path outside allowed input directories")
        with self.assertRaises(ValueError) as ctx:
            MOD.resolve_input_path("inbox/link.txt", allow_dirs=self.allow)
        self.assertEqual(str(ctx.exception), "path outside allowed input directories")


class RedactUrlTests(unittest.TestCase):
    def test_query(self) -> None:
        self.assertEqual(
            MOD._redact_url("https://ex.example/p?foo=1&token=abc&bar=2"),
            "https://ex.example/p?foo=1&token=<redacted>&bar=2",
        )
        self.assertEqual(
            MOD._redact_url("https://ex.example/p?Access_Token=abc"),
            "https://ex.example/p?Access_Token=<redacted>",
        )

    def test_fragment(self) -> None:
        self.assertEqual(
            MOD._redact_url("https://ex.example/p#access_token=xyz&x=1"),
            "https://ex.example/p#access_token=<redacted>&x=1",
        )
        self.assertEqual(
            MOD._redact_url("https://ex.example/cb?foo=1#refresh_token=f"),
            "https://ex.example/cb?foo=1#refresh_token=<redacted>",
        )
        self.assertEqual(
            MOD._redact_url("https://ex.example/cb?token=q#Password=f"),
            "https://ex.example/cb?token=<redacted>#Password=<redacted>",
        )

    def test_encoded(self) -> None:
        self.assertEqual(
            MOD._redact_url("https://ex.example/p?%74oken=abc&foo=1"),
            "https://ex.example/p?%74oken=<redacted>&foo=1",
        )
        self.assertEqual(
            MOD._redact_url("https://ex.example/p#%54oken=abc"),
            "https://ex.example/p#%54oken=<redacted>",
        )
        self.assertEqual(
            MOD._redact_url("https://ex.example/p?%2574oken=abc"),
            "https://ex.example/p?%2574oken=<redacted>",
        )

    def test_userinfo(self) -> None:
        self.assertEqual(
            MOD._redact_url("https://user:pass@ex.example/p?foo=1"),
            "https://<redacted>:<redacted>@ex.example/p?foo=1",
        )

    def test_unchanged(self) -> None:
        samples = [
            "https://ex.example/p",
            "https://ex.example/p?foo=1&bar=two",
            "https://ex.example/p?foo=1#section",
            "https://ex.example/p#just-a-fragment",
            "https://ex.example/p?foo=%74oken",
            "https://ex.example/p?%66oo=1#bar=2",
        ]
        for url in samples:
            self.assertEqual(MOD._redact_url(url), url)


if __name__ == "__main__":
    unittest.main()
