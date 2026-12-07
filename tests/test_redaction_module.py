"""Tests für ``opt/connect/redaction.py``.

Das Modul wird direkt über den Pfad geladen, damit der Test ohne Daemon,
Socket oder Playwright läuft::

    python3 -m unittest tests.test_redaction_module -v
"""

import ast
import importlib.util
import unittest
from pathlib import Path
from typing import Any

MODULE_PATH = Path(__file__).resolve().parents[1] / "opt" / "connect" / "redaction.py"


def load_redaction() -> Any:
    """Lädt ``redaction.py`` als eigenständiges Modul (ohne Package-Kontext)."""
    spec = importlib.util.spec_from_file_location("camoufox_redaction", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MODULE_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_redaction()
R: str = MOD.REDACTED

JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
GIT_SHA1 = "356a192b7913b04c54574d18c28d46e6395428ab"  # 40 Zeichen
GIT_SHA256 = "0123456789abcdef" * 4  # 64 Zeichen
HEX_48 = "0123456789abcdef" * 3  # 48 Zeichen, keine Git-Länge
MD5_HEX = "0123456789abcdef" * 2  # 32 Zeichen, MD5-/UUID-Größe
#: Standard-Base64 mit ``+``, ``/`` und ``==``-Padding (44 Zeichen).
B64_PADDED = "CzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YQ=="
#: Standard-Base64 mit ``+`` und ``/``, ohne Padding (40 Zeichen).
B64_UNPADDED = "CzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8"
#: Genau 32 Zeichen inklusive ``==``-Padding (30 Zeichen Rumpf).
B64_MIN = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1Mg=="


class ModuleTests(unittest.TestCase):
    def test_constant_and_api(self) -> None:
        self.assertEqual(R, "<redacted>")
        for name in ("redact_text", "redact_url", "redact_obj"):
            self.assertTrue(callable(getattr(MOD, name)), name)

    def test_no_playwright_dependency(self) -> None:
        """Nur stdlib-Importe; kein Playwright, kein Daemon-Modul."""
        source = MODULE_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertLessEqual(imported, {"__future__", "re", "typing", "urllib"})
        self.assertNotIn("playwright", imported)


class RedactUrlTests(unittest.TestCase):
    def test_query_keys(self) -> None:
        url = "https://ex.example/cb?code=abc&state=xyz&access_token=SECRET&foo=1"
        self.assertEqual(
            MOD.redact_url(url),
            f"https://ex.example/cb?code={R}&state=xyz&access_token={R}&foo=1",
        )

    def test_case_insensitive(self) -> None:
        url = "https://ex.example/p?Access_Token=abc&Password=p&TOKEN=t&SessionId=s"
        self.assertEqual(
            MOD.redact_url(url),
            f"https://ex.example/p?Access_Token={R}&Password={R}&TOKEN={R}&SessionId={R}",
        )

    def test_fragment(self) -> None:
        self.assertEqual(
            MOD.redact_url("https://ex.example/p#access_token=xyz&x=1"),
            f"https://ex.example/p#access_token={R}&x=1",
        )
        self.assertEqual(
            MOD.redact_url("https://ex.example/cb?foo=1#refresh_token=f"),
            f"https://ex.example/cb?foo=1#refresh_token={R}",
        )
        self.assertEqual(
            MOD.redact_url("https://ex.example/cb?token=q#Password=f"),
            f"https://ex.example/cb?token={R}#Password={R}",
        )
        # Router-Form im Fragment
        self.assertEqual(
            MOD.redact_url("https://ex.example/p#/cb?token=q&x=1"),
            f"https://ex.example/p#/cb?token={R}&x=1",
        )

    def test_percent_encoded_keys(self) -> None:
        self.assertEqual(
            MOD.redact_url("https://ex.example/p?%74oken=abc&foo=1"),
            f"https://ex.example/p?%74oken={R}&foo=1",
        )
        self.assertEqual(
            MOD.redact_url("https://ex.example/p#%54oken=abc"),
            f"https://ex.example/p#%54oken={R}",
        )
        # doppelt kodiert
        self.assertEqual(
            MOD.redact_url("https://ex.example/p?%2574oken=abc"),
            f"https://ex.example/p?%2574oken={R}",
        )
        # Klammernotation und kodierter Unterstrich
        self.assertEqual(
            MOD.redact_url("https://ex.example/p?user%5Bpassword%5D=abc"),
            f"https://ex.example/p?user%5Bpassword%5D={R}",
        )
        self.assertEqual(
            MOD.redact_url("https://ex.example/p?%61ccess%5Ftoken=abc"),
            f"https://ex.example/p?%61ccess%5Ftoken={R}",
        )

    def test_value_edges(self) -> None:
        self.assertEqual(MOD.redact_url("https://ex.example/p?token="), f"https://ex.example/p?token={R}")
        self.assertEqual(MOD.redact_url("https://ex.example/p?token=a=b"), f"https://ex.example/p?token={R}")
        self.assertEqual(MOD.redact_url("https://ex.example/p?token"), "https://ex.example/p?token")

    def test_unchanged(self) -> None:
        samples = [
            "https://ex.example/p",
            "https://ex.example/p?foo=1&bar=two",
            "https://ex.example/p?foo=1#section",
            "https://ex.example/p#just-a-fragment",
            "https://ex.example/p?monkey=1&status_code=200&oauth=1&obsession=1",
        ]
        for url in samples:
            with self.subTest(url=url):
                self.assertEqual(MOD.redact_url(url), url)
                self.assertEqual(MOD.redact_url(MOD.redact_url(url)), url)

    def test_idempotent(self) -> None:
        url = "https://ex.example/cb?code=abc&access_token=x#refresh_token=y"
        once = MOD.redact_url(url)
        self.assertEqual(MOD.redact_url(once), once)


class UserinfoTests(unittest.TestCase):
    """Credentials in der URL-Authority (``user:pass@host``)."""

    def test_user_and_password_are_masked(self) -> None:
        url = "https://user:pass@ex.example:8443/p?token=x#frag"
        self.assertEqual(
            MOD.redact_url(url),
            f"https://{R}:{R}@ex.example:8443/p?token={R}#frag",
        )

    def test_user_only_and_empty_user(self) -> None:
        self.assertEqual(
            MOD.redact_url("https://user@ex.example/p"),
            f"https://{R}@ex.example/p",
        )
        self.assertEqual(
            MOD.redact_url("https://:pass@ex.example/p"),
            f"https://{R}:{R}@ex.example/p",
        )

    def test_at_outside_authority_is_kept(self) -> None:
        samples = [
            "https://ex.example/p/a@b",
            "https://ex.example/p?email=a@b",
            "https://ex.example/p#a@b",
            "mailto:user@ex.example",
            "user@ex.example",
        ]
        for url in samples:
            with self.subTest(url=url):
                self.assertEqual(MOD.redact_url(url), url)

    def test_userinfo_in_plain_text(self) -> None:
        out = MOD.redact_text("open https://user:pass@ex.example/p now")
        self.assertEqual(out, f"open https://{R}:{R}@ex.example/p now")
        self.assertNotIn("pass", out)

    def test_idempotent(self) -> None:
        url = "https://user:pass@ex.example/p?token=1"
        once = MOD.redact_url(url)
        self.assertEqual(MOD.redact_url(once), once)


class NestedUrlTests(unittest.TestCase):
    """URLs in Query-/Fragment-Werten werden rekursiv redigiert."""

    def test_nested_query_value(self) -> None:
        url = "https://ex.example/cb?redirect=https://x.example/?token=abc&state=1"
        self.assertEqual(
            MOD.redact_url(url),
            f"https://ex.example/cb?redirect=https://x.example/?token={R}&state=1",
        )

    def test_nested_fragment_value(self) -> None:
        url = "https://ex.example/p#next=https://x.example/?access_token=abc"
        self.assertEqual(
            MOD.redact_url(url),
            f"https://ex.example/p#next=https://x.example/?access_token={R}",
        )

    def test_nested_userinfo(self) -> None:
        url = "https://ex.example/p?next=https://u:p@x.example/?secret=1"
        self.assertEqual(
            MOD.redact_url(url),
            f"https://ex.example/p?next=https://{R}:{R}@x.example/?secret={R}",
        )

    def test_nested_in_plain_text(self) -> None:
        relative = "GET /cb?redirect=https://x.example/?token=abc HTTP/1.1"
        self.assertEqual(
            MOD.redact_text(relative),
            f"GET /cb?redirect=https://x.example/?token={R} HTTP/1.1",
        )
        absolute = "see https://ex.example/cb?redirect=https://x.example/?token=abc"
        self.assertEqual(
            MOD.redact_text(absolute),
            f"see https://ex.example/cb?redirect=https://x.example/?token={R}",
        )

    def test_depth_three_is_redacted(self) -> None:
        url = (
            "https://l0.example/?next="
            "https://l1.example/?next="
            "https://l2.example/?next="
            "https://l3.example/?token=deep"
        )
        self.assertEqual(
            MOD.redact_url(url),
            (
                "https://l0.example/?next="
                "https://l1.example/?next="
                "https://l2.example/?next="
                f"https://l3.example/?token={R}"
            ),
        )

    def test_fourth_nesting_level_is_not_entered(self) -> None:
        """Grenze: Ebene 4 wird nicht mehr rekursiv redigiert."""
        url = (
            "https://l0.example/?next="
            "https://l1.example/?next="
            "https://l2.example/?next="
            "https://l3.example/?next="
            "https://l4.example/?token=deep"
        )
        self.assertEqual(MOD.redact_url(url), url)

    def test_percent_encoded_nested_is_not_decoded(self) -> None:
        """Grenze: verschachtelte URLs werden nicht percent-dekodiert."""
        url = "https://ex.example/cb?next=https%3A%2F%2Fx.example%2F%3Ftoken%3Dabc"
        self.assertEqual(MOD.redact_url(url), url)
        self.assertEqual(MOD.redact_text(url), url)

    def test_idempotent(self) -> None:
        url = "https://ex.example/cb?redirect=https://x.example/?token=abc"
        once = MOD.redact_url(url)
        self.assertEqual(MOD.redact_url(once), once)


class HeaderTests(unittest.TestCase):
    def test_authorization_bearer_keeps_scheme(self) -> None:
        out = MOD.redact_text(f"Authorization: bearer {JWT}")
        self.assertEqual(out, f"Authorization: bearer {R}")
        self.assertNotIn(JWT, out)

    def test_authorization_basic_and_bare(self) -> None:
        self.assertEqual(
            MOD.redact_text("authorization: Basic dXNlcjpwYXNz"),
            f"authorization: Basic {R}",
        )
        self.assertEqual(
            MOD.redact_text("Authorization: super-secret-value"),
            f"Authorization: {R}",
        )

    def test_standalone_bearer(self) -> None:
        out = MOD.redact_text("console: bearer abc.def.ghi done")
        self.assertEqual(out, f"console: bearer {R} done")
        # Kurze Wörter sind kein Token.
        self.assertEqual(MOD.redact_text("bearer of bad news"), "bearer of bad news")

    def test_cookie_header(self) -> None:
        out = MOD.redact_text("Cookie: sid=abc123; theme=dark")
        self.assertEqual(out, f"Cookie: sid={R}; theme={R}")
        self.assertNotIn("abc123", out)
        self.assertEqual(MOD.redact_text("cookie: sid=abc"), f"cookie: sid={R}")

    def test_set_cookie_keeps_attributes(self) -> None:
        out = MOD.redact_text("Set-Cookie: sid=abc; Path=/; HttpOnly")
        self.assertEqual(out, f"Set-Cookie: sid={R}; Path=/; HttpOnly")
        self.assertNotIn("abc", out.replace(R, ""))
        out = MOD.redact_text("set-cookie: sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT")
        self.assertIn("Expires=Wed, 21 Oct 2026 07:28:00 GMT", out)

    def test_quoted_cookie_value(self) -> None:
        out = MOD.redact_text('Set-Cookie: id="a;b"; Path=/')
        self.assertEqual(out, f"Set-Cookie: id={R}; Path=/")

    def test_headers_are_idempotent(self) -> None:
        for line in (
            f"Authorization: bearer {JWT}",
            "Cookie: a=1; b=2",
            "Set-Cookie: sid=abc; Path=/; Secure",
        ):
            with self.subTest(line=line):
                once = MOD.redact_text(line)
                self.assertEqual(MOD.redact_text(once), once)


class JwtTests(unittest.TestCase):
    def test_jwt_in_prose(self) -> None:
        out = MOD.redact_text(f"token was {JWT} for the user")
        self.assertNotIn(JWT, out)
        self.assertIn(R, out)

    def test_jwt_in_url_and_parens(self) -> None:
        out = MOD.redact_text(f"https://ex.example/p?jwt={JWT}")
        self.assertNotIn(JWT, out)
        self.assertEqual(out, f"https://ex.example/p?jwt={R}")
        out = MOD.redact_text(f"({JWT})")
        self.assertEqual(out, f"({R})")

    def test_multiple_jwts(self) -> None:
        out = MOD.redact_text(f"{JWT} and {JWT}")
        self.assertNotIn(JWT, out)
        self.assertEqual(out.count(R), 2)

    def test_not_a_jwt(self) -> None:
        for text in ("version 1.2.3", "org.apache.commons", "a.b.c"):
            with self.subTest(text=text):
                self.assertEqual(MOD.redact_text(text), text)


class LongSecretTests(unittest.TestCase):
    def test_long_base64url_token(self) -> None:
        token = "Zx9Kq2mN4pR7sT1vW3yB6cD8fG0hJ5kL2nP4qR6sT8u"
        self.assertGreaterEqual(len(token), 32)
        out = MOD.redact_text(f"key={token}")
        self.assertNotIn(token, out)
        self.assertEqual(out, f"key={R}")

    def test_long_token_under_unknown_query_key(self) -> None:
        token = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY"
        out = MOD.redact_text(f"https://ex.example/p?data={token}")
        self.assertNotIn(token, out)
        self.assertEqual(out, f"https://ex.example/p?data={R}")

    def test_long_hex_secret(self) -> None:
        out = MOD.redact_text(f"secret {HEX_48}")
        self.assertNotIn(HEX_48, out)
        self.assertEqual(out, f"secret {R}")

    def test_filler_token(self) -> None:
        token = "A" * 60
        self.assertEqual(MOD.redact_text(token), R)
        self.assertNotIn(token, MOD.redact_text(f"t {token}"))

    def test_git_shas_are_kept(self) -> None:
        text = f"commit {GIT_SHA1} tree {GIT_SHA256} short abc1234"
        self.assertEqual(MOD.redact_text(text), text)

    def test_git_sha_in_url_path_is_kept(self) -> None:
        url = f"https://github.com/x/y/commit/{GIT_SHA1}"
        self.assertEqual(MOD.redact_text(url), url)

    def test_hex_not_git_length_is_redacted(self) -> None:
        out = MOD.redact_text(f"hex {HEX_48}")
        self.assertNotIn(HEX_48, out)

    def test_uppercase_hex_is_redacted(self) -> None:
        token = ("0123456789ABCDEF" * 4)
        out = MOD.redact_text(f"hex {token}")
        self.assertNotIn(token, out)

    def test_32_hex_without_label_is_kept(self) -> None:
        for text in (f"md5 {MD5_HEX}", f"id {MD5_HEX} done"):
            with self.subTest(text=text):
                self.assertEqual(MOD.redact_text(text), text)
        url = f"https://ex.example/p?md5={MD5_HEX}&x=1"
        self.assertEqual(MOD.redact_url(url), url)
        self.assertEqual(MOD.redact_text(url), url)

    def test_32_hex_with_secret_label_is_redacted(self) -> None:
        self.assertEqual(MOD.redact_text(f"secret: {MD5_HEX}"), f"secret: {R}")
        self.assertEqual(MOD.redact_text(f"token={MD5_HEX}"), f"token={R}")
        self.assertEqual(MOD.redact_text(f"x_secret={MD5_HEX}"), f"x_secret={R}")

    def test_32_hex_uppercase_is_redacted(self) -> None:
        token = "0123456789ABCDEF" * 2
        self.assertEqual(MOD.redact_text(token), R)

    def test_32_40_and_64_hex_side_by_side(self) -> None:
        text = f"a {MD5_HEX} b {GIT_SHA1} c {GIT_SHA256}"
        self.assertEqual(MOD.redact_text(text), text)

    def test_labelled_git_sha_is_redacted(self) -> None:
        out = MOD.redact_text(f"x_token={GIT_SHA256}")
        self.assertEqual(out, f"x_token={R}")

    def test_words_slugs_numbers_and_rules_are_kept(self) -> None:
        samples = [
            "Donaudampfschifffahrtsgesellschaftskapitaen",
            "mein-artikel-2026-11-25-ueber-die-lage-der-nation",
            "1234567890123456789012345678901234567890",
            "-" * 40,
            "=+" * 20,
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(MOD.redact_text(sample), sample)

    def test_url_path_is_not_treated_as_secret(self) -> None:
        url = "https://ex.example/docs/GettingStartedWithThePlatform2026"
        self.assertEqual(MOD.redact_text(url), url)


class Base64Tests(unittest.TestCase):
    """Standard-Base64 (``+/=``) wird als Ganzes ersetzt."""

    def test_padded_token_replaced_whole(self) -> None:
        out = MOD.redact_text(f"blob {B64_PADDED} end")
        self.assertEqual(out, f"blob {R} end")
        self.assertNotIn(B64_PADDED, out)
        self.assertNotIn("CzBVep", out)

    def test_unpadded_plus_slash_token_replaced_whole(self) -> None:
        out = MOD.redact_text(f"blob {B64_UNPADDED} end")
        self.assertEqual(out, f"blob {R} end")
        self.assertNotIn("CzBVep", out)

    def test_minimum_length_counts_padding(self) -> None:
        self.assertEqual(len(B64_MIN), 32)
        self.assertEqual(MOD.redact_text(f"blob {B64_MIN} end"), f"blob {R} end")

    def test_in_query_value(self) -> None:
        url = f"https://ex.example/p?data={B64_PADDED}&x=1"
        self.assertEqual(MOD.redact_text(url), f"https://ex.example/p?data={R}&x=1")

    def test_url_path_segment_is_kept(self) -> None:
        url = f"https://ex.example/files/{B64_PADDED}"
        self.assertEqual(MOD.redact_text(url), url)

    def test_filler_with_padding_is_replaced_whole(self) -> None:
        token = "A" * 40 + "=="
        self.assertEqual(MOD.redact_text(token), R)

    def test_padding_only_does_not_turn_a_word_into_a_token(self) -> None:
        word = "Donaudampfschifffahrtsgesellschaftskapitaen=="
        self.assertEqual(MOD.redact_text(word), word)

    def test_idempotent(self) -> None:
        for text in (
            f"blob {B64_PADDED} end",
            f"https://ex.example/p?data={B64_PADDED}",
            B64_UNPADDED,
        ):
            with self.subTest(text=text):
                once = MOD.redact_text(text)
                self.assertEqual(MOD.redact_text(once), once)


class RedactObjTests(unittest.TestCase):
    def test_dict_and_list_recursion(self) -> None:
        raw = {
            "url": "https://ex.example/cb?access_token=SECRET&state=ok",
            "token": "plain-secret",
            "nested": [{"refreshToken": "xyz"}, "see bearer abc.def.ghi", 7],
            "ok": "hello",
        }
        out = MOD.redact_obj(raw)
        self.assertEqual(
            out,
            {
                "url": f"https://ex.example/cb?access_token={R}&state=ok",
                "token": R,
                "nested": [{"refreshToken": R}, f"see bearer {R}", 7],
                "ok": "hello",
            },
        )

    def test_sensitive_keys_ignore_value_type(self) -> None:
        out = MOD.redact_obj({"password": {"inner": "x"}, "Cookie": "sid=1", "sig": 123})
        self.assertEqual(out, {"password": R, "Cookie": R, "sig": R})

    def test_readiness_code_enum_survives_but_an_oauth_code_does_not(self) -> None:
        out = MOD.redact_obj(
            {
                "code": "stage_incomplete",
                "error_code": "stage_incomplete",
                "Code": "stage_incomplete",
            }
        )
        self.assertEqual(
            out,
            {
                "code": "stage_incomplete",
                "error_code": "stage_incomplete",
                "Code": "stage_incomplete",
            },
        )
        self.assertEqual(
            MOD.redact_obj({"code": "opaque-oauth-authorization-code"}),
            {"code": R},
        )
        self.assertEqual(
            MOD.redact_text('{"code": "stage_incomplete"}'),
            '{"code": "stage_incomplete"}',
        )
        self.assertEqual(
            MOD.redact_text("code: stage_incomplete"),
            "code: stage_incomplete",
        )
        self.assertEqual(
            MOD.redact_text('{"code": "opaque-oauth"}'),
            f'{{"code": "{R}"}}',
        )

    def test_new_rules_apply_to_nested_strings(self) -> None:
        raw = {
            "url": "https://user:pass@ex.example/cb?next=https://x.example/?token=abc",
            "md5": MD5_HEX,
            "blob": f"b64 {B64_PADDED}",
            "items": ["see https://u:p@x.example/p", MD5_HEX],
        }
        self.assertEqual(
            MOD.redact_obj(raw),
            {
                "url": f"https://{R}:{R}@ex.example/cb?next=https://x.example/?token={R}",
                "md5": MD5_HEX,
                "blob": f"b64 {R}",
                "items": [f"see https://{R}:{R}@x.example/p", MD5_HEX],
            },
        )

    def test_non_strings_are_returned_unchanged(self) -> None:
        values = [42, 3.5, None, True, b"raw-bytes", ("token=abc", 1)]
        for value in values:
            with self.subTest(value=value):
                self.assertIs(MOD.redact_obj(value), value)

    def test_input_is_not_mutated(self) -> None:
        raw = {"token": "abc", "items": ["bearer xyz"]}
        snapshot = {"token": "abc", "items": ["bearer xyz"]}
        MOD.redact_obj(raw)
        self.assertEqual(raw, snapshot)

    def test_container_identity_changes(self) -> None:
        raw = {"a": ["b"]}
        out = MOD.redact_obj(raw)
        self.assertIsNot(out, raw)
        self.assertIsNot(out["a"], raw["a"])

    def test_cycle_and_depth(self) -> None:
        cyclic: dict[str, Any] = {}
        cyclic["self"] = cyclic
        self.assertEqual(MOD.redact_obj(cyclic), {"self": R})

        deep: dict[str, Any] = {}
        cursor = deep
        for _ in range(100):
            nxt: dict[str, Any] = {}
            cursor["n"] = nxt
            cursor = nxt
        out = MOD.redact_obj(deep)
        depth = 0
        node: Any = out
        while isinstance(node, dict):
            depth += 1
            node = node.get("n")
        self.assertEqual(depth, MOD._MAX_DEPTH)
        self.assertEqual(node, R)

    def test_idempotent(self) -> None:
        raw = {"token": "abc", "list": ["a", {"secret": "b"}], "n": 1}
        once = MOD.redact_obj(raw)
        self.assertEqual(MOD.redact_obj(once), once)


class PlainTextTests(unittest.TestCase):
    def test_plain_prose_unchanged(self) -> None:
        text = "Ein normaler Satz. Siehe https://example.com/path?q=hello"
        self.assertEqual(MOD.redact_text(text), text)

    def test_empty_and_non_string(self) -> None:
        self.assertEqual(MOD.redact_text(""), "")
        self.assertEqual(MOD.redact_text(123), "123")

    def test_idempotent(self) -> None:
        samples = [
            f"Authorization: bearer {JWT}",
            "https://ex.example/p?%74oken=abc&foo=1",
            f"Cookie: a=1; b={JWT}",
            f"token={GIT_SHA256}",
            f"jwt {JWT} and hex {HEX_48}",
            "keine secrets hier",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                once = MOD.redact_text(sample)
                self.assertEqual(MOD.redact_text(once), once)

    def test_relative_url_params_are_redacted(self) -> None:
        out = MOD.redact_text("GET /cb?token=abc#access_token=def HTTP/1.1")
        self.assertEqual(out, f"GET /cb?token={R}#access_token={R} HTTP/1.1")
        self.assertNotIn("abc", out)
        self.assertNotIn("def", out)


if __name__ == "__main__":
    unittest.main()
