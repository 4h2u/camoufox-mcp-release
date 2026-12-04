"""Unit tests for the optional generic login extra.

No browser, daemon, network, keyring or real credential is touched. The
"fake socket" below implements the same ``call(payload, timeout)`` interface as
``Daemon`` and records every payload, so the tests can assert both the command
sequence and that credentials appear only in the ``type`` command.

All values in this file are synthetic.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from extras.login import login_runner as L  # noqa: E402

SYNTHETIC_USER = "example-user"
SYNTHETIC_PASSWORD = "synthetic-placeholder"


class FakeSocket:
    """Stand-in for the daemon client; records payloads, returns scripted replies."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []

    def call(self, payload: dict, timeout: float | None = None) -> dict:
        recorded = json.loads(json.dumps(payload))
        self.calls.append(recorded)
        return self.handler(recorded)

    def commands(self) -> list[str]:
        return [call["cmd"] for call in self.calls]


def make_config(**overrides) -> L.LoginConfig:
    values = {
        "sock": "/tmp/example-session.sock",
        "url": "https://example.test/login",
        "user_selector": "#username",
        "password_selector": "#password",
        "submit_selector": "button[type=submit]",
        "success_selector": "#account-menu",
        "success_url_substr": "",
        "timeout": 0.05,
    }
    values.update(overrides)
    return L.LoginConfig(**values)


def credentials() -> L.Credentials:
    return L.Credentials(username=SYNTHETIC_USER, password=SYNTHETIC_PASSWORD)


def happy_handler(payload: dict) -> dict:
    command = payload["cmd"]
    if command == "open":
        return {"ok": True, "id": 7, "url": payload["url"]}
    if command == "eval":
        expression = payload["expr"]
        if "el.focus()" in expression:
            return {"ok": True, "id": 7, "result": "ok"}
        if "scrollIntoView" in expression:
            return {"ok": True, "id": 7, "result": {"x": 120.5, "y": 240.0}}
        return {"ok": True, "id": 7, "result": True}
    if command in ("type", "click", "close"):
        return {"ok": True, "id": 7}
    return {"ok": False, "id": 7, "error": "unexpected command"}


def never_success_handler(payload: dict) -> dict:
    reply = happy_handler(payload)
    if payload["cmd"] == "eval":
        expression = payload["expr"]
        if "el.focus()" not in expression and "scrollIntoView" not in expression:
            reply = {"ok": True, "id": 7, "result": False}
    return reply


class SecretFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write_secret(self, payload, mode=0o600, name="credentials.json") -> str:
        path = Path(self.tmp.name) / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(path, mode)
        return str(path)

    def test_loads_0600_json(self) -> None:
        path = self.write_secret(
            {"username": SYNTHETIC_USER, "password": SYNTHETIC_PASSWORD}
        )
        loaded = L.load_credentials(secret_file=path)
        self.assertEqual(loaded.username, SYNTHETIC_USER)
        self.assertEqual(loaded.password, SYNTHETIC_PASSWORD)

    def test_repr_does_not_reveal_values(self) -> None:
        loaded = credentials()
        self.assertNotIn(SYNTHETIC_USER, repr(loaded))
        self.assertNotIn(SYNTHETIC_PASSWORD, repr(loaded))
        self.assertNotIn(SYNTHETIC_PASSWORD, str(loaded))

    def test_rejects_wider_mode(self) -> None:
        path = self.write_secret(
            {"username": SYNTHETIC_USER, "password": SYNTHETIC_PASSWORD}, mode=0o644
        )
        with self.assertRaises(L.CredentialError) as caught:
            L.load_credentials(secret_file=path)
        self.assertIn("0600", str(caught.exception))

    def test_rejects_missing_fields(self) -> None:
        for payload in (
            {"username": SYNTHETIC_USER},
            {"password": SYNTHETIC_PASSWORD},
            {"username": "", "password": SYNTHETIC_PASSWORD},
            {"username": SYNTHETIC_USER, "password": ""},
        ):
            with self.subTest(payload=payload):
                path = self.write_secret(payload)
                with self.assertRaises(L.CredentialError):
                    L.load_credentials(secret_file=path)

    def test_rejects_unknown_fields(self) -> None:
        path = self.write_secret(
            {
                "username": SYNTHETIC_USER,
                "password": SYNTHETIC_PASSWORD,
                "token": "not-used",
            }
        )
        with self.assertRaises(L.CredentialError):
            L.load_credentials(secret_file=path)

    def test_rejects_invalid_json_and_non_object(self) -> None:
        path = Path(self.tmp.name) / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        os.chmod(path, 0o600)
        with self.assertRaises(L.CredentialError):
            L.load_credentials(secret_file=str(path))
        list_path = self.write_secret([SYNTHETIC_USER], name="list.json")
        with self.assertRaises(L.CredentialError):
            L.load_credentials(secret_file=list_path)

    def test_rejects_line_breaks_in_credentials(self) -> None:
        for payload in (
            {"username": "example\nuser", "password": SYNTHETIC_PASSWORD},
            {"username": SYNTHETIC_USER, "password": "synthetic\nplaceholder"},
        ):
            with self.subTest(payload=payload):
                path = self.write_secret(payload)
                with self.assertRaises(L.CredentialError):
                    L.load_credentials(secret_file=path)

    def test_rejects_missing_file_and_directory(self) -> None:
        with self.assertRaises(L.CredentialError):
            L.load_credentials(secret_file=str(Path(self.tmp.name) / "absent.json"))
        with self.assertRaises(L.CredentialError):
            L.load_credentials(secret_file=self.tmp.name)

    def test_rejects_symlink(self) -> None:
        target = self.write_secret(
            {"username": SYNTHETIC_USER, "password": SYNTHETIC_PASSWORD}
        )
        link = Path(self.tmp.name) / "link.json"
        os.symlink(target, link)
        with self.assertRaises(L.CredentialError):
            L.load_credentials(secret_file=str(link))

    def test_requires_exactly_one_source(self) -> None:
        with self.assertRaises(L.CredentialError):
            L.load_credentials()
        with self.assertRaises(L.CredentialError):
            L.load_credentials(service="example-login", secret_file="/tmp/example.json")

    def test_keyring_path_looks_up_both_fields(self) -> None:
        with mock.patch.object(
            L,
            "_secret_tool_lookup",
            side_effect=[SYNTHETIC_USER, SYNTHETIC_PASSWORD],
        ) as lookup:
            loaded = L.load_credentials(service="example-login")
        self.assertEqual(loaded.username, SYNTHETIC_USER)
        self.assertEqual(
            lookup.call_args_list,
            [
                mock.call("example-login", "username"),
                mock.call("example-login", "password"),
            ],
        )


class ArgvTests(unittest.TestCase):
    def test_rejects_credential_flags(self) -> None:
        for argv in (
            ["--password", "value"],
            ["--password=value"],
            ["--username=name"],
            ["-u", "name"],
            ["--token=value"],
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(L.ConfigError):
                    L.reject_argv_credentials(argv)

    def test_allows_selector_and_source_flags(self) -> None:
        L.reject_argv_credentials(
            [
                "--user-selector",
                "#user",
                "--password-selector",
                "#password",
                "--secret-file",
                "/tmp/example-credentials.json",
                "--credential-service",
                "example-login",
                "--success-url-substr",
                "/account",
            ]
        )

    def test_parser_has_no_credential_value_flags(self) -> None:
        parser = L.build_parser()
        options = {option for action in parser._actions for option in action.option_strings}
        for flag in ("--username", "--password", "--token", "--cookie"):
            self.assertNotIn(flag, options)

    def test_main_refuses_argv_credentials_without_echoing_them(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = L.main([f"--password={SYNTHETIC_PASSWORD}"])
        self.assertEqual(code, 2)
        self.assertNotIn(SYNTHETIC_PASSWORD, out.getvalue() + err.getvalue())
        self.assertIn("command line", err.getvalue())


class SelectorTests(unittest.TestCase):
    def test_accepts_normal_selectors(self) -> None:
        for selector in (
            "#username",
            "input[name='user']",
            'form input[type="password"]',
            "#a\\:b",
        ):
            with self.subTest(selector=selector):
                self.assertEqual(L.validate_selector(selector, "user"), selector)

    def test_rejects_empty_and_whitespace(self) -> None:
        for selector in ("", "   ", "\t"):
            with self.subTest(selector=selector):
                with self.assertRaises(L.ConfigError):
                    L.validate_selector(selector, "user")

    def test_rejects_control_characters(self) -> None:
        for selector in ("#user\x00", "#user\n#password", "#user\r", "#user\x7f"):
            with self.subTest(selector=selector):
                with self.assertRaises(L.ConfigError):
                    L.validate_selector(selector, "user")

    def test_rejects_oversized_and_non_string(self) -> None:
        with self.assertRaises(L.ConfigError):
            L.validate_selector("x" * (L.MAX_SELECTOR_LENGTH + 1), "user")
        with self.assertRaises(L.ConfigError):
            L.validate_selector(12, "user")

    def test_js_literal_escapes_quotes_and_newlines(self) -> None:
        self.assertEqual(L._js('a"b'), '"a\\"b"')
        self.assertEqual(L._js("a\nb"), '"a\\nb"')
        expression = L._focus_expression('x"); alert(1); //')
        self.assertIn('\\"', expression)


class UrlAndTimeoutTests(unittest.TestCase):
    def test_accepts_http_and_https(self) -> None:
        for url in ("http://example.test/login", "https://example.test/login?next=%2F"):
            with self.subTest(url=url):
                self.assertEqual(L.validate_url(url), url)

    def test_rejects_unsafe_schemes_and_embedded_credentials(self) -> None:
        for url in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.test/login",
            "https://user:synthetic-placeholder@example.test/login",
            "https:///login",
            "https://example.test/login with space",
        ):
            with self.subTest(url=url):
                with self.assertRaises(L.ConfigError):
                    L.validate_url(url)

    def test_timeout_bounds(self) -> None:
        self.assertEqual(L.validate_timeout(1), 1.0)
        self.assertEqual(L.validate_timeout("2.5"), 2.5)
        for value in (0, -1, L.MAX_TIMEOUT + 1, float("nan"), "soon"):
            with self.subTest(value=value):
                with self.assertRaises(L.ConfigError):
                    L.validate_timeout(value)


class ConfigTests(unittest.TestCase):
    def parse(self, *extra: str):
        return L.build_parser().parse_args(
            [
                "--sock",
                "/tmp/example-session.sock",
                "--url",
                "https://example.test/login",
                "--user-selector",
                "#username",
                "--password-selector",
                "#password",
                "--submit-selector",
                "#submit",
                *extra,
            ]
        )

    def test_requires_exactly_one_success_marker(self) -> None:
        with self.assertRaises(L.ConfigError):
            L.config_from_args(self.parse())
        with self.assertRaises(L.ConfigError):
            L.config_from_args(
                self.parse("--success-selector", "#ok", "--success-url-substr", "/account")
            )

    def test_builds_config_with_selector_marker(self) -> None:
        config = L.config_from_args(self.parse("--success-selector", "#welcome"))
        self.assertEqual(config.success_selector, "#welcome")
        self.assertEqual(config.success_url_substr, "")
        self.assertEqual(config.timeout, L.DEFAULT_TIMEOUT)

    def test_builds_config_with_url_marker(self) -> None:
        config = L.config_from_args(self.parse("--success-url-substr", "/account"))
        self.assertEqual(config.success_selector, "")
        self.assertEqual(config.success_url_substr, "/account")

    def test_missing_socket_is_an_error(self) -> None:
        args = self.parse("--success-selector", "#ok")
        args.sock = ""
        with self.assertRaises(L.ConfigError):
            L.config_from_args(args)

    def test_socket_default_comes_from_cf_sock(self) -> None:
        with mock.patch.dict(os.environ, {"CF_SOCK": "/tmp/from-env.sock"}, clear=False):
            args = L.build_parser().parse_args(
                [
                    "--url",
                    "https://example.test/login",
                    "--user-selector",
                    "#username",
                    "--password-selector",
                    "#password",
                    "--submit-selector",
                    "#submit",
                    "--success-selector",
                    "#welcome",
                ]
            )
        self.assertEqual(args.sock, "/tmp/from-env.sock")


class LoginRunnerTests(unittest.TestCase):
    def test_success_uses_one_tab_and_one_submit(self) -> None:
        fake = FakeSocket(happy_handler)
        runner = L.LoginRunner(make_config(), credentials(), daemon=fake)
        self.assertTrue(runner.run())

        self.assertEqual(
            fake.commands(),
            ["open", "eval", "type", "eval", "type", "eval", "click", "eval", "close"],
        )
        for call in fake.calls[1:]:
            self.assertEqual(call.get("id"), 7, f"missing page id in {call['cmd']}")
        self.assertEqual(fake.calls[0]["url"], "https://example.test/login")
        self.assertEqual(fake.calls[2]["text"], SYNTHETIC_USER)
        self.assertEqual(fake.calls[4]["text"], SYNTHETIC_PASSWORD)
        self.assertNotIn("password", fake.calls[2])
        self.assertTrue(set(fake.commands()) <= L.LoginRunner.ALLOWED_COMMANDS)
        self.assertFalse(
            any(
                command.startswith(("cookies", "storage", "screenshot", "network"))
                for command in fake.commands()
            )
        )

    def test_credentials_reach_only_the_type_call(self) -> None:
        fake = FakeSocket(happy_handler)
        L.LoginRunner(make_config(), credentials(), daemon=fake).run()
        wire = [json.dumps(call) for call in fake.calls]
        self.assertEqual(sum(SYNTHETIC_USER in item for item in wire), 1)
        self.assertEqual(sum(SYNTHETIC_PASSWORD in item for item in wire), 1)

    def test_url_success_marker(self) -> None:
        fake = FakeSocket(happy_handler)
        config = make_config(success_selector="", success_url_substr="/account")
        self.assertTrue(L.LoginRunner(config, credentials(), daemon=fake).run())
        self.assertIn("location.href", fake.calls[-2]["expr"])

    def test_missing_success_marker_fails_after_one_attempt(self) -> None:
        fake = FakeSocket(never_success_handler)
        runner = L.LoginRunner(make_config(), credentials(), daemon=fake)
        with self.assertRaises(L.LoginError) as caught:
            runner.run()
        self.assertIn("not confirmed", str(caught.exception))
        self.assertEqual(fake.commands().count("open"), 1)
        self.assertEqual(fake.commands().count("click"), 1)
        self.assertEqual(fake.commands().count("type"), 2)
        self.assertEqual(fake.commands()[-1], "close")
        self.assertNotIn(SYNTHETIC_PASSWORD, str(caught.exception))

    def test_missing_field_fails_cleanly(self) -> None:
        def handler(payload: dict) -> dict:
            if payload["cmd"] == "eval" and "el.focus()" in payload["expr"]:
                return {"ok": True, "id": 7, "result": "missing"}
            return happy_handler(payload)

        fake = FakeSocket(handler)
        with self.assertRaises(L.LoginError) as caught:
            L.LoginRunner(make_config(), credentials(), daemon=fake).run()
        self.assertIn("username field", str(caught.exception))
        self.assertNotIn("type", fake.commands())
        self.assertEqual(fake.commands()[-1], "close")

    def test_missing_submit_control_does_not_click(self) -> None:
        def handler(payload: dict) -> dict:
            if payload["cmd"] == "eval" and "scrollIntoView" in payload["expr"]:
                return {"ok": True, "id": 7, "result": None}
            return happy_handler(payload)

        fake = FakeSocket(handler)
        with self.assertRaises(L.LoginError):
            L.LoginRunner(make_config(), credentials(), daemon=fake).run()
        self.assertNotIn("click", fake.commands())
        self.assertEqual(fake.commands()[-1], "close")

    def test_rejected_click_is_not_retried(self) -> None:
        def handler(payload: dict) -> dict:
            if payload["cmd"] == "click":
                return {"ok": False, "id": 7, "error": "denied"}
            return happy_handler(payload)

        fake = FakeSocket(handler)
        with self.assertRaises(L.LoginError):
            L.LoginRunner(make_config(), credentials(), daemon=fake).run()
        self.assertEqual(fake.commands().count("click"), 1)
        self.assertEqual(fake.commands()[-1], "close")

    def test_open_failure_closes_nothing_and_retries_nothing(self) -> None:
        def handler(payload: dict) -> dict:
            return {"ok": False, "error": "denied"}

        fake = FakeSocket(handler)
        with self.assertRaises(L.LoginError):
            L.LoginRunner(make_config(), credentials(), daemon=fake).run()
        self.assertEqual(fake.commands(), ["open"])


class MainTests(unittest.TestCase):
    def test_success_prints_only_a_status_line(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(L, "load_credentials", return_value=credentials()),
            mock.patch.object(L, "LoginRunner") as runner_class,
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = L.main(
                [
                    "--sock",
                    "/tmp/example-session.sock",
                    "--url",
                    "https://example.test/login",
                    "--user-selector",
                    "#username",
                    "--password-selector",
                    "#password",
                    "--submit-selector",
                    "#submit",
                    "--success-selector",
                    "#welcome",
                    "--secret-file",
                    "/tmp/example-credentials.json",
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().strip(), "login: ok")
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn(SYNTHETIC_PASSWORD, out.getvalue() + err.getvalue())
        runner_class.return_value.run.assert_called_once_with()

    def test_configuration_error_exits_2_and_stays_generic(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = L.main(
                [
                    "--sock",
                    "/tmp/example-session.sock",
                    "--url",
                    "https://example.test/login",
                    "--user-selector",
                    "#username",
                    "--password-selector",
                    "#password",
                    "--submit-selector",
                    "#submit",
                    "--secret-file",
                    "/tmp/example-credentials.json",
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("success marker", err.getvalue())


class SlotTokenTests(unittest.TestCase):
    """Under CAMOUFOX_REQUIRE_SLOT=1 every request needs CF_SLOT_TOKEN."""

    def test_daemon_call_attaches_slot_token(self) -> None:
        recorded: dict[str, bytes] = {}

        class FakeConn:
            def settimeout(self, timeout: float) -> None:
                pass

            def connect(self, path: str) -> None:
                recorded["path"] = path.encode()

            def sendall(self, data: bytes) -> None:
                recorded["body"] = data

            def recv(self, size: int) -> bytes:
                return b'{"ok": true}\n'

            def close(self) -> None:
                pass

        with mock.patch.dict(os.environ, {"CF_SLOT_TOKEN": "slot-token-synthetic"}):
            client = L.Daemon("/tmp/example-session.sock")
        self.assertEqual(client.slot_token, "slot-token-synthetic")
        with mock.patch("socket.socket", return_value=FakeConn()):
            reply = client.call({"cmd": "open", "url": "https://example.test/"})
        self.assertTrue(reply["ok"])
        payload = json.loads(recorded["body"].decode("utf-8"))
        self.assertEqual(payload["slot_token"], "slot-token-synthetic")
        self.assertEqual(payload["cmd"], "open")

    def test_no_token_is_added_when_unset(self) -> None:
        recorded: dict[str, bytes] = {}

        class FakeConn:
            def settimeout(self, timeout: float) -> None:
                pass

            def connect(self, path: str) -> None:
                pass

            def sendall(self, data: bytes) -> None:
                recorded["body"] = data

            def recv(self, size: int) -> bytes:
                return b'{"ok": true}\n'

            def close(self) -> None:
                pass

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CF_SLOT_TOKEN", None)
            client = L.Daemon("/tmp/example-session.sock")
        self.assertEqual(client.slot_token, "")
        with mock.patch("socket.socket", return_value=FakeConn()):
            client.call({"cmd": "open", "url": "https://example.test/"})
        payload = json.loads(recorded["body"].decode("utf-8"))
        self.assertNotIn("slot_token", payload)

    def test_token_never_appears_in_errors(self) -> None:
        class RefusingConn:
            def settimeout(self, timeout: float) -> None:
                pass

            def connect(self, path: str) -> None:
                raise OSError("denied")

            def close(self) -> None:
                pass

        with mock.patch.dict(os.environ, {"CF_SLOT_TOKEN": "slot-token-synthetic"}):
            client = L.Daemon("/tmp/example-session.sock")
        with mock.patch("socket.socket", return_value=RefusingConn()):
            with self.assertRaises(L.LoginError) as caught:
                client.call({"cmd": "open", "url": "https://example.test/"})
        self.assertNotIn("slot-token-synthetic", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
