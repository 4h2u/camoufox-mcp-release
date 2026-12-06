"""Capture defaults: redacted headers, bodies only on explicit opt-in.

No browser and no network. A fake response goes through the real recorder and
the real ``network`` reply builder.
"""

import importlib.util
import os
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_session_capture_defaults", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_session()


class FakePage:
    def __init__(self, url: str = "https://example.test/app") -> None:
        self.url = url

    def title(self) -> str:
        return "App"

    def on(self, _event: str, _handler: object) -> None:
        pass

    def evaluate(self, _script: str, _arg: object = None) -> object:
        return None


class FakeContext:
    def __init__(self, page: FakePage) -> None:
        self.pages = [page]

    def on(self, *_args: object) -> None:
        pass


class FakeRequest:
    method = "GET"
    resource_type = "document"

    def __init__(self) -> None:
        self.headers = {
            "authorization": "Bearer " + "super-secret-token",
            "cookie": "sid=cookie-secret; theme=dark",
            "x-api-key": "api-key-secret",
            "accept": "text/html",
        }


class FakeFrame:
    def __init__(self, page: FakePage, url: str) -> None:
        self.page = page
        self.url = url


class FakeResponse:
    def __init__(
        self,
        url: str = "https://example.test/app",
        body: str = '{"ok": true, "note": "hello"}',
        page: FakePage | None = None,
        frame_url: str | None = None,
    ) -> None:
        self.url = url
        self.status = 200
        self.request = FakeRequest()
        self.frame = FakeFrame(page or FakePage(), frame_url if frame_url is not None else url)
        self.headers = {
            "content-type": "application/json",
            "content-length": str(len(body)),
            "set-cookie": "sid=server-secret; Path=/; HttpOnly; SameSite=Lax",
            "cache-control": "no-store",
        }
        self._body = body
        self.text_calls = 0

    def text(self) -> str:
        self.text_calls += 1
        return self._body


def make_session(page: FakePage) -> Any:
    session = MOD.Session()
    context = FakeContext(page)
    session.context = context
    session.contexts["agenta"] = MOD.ContextState("agenta", "agenta", context)
    return session


class EnvVar:
    def __init__(self, name: str, value: str | None) -> None:
        self.name = name
        self.value = value

    def __enter__(self) -> None:
        self.old = os.environ.get(self.name)
        if self.value is None:
            os.environ.pop(self.name, None)
        else:
            os.environ[self.name] = self.value

    def __exit__(self, *_exc: object) -> None:
        if self.old is None:
            os.environ.pop(self.name, None)
        else:
            os.environ[self.name] = self.old


class CaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.page = FakePage()
        self.session = make_session(self.page)

    def capture(self, response: FakeResponse) -> None:
        MOD._record_response(self.session, response, "agenta")

    def network(self, **extra: object) -> dict:
        msg: dict = {"cmd": "network", "session_id": "agenta"}
        msg.update(extra)
        return MOD.cmd_network(self.session, msg)

    def test_sensitive_headers_are_redacted_by_default(self) -> None:
        self.capture(FakeResponse(page=self.page))
        entry = self.network()["entries"][0]
        request = entry["request_headers"]
        response = entry["response_headers"]
        self.assertNotIn("super-secret-token", str(request))
        self.assertNotIn("cookie-secret", str(request))
        self.assertNotIn("api-key-secret", str(request))
        self.assertEqual(request["authorization"], "Bearer <redacted>")
        self.assertNotIn("cookie-secret", str(request["cookie"]))
        self.assertEqual(request["x-api-key"], "<redacted>")
        self.assertNotIn("server-secret", str(response))
        self.assertIn("Path=/", response["set-cookie"])
        self.assertIn("HttpOnly", response["set-cookie"])

    def test_raw_header_values_never_enter_the_deque(self) -> None:
        self.capture(FakeResponse(page=self.page))
        self.assertNotIn("super-secret-token", repr(list(self.session.network)))
        self.assertNotIn("server-secret", repr(list(self.session.network)))

    def test_body_is_not_read_without_opt_in(self) -> None:
        response = FakeResponse(page=self.page)
        self.capture(response)
        entry = self.network()["entries"][0]
        self.assertNotIn("body", entry)
        self.assertEqual(response.text_calls, 0)

    def test_per_call_bodies_flag_is_an_opt_in(self) -> None:
        response = FakeResponse(page=self.page)
        self.capture(response)
        entry = self.network(bodies=True)["entries"][0]
        self.assertIn("hello", entry["body"])
        self.assertEqual(response.text_calls, 1)

    def test_env_opt_in_enables_bodies_without_the_flag(self) -> None:
        response = FakeResponse(page=self.page)
        self.capture(response)
        with EnvVar("CAMOUFOX_CAPTURE_BODIES", "1"):
            entry = self.network()["entries"][0]
        self.assertIn("hello", entry["body"])
        self.assertEqual(response.text_calls, 1)

    def test_explicit_false_beats_the_env_opt_in(self) -> None:
        response = FakeResponse(page=self.page)
        self.capture(response)
        with EnvVar("CAMOUFOX_CAPTURE_BODIES", "1"):
            entry = self.network(bodies=False)["entries"][0]
        self.assertNotIn("body", entry)
        self.assertEqual(response.text_calls, 0)

    def test_capture_urls_are_redacted_at_capture_time(self) -> None:
        response = FakeResponse(
            url="https://user:pass@api.test/callback?access_token=secret-token&code=oauth-code",
            page=self.page,
            frame_url="https://frame-user:frame-pass@frame.test/embed?token=frame-token",
        )
        self.capture(response)
        entry = self.network()["entries"][0]
        for field in ("url", "frame_url"):
            text = entry[field]
            self.assertNotIn("user:pass", text)
            self.assertNotIn("frame-user:frame-pass", text)
            self.assertNotIn("secret-token", text)
            self.assertNotIn("oauth-code", text)
            self.assertNotIn("frame-token", text)
            self.assertIn("<redacted>", text)
        # Nothing raw may stay in the deque either (network.json reads it).
        stored = repr(list(self.session.network))
        for secret in ("user:pass", "frame-user:frame-pass", "secret-token",
                       "oauth-code", "frame-token"):
            self.assertNotIn(secret, stored)

    def test_public_network_redacts_a_raw_stored_entry_too(self) -> None:
        entry = {
            "seq": 1,
            "method": "GET",
            "url": "https://user:pass@api.test/cb?code=oauth-code",
            "frame_url": "https://frame.test/embed?access_token=frame-token",
            "content_type": "text/html",
            "size": 0,
        }
        out = MOD._public_network(self.session, entry, False, {})
        self.assertNotIn("user:pass", out["url"])
        self.assertNotIn("oauth-code", out["url"])
        self.assertNotIn("frame-token", out["frame_url"])
        self.assertIn("<redacted>", out["url"])
        self.assertIn("<redacted>", out["frame_url"])

    def test_sensitive_url_body_stays_redacted_even_with_opt_in(self) -> None:
        response = FakeResponse(url="https://example.test/api/oauth/token", page=self.page)
        self.capture(response)
        entry = self.network(bodies=True)["entries"][0]
        self.assertEqual(entry["body"], "")
        self.assertEqual(entry["body_error"], "redacted_sensitive")
        self.assertEqual(response.text_calls, 0)

    def test_session_signin_and_auth_bodies_are_sensitive(self) -> None:
        for path in ("/api/session", "/signin", "/auth", "/auth/callback"):
            with self.subTest(path=path):
                page = FakePage()
                session = make_session(page)
                response = FakeResponse(url=f"https://example.test{path}", page=page)
                MOD._record_response(session, response, "agenta")
                msg = {"cmd": "network", "session_id": "agenta", "bodies": True}
                entry = MOD.cmd_network(session, msg)["entries"][0]
                self.assertEqual(entry["body"], "")
                self.assertEqual(entry["body_error"], "redacted_sensitive")
                self.assertEqual(response.text_calls, 0)

    def test_control_sequences_are_stripped_from_urls(self) -> None:
        self.capture(FakeResponse(
            url="https://example.test/\x1b]0;evil\x07app",
            page=self.page,
        ))
        entry = self.network()["entries"][0]
        self.assertNotIn("\x1b", entry["url"])
        self.assertNotIn("\x07", entry["url"])
        self.assertNotIn("\x1b", entry["frame_url"])

    def test_bodies_must_be_boolean(self) -> None:
        reply = self.network(bodies="yes")
        self.assertFalse(reply["ok"])
        self.assertIn("boolean", reply["error"])


class RedactHeadersTests(unittest.TestCase):
    def test_non_dict_is_empty(self) -> None:
        self.assertEqual(MOD.redact_headers(None), {})
        self.assertEqual(MOD.redact_headers([("authorization", "x")]), {})

    def test_caps_are_enforced(self) -> None:
        headers = {f"x-{index}": "v" for index in range(80)}
        out = MOD.redact_headers(headers)
        self.assertEqual(len(out), 64)

    def test_value_cap(self) -> None:
        out = MOD.redact_headers({"x-long": "abcd " * 1000})
        self.assertEqual(len(out["x-long"]), 2048)

    def test_multiple_set_cookie_lines_are_all_redacted(self) -> None:
        value = "a=first-secret; Path=/\nb=second-secret; HttpOnly"
        out = MOD.redact_headers({"set-cookie": value})["set-cookie"]
        self.assertNotIn("first-secret", out)
        self.assertNotIn("second-secret", out)
        self.assertIn("Path=/", out)
        self.assertIn("HttpOnly", out)


if __name__ == "__main__":
    unittest.main()
