"""Per-context network capture, token isolation and per-context proxy.

No browser, no daemon. Covers the findings from review round 1:
  C1 network must always resolve a context (missing id == default)
  C2 no session-wide bearer cache
  W3 network-clear is scoped to one context
  W6 credentials in the proxy URL are extracted, never dropped
  W7 socks5 with authentication is rejected up front
  W8 the CAMOUFOX_PROXY default is inherited explicitly by new contexts
  S10 a context proxy survives a restore
"""
import contextlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session():
    spec = importlib.util.spec_from_file_location("camoufox_session_capture", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_session()


@contextlib.contextmanager
def env(**values):
    old = {key: os.environ.get(key) for key in values}
    try:
        for key, value in values.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        yield
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class FakeRequest:
    method = "GET"
    resource_type = "document"
    headers: dict[str, str] = {}


class FakeAuthRequest(FakeRequest):
    headers = {"authorization": "bearer agenta-secret"}


class FakeFrame:
    page = None
    url = "https://example.com/"


class FakeResponse:
    url = "https://example.com/"
    status = 200
    headers = {"content-type": "text/html", "content-length": "1256"}
    request = FakeRequest()
    frame = FakeFrame()


class FakeAuthResponse(FakeResponse):
    request = FakeAuthRequest()


class FakePage:
    def __init__(self, url: str = "about:blank") -> None:
        self.url = url

    def title(self) -> str:
        return "Fake"

    def evaluate(self, _expr: str) -> str:
        return ""

    def on(self, _event: str, _handler: object) -> None:
        pass


class FakeContext:
    """Minimal Playwright-context stand-in for session-create and capture."""

    def __init__(self) -> None:
        self.pages: list[object] = []
        self.handlers: dict[str, object] = {}
        self.closed = False

    def on(self, event: str, handler: object) -> None:
        self.handlers[event] = handler

    def route(self, _pattern: str, _handler: object) -> None:
        pass

    def set_default_timeout(self, _ms: int) -> None:
        pass

    def add_cookies(self, _cookies: object) -> None:
        pass

    def cookies(self) -> list[dict]:
        return []

    def storage_state(self) -> dict:
        return {"cookies": [], "origins": []}

    def close(self) -> None:
        self.closed = True


class FakeBrowser:
    def __init__(self) -> None:
        self.kwargs: dict | None = None
        self.contexts: list[FakeContext] = []

    def new_context(self, **kwargs) -> FakeContext:
        self.kwargs = dict(kwargs)
        context = FakeContext()
        self.contexts.append(context)
        return context


def make_session(mids: tuple[str, ...] = ()) -> Any:
    session = MOD.Session()
    context = FakeContext()
    session.context = context
    session.contexts["default"] = MOD.ContextState("default", "default", context)
    for cid in mids:
        session.contexts[cid] = MOD.ContextState(cid, cid, FakeContext())
    return session


def create_session(msg: dict) -> tuple[dict, FakeBrowser]:
    """Run cmd_session_create against a fake browser; never touches disk."""
    browser = FakeBrowser()
    session = MOD.Session()
    session.context = SimpleNamespace(browser=browser)
    reply = MOD.cmd_session_create(session, msg)
    return reply, browser


class ProxyNormalizeTests(unittest.TestCase):
    def test_string_and_dict(self) -> None:
        self.assertEqual(MOD._normalize_proxy("http://127.0.0.1:8080"),
                         {"server": "http://127.0.0.1:8080"})
        self.assertEqual(MOD._normalize_proxy("socks5://127.0.0.1:1080"),
                         {"server": "socks5://127.0.0.1:1080"})
        self.assertEqual(
            MOD._normalize_proxy({"server": "http://h:3128", "username": "u", "password": "p"}),
            {"server": "http://h:3128", "username": "u", "password": "p"},
        )

    def test_scheme_is_lowercased(self) -> None:
        self.assertEqual(MOD._normalize_proxy("SOCKS5://Host:1080")["server"],
                         "socks5://Host:1080")

    def test_inline_credentials_are_extracted(self) -> None:
        # W6: userinfo must become real auth, not silently vanish.
        self.assertEqual(
            MOD._normalize_proxy("http://user:pass@127.0.0.1:8080"),
            {"server": "http://127.0.0.1:8080", "username": "user", "password": "pass"},
        )
        self.assertEqual(
            MOD._normalize_proxy("https://u%40x:p%3Ay@proxy.example:443"),
            {"server": "https://proxy.example:443", "username": "u@x", "password": "p:y"},
        )
        self.assertEqual(
            MOD._normalize_proxy({"server": "http://inline:pw@h:1", "username": ""}),
            {"server": "http://h:1", "username": "inline", "password": "pw"},
        )

    def test_password_without_username_rejected(self) -> None:
        with self.assertRaises(ValueError):
            MOD._normalize_proxy("http://:pass@host:1")

    def test_socks5_with_auth_rejected(self) -> None:
        # W7: Firefox only fails later at context create.
        for raw in ("socks5://u:p@127.0.0.1:1080",
                    {"server": "socks5://127.0.0.1:1080", "username": "u"}):
            with self.assertRaises(ValueError) as caught:
                MOD._normalize_proxy(raw)
            self.assertIn("socks5", str(caught.exception))

    def test_invalid_rejected(self) -> None:
        for raw in ("ftp://x", "127.0.0.1:8080", 12345, "", None, {"server": 12345}):
            with self.assertRaises(ValueError) as caught:
                MOD._normalize_proxy(raw)
            self.assertTrue(str(caught.exception).startswith("proxy must be http(s)://"))
        with self.assertRaises(ValueError):
            MOD._normalize_proxy("http://host:abc")

    def test_unencoded_authority_delimiters_rejected(self) -> None:
        # W6: urlsplit ends the authority at '#'/'?', which silently turned
        # "http://user:123#x@real:8080" into host "user" port 123 without auth.
        for raw in ("http://user:123#x@real:8080",
                    "http://user:123?x@real:8080",
                    {"server": "http://user:123#x@real:8080"}):
            with self.assertRaises(ValueError) as caught:
                MOD._normalize_proxy(raw)
            self.assertIn("percent-encode", str(caught.exception))

    def test_percent_encoded_authority_is_accepted(self) -> None:
        self.assertEqual(
            MOD._normalize_proxy("http://user%23123:p%3Fw@real:8080"),
            {"server": "http://real:8080", "username": "user#123", "password": "p?w"},
        )

    def test_credentials_never_leak_into_log_text(self) -> None:
        masked = MOD._mask_proxy("http://agent:supersecret@127.0.0.1:9")
        self.assertEqual(masked, "http://***@127.0.0.1:9")
        self.assertNotIn("supersecret", masked)
        self.assertEqual(MOD._mask_proxy("http://127.0.0.1:9"), "http://127.0.0.1:9")


class ProxyTlsTests(unittest.TestCase):
    """W5: only HTTP(S) proxies need the TLS exception."""

    def test_only_http_proxies_relax_tls(self) -> None:
        self.assertTrue(MOD._proxy_relaxes_tls({"server": "http://h:1"}))
        self.assertTrue(MOD._proxy_relaxes_tls({"server": "https://h:443"}))
        self.assertFalse(MOD._proxy_relaxes_tls({"server": "socks5://h:1080"}))
        self.assertFalse(MOD._proxy_relaxes_tls({"server": ""}))


class CaptureTagTests(unittest.TestCase):
    def test_listener_tags_entries_with_context_id(self) -> None:
        session = make_session(("agenta",))
        context = FakeContext()
        MOD._install_capture(session, context, "agenta")
        handler = context.handlers["response"]
        handler(FakeResponse())  # type: ignore[operator]
        self.assertEqual(len(session.network), 1)
        entry = session.network[0]
        self.assertEqual(entry["context_id"], "agenta")
        self.assertEqual(entry["url"], "https://example.com/")

    def test_default_context_stays_default(self) -> None:
        session = make_session()
        context = session.context
        MOD._install_capture(session, context)
        context.handlers["response"](FakeResponse())  # type: ignore[index]
        self.assertEqual(session.network[0]["context_id"], "default")

    def test_none_context_is_a_noop(self) -> None:
        session = make_session()
        session.context = None
        MOD._install_capture(session)
        self.assertEqual(len(session.network), 0)


class NetworkScopeTests(unittest.TestCase):
    """C1 + W3: `network`/`network-clear` are per context, never global."""

    def setUp(self) -> None:
        self.session = make_session(("agenta", "agentb"))
        self.session.context.pages.append(FakePage("https://default.invalid/"))
        self.session.network.extend([
            {"seq": 1, "ts": 1.0, "context_id": "agenta",
             "url": "https://example.com/", "status": 200, "method": "GET"},
            {"seq": 2, "ts": 2.0, "context_id": "agentb",
             "url": "https://example.org/", "status": 200, "method": "GET"},
            # untagged entry of an older daemon: counts as default
            {"seq": 3, "ts": 3.0, "url": "https://legacy.invalid/",
             "status": 200, "method": "GET"},
        ])

    def urls(self, reply: dict) -> list[str]:
        self.assertTrue(reply.get("ok"), reply)
        return [entry["url"] for entry in reply["entries"]]

    def test_filter_by_context(self) -> None:
        self.assertEqual(
            self.urls(MOD.cmd_network(self.session, {"cmd": "network", "session_id": "agenta"})),
            ["https://example.com/"],
        )
        self.assertEqual(
            self.urls(MOD.cmd_network(self.session, {"cmd": "network", "session": "agentb"})),
            ["https://example.org/"],
        )

    def test_missing_session_id_is_default_only(self) -> None:
        # C1: a missing id must never expose other contexts (or closed ones).
        reply = MOD.cmd_network(self.session, {"cmd": "network"})
        self.assertEqual(self.urls(reply), ["https://legacy.invalid/"])
        self.assertEqual(reply["entries"][0]["context_id"], "default")

    def test_closed_context_entries_stay_hidden(self) -> None:
        del self.session.contexts["agentb"]
        reply = MOD.cmd_network(self.session, {"cmd": "network"})
        self.assertEqual(self.urls(reply), ["https://legacy.invalid/"])
        denied = MOD.cmd_network(self.session, {"cmd": "network", "session_id": "agentb"})
        self.assertFalse(denied.get("ok"))

    def test_unknown_context_is_an_error(self) -> None:
        reply = MOD.cmd_network(self.session, {"cmd": "network", "session_id": "nope"})
        self.assertFalse(reply.get("ok"))
        self.assertIn("unknown session", str(reply.get("error")))

    def test_network_clear_is_scoped(self) -> None:
        # W3: clearing one context must not wipe another agent's window.
        reply = MOD.cmd_network_clear(
            self.session, {"cmd": "network-clear", "session_id": "agenta"})
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("removed"), 1)
        remaining = [str(e.get("context_id") or "default") for e in self.session.network]
        self.assertEqual(remaining, ["agentb", "default"])
        self.assertEqual(
            self.urls(MOD.cmd_network(self.session, {"cmd": "network", "session_id": "agentb"})),
            ["https://example.org/"],
        )

    def test_network_clear_unknown_context(self) -> None:
        reply = MOD.cmd_network_clear(self.session, {"cmd": "network-clear", "session_id": "nope"})
        self.assertFalse(reply.get("ok"))
        self.assertEqual(len(self.session.network), 3)


class NoCredentialCacheTests(unittest.TestCase):
    """The public daemon never caches or returns credentials."""

    def test_capture_does_not_store_the_authorization_header(self) -> None:
        session = make_session(("agenta",))
        session.context.pages.append(FakePage())
        agent_ctx = session.contexts["agenta"].context
        MOD._install_capture(session, agent_ctx, "agenta")
        agent_ctx.handlers["response"](FakeAuthResponse())  # type: ignore[union-attr]
        state = session.contexts["agenta"]
        self.assertFalse(hasattr(state, "auth_token"))
        self.assertFalse(hasattr(MOD, "cmd_token"))
        self.assertNotIn("agenta-secret", repr(list(session.network)))

    def test_network_entry_keeps_only_the_length(self) -> None:
        session = make_session(("agenta",))
        session.context.pages.append(FakePage())
        agent_ctx = session.contexts["agenta"].context
        MOD._install_capture(session, agent_ctx, "agenta")
        agent_ctx.handlers["response"](FakeAuthResponse())  # type: ignore[union-attr]
        entry = session.network[-1]
        self.assertEqual(entry["auth_len"], len("bearer agenta-secret"))
        self.assertFalse(any(isinstance(v, str) and "agenta-secret" in v
                             for v in entry.values()))


class SessionCreateProxyTests(unittest.TestCase):
    """W8: env default is applied explicitly to new contexts."""

    def setUp(self) -> None:
        self._env = os.environ.get("CAMOUFOX_PROXY")
        os.environ.pop("CAMOUFOX_PROXY", None)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self._root, self._index = MOD.ROOT, MOD.CONTEXT_INDEX
        MOD.ROOT = self.root
        MOD.CONTEXT_INDEX = self.root / "contexts" / "index.json"

    def tearDown(self) -> None:
        MOD.ROOT, MOD.CONTEXT_INDEX = self._root, self._index
        self.tmp.cleanup()
        if self._env is None:
            os.environ.pop("CAMOUFOX_PROXY", None)
        else:
            os.environ["CAMOUFOX_PROXY"] = self._env

    def test_without_any_proxy_tls_stays_strict(self) -> None:
        with env(CAMOUFOX_PROXY=None):
            reply, browser = create_session({"cmd": "session-create", "id": "t-noproxy"})
        self.assertTrue(reply.get("ok"), reply)
        self.assertNotIn("proxy", browser.kwargs)
        self.assertNotIn("ignore_https_errors", browser.kwargs)

    def test_explicit_proxy(self) -> None:
        with env(CAMOUFOX_PROXY=None):
            reply, browser = create_session({
                "cmd": "session-create", "id": "t-explicit",
                "proxy": "http://user:pw@127.0.0.1:8080",
            })
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(browser.kwargs["proxy"],
                         {"server": "http://127.0.0.1:8080", "username": "user", "password": "pw"})
        self.assertTrue(browser.kwargs["ignore_https_errors"])

    def test_env_default_becomes_explicit_context_proxy(self) -> None:
        with env(CAMOUFOX_PROXY="http://127.0.0.1:9"):
            reply, browser = create_session({"cmd": "session-create", "id": "t-env"})
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(browser.kwargs["proxy"], {"server": "http://127.0.0.1:9"})
        self.assertTrue(browser.kwargs["ignore_https_errors"])

    def test_explicit_proxy_beats_env_default(self) -> None:
        with env(CAMOUFOX_PROXY="http://127.0.0.1:9"):
            reply, browser = create_session({
                "cmd": "session-create", "id": "t-env-explicit",
                "proxy": "http://127.0.0.1:18080",
            })
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(browser.kwargs["proxy"], {"server": "http://127.0.0.1:18080"})

    def test_socks5_proxy_keeps_tls_strict(self) -> None:
        with env(CAMOUFOX_PROXY=None):
            reply, browser = create_session({"cmd": "session-create", "id": "t-socks",
                                             "proxy": "socks5://127.0.0.1:1080"})
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(browser.kwargs["proxy"],
                         {"server": "socks5://127.0.0.1:1080"})
        self.assertNotIn("ignore_https_errors", browser.kwargs)

    def test_invalid_proxy_does_not_create_a_context(self) -> None:
        with env(CAMOUFOX_PROXY=None):
            reply, browser = create_session({"cmd": "session-create", "id": "t-bad",
                                             "proxy": "ftp://x"})
        self.assertFalse(reply.get("ok"))
        self.assertTrue(str(reply.get("error")).startswith("proxy must be http(s)://"))
        self.assertIsNone(browser.kwargs)


class RestoreProxyTests(unittest.TestCase):
    """S10: the proxy saved with the context is reapplied on restore."""

    def restore(self, meta: dict) -> tuple[Any, FakeBrowser]:
        tmp = tempfile.TemporaryDirectory()
        state_file = Path(tmp.name) / "ctx.state.json"
        state_file.write_text(json.dumps({"cookies": [], "origins": []}))
        old_index = MOD.read_context_index
        old_path = MOD.context_state_path
        MOD.read_context_index = lambda: meta
        MOD.context_state_path = lambda _cid: state_file
        try:
            session = MOD.Session()
            browser = FakeBrowser()
            session.context = SimpleNamespace(browser=browser)
            state = MOD.restore_context(session, "ctx")
        finally:
            MOD.read_context_index = old_index
            MOD.context_state_path = old_path
            tmp.cleanup()
        return state, browser

    def test_saved_proxy_is_reapplied(self) -> None:
        state, browser = self.restore(
            {"ctx": {"name": "ctx", "proxy": {"server": "http://127.0.0.1:9"}}})
        self.assertIsNotNone(state)
        self.assertEqual(browser.kwargs["proxy"], {"server": "http://127.0.0.1:9"})
        self.assertTrue(browser.kwargs["ignore_https_errors"])
        self.assertEqual(state.proxy, {"server": "http://127.0.0.1:9"})

    def test_restore_without_proxy_stays_strict(self) -> None:
        state, browser = self.restore({"ctx": {"name": "ctx"}})
        self.assertIsNotNone(state)
        self.assertNotIn("proxy", browser.kwargs)
        self.assertNotIn("ignore_https_errors", browser.kwargs)
        self.assertIsNone(state.proxy)

    def test_broken_proxy_entry_fails_closed(self) -> None:
        # W3: never start a proxied context on the host IP because the entry
        # is malformed.
        state, browser = self.restore({"ctx": {"name": "ctx", "proxy": "nope"}})
        self.assertIsNone(state)
        self.assertIsNone(browser.kwargs)

    def test_non_dict_meta_is_skipped(self) -> None:
        state, browser = self.restore({"ctx": "garbage"})
        self.assertIsNone(state)
        self.assertIsNone(browser.kwargs)

    def test_closed_entry_is_not_restored(self) -> None:
        state, browser = self.restore(
            {"ctx": {"name": "ctx", "closed": True,
                     "proxy": {"server": "http://127.0.0.1:9"}}})
        self.assertIsNone(state)
        self.assertIsNone(browser.kwargs)


class ContextLifecycleTests(unittest.TestCase):
    """C3/C4: close purges capture, keeps the proxy for a reused slot name."""

    def setUp(self) -> None:
        self._env = os.environ.get("CAMOUFOX_PROXY")
        os.environ.pop("CAMOUFOX_PROXY", None)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self._root, self._index = MOD.ROOT, MOD.CONTEXT_INDEX
        MOD.ROOT = self.root
        MOD.CONTEXT_INDEX = self.root / "contexts" / "index.json"
        self.browser = FakeBrowser()
        self.session = MOD.Session()
        self.session.context = FakeContext()
        self.session.context.browser = self.browser  # type: ignore[attr-defined]
        self.session.current_context_id = "default"

    def tearDown(self) -> None:
        MOD.ROOT, MOD.CONTEXT_INDEX = self._root, self._index
        self.tmp.cleanup()
        if self._env is None:
            os.environ.pop("CAMOUFOX_PROXY", None)
        else:
            os.environ["CAMOUFOX_PROXY"] = self._env

    def create(self, **args: object) -> dict:
        reply = MOD.cmd_session_create(
            self.session, {"cmd": "session-create", **args})
        self.assertTrue(reply.get("ok"), reply)
        return reply

    def close(self, cid: str) -> None:
        reply = MOD.cmd_session_close(
            self.session, {"cmd": "session-close", "session_id": cid})
        self.assertTrue(reply.get("ok"), reply)

    def test_close_purges_capture_before_reuse(self) -> None:
        # C3: slot.py closes and recreates with the same name.
        self.create(id="slota")
        self.session.network.append({
            "seq": 1, "ts": 1.0, "context_id": "slota",
            "url": "https://secret.invalid/", "status": 200, "method": "GET",
        })
        self.close("slota")
        self.assertEqual(len(self.session.network), 0)
        self.create(id="slota")
        reply = MOD.cmd_network(self.session, {"cmd": "network", "session_id": "slota"})
        self.assertEqual(reply.get("entries"), [])

    def test_proxy_survives_close_and_recreate(self) -> None:
        # C4: the stored proxy must come back when the slot name is reused.
        self.create(id="slotb", proxy="http://127.0.0.1:9")
        self.assertEqual(self.browser.kwargs["proxy"], {"server": "http://127.0.0.1:9"})
        self.assertTrue(self.browser.kwargs.get("ignore_https_errors"))
        self.close("slotb")
        self.create(id="slotb")
        self.assertEqual(self.browser.kwargs["proxy"], {"server": "http://127.0.0.1:9"})
        self.assertTrue(self.browser.kwargs.get("ignore_https_errors"))
        self.assertEqual(self.session.contexts["slotb"].proxy,
                         {"server": "http://127.0.0.1:9"})

    def test_explicit_proxy_beats_stored(self) -> None:
        self.create(id="slotc", proxy="http://127.0.0.1:9")
        self.close("slotc")
        self.create(id="slotc", proxy="http://127.0.0.1:18080")
        self.assertEqual(self.browser.kwargs["proxy"], {"server": "http://127.0.0.1:18080"})

    def test_closed_tombstone_is_not_restored(self) -> None:
        self.create(id="slotd", proxy="http://127.0.0.1:9")
        self.close("slotd")
        created = len(self.browser.contexts)
        self.assertIsNone(MOD.restore_context(self.session, "slotd"))
        self.assertEqual(len(self.browser.contexts), created)

    def test_proxy_less_save_removes_the_old_entry(self) -> None:
        MOD.index_context("slote", "slote", {"server": "http://127.0.0.1:9"})
        self.assertIn("proxy", MOD.read_context_index()["slote"])
        MOD.index_context("slote", "slote", None)
        self.assertNotIn("proxy", MOD.read_context_index()["slote"])


class ContextIndexTests(unittest.TestCase):
    """W4: the context index is written atomically and never silently lost."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self._index = MOD.CONTEXT_INDEX
        MOD.CONTEXT_INDEX = self.root / "contexts" / "index.json"

    def tearDown(self) -> None:
        MOD.CONTEXT_INDEX = self._index
        self.tmp.cleanup()

    def test_write_is_atomic_and_private(self) -> None:
        MOD.write_context_index({"a": {"name": "a"}})
        self.assertEqual(json.loads(MOD.CONTEXT_INDEX.read_text()),
                         {"a": {"name": "a"}})
        self.assertFalse(MOD.CONTEXT_INDEX.with_name("index.json.tmp").exists())
        self.assertEqual(MOD.CONTEXT_INDEX.stat().st_mode & 0o777, 0o600)

    def test_corrupt_index_is_kept_before_rewrite(self) -> None:
        MOD.CONTEXT_INDEX.parent.mkdir(parents=True)
        MOD.CONTEXT_INDEX.write_text("{ this is not json")
        self.assertEqual(MOD.read_context_index(), {})
        backups = sorted(MOD.CONTEXT_INDEX.parent.glob("index.json.corrupt-*"))
        self.assertEqual(len(backups), 1, backups)
        self.assertEqual(backups[0].read_text(), "{ this is not json")
        MOD.index_context("b", "b")
        self.assertEqual(json.loads(MOD.CONTEXT_INDEX.read_text()),
                         {"b": {"name": "b"}})
        self.assertEqual(backups[0].read_text(), "{ this is not json")


if __name__ == "__main__":
    unittest.main()
