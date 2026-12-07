"""Egress gate: all navigation paths, not only MCP tool navigation.

No browser: fake routes, requests and responses stand in for Playwright.
"""
import importlib.util
import json
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = ROOT / "opt" / "connect" / "origin_policy.py"
SESSION = ROOT / "opt" / "connect" / "camoufox-session.py"


def load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


OP: Any = load(ORIGIN, "origin_policy_egress")
MOD: Any = load(SESSION, "camoufox_session_egress")


class OriginGateTests(unittest.TestCase):
    def test_private_and_ip_literals_are_denied_with_empty_allowlist(self) -> None:
        policy = OP.OriginPolicy()
        for url in (
            "http://127.0.0.1/",
            "http://localhost:3000/",
            "http://10.0.0.5/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://127.1/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://printer.local/",
            "http://metadata.internal/",
        ):
            with self.subTest(url=url):
                self.assertFalse(policy.allows(url))

    def test_public_addresses_still_pass(self) -> None:
        policy = OP.OriginPolicy()
        for url in ("https://example.com/", "http://93.184.216.34/",
                    "https://[2606:2800:220:1:248:1893:25c8:1946]/"):
            with self.subTest(url=url):
                self.assertTrue(policy.allows(url))

    def test_exact_allow_entry_is_the_explicit_opt_in(self) -> None:
        policy = OP.OriginPolicy(allowed=["http://127.0.0.1:8080"])
        self.assertTrue(policy.allows("http://127.0.0.1:8080/app"))
        self.assertFalse(policy.allows("http://127.0.0.1:9090/app"))
        ipv6 = OP.OriginPolicy(allowed=["http://[::1]:8080"])
        self.assertTrue(ipv6.allows("http://[::1]:8080/app"))

    def test_wildcards_and_empty_allow_do_not_authorise_private_targets(self) -> None:
        for allowed in (["*"], ["https://*"], []):
            with self.subTest(allowed=allowed):
                self.assertFalse(OP.OriginPolicy(allowed=allowed).allows("http://127.0.0.1/"))

    def test_userinfo_is_rejected(self) -> None:
        policy = OP.OriginPolicy()
        for url in ("https://user:pw@example.com/", "https://user@example.com/"):
            with self.subTest(url=url):
                self.assertFalse(policy.allows(url))

    def test_redirect_chain_checks_every_hop(self) -> None:
        policy = OP.OriginPolicy(allowed=["https://example.com", "https://cdn.example.com"])
        policy.check_redirect_chain([
            "https://example.com/start",
            "https://cdn.example.com/middle",
            "https://example.com/final",
        ])
        with self.assertRaises(OP.OriginPolicyError) as caught:
            policy.check_redirect_chain([
                "https://example.com/start",
                "http://169.254.169.254/latest/meta-data/",
            ])
        self.assertIn("redirect hop 1", str(caught.exception))

    def test_global_opt_out_only_for_the_operator_switch(self) -> None:
        policy = OP.OriginPolicy(block_private=False)
        self.assertTrue(policy.allows("http://127.0.0.1:8080/"))


class FakeRequest:
    def __init__(self, url: str, resource_type: str = "document") -> None:
        self.url = url
        self.resource_type = resource_type


class FakeRoute:
    def __init__(self, request: FakeRequest) -> None:
        self.request = request
        self.aborted: list[str] = []
        self.fell_back = 0

    def abort(self, reason: str) -> None:
        self.aborted.append(reason)

    def fallback(self) -> None:
        self.fell_back += 1


class ExplodingRoute:
    """A route whose policy inputs cannot be read."""

    def __init__(self) -> None:
        self.aborted: list[str] = []
        self.fell_back = 0

    @property
    def request(self) -> object:
        raise RuntimeError("request unreadable")

    def abort(self, reason: str) -> None:
        self.aborted.append(reason)

    def fallback(self) -> None:
        self.fell_back += 1


class FakeContext:
    def __init__(self) -> None:
        self.routes: list[tuple[str, object]] = []
        self.handlers: dict[str, object] = {}
        self.pages: list[object] = []

    def route(self, pattern: str, handler: object) -> None:
        self.routes.append((pattern, handler))

    def on(self, event: str, handler: object) -> None:
        self.handlers[event] = handler


def state(**policy: list[str]) -> Any:
    base = {"allowed_origins": [], "blocked_origins": [], "block_resources": []}
    base.update(policy)
    context = FakeContext()
    item = MOD.ContextState("agentx", "agentx", context)
    item.net_policy = MOD.validate_net_policy(base)
    return item


class RouteTests(unittest.TestCase):
    def test_handler_errors_fail_closed(self) -> None:
        item = state()
        route = ExplodingRoute()
        MOD._net_policy_handler(item, route)
        self.assertEqual(route.aborted, ["blockedbyclient"])
        self.assertEqual(route.fell_back, 0)

    def test_page_initiated_navigation_to_private_is_aborted(self) -> None:
        item = state()
        route = FakeRoute(FakeRequest("http://127.0.0.1:8080/admin"))
        MOD._net_policy_handler(item, route)
        self.assertEqual(route.aborted, ["blockedbyclient"])
        self.assertEqual(route.fell_back, 0)

    def test_history_back_and_window_open_are_document_requests(self) -> None:
        item = state()
        for url in ("http://192.168.0.1/", "http://[::1]/", "http://metadata.internal/"):
            route = FakeRoute(FakeRequest(url, "document"))
            MOD._net_policy_handler(item, route)
            self.assertEqual(route.aborted, ["blockedbyclient"], url)

    def test_subresource_to_private_is_aborted_too(self) -> None:
        item = state()
        route = FakeRoute(FakeRequest("http://10.1.2.3/pixel.gif", "image"))
        MOD._net_policy_handler(item, route)
        self.assertEqual(route.aborted, ["blockedbyclient"])

    def test_public_requests_fall_back_and_capture_survives(self) -> None:
        item = state()
        route = FakeRoute(FakeRequest("https://example.com/", "document"))
        MOD._net_policy_handler(item, route)
        self.assertEqual(route.aborted, [])
        self.assertEqual(route.fell_back, 1)
        # Registering the egress route must not replace the response listener.
        session = MOD.Session()
        session.context = item.context
        MOD._install_capture(session, item.context, "agentx")
        MOD.install_net_policy_route(item)
        self.assertIn("response", item.context.handlers)
        self.assertEqual(len(item.context.routes), 1)

    def test_existing_net_policy_still_restricts_origins_and_types(self) -> None:
        item = state(allowed_origins=["https://example.com"], block_resources=["image"])
        allowed = FakeRoute(FakeRequest("https://example.com/a", "document"))
        MOD._net_policy_handler(item, allowed)
        self.assertEqual(allowed.fell_back, 1)
        denied_origin = FakeRoute(FakeRequest("https://other.test/a", "document"))
        MOD._net_policy_handler(item, denied_origin)
        self.assertEqual(denied_origin.aborted, ["blockedbyclient"])
        denied_type = FakeRoute(FakeRequest("https://example.com/a.png", "image"))
        MOD._net_policy_handler(item, denied_type)
        self.assertEqual(denied_type.aborted, ["blockedbyclient"])

    def test_derived_decision_matches_the_handler(self) -> None:
        item = state()
        self.assertEqual(MOD.egress_decision(item, "http://127.0.0.1/"), "block")
        self.assertEqual(MOD.egress_decision(item, "https://example.com/"), "allow")
        self.assertEqual(MOD.egress_decision(item, "wss://example.com/socket"), "allow")
        self.assertEqual(MOD.egress_decision(item, "ws://127.0.0.1:9000/socket"), "block")
        explicit = state(allowed_origins=["http://127.0.0.1:8080"])
        self.assertEqual(MOD.egress_decision(explicit, "http://127.0.0.1:8080/app"), "allow")

    def test_route_abort_is_not_mistaken_for_a_retryable_nav_abort(self) -> None:
        self.assertTrue(MOD.is_egress_block("net::ERR_BLOCKED_BY_CLIENT"))
        self.assertTrue(MOD.is_egress_block("Request blockedbyclient"))
        self.assertFalse(MOD.is_egress_block("NS_BINDING_ABORTED"))


class NavigationGateTests(unittest.TestCase):
    def test_deny_navigation_uses_the_cached_egress_policy(self) -> None:
        session = MOD.Session()
        context = FakeContext()
        session.context = context
        item = MOD.ContextState("default", "default", context)
        session.contexts["default"] = item
        session.current_context_id = "default"
        denied = MOD._deny_navigation(session, {}, "http://127.0.0.1/")
        self.assertIsNotNone(denied)
        self.assertIn("private address", str(denied["error"]))
        self.assertIsNone(MOD._deny_navigation(session, {}, "https://example.com/"))

    def test_redirect_hop_helper_names_the_bad_hop(self) -> None:
        session = MOD.Session()
        context = FakeContext()
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        final = SimpleNamespace(url="https://example.com/", redirected_from=None)
        hop = SimpleNamespace(
            url="http://169.254.169.254/latest/meta-data/",
            redirected_from=final,
        )
        response = SimpleNamespace(request=hop)
        denied = MOD._deny_redirect_hops(session, {}, response)
        self.assertIsNotNone(denied)
        self.assertEqual(denied["redirect_hop"], 0)
        self.assertIn("redirect hop 0", denied["error"])

    def test_http_get_checks_a_redirect_target_before_following_it(self) -> None:
        session = MOD.Session()
        calls: list[str] = []

        class Request:
            def get(self, url: str, **_kwargs: object) -> object:
                calls.append(url)
                return SimpleNamespace(
                    status=302,
                    url=url,
                    headers={"location": "http://127.0.0.1:9/secret"},
                    body=lambda: b"",
                )

        context = FakeContext()
        context.request = Request()
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        reply = MOD.cmd_http_get(
            session, {"cmd": "http-get", "url": "https://example.com/", "max_redirects": 3})
        self.assertFalse(reply.get("ok"))
        self.assertIn("private address", str(reply.get("error")))
        self.assertEqual(calls, ["https://example.com/"])

    def test_http_get_rejects_a_private_initial_url_without_a_request(self) -> None:
        session = MOD.Session()
        calls: list[str] = []

        class Request:
            def get(self, url: str, **_kwargs: object) -> object:
                calls.append(url)
                raise AssertionError("must not fetch a denied URL")

        context = FakeContext()
        context.request = Request()
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        reply = MOD.cmd_http_get(
            session, {"cmd": "http-get", "url": "http://127.0.0.1:9/secret"})
        self.assertFalse(reply.get("ok"))
        self.assertEqual(calls, [])


class GuardPage:
    """Page double for the framenavigated second layer."""

    def __init__(self) -> None:
        self.url = "https://start.example/"
        self.main_frame = SimpleNamespace(url=self.url)
        self.handlers: dict[str, object] = {}
        self.closed = False
        self.gotos: list[str] = []

    def on(self, event: str, handler: object) -> None:
        self.handlers[event] = handler

    def goto(self, url: str, **_kwargs: object) -> object:
        self.gotos.append(url)
        self.url = url
        self.main_frame.url = url
        return None

    def close(self) -> None:
        self.closed = True


class NavigationGuardTests(unittest.TestCase):
    def test_history_back_style_final_url_is_blanked(self) -> None:
        item = state()
        page = GuardPage()
        item.context.pages.append(page)
        MOD.install_navigation_guard(item)
        page.main_frame.url = "http://127.0.0.1/private"
        page.handlers["framenavigated"](page.main_frame)  # type: ignore[operator]
        self.assertEqual(page.gotos, ["about:blank"])
        self.assertFalse(page.closed)

    def test_window_open_page_gets_the_same_guard(self) -> None:
        item = state()
        MOD.install_navigation_guard(item)
        opened = GuardPage()
        item.context.handlers["page"](opened)  # type: ignore[operator]
        opened.main_frame.url = "http://169.254.169.254/latest/meta-data/"
        opened.handlers["framenavigated"](opened.main_frame)  # type: ignore[operator]
        self.assertEqual(opened.gotos, ["about:blank"])

    def test_failed_context_registration_is_fail_closed(self) -> None:
        class FailingContext(FakeContext):
            def on(self, event: str, handler: object) -> None:
                if event == "page":
                    raise RuntimeError("listener unavailable")
                super().on(event, handler)

        item = state()
        item.context = FailingContext()
        with self.assertRaises(RuntimeError):
            MOD.install_navigation_guard(item)
        self.assertFalse(item.nav_guarded)


class GotoDenialTests(unittest.TestCase):
    class NavPage:
        def __init__(self, context: "GotoDenialTests.NavContext") -> None:
            self.context = context
            self.url = "https://start.example/"
            self.closed = False
            self.handlers: dict[str, object] = {}

        def title(self) -> str:
            return "page"

        def on(self, event: str, handler: object) -> None:
            self.handlers[event] = handler

        def remove_listener(self, _event: str, _handler: object) -> None:
            pass

        def goto(self, url: str, **_kwargs: object) -> object:
            self.url = url
            request = SimpleNamespace(
                url="http://127.0.0.1/private-after-redirect",
                redirected_from=None,
            )
            return SimpleNamespace(status=200, request=request)

        def close(self) -> None:
            self.closed = True
            if self in self.context.pages:
                self.context.pages.remove(self)

    class NavContext(FakeContext):
        pass

    class SlowAbortPage(NavPage):
        def __init__(self, context: "GotoDenialTests.NavContext") -> None:
            super().__init__(context)
            self.calls = 0

        def goto(self, url: str, **_kwargs: object) -> object:
            self.calls += 1
            time.sleep(0.02)
            raise RuntimeError("NS_BINDING_ABORTED")

    class StubbornPage(NavPage):
        def close(self) -> None:
            raise RuntimeError("close refused")

    class TimeoutPage(NavPage):
        def goto(self, _url: str, **_kwargs: object) -> object:
            raise TimeoutError("Timeout 1000ms exceeded")

    def test_denied_redirect_closes_the_page_and_invalidates_its_id(self) -> None:
        session = MOD.Session()
        context = self.NavContext()
        page = self.NavPage(context)
        context.pages.append(page)
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        session.pages = {1: page}
        session.active_id = 1
        session.next_page_id = 2

        reply = MOD.cmd_goto(
            session,
            {"cmd": "goto", "id": 1, "url": "https://start.example/next",
             "no_retry": True},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertIn("redirect hop", str(reply.get("error")))
        self.assertTrue(page.closed)
        self.assertNotIn(1, session.pages)

        for command in (
            {"cmd": "eval", "id": 1, "expr": "1"},
            {"cmd": "screenshot", "id": 1, "path": "shots/x.png"},
        ):
            with self.subTest(command=command["cmd"]):
                denied = MOD.handle_request(session, json.dumps(command).encode())
                self.assertFalse(denied.get("ok"), denied)
                self.assertIn("unknown page", str(denied.get("error")))

    def test_navigation_budget_stops_the_retry_loop(self) -> None:
        session = MOD.Session()
        context = self.NavContext()
        page = self.SlowAbortPage(context)
        context.pages.append(page)
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        session.pages = {1: page}
        session.active_id = 1
        session.next_page_id = 2
        original = MOD.navigation_budget
        MOD.navigation_budget = lambda: 0.06
        started = time.monotonic()
        try:
            reply = MOD.cmd_goto(
                session, {"cmd": "goto", "id": 1, "url": "https://start.example/next"})
        finally:
            MOD.navigation_budget = original
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("error"), "navigation_timeout")
        self.assertLessEqual(page.calls, 3)
        self.assertLess(time.monotonic() - started, 0.5)
        # A timeout is not a verdict: the tab stays open for a later look, the
        # phase stays provisional and nothing is minted from the deadline.
        self.assertFalse(page.closed)
        self.assertIn(1, session.pages)
        self.assertEqual(reply.get("phase"), "navigating", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertTrue(reply.get("deadline_exceeded"), reply)

    def test_nav_aborted_closes_the_page(self) -> None:
        session = MOD.Session()
        context = self.NavContext()
        page = self.SlowAbortPage(context)
        context.pages.append(page)
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        session.pages = {1: page}
        session.active_id = 1
        session.next_page_id = 2
        reply = MOD.cmd_goto(
            session,
            {"cmd": "goto", "id": 1, "url": "https://start.example/next",
             "no_retry": True},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("error"), "nav_aborted")
        self.assertTrue(page.closed)
        self.assertNotIn(1, session.pages)

    def test_playwright_timeout_keeps_the_page_provisional(self) -> None:
        session = MOD.Session()
        context = self.NavContext()
        page = self.TimeoutPage(context)
        context.pages.append(page)
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        session.pages = {1: page}
        session.active_id = 1
        session.next_page_id = 2
        reply = MOD.cmd_goto(
            session,
            {"cmd": "goto", "id": 1, "url": "https://start.example/next",
             "no_retry": True},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("error"), "navigation_timeout")
        self.assertEqual(reply.get("phase"), "navigating", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertTrue(reply.get("deadline_exceeded"), reply)
        self.assertFalse(page.closed)
        self.assertIn(1, session.pages)

    def test_initial_denial_closes_the_page_too(self) -> None:
        session = MOD.Session()
        context = self.NavContext()
        page = self.NavPage(context)
        context.pages.append(page)
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        session.pages = {1: page}
        session.active_id = 1
        session.next_page_id = 2
        reply = MOD.cmd_goto(
            session, {"cmd": "goto", "id": 1, "url": "http://127.0.0.1/private"})
        self.assertFalse(reply.get("ok"), reply)
        self.assertTrue(page.closed)
        self.assertNotIn(1, session.pages)

    def test_close_failure_still_invalidates_the_id(self) -> None:
        session = MOD.Session()
        context = self.NavContext()
        page = self.StubbornPage(context)
        context.pages.append(page)
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        session.current_context_id = "default"
        session.pages = {1: page}
        session.active_id = 1
        session.next_page_id = 2
        MOD._discard_denied_page(session, page)
        self.assertIn(MOD._page_key(page), session.denied_pages)
        self.assertNotIn(1, session.pages)
        # It may still exist in Playwright, but _sync_pages must not make it
        # addressable again under a fresh id.
        self.assertEqual(session.pages, {})
        self.assertEqual(session.active_id, None)


if __name__ == "__main__":
    unittest.main()
