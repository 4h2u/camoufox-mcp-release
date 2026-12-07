"""open/goto integration with the page phase state machine (fake page).

No browser and no real sleep: the daemon's phase clock and sleeper are
replaced by the deterministic FakeClock/FakeSleeper from page_state.
"""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / "opt" / "connect" / "camoufox-session.py"


def load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


MOD: Any = load_module("camoufox_session_open_phase", SESSION)
PS = MOD.page_state


class FakeResponse:
    def __init__(
        self,
        status: int,
        headers: dict[str, str],
        url: str,
        frame: Any = None,
    ) -> None:
        self.status = status
        self.headers = dict(headers)
        self.url = url
        self.frame = frame
        request = types.SimpleNamespace(
            url=url,
            resource_type="document",
            redirected_from=None,
            response=lambda: None,
            headers={},
            all_headers=lambda: {},
            frame=frame,
        )
        self.request = request


class FakePage:
    def __init__(
        self,
        context: "FakeContext",
        *,
        transition_at: float | None = None,
        interactive: bool = False,
        rendered_403: bool = False,
        probe_fails: bool = False,
        managed_container: bool = False,
        page_200: str | None = None,
        second: str = "login",
        login_path: str | None = None,
    ) -> None:
        self.context = context
        self.url = "about:blank"
        self.handlers: dict[str, list[Any]] = {}
        self.closed = False
        self.transition_at = transition_at
        self.interactive = interactive
        self.rendered_403 = rendered_403
        self.probe_fails = probe_fails
        self.managed_container = managed_container
        # ``page_200`` modes return a 200 document instead of a 403 challenge:
        # "shell" (empty body), "loading" (empty body, loading title),
        # "content" (long visible text) or "token" (empty shell with a
        # non-empty, already solved widget token).  ``second`` selects the
        # document after ``transition_at``; ``login_path`` simulates a
        # redirect to /login.
        self.page_200 = page_200
        self.second = second
        self.login_path = login_path
        self.second_sent = False
        self.started_at = MOD._PHASE_CLOCK.now()
        self.frames: list[Any] = []
        self.clicks = 0
        self.main_frame = types.SimpleNamespace(
            _impl_obj=types.SimpleNamespace(_guid="main-frame")
        )

    def click(self, *_args: Any, **_kwargs: Any) -> None:
        self.clicks += 1

    def on(self, event: str, handler: Any) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Any) -> None:
        try:
            self.handlers.get(event, []).remove(handler)
        except ValueError:
            pass

    def close(self) -> None:
        self.closed = True
        if self in self.context.pages:
            self.context.pages.remove(self)

    # -- page state ------------------------------------------------------
    def _challenge_data(self) -> dict[str, Any]:
        if self.rendered_403:
            return {
                "title": "App dashboard",
                "text": "Welcome to the dashboard. " * 20,
                "url": self.url,
                "resources": [],
                "widget": False,
                "token": False,
                "login": False,
            }
        if self.interactive:
            return {
                "title": "Verify you are human",
                "text": "Please verify you are human",
                "url": self.url,
                "resources": ["https://hcaptcha.com/1/api.js"],
                "widget": True,
                "token": False,
                "login": False,
            }
        if self.managed_container:
            return {
                "title": "Checking",
                "text": "Bitte warten",
                "url": self.url,
                "resources": [],
                "widget": False,
                "token": False,
                "managed": True,
                "login": False,
            }
        return {
            "title": "Nur einen Moment…",
            "text": "Sicherheitsüberprüfung",
            "url": self.url,
            "resources": [],
            "widget": self.interactive,
            "token": False,
            "managed": False,
            "login": False,
        }

    def _login_data(self) -> dict[str, Any]:
        return {
            "title": "Sign in",
            "text": "Username Password Sign in",
            "url": self.url,
            "resources": [],
            "widget": False,
            "token": False,
            "managed": False,
            "login": True,
        }

    def _content_data(self) -> dict[str, Any]:
        return {
            "title": "Community",
            "text": "Community posts and comments for the day. " * 10,
            "url": self.url,
            "resources": [],
            "widget": False,
            "token": False,
            "managed": False,
            "login": False,
        }

    def _shell_data(self) -> dict[str, Any]:
        return {
            "title": "Loading…" if self.page_200 == "loading" else "Community",
            "text": "",
            "url": self.url,
            "resources": [],
            "widget": False,
            "token": False,
            "managed": False,
            "login": False,
        }

    def _token_data(self) -> dict[str, Any]:
        return {
            "title": "Community",
            "text": "",
            "url": self.url,
            "resources": [],
            "widget": True,
            "token": True,
            "managed": False,
            "login": False,
        }

    def _login_shell_data(self) -> dict[str, Any]:
        return {
            "title": "Welcome",
            "text": "",
            "url": self.url,
            "resources": [],
            "widget": False,
            "token": False,
            "managed": False,
            "login": False,
        }

    def _initial_data(self) -> dict[str, Any]:
        if self.login_path is not None:
            return self._login_shell_data()
        if self.page_200 == "content":
            return self._content_data()
        if self.page_200 == "token":
            return self._token_data()
        if self.page_200 in ("shell", "loading"):
            return self._shell_data()
        return self._challenge_data()

    def _current(self) -> dict[str, Any]:
        if self.transition_at is not None and MOD._PHASE_CLOCK.now() >= self.transition_at:
            if not self.second_sent:
                self.second_sent = True
                response = FakeResponse(
                    200, {"content-type": "text/html"}, self.url, self.main_frame
                )
                for handler in list(self.handlers.get("response", [])):
                    handler(response)
            if self.second == "content":
                return self._content_data()
            return self._login_data()
        return self._initial_data()

    def evaluate(self, _expr: str) -> dict[str, Any]:
        if self.probe_fails:
            raise RuntimeError("Execution context was destroyed")
        return self._current()

    def title(self) -> str:
        if self.probe_fails:
            return "App"
        return str(self._current()["title"])

    def goto(self, url: str, **_kwargs: Any) -> FakeResponse:
        self.url = url
        headers = {"content-type": "text/html"}
        if self.login_path is not None:
            self.url = self.login_path
            response = FakeResponse(200, headers, self.url, self.main_frame)
        elif self.page_200 in ("shell", "loading", "content", "token"):
            response = FakeResponse(200, headers, url, self.main_frame)
        else:
            if (
                not self.interactive
                and not self.rendered_403
                and not self.probe_fails
                and not self.managed_container
            ):
                headers["cf-mitigated"] = "challenge"
            response = FakeResponse(
                403, headers, url, self.main_frame
            )
        for handler in list(self.handlers.get("response", [])):
            handler(response)
        return response


class FakeContext:
    def __init__(self) -> None:
        self.pages: list[FakePage] = []
        self.handlers: dict[str, Any] = {}

    def on(self, event: str, handler: Any) -> None:
        self.handlers[event] = handler

    def new_page(self) -> FakePage:
        page = FakePage(self)
        self.pages.append(page)
        return page


def make_session() -> tuple[Any, FakeContext]:
    session = MOD.Session()
    context = FakeContext()
    session.context = context
    session.contexts["default"] = MOD.ContextState("default", "default", context)
    session.current_context_id = "default"
    return session, context


class OpenPhaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._clock = MOD._PHASE_CLOCK
        self._sleeper = MOD._PHASE_SLEEPER
        self._pace = MOD.HOST_PACE_S
        MOD.HOST_PACE_S = 0.0
        self.clock = PS.FakeClock(100.0)
        self.sleeper = PS.FakeSleeper(self.clock)
        MOD._PHASE_CLOCK = self.clock
        MOD._PHASE_SLEEPER = self.sleeper

    def tearDown(self) -> None:
        MOD._PHASE_CLOCK = self._clock
        MOD._PHASE_SLEEPER = self._sleeper
        MOD.HOST_PACE_S = self._pace

    def test_open_waits_managed_challenge_to_login(self) -> None:
        session, context = make_session()
        original = context.new_page

        def new_page() -> FakePage:
            page = FakePage(context, transition_at=self.clock.now() + 3.3)
            context.pages.append(page)
            return page

        context.new_page = new_page  # type: ignore[method-assign]
        try:
            reply = MOD.cmd_open(
                session,
                {
                    "cmd": "open",
                    "url": "https://challenge.example/login",
                    "timeout": 5000,
                },
            )
        finally:
            context.new_page = original  # type: ignore[method-assign]
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        self.assertEqual(reply.get("first_status"), 403, reply)
        self.assertEqual(reply.get("status"), 200, reply)
        self.assertGreaterEqual(reply.get("waited_ms"), 3300, reply)
        self.assertLess(reply.get("waited_ms"), 5000, reply)
        phases = [row["phase"] for row in reply.get("transitions", [])]
        self.assertEqual(phases, ["managed_challenge", "login_wall"], reply)
        self.assertFalse(reply.get("burned"), reply)
        self.assertFalse(session.host_cooldown, reply)
        self.assertGreater(len(self.sleeper.calls), 0)

    def test_open_stuck_challenge_is_provisional_at_the_deadline(self) -> None:
        session, context = make_session()
        reply = MOD.cmd_open(
            session,
            {
                "cmd": "open",
                "url": "https://challenge.example/login",
                "timeout": 2000,
            },
        )
        self.assertTrue(reply.get("ok"), reply)
        # A missing future is not evidence: the phase stays managed and is
        # provisional.  No burn may be derived from a deadline.
        self.assertEqual(reply.get("phase"), "managed_challenge", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertEqual(reply.get("first_status"), 403, reply)
        self.assertEqual(reply.get("status"), 403, reply)
        self.assertTrue(reply.get("deadline_exceeded"), reply)
        self.assertFalse(reply.get("burned"), reply)
        self.assertEqual(reply.get("waited_ms"), 2000, reply)
        self.assertFalse(session.host_cooldown, reply)

    def test_open_interactive_challenge_is_not_waited(self) -> None:
        session, context = make_session()
        original = context.new_page

        def new_page() -> FakePage:
            page = FakePage(context, interactive=True)
            context.pages.append(page)
            return page

        context.new_page = new_page  # type: ignore[method-assign]
        try:
            reply = MOD.cmd_open(
                session,
                {
                    "cmd": "open",
                    "url": "https://challenge.example/login",
                    "timeout": 5000,
                },
            )
        finally:
            context.new_page = original  # type: ignore[method-assign]
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertGreaterEqual(reply.get("waited_ms"), 800, reply)
        self.assertGreater(len(self.sleeper.calls), 0)
        self.assertFalse(session.host_cooldown, reply)

    def test_open_token_on_a_content_poor_200_is_interactive_not_burned(self) -> None:
        session, context = make_session()
        self.make_page(context, page_200="token")
        reply = MOD.cmd_open(
            session,
            {
                "cmd": "open",
                "url": "https://www.example.test/r/linux/?js_challenge=1&jsc_token=abc",
                "timeout": 5000,
            },
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertEqual(reply.get("status"), 200, reply)
        self.assertGreaterEqual(reply.get("waited_ms"), 800, reply)
        self.assertEqual(reply.get("challenge"), "widget:token", reply)
        self.assertGreater(len(self.sleeper.calls), 0)
        self.assertFalse(reply.get("burned"), reply)
        self.assertFalse(reply.get("deadline_exceeded"), reply)
        self.assertFalse(session.host_cooldown, reply)
        phases = [row["phase"] for row in reply.get("transitions", [])]
        self.assertEqual(phases, ["interactive_challenge"], reply)
        # No automatic clicking/solving: open only observes and reports.
        self.assertEqual(context.pages[0].clicks, 0)

    def test_open_managed_container_is_waited_not_interactive(self) -> None:
        session, context = make_session()
        original = context.new_page

        def new_page() -> FakePage:
            page = FakePage(context, managed_container=True)
            context.pages.append(page)
            return page

        context.new_page = new_page  # type: ignore[method-assign]
        try:
            reply = MOD.cmd_open(
                session,
                {
                    "cmd": "open",
                    "url": "https://challenge.example/login",
                    "timeout": 1000,
                },
            )
        finally:
            context.new_page = original  # type: ignore[method-assign]
        self.assertEqual(reply.get("phase"), "managed_challenge", reply)
        self.assertFalse(reply.get("committed"), reply)
        phases = [row["phase"] for row in reply.get("transitions", [])]
        self.assertEqual(phases[0], "managed_challenge", reply)
        self.assertNotIn("interactive_challenge", phases, reply)
        self.assertEqual(reply.get("waited_ms"), 1000, reply)
        self.assertGreater(len(self.sleeper.calls), 0)

    def test_open_until_none_returns_managed_challenge(self) -> None:
        session, context = make_session()
        reply = MOD.cmd_open(
            session,
            {
                "cmd": "open",
                "url": "https://challenge.example/login",
                "timeout": 5000,
                "until": "none",
            },
        )
        self.assertEqual(reply.get("phase"), "managed_challenge", reply)
        self.assertEqual(reply.get("status"), 403, reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertEqual(reply.get("waited_ms"), 0, reply)
        self.assertEqual(self.sleeper.calls, [])
        self.assertFalse(session.host_cooldown, reply)

    def test_open_rendered_403_is_ready_without_burn(self) -> None:
        session, context = make_session()
        original = context.new_page

        def new_page() -> FakePage:
            page = FakePage(context, rendered_403=True)
            context.pages.append(page)
            return page

        context.new_page = new_page  # type: ignore[method-assign]
        try:
            reply = MOD.cmd_open(
                session,
                {
                    "cmd": "open",
                    "url": "https://challenge.example/app",
                    "timeout": 5000,
                },
            )
        finally:
            context.new_page = original  # type: ignore[method-assign]
        self.assertEqual(reply.get("phase"), "ready", reply)
        self.assertEqual(reply.get("reason"), "soft-403", reply)
        self.assertTrue(reply.get("soft_403"), reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertGreaterEqual(reply.get("waited_ms"), 800, reply)
        self.assertFalse(session.host_cooldown, reply)
        self.assertTrue(session.soft_403, reply)

    def make_page(self, context: FakeContext, **kwargs: Any) -> None:
        original = context.new_page

        def new_page() -> FakePage:
            page = FakePage(context, **kwargs)
            context.pages.append(page)
            return page

        self.addCleanup(
            setattr, context, "new_page", original
        )
        context.new_page = new_page  # type: ignore[method-assign]

    def test_open_waits_js_challenge_shell_until_content(self) -> None:
        session, context = make_session()
        self.make_page(
            context,
            page_200="shell",
            second="content",
            transition_at=self.clock.now() + 1.6,
        )
        reply = MOD.cmd_open(
            session,
            {
                "cmd": "open",
                "url": "https://www.example.test/r/linux/?js_challenge=1&jsc_token=abc",
                "timeout": 5000,
            },
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "ready", reply)
        self.assertEqual(reply.get("first_status"), 200, reply)
        self.assertEqual(reply.get("status"), 200, reply)
        self.assertGreaterEqual(reply.get("waited_ms"), 1600, reply)
        self.assertLess(reply.get("waited_ms"), 3200, reply)
        phases = [row["phase"] for row in reply.get("transitions", [])]
        self.assertEqual(phases[0], "managed_challenge", reply)
        self.assertEqual(phases[-1], "ready", reply)
        self.assertFalse(reply.get("burned"), reply)
        self.assertFalse(session.host_cooldown, reply)

    def test_open_short_200_shell_ends_in_nav_error_not_ready(self) -> None:
        session, context = make_session()
        self.make_page(context, page_200="loading")
        reply = MOD.cmd_open(
            session,
            {
                "cmd": "open",
                "url": "https://www.example.test/app",
                "timeout": 1000,
            },
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "unknown", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertEqual(reply.get("status"), 200, reply)
        self.assertTrue(reply.get("deadline_exceeded"), reply)
        self.assertFalse(reply.get("burned"), reply)
        self.assertFalse(session.host_cooldown, reply)
        phases = [row["phase"] for row in reply.get("transitions", [])]
        self.assertNotIn("ready", phases, reply)
        self.assertEqual(phases[0], "unknown", reply)
        self.assertEqual(phases[-1], "unknown", reply)

    def test_open_200_content_is_ready_without_waiting(self) -> None:
        session, context = make_session()
        self.make_page(context, page_200="content")
        reply = MOD.cmd_open(
            session,
            {
                "cmd": "open",
                "url": "https://www.example.test/r/linux/",
                "timeout": 5000,
            },
        )
        self.assertEqual(reply.get("phase"), "ready", reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertGreaterEqual(reply.get("waited_ms"), 800, reply)
        self.assertFalse(session.host_cooldown, reply)

    def test_open_login_redirect_shell_is_login_wall(self) -> None:
        session, context = make_session()
        self.make_page(
            context,
            login_path="https://old.example.test/login/?reason=lor2&dest=%2Fr%2Flinux",
        )
        reply = MOD.cmd_open(
            session,
            {
                "cmd": "open",
                "url": "https://old.example.test/r/linux/",
                "timeout": 5000,
            },
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        self.assertEqual(reply.get("first_status"), 200, reply)
        self.assertEqual(reply.get("status"), 200, reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertGreaterEqual(reply.get("waited_ms"), 800, reply)
        self.assertFalse(reply.get("burned"), reply)
        self.assertFalse(session.host_cooldown, reply)

    def test_open_probe_failure_stays_unknown_at_the_deadline(self) -> None:
        session, context = make_session()
        original = context.new_page

        def new_page() -> FakePage:
            page = FakePage(context, probe_fails=True)
            context.pages.append(page)
            return page

        context.new_page = new_page  # type: ignore[method-assign]
        try:
            reply = MOD.cmd_open(
                session,
                {
                    "cmd": "open",
                    "url": "https://challenge.example/app",
                    "timeout": 1200,
                },
            )
        finally:
            context.new_page = original  # type: ignore[method-assign]
        self.assertEqual(reply.get("phase"), "unknown", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertTrue(reply.get("deadline_exceeded"), reply)
        self.assertEqual(reply.get("first_status"), 403, reply)
        self.assertEqual(reply.get("waited_ms"), 1200, reply)
        self.assertGreater(len(self.sleeper.calls), 0)
        self.assertFalse(session.host_cooldown, reply)

    def test_iframe_document_response_does_not_overwrite_main_status(self) -> None:
        class FramePage:
            def __init__(self) -> None:
                self.main_frame = types.SimpleNamespace(
                    _impl_obj=types.SimpleNamespace(_guid="main")
                )
                self.handlers: dict[str, Any] = {}

            def on(self, event: str, handler: Any) -> None:
                self.handlers[event] = handler

            def remove_listener(self, _event: str, _handler: Any) -> None:
                pass

        page = FramePage()
        tracker = MOD._DocumentResponseTracker()
        tracker.attach(page)
        iframe_frame = types.SimpleNamespace(
            _impl_obj=types.SimpleNamespace(_guid="iframe")
        )
        iframe = types.SimpleNamespace(
            resource_type="document",
            frame=iframe_frame,
        )
        tracker._on_response(
            types.SimpleNamespace(
                status=403,
                headers={"cf-mitigated": "challenge"},
                url="https://frame.example/widget",
                frame=iframe_frame,
                request=iframe,
            )
        )
        self.assertIsNone(tracker.latest)
        self.assertEqual(tracker.frame_history[0]["status"], 403)
        tracker._on_response(
            types.SimpleNamespace(
                status=500,
                headers={"cf-mitigated": "challenge"},
                url="https://unknown.example/frame",
                frame=None,
                request=types.SimpleNamespace(resource_type="document", frame=None),
            )
        )
        self.assertIsNone(tracker.latest)
        self.assertEqual(tracker.frame_history[-1]["frame"], "unknown")

        tracker._on_response(
            types.SimpleNamespace(
                status=200,
                headers={"content-type": "text/html"},
                url="https://challenge.example/main",
                frame=page.main_frame,
                request=types.SimpleNamespace(
                    resource_type="document", frame=page.main_frame
                ),
            )
        )
        self.assertIsNotNone(tracker.latest)
        self.assertEqual(tracker.latest["status"], 200)

    def test_probe_treats_interstitial_containers_as_managed_not_widgets(self) -> None:
        js = MOD.PHASE_PROBE_JS
        widget_block = js.split("const widgets = [", 1)[1].split("];", 1)[0]
        managed_block = js.split("const managedContainers = [", 1)[1].split("];", 1)[0]
        for selector in ("#challenge-stage", "#challenge-form", "#cf-challenge-running"):
            with self.subTest(selector=selector):
                self.assertNotIn(selector, widget_block)
                self.assertIn(selector, managed_block)
        self.assertIn("challenges.cloudflare.com", widget_block)
        self.assertIn("hcaptcha.com", widget_block)
        # An empty hidden token input must not turn into a widget.
        self.assertNotIn("tokenInput", js)
        self.assertIn("let widget = token;", js)

        class ContainerPage:
            def evaluate(self, _expr: str) -> dict[str, Any]:
                return {
                    "title": "Checking",
                    "text": "Bitte warten",
                    "url": "https://challenge.example/",
                    "resources": [],
                    "widget": False,
                    "token": False,
                    "managed": True,
                    "login": False,
                }

        evidence = MOD._page_evidence(ContainerPage(), status=403)
        self.assertTrue(evidence.managed_container)
        self.assertFalse(evidence.widget_visible)
        self.assertEqual(MOD.page_state.classify(evidence).phase, "managed_challenge")

    def test_probe_maps_a_real_turnstile_frame_to_interactive(self) -> None:
        class TurnstilePage:
            def evaluate(self, _expr: str) -> dict[str, Any]:
                return {
                    "title": "Verify you are human",
                    "text": "Please verify",
                    "url": "https://challenge.example/",
                    "resources": ["https://challenges.cloudflare.com/turnstile/v0/api.js"],
                    "widget": True,
                    "token": False,
                    "managed": False,
                    "login": False,
                }

        evidence = MOD._page_evidence(TurnstilePage(), status=403)
        self.assertTrue(evidence.widget_visible)
        self.assertFalse(evidence.managed_container)
        self.assertEqual(
            MOD.page_state.classify(evidence).phase, "interactive_challenge"
        )

    def test_probe_detects_password_and_email_login_forms(self) -> None:
        js = MOD.PHASE_PROBE_JS
        self.assertIn('input[type="password"]', js)
        self.assertIn('input[type="email"]', js)
        self.assertIn("loginWords", js)

        class LoginPage:
            def evaluate(self, _expr: str) -> dict[str, Any]:
                return {
                    "title": "Welcome",
                    "text": "",
                    "url": "https://example.test/login",
                    "resources": [],
                    "widget": False,
                    "token": False,
                    "managed": False,
                    "login": True,
                }

        evidence = MOD._page_evidence(LoginPage(), status=200)
        self.assertTrue(evidence.login_fields)
        self.assertEqual(MOD.page_state.classify(evidence).phase, "login_wall")

    def test_list_and_probe_expose_phase_without_body(self) -> None:
        session, context = make_session()
        reply = MOD.cmd_open(
            session,
            {
                "cmd": "open",
                "url": "https://challenge.example/login",
                "timeout": 2000,
            },
        )
        pages = MOD.cmd_list(session)["pages"]
        self.assertEqual(pages[0]["phase"], "managed_challenge", pages)
        self.assertTrue(session.phase_transitions)
        for row in session.phase_transitions:
            self.assertNotIn("text", row)
            self.assertNotIn("Sicherheitsüberprüfung", str(row))
        self.assertEqual(reply.get("phase"), "managed_challenge")
        self.assertFalse(reply.get("committed"))

    def test_goto_waits_and_reports_phase(self) -> None:
        session, context = make_session()
        page = FakePage(context, transition_at=self.clock.now() + 2.0)
        page.url = "https://challenge.example/start"
        context.pages.append(page)
        session.pages = {1: page}
        session.active_id = 1
        session.next_page_id = 2
        reply = MOD.cmd_goto(
            session,
            {
                "cmd": "goto",
                "id": 1,
                "url": "https://challenge.example/login",
                "timeout": 3000,
            },
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        self.assertEqual(reply.get("first_status"), 403, reply)
        self.assertEqual(reply.get("status"), 200, reply)
        self.assertIn("redirect_chain", reply)
        self.assertFalse(session.host_cooldown, reply)

    def test_invalid_timeout_and_until_are_rejected(self) -> None:
        session, _context = make_session()
        for msg in (
            {"cmd": "open", "url": "https://x.example/", "timeout_ms": 100},
            {"cmd": "open", "url": "https://x.example/", "until": "banana"},
            {"cmd": "open", "url": "https://x.example/", "timeout": 60_000},
        ):
            with self.subTest(msg=msg):
                reply = MOD.cmd_open(session, msg)
                self.assertFalse(reply.get("ok"), reply)
                error = str(reply.get("error")).lower()
                self.assertTrue("timeout" in error or "until" in error, reply)

    def test_side_effects_require_a_committed_hypothesis(self) -> None:
        session, _context = make_session()
        provisional = [
            {"phase": "blocked", "deadline_exceeded": True},
            {"phase": "blocked", "committed": False},
            {"phase": "rate_limited"},
            {"phase": "rate_limited", "committed": False},
            "blocked",
        ]
        for phase in provisional:
            with self.subTest(phase=phase):
                note = MOD._note_status(session, "https://x.example/", 403, phase=phase)
                self.assertIsNone(note, note)
                self.assertFalse(session.host_cooldown)
        note = MOD._note_status(
            session,
            "https://x.example/",
            403,
            phase={"phase": "blocked", "committed": True},
        )
        self.assertTrue((note or {}).get("burned"), note)
        self.assertTrue(session.host_cooldown)

    def test_probe_and_observe_never_burn_or_close(self) -> None:
        session, context = make_session()
        page = FakePage(context, transition_at=None)
        context.pages.append(page)
        session.pages = {1: page}
        session.active_id = 1
        reply = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertFalse(reply.get("committed"), reply)
        self.assertFalse(session.host_cooldown)
        self.assertFalse(page.closed)

    def test_navigation_increments_the_page_generation(self) -> None:
        session, context = make_session()
        page = FakePage(context)
        context.pages.append(page)
        session.pages = {1: page}
        session.active_id = 1
        session.next_page_id = 2
        first = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertEqual(first.get("generation"), 1, first)
        navigated = MOD.cmd_goto(
            session,
            {
                "cmd": "goto",
                "id": 1,
                "url": "https://challenge.example/login",
                "until": "none",
                "timeout": 0,
            },
        )
        self.assertTrue(navigated.get("ok"), navigated)
        self.assertEqual(navigated.get("generation"), 2, navigated)
        second = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertEqual(second.get("generation"), 2, second)

    def test_a_detached_tracker_drops_late_responses(self) -> None:
        class LatePage:
            def __init__(self) -> None:
                self.main_frame = types.SimpleNamespace(
                    _impl_obj=types.SimpleNamespace(_guid="main")
                )
                self.handlers: dict[str, Any] = {}

            def on(self, event: str, handler: Any) -> None:
                self.handlers[event] = handler

            def remove_listener(self, _event: str, _handler: Any) -> None:
                pass

        page = LatePage()
        tracker = MOD._DocumentResponseTracker()
        tracker.attach(page)
        tracker.detach()
        request = types.SimpleNamespace(
            resource_type="document",
            url="https://late.example/",
            frame=page.main_frame,
            redirected_from=None,
            response=lambda: None,
            headers={},
            all_headers=lambda: {},
        )
        tracker._on_response(
            types.SimpleNamespace(
                status=403,
                headers={"cf-mitigated": "challenge"},
                url="https://late.example/",
                frame=page.main_frame,
                request=request,
            )
        )
        self.assertIsNone(tracker.latest)
        self.assertEqual(tracker.history, [])

    def test_burn_is_derived_from_phase_not_first_status(self) -> None:
        session, _context = make_session()
        managed = MOD._note_status(
            session,
            "https://challenge.example/login",
            403,
            phase={
                "phase": "managed_challenge",
                "challenge": "cf-mitigated:challenge",
                "committed": True,
            },
        )
        self.assertFalse(session.host_cooldown, managed)
        self.assertFalse((managed or {}).get("burned"), managed)

        # A committed blocked phase that was reported at the deadline is
        # still not evidence for a side effect.
        late = MOD._note_status(
            session,
            "https://challenge.example/login",
            403,
            phase={
                "phase": "blocked",
                "challenge": "cf-mitigated:challenge",
                "deadline_exceeded": True,
                "committed": True,
            },
        )
        self.assertIsNone(late, late)
        self.assertFalse(session.host_cooldown)

        blocked = MOD._note_status(
            session,
            "https://challenge.example/login",
            403,
            phase={
                "phase": "blocked",
                "challenge": "cf-mitigated:challenge",
                "committed": True,
                "deadline_exceeded": False,
            },
        )
        self.assertTrue(session.host_cooldown)
        self.assertTrue((blocked or {}).get("burned"), blocked)
        self.assertEqual(blocked.get("challenge"), "cf-mitigated:challenge")

        session2, _context2 = make_session()
        rate = MOD._note_status(
            session2,
            "https://challenge.example/login",
            429,
            phase={"phase": "rate_limited", "committed": True, "deadline_exceeded": False},
        )
        self.assertTrue((rate or {}).get("burned"), rate)
        self.assertTrue(session2.host_cooldown)


if __name__ == "__main__":
    unittest.main()
