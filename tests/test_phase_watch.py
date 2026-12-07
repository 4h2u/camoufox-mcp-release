"""Continuous phase observation after an action (fake page, fake clock).

The bug this covers: ``open`` correctly reported ``login_wall``, then a form
submit opened a popup and an hCaptcha iframe seconds later.  ``solve detect``
saw the widget, but ``probe.phase_transitions`` stayed at ``login_wall`` because
the phase was only computed on ``open``/``goto``.  These tests drive actions,
``probe op=phase``, ``wait for=phase/challenge`` and ``solve detect`` against a
page whose DOM changes over time.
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


MOD: Any = load_module("camoufox_session_phase_watch", SESSION)
PS = MOD.page_state

H_CAPTCHA_FRAME = "https://newassets.hcaptcha.com/captcha/v1/abc/hcaptcha.html"


class FakeMouse:
    def __init__(self) -> None:
        self.clicks: list[tuple[float, float]] = []

    def click(self, x: float, y: float) -> None:
        self.clicks.append((x, y))

    def move(self, x: float, y: float, steps: int = 1) -> None:
        self.clicks.append((x, y))

    def down(self) -> None:
        pass

    def up(self) -> None:
        pass


class FakeKeyboard:
    def __init__(self) -> None:
        self.typed: list[str] = []
        self.pressed: list[str] = []

    def type(self, text: str, delay: float | None = None) -> None:
        self.typed.append(text)

    def press(self, key: str) -> None:
        self.pressed.append(key)


class WatchPage:
    """A login page whose popup (and hCaptcha iframe) arrives at ``popup_at``."""

    def __init__(self, context: "WatchContext", *, popup_at: float | None = None) -> None:
        self.context = context
        self.url = "https://app.example/dashboard"
        self.popup_at = popup_at
        self.handlers: dict[str, list[Any]] = {}
        self.frames: list[Any] = []
        self._impl_obj = types.SimpleNamespace(_guid=f"watch-{id(self)}")
        self.main_frame = types.SimpleNamespace(
            _impl_obj=types.SimpleNamespace(_guid="main-frame")
        )
        self.mouse = FakeMouse()
        self.keyboard = FakeKeyboard()
        self.closed = False
        # False simulates a challenge frame the DOM visibility check misses
        # (still animating in); the marker probe still sees the iframe.
        self.widget_visible = True
        # True keeps the phase a login wall while the marker probe reports a
        # challenge: `wait for=challenge` must not match a marker alone.
        self.markers_only = False

    # -- Playwright surface ----------------------------------------------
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

    def title(self) -> str:
        return str(self._state()["title"])

    # -- DOM states ------------------------------------------------------
    def _login_state(self) -> dict[str, Any]:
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

    def _popup_state(self) -> dict[str, Any]:
        # A visible hCaptcha widget: the DOM probe sees it, the marker probe
        # sees the same iframe.  Text still contains the page behind the modal.
        return {
            "title": "Halt!",
            "text": "Halt! Bist du ein Mensch? Bitte bestätige, dass du ein Mensch bist. "
                    "Dashboard feed and community posts for the day. " * 3,
            "url": self.url,
            "resources": [H_CAPTCHA_FRAME, "https://hcaptcha.com/1/api.js"],
            "widget": self.widget_visible,
            "token": False,
            "managed": False,
            "login": False,
        }

    def _popup_shown(self) -> bool:
        return (
            self.popup_at is not None
            and MOD._PHASE_CLOCK.now() >= self.popup_at
        )

    def _state(self) -> dict[str, Any]:
        if self._popup_shown():
            self.frames = [types.SimpleNamespace(url=H_CAPTCHA_FRAME)]
            return self._popup_state()
        self.frames = []
        return self._login_state()

    # -- probes ----------------------------------------------------------
    def evaluate(self, script: str, arg: object = None) -> object:
        if script == MOD.PHASE_PROBE_JS:
            return self._state()
        if script == MOD.CHALLENGE_JS:
            if self.markers_only or self._popup_shown():
                return {
                    "markers": ["hcaptcha"],
                    "title": "Halt!",
                    "iframes": [f"{H_CAPTCHA_FRAME}?frame=challenge&sitekey=secret"],
                    "solved_token": False,
                    "text": "Halt! Bist du ein Mensch?",
                }
            return {
                "markers": [],
                "title": "Sign in",
                "iframes": [],
                "solved_token": False,
                "text": "Sign in",
            }
        if script == MOD.CLICK_TARGET_JS:
            return {
                "inside": True, "vw": 1280, "vh": 852, "found": True,
                "tag": "button", "role": "button", "id": "submit",
                "text": "Sign in", "actionable": True, "reason": "",
            }
        return None


class WatchContext:
    def __init__(self, page: WatchPage) -> None:
        self.pages = [page]
        self.handlers: dict[str, Any] = {}

    def on(self, *_args: Any) -> None:
        pass

    def new_page(self) -> WatchPage:
        page = WatchPage(self)
        self.pages.append(page)
        return page


def make_session(page: WatchPage) -> Any:
    session = MOD.Session()
    context = WatchContext(page)
    session.context = context
    session.contexts["default"] = MOD.ContextState("default", "default", context)
    session.current_context_id = "default"
    session.pages = {1: page}
    session.active_id = 1
    session.next_page_id = 2
    return session


class PhaseWatchTests(unittest.TestCase):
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

    def phase_names(self, session: Any) -> list[str]:
        return [str(row.get("phase")) for row in session.phase_transitions]

    # -- probe -----------------------------------------------------------
    def test_probe_updates_a_stale_login_wall_after_the_popup(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        first = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertTrue(first.get("ok"), first)
        self.assertEqual(first.get("phase"), "login_wall", first)
        self.assertEqual(first.get("detected"), [], first)

        page.popup_at = self.clock.now() + 2.0
        self.clock.advance(2.0)
        second = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertTrue(second.get("ok"), second)
        self.assertEqual(second.get("phase"), "interactive_challenge", second)
        self.assertTrue(second.get("human_required"), second)
        self.assertIn("hcaptcha", second.get("detected") or [], second)
        key = MOD._page_key(page)
        self.assertEqual(session.page_phases[key]["phase"],
                         "interactive_challenge")
        self.assertEqual(
            self.phase_names(session), ["login_wall", "interactive_challenge"]
        )
        self.assertFalse(session.host_cooldown, "a challenge must never burn")

    def test_probe_phase_returns_no_token_value_and_no_iframe_query(self) -> None:
        page = WatchPage(None, popup_at=0.0)
        session = make_session(page)
        reply = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertIsInstance(reply.get("token"), bool)
        self.assertFalse(reply.get("token"), reply)
        self.assertNotIn("secret", str(reply.get("iframes")), reply)
        self.assertEqual(reply.get("iframes"), ["https://newassets.hcaptcha.com"])

    # -- solve detect ----------------------------------------------------
    def test_solve_detect_reports_human_required_without_clicking(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        before = MOD.cmd_solve(session, {"cmd": "solve", "id": 1, "detect": True})
        self.assertEqual(before.get("phase"), "login_wall", before)
        self.assertFalse(before.get("human_required"), before)

        page.popup_at = self.clock.now() + 2.0
        self.clock.advance(2.0)
        reply = MOD.cmd_solve(session, {"cmd": "solve", "id": 1, "detect": True})
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertTrue(reply.get("human_required"), reply)
        self.assertIn("hcaptcha", reply.get("detected") or [], reply)
        self.assertFalse(reply.get("token"), reply)
        # Solve never clicks: a human must act.
        self.assertEqual(page.mouse.clicks, [])
        self.assertFalse(session.host_cooldown)
        self.assertEqual(
            self.phase_names(session), ["login_wall", "interactive_challenge"]
        )
        self.assertEqual(session.challenge.get("phase"), "interactive_challenge")

    def test_solve_detect_promotes_a_challenge_frame_the_probe_missed(self) -> None:
        page = WatchPage(None, popup_at=0.0)
        page.widget_visible = False  # visibility check missed, iframe is there
        session = make_session(page)
        reply = MOD.cmd_solve(session, {"cmd": "solve", "id": 1, "detect": True})
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertTrue(reply.get("human_required"), reply)
        self.assertIn("hcaptcha", reply.get("detected") or [], reply)
        self.assertEqual(page.mouse.clicks, [])

    # -- wait for=phase --------------------------------------------------
    def test_wait_for_phase_polls_until_the_popup_iframe_appears(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 2.0)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {
                "cmd": "wait",
                "id": 1,
                "for": "phase",
                "phase": "interactive_challenge",
                "timeout": 5000,
            },
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertIn("hcaptcha", reply.get("detected") or [], reply)
        self.assertGreaterEqual(self.clock.now() - 100.0, 2.0)
        self.assertEqual(
            self.phase_names(session), ["login_wall", "interactive_challenge"]
        )
        self.assertFalse(session.host_cooldown)

    def test_wait_for_challenge_is_an_alias_and_stops_on_the_marker(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 1.0)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "detected", "timeout": 4000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertIn(reply.get("phase"), ("managed_challenge", "interactive_challenge"))
        self.assertIn("hcaptcha", reply.get("detected") or [], reply)

    def test_wait_for_phase_deadline_returns_the_current_phase_without_burn(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {
                "cmd": "wait",
                "id": 1,
                "for": "phase",
                "phases": ["interactive_challenge", "ready"],
                "timeout": 1000,
            },
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertIn("timeout", str(reply.get("error")), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        self.assertEqual(reply.get("detected"), [], reply)
        self.assertFalse(session.host_cooldown)
        self.assertNotIn("blocked", self.phase_names(session))

    def test_wait_for_phase_requires_a_target(self) -> None:
        page = WatchPage(None)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "phase", "timeout": 1000},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertIn("phase", str(reply.get("error")).lower(), reply)

    def test_wait_for_phase_rejects_an_unknown_phase(self) -> None:
        page = WatchPage(None)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "phase", "phase": "banana"},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertIn("banana", str(reply.get("error")), reply)

    # -- actions ---------------------------------------------------------
    def test_click_with_observe_ms_catches_the_delayed_popup(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 2.0)
        session = make_session(page)
        reply = MOD.cmd_click(
            session,
            {"cmd": "click", "id": 1, "x": 10, "y": 20, "observe_ms": 3000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        # The watch runs until the interactive hypothesis is committed, not
        # just until the first sample that looks interactive.
        self.assertTrue(reply.get("committed"), reply)
        self.assertGreaterEqual(reply.get("quiet_ms"), 700, reply)
        self.assertEqual(reply.get("generation"), 1, reply)
        self.assertFalse(reply.get("deadline_exceeded"), reply)
        self.assertEqual(page.mouse.clicks, [(10.0, 20.0)])
        self.assertEqual(
            self.phase_names(session), ["login_wall", "interactive_challenge"]
        )
        self.assertFalse(session.host_cooldown)

    def test_click_with_a_short_window_replies_provisional(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 2.0)
        session = make_session(page)
        reply = MOD.cmd_click(
            session,
            {"cmd": "click", "id": 1, "x": 10, "y": 20, "observe_ms": 2200},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertLess(reply.get("quiet_ms"), 700, reply)
        self.assertEqual(reply.get("generation"), 1, reply)
        self.assertIn("deadline_exceeded", reply)

    def test_click_reply_always_carries_the_commitment_contract(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "x": 1, "y": 2})
        for field in ("committed", "quiet_ms", "generation", "deadline_exceeded"):
            self.assertIn(field, reply, reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)

    def test_key_observes_and_reports_a_committed_phase(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 1.0)
        session = make_session(page)
        reply = MOD.cmd_key(
            session,
            {"cmd": "key", "id": 1, "key": "Enter", "observe_ms": 2500},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertEqual(page.keyboard.pressed, ["Enter"])
        self.assertEqual(
            self.phase_names(session), ["login_wall", "interactive_challenge"]
        )

    def test_wait_for_challenge_does_not_match_a_marker_on_a_login_wall(self) -> None:
        page = WatchPage(None, popup_at=None)
        page.markers_only = True
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "detected", "timeout": 1200},
        )
        self.assertFalse(reply.get("ok"), reply)
        # A committed login wall is not overridden by a dormant marker: the
        # readiness wait ends as stage_incomplete, not as a challenge.
        self.assertEqual(reply.get("code"), "stage_incomplete", reply)
        self.assertEqual(reply.get("stage"), "none", reply)
        self.assertEqual(reply.get("blocker"), "not_detected", reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertIn("hcaptcha", reply.get("detected") or [], reply)
        self.assertFalse(session.host_cooldown)

    def test_open_timeout_is_provisional_and_keeps_the_tab(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        context = session.context
        context.pages.clear()

        def failing_goto(*_args: Any, **_kwargs: Any) -> None:
            raise TimeoutError("Timeout 30000ms exceeded")

        page.goto = failing_goto  # type: ignore[method-assign]

        def new_page() -> WatchPage:
            context.pages.append(page)
            return page

        context.new_page = new_page  # type: ignore[method-assign]
        reply = MOD.cmd_open(
            session,
            {"cmd": "open", "url": "https://app.example/slow", "timeout": 1000},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("error"), "navigation_timeout", reply)
        # A timeout is not a verdict: no invented nav_error, no commitment.
        self.assertEqual(reply.get("phase"), "navigating", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertTrue(reply.get("deadline_exceeded"), reply)
        self.assertEqual(reply.get("quiet_ms"), 0, reply)
        self.assertEqual(reply.get("generation"), 1, reply)
        self.assertEqual(reply.get("id"), 1, reply)
        self.assertFalse(page.closed)
        self.assertFalse(session.host_cooldown)

    def test_goto_timeout_is_provisional_and_keeps_the_tab(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        context = session.context

        def failing_goto(*_args: Any, **_kwargs: Any) -> None:
            raise TimeoutError("Timeout 30000ms exceeded")

        page.goto = failing_goto  # type: ignore[method-assign]
        reply = MOD.cmd_goto(
            session,
            {"cmd": "goto", "id": 1, "url": "https://app.example/slow", "timeout": 1000},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("error"), "navigation_timeout", reply)
        self.assertEqual(reply.get("phase"), "navigating", reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertTrue(reply.get("deadline_exceeded"), reply)
        self.assertEqual(reply.get("id"), 1, reply)
        self.assertGreaterEqual(reply.get("generation"), 2, reply)
        self.assertFalse(page.closed)
        self.assertFalse(session.host_cooldown)

    def test_click_without_an_observation_window_keeps_the_login_wall(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 2.0)
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "x": 10, "y": 20})
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        # The popup arrives after the click; the next observation catches it.
        self.clock.advance(2.0)
        later = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertEqual(later.get("phase"), "interactive_challenge", later)
        self.assertEqual(
            self.phase_names(session), ["login_wall", "interactive_challenge"]
        )

    def test_type_reply_contains_the_current_phase(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        reply = MOD.cmd_type(
            session, {"cmd": "type", "id": 1, "text": "user@example.test"}
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        self.assertEqual(page.keyboard.typed, ["user@example.test"])

    def test_wait_for_challenge_catches_a_popup_six_seconds_later(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 6.0)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "detected", "timeout": 8000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertGreaterEqual(reply.get("quiet_ms"), 700, reply)
        self.assertIn("hcaptcha", reply.get("detected") or [], reply)
        self.assertGreaterEqual(self.clock.now() - 100.0, 6.0)
        self.assertEqual(
            self.phase_names(session), ["login_wall", "interactive_challenge"]
        )
        self.assertFalse(session.host_cooldown)

    def test_wait_for_settled_returns_a_committed_phase(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "settled", "timeout": 5000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertGreaterEqual(reply.get("quiet_ms"), 700, reply)

    def test_probe_after_a_committed_wait_reports_commitment(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 1.0)
        session = make_session(page)
        MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "detected", "timeout": 4000},
        )
        reply = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertEqual(reply.get("phase"), "interactive_challenge", reply)
        self.assertTrue(reply.get("committed"), reply)
        self.assertGreaterEqual(reply.get("quiet_ms"), 700, reply)
        self.assertEqual(reply.get("generation"), 1, reply)
        self.assertFalse(session.host_cooldown)

    def test_a_new_tab_gets_its_own_generation_and_phase(self) -> None:
        opener = WatchPage(None, popup_at=0.0)
        session = make_session(opener)
        first = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertEqual(first.get("phase"), "interactive_challenge", first)

        popup = WatchPage(None, popup_at=None)
        popup.url = "https://app.example/popup"
        session.context.pages.append(popup)
        second = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 2})
        self.assertEqual(second.get("phase"), "login_wall", second)
        self.assertEqual(second.get("generation"), 1, second)
        # The opener keeps its own phase: a popup never inherits it.
        again = MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        self.assertEqual(again.get("phase"), "interactive_challenge", again)
        self.assertFalse(popup.closed)
        self.assertFalse(opener.closed)

    def test_probe_and_wait_never_close_or_burn(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 1.0)
        session = make_session(page)
        MOD.cmd_wait(session, {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "detected", "timeout": 4000})
        MOD._probe_phase(session, {"cmd": "probe", "op": "phase", "id": 1})
        MOD.cmd_solve(session, {"cmd": "solve", "id": 1, "detect": True})
        self.assertFalse(page.closed)
        self.assertFalse(session.host_cooldown)
        self.assertEqual(page.mouse.clicks, [])

    def test_wait_deadline_keeps_the_page_open_and_provisional(self) -> None:
        page = WatchPage(None, popup_at=None)
        session = make_session(page)
        reply = MOD.cmd_wait(
            session,
            {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "detected", "timeout": 1000},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertFalse(reply.get("committed"), reply)
        self.assertEqual(reply.get("phase"), "login_wall", reply)
        self.assertFalse(page.closed)
        self.assertFalse(session.host_cooldown)

    def test_observe_ms_is_rejected_before_the_action(self) -> None:
        page = WatchPage(None, popup_at=self.clock.now() + 1.0)
        session = make_session(page)
        reply = MOD.cmd_click(
            session,
            {"cmd": "click", "id": 1, "x": 1, "y": 2, "observe_ms": 60_000},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertIn("observe_ms", str(reply.get("error")), reply)
        self.assertEqual(page.mouse.clicks, [])
        self.assertEqual(session.page_phases, {})


if __name__ == "__main__":
    unittest.main()
