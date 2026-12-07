"""Phase-2 context challenge leases (popup/tab, gate, resume).

No browser, no network and no wall-clock sleep.  The testbed is a synthetic
multi-origin flow: an opener on ``app.example`` (login wall), a submit action
and a popup on ``app.example`` whose challenge frame is served by
``hcaptcha.com``.  A :class:`FakeClock` advances only through the injected
sleeper, so timeouts and lease expiry are deterministic.

The daemon dispatch tests use a minimal session and patch the two browser
observation helpers; the state machine itself is fully covered by the module
tests above them.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CONNECT = ROOT / "opt" / "connect"
LEASE_PATH = CONNECT / "challenge_lease.py"
CM_PATH = CONNECT / "challenge_mirror.py"
SESSION_PATH = CONNECT / "camoufox-session.py"

if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))


def load_path(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CL: Any = load_path("challenge_lease", LEASE_PATH)
CM: Any = load_path("challenge_mirror", CM_PATH)
SESSION: Any = load_path("camoufox_session_lease", SESSION_PATH)

CHALLENGE_URL = "https://newassets.hcaptcha.com/captcha/v1/abc/hcaptcha.html"
CHALLENGE_FRAME = {
    "frame_id": "frame-1",
    "url": CHALLENGE_URL,
    "visible": True,
    "in_viewport": True,
}
LEASE_TOKEN = "lease-token-0001"
POPUP_URL = "https://app.example/verify"


class FakeClock:
    """Deterministic clock; only the injected sleeper moves it."""

    def __init__(self, start: float = 1000.0) -> None:
        self.value = float(start)
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        delay = max(0.0, float(seconds))
        self.sleeps.append(delay)
        self.value += delay

    def advance(self, seconds: float) -> None:
        self.value += max(0.0, float(seconds))


class FakeFrame:
    """Only the token probe and the page mirror touch a frame."""

    def __init__(self, url: str, *, token: str | None = None) -> None:
        self.url = url
        self.token = token
        self.calls: list[str] = []

    def evaluate(self, script: str, _arg: object = None) -> bool:
        if script == CM.TOKEN_PRESENT_JS:
            self.calls.append("token")
            return bool(self.token)
        raise AssertionError("unexpected frame evaluation")


class FakePage:
    counter = 100

    def __init__(
        self,
        url: str,
        *,
        opener: "FakePage | None" = None,
        frames: list[FakeFrame] | None = None,
    ) -> None:
        FakePage.counter += 1
        self.url = url
        self._opener = opener
        self.frames = frames or []
        self.main_frame = self.frames[0] if self.frames else None
        self._closed = False
        self.close_calls = 0
        self.evaluate_calls: list[object] = []
        self._impl_obj = SimpleNamespace(_guid=f"fake-page-{FakePage.counter}")

    def opener(self) -> "FakePage | None":
        return self._opener

    def is_closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self.close_calls += 1
        self._closed = True

    def on(self, _event: str, _handler: object) -> None:
        # Playwright registers one popup listener here; the tests enqueue
        # events explicitly, so the handler is not invoked.
        return

    def evaluate(self, script: str, arg: object = None) -> object:
        self.evaluate_calls.append(script)
        if script == "view":
            return {"w": 1280, "h": 800}
        return {}


def ticket_open(
    watcher: Any,
    *,
    opener_id: int = 1,
    page_id: int = 2,
    phase: str = "interactive_challenge",
    frames: list[dict[str, Any]] | None = None,
    opener_phase: str = "login_wall",
) -> Any:
    """Open a committed challenge ticket on an already-bound popup page."""
    watcher.observe_page(
        opener_id, phase=opener_phase, committed=True
    )
    watcher.note_action(opener_id, "click")
    ticket = watcher.page_opened(page_id)
    watcher.observe_page(
        page_id,
        phase=phase,
        committed=True,
        frames=frames if frames is not None else [CHALLENGE_FRAME],
    )
    return watcher.get(ticket.id)


class SyntheticFlow:
    """Multi-origin opener -> submit -> popup challenge -> solve -> resume."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.watcher = CL.ContextChallengeWatcher(
            "agent-1", now=clock.now, token_factory=lambda: LEASE_TOKEN
        )
        self.opener = FakePage("https://app.example/login")
        self.popup = FakePage(POPUP_URL, opener=self.opener)
        self.watcher.bind_page(1, self.opener)
        self.watcher.observe_page(1, phase="login_wall", committed=True)

    def submit(self) -> Any:
        self.watcher.note_action(1, "click")
        self.watcher.bind_page(2, self.popup)
        return self.watcher.page_opened(2)

    def challenge_ready(self) -> Any:
        return self.watcher.observe_page(
            2, phase="interactive_challenge", committed=True,
            frames=[CHALLENGE_FRAME],
        )

    def lease(self) -> dict[str, Any]:
        return self.watcher.attach(
            self.watcher.tickets()[0].id,
            mirror_url="http://127.0.0.1:8787/mirror-token/",
            mirror_token="mirror-secret",
            viewport={"w": 1280, "h": 800},
        )

    def solve(self, *, token: bool = True, close: bool = True) -> dict[str, Any]:
        ticket = self.watcher.tickets()[0]
        if close:
            self.popup.close()
            self.watcher.page_closed(2)
        self.watcher.observe_page(1, phase="ready", committed=True)
        return self.watcher.solve(
            ticket.id,
            lease_token=LEASE_TOKEN,
            target_phase="ready" if not close else None,
            target_committed=True,
            token_present=token,
            popup_closed=close,
            opener_phase="ready",
            opener_committed=True,
        )


class LineageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.flow = SyntheticFlow(self.clock)

    def test_opener_action_gives_exact_lineage_and_wait_matches(self) -> None:
        ticket = self.flow.submit()
        self.assertEqual(ticket.confidence, "exact")
        self.assertEqual(ticket.opener_page_id, 1)
        self.assertEqual(ticket.state, "detected")
        # The opener is a login wall; the new tab starts with no phase of its own.
        self.assertEqual(ticket.phase, "unknown")
        self.assertFalse(ticket.committed)
        reply = CL.wait_session(
            self.flow.watcher,
            for_="challenge",
            opener_id=1,
            timeout_ms=500,
            sleep=self.clock.sleep,
            observe=self.flow.challenge_ready,
        )
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["challenge_pending"])
        self.assertFalse(reply["deadline_exceeded"])
        self.assertEqual(reply["challenge_id"], ticket.id)
        self.assertEqual(reply["challenge_ids"], [ticket.id])
        self.assertEqual(reply["opener_id"], 1)
        self.assertEqual(reply["page_id"], 2)
        self.assertEqual(reply["confidence"], "exact")
        self.assertEqual(reply["state"], "open")
        self.assertFalse(reply["resumed"])

    def test_ticket_never_inherits_the_opener_phase(self) -> None:
        self.flow.watcher.observe_page(
            1, phase="interactive_challenge", committed=True
        )
        self.flow.watcher.note_action(1, "click")
        self.flow.watcher.bind_page(2, self.flow.popup)
        ticket = self.flow.watcher.page_opened(2)
        self.assertEqual(ticket.phase, "unknown")
        self.assertFalse(ticket.committed)
        self.assertIsNone(ticket.frame)
        self.assertEqual(ticket.state, "detected")
        # No challenge evidence on the popup itself: the gate stays open.
        self.assertIsNone(self.flow.watcher.gate("click", 2))

    def test_explicit_opener_without_action_is_epoch_window(self) -> None:
        self.flow.watcher.bind_page(3, FakePage(POPUP_URL, opener=self.flow.opener))
        ticket = self.flow.watcher.page_opened(3, opener_page_id=1)
        self.assertEqual(ticket.confidence, "epoch_window")
        self.assertEqual(ticket.opener_page_id, 1)
        self.assertEqual(ticket.tab_epoch, 0)

    def test_ticket_tab_epoch_is_the_target_epoch_not_the_old_action_epoch(self) -> None:
        self.flow.watcher.note_action(1, "click")
        self.flow.watcher.note_navigation(1)
        self.flow.watcher.note_navigation(2)
        self.flow.watcher.bind_page(2, self.flow.popup)
        ticket = self.flow.watcher.page_opened(2)
        self.assertEqual(ticket.confidence, "epoch_window")
        self.assertEqual(ticket.tab_epoch, 1)
        self.assertEqual(self.flow.watcher.page_epoch(2), 1)

    def test_popup_without_opener_or_action_is_unlinked(self) -> None:
        stranger = FakePage("https://unrelated.example/oauth")
        self.flow.watcher.bind_page(9, stranger)
        ticket = self.flow.watcher.page_opened(9)
        self.assertEqual(ticket.confidence, "unlinked")
        self.assertIsNone(ticket.opener_page_id)
        self.flow.watcher.observe_page(
            9, phase="interactive_challenge", committed=True,
            frames=[CHALLENGE_FRAME],
        )
        self.assertEqual(self.flow.watcher.get(ticket.id).state, "open")
        self.assertEqual(
            self.flow.watcher.gate("click", 9)["error"], "challenge_active"
        )
        reply = self.flow.watcher.attach(ticket.id)
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "challenge_unlinked")
        self.assertIsNone(self.flow.watcher.get(ticket.id).lease_token)


class LeaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.flow = SyntheticFlow(self.clock)
        self.flow.submit()
        self.flow.challenge_ready()
        self.ticket = self.flow.watcher.tickets()[0]

    def test_attach_leases_one_ticket_with_token_and_viewport(self) -> None:
        reply = self.flow.lease()
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["challenge_id"], self.ticket.id)
        self.assertEqual(reply["lease_grant"], LEASE_TOKEN)
        self.assertEqual(reply["page_id"], 2)
        self.assertEqual(reply["opener_id"], 1)
        self.assertEqual(reply["state"], "leased")
        self.assertEqual(reply["viewport"], {"w": 1280, "h": 800})
        self.assertEqual(reply["mirror_origin"], "http://127.0.0.1:8787")
        self.assertEqual(reply["frame"]["frame_id"], "frame-1")
        self.assertNotIn("mirror-token/", json.dumps(reply))
        public = self.flow.watcher.public_tickets()[0]
        self.assertNotIn("lease_token", public["lease"])
        self.assertTrue(public["lease"]["token_present"])

    def test_one_lease_at_a_time(self) -> None:
        self.flow.lease()
        second = FakePage("https://app.example/verify2", opener=self.flow.opener)
        self.flow.watcher.bind_page(3, second)
        self.flow.watcher.page_opened(3)
        self.flow.watcher.observe_page(
            3, phase="interactive_challenge", committed=True,
            frames=[CHALLENGE_FRAME],
        )
        reply = self.flow.watcher.attach(self.flow.watcher.tickets()[1].id)
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "challenge_already_leased")
        self.assertEqual(reply["challenge_id"], self.ticket.id)

    def test_multiple_tickets_are_fifo_and_default_attach_takes_the_oldest(self) -> None:
        self.clock.advance(1.0)
        self.flow.watcher.note_action(1, "click")
        second = FakePage("https://app.example/verify2", opener=self.flow.opener)
        self.flow.watcher.bind_page(3, second)
        self.flow.watcher.page_opened(3)
        self.flow.watcher.observe_page(
            3, phase="interactive_challenge", committed=True,
            frames=[CHALLENGE_FRAME],
        )
        first, other = self.flow.watcher.tickets()
        self.assertLess(first.created_at, other.created_at)
        reply = self.flow.watcher.attach()
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["challenge_id"], first.id)
        self.assertEqual(
            [ticket.state for ticket in self.flow.watcher.tickets()],
            ["leased", "open"],
        )

    def test_attach_is_idempotent_only_with_the_same_token(self) -> None:
        first = self.flow.lease()
        again = self.flow.watcher.attach(self.ticket.id, lease_token=LEASE_TOKEN)
        self.assertTrue(again["ok"], again)
        self.assertTrue(again["idempotent"])
        wrong = self.flow.watcher.attach(self.ticket.id, lease_token="wrong-token-1")
        self.assertFalse(wrong["ok"])
        self.assertEqual(wrong["error"], "challenge_already_leased")
        self.assertEqual(first["lease_grant"], LEASE_TOKEN)

    def test_attach_validates_mirror_url_viewport_and_token(self) -> None:
        non_loopback = self.flow.watcher.attach(
            self.ticket.id, mirror_url="https://mirror.example/token/"
        )
        self.assertFalse(non_loopback["ok"])
        self.assertEqual(non_loopback["error"], "mirror_url_not_loopback")
        bad_viewport = self.flow.watcher.attach(
            self.ticket.id, viewport={"w": 0, "h": 600}
        )
        self.assertFalse(bad_viewport["ok"])
        self.assertEqual(bad_viewport["error"], "bad_viewport")
        bad_token = self.flow.watcher.attach(self.ticket.id, lease_token="short")
        self.assertFalse(bad_token["ok"])
        self.assertEqual(bad_token["error"], "bad_lease_token")
        self.assertEqual(self.ticket.state, "open")

    def test_fifo_eviction_abandons_and_releases_the_gate(self) -> None:
        clock = FakeClock()
        watcher = CL.ContextChallengeWatcher(
            "agent-1", now=clock.now, max_tickets=1,
            token_factory=lambda: LEASE_TOKEN,
        )
        first_page = FakePage(POPUP_URL, opener=None)
        watcher.bind_page(2, first_page)
        first = watcher.page_opened(2)
        watcher.observe_page(
            2, phase="interactive_challenge", committed=True,
            frames=[CHALLENGE_FRAME],
        )
        self.assertEqual(watcher.gate("click", 2)["error"], "challenge_active")
        second_page = FakePage("https://app.example/verify2", opener=None)
        watcher.bind_page(3, second_page)
        watcher.page_opened(3)
        self.assertEqual(first.state, "abandoned")
        self.assertEqual(first.reason, "evicted")
        self.assertIsNone(watcher.gate("click", 2))
        self.assertFalse(first_page.is_closed())
        self.assertEqual(first_page.close_calls, 0)


class GateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.flow = SyntheticFlow(self.clock)
        self.flow.submit()
        self.flow.challenge_ready()

    def test_gate_blocks_agent_commands_on_opener_and_target(self) -> None:
        for command in (
            "click", "type", "key", "goto", "eval", "act",
            "frame-click", "center", "drag", "solve-turnstile", "close",
        ):
            for page_id in (1, 2):
                denied = self.flow.watcher.gate(command, page_id)
                self.assertIsNotNone(denied, (command, page_id))
                self.assertEqual(denied["error"], "challenge_active")
                self.assertEqual(denied["challenge_id"],
                                 self.flow.watcher.tickets()[0].id)
                self.assertTrue(denied["human_required"])
        for allowed in (
            "probe", "wait-session", "list-challenges", "snapshot",
            "challenge-surface", "screenshot",
        ):
            self.assertIsNone(self.flow.watcher.gate(allowed, 1), allowed)
        self.assertIsNone(self.flow.watcher.gate("click", 99))

    def test_input_requires_valid_lease_and_the_leased_page(self) -> None:
        required = self.flow.watcher.check_input(2, None)
        self.assertEqual(required["error"], "challenge_lease_required")
        invalid = self.flow.watcher.check_input(2, "not-the-token")
        self.assertEqual(invalid["error"], "challenge_lease_required")
        self.assertEqual(invalid["challenge_id"],
                         self.flow.watcher.tickets()[0].id)
        self.flow.lease()
        wrong_page = self.flow.watcher.check_input(1, LEASE_TOKEN)
        self.assertEqual(wrong_page["error"], "challenge_page_mismatch")
        self.assertEqual(wrong_page["expected_page_id"], 2)
        wrong_id = self.flow.watcher.check_input(
            2, LEASE_TOKEN, "ch-other"
        )
        self.assertEqual(wrong_id["error"], "challenge_id_mismatch")
        self.assertIsNone(self.flow.watcher.check_input(2, LEASE_TOKEN))

    def test_gate_stays_closed_until_every_solve_condition_holds(self) -> None:
        cases = [
            {"token": True, "close": False, "opener": True,
             "opener_committed": True, "missing": "popup_open"},
            {"token": False, "close": True, "opener": True,
             "opener_committed": True, "missing": "challenge_token_missing"},
            {"token": True, "close": True, "opener": True,
             "opener_committed": False, "missing": "opener_not_resumed"},
            {"token": True, "close": True, "opener": False,
             "opener_committed": True, "missing": "opener_not_resumed"},
        ]
        for index, case in enumerate(cases):
            flow = SyntheticFlow(FakeClock())
            flow.submit()
            flow.challenge_ready()
            flow.lease()
            ticket = flow.watcher.tickets()[0]
            flow.watcher.observe_page(1, phase="ready", committed=True)
            reply = flow.watcher.solve(
                ticket.id,
                lease_token=LEASE_TOKEN,
                target_phase="ready",
                target_committed=True,
                token_present=case["token"],
                popup_closed=case["close"],
                opener_phase="ready" if case["opener"] else "login_wall",
                opener_committed=case["opener_committed"],
            )
            self.assertFalse(reply["ok"], (index, reply))
            self.assertEqual(reply["error"], "challenge_not_resolved")
            self.assertEqual(reply["state"], "verifying")
            self.assertFalse(reply["resumed"])
            self.assertIn(case["missing"], reply["missing"])
            self.assertIsNotNone(flow.watcher.gate("click", 1))

    def test_solved_opens_the_gate_and_marks_resumed(self) -> None:
        self.flow.lease()
        reply = self.flow.solve()
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["state"], "resolved")
        self.assertTrue(reply["resumed"])
        self.assertTrue(reply["gate_open"])
        self.assertFalse(reply["save_context_state_required"])
        self.assertEqual(reply["resume_mode"], "same_context")
        self.assertEqual(reply["opener_id"], 1)
        self.assertEqual(reply["opener_phase"], "ready")
        self.assertTrue(reply["token_present"])
        self.assertTrue(reply["popup_closed"])
        self.assertIsNone(self.flow.watcher.gate("click", 1))
        self.assertIsNone(self.flow.watcher.gate("click", 2))
        self.assertEqual(self.flow.popup.close_calls, 1)  # closed by the flow

    def test_a_disappearing_token_never_resolves_an_old_challenge(self) -> None:
        self.flow.lease()
        ticket = self.flow.watcher.tickets()[0]
        first = self.flow.watcher.solve(
            ticket.id,
            lease_token=LEASE_TOKEN,
            target_phase="interactive_challenge",
            target_committed=True,
            token_present=True,
            popup_closed=False,
            opener_phase="login_wall",
            opener_committed=True,
        )
        self.assertFalse(first["ok"])
        self.assertTrue(ticket.token_present)
        second = self.flow.watcher.solve(
            ticket.id,
            lease_token=LEASE_TOKEN,
            target_phase="ready",
            target_committed=True,
            token_present=False,  # the token disappeared
            popup_closed=True,
            opener_phase="ready",
            opener_committed=True,
        )
        self.assertFalse(second["ok"], second)
        self.assertIn("challenge_token_missing", second["missing"])
        self.assertFalse(ticket.token_present)
        self.assertEqual(ticket.state, "verifying")
        self.assertIsNotNone(self.flow.watcher.gate("click", 1))

    def test_wait_ready_returns_resumed(self) -> None:
        self.flow.lease()
        self.flow.solve()
        reply = CL.wait_session(
            self.flow.watcher,
            for_="ready",
            opener_id=1,
            timeout_ms=200,
            sleep=self.clock.sleep,
            observe=lambda: self.flow.watcher.observe_page(
                1, phase="ready", committed=True
            ),
        )
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["ready"])
        self.assertTrue(reply["resumed"])
        resolved = self.flow.watcher.tickets(include_final=True)[0]
        self.assertEqual(reply["challenge_id"], resolved.id)
        self.assertFalse(reply["challenge_pending"])


class ResumePhaseTests(unittest.TestCase):
    """Only a committed ``ready`` opener is a resume (login_wall opt-in)."""

    def _closed_flow(self) -> tuple[SyntheticFlow, Any]:
        flow = SyntheticFlow(FakeClock())
        flow.submit()
        flow.challenge_ready()
        flow.lease()
        flow.popup.close()
        flow.watcher.page_closed(2)
        return flow, flow.watcher.tickets()[0]

    def _solve(
        self,
        flow: SyntheticFlow,
        ticket: Any,
        *,
        phase: str,
        committed: bool = True,
        allow_login_wall: bool = False,
    ) -> dict[str, Any]:
        return flow.watcher.solve(
            ticket.id,
            lease_token=LEASE_TOKEN,
            token_present=True,
            popup_closed=True,
            opener_phase=phase,
            opener_committed=committed,
            allow_login_wall=allow_login_wall,
        )

    def test_every_non_ready_opener_phase_is_not_a_resume(self) -> None:
        for phase in (
            "login_wall",
            "unknown",
            "blocked",
            "nav_error",
            "interactive_challenge",
            "managed_challenge",
            "navigating",
            "rate_limited",
        ):
            with self.subTest(phase=phase):
                flow, ticket = self._closed_flow()
                reply = self._solve(flow, ticket, phase=phase)
                self.assertFalse(reply["ok"], reply)
                self.assertFalse(reply["resolved"], reply)
                self.assertFalse(reply["resumed"], reply)
                self.assertEqual(reply["error"], "challenge_not_resolved")
                self.assertEqual(reply["reason"], "opener_not_resumed")
                self.assertEqual(reply["state"], "verifying")
                self.assertIn("opener_not_resumed", reply["missing"])
                self.assertEqual(
                    reply["retry_after_ms"], CL.DEFAULT_RESUME_RETRY_MS
                )
                self.assertEqual(reply["opener_phase"], phase)
                self.assertTrue(reply["opener_committed"])
                self.assertFalse(ticket.final)
                blocked = flow.watcher.gate("click", 1)
                self.assertIsNotNone(blocked)
                self.assertEqual(blocked["error"], "challenge_active")

    def test_ready_resolves(self) -> None:
        flow, ticket = self._closed_flow()
        reply = self._solve(flow, ticket, phase="ready")
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["resolved"])
        self.assertTrue(reply["resumed"])
        self.assertEqual(reply["opener_phase"], "ready")

    def test_login_wall_can_be_allowed_explicitly(self) -> None:
        flow, ticket = self._closed_flow()
        reply = self._solve(
            flow, ticket, phase="login_wall", allow_login_wall=True
        )
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["resolved"])
        self.assertEqual(reply["opener_phase"], "login_wall")

    def test_allow_login_wall_does_not_override_commitment_or_other_phases(
        self,
    ) -> None:
        flow, ticket = self._closed_flow()
        uncommitted = self._solve(
            flow,
            ticket,
            phase="login_wall",
            committed=False,
            allow_login_wall=True,
        )
        self.assertFalse(uncommitted["ok"], uncommitted)
        self.assertEqual(uncommitted["reason"], "opener_not_resumed")

        flow, ticket = self._closed_flow()
        blocked = self._solve(
            flow, ticket, phase="blocked", allow_login_wall=True
        )
        self.assertFalse(blocked["ok"], blocked)
        self.assertEqual(blocked["reason"], "opener_not_resumed")


class SurfaceLeaseTests(unittest.TestCase):
    """Same-tab phase-1 iframes have a local surface lease, not a popup ticket."""

    def setUp(self) -> None:
        self.clock = FakeClock()
        self.watcher = CL.ContextChallengeWatcher(
            "agent-1", now=self.clock.now, token_factory=lambda: LEASE_TOKEN
        )
        self.watcher.bind_page(7, FakePage("https://app.example/login"))

    def test_surface_lease_is_idempotent_and_token_bound(self) -> None:
        surface_id = "0123456789abcdef"
        first = self.watcher.issue_surface_lease(7, surface_id, frame_id="frame-1")
        second = self.watcher.issue_surface_lease(7, surface_id, frame_id="frame-1")
        self.assertEqual(first, LEASE_TOKEN)
        self.assertEqual(second, LEASE_TOKEN)
        self.assertIsNone(
            self.watcher.check_input(7, first, surface_id=surface_id)
        )
        self.assertEqual(
            self.watcher.check_input(7, first)["error"],
            "challenge_surface_required",
        )
        mismatch = self.watcher.check_input(7, first, surface_id="0" * 16)
        self.assertEqual(mismatch["error"], "challenge_surface_mismatch")
        foreign = self.watcher.check_input(8, first, surface_id=surface_id)
        self.assertEqual(foreign["error"], "challenge_page_mismatch")
        self.assertEqual(len(self.watcher.surface_leases()), 1)
        public = self.watcher.surface_leases()[0]
        self.assertNotIn("lease_token", public)
        self.assertEqual(public["scope"], "surface")

    def test_surface_lease_expires_without_closing_anything(self) -> None:
        token = self.watcher.issue_surface_lease(7, "surface-a", ttl_s=10)
        self.assertIsNone(
            self.watcher.check_input(7, token, surface_id="surface-a")
        )
        self.clock.advance(11)
        reply = self.watcher.check_input(7, token, surface_id="surface-a")
        self.assertEqual(reply["error"], "challenge_lease_invalid")
        self.assertEqual(self.watcher.surface_leases(), [])

    def test_surface_lease_is_refused_while_a_ticket_gates_the_page(self) -> None:
        self.watcher.note_action(7, "click")
        ticket = self.watcher.page_opened(7)
        self.watcher.observe_page(
            7, phase="interactive_challenge", committed=True,
            frames=[CHALLENGE_FRAME],
        )
        self.assertEqual(ticket.state, "open")
        self.assertIsNone(
            self.watcher.issue_surface_lease(7, "surface-a")
        )
        self.assertEqual(self.watcher.active_ticket_for_page(7).id, ticket.id)
        self.assertEqual(
            self.watcher.check_input(7, LEASE_TOKEN, surface_id="surface-a")[
                "error"
            ],
            "challenge_lease_required",
        )

    def test_an_old_surface_token_cannot_bypass_the_ticket_lease(self) -> None:
        surface_token = self.watcher.issue_surface_lease(7, "surface-old")
        self.assertEqual(surface_token, LEASE_TOKEN)
        # The page now gets a popup ticket; the old surface token stays in the
        # registry but must no longer authorize input.
        self.watcher.note_action(7, "click")
        ticket = self.watcher.page_opened(7)
        self.watcher.observe_page(
            7, phase="interactive_challenge", committed=True,
            frames=[CHALLENGE_FRAME],
        )
        denied = self.watcher.check_input(
            7, surface_token, surface_id="surface-old"
        )
        self.assertEqual(denied["error"], "challenge_lease_required")
        self.assertEqual(
            self.watcher.issue_surface_lease(7, "surface-new"), None
        )
        self.assertEqual(ticket.page_id, 7)


class TimeoutAndCancelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.flow = SyntheticFlow(self.clock)
        self.flow.submit()
        self.flow.challenge_ready()

    def test_timeout_expires_without_close_or_burn(self) -> None:
        self.flow.lease()
        ticket = self.flow.watcher.tickets()[0]
        self.clock.advance(ticket.expires_at - self.clock.now() + 1)
        expired = self.flow.watcher.expire_due()
        self.assertEqual(expired, [ticket.id])
        self.assertEqual(ticket.state, "expired")
        self.assertIsNone(self.flow.watcher.gate("click", 1))
        self.assertFalse(self.flow.popup.is_closed())
        self.assertEqual(self.flow.popup.close_calls, 0)
        denied = self.flow.watcher.check_input(2, LEASE_TOKEN)
        self.assertEqual(denied["error"], "challenge_lease_invalid")

    def test_cancel_and_dismiss_release_but_never_close(self) -> None:
        self.flow.lease()
        ticket = self.flow.watcher.tickets()[0]
        reply = self.flow.watcher.cancel(
            ticket.id, reason="agent gave up", lease_token=LEASE_TOKEN
        )
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["state"], "abandoned")
        self.assertFalse(reply["closed"])
        self.assertFalse(reply["burned"])
        self.assertIsNone(self.flow.watcher.gate("click", 1))
        self.assertFalse(self.flow.popup.is_closed())
        self.assertEqual(self.flow.popup.close_calls, 0)

    def test_cancel_of_a_live_lease_requires_the_owner_token(self) -> None:
        self.flow.lease()
        ticket = self.flow.watcher.tickets()[0]
        missing = self.flow.watcher.cancel(ticket.id)
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["error"], "challenge_lease_required")
        self.assertEqual(ticket.state, "leased")
        wrong = self.flow.watcher.cancel(ticket.id, lease_token="wrong-token-1")
        self.assertFalse(wrong["ok"])
        self.assertEqual(wrong["error"], "challenge_lease_invalid")
        self.assertEqual(ticket.state, "leased")
        dismiss = self.flow.watcher.dismiss(ticket.id, lease_token=LEASE_TOKEN)
        self.assertTrue(dismiss["ok"], dismiss)
        self.assertEqual(ticket.state, "abandoned")

    def test_dismiss_is_the_same_no_close_path(self) -> None:
        ticket = self.flow.watcher.tickets()[0]
        reply = self.flow.watcher.dismiss(ticket.id)
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["state"], "abandoned")
        self.assertFalse(reply["closed"])
        self.assertEqual(self.flow.popup.close_calls, 0)

    def test_deadline_is_a_normal_answer_not_blocked(self) -> None:
        clock = FakeClock()
        flow = SyntheticFlow(clock)
        flow.submit()  # popup detected, but no committed challenge frame
        reply = CL.wait_session(
            flow.watcher,
            for_="challenge",
            opener_id=1,
            timeout_ms=100,
            sleep=clock.sleep,
            observe=lambda: None,
        )
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["deadline_exceeded"])
        self.assertFalse(reply["ready"])
        self.assertFalse(reply["challenge_pending"])
        self.assertNotEqual(reply.get("phase"), "blocked")
        self.assertGreaterEqual(reply["elapsed_ms"], 100)


class StaleEventTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.flow = SyntheticFlow(self.clock)
        self.flow.submit()
        self.flow.challenge_ready()
        self.ticket = self.flow.watcher.tickets()[0]

    def test_old_generation_is_dropped(self) -> None:
        self.flow.watcher.note_navigation(2)
        reply = self.flow.watcher.observe_page(
            2, phase="ready", committed=True, generation=1
        )
        self.assertTrue(reply["stale"])
        self.assertEqual(reply["reason"], "generation")
        self.assertEqual(self.flow.watcher.get(self.ticket.id).phase,
                         "interactive_challenge")

    def test_old_tab_epoch_is_dropped(self) -> None:
        self.flow.watcher.note_navigation(2)
        reply = self.flow.watcher.observe_page(
            2, phase="ready", committed=True, tab_epoch=0
        )
        self.assertTrue(reply["stale"])
        self.assertEqual(reply["reason"], "tab_epoch")
        self.assertEqual(self.flow.watcher.get(self.ticket.id).state, "open")

    def test_stale_popup_event_does_not_create_another_ticket(self) -> None:
        count = len(self.flow.watcher.tickets())
        self.flow.watcher.page_opened(2)
        self.assertEqual(len(self.flow.watcher.tickets()), count)


class TokenProbeTests(unittest.TestCase):
    def test_token_probe_returns_only_a_boolean(self) -> None:
        page = FakePage(
            "https://app.example/popup",
            frames=[
                FakeFrame("about:blank"),
                FakeFrame(CHALLENGE_URL, token="solved-token-value"),
            ],
        )
        self.assertIs(CM.token_present(page), True)
        self.assertIsInstance(CM.token_present(page), bool)
        empty = FakePage("https://app.example/empty", frames=[FakeFrame("x")])
        self.assertIs(CM.token_present(empty), False)
        self.assertNotIn("return el.value", CM.TOKEN_PRESENT_JS)
        self.assertNotIn("solved-token-value", CM.TOKEN_PRESENT_JS)

    def test_token_probe_ignores_a_broken_frame(self) -> None:
        class Broken(FakePage):
            def __init__(self) -> None:
                super().__init__("https://app.example/broken")

        class BrokenFrame(FakeFrame):
            def evaluate(self, script: str, _arg: object = None) -> bool:
                raise RuntimeError("frame detached")

        page = Broken()
        page.frames = [
            BrokenFrame(CHALLENGE_URL),
            FakeFrame(CHALLENGE_URL, token="t"),
        ]
        self.assertIs(CM.token_present(page), True)


class DaemonWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.flow = SyntheticFlow(self.clock)
        self.flow.submit()
        self.flow.challenge_ready()
        self.flow.lease()
        self.session = SimpleNamespace(
            pending_dialog=None,
            capabilities=None,
            profile_name="test",
            contexts={"default": SimpleNamespace(
                id="default",
                challenge_watcher=self.flow.watcher,
            )},
            current_context_id="default",
            pages={1: self.flow.opener, 2: self.flow.popup},
            active_id=2,
            challenge_events=deque(),
            challenge_listeners=set(),
        )

    def dispatch(self, message: dict[str, Any]) -> dict[str, Any]:
        with mock.patch.object(SESSION, "touch_activity", lambda: None), \
                mock.patch.object(
                    SESSION, "_bind_challenge_pages",
                    lambda session, watcher: None,
                ), \
                mock.patch.object(
                    SESSION, "_sync_pages", lambda session: []
                ), \
                mock.patch.object(
                    SESSION, "_refresh_challenge_observations",
                    lambda *args, **kwargs: None,
                ):
            return SESSION._dispatch(
                self.session, json.dumps(message).encode()
            )

    def test_attach_and_solved_are_dispatched(self) -> None:
        self.flow = SyntheticFlow(self.clock)
        self.flow.submit()
        self.flow.challenge_ready()
        self.session.contexts["default"].challenge_watcher = self.flow.watcher
        self.session.pages = {1: self.flow.opener, 2: self.flow.popup}
        surface = {
            "surface_id": "0123456789abcdef",
            "frame_id": "frame-1",
        }

        def observe(session: Any, page: Any, *, reason: str, **_: Any) -> dict:
            phase = "ready" if self.flow.popup.is_closed() else "interactive_challenge"
            return {"phase": phase, "committed": True, "generation": 1}

        with mock.patch.object(
            CM, "resolve_frame", lambda page, frame_id=None: ("frame", 1)
        ), mock.patch.object(
            CM, "capture_surface",
            lambda page, frame, frame_id=None, frame_index=None: dict(surface),
        ), mock.patch.object(SESSION, "_observe_page", observe), \
                mock.patch.object(
                    SESSION, "_attach_readiness", lambda *a, **k: (None, None)
                ), \
                mock.patch.object(CM, "token_present", lambda page: True):
            attached = self.dispatch(
                {"cmd": "attach-challenge", "challenge_id":
                    self.flow.watcher.tickets()[0].id,
                 "viewport": {"w": 1280, "h": 800}}
            )
            self.assertTrue(attached["ok"], attached)
            self.assertEqual(attached["lease_grant"], LEASE_TOKEN)
            self.assertEqual(attached["surface_id"], surface["surface_id"])
            self.assertEqual(attached["surface"]["surface_id"],
                             surface["surface_id"])
            self.flow.watcher.observe_page(2, token_present=True)
            self.flow.popup.close()
            self.flow.watcher.page_closed(2)
            solved = self.dispatch(
                {"cmd": "challenge-solved",
                 "challenge_id": attached["challenge_id"],
                 "lease_token": attached["lease_grant"]}
            )
        self.assertTrue(solved["ok"], solved)
        self.assertTrue(solved["resumed"])
        self.assertTrue(solved["gate_open"])
        self.assertFalse(solved["save_context_state_required"])
        self.assertIsNone(self.flow.watcher.gate("click", 1))

    def test_solved_rejects_login_wall_unless_explicitly_allowed(self) -> None:
        self.flow.popup.close()
        self.flow.watcher.page_closed(2)
        self.flow.watcher.observe_page(2, token_present=True)
        ticket_id = self.flow.watcher.tickets()[0].id

        def observe(session: Any, page: Any, *, reason: str, **_: Any) -> dict:
            return {"phase": "login_wall", "committed": True, "generation": 1}

        with mock.patch.object(SESSION, "_observe_page", observe):
            rejected = self.dispatch(
                {"cmd": "challenge-solved", "challenge_id": ticket_id,
                 "lease_token": LEASE_TOKEN}
            )
            self.assertFalse(rejected["ok"], rejected)
            self.assertFalse(rejected["resolved"])
            self.assertEqual(rejected["reason"], "opener_not_resumed")
            self.assertEqual(rejected["opener_phase"], "login_wall")
            self.assertTrue(rejected["retry_after_ms"])
            self.assertIsNotNone(self.flow.watcher.gate("click", 1))

            accepted = self.dispatch(
                {"cmd": "challenge-solved", "challenge_id": ticket_id,
                 "lease_token": LEASE_TOKEN, "allow_login_wall": True}
            )
        self.assertTrue(accepted["ok"], accepted)
        self.assertTrue(accepted["resolved"])
        self.assertEqual(accepted["opener_phase"], "login_wall")

    def test_input_on_a_foreign_page_is_rejected_by_the_daemon_gate(self) -> None:
        reply = self.dispatch(
            {"cmd": "challenge-input", "id": 1, "kind": "click",
             "surface_id": "abc", "lease_token": LEASE_TOKEN}
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "challenge_page_mismatch")

    def test_click_on_the_opener_is_blocked_with_challenge_id(self) -> None:
        reply = self.dispatch({"cmd": "click", "id": 1, "ref": "e1"})
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "challenge_active")
        self.assertEqual(reply["challenge_id"],
                         self.flow.watcher.tickets()[0].id)

    def test_list_and_cancel_are_dispatched_and_release_the_gate(self) -> None:
        listed = self.dispatch({"cmd": "list-challenges"})
        self.assertTrue(listed["ok"], listed)
        self.assertTrue(listed["challenge_pending"])
        self.assertEqual(listed["leased"], [self.flow.watcher.tickets()[0].id])
        ticket_id = self.flow.watcher.tickets()[0].id
        canceled = self.dispatch(
            {"cmd": "cancel-challenge", "challenge_id": ticket_id,
             "reason": "false positive", "lease_token": LEASE_TOKEN}
        )
        self.assertTrue(canceled["ok"], canceled)
        self.assertEqual(canceled["state"], "abandoned")
        self.assertFalse(canceled["closed"])
        self.assertFalse(canceled["burned"])
        allowed = self.dispatch({"cmd": "click", "id": 1, "ref": "e1"})
        # The gate is open; the click reaches the (mocked-out) daemon page path.
        self.assertNotEqual(allowed.get("error"), "challenge_active")

    def test_wait_session_is_dispatched_with_zero_timeout(self) -> None:
        reply = self.dispatch(
            {"cmd": "wait-session", "for": "challenge", "opener_id": 1,
             "timeout": 0}
        )
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["challenge_pending"])
        self.assertFalse(reply["deadline_exceeded"])

    def test_challenge_input_without_lease_is_rejected_before_the_page(self) -> None:
        reply = self.dispatch(
            {"cmd": "challenge-input", "id": 2, "kind": "click",
             "surface_id": "abc"}
        )
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "challenge_lease_required")

    def test_hooks_are_installed_in_the_daemon(self) -> None:
        source = SESSION_PATH.read_text(encoding="utf-8")
        for marker in (
            'context.on("page"',
            '_watch_challenge_page(',
            'page.on("popup"',
            '"wait-session"',
            '"attach-challenge"',
            '"challenge-solved"',
            '"list-challenges"',
            '"cancel-challenge"',
        ):
            self.assertIn(marker, source)
        self.assertIs(SESSION.challenge_lease, CL)


class EventPlumbingTests(unittest.TestCase):
    """The daemon's page/popup deque is turned into tickets on its own thread."""

    def setUp(self) -> None:
        self.clock = FakeClock()
        self.flow = SyntheticFlow(self.clock)
        self.session = SimpleNamespace(
            contexts={"default": SimpleNamespace(
                id="default", challenge_watcher=self.flow.watcher
            )},
            current_context_id="default",
            pages={1: self.flow.opener},
            active_id=1,
            challenge_events=deque(),
            challenge_listeners=set(),
        )

    def drain(self) -> None:
        with mock.patch.object(SESSION, "_sync_pages", lambda session: []):
            SESSION._drain_challenge_events(self.session)

    def test_popup_event_becomes_an_exact_ticket(self) -> None:
        self.flow.watcher.note_action(1, "click")
        popup = FakePage(POPUP_URL, opener=self.flow.opener)
        self.session.pages[2] = popup
        self.session.challenge_events.append(("default", popup))
        self.drain()
        ticket = self.flow.watcher.tickets()[0]
        self.assertEqual(ticket.page_id, 2)
        self.assertEqual(ticket.opener_page_id, 1)
        self.assertEqual(ticket.confidence, "exact")
        self.assertEqual(ticket.state, "detected")
        self.assertEqual(ticket.phase, "unknown")
        # A duplicate event (context page + popup) must not mint a second one.
        self.session.challenge_events.append(("default", popup))
        self.drain()
        self.assertEqual(len(self.flow.watcher.tickets()), 1)

    def test_popup_event_without_opener_stays_unlinked(self) -> None:
        stranger = FakePage("https://unrelated.example/oauth")
        self.session.pages[3] = stranger
        self.session.challenge_events.append(("default", stranger))
        self.drain()
        ticket = self.flow.watcher.tickets()[0]
        self.assertEqual(ticket.confidence, "unlinked")
        self.assertIsNone(ticket.opener_page_id)

    def test_events_of_another_context_are_deferred(self) -> None:
        self.session.challenge_events.append(("other", FakePage("https://x.example")))
        self.drain()
        self.assertEqual(len(self.flow.watcher.tickets()), 0)
        self.assertEqual(len(self.session.challenge_events), 1)


class ObsFrame:
    """Minimal Playwright frame for the real phase/refresh path."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.parent_frame = None
        self._impl_obj = SimpleNamespace(_guid=f"obs-frame-{url}")

    def frame_element(self) -> None:
        return None


class ObsPage:
    """Page whose DOM evidence is a fixed dict; no browser and no socket."""

    def __init__(
        self,
        url: str,
        *,
        title: str,
        text: str,
        widget: bool = False,
        login: bool = False,
        token: bool = False,
        frames: list[ObsFrame] | None = None,
    ) -> None:
        self.url = url
        self._title = title
        self._text = text
        self.widget = widget
        self.login = login
        self.token = token
        self.frames = frames or []
        self.main_frame = self.frames[0] if self.frames else None
        self.viewport_size = {"width": 1280, "height": 800}
        self._impl_obj = SimpleNamespace(_guid=f"obs-page-{url}")

    def title(self) -> str:
        return self._title

    def on(self, _event: str, _handler: object) -> None:
        return

    def remove_listener(self, _event: str, _handler: object) -> None:
        return

    def is_closed(self) -> bool:
        return False

    def evaluate(self, script: str, _arg: object = None) -> object:
        if script == SESSION.PHASE_PROBE_JS:
            return {
                "title": self._title,
                "text": self._text,
                "url": self.url,
                "resources": [],
                "widget": self.widget,
                "token": self.token,
                "managed": False,
                "login": self.login,
            }
        if script == CM.TOKEN_PRESENT_JS:
            return bool(self.token)
        return {}


class RealObservationTests(unittest.TestCase):
    """Drive the real `_sync_pages`/`_refresh` path with a fake clock."""

    def setUp(self) -> None:
        self.clock = SESSION.page_state.FakeClock(1000.0)
        self._old_clock = SESSION._PHASE_CLOCK
        self._old_sleeper = SESSION._PHASE_SLEEPER
        SESSION._PHASE_CLOCK = self.clock
        SESSION._PHASE_SLEEPER = SESSION.page_state.FakeSleeper(self.clock)
        self.session = SESSION.Session()
        self.opener = ObsPage(
            "https://app.example/login",
            title="Sign in", text="Sign in", login=True,
        )
        self.popup = ObsPage(
            "https://app.example/verify",
            title="Verify you are human", text="Verify you are human",
            widget=True,
            frames=[
                ObsFrame("about:blank"),
                ObsFrame(CHALLENGE_URL),
            ],
        )
        self.session.context = SimpleNamespace(
            pages=[self.opener, self.popup]
        )
        self.session.pages = {}
        self.session.current_context_id = "default"
        state = SESSION.ContextState("default", "default", self.session.context)
        state.pages = self.session.pages
        self.session.contexts = {"default": state}
        SESSION._sync_pages(self.session)
        self.watcher = state.challenge_watcher
        self.watcher.bind_page(1, self.opener)
        self.watcher.bind_page(2, self.popup)

    def tearDown(self) -> None:
        SESSION._PHASE_CLOCK = self._old_clock
        SESSION._PHASE_SLEEPER = self._old_sleeper

    def submit(self) -> Any:
        self.watcher.note_action(1, "click")
        return self.watcher.page_opened(2, opener_page_id=1)

    def observe_twice(self) -> None:
        SESSION._refresh_challenge_observations(self.session)
        self.clock.advance(1.0)
        SESSION._refresh_challenge_observations(self.session)

    def test_real_refresh_opens_the_popup_ticket(self) -> None:
        ticket = self.submit()
        self.assertEqual(ticket.confidence, "exact")
        self.assertEqual(ticket.state, "detected")
        self.observe_twice()
        current = self.watcher.get(ticket.id)
        self.assertEqual(current.state, "open")
        self.assertEqual(current.phase, "interactive_challenge")
        self.assertTrue(current.committed)
        self.assertIsNotNone(self.watcher.gate("click", 1))
        self.assertIsNotNone(self.watcher.gate("close", 2))

    def test_refresh_advances_the_target_tab_epoch(self) -> None:
        ticket = self.submit()
        self.watcher.note_navigation(2, generation=1)
        self.assertEqual(self.watcher.page_epoch(2), 1)
        self.observe_twice()
        self.assertEqual(self.watcher.get(ticket.id).tab_epoch, 1)
        self.assertEqual(self.watcher.page_state(2)["phase"],
                         "interactive_challenge")

    def test_failed_goto_does_not_desync_the_generation(self) -> None:
        ticket = self.submit()
        self.watcher.cancel(ticket.id)  # release the gate for the goto
        epoch_before = self.watcher.page_epoch(1)
        generation_before = self.watcher.page_state(1)["generation"]
        with mock.patch.object(
            SESSION, "cmd_goto", side_effect=RuntimeError("navigation failed")
        ), mock.patch.object(SESSION, "touch_activity", lambda: None):
            reply = SESSION._dispatch(
                self.session,
                json.dumps({
                    "cmd": "goto", "id": 1,
                    "url": "https://app.example/next", "until": "none",
                }).encode(),
            )
        self.assertFalse(reply["ok"])
        self.assertEqual(self.watcher.page_epoch(1), epoch_before)
        self.assertEqual(
            self.watcher.page_state(1)["generation"], generation_before
        )
        observed = self.watcher.observe_page(
            1,
            phase="login_wall",
            committed=True,
            generation=generation_before,
            tab_epoch=epoch_before,
        )
        self.assertFalse(observed["stale"], observed)


if __name__ == "__main__":
    unittest.main()
