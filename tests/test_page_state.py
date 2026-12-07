"""Phase classification, transition tracking and wait state machine.

No browser and no wall-clock sleep in the fake-clock tests.  The last class
uses a deterministic loopback HTTP server (no Cloudflare, no internet).
"""

from __future__ import annotations

import html
import importlib.util
import re
import sys
import time
import unittest
import urllib.error
import urllib.request
from dataclasses import replace
from pathlib import Path
from typing import Any

from support.challenge_server import ChallengeServer

ROOT = Path(__file__).resolve().parents[1]
PAGE_STATE = ROOT / "opt" / "connect" / "page_state.py"


def load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves annotations through sys.modules; keep the module
    # registered even on Python versions that do not import it themselves.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


PS: Any = load_module("page_state_under_test", PAGE_STATE)
Evidence = PS.Evidence


def evidence(**kwargs: Any) -> Any:
    return Evidence(**kwargs)


class TimedReader:
    """Return the latest evidence whose timestamp has been reached."""

    def __init__(self, clock: Any, script: list[tuple[float, Any]]) -> None:
        self.clock = clock
        self.script = sorted(script, key=lambda item: item[0])
        self.reads = 0

    def read(self) -> Any:
        now = self.clock.now()
        chosen = self.script[0][1]
        for at, item in self.script:
            if now >= at:
                chosen = item
        self.reads += 1
        return replace(chosen, timestamp=now)


class ClassificationTests(unittest.TestCase):
    def phase(self, item: Any, **kwargs: Any) -> Any:
        return PS.classify(item, **kwargs)

    def test_ready_document(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                title="Dashboard",
                text="Hello and welcome to the dashboard. " * 3,
            )
        )
        self.assertEqual(result.phase, "ready", result)
        self.assertFalse(result.deadline_exceeded)

    def test_bare_403_stays_unknown_at_the_deadline(self) -> None:
        result = self.phase(evidence(status=403))
        self.assertEqual(result.phase, "unknown", result)
        self.assertEqual(result.reason, "http-403-pending")
        self.assertFalse(result.committed)
        ended = self.phase(evidence(status=403), deadline_exceeded=True)
        # A deadline is not evidence: it must not mint `blocked`.
        self.assertEqual(ended.phase, "unknown", ended)
        self.assertTrue(ended.deadline_exceeded)
        self.assertEqual(ended.reason, "http-403-pending")
        self.assertFalse(ended.committed)

    def test_block_evidence_is_a_hypothesis_not_a_deadline_verdict(self) -> None:
        item = evidence(status=403, title="Access denied")
        pending = self.phase(item)
        # Block text is real evidence; it is a hypothesis until the quiet
        # window commits it (the machine does that, not classify).
        self.assertEqual(pending.phase, "blocked", pending)
        self.assertEqual(pending.reason, "blocked-evidence:access denied")
        self.assertFalse(pending.committed)
        ended = self.phase(item, deadline_exceeded=True)
        self.assertEqual(ended.phase, "blocked", ended)
        self.assertTrue(ended.deadline_exceeded)
        self.assertFalse(ended.committed)

    def test_rate_limited_429(self) -> None:
        result = self.phase(evidence(status=429))
        self.assertEqual(result.phase, "rate_limited", result)

    def test_managed_challenge_from_header_is_case_insensitive(self) -> None:
        result = self.phase(
            evidence(status=403, headers={"CF-Mitigated": "challenge"})
        )
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertEqual(result.cf_mitigated, "challenge")
        self.assertIn("cf-mitigated", result.reason)

    def test_evidence_keeps_cloudflare_headers(self) -> None:
        item = evidence(
            status=403,
            headers={
                "cf-mitigated": "challenge",
                "server": "cloudflare",
                "cf-ray": "test-ray",
            },
        )
        self.assertEqual(item.server, "cloudflare")
        self.assertEqual(item.cf_ray, "test-ray")
        self.assertEqual(PS.classify(item).phase, "managed_challenge")

    def test_managed_challenge_from_german_title(self) -> None:
        result = self.phase(evidence(status=403, title="Nur einen Moment…"))
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertIn("nur einen moment", result.reason)

    def test_managed_challenge_from_german_visible_text_regardless_of_length(self) -> None:
        long_text = ("Sicherheitsüberprüfung " + "x" * 50_000)
        result = self.phase(evidence(status=403, text=long_text))
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertIn("sicherheitsüberprüfung", result.reason)

    def test_managed_challenge_from_english_markers(self) -> None:
        for marker in (
            "Just a moment...",
            "Attention Required!",
            "Checking your browser before accessing",
            "enable JavaScript and cookies to continue",
        ):
            with self.subTest(marker=marker):
                result = self.phase(evidence(status=403, title=marker))
                self.assertEqual(result.phase, "managed_challenge", result)

    def test_status_200_with_challenge_resource_and_marker(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                title="Just a moment...",
                resources=("https://challenges.cloudflare.com/cdn-cgi/challenge-platform/x",),
            )
        )
        self.assertEqual(result.phase, "managed_challenge", result)

    def test_success_interstitial_text_on_a_200_document(self) -> None:
        result = self.phase(
            evidence(status=200, text="Überprüfung erfolgreich. Weiterleitung…")
        )
        self.assertEqual(result.phase, "managed_challenge", result)

    def test_article_mentioning_security_check_is_not_a_challenge(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                title="How security checks work",
                text="A Sicherheitsüberprüfung happens on some sites. " * 50,
            )
        )
        self.assertEqual(result.phase, "ready", result)

    def test_interactive_widget_without_token(self) -> None:
        result = self.phase(
            evidence(status=403, title="Verify you are human", widget_visible=True)
        )
        self.assertEqual(result.phase, "interactive_challenge", result)
        self.assertFalse(result.deadline_exceeded)

    def test_visible_widget_wins_over_the_challenge_header(self) -> None:
        result = self.phase(
            evidence(
                status=403,
                headers={"cf-mitigated": "challenge"},
                title="Verify you are human",
                widget_visible=True,
            )
        )
        self.assertEqual(result.phase, "interactive_challenge", result)

    def test_cloudflare_interstitial_container_is_managed_not_interactive(self) -> None:
        result = self.phase(
            evidence(
                status=403,
                title="Checking",
                text="Bitte warten",
                managed_container=True,
                widget_visible=False,
                token_present=False,
            )
        )
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertEqual(result.reason, "container:managed")
        self.assertNotEqual(result.phase, "interactive_challenge")

    def test_turnstile_frame_is_interactive(self) -> None:
        result = self.phase(
            evidence(
                status=403,
                title="Verify you are human",
                widget_visible=True,
                managed_container=True,
                token_present=False,
                resources=("https://challenges.cloudflare.com/turnstile/v0/api.js",),
            )
        )
        self.assertEqual(result.phase, "interactive_challenge", result)

    def test_nonempty_token_on_a_refusal_is_interactive(self) -> None:
        result = self.phase(
            evidence(
                status=403,
                title="Verify you are human",
                widget_visible=True,
                token_present=True,
            )
        )
        self.assertEqual(result.phase, "interactive_challenge", result)
        self.assertEqual(result.reason, "widget:token")

    def test_empty_hidden_token_input_alone_is_not_a_widget(self) -> None:
        result = self.phase(
            evidence(
                status=403,
                title="Checking",
                managed_container=True,
                widget_visible=False,
                token_present=False,
            )
        )
        self.assertEqual(result.phase, "managed_challenge", result)

    def test_probe_failure_is_unknown_not_interactive(self) -> None:
        result = self.phase(
            evidence(
                status=403,
                probe_ok=False,
                resources=("https://hcaptcha.com/1/api.js",),
            )
        )
        self.assertEqual(result.phase, "unknown", result)
        self.assertEqual(result.reason, "http-403-probe-failed")
        ended = self.phase(
            evidence(status=403, probe_ok=False), deadline_exceeded=True
        )
        self.assertEqual(ended.phase, "unknown", ended)
        self.assertTrue(ended.deadline_exceeded)
        self.assertFalse(ended.committed)

    def test_rendered_403_document_is_soft_403_ready(self) -> None:
        result = self.phase(
            evidence(
                status=403,
                title="App dashboard",
                text="Welcome to the dashboard. " * 20,
                url="https://example.test/app",
            )
        )
        self.assertEqual(result.phase, "ready", result)
        self.assertEqual(result.reason, "soft-403")
        # A rendered document is not a challenge deadline, so it stays ready.
        self.assertEqual(
            self.phase(
                evidence(
                    status=403,
                    title="App dashboard",
                    text="Welcome to the dashboard. " * 20,
                ),
                deadline_exceeded=True,
            ).phase,
            "ready",
        )

    def test_navigation_deadline_keeps_navigating_provisional(self) -> None:
        result = self.phase(evidence(status=None), deadline_exceeded=True)
        self.assertEqual(result.phase, "navigating", result)
        self.assertEqual(result.reason, "no-document")
        self.assertTrue(result.deadline_exceeded)
        self.assertFalse(result.committed)

    def test_challenge_resource_alone_is_not_interactive(self) -> None:
        result = self.phase(
            evidence(
                status=403,
                title="Verify you are human",
                resources=("https://hcaptcha.com/1/api.js",),
            )
        )
        self.assertEqual(result.phase, "unknown", result)

    def test_solved_widget_token_is_not_interactive(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                title="Dashboard",
                text="Dashboard content for the signed-in user. " * 3,
                widget_visible=True,
                token_present=True,
            )
        )
        self.assertEqual(result.phase, "ready", result)

    def test_token_on_a_content_poor_js_challenge_200_is_interactive(self) -> None:
        shell = evidence(
            status=200,
            title="Community",
            text="",
            url="https://example.test/r/linux/?js_challenge=1&jsc_token=secret",
            widget_visible=True,
            token_present=True,
        )
        result = self.phase(shell)
        self.assertEqual(result.phase, "interactive_challenge", result)
        self.assertEqual(result.reason, "widget:token")
        self.assertEqual(result.challenge, "widget:token")
        self.assertNotIn("secret", str(result.as_dict()))
        # Waiting cannot solve a widget: the deadline must not burn it.
        ended = self.phase(shell, deadline_exceeded=True)
        self.assertEqual(ended.phase, "interactive_challenge", ended)
        self.assertNotEqual(ended.phase, "blocked")

    def test_token_with_short_200_text_is_interactive(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                title="Community",
                text="Loading",
                widget_visible=True,
                token_present=True,
            )
        )
        self.assertEqual(result.phase, "interactive_challenge", result)
        self.assertEqual(result.reason, "widget:token")

    def test_long_newsletter_page_with_a_solved_token_is_ready(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                title="Newsletter",
                text="Subscribe to the weekly digest for fresh stories. " * 5,
                widget_visible=True,
                token_present=True,
                login_fields=False,
            )
        )
        self.assertEqual(result.phase, "ready", result)

    def test_login_form_wins_over_plain_200(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                url="https://example.test/login",
                title="Sign in",
                login_fields=True,
            )
        )
        self.assertEqual(result.phase, "login_wall", result)
        self.assertEqual(result.reason, "login:form")

    def test_login_url_with_login_text(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                url="https://example.test/login",
                title="Sign in",
                text="Email and password",
            )
        )
        self.assertEqual(result.phase, "login_wall", result)

    def test_login_help_path_is_not_a_wall(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                url="https://example.test/login-help",
                title="Help",
                text="How to reset a forgotten password and recover an account. " * 2,
            )
        )
        self.assertEqual(result.phase, "ready", result)

    def test_nav_error(self) -> None:
        result = self.phase(evidence(nav_error="NS_ERROR_CONNECTION_REFUSED"))
        self.assertEqual(result.phase, "nav_error", result)

    def test_navigating_without_document(self) -> None:
        result = self.phase(evidence(status=None))
        self.assertEqual(result.phase, "navigating", result)

    def test_deadline_never_escalates_managed_to_blocked(self) -> None:
        result = self.phase(
            evidence(status=403, headers={"cf-mitigated": "challenge"}),
            deadline_exceeded=True,
        )
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertTrue(result.deadline_exceeded)
        self.assertEqual(result.reason, "cf-mitigated:challenge")
        self.assertFalse(result.committed)
        self.assertIn("cf-mitigated:challenge", result.markers)

    def test_deadline_does_not_block_interactive(self) -> None:
        result = self.phase(
            evidence(status=403, widget_visible=True), deadline_exceeded=True
        )
        self.assertEqual(result.phase, "interactive_challenge", result)

    def test_text_marker_does_not_fire_without_refusal_or_resource(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                text="just a moment ago the server restarted. " * 3,
            )
        )
        self.assertEqual(result.phase, "ready", result)

    def test_two_hundred_with_a_js_challenge_query_and_no_text_is_not_ready(self) -> None:
        shell = evidence(
            status=200,
            title="Community",
            text="",
            url="https://example.test/r/linux/?js_challenge=1&jsc_token=secret",
        )
        result = self.phase(shell)
        self.assertNotEqual(result.phase, "ready", result)
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertEqual(result.reason, "query:js_challenge")
        self.assertNotIn("secret", str(result.as_dict()))
        # The same URL becomes ready as soon as the document has content.
        full = replace(shell, text="Community posts and comments. " * 5)
        self.assertEqual(self.phase(full).phase, "ready")

    def test_js_challenge_query_names_are_detected_individually(self) -> None:
        for name in ("js_challenge", "jsc_token", "solution"):
            with self.subTest(name=name):
                result = self.phase(
                    evidence(
                        status=200,
                        url=f"https://example.test/page?{name}=x",
                    )
                )
                self.assertEqual(result.phase, "managed_challenge", result)
                self.assertEqual(result.reason, f"query:{name}")

    def test_two_hundred_short_body_without_challenge_is_unknown_until_deadline(self) -> None:
        short = evidence(status=200, title="App", text="Hi")
        pending = self.phase(short)
        self.assertEqual(pending.phase, "unknown", pending)
        self.assertEqual(pending.reason, "document-too-short")
        ended = self.phase(short, deadline_exceeded=True)
        self.assertEqual(ended.phase, "unknown", ended)
        self.assertTrue(ended.deadline_exceeded)
        self.assertEqual(ended.reason, "document-too-short")
        self.assertFalse(ended.committed)

    def test_two_hundred_loading_title_is_a_shell_not_ready(self) -> None:
        result = self.phase(evidence(status=200, title="Loading…", text=""))
        self.assertEqual(result.phase, "unknown", result)
        self.assertEqual(result.reason, "loading:loading")
        ended = self.phase(
            evidence(status=200, title="Loading…", text=""), deadline_exceeded=True
        )
        self.assertEqual(ended.phase, "unknown", ended)
        self.assertEqual(ended.reason, "loading:loading")
        self.assertFalse(ended.committed)

    def test_two_hundred_long_body_without_marker_is_ready(self) -> None:
        result = self.phase(
            evidence(status=200, title="News", text="A normal article body. " * 5)
        )
        self.assertEqual(result.phase, "ready", result)
        self.assertEqual(result.reason, "http-200")

    def test_ready_threshold_is_content_length(self) -> None:
        enough = "x" * PS.READY_TEXT_MIN_CHARS
        below = "x" * (PS.READY_TEXT_MIN_CHARS - 1)
        self.assertEqual(self.phase(evidence(status=200, text=enough)).phase, "ready")
        self.assertEqual(self.phase(evidence(status=200, text=below)).phase, "unknown")

    def test_loading_title_on_a_full_document_is_ready(self) -> None:
        result = self.phase(
            evidence(status=200, title="Loading", text="Full document content. " * 5)
        )
        self.assertEqual(result.phase, "ready", result)

    def test_login_path_is_a_wall_even_with_an_empty_200_body(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                url="https://old.example.test/login/?reason=lor2&dest=%2Fr%2Flinux",
                title="Welcome",
                text="",
            )
        )
        self.assertEqual(result.phase, "login_wall", result)
        self.assertEqual(result.reason, "login:url")

    def test_login_paths_signin_and_auth_are_walls(self) -> None:
        for path in ("/signin", "/auth/step", "/anmelden"):
            with self.subTest(path=path):
                result = self.phase(
                    evidence(
                        status=200,
                        url=f"https://example.test{path}",
                        title="Welcome",
                        text="",
                    )
                )
                self.assertEqual(result.phase, "login_wall", result)
                self.assertEqual(result.reason, "login:url")

    def test_weak_session_path_without_login_text_is_not_a_wall(self) -> None:
        result = self.phase(
            evidence(
                status=200,
                url="https://example.test/session/42",
                title="Conference programme",
                text="The session schedule and speaker list for the day. " * 2,
            )
        )
        self.assertEqual(result.phase, "ready", result)

    def test_http_401_is_a_login_wall(self) -> None:
        result = self.phase(evidence(status=401, text="Authentication required"))
        self.assertEqual(result.phase, "login_wall", result)
        self.assertEqual(result.reason, "login:http-401")

    def test_non_html_document_is_ready_without_dom_text(self) -> None:
        for content_type in ("application/pdf", "image/png", "text/plain"):
            with self.subTest(content_type=content_type):
                result = self.phase(
                    evidence(status=200, headers={"content-type": content_type})
                )
                self.assertEqual(result.phase, "ready", result)
                self.assertEqual(result.reason, "document:content-type")

    def test_caller_predicate_can_vouch_for_a_short_document(self) -> None:
        result = self.phase(
            evidence(status=200, title="App", text="Hi", content_ready=True)
        )
        self.assertEqual(result.phase, "ready", result)
        self.assertEqual(result.reason, "ready:caller-predicate")
        # The predicate never overrides a challenge observation.
        challenge = self.phase(
            evidence(
                status=403,
                headers={"cf-mitigated": "challenge"},
                content_ready=True,
            )
        )
        self.assertEqual(challenge.phase, "managed_challenge", challenge)


class TrackerTests(unittest.TestCase):
    def test_transition_log_is_bounded_and_has_no_body(self) -> None:
        clock = PS.FakeClock(10.0)
        tracker = PS.PhaseTracker(clock=clock, capacity=2)
        for index in range(4):
            clock.advance(1.0)
            status = 200 if index % 2 == 0 else 403
            item = evidence(
                status=status,
                title=f"Page {index}",
                text="SECRET-BODY-VALUE " * 10,
                url=f"https://example.test/{index}",
            )
            tracker.record(
                PS.classify(item), item, first_status=status, final_status=status
            )
        rows = tracker.transitions()
        self.assertEqual(len(rows), 2)
        self.assertEqual([row["title"] for row in rows], ["Page 2", "Page 3"])
        for row in rows:
            self.assertNotIn("text", row)
            self.assertNotIn("SECRET-BODY-VALUE", str(row))
            self.assertEqual(
                set(row),
                {
                    "t", "elapsed_ms", "phase", "first_status", "final_status",
                    "title", "url", "reason", "burned", "committed",
                    "quiet_ms", "generation",
                },
            )

    def test_repeated_identical_observation_is_not_a_transition(self) -> None:
        clock = PS.FakeClock(0.0)
        tracker = PS.PhaseTracker(clock=clock)
        item = evidence(status=200, title="Same")
        for _ in range(3):
            clock.advance(0.2)
            tracker.record(PS.classify(item), item, first_status=200, final_status=200)
        self.assertEqual(len(tracker.transitions()), 1)

    def test_mark_burned_updates_last_transition(self) -> None:
        clock = PS.FakeClock(0.0)
        tracker = PS.PhaseTracker(clock=clock)
        item = evidence(status=403, title="Nur einen Moment")
        tracker.record(PS.classify(item), item, first_status=403, final_status=403)
        tracker.mark_burned()
        self.assertTrue(tracker.transitions()[-1]["burned"])

    def test_transition_url_drops_query_and_fragment(self) -> None:
        clock = PS.FakeClock(0.0)
        tracker = PS.PhaseTracker(clock=clock)
        item = evidence(
            status=200,
            title="Page",
            url="https://example.test/login?access_token=secret#frag",
        )
        tracker.record(PS.classify(item), item, first_status=200, final_status=200)
        row = tracker.transitions()[-1]
        self.assertEqual(row["url"], "https://example.test/login")
        self.assertNotIn("secret", str(row))


class StateMachineTests(unittest.TestCase):
    def machine(self, script: list[tuple[float, Any]], *, first_status: int | None = None) -> Any:
        clock = PS.FakeClock(100.0)
        sleeper = PS.FakeSleeper(clock)
        reader = TimedReader(clock, script)
        machine = PS.PageStateMachine(
            reader,
            clock=clock,
            sleeper=sleeper,
            poll_s=0.2,
            first_status=first_status,
        )
        return machine, clock, sleeper, reader

    def test_managed_challenge_resolves_to_login_after_3_3s(self) -> None:
        managed = evidence(
            status=403,
            headers={"cf-mitigated": "challenge"},
            title="Nur einen Moment…",
            url="https://example.test/login",
        )
        login = evidence(
            status=200,
            title="Sign in",
            url="https://example.test/login",
            login_fields=True,
        )
        machine, clock, sleeper, reader = self.machine(
            [(100.0, managed), (103.3, login)], first_status=403
        )
        result = machine.settle(108.0, until="auto")
        self.assertEqual(result.phase, "login_wall", result)
        self.assertTrue(result.committed, result)
        snapshot = machine.snapshot()
        self.assertTrue(snapshot["committed"])
        self.assertEqual(snapshot["generation"], 0)
        self.assertEqual(snapshot["first_status"], 403)
        self.assertEqual(snapshot["status"], 200)
        # 3.3 s to the new document + the 0.75 s quiet window (polls of 0.2 s).
        self.assertGreaterEqual(snapshot["waited_ms"], 3300)
        self.assertLess(snapshot["waited_ms"], 5000)
        self.assertEqual(
            [row["phase"] for row in snapshot["transitions"]],
            ["managed_challenge", "login_wall"],
        )
        self.assertGreater(len(sleeper.calls), 0)
        self.assertEqual(sleeper.calls, [0.2] * len(sleeper.calls))

    def test_stuck_challenge_deadline_is_provisional_not_blocked(self) -> None:
        managed = evidence(
            status=403,
            headers={"cf-mitigated": "challenge"},
            title="Nur einen Moment…",
        )
        machine, clock, sleeper, reader = self.machine(
            [(100.0, managed)], first_status=403
        )
        result = machine.settle(105.0, until="auto")
        # A missing future is not evidence: managed stays managed, provisional.
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertTrue(result.deadline_exceeded)
        self.assertFalse(result.committed)
        self.assertEqual(result.reason, "cf-mitigated:challenge")
        snapshot = machine.snapshot()
        self.assertEqual(snapshot["status"], 403)
        self.assertEqual(snapshot["waited_ms"], 5000)
        self.assertFalse(snapshot["committed"])
        # No automatic burn: the machine never burns, and a provisional phase
        # must not be treated as a verdict by a caller.
        self.assertFalse(snapshot["transitions"][-1]["burned"])

    def test_same_document_403_keeps_observing_and_stays_unknown(self) -> None:
        pending = evidence(status=403, title="App")
        machine, clock, sleeper, reader = self.machine(
            [(100.0, pending)], first_status=403
        )
        result = machine.settle(103.0, until="auto")
        self.assertEqual(result.phase, "unknown", result)
        self.assertTrue(result.deadline_exceeded)
        self.assertEqual(result.reason, "http-403-pending")
        self.assertFalse(result.committed)
        self.assertEqual(machine.snapshot()["first_status"], 403)
        self.assertEqual(machine.snapshot()["status"], 403)
        self.assertGreater(len(sleeper.calls), 0)
        self.assertGreater(reader.reads, 1)

    def test_rendered_403_is_ready_after_the_quiet_window(self) -> None:
        rendered = evidence(
            status=403,
            title="App dashboard",
            text="Dashboard content. " * 20,
        )
        machine, _clock, sleeper, reader = self.machine(
            [(100.0, rendered)], first_status=403
        )
        result = machine.settle(108.0, until="auto")
        self.assertEqual(result.phase, "ready", result)
        self.assertTrue(result.committed, result)
        self.assertEqual(result.reason, "soft-403")
        # One observation is a hypothesis; the quiet window makes it an answer.
        self.assertGreater(len(sleeper.calls), 0)
        self.assertGreater(reader.reads, 1)

    def test_probe_failure_keeps_observing(self) -> None:
        failed = evidence(status=403, probe_ok=False)
        recovered = evidence(status=200, title="Sign in", login_fields=True)
        machine, _clock, sleeper, reader = self.machine(
            [(100.0, failed), (101.5, recovered)], first_status=403
        )
        result = machine.settle(108.0, until="auto")
        self.assertEqual(result.phase, "login_wall", result)
        self.assertGreater(len(sleeper.calls), 0)
        self.assertGreater(reader.reads, 1)

    def test_probe_failure_stays_unknown_at_the_deadline(self) -> None:
        failed = evidence(status=403, probe_ok=False)
        machine, _clock, sleeper, reader = self.machine(
            [(100.0, failed)], first_status=403
        )
        result = machine.settle(102.0, until="auto")
        self.assertEqual(result.phase, "unknown", result)
        self.assertTrue(result.deadline_exceeded)
        self.assertFalse(result.committed)
        self.assertEqual(result.reason, "http-403-probe-failed")
        self.assertGreater(len(sleeper.calls), 0)

    def test_interactive_challenge_commits_after_the_quiet_window(self) -> None:
        interactive = evidence(status=403, widget_visible=True, title="Verify you are human")
        machine, clock, sleeper, reader = self.machine(
            [(100.0, interactive)], first_status=403
        )
        result = machine.settle(108.0, until="auto")
        self.assertEqual(result.phase, "interactive_challenge", result)
        self.assertTrue(result.committed, result)
        # The first observation is provisional; the stable one is the answer.
        self.assertGreater(len(sleeper.calls), 0)
        self.assertGreater(reader.reads, 1)

    def test_content_poor_200_with_a_token_commits_provisional_then_stable(self) -> None:
        shell = evidence(
            status=200,
            title="Community",
            text="",
            url="https://example.test/r/linux/?js_challenge=1&jsc_token=secret",
            widget_visible=True,
            token_present=True,
        )
        machine, clock, sleeper, reader = self.machine(
            [(100.0, shell)], first_status=200
        )
        result = machine.settle(108.0, until="auto")
        self.assertEqual(result.phase, "interactive_challenge", result)
        self.assertTrue(result.committed, result)
        self.assertGreater(len(sleeper.calls), 0)
        self.assertGreater(reader.reads, 1)
        self.assertEqual(machine.tracker.current, "interactive_challenge")

    def test_until_none_is_the_explicit_provisional_snapshot(self) -> None:
        managed = evidence(status=403, headers={"cf-mitigated": "challenge"})
        machine, clock, sleeper, reader = self.machine(
            [(100.0, managed), (101.0, evidence(status=200, title="Sign in"))],
            first_status=403,
        )
        result = machine.settle(108.0, until="none")
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertFalse(result.committed, result)
        self.assertEqual(result.quiet_ms, 0, result)
        self.assertEqual(sleeper.calls, [])
        self.assertEqual(reader.reads, 1)

    def test_until_ready_waits_and_stops_at_ready(self) -> None:
        managed = evidence(status=403, headers={"cf-mitigated": "challenge"})
        ready = evidence(
            status=200, title="Dashboard", text="Dashboard content. " * 10
        )
        machine, clock, sleeper, reader = self.machine(
            [(100.0, managed), (101.0, ready)], first_status=403
        )
        result = machine.settle(108.0, until="ready")
        self.assertEqual(result.phase, "ready", result)
        self.assertEqual(machine.snapshot()["first_status"], 403)
        self.assertEqual(machine.snapshot()["status"], 200)

    def test_until_ready_ignores_a_predicate_for_auto(self) -> None:
        short = evidence(status=200, title="App shell", text="Hi")
        machine, _clock, _sleeper, _reader = self.machine(
            [(100.0, short)], first_status=200
        )
        result = machine.settle(101.0, until="auto", ready_when=lambda _item: True)
        # The caller predicate is only honoured for until="ready"; auto keeps
        # the shell unknown and returns it provisionally at the deadline.
        self.assertEqual(result.phase, "unknown", result)
        self.assertTrue(result.deadline_exceeded)
        self.assertFalse(result.committed)
        self.assertEqual(result.reason, "document-too-short")

    def test_caller_predicate_completes_a_short_document(self) -> None:
        short = evidence(status=200, title="App shell", text="Hi")
        machine, _clock, sleeper, _reader = self.machine(
            [(100.0, short)], first_status=200
        )
        result = machine.settle(
            108.0, until="ready", ready_when=lambda item: item.title == "App shell"
        )
        self.assertEqual(result.phase, "ready", result)
        self.assertTrue(result.committed, result)
        self.assertEqual(result.reason, "ready:caller-predicate")
        self.assertGreater(len(sleeper.calls), 0)

    def test_until_ready_stops_at_login_wall(self) -> None:
        managed = evidence(status=403, headers={"cf-mitigated": "challenge"})
        login = evidence(status=200, login_fields=True, title="Sign in")
        machine, _, sleeper, _ = self.machine(
            [(100.0, managed), (101.0, login)], first_status=403
        )
        result = machine.settle(108.0, until="ready")
        self.assertEqual(result.phase, "login_wall", result)
        self.assertTrue(result.committed, result)
        self.assertLess(len(sleeper.calls), 12)

    def test_settle_is_idempotent(self) -> None:
        ready = evidence(
            status=200, title="Dashboard", text="Dashboard content. " * 10
        )
        machine, _, _, reader = self.machine([(100.0, ready)], first_status=200)
        first = machine.settle(108.0, until="auto")
        reads = reader.reads
        second = machine.settle(108.0, until="auto")
        self.assertEqual(first.phase, "ready")
        self.assertEqual(second.phase, "ready")
        self.assertEqual(reader.reads, reads)

    def test_cancelable_wait(self) -> None:
        managed = evidence(status=403, headers={"cf-mitigated": "challenge"})
        machine, _, sleeper, _ = self.machine([(100.0, managed)], first_status=403)
        result = machine.settle(108.0, until="auto", cancel=lambda: True)
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertTrue(machine.cancelled)
        self.assertEqual(sleeper.calls, [])

    def test_invalid_until_and_targets(self) -> None:
        machine, _, _, _ = self.machine(
            [(100.0, evidence(status=200, title="x"))], first_status=200
        )
        with self.assertRaises(ValueError):
            machine.settle(101.0, until="banana")
        with self.assertRaises(ValueError):
            machine.wait_until(["banana"], 101.0)


class CommitmentTests(unittest.TestCase):
    """The architecture invariant: a phase is an answer only after Δ stable."""

    def machine(self, script: list[tuple[float, Any]], *, quiet_s: float = 0.75,
                generation: int = 0) -> Any:
        clock = PS.FakeClock(100.0)
        sleeper = PS.FakeSleeper(clock)
        reader = TimedReader(clock, script)
        machine = PS.PageStateMachine(
            reader,
            clock=clock,
            sleeper=sleeper,
            poll_s=0.2,
            quiet_s=quiet_s,
            generation=generation,
        )
        return machine, clock, sleeper, reader

    def test_one_observation_is_only_a_hypothesis(self) -> None:
        ready = evidence(
            status=200, title="Dashboard", text="Dashboard content. " * 10
        )
        machine, _clock, _sleeper, _reader = self.machine(
            [(100.0, ready)], generation=7
        )
        first = machine.observe()
        self.assertEqual(first.phase, "ready", first)
        self.assertFalse(first.committed, first)
        self.assertEqual(first.quiet_ms, 0, first)
        self.assertEqual(first.generation, 7, first)
        self.assertTrue(PS.classify(ready).committed is False)

    def test_commit_needs_the_whole_quiet_window(self) -> None:
        ready = evidence(
            status=200, title="Dashboard", text="Dashboard content. " * 10
        )
        machine, clock, _sleeper, _reader = self.machine([(100.0, ready)])
        machine.observe()
        clock.advance(0.7)
        self.assertFalse(machine.observe().committed)
        clock.advance(0.1)
        committed = machine.observe()
        self.assertTrue(committed.committed, committed)
        self.assertGreaterEqual(committed.quiet_ms, 750)
        self.assertTrue(machine.snapshot()["transitions"][-1]["committed"])

    def test_contradicting_evidence_restarts_the_window(self) -> None:
        managed = evidence(
            status=403, headers={"cf-mitigated": "challenge"}
        )
        ready = evidence(
            status=200, title="Dashboard", text="Dashboard content. " * 10
        )
        machine, clock, _sleeper, _reader = self.machine(
            [(100.0, managed), (100.6, ready)]
        )
        machine.observe()
        clock.advance(0.6)
        self.assertEqual(machine.observe().phase, "ready")
        clock.advance(0.2)
        self.assertFalse(machine.observe().committed)
        clock.advance(0.6)
        self.assertTrue(machine.observe().committed)

    def test_cancel_commits_immediately(self) -> None:
        managed = evidence(status=403, headers={"cf-mitigated": "challenge"})
        machine, _clock, sleeper, _reader = self.machine([(100.0, managed)])
        result = machine.settle(108.0, until="settled", cancel=lambda: True)
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertTrue(result.committed, result)
        self.assertTrue(machine.cancelled)
        self.assertEqual(sleeper.calls, [])

    def test_hard_navigation_error_commits_immediately(self) -> None:
        error = evidence(nav_error="NS_ERROR_CONNECTION_REFUSED")
        machine, _clock, _sleeper, _reader = self.machine([(100.0, error)])
        result = machine.observe()
        self.assertEqual(result.phase, "nav_error", result)
        self.assertTrue(result.committed, result)

    def test_deadline_returns_the_last_hypothesis_provisional(self) -> None:
        managed = evidence(status=403, headers={"cf-mitigated": "challenge"})
        machine, _clock, _sleeper, _reader = self.machine([(100.0, managed)])
        result = machine.settle(101.0, until="settled")
        self.assertEqual(result.phase, "managed_challenge", result)
        self.assertTrue(result.deadline_exceeded, result)
        self.assertFalse(result.committed, result)
        # It had been stable over Δ, but a deadline is not an answer.
        self.assertGreaterEqual(result.quiet_ms, 750, result)
        snapshot = machine.snapshot()
        self.assertEqual(snapshot["phase"], "managed_challenge")
        self.assertFalse(snapshot["committed"])
        self.assertEqual(
            [row["phase"] for row in snapshot["transitions"]],
            ["managed_challenge"],
        )
        self.assertFalse(snapshot["transitions"][-1]["committed"])

    def test_empty_200_becomes_content_without_a_new_generation(self) -> None:
        shell = evidence(status=200, title="Loading…", text="")
        content = evidence(
            status=200, title="Community", text="Community feed and posts. " * 10
        )
        machine, _clock, _sleeper, _reader = self.machine(
            [(100.0, shell), (101.5, content)], generation=3
        )
        result = machine.settle(108.0, until="settled")
        self.assertEqual(result.phase, "ready", result)
        self.assertTrue(result.committed, result)
        self.assertEqual(result.generation, 3, result)
        self.assertEqual(
            [row["phase"] for row in machine.snapshot()["transitions"]],
            ["unknown", "ready"],
        )

    def test_spa_replaces_content_without_navigating(self) -> None:
        shell = evidence(
            status=200,
            title="Checking",
            url="https://example.test/app/?js_challenge=1",
            text="",
        )
        ready = evidence(
            status=200, title="App", text="App content is ready. " * 10,
            url="https://example.test/app/",
        )
        machine, _clock, _sleeper, _reader = self.machine(
            [(100.0, shell), (102.0, ready)], generation=4
        )
        result = machine.settle(108.0, until="ready")
        self.assertEqual(result.phase, "ready", result)
        self.assertTrue(result.committed, result)
        self.assertEqual(result.generation, 4, result)
        self.assertEqual(
            [row["phase"] for row in machine.snapshot()["transitions"]],
            ["managed_challenge", "ready"],
        )

    def test_generation_is_on_every_transition(self) -> None:
        ready = evidence(status=200, title="App", text="Content. " * 20)
        machine, _clock, _sleeper, _reader = self.machine(
            [(100.0, ready)], generation=9
        )
        machine.settle(108.0, until="settled")
        for row in machine.snapshot()["transitions"]:
            self.assertEqual(row["generation"], 9)
            self.assertIn("committed", row)
            self.assertIn("quiet_ms", row)


class HttpEvidenceReader:
    """Turn one loopback HTTP response into Evidence (no browser)."""

    def __init__(self, url: str) -> None:
        self.url = url

    def read(self) -> Any:
        request = urllib.request.Request(
            self.url, headers={"User-Agent": "camoufox-phase-test/1.0"}
        )
        try:
            with urllib.request.urlopen(request, timeout=3.0) as response:
                status = response.status
                headers = dict(response.headers.items())
                body = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status = exc.code
            headers = dict(exc.headers.items())
            body = exc.read().decode("utf-8", "replace")
            exc.close()
        title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = html.unescape(title_match.group(1).strip()) if title_match else ""
        text = html.unescape(re.sub(r"<[^>]+>", " ", body))
        text = re.sub(r"\s+", " ", text).strip()
        lower = body.lower()
        return PS.Evidence(
            status=status,
            headers=headers,
            title=title,
            text=text,
            url=self.url,
            resources=tuple(
                re.findall(r"""(?:src|href)=["'](https?://[^"']+)["']""", body, re.I)
            ),
            widget_visible=("h-captcha" in lower or "hcaptcha.com" in lower),
            token_present=False,
            login_fields='type="password"' in lower,
        )


class RealChallengeServerTests(unittest.TestCase):
    """Deterministic integration: local HTTP server + state machine."""

    def test_managed_challenge_to_login(self) -> None:
        with ChallengeServer(mode="managed", delay_s=0.6) as server:
            server.reset(delay_s=0.6)
            machine = PS.PageStateMachine(
                HttpEvidenceReader(server.url),
                clock=PS.SystemClock(),
                sleeper=PS.SystemSleeper(),
                poll_s=0.05,
                first_status=403,
            )
            started = time.monotonic()
            result = machine.settle(time.monotonic() + 4.0, until="auto")
            elapsed = time.monotonic() - started
            self.assertEqual(result.phase, "login_wall", result)
            snapshot = machine.snapshot()
            self.assertEqual(snapshot["first_status"], 403)
            self.assertEqual(snapshot["status"], 200)
            self.assertGreaterEqual(elapsed, 0.5)
            self.assertLess(elapsed, 3.5)
            phases = [row["phase"] for row in snapshot["transitions"]]
            self.assertEqual(phases[0], "managed_challenge")
            self.assertEqual(phases[-1], "login_wall")
            self.assertGreaterEqual(server.requests, 3)

    def test_stuck_challenge_is_provisional_at_the_deadline(self) -> None:
        with ChallengeServer(mode="stuck", delay_s=0.2) as server:
            machine = PS.PageStateMachine(
                HttpEvidenceReader(server.url),
                clock=PS.SystemClock(),
                sleeper=PS.SystemSleeper(),
                poll_s=0.05,
                first_status=403,
            )
            result = machine.settle(time.monotonic() + 0.5, until="auto")
            self.assertEqual(result.phase, "managed_challenge", result)
            self.assertTrue(result.deadline_exceeded)
            self.assertFalse(result.committed)
            self.assertEqual(result.reason, "cf-mitigated:challenge")

    def test_interactive_server_commits_after_the_quiet_window(self) -> None:
        with ChallengeServer(mode="interactive") as server:
            started = time.monotonic()
            machine = PS.PageStateMachine(
                HttpEvidenceReader(server.url),
                clock=PS.SystemClock(),
                sleeper=PS.SystemSleeper(),
                poll_s=0.05,
                first_status=403,
                quiet_s=0.2,
            )
            result = machine.settle(time.monotonic() + 4.0, until="auto")
            self.assertEqual(result.phase, "interactive_challenge", result)
            self.assertTrue(result.committed, result)
            self.assertGreaterEqual(time.monotonic() - started, 0.2)
            self.assertLess(time.monotonic() - started, 2.0)


if __name__ == "__main__":
    unittest.main()
