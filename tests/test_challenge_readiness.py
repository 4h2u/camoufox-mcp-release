"""Challenge readiness L1-L5 and its daemon wiring.

The fake page is a deterministic timeline: at T+1.2 s the hCaptcha marker and
a 0x0/offscreen vendor frame appear, at T+12 s the same frame is a stable
520x570 viewport clip with a hydrated 400-node surface and an unobstructed
input target.  Time only moves through the injected sleeper; there is no
wall-clock sleep, no browser and no network.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CONNECT = ROOT / "opt" / "connect"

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


PS: Any = load_path("page_state", CONNECT / "page_state.py")
CW: Any = load_path("committed_wait", CONNECT / "committed_wait.py")
CM: Any = load_path("challenge_mirror", CONNECT / "challenge_mirror.py")
CR: Any = load_path("challenge_readiness", CONNECT / "challenge_readiness.py")
CL: Any = load_path("challenge_lease", CONNECT / "challenge_lease.py")
SESSION: Any = load_path("camoufox_session_readiness",
                         CONNECT / "camoufox-session.py")

CHALLENGE_URL = "https://newassets.hcaptcha.com/captcha/v1/hcaptcha.html"

S = CW.ReadinessStage


def small_raw() -> dict[str, Any]:
    return {
        "root": {
            "tag": "body",
            "rect": {"x": 0, "y": 0, "w": 520, "h": 570},
            "attrs": {},
            "style": {"display": "block", "visibility": "visible",
                      "opacity": 1, "color": "#111"},
            "text": "loading",
            "children": [
                {
                    "tag": "div",
                    "rect": {"x": 0, "y": 0, "w": 100, "h": 40},
                    "attrs": {},
                    "style": {"display": "block", "visibility": "visible",
                              "opacity": 1, "color": "#222"},
                    "text": "loading",
                }
            ],
        },
        "viewport": {"w": 520, "h": 570},
        "truncated": False,
    }


def hydrated_raw(count: int = 400) -> dict[str, Any]:
    children: list[dict[str, Any]] = [
        {
            "tag": "button",
            "rect": {"x": 10, "y": 20, "w": 100, "h": 40},
            "attrs": {"type": "button", "aria-label": "Verify"},
            "style": {"display": "block", "visibility": "visible",
                      "opacity": 1, "color": "#000"},
            "text": "Verify",
        }
    ]
    for index in range(1, max(1, count - 1)):
        children.append(
            {
                "tag": "div",
                "rect": {"x": 0, "y": 0, "w": 1, "h": 1},
                "attrs": {},
                "style": {"display": "block", "visibility": "visible",
                          "opacity": 1, "color": "#333"},
                "text": f"n{index}",
            }
        )
    return {
        "root": {
            "tag": "body",
            "rect": {"x": 0, "y": 0, "w": 520, "h": 570},
            "attrs": {},
            "style": {"display": "block", "visibility": "visible",
                      "opacity": 1, "color": "#111"},
            "text": "Verify you are human",
            "children": children,
        },
        "viewport": {"w": 520, "h": 570},
        "truncated": False,
    }


class Timeline:
    """Deterministic geometry/DOM timeline for one challenge frame."""

    def __init__(
        self,
        clock: Any,
        *,
        detected_at: float = 1.2,
        visible_at: float = 12.0,
        hydrated_at: float = 12.0,
        hit_at: float = 12.0,
        close_at: float | None = None,
        reopen_at: float | None = None,
        unstable: bool = False,
        nodes: int = 400,
    ) -> None:
        self.clock = clock
        self.detected_at = detected_at
        self.visible_at = visible_at
        self.hydrated_at = hydrated_at
        self.hit_at = hit_at
        self.close_at = close_at
        self.reopen_at = reopen_at
        self.unstable = unstable
        self.nodes = nodes
        self._geometry_calls = 0

    def now(self) -> float:
        return float(self.clock.now())

    def present(self) -> bool:
        if self.reopen_at is not None and self.now() >= self.reopen_at:
            return True
        if self.now() < self.detected_at:
            return False
        if self.close_at is not None and self.now() >= self.close_at:
            return False
        return True

    def visible(self) -> bool:
        if not self.present():
            return False
        if self.reopen_at is not None and self.now() >= self.reopen_at:
            return True
        return self.now() >= self.visible_at

    def hydrated(self) -> bool:
        if not self.present():
            return False
        if self.reopen_at is not None and self.now() >= self.reopen_at:
            return True
        return self.now() >= self.hydrated_at

    def hit_ok(self) -> bool:
        return self.visible() and self.now() >= self.hit_at

    def box(self) -> dict[str, float]:
        if not self.visible():
            return {"x": 100.0, "y": -9999.0, "width": 0.0, "height": 0.0}
        if self.unstable:
            self._geometry_calls += 1
            shift = 0.0 if self._geometry_calls % 2 else 3.0
            return {"x": 100.0 + shift, "y": 100.0, "width": 520.0,
                    "height": 570.0}
        return {"x": 100.0, "y": 100.0, "width": 520.0, "height": 570.0}

    def raw(self) -> dict[str, Any]:
        return hydrated_raw(self.nodes) if self.hydrated() else small_raw()

    def detected(self) -> bool:
        return self.now() >= self.detected_at


class TimelineLocator:
    def __init__(self, frame: "TimelineFrame") -> None:
        self.frame = frame

    def bounding_box(self) -> dict[str, float]:
        return self.frame.geometry_box()


class TimelineHandle:
    def __init__(self, frame: "TimelineFrame") -> None:
        self.frame = frame

    def bounding_box(self) -> dict[str, float]:
        return self.frame.geometry_box()

    def evaluate(self, script: str, arg: object = None) -> object:
        if script == CM.FRAME_STATE_JS:
            return {"display": "block", "visibility": "visible", "opacity": 1}
        if script == CM.PAGE_HIT_JS:
            return {"found": True, "matches": True, "tag": "iframe"}
        return {}


class TimelineFrame:
    def __init__(
        self,
        page: "TimelinePage",
        *,
        main: bool = False,
        sibling: bool = False,
    ) -> None:
        self.page = page
        self.timeline = page.timeline
        self.main = main
        self.sibling = sibling
        self.parent_frame = None if main else page.main_frame
        self.eval_calls: list[tuple[str, object]] = []

    @property
    def url(self) -> str:
        if self.main:
            return "about:blank"
        if self.sibling:
            return CHALLENGE_URL + "?sibling=rpc"
        return CHALLENGE_URL if self.timeline.present() else ""

    def geometry_box(self) -> dict[str, float]:
        if self.sibling:
            return {"x": 10.0, "y": -9999.0, "width": 0.0, "height": 0.0}
        return self.timeline.box()

    def locator(self, selector: str) -> TimelineLocator:
        if selector != ":root":
            raise AssertionError("only :root is supported")
        return TimelineLocator(self)

    def frame_element(self) -> TimelineHandle:
        if self.main:
            raise RuntimeError("main frame has no owner element")
        return TimelineHandle(self)

    def evaluate(self, script: str, arg: object = None) -> object:
        self.eval_calls.append((script, arg))
        if self.main:
            return {}
        if script == CM.FRAME_LOCAL_BOX_JS:
            box = self.geometry_box()
            if box["width"] <= 0 or box["height"] <= 0:
                return None
            return {"x": 0.0, "y": 0.0, "w": box["width"], "h": box["height"]}
        if script == CM.SERIALIZER_JS:
            return small_raw() if self.sibling else self.timeline.raw()
        if script == CM.TARGET_PROBE_JS:
            return {
                "found": True,
                "hit": self.timeline.hit_ok(),
                "has_focus": True,
                "active_is_target": True,
                "active_is_descendant": False,
                "active_is_root": False,
                "target_is_root": False,
                "target_focusable": True,
                "hit_tag": "button" if self.timeline.hit_ok() else "div",
                "active_tag": "button",
            }
        if script == CM.FRAME_STATE_JS:
            return {"display": "block", "visibility": "visible", "opacity": 1}
        return {}


class TimelinePage:
    """The page surface the daemon phase observer and the sampler touch."""

    def __init__(
        self,
        clock: Any,
        *,
        hidden_sibling: bool = False,
        **timeline: Any,
    ) -> None:
        self.timeline = Timeline(clock, **timeline)
        self.main_frame = TimelineFrame(self, main=True)
        self.challenge_frame = TimelineFrame(self)
        self.frames = [self.main_frame, self.challenge_frame]
        if hidden_sibling:
            self.frames.append(TimelineFrame(self, sibling=True))
        self.viewport_size = {"width": 1024, "height": 768}
        self.url = "https://app.example/dashboard"
        self._impl_obj = SimpleNamespace(_guid=f"timeline-{id(self)}")
        self.handlers: dict[str, list[Any]] = {}
        self.is_closed_value = False

    # -- Playwright surface ----------------------------------------------
    def on(self, event: str, handler: Any) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Any) -> None:
        try:
            self.handlers.get(event, []).remove(handler)
        except ValueError:
            pass

    def title(self) -> str:
        return "Halt" if self.timeline.detected() else "Dashboard"

    def is_closed(self) -> bool:
        return self.is_closed_value

    def evaluate(self, script: str, arg: object = None) -> object:
        if script == SESSION.PHASE_PROBE_JS:
            visible = self.timeline.visible()
            return {
                "title": self.title(),
                "text": (
                    "Halt! Verify you are human. "
                    if self.timeline.detected()
                    else "Dashboard feed for today."
                ),
                "url": self.url,
                "resources": (
                    [CHALLENGE_URL + "?sitekey=secret"]
                    if self.timeline.detected()
                    else []
                ),
                "widget": visible,
                "token": False,
                "managed": False,
                "login": False,
            }
        if script == SESSION.CHALLENGE_JS:
            if not self.timeline.detected():
                return {
                    "markers": [],
                    "title": self.title(),
                    "iframes": [],
                    "solved_token": False,
                    "text": "Dashboard feed",
                }
            return {
                "markers": ["hcaptcha"],
                "title": self.title(),
                "iframes": [CHALLENGE_URL + "?frame=challenge&sitekey=secret"],
                "solved_token": False,
                "text": "Verify you are human",
            }
        # Viewport probe from challenge_mirror._viewport.
        return {"w": 1024, "h": 768}


def make_session(page: TimelinePage, watcher: Any = None) -> Any:
    session = SESSION.Session()
    session.pages = {1: page}
    session.active_id = 1
    if watcher is not None:
        session.contexts = {
            "default": SimpleNamespace(id="default", challenge_watcher=watcher)
        }
        session.current_context_id = "default"
    return session


class ReadinessTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._clock = SESSION._PHASE_CLOCK
        self._sleeper = SESSION._PHASE_SLEEPER
        self.clock = PS.FakeClock(0.0)
        self.sleeper = PS.FakeSleeper(self.clock)
        SESSION._PHASE_CLOCK = self.clock
        SESSION._PHASE_SLEEPER = self.sleeper

    def tearDown(self) -> None:
        SESSION._PHASE_CLOCK = self._clock
        SESSION._PHASE_SLEEPER = self._sleeper

    def dispatch(self, session: Any, page: TimelinePage, message: dict[str, Any]) -> dict[str, Any]:
        with mock.patch.object(SESSION, "_page_for", return_value=(1, page)), \
                mock.patch.object(SESSION, "touch_activity", lambda: None):
            return SESSION._dispatch(session, json.dumps(message).encode())

    def wait(
        self,
        page: TimelinePage,
        *,
        target: Any = S.INPUT_READY,
        deadline: float = 20.0,
    ) -> Any:
        sampler = CR.ChallengeReadinessSampler(
            page,
            self.phase_reader(page),
            lineage_reader=lambda: CW.Lineage(7, 2, 0),
        )
        wait = CW.CommittedWait(
            sampler.sample,
            CR.evaluate,
            target=target,
            clock=self.clock,
            sleeper=self.sleeper,
            quiet_s=0.75,
            poll_s=0.25,
        )
        return wait, sampler

    @staticmethod
    def phase_reader(page: TimelinePage) -> Any:
        def read() -> dict[str, Any]:
            if page.timeline.detected():
                return {
                    "phase": "interactive_challenge",
                    "committed": True,
                    "markers": ["hcaptcha"],
                    "iframes": [CHALLENGE_URL],
                    "token": False,
                }
            return {
                "phase": "ready",
                "committed": True,
                "markers": [],
                "iframes": [],
                "token": False,
            }
        return read


class SamplerTimelineTests(ReadinessTestBase):
    def test_default_l5_commits_at_twelve_plus_quiet_not_at_l1(self) -> None:
        page = TimelinePage(self.clock)
        wait, sampler = self.wait(page)
        result = wait.run(deadline=20.0)
        self.assertTrue(result.ok, result)
        self.assertTrue(result.ready)
        self.assertEqual(result.stage, S.INPUT_READY)
        # L1 marker and 0x0 frame arrive at 1.2 s; the wait must not answer
        # there, and it must commit exactly at T+12 s + 750 ms.
        self.assertEqual(result.elapsed_ms, 12750)
        self.assertEqual(result.committed_elapsed_ms, 12750)
        self.assertEqual(result.quiet_ms, 750)
        self.assertEqual(result.lineage.as_dict(), {
            "tab_epoch": 7, "page_generation": 2, "frame_generation": 1,
        })
        stages = [row.stage for row in result.transitions]
        # At T+1.2 s the marker and the 0x0 frame appear together, so the
        # first positive sample verifies L2; the wait still must not answer.
        self.assertIn("L2_frame_bound", stages)
        self.assertIn("L5_input_ready", stages)
        self.assertEqual(stages[-1], "L5_input_ready")
        self.assertIsNotNone(sampler.last)
        self.assertEqual(sampler.last.surface.get("node_count"), 400)

    def test_until_detected_commits_at_l1(self) -> None:
        page = TimelinePage(self.clock)
        wait, _sampler = self.wait(page, target=S.PAGE_PHASE)
        result = wait.run(deadline=20.0)
        self.assertTrue(result.ok, result)
        self.assertTrue(result.committed)
        self.assertEqual(result.stage, S.PAGE_PHASE)
        self.assertLess(result.committed_elapsed_ms, 12000)
        self.assertGreaterEqual(result.committed_elapsed_ms, 1200)
        self.assertEqual(result.elapsed_ms, result.committed_elapsed_ms)

    def test_until_surface_ready_does_not_wait_for_the_hit_target(self) -> None:
        # The surface is hydrated at 12 s, but the box centre stays covered
        # until 15 s.  L4 must commit at 12 s + quiet; L5 must not be needed.
        page = TimelinePage(self.clock, hit_at=15.0)
        wait, _sampler = self.wait(page, target=S.SURFACE_READY)
        result = wait.run(deadline=14.0)
        self.assertTrue(result.ok, result)
        self.assertEqual(result.stage, S.SURFACE_READY)
        self.assertEqual(result.committed_elapsed_ms, 12750)
        # The requested L4 target is committed; the later-level blocker is
        # visible in the transition log, not as the answer's blocker.
        self.assertIsNone(result.blocker)
        self.assertIn(
            "hit_test_failed",
            [row.blocker for row in result.transitions],
        )

    def test_surface_hydration_delayed_commits_l4_at_nine_plus_quiet(self) -> None:
        page = TimelinePage(
            self.clock, detected_at=1.0, visible_at=6.0,
            hydrated_at=9.0, hit_at=9.0,
        )
        wait, _sampler = self.wait(page)
        result = wait.run(deadline=14.0)
        self.assertTrue(result.ok, result)
        self.assertEqual(result.stage, S.INPUT_READY)
        self.assertEqual(result.committed_elapsed_ms, 9750)
        blockers = [row.blocker for row in result.transitions]
        self.assertIn("surface_hydrating", blockers)

    def test_healthy_then_0x0_sibling_is_skipped(self) -> None:
        page = TimelinePage(self.clock, hidden_sibling=True)
        wait, sampler = self.wait(page, target=S.GEOMETRY_READY)
        result = wait.run(deadline=20.0)
        self.assertTrue(result.ok, result)
        self.assertEqual(result.stage, S.GEOMETRY_READY)
        rows = list(sampler.last.frame_rows)
        self.assertGreaterEqual(len(rows), 2)
        visible = [row for row in rows if row.get("visible")]
        self.assertEqual(len(visible), 1)
        self.assertEqual(visible[0]["frame_id"], "frame-1")

    def test_unstable_box_never_reaches_l3(self) -> None:
        page = TimelinePage(self.clock, unstable=True)
        wait, _sampler = self.wait(page, target=S.GEOMETRY_READY)
        result = wait.run(deadline=15.0)
        self.assertFalse(result.ok, result)
        self.assertEqual(result.stage, S.FRAME_BOUND)
        self.assertEqual(result.blocker, "unstable_box")
        self.assertTrue(result.deadline_exceeded)

    def test_stage_incomplete_at_deadline_is_not_ok(self) -> None:
        page = TimelinePage(self.clock)
        wait, _sampler = self.wait(page)
        result = wait.run(deadline=5.0)
        self.assertFalse(result.ok, result)
        self.assertFalse(result.committed)
        self.assertFalse(result.ready)
        self.assertEqual(result.code, "stage_incomplete")
        self.assertEqual(result.stage, S.FRAME_BOUND)
        self.assertEqual(result.blocker, "offscreen_box")
        self.assertTrue(result.deadline_exceeded)
        self.assertEqual(result.elapsed_ms, 5000)

    def test_handover_gap_is_transitioning_and_not_resolved(self) -> None:
        page = TimelinePage(
            self.clock, close_at=4.0, reopen_at=6.0, hit_at=6.5,
        )
        wait, _sampler = self.wait(page)
        result = wait.run(deadline=5.5)
        self.assertFalse(result.ok, result)
        self.assertFalse(result.committed)
        self.assertTrue(result.transitioning, result.transitions)
        self.assertEqual(result.stage, S.PAGE_PHASE)
        self.assertEqual(result.blocker, "frame_not_bound")
        reasons = [row.reason for row in result.transitions]
        self.assertIn("lineage", reasons)
        # The log records the stage drop even though the reason is the new
        # frame lineage; a regression is never reported as ready.
        stage_ranks = [
            CW.stage_rank(row.stage) for row in result.transitions
        ]
        self.assertLess(stage_ranks[-1], max(stage_ranks))

    def test_handover_resolves_on_the_new_frame_generation(self) -> None:
        page = TimelinePage(
            self.clock, close_at=4.0, reopen_at=6.0, hit_at=6.5,
        )
        wait, _sampler = self.wait(page)
        result = wait.run(deadline=9.0)
        self.assertTrue(result.ok, result)
        self.assertEqual(result.stage, S.INPUT_READY)
        self.assertEqual(result.committed_elapsed_ms, 7250)
        self.assertEqual(result.lineage.frame_generation, 3)
        self.assertFalse(result.transitioning)

    def test_every_observation_fingerprint_contains_its_parent(self) -> None:
        page = TimelinePage(self.clock)
        self.clock.advance(12.0)
        sampler = CR.ChallengeReadinessSampler(
            page, self.phase_reader(page)
        )
        observation = CR.evaluate(sampler.sample().raw)
        self.assertEqual(observation.stage, S.INPUT_READY)
        self.assertTrue(observation.parent_fingerprint)
        # A parent-level change (page phase) changes the L5 fingerprint too.
        changed = dataclasses.replace(
            sampler.last, phase="managed_challenge"
        )
        other = CR.evaluate(changed)
        self.assertEqual(other.stage, S.INPUT_READY)
        self.assertNotEqual(
            observation.fingerprint, other.fingerprint
        )
        self.assertEqual(observation.detail["nodes"], 400)

    def test_l5_fails_closed_on_hit_test(self) -> None:
        page = TimelinePage(self.clock, hit_at=999.0)
        self.clock.advance(12.0)
        sampler = CR.ChallengeReadinessSampler(
            page, self.phase_reader(page)
        )
        observation = CR.evaluate(sampler.sample().raw)
        self.assertEqual(observation.stage, S.SURFACE_READY)
        self.assertEqual(observation.blocker, "hit_test_failed")

    @staticmethod
    def _row(**overrides: Any) -> dict[str, Any]:
        row: dict[str, Any] = {
            "frame_id": "frame-1",
            "frame_index": 1,
            "url": CHALLENGE_URL,
            "visible": True,
            "stable": True,
            "in_viewport": True,
            "box": {"x": 100.0, "y": 100.0, "w": 520.0, "h": 570.0},
        }
        row.update(overrides)
        return row

    def _small_sample(self, row: dict[str, Any]) -> Any:
        return CR.ChallengeSample(
            phase="interactive_challenge",
            committed=True,
            markers=("hcaptcha",),
            frame_rows=(row,),
        )

    def test_l3_requires_a_stable_box(self) -> None:
        observation = CR.evaluate(self._small_sample(self._row(stable=False)))
        self.assertEqual(observation.stage, S.FRAME_BOUND)
        self.assertEqual(observation.blocker, "unstable_box")

    def test_l3_requires_a_viewport_intersection(self) -> None:
        observation = CR.evaluate(
            self._small_sample(self._row(in_viewport=False))
        )
        self.assertEqual(observation.stage, S.FRAME_BOUND)
        self.assertEqual(observation.blocker, "offscreen_box")

    def test_l3_edge_is_exactly_32_pixels(self) -> None:
        ready = CR.evaluate(
            self._small_sample(
                self._row(box={"x": 10.0, "y": 10.0, "w": 32.0, "h": 32.0})
            )
        )
        self.assertEqual(ready.stage, S.GEOMETRY_READY)
        self.assertEqual(ready.blocker, "surface_not_ready")
        small = CR.evaluate(
            self._small_sample(
                self._row(box={"x": 10.0, "y": 10.0, "w": 31.0, "h": 32.0})
            )
        )
        self.assertEqual(small.stage, S.FRAME_BOUND)
        self.assertEqual(small.blocker, "box_too_small")


class DaemonReadinessTests(ReadinessTestBase):
    def test_wait_default_returns_at_l5_quiet(self) -> None:
        page = TimelinePage(self.clock)
        session = make_session(page)
        reply = self.dispatch(
            session, page,
            {"cmd": "wait", "id": 1, "for": "challenge", "timeout": 20000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("stage"), "L5_input_ready")
        self.assertTrue(reply.get("ready"), reply)
        self.assertTrue(reply.get("committed"), reply)
        # The daemon polls every 200 ms: 12.0 s + 4 polls is the first
        # committed sample at/after the 750 ms quiet window.
        self.assertGreaterEqual(reply.get("quiet_ms"), 750)
        self.assertGreaterEqual(reply.get("elapsed_ms"), 12000)
        self.assertLessEqual(reply.get("elapsed_ms"), 13200)
        self.assertEqual(reply.get("until"), "input_ready")
        self.assertIn("hcaptcha", reply.get("detected") or [])
        self.assertNotIn("lease_grant", reply)
        self.assertEqual(reply.get("lineage", {}).get("tab_epoch"), 0)

    def test_wait_until_detected_returns_l1_before_the_frame_is_visible(self) -> None:
        page = TimelinePage(self.clock)
        session = make_session(page)
        reply = self.dispatch(
            session, page,
            {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "detected", "timeout": 5000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("stage"), "L1_page_phase")
        self.assertTrue(reply.get("committed"))
        self.assertLess(reply.get("elapsed_ms"), 12000)
        self.assertIn("hcaptcha", reply.get("detected") or [])

    def test_wait_until_surface_ready_stops_at_l4(self) -> None:
        page = TimelinePage(self.clock, hit_at=15.0)
        session = make_session(page)
        reply = self.dispatch(
            session, page,
            {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "surface_ready", "timeout": 14000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("stage"), "L4_surface_ready")
        self.assertIsNone(reply.get("blocker"))
        self.assertIn(
            "hit_test_failed",
            [row.get("blocker") for row in reply.get("transitions") or []],
        )
        self.assertGreaterEqual(reply.get("elapsed_ms"), 12000)
        self.assertLessEqual(reply.get("elapsed_ms"), 13200)

    def test_wait_deadline_is_stage_incomplete_not_ok(self) -> None:
        page = TimelinePage(self.clock)
        session = make_session(page)
        reply = self.dispatch(
            session, page,
            {"cmd": "wait", "id": 1, "for": "challenge", "timeout": 3000},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertFalse(reply.get("committed"))
        self.assertFalse(reply.get("ready"))
        self.assertEqual(reply.get("code"), "stage_incomplete")
        self.assertEqual(reply.get("error"), "stage_incomplete")
        self.assertEqual(reply.get("stage"), "L2_frame_bound")
        self.assertEqual(reply.get("blocker"), "offscreen_box")
        self.assertTrue(reply.get("deadline_exceeded"))
        self.assertTrue(reply.get("retryable"))
        self.assertEqual(reply.get("elapsed_ms"), 3000)

    def test_wait_until_none_is_provisional(self) -> None:
        page = TimelinePage(self.clock)
        session = make_session(page)
        reply = self.dispatch(
            session, page,
            {"cmd": "wait", "id": 1, "for": "challenge",
             "until": "none", "timeout": 5000},
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertFalse(reply.get("committed"))
        self.assertFalse(reply.get("ready"))
        self.assertTrue(reply.get("provisional"))
        self.assertEqual(reply.get("stage"), "none")
        self.assertEqual(reply.get("blocker"), "not_detected")
        self.assertLess(reply.get("elapsed_ms", 9999), 1000)

    def test_wait_challenge_rejects_phase_and_phases(self) -> None:
        page = TimelinePage(self.clock)
        session = make_session(page)
        for extra in (
            {"phase": "interactive_challenge"},
            {"phases": ["interactive_challenge"]},
        ):
            with self.subTest(extra=extra):
                reply = self.dispatch(
                    session, page,
                    {"cmd": "wait", "id": 1, "for": "challenge",
                     "timeout": 1000, **extra},
                )
                self.assertFalse(reply.get("ok"), reply)
                self.assertIn("phase/phases", str(reply.get("error")))
                self.assertEqual(
                    reply.get("error_code"), "invalid_phase_target"
                )
                self.assertEqual(self.clock.now(), 0.0)

    def test_challenge_frames_hidden_only_is_stage_incomplete(self) -> None:
        page = TimelinePage(self.clock, detected_at=0.0, visible_at=999.0)
        session = make_session(page)
        reply = self.dispatch(
            session, page,
            {"cmd": "challenge-frames", "id": 1, "include_hidden": True,
             "timeout": 800},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("code"), "stage_incomplete")
        self.assertEqual(reply.get("stage"), "L2_frame_bound")
        self.assertEqual(reply.get("blocker"), "offscreen_box")
        self.assertTrue(reply.get("retryable"))
        self.assertTrue(reply.get("frames"), reply)
        self.assertNotEqual(
            (reply.get("ok"), reply.get("frames")), (True, []), reply
        )

    def test_challenge_surface_before_l4_has_no_surface_and_no_lease(self) -> None:
        page = TimelinePage(self.clock, detected_at=0.0, visible_at=999.0)
        session = make_session(page)
        reply = self.dispatch(
            session, page,
            {"cmd": "challenge-surface", "id": 1, "timeout": 800},
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("code"), "stage_incomplete")
        self.assertEqual(reply.get("stage"), "L2_frame_bound")
        self.assertEqual(reply.get("blocker"), "offscreen_box")
        self.assertNotIn("surface", reply)
        self.assertNotIn("lease_grant", reply)
        self.assertNotIn("lease_scope", reply)


class AttachGateTests(ReadinessTestBase):
    def _watcher(self, page: TimelinePage) -> Any:
        watcher = CL.ContextChallengeWatcher("default", now=self.clock.now)
        opener = TimelinePage(self.clock)
        watcher.bind_page(1, opener)
        watcher.bind_page(2, page)
        watcher.note_action(1, "click")
        ticket = watcher.page_opened(2, opener_page_id=1)
        watcher.observe_page(
            2,
            phase="interactive_challenge",
            committed=True,
            frames=[{
                "frame_id": "frame-1",
                "url": CHALLENGE_URL,
                "visible": True,
                "in_viewport": True,
            }],
        )
        self.assertEqual(watcher.get(ticket.id).state, "open")
        return watcher, ticket

    def test_attach_refuses_a_lease_before_l5(self) -> None:
        page = TimelinePage(self.clock, detected_at=0.0, visible_at=999.0)
        watcher, ticket = self._watcher(page)
        session = make_session(page, watcher=watcher)
        session.pages = {1: TimelinePage(self.clock), 2: page}
        with mock.patch.object(
            SESSION, "_drain_challenge_events", lambda session: None
        ), mock.patch.object(
            SESSION, "_refresh_challenge_observations",
            lambda *args, **kwargs: None,
        ):
            reply = SESSION.cmd_attach_challenge(
                session,
                {"cmd": "attach-challenge", "challenge_id": ticket.id,
                 "timeout": 800},
            )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("code"), "stage_incomplete")
        self.assertEqual(reply.get("stage"), "L2_frame_bound")
        self.assertEqual(reply.get("blocker"), "offscreen_box")
        self.assertEqual(reply.get("challenge_id"), ticket.id)
        self.assertNotIn("lease_grant", reply)
        current = watcher.get(ticket.id)
        self.assertEqual(current.state, "open")
        self.assertIsNone(current.lease_token)
        self.assertEqual(watcher.surface_leases(), [])

    def test_attach_without_a_target_page_issues_no_lease(self) -> None:
        page = TimelinePage(self.clock)
        watcher, ticket = self._watcher(page)
        session = make_session(page, watcher=watcher)
        session.pages = {1: TimelinePage(self.clock)}
        reply = SESSION.cmd_attach_challenge(
            session, {"cmd": "attach-challenge", "challenge_id": ticket.id}
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("error"), "challenge_page_gone")
        self.assertNotIn("lease_grant", reply)
        current = watcher.get(ticket.id)
        self.assertEqual(current.state, "open")
        self.assertIsNone(current.lease_token)
        self.assertEqual(watcher.surface_leases(), [])

    def test_attach_with_a_closed_target_page_issues_no_lease(self) -> None:
        page = TimelinePage(self.clock)
        watcher, ticket = self._watcher(page)
        page.is_closed_value = True
        session = make_session(page, watcher=watcher)
        session.pages = {1: TimelinePage(self.clock), 2: page}
        reply = SESSION.cmd_attach_challenge(
            session, {"cmd": "attach-challenge", "challenge_id": ticket.id}
        )
        self.assertFalse(reply.get("ok"), reply)
        self.assertEqual(reply.get("error"), "challenge_page_gone")
        self.assertNotIn("lease_grant", reply)
        current = watcher.get(ticket.id)
        self.assertEqual(current.state, "open")
        self.assertIsNone(current.lease_token)


if __name__ == "__main__":
    unittest.main()
