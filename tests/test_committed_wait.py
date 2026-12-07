"""Deterministic tests for the generic committed readiness primitive.

No browser, no wall-clock sleep and no site rule.  A scripted evaluator supplies
stage/fingerprint/blocker; :class:`page_state.FakeClock` and
:class:`page_state.FakeSleeper` move time only when the wait sleeps.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any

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

S = CW.ReadinessStage
L1, L2, L3, L4, L5 = (
    S.PAGE_PHASE,
    S.FRAME_BOUND,
    S.GEOMETRY_READY,
    S.SURFACE_READY,
    S.INPUT_READY,
)


class Scripted:
    """A pure sample/evaluate pair driven by the fake clock."""

    def __init__(
        self,
        clock: Any,
        *,
        stage: Any = L5,
        fingerprint: str = "fp",
        blocker: str | None = None,
        lineage: Any | None = None,
        switching: list[tuple[float, dict[str, Any]]] | None = None,
    ) -> None:
        self.clock = clock
        self.base = {
            "stage": stage,
            "fingerprint": fingerprint,
            "blocker": blocker,
            "lineage": lineage or CW.Lineage(1, 1, 1),
        }
        self.switching = sorted(switching or [], key=lambda item: item[0])
        self.samples = 0

    def values(self) -> dict[str, Any]:
        now = self.clock.now()
        values = dict(self.base)
        for at, override in self.switching:
            if now >= at:
                values.update(override)
        return values

    def sample(self) -> Any:
        self.samples += 1
        return CW.Sample(raw=self.values(), lineage=self.values()["lineage"])

    @staticmethod
    def evaluate(raw: dict[str, Any]) -> Any:
        return CW.ReadinessObservation(
            stage=raw["stage"],
            blocker=raw["blocker"],
            fingerprint=raw["fingerprint"],
        )


def make_wait(
    clock: Any,
    sleeper: Any,
    scripted: Scripted,
    *,
    target: Any = L5,
    quiet_s: float = 0.75,
    poll_s: float = 0.25,
) -> Any:
    return CW.CommittedWait(
        scripted.sample,
        scripted.evaluate,
        target=target,
        clock=clock,
        sleeper=sleeper,
        quiet_s=quiet_s,
        poll_s=poll_s,
    )


class StageTests(unittest.TestCase):
    def test_every_fingerprint_level_contains_the_parent(self) -> None:
        first = CW.combine_fingerprint("", L1, {"phase": "interactive_challenge"})
        second = CW.combine_fingerprint(first, L2, {"frame": "frame-1"})
        third = CW.combine_fingerprint(second, L3, {"box": {"w": 520, "h": 570}})
        self.assertEqual(len({first, second, third}), 3)
        self.assertEqual(
            second,
            CW.combine_fingerprint(first, L2, {"frame": "frame-1"}),
        )
        other_parent = CW.combine_fingerprint("other", L2, {"frame": "frame-1"})
        self.assertNotEqual(second, other_parent)

    def test_stage_aliases_and_ranks(self) -> None:
        self.assertEqual(CW.coerce_stage("L3_geometry_ready"), L3)
        self.assertEqual(CW.coerce_stage("L3"), L3)
        self.assertEqual(CW.coerce_stage("geometry_ready"), L3)
        self.assertEqual(CW.stage_rank(None), 0)
        self.assertLess(CW.stage_rank(L1), CW.stage_rank(L5))
        with self.assertRaises(ValueError):
            CW.coerce_stage("L9")


class CommittedWaitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = PS.FakeClock(0.0)
        self.sleeper = PS.FakeSleeper(self.clock)

    def test_commits_only_after_the_quiet_window(self) -> None:
        scripted = Scripted(self.clock, stage=L3)
        wait = make_wait(self.clock, self.sleeper, scripted, target=L3)
        result = wait.run(deadline=5.0)
        self.assertTrue(result.ok, result)
        self.assertTrue(result.committed)
        self.assertTrue(result.ready)
        self.assertEqual(result.stage, L3)
        self.assertEqual(result.committed_elapsed_ms, 750)
        self.assertEqual(result.quiet_ms, 750)
        self.assertEqual(result.elapsed_ms, 750)
        self.assertFalse(result.deadline_exceeded)
        self.assertFalse(result.transitioning)

    def test_deadline_is_not_ok_and_reports_stage_and_blocker(self) -> None:
        scripted = Scripted(self.clock, stage=L2, blocker="offscreen_box")
        wait = make_wait(self.clock, self.sleeper, scripted)
        result = wait.run(deadline=1.0)
        self.assertFalse(result.ok)
        self.assertFalse(result.committed)
        self.assertFalse(result.ready)
        self.assertEqual(result.code, "stage_incomplete")
        self.assertTrue(result.deadline_exceeded)
        self.assertEqual(result.stage, L2)
        self.assertEqual(result.blocker, "offscreen_box")
        self.assertEqual(result.elapsed_ms, 1000)
        self.assertGreater(result.samples, 1)

    def test_a_changed_fingerprint_restarts_the_quiet_window(self) -> None:
        scripted = Scripted(
            self.clock,
            stage=L5,
            switching=[
                (0.50, {"fingerprint": "fp-2"}),
            ],
        )
        wait = make_wait(self.clock, self.sleeper, scripted)
        result = wait.run(deadline=1.25)
        # fp-1 was stable for only 0.50 s; fp-2 starts at 0.50 and commits at
        # 1.25 exactly, never at 0.75 with the old fingerprint.
        self.assertTrue(result.ok, result)
        self.assertEqual(result.committed_elapsed_ms, 1250)
        reasons = [row.reason for row in result.transitions]
        self.assertIn("fingerprint", reasons)
        self.assertEqual(reasons[-1], "committed")

    def test_a_lineage_change_restarts_the_quiet_window(self) -> None:
        scripted = Scripted(
            self.clock,
            stage=L5,
            switching=[
                (0.50, {"lineage": CW.Lineage(1, 1, 2)}),
            ],
        )
        wait = make_wait(self.clock, self.sleeper, scripted)
        result = wait.run(deadline=1.25)
        self.assertTrue(result.ok, result)
        self.assertEqual(result.committed_elapsed_ms, 1250)
        self.assertEqual(result.lineage.frame_generation, 2)
        reasons = [row.reason for row in result.transitions]
        self.assertIn("lineage", reasons)

    def test_stage_regression_is_transitioning_and_never_resolves(self) -> None:
        scripted = Scripted(
            self.clock,
            stage=L4,
            blocker="hit_test_failed",
            switching=[
                (1.00, {"stage": L1, "fingerprint": "frame-gone",
                        "blocker": "frame_not_bound"}),
            ],
        )
        wait = make_wait(self.clock, self.sleeper, scripted)
        result = wait.run(deadline=2.0)
        self.assertFalse(result.ok)
        self.assertFalse(result.committed)
        self.assertTrue(result.transitioning)
        self.assertEqual(result.stage, L1)
        self.assertEqual(result.blocker, "frame_not_bound")
        reasons = [row.reason for row in result.transitions]
        self.assertIn("regressed", reasons)

    def test_provisional_observation_is_not_committed(self) -> None:
        scripted = Scripted(self.clock, stage=L3)
        wait = make_wait(self.clock, self.sleeper, scripted, target=L3)
        result = wait.provisional()
        self.assertTrue(result.ok)
        self.assertFalse(result.committed)
        self.assertFalse(result.ready)
        self.assertTrue(result.provisional)
        self.assertEqual(result.stage, L3)
        self.assertEqual(result.samples, 1)

    def test_raise_on_timeout_carries_the_result(self) -> None:
        scripted = Scripted(self.clock, stage=L2, blocker="frame_not_visible")
        wait = make_wait(self.clock, self.sleeper, scripted)
        with self.assertRaises(CW.Timeout) as caught:
            wait.run(deadline=0.5, raise_on_timeout=True)
        self.assertFalse(caught.exception.result.ok)
        self.assertEqual(caught.exception.result.stage, L2)

    def test_cancel_returns_without_committing(self) -> None:
        scripted = Scripted(self.clock, stage=L4, blocker="surface_hydrating")
        wait = make_wait(self.clock, self.sleeper, scripted)
        result = wait.run(deadline=5.0, cancel=lambda: self.clock.now() >= 0.5)
        self.assertFalse(result.ok)
        self.assertFalse(result.committed)
        self.assertEqual(result.code, "cancelled")

    def test_transition_log_is_bounded(self) -> None:
        changes = [
            (index * 0.10, {"fingerprint": f"fp-{index}"})
            for index in range(1, 20)
        ]
        scripted = Scripted(self.clock, stage=L5, switching=changes)
        wait = CW.CommittedWait(
            scripted.sample, scripted.evaluate,
            target=L5, clock=self.clock, sleeper=self.sleeper,
            quiet_s=0.75, poll_s=0.05, capacity=5,
        )
        result = wait.run(deadline=3.0)
        self.assertTrue(result.ok, result)
        self.assertLessEqual(len(result.transitions), 5)
        self.assertEqual(result.transitions[-1].reason, "committed")

    def test_observation_fields_are_carried_into_the_result(self) -> None:
        scripted = Scripted(
            self.clock,
            stage=L5,
            fingerprint="fp-l5",
            lineage=CW.Lineage(7, 3, 2),
        )
        wait = make_wait(self.clock, self.sleeper, scripted)
        result = wait.run(deadline=2.0)
        self.assertTrue(result.ok)
        self.assertEqual(result.fingerprint, "fp-l5")
        self.assertEqual(result.lineage.as_dict(), {
            "tab_epoch": 7, "page_generation": 3, "frame_generation": 2,
        })
        self.assertEqual(result.as_dict()["stage"], "L5_input_ready")


if __name__ == "__main__":
    unittest.main()
