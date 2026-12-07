"""Generic committed-readiness primitive for layered browser observations.

The module is deliberately browser-free.  A caller supplies two callables:

* ``sample()`` returns a :class:`Sample` (the raw observation plus the
  :class:`Lineage` of tab/page/frame it belongs to);
* ``evaluate(raw)`` turns that raw observation into a
  :class:`ReadinessObservation` with a monotone stage, a blocker, a
  fingerprint and no page content.

:class:`CommittedWait` then decides *when* an observation is an answer.  A
first matching sample is only a hypothesis.  It becomes committed when the
same ``(stage, fingerprint, lineage)`` survived the quiet window ``Δ`` without
contradicting evidence.  A deadline never turns a hypothesis into an answer:
it reports ``ok=False, committed=False`` plus the last stage and blocker.

The readiness hierarchy is cumulative; every fingerprint contains the parent
fingerprint, so a change at L1 invalidates L5:

======  ======================  =====================================
Level   Stage                   Meaning
======  ======================  =====================================
L1      ``L1_page_phase``       a challenge context is on the page
L2      ``L2_frame_bound``      a vendor challenge frame is in the tree
L3      ``L3_geometry_ready``   visible viewport clip, stable box
L4      ``L4_surface_ready``    serialised, hydrated DOM surface
L5      ``L5_input_ready``      hit/focus checked input target
======  ======================  =====================================

``ReadinessStage.NONE`` is the zero level: no challenge context was observed.
It exists so a deadline can report a stage without inventing one; it is not a
readiness level.

Time and sleeping are injected (:class:`page_state.SystemClock`,
:class:`page_state.FakeClock`, :class:`page_state.SystemSleeper`), so the same
state machine runs in production and in deterministic tests without wall-clock
sleeps.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Callable, Mapping

__all__ = [
    "DEFAULT_POLL_S",
    "DEFAULT_QUIET_S",
    "MAX_TRANSITIONS",
    "CommittedWait",
    "Lineage",
    "ReadinessObservation",
    "ReadinessStage",
    "ReadinessTimeout",
    "ReadinessTransition",
    "Sample",
    "Timeout",
    "WaitResult",
    "combine_fingerprint",
    "stage_rank",
]

#: Default quiet window: the same fingerprint must survive this long.
DEFAULT_QUIET_S = 0.75

#: Default poll interval while the target is not committed.
DEFAULT_POLL_S = 0.2

#: Bound on the transition log kept per wait (no unbounded growth).
MAX_TRANSITIONS = 20


class ReadinessStage(str, Enum):
    """Cumulative readiness levels plus the explicit zero level."""

    NONE = "none"
    PAGE_PHASE = "L1_page_phase"
    FRAME_BOUND = "L2_frame_bound"
    GEOMETRY_READY = "L3_geometry_ready"
    SURFACE_READY = "L4_surface_ready"
    INPUT_READY = "L5_input_ready"


#: Ordered hierarchy.  ``stage_rank`` is the position in this tuple.
STAGES: tuple[ReadinessStage, ...] = (
    ReadinessStage.NONE,
    ReadinessStage.PAGE_PHASE,
    ReadinessStage.FRAME_BOUND,
    ReadinessStage.GEOMETRY_READY,
    ReadinessStage.SURFACE_READY,
    ReadinessStage.INPUT_READY,
)

_STAGE_BY_NAME: dict[str, ReadinessStage] = {}
for _stage in STAGES:
    _STAGE_BY_NAME[_stage.value] = _stage
    _STAGE_BY_NAME[_stage.name] = _stage
    # Short forms: "L3" and "geometry_ready".
    if _stage.value.startswith("L"):
        _STAGE_BY_NAME[_stage.value.split("_", 1)[0]] = _stage
        _STAGE_BY_NAME[_stage.value.split("_", 1)[1]] = _stage


def stage_rank(stage: "ReadinessStage | str | None") -> int:
    """Rank of a stage (0 for ``None``/``NONE``); raises on an unknown value."""
    if stage is None:
        return 0
    resolved = coerce_stage(stage)
    return STAGES.index(resolved)


def coerce_stage(value: "ReadinessStage | str") -> ReadinessStage:
    """Accept ``ReadinessStage``, ``L3_geometry_ready``, ``L3`` or short name."""
    if isinstance(value, ReadinessStage):
        return value
    if isinstance(value, str):
        stage = _STAGE_BY_NAME.get(value.strip())
        if stage is not None:
            return stage
    raise ValueError(f"unknown readiness stage: {value!r}")


@dataclass(frozen=True)
class Lineage:
    """Identity of the observation context.

    ``tab_epoch`` changes when a tab is reused for a new navigation,
    ``page_generation`` per navigation and ``frame_generation`` when the bound
    challenge frame set changes.  A committed answer from an older lineage is
    never reused.
    """

    tab_epoch: int = 0
    page_generation: int = 0
    frame_generation: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "tab_epoch": int(self.tab_epoch),
            "page_generation": int(self.page_generation),
            "frame_generation": int(self.frame_generation),
        }

    @classmethod
    def from_mapping(cls, value: object) -> "Lineage":
        if not isinstance(value, Mapping):
            return cls()
        def _int(key: str) -> int:
            raw = value.get(key)
            if isinstance(raw, bool) or not isinstance(raw, int):
                return 0
            return max(0, raw)
        return cls(
            tab_epoch=_int("tab_epoch"),
            page_generation=_int("page_generation"),
            frame_generation=_int("frame_generation"),
        )


@dataclass(frozen=True)
class Sample:
    """One raw observation plus the lineage it belongs to."""

    raw: object = None
    lineage: Lineage = field(default_factory=Lineage)


@dataclass(frozen=True)
class ReadinessObservation:
    """Evaluated readiness of one sample.

    ``stage`` is the highest *verified* level, not the target.  ``fingerprint``
    identifies the structure at that stage and contains the parent fingerprint;
    ``blocker`` names the first missing condition (``None`` when the observation
    is matched).
    """

    stage: ReadinessStage = ReadinessStage.NONE
    matched: bool = False
    fingerprint: str = ""
    parent_fingerprint: str = ""
    blocker: str | None = None
    detail: Mapping[str, Any] = field(default_factory=dict)
    transitioning: bool = False
    lineage: Lineage = field(default_factory=Lineage)
    at: float = 0.0

    def as_dict(self) -> dict[str, object]:
        return {
            "stage": self.stage.value,
            "matched": bool(self.matched),
            "fingerprint": self.fingerprint,
            "parent_fingerprint": self.parent_fingerprint,
            "blocker": self.blocker,
            "transitioning": bool(self.transitioning),
            "lineage": self.lineage.as_dict(),
            "detail": dict(self.detail),
        }


@dataclass(frozen=True)
class ReadinessTransition:
    """One boundary in the wait log; never contains page content."""

    at: float
    elapsed_ms: int
    stage: str
    blocker: str | None
    fingerprint: str
    matched: bool
    committed: bool
    transitioning: bool
    lineage: dict[str, int]
    reason: str

    def as_dict(self) -> dict[str, object]:
        return {
            "at": round(self.at, 3),
            "elapsed_ms": int(self.elapsed_ms),
            "stage": self.stage,
            "blocker": self.blocker,
            "fingerprint": self.fingerprint,
            "matched": bool(self.matched),
            "committed": bool(self.committed),
            "transitioning": bool(self.transitioning),
            "lineage": dict(self.lineage),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class WaitResult:
    """Public result of one committed wait.

    ``ok`` is ``True`` only for a committed target.  A deadline is a diagnostic
    answer: ``ok=False, committed=False`` with ``stage``/``blocker``.  There is
    deliberately no "partial ok" state.
    """

    ok: bool
    committed: bool
    stage: ReadinessStage
    blocker: str | None
    fingerprint: str
    lineage: Lineage
    quiet_ms: int
    samples: int
    target: ReadinessStage
    elapsed_ms: int
    committed_elapsed_ms: int | None = None
    deadline_exceeded: bool = False
    transitioning: bool = False
    provisional: bool = False
    code: str | None = None
    transitions: tuple[ReadinessTransition, ...] = ()

    @property
    def ready(self) -> bool:
        """The requested target was reached and committed."""
        return bool(self.ok and self.committed)

    def as_dict(self) -> dict[str, object]:
        return {
            "ok": bool(self.ok),
            "committed": bool(self.committed),
            "ready": self.ready,
            "stage": self.stage.value,
            "blocker": self.blocker,
            "fingerprint": self.fingerprint,
            "lineage": self.lineage.as_dict(),
            "quiet_ms": int(self.quiet_ms),
            "samples": int(self.samples),
            "target": self.target.value,
            "elapsed_ms": int(self.elapsed_ms),
            "committed_elapsed_ms": self.committed_elapsed_ms,
            "deadline_exceeded": bool(self.deadline_exceeded),
            "transitioning": bool(self.transitioning),
            "provisional": bool(self.provisional),
            "code": self.code,
            "transitions": [item.as_dict() for item in self.transitions],
        }


class ReadinessTimeout(TimeoutError):
    """Raised by :meth:`CommittedWait.run` with ``raise_on_timeout=True``."""

    def __init__(self, result: WaitResult) -> None:
        super().__init__("readiness deadline reached")
        self.result = result


#: Short alias kept for callers/tests that name the deadline error.
Timeout = ReadinessTimeout


def combine_fingerprint(
    parent: str,
    stage: ReadinessStage,
    parts: Mapping[str, object] | None = None,
) -> str:
    """Stable fingerprint that always contains the parent fingerprint."""
    payload = {
        "parent": parent,
        "stage": stage.value,
        "parts": dict(parts or {}),
    }
    blob = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


class CommittedWait:
    """Wait for one layered readiness stage to commit.

    ``sample`` and ``evaluate`` are pure from the caller's point of view; the
    only side effect of :meth:`run` is the injected ``sleeper`` and the
    ``on_transition`` callback.  The class keeps a bounded transition log and
    never raises on a deadline.
    """

    def __init__(
        self,
        sample: Callable[[], Sample],
        evaluate: Callable[[object], ReadinessObservation],
        *,
        target: ReadinessStage = ReadinessStage.INPUT_READY,
        clock: Any,
        sleeper: Any,
        quiet_s: float = DEFAULT_QUIET_S,
        poll_s: float = DEFAULT_POLL_S,
        capacity: int = MAX_TRANSITIONS,
        on_transition: Callable[[dict[str, object]], None] | None = None,
    ) -> None:
        if not callable(sample) or not callable(evaluate):
            raise TypeError("sample and evaluate must be callable")
        if clock is None or not callable(getattr(clock, "now", None)):
            raise TypeError("clock must provide now()")
        if sleeper is None or not callable(getattr(sleeper, "sleep", None)):
            raise TypeError("sleeper must provide sleep(seconds)")
        self.sample = sample
        self.evaluate = evaluate
        self.target = coerce_stage(target)
        self.clock = clock
        self.sleeper = sleeper
        self.quiet_s = max(0.0, float(quiet_s))
        self.poll_s = max(0.01, float(poll_s))
        self.capacity = max(1, int(capacity))
        self.on_transition = on_transition
        self._started = float(clock.now())
        self._last: ReadinessObservation | None = None
        self._last_reason = ""
        self._samples = 0
        self._candidate_fingerprint: str | None = None
        self._candidate_lineage: Lineage | None = None
        self._candidate_since: float | None = None
        self._committed = False
        self._committed_fingerprint = ""
        self._committed_at: float | None = None
        self._committed_quiet_ms = 0
        self._saw_transition = False
        self._transitions: list[ReadinessTransition] = []

    # -- observation -----------------------------------------------------
    @property
    def last(self) -> ReadinessObservation | None:
        return self._last

    @property
    def samples(self) -> int:
        return self._samples

    @property
    def committed(self) -> bool:
        return self._committed

    def _take_sample(self) -> tuple[object, Lineage]:
        value = self.sample()
        # Duck typing keeps the primitive usable when test modules load a
        # second copy of this module from a path (same shape, other class).
        if hasattr(value, "raw") and hasattr(value, "lineage"):
            return value.raw, value.lineage
        # A bare raw value is tolerated for simple callers; it carries no
        # lineage and therefore cannot distinguish an old frame from a new one.
        return value, Lineage()

    def observe(self) -> ReadinessObservation:
        """Take one sample, evaluate it and update the quiet-window state."""
        raw, lineage = self._take_sample()
        evaluated = self.evaluate(raw)
        if not all(
            hasattr(evaluated, name)
            for name in ("stage", "fingerprint", "blocker")
        ):
            raise TypeError("evaluate must return ReadinessObservation")
        now = float(self.clock.now())
        matched = stage_rank(evaluated.stage) >= stage_rank(self.target)
        previous = self._last
        regressed = (
            previous is not None
            and stage_rank(evaluated.stage) < stage_rank(previous.stage)
        )
        lineage_changed = (
            previous is not None and lineage != previous.lineage
        )
        transitioning = bool(
            evaluated.transitioning or regressed or lineage_changed
        )
        observation = replace(
            evaluated,
            matched=matched,
            lineage=lineage,
            at=now,
            transitioning=transitioning,
        )
        self._samples += 1
        self._last = observation
        if transitioning:
            self._saw_transition = True
        self._update_candidate(observation, now)
        self._record_transition(observation, now)
        return observation

    def _update_candidate(
        self, observation: ReadinessObservation, now: float
    ) -> None:
        if not observation.matched:
            self._candidate_fingerprint = None
            self._candidate_lineage = None
            self._candidate_since = None
            return
        same = (
            self._candidate_fingerprint == observation.fingerprint
            and self._candidate_lineage == observation.lineage
        )
        if not same:
            self._candidate_fingerprint = observation.fingerprint
            self._candidate_lineage = observation.lineage
            self._candidate_since = now
            return
        # A matched sample with the same fingerprint/lineage keeps the window.
        if self._candidate_since is None:
            self._candidate_since = now

    def _quiet_elapsed(self, now: float) -> float:
        if self._candidate_since is None:
            return 0.0
        return max(0.0, now - self._candidate_since)

    def _quiet_reached(self, now: float) -> bool:
        if self._candidate_since is None:
            return False
        return self._quiet_elapsed(now) + 1e-9 >= self.quiet_s

    def _mark_committed(self, now: float) -> None:
        if self._committed:
            return
        self._committed = True
        self._committed_at = now
        self._committed_fingerprint = self._candidate_fingerprint or ""
        self._committed_quiet_ms = int(round(self._quiet_elapsed(now) * 1000))
        if self._last is not None:
            self._record_transition(self._last, now, reason="committed")

    # -- transition log --------------------------------------------------
    def _record_transition(
        self,
        observation: ReadinessObservation,
        now: float,
        *,
        reason: str | None = None,
    ) -> None:
        # ``_last`` already points at ``observation``; compare with the stored
        # previous row of the log instead.
        prior_row = self._transitions[-1] if self._transitions else None
        if reason is None:
            if prior_row is None:
                reason = "observed"
            else:
                same = (
                    prior_row.stage == observation.stage.value
                    and prior_row.blocker == observation.blocker
                    and prior_row.fingerprint == observation.fingerprint
                    and prior_row.matched == observation.matched
                    and prior_row.lineage == observation.lineage.as_dict()
                    and prior_row.transitioning == observation.transitioning
                )
                if same:
                    return
                if prior_row.lineage != observation.lineage.as_dict():
                    reason = "lineage"
                elif prior_row.stage != observation.stage.value:
                    rank_now = stage_rank(observation.stage)
                    rank_before = stage_rank(coerce_stage(prior_row.stage))
                    reason = "regressed" if rank_now < rank_before else "stage"
                elif prior_row.blocker != observation.blocker:
                    reason = "blocker"
                elif prior_row.fingerprint != observation.fingerprint:
                    reason = "fingerprint"
                elif prior_row.matched != observation.matched:
                    reason = "matched"
                else:
                    reason = "transitioning"
        row = ReadinessTransition(
            at=now,
            elapsed_ms=max(0, int(round((now - self._started) * 1000))),
            stage=observation.stage.value,
            blocker=observation.blocker,
            fingerprint=observation.fingerprint,
            matched=observation.matched,
            committed=self._committed,
            transitioning=observation.transitioning,
            lineage=observation.lineage.as_dict(),
            reason=reason,
        )
        if self._transitions and self._transitions[-1] == row:
            return
        self._transitions.append(row)
        if len(self._transitions) > self.capacity:
            del self._transitions[: len(self._transitions) - self.capacity]
        if self.on_transition is not None:
            try:
                self.on_transition(row.as_dict())
            except Exception:
                # A logging callback must never break the wait.
                pass

    # -- results ---------------------------------------------------------
    def _result(
        self,
        *,
        ok: bool,
        now: float,
        deadline_exceeded: bool = False,
        provisional: bool = False,
        code: str | None = None,
    ) -> WaitResult:
        last = self._last
        blocker = None if last is None else last.blocker
        if ok and not provisional:
            # A committed target has no blocker for the requested stage.  A
            # later-level blocker (for example L5's hit test during an
            # until=surface_ready wait) stays visible in the transition log,
            # not as the answer's blocker.
            blocker = None
        if not ok and last is not None and not blocker:
            blocker = "deadline" if deadline_exceeded else "not_ready"
        # On success the reported stage is the requested target: a wait for
        # L4 must not claim L5 just because the next level happened to be
        # observable in the same sample.  The transition log keeps the
        # verified levels.  A failure reports what was actually verified.
        if ok:
            reported_stage = self.target
        else:
            reported_stage = (
                ReadinessStage.NONE if last is None else last.stage
            )
        return WaitResult(
            ok=bool(ok),
            committed=bool(ok and self._committed),
            stage=reported_stage,
            blocker=blocker,
            fingerprint=(
                "" if last is None else last.fingerprint
            ),
            lineage=Lineage() if last is None else last.lineage,
            quiet_ms=self._committed_quiet_ms if ok else int(
                round(self._quiet_elapsed(now) * 1000)
            ),
            samples=self._samples,
            target=self.target,
            elapsed_ms=max(0, int(round((now - self._started) * 1000))),
            committed_elapsed_ms=(
                None if self._committed_at is None
                else max(0, int(round((self._committed_at - self._started) * 1000)))
            ),
            deadline_exceeded=bool(deadline_exceeded),
            transitioning=bool(self._saw_transition and not ok),
            provisional=bool(provisional),
            code=code,
            transitions=tuple(self._transitions),
        )

    def provisional(self, *, code: str | None = None) -> WaitResult:
        """One observation without commitment (``until=none``)."""
        if self._last is None:
            self.observe()
        now = float(self.clock.now())
        result = self._result(
            ok=True, now=now, provisional=True, code=code
        )
        # A provisional snapshot reports what was actually observed, not the
        # target it would have waited for.
        observed = (
            ReadinessStage.NONE if self._last is None else self._last.stage
        )
        return replace(result, stage=observed, committed=False)

    def run(
        self,
        deadline: float,
        *,
        cancel: Callable[[], bool] | None = None,
        raise_on_timeout: bool = False,
    ) -> WaitResult:
        """Poll until the target commits or ``deadline`` passes.

        The sample immediately before the deadline is kept even when the quiet
        window did not finish: the result reports that stage/blocker and
        ``deadline_exceeded=True`` instead of pretending to be ready.
        """
        while True:
            self.observe()
            now = float(self.clock.now())
            if self._committed or (
                self._last is not None and self._last.matched
                and self._quiet_reached(now)
            ):
                self._mark_committed(now)
                result = self._result(ok=True, now=now)
                if raise_on_timeout and not result.ok:
                    raise ReadinessTimeout(result)
                return result
            if cancel is not None and cancel():
                result = self._result(
                    ok=False, now=now, code="cancelled"
                )
                if raise_on_timeout:
                    raise ReadinessTimeout(result)
                return result
            remaining = float(deadline) - now
            if remaining <= 0:
                result = self._result(
                    ok=False,
                    now=now,
                    deadline_exceeded=True,
                    code="stage_incomplete",
                )
                if raise_on_timeout:
                    raise ReadinessTimeout(result)
                return result
            self.sleeper.sleep(min(self.poll_s, remaining))
