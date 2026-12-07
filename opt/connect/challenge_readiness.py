"""Layer evaluation L1-L5 for a challenge readiness wait.

:class:`ChallengeReadinessSampler` is the only browser-facing part; it reads
page frames, geometry and one serialised surface.  :func:`evaluate` is pure:
one raw :class:`ChallengeSample` in, one
:class:`committed_wait.ReadinessObservation` out.  Both are free of site rules:
a vendor host, a visible clipped box, a hydrated DOM and the mirror's own
hit/focus tests decide, never a domain or a path.

The sampler deliberately polls through the same primitives the mirror uses:
``challenge_mirror.discover_frames`` for L2/L3,
``challenge_mirror.capture_surface`` for L4 and
``challenge_mirror.input_readiness`` for L5.  A new observation therefore
cannot pass while the click path would still fail.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

try:
    import challenge_mirror as CM
    from committed_wait import (
        Lineage,
        ReadinessObservation,
        ReadinessStage,
        Sample,
        combine_fingerprint,
    )
except ImportError:  # importlib tests load the module from a path
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import challenge_mirror as CM
    from committed_wait import (
        Lineage,
        ReadinessObservation,
        ReadinessStage,
        Sample,
        combine_fingerprint,
    )

__all__ = [
    "CHALLENGE_PHASES",
    "MIN_INTERACTIVE_NODES",
    "MIN_READY_EDGE",
    "MIN_SURFACE_NODES",
    "ChallengeReadinessSampler",
    "ChallengeSample",
    "choose_visible_row",
    "evaluate",
    "geometry_blocker",
]

#: Page phases that name a challenge context (mirrors page_state/challenge_lease).
CHALLENGE_PHASES: tuple[str, ...] = (
    "interactive_challenge",
    "managed_challenge",
)

#: A committed phase here is an answer that a dormant widget marker must not
#: override.  ``ready`` is intentionally absent: an embedded widget that is
#: still appearing may already be visible as a marker on a ready document.
NON_CHALLENGE_SETTLED: tuple[str, ...] = (
    "login_wall",
    "blocked",
    "nav_error",
    "rate_limited",
)

#: Smallest visible edge of a clickable challenge frame (L3).
MIN_READY_EDGE = 32.0

#: A hydrated challenge surface needs at least this many serialised nodes and
#: one interactive target (L4).
MIN_SURFACE_NODES = 15
MIN_INTERACTIVE_NODES = 1

#: How many frames discovery may inspect per sample.
MAX_CANDIDATE_FRAMES = 20


@dataclass(frozen=True)
class ChallengeSample:
    """One raw challenge observation.  No page text, no URL, no token value."""

    phase: str | None = None
    committed: bool = False
    markers: tuple[str, ...] = ()
    iframes: tuple[str, ...] = ()
    token: bool = False
    viewport: Mapping[str, float] = field(default_factory=dict)
    frame_rows: tuple[Mapping[str, Any], ...] = ()
    frame_error: str | None = None
    surface: Mapping[str, Any] | None = None
    surface_error: str | None = None
    selected_row: Mapping[str, Any] | None = None
    input_state: Mapping[str, Any] | None = None


def _round_box(box: object) -> dict[str, float] | None:
    if not isinstance(box, Mapping):
        return None
    try:
        return {
            "x": round(float(box.get("x", 0.0)), 1),
            "y": round(float(box.get("y", 0.0)), 1),
            "w": round(float(box.get("w", 0.0)), 1),
            "h": round(float(box.get("h", 0.0)), 1),
        }
    except (TypeError, ValueError):
        return None


def _visible_rows(rows: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    visible: list[Mapping[str, Any]] = []
    for row in rows:
        box = _round_box(row.get("box"))
        if row.get("visible") is not True or box is None:
            continue
        # L3 is more than "visible": the box must be stable across the quiet
        # window and actually intersect the viewport.  ``discover_frames``
        # sets both, but a hand-built/future row must not pass on ``visible``
        # alone.
        if row.get("stable") is not True or row.get("in_viewport") is not True:
            continue
        if box["w"] < MIN_READY_EDGE or box["h"] < MIN_READY_EDGE:
            continue
        if box["x"] < 0 or box["y"] < 0:
            continue
        visible.append(row)
    return visible


def choose_visible_row(
    rows: Iterable[Mapping[str, Any]],
    *,
    frame_index: int | None = None,
) -> Mapping[str, Any] | None:
    """Best visible challenge row, optionally restricted to one frame index."""
    candidates = [
        row
        for row in _visible_rows(rows)
        if frame_index is None or row.get("frame_index") == frame_index
    ]
    if not candidates:
        return None
    # A lower frame index is the first document-order candidate; a larger
    # visible area wins only when the index is equal (stable ordering).
    return sorted(
        candidates,
        key=lambda row: (
            int(row.get("frame_index") or 0),
            -float((_round_box(row.get("box")) or {}).get("w", 0.0)),
        ),
    )[0]


def geometry_blocker(
    rows: Iterable[Mapping[str, Any]],
    *,
    frame_index: int | None = None,
) -> str:
    """Name the first missing L3 condition, without guessing a box."""
    relevant = [
        row
        for row in rows
        if frame_index is None or row.get("frame_index") == frame_index
    ]
    if not relevant:
        return "frame_not_bound"
    codes = {str(row.get("error_code") or "") for row in relevant}
    if "frame_geometry_unstable" in codes:
        return "unstable_box"
    if "frame_not_visible" in codes:
        return "offscreen_box"
    if any(row.get("stable") is not True for row in relevant):
        return "unstable_box"
    if any(row.get("in_viewport") is False for row in relevant):
        return "offscreen_box"
    for row in relevant:
        box = _round_box(row.get("box"))
        if row.get("visible") is True and box is not None:
            if box["w"] < MIN_READY_EDGE or box["h"] < MIN_READY_EDGE:
                return "box_too_small"
    if "frame_geometry_unavailable" in codes:
        return "frame_not_visible"
    if any(row.get("visible") is not True for row in relevant):
        return "frame_not_visible"
    return "box_too_small"


def _l1_detected(sample: ChallengeSample) -> bool:
    phase = sample.phase or ""
    if phase in CHALLENGE_PHASES:
        return True
    if sample.committed and phase in NON_CHALLENGE_SETTLED:
        # A committed login wall/block is not a challenge just because a
        # dormant widget iframe or marker is in the DOM.
        return False
    return bool(
        sample.markers or sample.token or sample.frame_rows
    )


def _serialisation_ok(sample: ChallengeSample) -> tuple[bool, dict[str, int]]:
    surface = sample.surface
    if not isinstance(surface, Mapping):
        return False, {"nodes": 0, "interactive": 0, "styled": 0, "opaque": 0}
    stats = CM.surface_stats(dict(surface))
    nodes = surface.get("nodes")
    if surface.get("schema") != CM.SURFACE_SCHEMA:
        return False, stats
    if not isinstance(nodes, list) or not nodes:
        return False, stats
    if surface.get("node_count") != stats["nodes"]:
        return False, stats
    if stats["styled"] <= 0:
        return False, stats
    return True, stats


def evaluate(sample: ChallengeSample) -> ReadinessObservation:
    """Evaluate one raw sample into the cumulative L1-L5 readiness model."""
    if not isinstance(sample, ChallengeSample):
        # A test module may load this module twice from a path; the class is
        # a different object but the shape is identical.  Normalise instead of
        # failing on identity.
        if not hasattr(sample, "stage") and hasattr(sample, "phase"):
            sample = ChallengeSample(
                phase=getattr(sample, "phase", None),
                committed=bool(getattr(sample, "committed", False)),
                markers=tuple(getattr(sample, "markers", ()) or ()),
                iframes=tuple(getattr(sample, "iframes", ()) or ()),
                token=bool(getattr(sample, "token", False)),
                viewport=getattr(sample, "viewport", {}) or {},
                frame_rows=tuple(getattr(sample, "frame_rows", ()) or ()),
                frame_error=getattr(sample, "frame_error", None),
                surface=getattr(sample, "surface", None),
                surface_error=getattr(sample, "surface_error", None),
                selected_row=getattr(sample, "selected_row", None),
                input_state=getattr(sample, "input_state", None),
            )
        else:
            raise TypeError("evaluate expects ChallengeSample")

    l1 = _l1_detected(sample)
    phase = sample.phase or ""
    base_detail: dict[str, Any] = {
        "phase": phase or None,
        "committed": bool(sample.committed),
        "markers": list(sample.markers),
        "token": bool(sample.token),
        "frames": len(sample.frame_rows),
    }
    if not l1:
        return ReadinessObservation(
            stage=ReadinessStage.NONE,
            blocker="not_detected",
            fingerprint=combine_fingerprint(
                "", ReadinessStage.NONE, {"phase": phase}
            ),
            parent_fingerprint="",
            detail=base_detail,
        )

    fp_l1 = combine_fingerprint(
        "",
        ReadinessStage.PAGE_PHASE,
        {
            "phase": phase,
            "markers": list(sample.markers),
            "token": bool(sample.token),
        },
    )
    if not sample.frame_rows:
        return ReadinessObservation(
            stage=ReadinessStage.PAGE_PHASE,
            blocker="frame_not_bound",
            fingerprint=fp_l1,
            parent_fingerprint="",
            detail={**base_detail, "error_code": sample.frame_error},
        )

    frame_ids = sorted(
        str(row.get("frame_id") or "") for row in sample.frame_rows
    )
    fp_l2 = combine_fingerprint(
        fp_l1,
        ReadinessStage.FRAME_BOUND,
        {"frame_ids": frame_ids},
    )
    row = choose_visible_row(sample.frame_rows)
    if row is None:
        return ReadinessObservation(
            stage=ReadinessStage.FRAME_BOUND,
            blocker=geometry_blocker(sample.frame_rows),
            fingerprint=fp_l2,
            parent_fingerprint=fp_l1,
            detail={
                **base_detail,
                "frame_ids": frame_ids,
                "error_codes": sorted(
                    {
                        str(item.get("error_code") or "")
                        for item in sample.frame_rows
                        if item.get("error_code")
                    }
                ),
            },
        )

    box = _round_box(row.get("box"))
    fp_l3 = combine_fingerprint(
        fp_l2,
        ReadinessStage.GEOMETRY_READY,
        {
            "frame_id": row.get("frame_id"),
            "box": box,
            "stable": bool(row.get("stable")),
            "depth": row.get("depth"),
        },
    )
    if sample.surface is None:
        return ReadinessObservation(
            stage=ReadinessStage.GEOMETRY_READY,
            blocker="surface_not_ready",
            fingerprint=fp_l3,
            parent_fingerprint=fp_l2,
            detail={
                **base_detail,
                "frame_id": row.get("frame_id"),
                "box": box,
                "error_code": sample.surface_error,
            },
        )

    serialised, stats = _serialisation_ok(sample)
    if not serialised:
        return ReadinessObservation(
            stage=ReadinessStage.GEOMETRY_READY,
            blocker="surface_serialization_invalid",
            fingerprint=fp_l3,
            parent_fingerprint=fp_l2,
            detail={
                **base_detail,
                "frame_id": row.get("frame_id"),
                "box": box,
                **stats,
            },
        )
    if stats["nodes"] < MIN_SURFACE_NODES:
        return ReadinessObservation(
            stage=ReadinessStage.GEOMETRY_READY,
            blocker="surface_hydrating",
            fingerprint=fp_l3,
            parent_fingerprint=fp_l2,
            detail={
                **base_detail,
                "frame_id": row.get("frame_id"),
                "box": box,
                "min_nodes": MIN_SURFACE_NODES,
                **stats,
            },
        )
    if stats["interactive"] < MIN_INTERACTIVE_NODES:
        return ReadinessObservation(
            stage=ReadinessStage.GEOMETRY_READY,
            blocker="surface_no_interactive",
            fingerprint=fp_l3,
            parent_fingerprint=fp_l2,
            detail={
                **base_detail,
                "frame_id": row.get("frame_id"),
                "box": box,
                "min_interactive": MIN_INTERACTIVE_NODES,
                **stats,
            },
        )

    surface = sample.surface
    surface_id = (
        surface.get("surface_id") if isinstance(surface, Mapping) else None
    )
    fp_l4 = combine_fingerprint(
        fp_l3,
        ReadinessStage.SURFACE_READY,
        {"surface_id": surface_id, **stats},
    )
    input_state = sample.input_state or {}
    if input_state.get("ok") is not True:
        return ReadinessObservation(
            stage=ReadinessStage.SURFACE_READY,
            blocker=str(input_state.get("blocker") or "input_not_ready"),
            fingerprint=fp_l4,
            parent_fingerprint=fp_l3,
            detail={
                **base_detail,
                "frame_id": row.get("frame_id"),
                "surface_id": surface_id,
                **stats,
                "input": {
                    key: input_state.get(key)
                    for key in ("node_id", "point", "focus_required",
                                "focused", "error_code", "hit_tag")
                    if input_state.get(key) is not None
                },
            },
        )

    fp_l5 = combine_fingerprint(
        fp_l4,
        ReadinessStage.INPUT_READY,
        {
            "node_id": input_state.get("node_id"),
            "point": input_state.get("point"),
            "focus_required": bool(input_state.get("focus_required")),
        },
    )
    return ReadinessObservation(
        stage=ReadinessStage.INPUT_READY,
        blocker=None,
        fingerprint=fp_l5,
        parent_fingerprint=fp_l4,
        detail={
            **base_detail,
            "frame_id": row.get("frame_id"),
            "surface_id": surface_id,
            **stats,
            "node_id": input_state.get("node_id"),
            "point": input_state.get("point"),
            "focus_required": bool(input_state.get("focus_required")),
            "focused": bool(input_state.get("focused")),
        },
    )


class ChallengeReadinessSampler:
    """Sample one page cheaply enough to be polled.

    ``phase_reader`` returns a mapping with ``phase``, ``committed``,
    ``markers`` and ``token``; the daemon adapts the existing phase observer
    and challenge probe to it, so L1 uses exactly the classification the rest
    of the daemon uses.  ``lineage_reader`` supplies tab/page generations; the
    frame generation is owned here and increments whenever the set of bound
    vendor frames changes (a closed box that is replaced by a grid is a new
    frame generation, never the same ready surface).
    """

    def __init__(
        self,
        page: object,
        phase_reader: Callable[[], Mapping[str, Any]],
        *,
        lineage_reader: Callable[[], Lineage] | None = None,
        frame_index: int | None = None,
        max_nodes: int = CM.MAX_NODES,
    ) -> None:
        if not callable(phase_reader):
            raise TypeError("phase_reader must be callable")
        self.page = page
        self.phase_reader = phase_reader
        self.lineage_reader = lineage_reader
        self.frame_index = frame_index
        self.max_nodes = max(1, min(800, int(max_nodes)))
        self._frame_generation = 0
        self._frame_key: tuple[tuple[str, str], ...] | None = None
        self._last: ChallengeSample | None = None

    @property
    def last(self) -> ChallengeSample | None:
        return self._last

    def lineage(self) -> Lineage:
        base = (
            self.lineage_reader()
            if self.lineage_reader is not None
            else Lineage()
        )
        return Lineage(
            tab_epoch=int(base.tab_epoch),
            page_generation=int(base.page_generation),
            frame_generation=self._frame_generation,
        )

    def _rows(self) -> tuple[tuple[Mapping[str, Any], ...], str | None, Mapping[str, float]]:
        try:
            listing = CM.discover_frames(
                self.page,
                include_hidden=True,
                max_frames=MAX_CANDIDATE_FRAMES,
            )
        except Exception as exc:  # noqa: BLE001
            return (), f"{type(exc).__name__}", {}
        rows = tuple(
            row for row in (listing.get("frames") or ()) if isinstance(row, Mapping)
        )
        viewport = listing.get("viewport")
        return rows, None, (
            viewport if isinstance(viewport, Mapping) else {}
        )

    def sample(self) -> Sample:
        phase = self.phase_reader() or {}
        rows, frame_error, viewport = self._rows()

        key = tuple(
            sorted(
                (
                    str(row.get("frame_id") or ""),
                    str(row.get("url") or ""),
                )
                for row in rows
            )
        )
        if key != self._frame_key:
            # First appearance and every later change is a new frame lineage.
            if key or self._frame_key:
                self._frame_generation += 1
            self._frame_key = key

        row = choose_visible_row(rows, frame_index=self.frame_index)
        surface: Mapping[str, Any] | None = None
        surface_error: str | None = None
        input_state: Mapping[str, Any] | None = None
        if row is not None:
            index = row.get("frame_index")
            frame = None
            try:
                frames = list(getattr(self.page, "frames", []) or [])
                if isinstance(index, int) and 0 <= index < len(frames):
                    frame = frames[index]
            except Exception:  # noqa: BLE001
                frame = None
            if frame is None:
                surface_error = "frame_not_found"
            else:
                try:
                    surface = CM.capture_surface(
                        self.page,
                        frame,
                        frame_id=str(row.get("frame_id") or f"frame-{index}"),
                        frame_index=index,
                        max_nodes=self.max_nodes,
                    )
                except CM.FrameResolutionError as exc:
                    surface_error = exc.code
                except Exception as exc:  # noqa: BLE001
                    surface_error = f"{type(exc).__name__}"
            if surface is not None:
                serialised, stats = _serialisation_ok(
                    ChallengeSample(surface=surface)
                )
                if (
                    serialised
                    and stats["nodes"] >= MIN_SURFACE_NODES
                    and stats["interactive"] >= MIN_INTERACTIVE_NODES
                ):
                    try:
                        input_state = CM.input_readiness(
                            self.page, dict(surface)
                        )
                    except Exception as exc:  # noqa: BLE001
                        input_state = {
                            "ok": False,
                            "blocker": "input_check_failed",
                            "error_code": type(exc).__name__,
                        }

        markers = tuple(
            item
            for item in (phase.get("markers") or ())
            if isinstance(item, str) and item
        )
        iframes = tuple(
            item
            for item in (phase.get("iframes") or ())
            if isinstance(item, str) and item
        )
        raw = ChallengeSample(
            phase=(
                str(phase.get("phase"))
                if isinstance(phase.get("phase"), str)
                else None
            ),
            committed=bool(phase.get("committed")),
            markers=markers,
            iframes=iframes,
            token=bool(phase.get("token")),
            viewport=viewport,
            frame_rows=rows,
            frame_error=frame_error,
            surface=surface,
            surface_error=surface_error,
            selected_row=row,
            input_state=input_state,
        )
        self._last = raw
        return Sample(raw=raw, lineage=self.lineage())
