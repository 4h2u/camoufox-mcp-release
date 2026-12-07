"""Context-wide challenge leases for popup/tab challenge frames (phase 2).

Phase 1 (:mod:`challenge_mirror`) turns one visible challenge iframe into a
sanitised DOM surface and maps trusted input back into it.  Phase 2 adds the
missing context: when a login wall or a form submit opens a **new tab/popup**
with a challenge, the opener page is paused for the agent, the popup is bound
to one lease, and the original flow is resumed after the human solved it.

The module is deliberately browser-free:

* :class:`ContextChallengeWatcher` keeps one ticket per detected popup, decides
  lineage from ``opener()`` plus the last action (``exact``/``epoch_window``/
  ``unlinked``), owns the state machine and the action gate.
* :class:`ChallengeTicket` is the public record (id, opener/page ids,
  generation, ``tab_epoch``, frame, phase/committed, state, expiry).
* :func:`wait_session` is the only waiting code.  It takes the watcher clock
  and a sleeper, so production uses wall time and tests use a fake clock with
  no wall-clock sleep.

Deliberate non-features: no automatic solving, no canvas/asset pipeline, no
wall-clock burn, and no page close on timeout.  A timeout or a cancel only
releases the gate; the browser keeps its popup exactly as it is.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlsplit

__all__ = [
    "CHALLENGE_PHASES",
    "ContextChallengeWatcher",
    "ChallengeTicket",
    "DEFAULT_EPOCH_WINDOW_S",
    "DEFAULT_LEASE_TTL_S",
    "DEFAULT_RESUME_RETRY_MS",
    "DEFAULT_TICKET_TTL_S",
    "FINAL_STATES",
    "GATED_COMMANDS",
    "GATE_STATES",
    "MAX_TICKETS",
    "RESUME_PHASES",
    "SETTLED_PHASES",
    "TICKET_STATES",
    "WAITING_PHASES",
    "page_key",
    "validate_mirror_url",
    "validate_viewport",
    "wait_session",
]

#: Phases that mean "a challenge is active on this page".  They are used for
#: the *ticket's own* page only; a ticket never inherits the opener's phase.
CHALLENGE_PHASES: tuple[str, ...] = ("interactive_challenge", "managed_challenge")

#: Phases without a settled answer yet.  A ``managed_challenge`` may still be
#: self-solving, ``unknown``/``navigating`` are shells.
WAITING_PHASES: tuple[str, ...] = ("navigating", "unknown", "managed_challenge")

#: Committed phases a caller may act on.  Mirrors :mod:`page_state` without
#: importing it (the lease must stay usable in a unit test that has no page).
SETTLED_PHASES: tuple[str, ...] = (
    "interactive_challenge",
    "blocked",
    "login_wall",
    "ready",
    "nav_error",
    "rate_limited",
)

#: Committed opener phases that mean the original flow can continue.  A login
#: wall, a block, a navigation error, a challenge and ``rate_limited`` are
#: settled answers but not a resume: the agent would continue in the wrong
#: document.  ``login_wall`` has an explicit opt-in on :meth:`solve`.
RESUME_PHASES: tuple[str, ...] = ("ready",)

#: Commands an agent must not send while a ticket for the opener or the
#: challenge target is active.  ``probe``, ``wait-session``, ``list-challenges``
#: and all observation commands stay allowed.
GATED_COMMANDS: frozenset[str] = frozenset(
    {
        "act",
        "center",
        "click",
        "close",
        "drag",
        "eval",
        "frame-click",
        "goto",
        "key",
        "solve-turnstile",
        "type",
    }
)

TICKET_STATES: tuple[str, ...] = (
    "detected",
    "open",
    "leased",
    "verifying",
    "resolved",
    "expired",
    "abandoned",
)

#: States that keep the opener and target gated.  ``detected`` is deliberately
#: absent: a plain popup without a challenge must not freeze the opener.
GATE_STATES: frozenset[str] = frozenset({"open", "leased", "verifying"})

FINAL_STATES: frozenset[str] = frozenset({"resolved", "expired", "abandoned"})

DEFAULT_EPOCH_WINDOW_S = 2.5
DEFAULT_TICKET_TTL_S = 120.0
DEFAULT_LEASE_TTL_S = 120.0
DEFAULT_RESUME_RETRY_MS = 250
DEFAULT_WAIT_MS = 8000
MAX_WAIT_MS = 30000
MAX_TICKETS = 8

CONFIDENCES: tuple[str, ...] = ("exact", "epoch_window", "unlinked")

_LEASE_TOKEN_RE = re.compile(r"\A[A-Za-z0-9_-]{8,128}\Z")
_FRAME_ID_RE = re.compile(r"\Aframe-[0-9]{1,4}\Z")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_FRAME_URL = 300


def page_key(page: object) -> str:
    """Stable key for a Playwright page (same rule as the session daemon)."""
    impl = getattr(page, "_impl_obj", None)
    guid = getattr(impl, "_guid", None)
    if isinstance(guid, str) and guid:
        return guid
    return f"py:{id(page)}"


def _as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value.strip()):
        return int(value.strip())
    return None


def _clean_frame(frame: object) -> dict[str, Any] | None:
    """Copy only the frame fields the lease needs; URL is capped, not trusted."""
    if not isinstance(frame, Mapping):
        return None
    frame_id = frame.get("frame_id")
    if not isinstance(frame_id, str) or not _FRAME_ID_RE.match(frame_id):
        return None
    url = frame.get("url")
    if isinstance(url, str):
        url = url[:_MAX_FRAME_URL]
    else:
        url = ""
    return {
        "frame_id": frame_id,
        "url": url,
        "visible": bool(frame.get("visible", True)),
        "in_viewport": bool(frame.get("in_viewport", True)),
    }


def validate_viewport(viewport: object) -> dict[str, int] | None:
    """Return ``{"w": int, "h": int}`` or raise ``ValueError``.

    ``None``/missing is allowed (the surface's own viewport stays authoritative)
    and returns ``None``.
    """
    if viewport is None:
        return None
    if not isinstance(viewport, Mapping):
        raise ValueError("viewport must be an object with w/h")
    width = viewport.get("w", viewport.get("width"))
    height = viewport.get("h", viewport.get("height"))
    if isinstance(width, bool) or isinstance(height, bool):
        raise ValueError("viewport w/h must be numbers")
    try:
        w = int(width)  # type: ignore[arg-type]
        h = int(height)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError("viewport w/h must be numbers") from None
    if not 1 <= w <= 10000 or not 1 <= h <= 10000:
        raise ValueError("viewport w/h must be 1..10000")
    return {"w": w, "h": h}


def validate_mirror_url(url: object) -> str:
    """Validate a loopback mirror URL and return its origin (no path/token).

    The path may contain the phase-1 16-hex server token, so it is deliberately
    not echoed back.  Credentials in the URL are rejected.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("mirror_url must be a non-empty string")
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https"):
        raise ValueError("mirror_url must use http or https")
    if parts.username or parts.password:
        raise ValueError("mirror_url must not carry credentials")
    host = (parts.hostname or "").strip().lower()
    if host not in _LOOPBACK_HOSTS:
        raise ValueError("mirror_url must be a loopback address")
    port = parts.port
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    if not 1 <= int(port) <= 65535:
        raise ValueError("mirror_url port is invalid")
    return f"{parts.scheme}://{host}:{int(port)}"


def _token_hash(token: object) -> str | None:
    if not isinstance(token, str) or not token:
        return None
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


@dataclass
class ChallengeTicket:
    """One challenge popup/tab and its lease state."""

    id: str
    context_id: str
    opener_page_id: int | None
    page_id: int
    generation: int
    tab_epoch: int
    confidence: str
    state: str
    phase: str
    committed: bool
    frame: dict[str, Any] | None
    created_at: float
    expires_at: float
    lease_token: str | None = None
    leased_at: float | None = None
    verifying_at: float | None = None
    resolved_at: float | None = None
    abandoned_at: float | None = None
    reason: str = ""
    viewport: dict[str, int] | None = None
    mirror_origin: str | None = None
    mirror_token_hash: str | None = None
    token_present: bool = False
    token_seen_at: float | None = None
    opener_phase: str | None = None
    opener_committed: bool = False
    input_events: int = 0
    _events: list[dict[str, Any]] = field(default_factory=list)

    @property
    def leased(self) -> bool:
        return self.state in ("leased", "verifying")

    @property
    def active(self) -> bool:
        return self.state in GATE_STATES

    @property
    def final(self) -> bool:
        return self.state in FINAL_STATES

    def public(self, now: float | None = None) -> dict[str, Any]:
        """Serialisable ticket without the lease token or mirror path."""
        current = time.time() if now is None else float(now)
        remaining = max(0, int(round((self.expires_at - current) * 1000)))
        return {
            "challenge_id": self.id,
            "session_id": self.context_id,
            "opener_id": self.opener_page_id,
            "page_id": self.page_id,
            "generation": self.generation,
            "tab_epoch": self.tab_epoch,
            "confidence": self.confidence,
            "state": self.state,
            "phase": self.phase,
            "committed": self.committed,
            "frame": dict(self.frame) if self.frame else None,
            "created_at": round(self.created_at, 3),
            "expires_at": round(self.expires_at, 3),
            "expires_in_ms": remaining,
            "lease": {
                "active": self.leased,
                "token_present": bool(self.lease_token),
                "viewport": dict(self.viewport) if self.viewport else None,
                "mirror_origin": self.mirror_origin,
                "mirror_token_present": bool(self.mirror_token_hash),
            },
            "token_present": bool(self.token_present),
            "input_events": self.input_events,
            "resolved_at": round(self.resolved_at, 3) if self.resolved_at else None,
            "abandoned_at": (
                round(self.abandoned_at, 3) if self.abandoned_at else None
            ),
            "reason": self.reason,
            "opener_phase": self.opener_phase,
            "opener_committed": bool(self.opener_committed),
        }

    def event(self, kind: str, at: float, **fields: Any) -> None:
        """Bounded local audit trail (ids/state only, never a page body)."""
        row = {"kind": kind, "at": round(float(at), 3), **fields}
        self._events.append(row)
        if len(self._events) > 32:
            del self._events[0]


class ContextChallengeWatcher:
    """Per-browser-context popup detector, ticket registry and action gate.

    The daemon owns page objects and page ids, feeds observations in and asks
    for a gate decision.  The watcher itself never touches Playwright.
    """

    def __init__(
        self,
        context_id: str,
        *,
        now: Callable[[], float] = time.time,
        epoch_window_s: float = DEFAULT_EPOCH_WINDOW_S,
        ticket_ttl_s: float = DEFAULT_TICKET_TTL_S,
        lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
        max_tickets: int = MAX_TICKETS,
        token_factory: Callable[[], str] | None = None,
    ) -> None:
        self.context_id = str(context_id)
        self._now = now
        self.epoch_window_s = max(0.0, float(epoch_window_s))
        self.ticket_ttl_s = max(1.0, float(ticket_ttl_s))
        self.lease_ttl_s = max(1.0, float(lease_ttl_s))
        self.max_tickets = max(1, int(max_tickets))
        self._token_factory = token_factory or (lambda: secrets.token_hex(16))
        self._tickets: list[ChallengeTicket] = []
        self._pages: dict[int, object] = {}
        self._page_keys: dict[str, int] = {}
        self._epochs: dict[int, int] = {}
        self._generations: dict[int, int] = {}
        self._states: dict[int, dict[str, Any]] = {}
        self._last_action: dict[int, dict[str, Any]] = {}
        self._closed: set[int] = set()
        self._bound: set[int] = set()
        # Same-page phase-1 leases: challenge-surface issues one per rendered
        # surface so challenge-input stays token-bound without a popup ticket.
        self._surface_leases: dict[str, dict[str, Any]] = {}
        self.last_resumed: dict[str, Any] | None = None
        self._sequence = 0

    # -- clock -----------------------------------------------------------
    def now(self) -> float:
        return float(self._now())

    def _new_id(self) -> str:
        self._sequence += 1
        return f"ch-{self._sequence:04d}-{secrets.token_hex(3)}"

    # -- pages -----------------------------------------------------------
    def bind_page(self, page_id: int, page: object) -> bool:
        """Register a page; ``True`` when it was not known before."""
        pid = int(page_id)
        self._pages[pid] = page
        self._page_keys[page_key(page)] = pid
        self._epochs.setdefault(pid, 0)
        self._generations.setdefault(pid, 1)
        self._states.setdefault(
            pid,
            {"phase": "unknown", "committed": False, "generation": 1,
             "closed": False, "updated_at": self.now()},
        )
        first = pid not in self._bound
        self._bound.add(pid)
        return first

    def page_id_for(self, page: object) -> int | None:
        return self._page_keys.get(page_key(page))

    def page(self, page_id: int | None) -> object | None:
        return None if page_id is None else self._pages.get(int(page_id))

    def page_closed(self, page_id: int) -> None:
        pid = int(page_id)
        self._closed.add(pid)
        state = self._states.setdefault(
            pid,
            {"phase": "unknown", "committed": False, "generation": 1,
             "closed": True, "updated_at": self.now()},
        )
        state["closed"] = True

    def is_closed(self, page_id: int) -> bool:
        return int(page_id) in self._closed

    # -- lineage ---------------------------------------------------------
    def note_action(
        self, page_id: int, action: str, *, at: float | None = None
    ) -> None:
        """Remember the last agent action on a page (popup trigger evidence)."""
        pid = int(page_id)
        moment = self.now() if at is None else float(at)
        self._last_action[pid] = {
            "action": str(action)[:40],
            "epoch": int(self._epochs.get(pid, 0)),
            "at": moment,
        }

    def note_navigation(
        self,
        page_id: int,
        *,
        generation: int | None = None,
        at: float | None = None,
    ) -> int:
        """One tab epoch per *successful* navigation.

        ``generation`` is the phase observer's generation after that
        navigation; it keeps the watcher baseline aligned with the real page.
        A failed navigation must not call this (see the daemon's ``goto``
        success path).
        """
        pid = int(page_id)
        self._epochs[pid] = int(self._epochs.get(pid, 0)) + 1
        current_generation = int(self._generations.get(pid, 1))
        if generation is None:
            self._generations[pid] = current_generation + 1
        else:
            self._generations[pid] = max(current_generation, int(generation))
        state = self._states.setdefault(pid, {})
        state.update(
            {
                "phase": "navigating",
                "committed": False,
                "generation": self._generations[pid],
                "updated_at": self.now() if at is None else float(at),
            }
        )
        return self._epochs[pid]

    def page_epoch(self, page_id: int) -> int:
        """Current tab epoch of a page (0 for an unknown page)."""
        return int(self._epochs.get(int(page_id), 0))

    # -- same-page surface leases ----------------------------------------
    def _prune_surface_leases(self) -> None:
        moment = self.now()
        for token, entry in list(self._surface_leases.items()):
            if moment >= float(entry["expires_at"]):
                del self._surface_leases[token]

    def issue_surface_lease(
        self,
        page_id: object,
        surface_id: object,
        *,
        frame_id: object = None,
        ttl_s: float | None = None,
    ) -> str | None:
        """Issue/reuse a token for one same-page challenge surface.

        This is the phase-1 compatibility path: a challenge iframe in the
        current tab has no popup ticket, so ``challenge-surface`` grants a
        local token bound to ``(page_id, surface_id)``. The token is not a
        popup lease and does not gate the page.
        """
        pid = _as_int(page_id)
        if pid is None:
            return None
        if not isinstance(surface_id, str) or not surface_id:
            return None
        # A page with an active popup ticket must not get a second, ticketless
        # input path. The popup lease from attach-challenge is the only way in.
        if self.active_ticket_for_page(pid) is not None:
            return None
        self._prune_surface_leases()
        for token, entry in self._surface_leases.items():
            if entry["page_id"] == pid and entry["surface_id"] == surface_id:
                return token
        token = self._token_factory()
        while token in self._surface_leases:
            token = self._token_factory()
        moment = self.now()
        ttl = self.lease_ttl_s if ttl_s is None else max(1.0, float(ttl_s))
        self._surface_leases[token] = {
            "page_id": pid,
            "surface_id": surface_id,
            "frame_id": str(frame_id)[:40] if frame_id else None,
            "issued_at": moment,
            "expires_at": moment + ttl,
        }
        return token

    def active_ticket_for_page(self, page_id: object) -> "ChallengeTicket | None":
        """The gating ticket whose challenge target is *page_id*, if any."""
        pid = _as_int(page_id)
        if pid is None:
            return None
        for ticket in self.active_tickets():
            if ticket.page_id == pid:
                return ticket
        return None

    def surface_leases(self) -> list[dict[str, Any]]:
        """Public metadata of live same-page leases; never the token."""
        self._prune_surface_leases()
        moment = self.now()
        return [
            {
                "page_id": entry["page_id"],
                "surface_id": entry["surface_id"],
                "frame_id": entry["frame_id"],
                "expires_in_ms": max(
                    0, int(round((float(entry["expires_at"]) - moment) * 1000))
                ),
                "scope": "surface",
            }
            for entry in self._surface_leases.values()
        ]

    def _recent_action_candidates(self, now: float) -> list[int]:
        out: list[int] = []
        for pid, action in self._last_action.items():
            if pid not in self._pages or pid in self._closed:
                continue
            if int(action.get("epoch", 0)) != int(self._epochs.get(pid, 0)):
                continue
            if now - float(action.get("at", 0.0)) <= self.epoch_window_s:
                out.append(pid)
        return out

    def page_opened(
        self,
        page_id: int,
        *,
        opener_page_id: int | None = None,
        at: float | None = None,
    ) -> ChallengeTicket:
        """Create the ticket for a new page, resolving its lineage once."""
        pid = int(page_id)
        moment = self.now() if at is None else float(at)
        existing = self._ticket_for_page(pid)
        if existing is not None:
            return existing
        page = self._pages.get(pid)
        if opener_page_id is None and page is not None:
            try:
                raw_opener = page.opener()  # type: ignore[attr-defined]
            except Exception:
                raw_opener = None
            if raw_opener is not None:
                candidate = self.page_id_for(raw_opener)
                if candidate is not None and candidate != pid:
                    opener_page_id = candidate
        if opener_page_id is not None:
            opener_page_id = int(opener_page_id)
            action = self._last_action.get(opener_page_id)
            current_epoch = int(self._epochs.get(opener_page_id, 0))
            if (
                action is not None
                and int(action.get("epoch", -1)) == current_epoch
                and moment - float(action.get("at", 0.0)) <= self.epoch_window_s
            ):
                confidence = "exact"
            else:
                confidence = "epoch_window"
        else:
            candidates = [
                candidate
                for candidate in self._recent_action_candidates(moment)
                if candidate != pid
            ]
            if len(candidates) == 1:
                opener_page_id = candidates[0]
                confidence = "epoch_window"
            else:
                confidence = "unlinked"
        ticket = ChallengeTicket(
            id=self._new_id(),
            context_id=self.context_id,
            opener_page_id=opener_page_id,
            page_id=pid,
            generation=int(self._generations.get(pid, 1)),
            # The ticket's tab epoch belongs to the *target* page. The opener
            # epoch above only decides lineage; storing it here made a later
            # real observation look stale.
            tab_epoch=int(self._epochs.get(pid, 0)),
            confidence=confidence,
            state="detected",
            phase="unknown",
            committed=False,
            frame=None,
            created_at=moment,
            expires_at=moment + self.ticket_ttl_s,
        )
        ticket.event("detected", moment, confidence=confidence,
                     opener=opener_page_id)
        self._tickets.append(ticket)
        # A new popup starts a new handoff; the previous resume is history, not
        # an answer for this cycle.
        self.last_resumed = None
        self._trim()
        return ticket

    def _trim(self) -> None:
        while len(self._tickets) > self.max_tickets:
            for index, ticket in enumerate(self._tickets):
                if ticket.final:
                    del self._tickets[index]
                    break
            else:
                # Evicting a live ticket must release its gate explicitly; the
                # popup itself stays open (this is not a close/burn path).
                victim = self._tickets[0]
                moment = self.now()
                victim.state = "abandoned"
                victim.abandoned_at = moment
                victim.reason = "evicted"
                victim.event("evicted", moment)
                del self._tickets[0]

    # -- observation -----------------------------------------------------
    def observe_page(
        self,
        page_id: int,
        *,
        phase: str | None = None,
        committed: bool | None = None,
        generation: int | None = None,
        tab_epoch: int | None = None,
        frames: Iterable[Mapping[str, Any]] | None = None,
        frame: Mapping[str, Any] | None = None,
        token_present: bool | None = None,
        closed: bool = False,
    ) -> dict[str, Any]:
        """Feed one observation of the ticket page (never the opener's phase).

        An observation with an older ``generation`` or ``tab_epoch`` than the
        ticket is rejected as ``stale`` and changes nothing.
        """
        pid = int(page_id)
        moment = self.now()
        ticket = self._ticket_for_page(pid)
        # Staleness is checked before anything is stored: a late event from an
        # older navigation must not update the current ticket.
        current_generation = int(self._generations.get(pid, 1))
        current_epoch = int(self._epochs.get(pid, 0))
        if generation is not None and int(generation) < current_generation:
            return {"ok": False, "stale": True, "reason": "generation",
                    "page_id": pid, "challenge_id": ticket.id if ticket else None}
        if tab_epoch is not None:
            observed_epoch = int(tab_epoch)
            ticket_floor = ticket.tab_epoch if ticket is not None else 0
            # The ticket's own baseline and the page's current navigation epoch
            # both reject a late event from an older document.
            if observed_epoch < ticket_floor or observed_epoch < current_epoch:
                return {"ok": False, "stale": True, "reason": "tab_epoch",
                        "page_id": pid,
                        "challenge_id": ticket.id if ticket else None}
        if generation is not None:
            self._generations[pid] = max(current_generation, int(generation))
        state = self._states.setdefault(
            pid,
            {"phase": "unknown", "committed": False, "generation": 1,
             "closed": False, "updated_at": moment},
        )
        if phase is not None:
            state["phase"] = str(phase)[:40]
        if committed is not None:
            state["committed"] = bool(committed)
        state["generation"] = self._generations.get(pid, 1)
        state["closed"] = bool(closed or pid in self._closed)
        state["updated_at"] = moment
        if closed:
            self._closed.add(pid)
        if ticket is None or ticket.final:
            return {"ok": True, "stale": False, "page_id": pid,
                    "challenge_id": None, "state": None}
        if generation is not None and int(generation) > ticket.generation:
            # A new document replaced the challenge: a token seen in the old
            # document is not evidence for this one.
            ticket.token_present = False
            ticket.token_seen_at = None
        ticket.generation = int(self._generations.get(pid, 1))
        if tab_epoch is not None and int(tab_epoch) > ticket.tab_epoch:
            ticket.tab_epoch = int(tab_epoch)
        if token_present is not None:
            ticket.token_present = bool(token_present)
            if ticket.token_present:
                ticket.token_seen_at = moment
        chosen = self._choose_frame(frames, frame)
        if frames is not None or frame is not None:
            ticket.frame = chosen
        current_phase = str(state.get("phase") or "unknown")
        current_committed = bool(state.get("committed"))
        ticket.phase = current_phase
        ticket.committed = current_committed
        if (
            ticket.state == "detected"
            and ticket.frame is not None
            and current_committed
            and current_phase in CHALLENGE_PHASES
        ):
            ticket.state = "open"
            ticket.event("open", moment, phase=current_phase,
                         frame=ticket.frame.get("frame_id"))
        elif ticket.state == "detected" and current_committed:
            ticket.event("observed", moment, phase=current_phase)
        return {
            "ok": True,
            "stale": False,
            "page_id": pid,
            "challenge_id": ticket.id,
            "state": ticket.state,
            "phase": ticket.phase,
            "committed": ticket.committed,
            "frame": dict(ticket.frame) if ticket.frame else None,
            "token_present": ticket.token_present,
        }

    @staticmethod
    def _choose_frame(
        frames: Iterable[Mapping[str, Any]] | None,
        frame: Mapping[str, Any] | None,
    ) -> dict[str, Any] | None:
        candidates: list[Mapping[str, Any]] = []
        if frames is not None:
            candidates.extend(frames)
        if frame is not None:
            candidates.append(frame)
        cleaned = [item for item in (_clean_frame(item) for item in candidates) if item]
        if not cleaned:
            return None
        for item in cleaned:
            if item.get("visible") and item.get("in_viewport"):
                return item
        return cleaned[0]

    def page_state(self, page_id: int | None) -> dict[str, Any]:
        if page_id is None:
            return {"phase": None, "committed": False, "settled": False,
                    "ready": False, "generation": None, "closed": False}
        pid = int(page_id)
        state = self._states.get(pid) or {}
        phase = state.get("phase")
        committed = bool(state.get("committed"))
        settled = bool(
            committed and isinstance(phase, str) and phase in SETTLED_PHASES
        )
        return {
            "page_id": pid,
            "phase": phase,
            "committed": committed,
            "settled": settled,
            "ready": bool(settled and phase == "ready"),
            "generation": self._generations.get(pid),
            "closed": self.is_closed(pid),
        }

    # -- tickets ---------------------------------------------------------
    def tickets(
        self, *, include_final: bool = False, opener_id: int | None = None
    ) -> list[ChallengeTicket]:
        self.expire_due()
        out = [
            ticket
            for ticket in self._tickets
            if (include_final or not ticket.final)
            and (
                opener_id is None
                or ticket.opener_page_id == int(opener_id)
                or ticket.page_id == int(opener_id)
            )
        ]
        return out

    def get(self, challenge_id: object) -> ChallengeTicket | None:
        if not isinstance(challenge_id, str) or not challenge_id:
            return None
        for ticket in self._tickets:
            if ticket.id == challenge_id:
                return ticket
        return None

    def _ticket_for_page(self, page_id: int) -> ChallengeTicket | None:
        for ticket in reversed(self._tickets):
            if ticket.page_id == int(page_id) and not ticket.final:
                return ticket
        return None

    def active_tickets(self, opener_id: int | None = None) -> list[ChallengeTicket]:
        return [
            ticket
            for ticket in self.tickets(opener_id=opener_id)
            if ticket.state in GATE_STATES
        ]

    def has_unopened(self) -> bool:
        return any(
            ticket.state == "detected" and ticket.frame is None
            for ticket in self._tickets
        )

    # -- gate ------------------------------------------------------------
    def gate(self, command: object, page_id: int | None) -> dict[str, Any] | None:
        """``challenge_active`` when *command* targets an active ticket page."""
        if not isinstance(command, str) or command not in GATED_COMMANDS:
            return None
        if page_id is None:
            return None
        self.expire_due()
        matches = [
            ticket
            for ticket in self._tickets
            if ticket.state in GATE_STATES
            and page_id in (ticket.page_id, ticket.opener_page_id)
        ]
        if not matches:
            return None
        first = matches[0]
        return {
            "ok": False,
            "error": "challenge_active",
            "challenge_id": first.id,
            "challenge_ids": [ticket.id for ticket in matches],
            "challenge_state": first.state,
            "page_id": int(page_id),
            "opener_id": first.opener_page_id,
            "target_page_id": first.page_id,
            "human_required": True,
            "detail": (
                "a challenge popup is active; use wait-session/list-challenges, "
                "attach-challenge and challenge-input with its lease"
            ),
        }

    def check_input(
        self,
        page_id: object,
        lease_token: object,
        challenge_id: object = None,
        surface_id: object = None,
    ) -> dict[str, Any] | None:
        """Validate a ``challenge-input`` call; ``None`` means allowed."""
        pid = _as_int(page_id)
        if pid is None:
            return {"ok": False, "error": "page_id_required",
                    "detail": "challenge-input requires an explicit page id"}
        self.expire_due()
        if not isinstance(lease_token, str) or not lease_token:
            return {"ok": False, "error": "challenge_lease_required",
                    "page_id": pid,
                    "detail": "challenge-input requires the lease_token of an "
                              "attached challenge"}
        for ticket in self._tickets:
            if ticket.state not in ("leased", "verifying"):
                continue
            if ticket.lease_token and hmac.compare_digest(
                ticket.lease_token, lease_token
            ):
                if ticket.page_id != pid:
                    return {
                        "ok": False,
                        "error": "challenge_page_mismatch",
                        "challenge_id": ticket.id,
                        "page_id": pid,
                        "expected_page_id": ticket.page_id,
                        "detail": "the lease belongs to another page",
                    }
                if challenge_id is not None and ticket.id != challenge_id:
                    return {
                        "ok": False,
                        "error": "challenge_id_mismatch",
                        "challenge_id": ticket.id,
                        "requested_challenge_id": challenge_id,
                    }
                return None
        active = self.active_ticket_for_page(pid)
        if active is not None:
            # Surface leases are only for pages without a popup ticket. With an
            # active ticket, a stale surface token must not become a bypass.
            return {
                "ok": False,
                "error": "challenge_lease_required",
                "challenge_id": active.id,
                "page_id": pid,
                "state": active.state,
                "detail": (
                    "this page has an active challenge ticket; use the "
                    "attach-challenge lease instead of a surface lease"
                ),
            }
        surface = self._surface_leases.get(lease_token)
        if surface is not None:
            self._prune_surface_leases()
            surface = self._surface_leases.get(lease_token)
        if surface is not None:
            if int(surface["page_id"]) != pid:
                return {
                    "ok": False,
                    "error": "challenge_page_mismatch",
                    "page_id": pid,
                    "expected_page_id": int(surface["page_id"]),
                    "scope": "surface",
                    "detail": "the surface lease belongs to another page",
                }
            if not isinstance(surface_id, str) or not surface_id:
                return {
                    "ok": False,
                    "error": "challenge_surface_required",
                    "page_id": pid,
                    "scope": "surface",
                    "detail": "a surface lease requires the rendered surface_id",
                }
            if not hmac.compare_digest(str(surface["surface_id"]), surface_id):
                return {
                    "ok": False,
                    "error": "challenge_surface_mismatch",
                    "page_id": pid,
                    "scope": "surface",
                    "detail": "surface_id does not match the leased surface",
                }
            return None
        return {"ok": False, "error": "challenge_lease_invalid", "page_id": pid,
                "detail": "lease token is unknown or no longer active"}

    # -- lease lifecycle -------------------------------------------------
    def attach(
        self,
        ticket_id: object = None,
        *,
        page_id: int | None = None,
        lease_token: object = None,
        mirror_url: object = None,
        mirror_token: object = None,
        viewport: object = None,
    ) -> dict[str, Any]:
        """Bind one open ticket (FIFO default) to a lease and mirror viewport."""
        self.expire_due()
        ticket = self.get(ticket_id)
        if ticket is None and page_id is not None:
            candidates = [
                item for item in self.active_tickets()
                if item.page_id == int(page_id)
            ]
            ticket = candidates[0] if candidates else None
        if ticket is None:
            candidates = [
                item for item in self.tickets() if item.state == "open"
            ]
            ticket = candidates[0] if candidates else None
        if ticket is None:
            return {"ok": False, "error": "challenge_not_found",
                    "detail": "no open challenge ticket"}
        if ticket.final:
            return {"ok": False, "error": "challenge_finished",
                    "challenge_id": ticket.id, "state": ticket.state}
        if page_id is not None and int(page_id) != ticket.page_id:
            return {"ok": False, "error": "challenge_page_mismatch",
                    "challenge_id": ticket.id,
                    "expected_page_id": ticket.page_id,
                    "page_id": int(page_id)}
        if ticket.confidence == "unlinked":
            return {"ok": False, "error": "challenge_unlinked",
                    "challenge_id": ticket.id,
                    "detail": "popup has no opener evidence; attach is refused"}
        if ticket.state == "detected":
            return {"ok": False, "error": "challenge_not_open",
                    "challenge_id": ticket.id,
                    "detail": "no committed challenge frame observed yet"}
        if ticket.state == "leased" or ticket.state == "verifying":
            if isinstance(lease_token, str) and ticket.lease_token and (
                hmac.compare_digest(ticket.lease_token, lease_token)
            ):
                return {
                    "ok": True,
                    "challenge_id": ticket.id,
                    # Deliberately not named `*token`: the reply passes through
                    # `redact_obj`, which would blank a site-credential-looking
                    # key before the caller ever sees it. The capability is
                    # passed back as `lease_token` to challenge-input.
                    "lease_grant": ticket.lease_token,
                    "page_id": ticket.page_id,
                    "opener_id": ticket.opener_page_id,
                    "state": ticket.state,
                    "expires_at": round(ticket.expires_at, 3),
                    "frame": dict(ticket.frame) if ticket.frame else None,
                    "viewport": dict(ticket.viewport) if ticket.viewport else None,
                    "mirror_origin": ticket.mirror_origin,
                    "idempotent": True,
                }
            other = ticket
            return {
                "ok": False,
                "error": "challenge_already_leased",
                "challenge_id": other.id,
                "page_id": other.page_id,
                "detail": "another challenge ticket already holds the lease",
            }
        occupied = [
            item for item in self._tickets
            if item.leased and item.id != ticket.id
        ]
        if occupied:
            return {
                "ok": False,
                "error": "challenge_already_leased",
                "challenge_id": occupied[0].id,
                "page_id": occupied[0].page_id,
                "requested_challenge_id": ticket.id,
                "detail": "only one challenge may be leased at a time",
            }
        if lease_token is None:
            token = self._token_factory()
        else:
            if not isinstance(lease_token, str) or not _LEASE_TOKEN_RE.match(
                lease_token
            ):
                return {"ok": False, "error": "bad_lease_token",
                        "challenge_id": ticket.id,
                        "detail": "lease_token must be 8..128 [A-Za-z0-9_-]"}
            token = lease_token
        try:
            canonical = validate_viewport(viewport)
        except ValueError as exc:
            return {"ok": False, "error": "bad_viewport",
                    "challenge_id": ticket.id, "detail": str(exc)}
        origin = None
        if mirror_url is not None:
            try:
                origin = validate_mirror_url(mirror_url)
            except ValueError as exc:
                return {"ok": False, "error": "mirror_url_not_loopback",
                        "challenge_id": ticket.id, "detail": str(exc)}
        moment = self.now()
        ticket.state = "leased"
        ticket.lease_token = token
        ticket.leased_at = moment
        ticket.expires_at = max(ticket.expires_at, moment + self.lease_ttl_s)
        ticket.viewport = canonical
        ticket.mirror_origin = origin
        ticket.mirror_token_hash = _token_hash(mirror_token)
        ticket.event("leased", moment, mirror=origin, viewport=canonical)
        return {
            "ok": True,
            "challenge_id": ticket.id,
            "lease_grant": token,
            "page_id": ticket.page_id,
            "opener_id": ticket.opener_page_id,
            "state": ticket.state,
            "expires_at": round(ticket.expires_at, 3),
            "frame": dict(ticket.frame) if ticket.frame else None,
            "viewport": dict(ticket.viewport) if ticket.viewport else None,
            "mirror_origin": ticket.mirror_origin,
            "confidence": ticket.confidence,
            "human_required": True,
        }

    def unlease(self, ticket_id: object, *, reason: str = "") -> None:
        """Return a leased ticket to ``open`` (failed mirror binding)."""
        ticket = self.get(ticket_id)
        if ticket is None or ticket.final:
            return
        if ticket.state in ("leased", "verifying"):
            ticket.state = "open"
            ticket.lease_token = None
            ticket.leased_at = None
            ticket.viewport = None
            ticket.mirror_origin = None
            ticket.mirror_token_hash = None
            ticket.reason = reason[:120]
            ticket.event("unleased", self.now(), reason=ticket.reason)

    def note_input(self, page_id: int) -> None:
        ticket = self._ticket_for_page(int(page_id))
        if ticket is not None and ticket.state == "leased":
            ticket.state = "verifying"
            ticket.verifying_at = self.now()
            ticket.event("verifying", self.now())
        if ticket is not None and ticket.state == "verifying":
            ticket.input_events += 1

    def solve(
        self,
        ticket_id: object,
        *,
        lease_token: object = None,
        target_phase: str | None = None,
        target_committed: bool = False,
        token_present: bool | None = None,
        popup_closed: bool = False,
        opener_phase: str | None = None,
        opener_committed: bool = False,
        allow_login_wall: bool = False,
    ) -> dict[str, Any]:
        """Resolve a ticket only on fresh target *and* opener evidence.

        The opener must be committed **ready**: a login wall, a block, a
        navigation error, a challenge or a rate-limited page is not a resume.
        ``allow_login_wall=True`` is the explicit opt-in for flows that
        deliberately continue on a login wall.
        """
        self.expire_due()
        ticket = self.get(ticket_id)
        if ticket is None:
            return {"ok": False, "error": "challenge_not_found"}
        if ticket.final:
            return {"ok": False, "error": "challenge_finished",
                    "challenge_id": ticket.id, "state": ticket.state,
                    "resolved": ticket.state == "resolved",
                    "resumed": ticket.state == "resolved"}
        if ticket.leased:
            if not isinstance(lease_token, str) or not ticket.lease_token or not (
                hmac.compare_digest(ticket.lease_token, lease_token)
            ):
                return {"ok": False, "error": "challenge_lease_invalid",
                        "challenge_id": ticket.id,
                        "detail": "solved requires the active lease_token"}
        moment = self.now()
        if target_phase is not None:
            ticket.phase = str(target_phase)[:40]
            ticket.committed = bool(target_committed)
        conditions: dict[str, bool] = {}
        if popup_closed:
            conditions["target_left"] = True
        else:
            conditions["target_left"] = bool(
                target_committed
                and ticket.phase
                and ticket.phase not in CHALLENGE_PHASES
                and ticket.phase not in WAITING_PHASES
            )
        if token_present is not None:
            # A fresh probe is authoritative in both directions: a token that
            # disappeared must not resolve an old challenge.
            ticket.token_present = bool(token_present)
            if ticket.token_present:
                if ticket.token_seen_at is None:
                    ticket.token_seen_at = moment
            else:
                ticket.token_seen_at = None
        conditions["token_present"] = bool(ticket.token_present)
        conditions["popup_closed"] = bool(popup_closed)
        resumable = RESUME_PHASES + (
            ("login_wall",) if allow_login_wall is True else ()
        )
        conditions["opener_resumed"] = bool(
            opener_committed and opener_phase and opener_phase in resumable
        )
        ticket.opener_phase = opener_phase
        ticket.opener_committed = bool(opener_committed)
        missing = [
            code
            for code, ok in (
                ("target_challenge_active", conditions["target_left"]),
                ("challenge_token_missing", conditions["token_present"]),
                ("popup_open", conditions["popup_closed"]),
                ("opener_not_resumed", conditions["opener_resumed"]),
            )
            if not ok
        ]
        reply: dict[str, Any] = {
            "challenge_id": ticket.id,
            "page_id": ticket.page_id,
            "opener_id": ticket.opener_page_id,
            "target_phase": ticket.phase,
            "target_committed": ticket.committed,
            "token_present": conditions["token_present"],
            "popup_closed": conditions["popup_closed"],
            "opener_phase": opener_phase,
            "opener_committed": bool(opener_committed),
            "gate_open": not missing,
        }
        if missing:
            if ticket.state in ("open", "leased"):
                ticket.state = "verifying"
                ticket.verifying_at = moment
            ticket.event("solve_incomplete", moment, missing=missing)
            reply["resolved"] = False
            reply["reason"] = missing[0]
            if "opener_not_resumed" in missing:
                reply["retry_after_ms"] = DEFAULT_RESUME_RETRY_MS
            return {"ok": False, "error": "challenge_not_resolved",
                    "state": ticket.state, "missing": missing,
                    "resumed": False, **reply}
        ticket.state = "resolved"
        ticket.resolved_at = moment
        ticket.event("resolved", moment, phase=ticket.phase)
        self.last_resumed = {
            "challenge_id": ticket.id,
            "opener_id": ticket.opener_page_id,
            "page_id": ticket.page_id,
            "resumed_at": round(moment, 3),
            "target_phase": ticket.phase,
            "opener_phase": opener_phase,
            "opener_committed": bool(opener_committed),
        }
        return {
            "ok": True,
            "state": "resolved",
            "resolved": True,
            "resumed": True,
            "resumed_at": round(moment, 3),
            "save_context_state_required": False,
            "resume_mode": "same_context",
            **reply,
        }

    def cancel(
        self,
        ticket_id: object,
        *,
        reason: str = "",
        lease_token: object = None,
    ) -> dict[str, Any]:
        """Abandon a ticket without closing the popup or burning the host."""
        self.expire_due()
        ticket = self.get(ticket_id)
        if ticket is None:
            return {"ok": False, "error": "challenge_not_found"}
        if ticket.final:
            return {
                "ok": True,
                "challenge_id": ticket.id,
                "state": ticket.state,
                "closed": False,
                "burned": False,
                "idempotent": True,
            }
        if ticket.leased:
            # Only the lease holder may release a live lease. An expired ticket
            # is already final above and needs no token.
            if not isinstance(lease_token, str) or not lease_token:
                return {"ok": False, "error": "challenge_lease_required",
                        "challenge_id": ticket.id,
                        "detail": "cancel requires the active lease_token"}
            if not ticket.lease_token or not hmac.compare_digest(
                ticket.lease_token, lease_token
            ):
                return {"ok": False, "error": "challenge_lease_invalid",
                        "challenge_id": ticket.id}
        ticket.state = "abandoned"
        ticket.abandoned_at = self.now()
        ticket.reason = str(reason)[:120]
        ticket.event("abandoned", self.now(), reason=ticket.reason)
        return {
            "ok": True,
            "challenge_id": ticket.id,
            "page_id": ticket.page_id,
            "opener_id": ticket.opener_page_id,
            "state": "abandoned",
            "closed": False,
            "burned": False,
            "reason": ticket.reason,
        }

    def dismiss(
        self,
        ticket_id: object,
        *,
        reason: str = "",
        lease_token: object = None,
    ) -> dict[str, Any]:
        return self.cancel(
            ticket_id, reason=reason or "dismissed", lease_token=lease_token
        )

    def expire_due(self) -> list[str]:
        """Expire overdue tickets; never closes a page and never burns a host."""
        self._prune_surface_leases()
        moment = self.now()
        expired: list[str] = []
        for ticket in self._tickets:
            if ticket.final or moment < ticket.expires_at:
                continue
            ticket.state = "expired"
            ticket.reason = "timeout"
            ticket.event("expired", moment)
            expired.append(ticket.id)
        return expired

    def public_tickets(
        self,
        *,
        include_final: bool = False,
        opener_id: int | None = None,
    ) -> list[dict[str, Any]]:
        moment = self.now()
        return [
            ticket.public(moment)
            for ticket in self.tickets(
                include_final=include_final, opener_id=opener_id
            )
        ]


def _evaluate_wait(
    watcher: ContextChallengeWatcher,
    *,
    for_: str,
    opener_id: int | None,
    started: float,
) -> dict[str, Any] | None:
    """Return a final reply for the current state, or ``None`` to keep waiting."""
    elapsed = max(0, int(round((watcher.now() - started) * 1000)))
    pending = watcher.active_tickets(opener_id=opener_id)
    if for_ == "challenge":
        if pending:
            first = pending[0]
            return {
                "ok": True,
                "for": for_,
                "challenge_pending": True,
                "ready": False,
                "deadline_exceeded": False,
                "challenge_id": first.id,
                "challenge_ids": [ticket.id for ticket in pending],
                "opener_id": first.opener_page_id,
                "page_id": first.page_id,
                "state": first.state,
                "phase": first.phase,
                "committed": first.committed,
                "confidence": first.confidence,
                "elapsed_ms": elapsed,
                "resumed": False,
            }
        return None
    state = watcher.page_state(opener_id)
    if pending or not state["settled"]:
        return None
    resumed = watcher.last_resumed
    reply: dict[str, Any] = {
        "ok": True,
        "for": for_,
        "challenge_pending": False,
        "ready": bool(state["ready"]),
        "settled": True,
        "deadline_exceeded": False,
        "challenge_id": resumed.get("challenge_id") if resumed else None,
        "challenge_ids": [],
        "opener_id": opener_id,
        "phase": state["phase"],
        "committed": state["committed"],
        "phase_generation": state["generation"],
        "elapsed_ms": elapsed,
        "resumed": bool(resumed),
        "resumed_at": resumed.get("resumed_at") if resumed else None,
        "resumed_target_phase": resumed.get("target_phase") if resumed else None,
    }
    return reply


def wait_session(
    watcher: ContextChallengeWatcher,
    *,
    for_: str = "challenge",
    opener_id: int | None = None,
    timeout_ms: int = DEFAULT_WAIT_MS,
    poll_ms: int = 100,
    observe: Callable[[], Any] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Wait for a challenge, for ``ready`` or for a settled opener.

    A deadline is a normal answer (``deadline_exceeded: true``), never
    ``blocked``: a missing future is not evidence.  ``observe`` refreshes the
    browser evidence; it may be ``None`` in a unit test that feeds the watcher
    directly.  ``sleep`` is injected so tests use a fake clock and no wall
    sleep.
    """
    if for_ not in ("challenge", "ready", "settled"):
        return {"ok": False, "error": "bad_for",
                "detail": "for must be challenge, ready or settled"}
    timeout_ms = max(0, min(MAX_WAIT_MS, int(timeout_ms)))
    poll_s = max(0.01, min(1.0, int(poll_ms) / 1000.0))
    started = watcher.now()
    deadline = started + timeout_ms / 1000.0
    while True:
        if observe is not None:
            observe()
        watcher.expire_due()
        reply = _evaluate_wait(
            watcher, for_=for_, opener_id=opener_id, started=started
        )
        if reply is not None:
            return reply
        remaining = deadline - watcher.now()
        if remaining <= 0:
            pending = watcher.active_tickets(opener_id=opener_id)
            state = watcher.page_state(opener_id)
            return {
                "ok": True,
                "for": for_,
                "challenge_pending": bool(pending),
                "ready": False,
                "settled": bool(state["settled"]),
                "deadline_exceeded": True,
                "challenge_id": pending[0].id if pending else None,
                "challenge_ids": [ticket.id for ticket in pending],
                "opener_id": opener_id,
                "phase": state["phase"],
                "committed": state["committed"],
                "elapsed_ms": max(
                    0, int(round((watcher.now() - started) * 1000))
                ),
                "resumed": False,
            }
        sleep(min(poll_s, remaining))
