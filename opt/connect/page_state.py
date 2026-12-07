"""Generic document phases and a deterministic wait state machine.

This module is the single place that decides whether a navigation is still in
progress, is being held by a bot check, needs a human, hit a login wall, was
refused, or is a normal document.  It knows nothing about a concrete site and
contains no Playwright, HTTP or credential code.

The separation is deliberate:

* :func:`classify` is pure: ``Evidence`` in, ``Classification`` out.  It never
  sleeps, never reads a page and never mutates its input.
* :class:`SystemClock`, :class:`FakeClock` and :class:`SystemSleeper` keep time
  and waiting injectable, so the same state machine runs in production and in
  tests without wall-clock sleeps.
* :class:`PhaseTracker` keeps a bounded transition log per page.  It stores
  status/title/URL/reason only, never a response body.
* :class:`PageStateMachine` performs one observation, waits until a target
  phase or a deadline, and is idempotent and cancellable.

German/English interstitial strings are evidence signals, not a special case
for one site: a header, a widget, a login form or a refusal status are equally
valid evidence.
"""

from __future__ import annotations

import re
import time
import unicodedata
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable, Mapping, Protocol, Sequence
from urllib.parse import urlsplit

#: All phases a page can be in.  ``navigating``, ``unknown`` and
#: ``managed_challenge`` are the only ones the automatic wait keeps polling;
#: every other phase is a settled observation the caller can act on.
PHASES: tuple[str, ...] = (
    "navigating",
    "unknown",
    "managed_challenge",
    "interactive_challenge",
    "blocked",
    "login_wall",
    "ready",
    "nav_error",
    "rate_limited",
)

#: Waiting phases: a self-solving challenge or an unexplained 403 may leave
#: these without a caller.  Before the deadline such a page is not an answer.
WAITING_PHASES: tuple[str, ...] = ("navigating", "unknown", "managed_challenge")

#: Settled phases: automatic waiting stops here, even when a different target
#: was requested, so a ``login_wall`` is not mistaken for a stalled challenge.
SETTLED_PHASES: tuple[str, ...] = (
    "interactive_challenge",
    "blocked",
    "login_wall",
    "ready",
    "nav_error",
    "rate_limited",
)

#: Managed-challenge markers.  Only evidence: never the sole rule for one site.
MANAGED_MARKERS: tuple[tuple[str, str], ...] = (
    ("nur einen moment", "de"),
    ("einen moment bitte", "de"),
    ("sicherheitsüberprüfung", "de"),
    ("sicherheitsuberpruefung", "de"),
    ("sicherheitsuberprüfung", "de"),
    ("überprüfung erfolgreich", "de"),
    ("uberpruefung erfolgreich", "de"),
    ("überpruefung erfolgreich", "de"),
    ("überprüfung ihrer anfrage", "de"),
    ("ddos-schutz", "de"),
    ("just a moment", "en"),
    ("attention required", "en"),
    ("checking your browser", "en"),
    ("checking if the site connection is secure", "en"),
    ("enable javascript and cookies to continue", "en"),
    ("ddos protection by", "en"),
    ("one more step", "en"),
    ("please wait while we verify", "en"),
    ("incapsula incident id", "en"),
    ("pardon our interruption", "en"),
)

#: Interactive widgets.  A visible widget without a token needs a human; it is
#: not polled automatically because waiting cannot solve it.
INTERACTIVE_MARKERS: tuple[tuple[str, str], ...] = (
    ("verify you are human", "en"),
    ("i'm not a robot", "en"),
    ("i am not a robot", "en"),
    ("please verify you are a human", "en"),
    ("complete the security check", "en"),
    ("captcha", "en"),
    ("turnstile", "en"),
    ("hcaptcha", "en"),
    ("datadome", "en"),
    ("ich bin kein roboter", "de"),
    ("überprüfen sie, dass sie ein mensch sind", "de"),
    ("überpruefen sie, dass sie ein mensch sind", "de"),
    ("bestätigen sie, dass sie ein mensch sind", "de"),
    ("bestatigen sie, dass sie ein mensch sind", "de"),
)

#: Phrases specific enough to identify a transient interstitial even on a 200
#: document (a success screen often reloads to the real page).  General words
#: such as "Sicherheitsüberprüfung" are deliberately not here.
STRONG_TEXT_MARKERS: tuple[tuple[str, str], ...] = (
    ("überprüfung erfolgreich", "de"),
    ("uberpruefung erfolgreich", "de"),
    ("überpruefung erfolgreich", "de"),
    ("checking your browser", "en"),
    ("please wait while we verify", "en"),
    ("enable javascript and cookies to continue", "en"),
)

#: Strong refusal markers.  A text-only hit needs a refusal status; a title hit
#: is already strong evidence.
BLOCKED_MARKERS: tuple[tuple[str, str], ...] = (
    ("access denied", "en"),
    ("request blocked", "en"),
    ("you have been blocked", "en"),
    ("you have been banned", "en"),
    ("403 forbidden", "en"),
    ("too many requests", "en"),
    ("rate limit exceeded", "en"),
    ("zugriff verweigert", "de"),
    ("zugriff gesperrt", "de"),
    ("zu viele anfragen", "de"),
)

#: URL-borne evidence that a challenge widget is loading.
CHALLENGE_RESOURCE_HINTS: tuple[str, ...] = (
    "challenges.cloudflare.com",
    "cf-chl",
    "/cdn-cgi/challenge-platform",
    "hcaptcha.com",
    "captcha-delivery.com",
    "datadome",
    "perimeterx",
    "px-cdn.net",
    "recaptcha",
    "turnstile",
    "challenge.js",
)

#: Login paths, whole path segments only (``/login-help`` is not a wall).
LOGIN_PATH_PARTS: frozenset[str] = frozenset(
    {"login", "log-in", "signin", "sign-in", "sign_in", "anmelden",
     "einloggen", "auth", "authorize", "session"}
)

#: Text signals that a login form (not only its URL) is present.
LOGIN_TEXT_MARKERS: tuple[tuple[str, str], ...] = (
    ("forgot password", "en"),
    ("sign in", "en"),
    ("log in", "en"),
    ("password", "en"),
    ("login", "en"),
    ("passwort vergessen", "de"),
    ("anmelden", "de"),
    ("einloggen", "de"),
    ("passwort", "de"),
)

#: A refusal status with at least this much visible text and no challenge or
#: block evidence is a rendered document ("soft 403"), not a verdict to wait
#: on.  This is the SPA shape: first document 403, client-side render right
#: after it, no navigation to a second response.
RENDERED_TEXT_MIN_CHARS = 200

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WS_RE = re.compile(r"\s+")


def _norm(value: object) -> str:
    """NFKC, lower-case, no control characters; stable for marker matching."""
    text = _CTRL_RE.sub("", "" if value is None else str(value))
    return unicodedata.normalize("NFKC", text).lower()


_MANAGED_NORM = tuple((_norm(marker), label) for marker, label in MANAGED_MARKERS)
_STRONG_TEXT_NORM = tuple((_norm(marker), label) for marker, label in STRONG_TEXT_MARKERS)
_BLOCKED_NORM = tuple((_norm(marker), label) for marker, label in BLOCKED_MARKERS)
_LOGIN_NORM = tuple((_norm(marker), label) for marker, label in LOGIN_TEXT_MARKERS)


class Clock(Protocol):
    """Monotonic time source in seconds."""

    def now(self) -> float: ...


class Sleeper(Protocol):
    """Injected wait primitive; production uses the clock's sleep."""

    def sleep(self, seconds: float) -> None: ...


class EvidenceReader(Protocol):
    """One observation of a page, browser or HTTP response."""

    def read(self) -> "Evidence": ...


class SystemClock:
    def now(self) -> float:
        return time.monotonic()


class SystemSleeper:
    def sleep(self, seconds: float) -> None:
        delay = max(0.0, float(seconds))
        if delay:
            time.sleep(delay)


class FakeClock:
    """Deterministic clock for tests; time only moves on ``advance``/``sleep``."""

    def __init__(self, start: float = 0.0) -> None:
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += max(0.0, float(seconds))
        return self._now


class FakeSleeper:
    """Sleeper that advances a :class:`FakeClock` instead of blocking."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.calls: list[float] = []

    def sleep(self, seconds: float) -> None:
        delay = max(0.0, float(seconds))
        self.calls.append(delay)
        self.clock.advance(delay)


def _safe_text(value: object, limit: int = 200) -> str:
    text = _CTRL_RE.sub("", "" if value is None else str(value))
    text = _WS_RE.sub(" ", text).strip()
    return text[:limit]


def _safe_url(value: object, limit: int = 300) -> str:
    """URL for logs/replies without query or fragment (they may carry tokens)."""
    text = _safe_text(value, limit * 2)
    if "://" in text:
        try:
            parts = urlsplit(text)
            text = f"{parts.scheme}://{parts.netloc}{parts.path}"
        except ValueError:
            text = text.split("?", 1)[0].split("#", 1)[0]
    else:
        text = text.split("?", 1)[0].split("#", 1)[0]
    return text[:limit]


def _header_items(headers: object) -> Iterable[tuple[object, object]]:
    if headers is None:
        return ()
    items = getattr(headers, "items", None)
    if callable(items):
        try:
            return items()  # type: ignore[no-any-return]
        except Exception:
            return ()
    if isinstance(headers, (list, tuple)):
        return headers  # type: ignore[return-value]
    return ()


def header_value(headers: object, name: str) -> str:
    """Case-insensitive header lookup over mappings or ``(name, value)`` pairs."""
    wanted = name.lower()
    for key, value in _header_items(headers):
        if str(key).lower() == wanted:
            return "" if value is None else str(value).strip()
    return ""


def cf_mitigated(headers: object) -> str | None:
    """Normalized ``cf-mitigated`` value when it names a challenge."""
    value = header_value(headers, "cf-mitigated").lower()
    if not value:
        return None
    if "challenge" in value or value in ("managed", "managed_challenge", "captcha"):
        return value
    return None


def _find_marker(text: str, markers: Sequence[tuple[str, str]]) -> str | None:
    if not text:
        return None
    haystack = _norm(text)
    for marker, _label in markers:
        if marker and marker in haystack:
            return marker
    return None


def _challenge_resource(evidence: "Evidence") -> str | None:
    for raw in (*evidence.resources, *evidence.frames):
        low = _norm(raw)
        for hint in CHALLENGE_RESOURCE_HINTS:
            if hint in low:
                return hint
    return None


def _url_path(url: str) -> str:
    text = (url or "").strip()
    if "://" in text:
        try:
            return urlsplit(text).path or "/"
        except ValueError:
            pass
    return text.split("?", 1)[0].split("#", 1)[0].lower()


def _login_path(url: str) -> bool:
    path = _url_path(url)
    return any(part in LOGIN_PATH_PARTS for part in path.split("/") if part)


@dataclass(frozen=True)
class Evidence:
    """One observation; text is visible text, never a raw body dump."""

    status: int | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    title: str = ""
    text: str = ""
    url: str = ""
    resources: tuple[str, ...] = ()
    frames: tuple[str, ...] = ()
    widget_visible: bool | None = None
    token_present: bool = False
    login_fields: bool = False
    #: A Cloudflare/managed interstitial container (#challenge-stage etc.).
    #: This is managed evidence, not a widget: it must not settle as
    #: ``interactive_challenge``.
    managed_container: bool = False
    #: False when the DOM probe itself failed (navigation race, detached
    #: context, sandbox).  A failed probe must never prove a widget exists or
    #: does not exist; the page is simply not understood yet.
    probe_ok: bool = True
    nav_error: str | None = None
    timestamp: float | None = None

    @property
    def cf_mitigated(self) -> str | None:
        return cf_mitigated(self.headers)

    @property
    def server(self) -> str:
        return header_value(self.headers, "server")

    @property
    def cf_ray(self) -> str:
        return header_value(self.headers, "cf-ray")

    def with_timestamp(self, now: float) -> "Evidence":
        return replace(self, timestamp=self.timestamp if self.timestamp is not None else now)


@dataclass(frozen=True)
class Classification:
    """Pure result of one evidence observation."""

    phase: str
    reason: str
    markers: tuple[str, ...] = ()
    cf_mitigated: str | None = None
    deadline_exceeded: bool = False

    @property
    def challenge(self) -> str | None:
        if self.phase not in ("managed_challenge", "interactive_challenge", "blocked"):
            return None
        if self.markers:
            return self.markers[0]
        return self.cf_mitigated

    def as_dict(self) -> dict[str, object]:
        return {
            "phase": self.phase,
            "reason": self.reason,
            "markers": list(self.markers),
            "cf_mitigated": self.cf_mitigated,
            "deadline_exceeded": self.deadline_exceeded,
        }


def _classification(
    phase: str,
    reason: str,
    markers: Sequence[str] = (),
    cf: str | None = None,
    deadline: bool = False,
) -> Classification:
    return Classification(
        phase=phase,
        reason=reason,
        markers=tuple(dict.fromkeys(str(item) for item in markers if item)),
        cf_mitigated=cf,
        deadline_exceeded=deadline,
    )


def _classify_base(evidence: Evidence) -> Classification:
    """Phase before the deadline rule is applied."""
    status = evidence.status
    cf = evidence.cf_mitigated
    title = evidence.title or ""
    text = evidence.text or ""
    url = evidence.url or ""
    refusal = status in (401, 403, 429, 503)
    resource = _challenge_resource(evidence)

    if evidence.nav_error:
        return _classification("nav_error", "nav-error", cf=cf)

    # 1. A widget the DOM probe actually saw is the strongest interactive
    #    evidence.  It wins over a challenge header: a header says "a challenge
    #    exists", not "this one solves itself".  A non-empty token proves a
    #    real widget too; on a refusal status it is still a challenge page, not
    #    a rendered document.  On a 2xx page a solved token is normal content.
    if evidence.probe_ok and evidence.widget_visible and (
        not evidence.token_present or refusal
    ):
        markers = ["widget:token" if evidence.token_present else "widget:visible"]
        if resource:
            markers.append(f"resource:{resource}")
        return _classification("interactive_challenge", markers[0], markers, cf)

    # 2. A challenge header is still strong managed evidence, but it does not
    #    override the widget observation above.
    if cf:
        markers = [f"cf-mitigated:{cf}"]
        if resource:
            markers.append(f"resource:{resource}")
        return _classification("managed_challenge", f"cf-mitigated:{cf}", markers, cf)

    if evidence.managed_container:
        markers = ["container:managed"]
        if resource:
            markers.append(f"resource:{resource}")
        return _classification("managed_challenge", "container:managed", markers, cf)

    # 3. Interstitial markers.  A title hit is strong on its own; a text hit
    #    needs a refusal status or challenge traffic, so an article that merely
    #    mentions "Sicherheitsüberprüfung" is not a challenge.  Both search the
    #    full text, independent of length.
    title_marker = _find_marker(title, _MANAGED_NORM)
    text_marker = None
    if title_marker or refusal or resource:
        text_marker = _find_marker(text, _MANAGED_NORM)
    else:
        text_marker = _find_marker(text, _STRONG_TEXT_NORM)
    marker = title_marker or text_marker
    if marker:
        markers = [f"title:{marker}" if title_marker else f"text:{marker}"]
        if resource:
            markers.append(f"resource:{resource}")
        return _classification("managed_challenge", markers[0], markers, cf)

    # 4. An interactive-text marker alone is not enough: "captcha" can appear
    #    in a help article.  It needs a real widget observation (above) or a
    #    verified token/widget pair; otherwise the page stays unknown.

    # 5. A real auth form (password field), or a login URL plus login text.
    if evidence.login_fields:
        return _classification("login_wall", "login:form", cf=cf)
    if _login_path(url):
        login_marker = _find_marker(f"{title} {text}", _LOGIN_NORM)
        if login_marker:
            return _classification(
                "login_wall", f"login:url+{login_marker}", [f"login:{login_marker}"], cf
            )
    if status == 401 and header_value(evidence.headers, "www-authenticate"):
        return _classification("login_wall", "login:http-401", cf=cf)

    # 6. Explicit rate limiting is an answer.
    if status == 429:
        return _classification("rate_limited", "http-429", [], cf)

    # 7. A refusal with explicit block text is strong evidence, but it is still
    #    not settled before the deadline: a second document may replace it.
    blocked_title = _find_marker(title, _BLOCKED_NORM)
    blocked_text = _find_marker(text, _BLOCKED_NORM) if refusal else None
    blocked = blocked_title or blocked_text
    if blocked:
        label = f"title:{blocked}" if blocked_title else f"text:{blocked}"
        return _classification("unknown", f"blocked-evidence:{blocked}", [label], cf)

    # 8. A rendered refusal document is a soft 403: the server refused the
    #    first response, but the page itself works.  This is not "blocked" and
    #    must not burn the host.
    if status in (403, 451) and evidence.probe_ok:
        rendered = len(text.strip()) >= RENDERED_TEXT_MIN_CHARS
        if rendered or evidence.login_fields:
            return _classification("ready", "soft-403", [], cf)

    # 9. A bare refusal (or a refusal whose probe failed) stays unknown.  It is
    #    not settled before the deadline; a second document may still arrive.
    if status in (403, 451):
        reason = "http-403-pending" if evidence.probe_ok else "http-403-probe-failed"
        return _classification("unknown", reason, [], cf)

    # 10. A plain server error is a navigation error, not a challenge.
    if status is not None and status >= 500:
        return _classification("nav_error", f"http-{status}", [], cf)

    # 11. Nothing loaded yet.
    if status is None and not title and not text and not evidence.login_fields:
        reason = "no-document" if evidence.probe_ok else "probe-failed"
        return _classification("navigating", reason, cf=cf)

    return _classification("ready", f"http-{status}" if status is not None else "ready", cf=cf)


def classify(evidence: Evidence, *, deadline_exceeded: bool = False) -> Classification:
    """Classify one observation; pure and side-effect free.

    Order matters: a verified widget wins over a challenge header, a header
    wins over a generic 403, and a bare 403 is ``unknown`` (waiting), not
    ``blocked``.  ``deadline_exceeded`` turns a still-managed challenge or an
    unexplained refusal into ``blocked``; a ``navigating`` page becomes
    ``nav_error``.  It never turns ``interactive_challenge`` into blocked,
    because waiting cannot solve a widget.
    """
    if not isinstance(evidence, Evidence):
        raise TypeError("classify() expects Evidence")

    return _apply_deadline(_classify_base(evidence), deadline_exceeded, evidence.status)


def _apply_deadline(
    result: Classification, deadline_exceeded: bool, status: int | None
) -> Classification:
    if not deadline_exceeded:
        return result
    if result.phase == "managed_challenge":
        return _classification(
            "blocked", "challenge-deadline", result.markers, result.cf_mitigated, deadline=True
        )
    if result.phase == "unknown":
        reason = "blocked-deadline" if status in (403, 451) else "unknown-deadline"
        return _classification("blocked", reason, result.markers, result.cf_mitigated, deadline=True)
    if result.phase == "navigating":
        return _classification("nav_error", "navigation-deadline", result.markers, result.cf_mitigated, deadline=True)
    if result.deadline_exceeded:
        return result
    return replace(result, deadline_exceeded=True)


@dataclass
class Transition:
    """One recorded state change; never contains page body text."""

    t: float
    elapsed_ms: int
    phase: str
    first_status: int | None
    final_status: int | None
    title: str
    url: str
    reason: str
    burned: bool = False

    def as_dict(self) -> dict[str, object]:
        return {
            "t": self.t,
            "elapsed_ms": self.elapsed_ms,
            "phase": self.phase,
            "first_status": self.first_status,
            "final_status": self.final_status,
            "title": self.title,
            "url": self.url,
            "reason": self.reason,
            "burned": self.burned,
        }


class PhaseTracker:
    """Bounded transition log for one page/context.

    A transition is recorded when the phase, the final status or the reason
    changes.  Repeated identical observations do not grow the buffer.
    """

    def __init__(self, *, clock: Clock | None = None, capacity: int = 20) -> None:
        self.clock = clock or SystemClock()
        self.capacity = max(1, int(capacity))
        self._transitions: list[Transition] = []
        self._started = self.clock.now()
        self._first_status: int | None = None
        self._last: Transition | None = None

    def record(
        self,
        classification: Classification,
        evidence: Evidence,
        *,
        first_status: int | None = None,
        final_status: int | None = None,
        burned: bool = False,
    ) -> Transition | None:
        now = evidence.timestamp if evidence.timestamp is not None else self.clock.now()
        status = final_status if final_status is not None else evidence.status
        if first_status is not None and self._first_status is None:
            self._first_status = first_status
        if self._first_status is None and status is not None:
            self._first_status = status
        previous = self._last
        if (
            previous is not None
            and previous.phase == classification.phase
            and previous.final_status == status
            and previous.reason == classification.reason
        ):
            if burned and not previous.burned:
                previous.burned = True
            return None
        transition = Transition(
            t=round(now, 3),
            elapsed_ms=max(0, int((now - self._started) * 1000)),
            phase=classification.phase,
            first_status=self._first_status,
            final_status=status,
            title=_safe_text(evidence.title),
            url=_safe_url(evidence.url),
            reason=_safe_text(classification.reason, 120),
            burned=bool(burned),
        )
        self._transitions.append(transition)
        if len(self._transitions) > self.capacity:
            del self._transitions[: len(self._transitions) - self.capacity]
        self._last = transition
        return transition

    def mark_burned(self) -> None:
        if self._last is not None:
            self._last.burned = True

    @property
    def first_status(self) -> int | None:
        return self._first_status

    @property
    def current(self) -> str | None:
        return self._last.phase if self._last is not None else None

    def transitions(self, limit: int | None = None) -> list[dict[str, object]]:
        rows = [item.as_dict() for item in self._transitions]
        if limit is not None and limit > 0:
            rows = rows[-limit:]
        return rows


class PageStateMachine:
    """Observe one page and wait deterministically for a target phase.

    The reader is the only browser-specific part.  ``wait_until`` checks the
    clock, the optional cancel callback and the phase, in that order; it only
    sleeps through the injected sleeper.
    """

    def __init__(
        self,
        reader: EvidenceReader,
        *,
        clock: Clock | None = None,
        sleeper: Sleeper | None = None,
        poll_s: float = 0.2,
        capacity: int = 20,
        first_status: int | None = None,
        on_transition: Callable[[dict[str, object]], None] | None = None,
    ) -> None:
        self.reader = reader
        self.clock = clock or SystemClock()
        self.sleeper = sleeper or SystemSleeper()
        self.poll_s = max(0.01, float(poll_s))
        self.tracker = PhaseTracker(clock=self.clock, capacity=capacity)
        self.first_status = first_status
        self.on_transition = on_transition
        self._last: Classification | None = None
        self._evidence: Evidence | None = None
        self._started = self.clock.now()
        self.cancelled = False

    # -- observation -----------------------------------------------------
    def observe(self, evidence: Evidence | None = None, *, deadline_exceeded: bool = False) -> Classification:
        if evidence is None:
            evidence = self.reader.read()
        if not isinstance(evidence, Evidence):
            raise TypeError("reader must return Evidence")
        evidence = evidence.with_timestamp(self.clock.now())
        classification = classify(evidence, deadline_exceeded=deadline_exceeded)
        self._evidence = evidence
        self._last = classification
        transition = self.tracker.record(
            classification,
            evidence,
            first_status=self.first_status,
            final_status=evidence.status,
        )
        if transition is not None and self.on_transition is not None:
            try:
                self.on_transition(transition.as_dict())
            except Exception:
                pass
        return classification

    def read(self) -> Classification:
        return self.observe()

    # -- waiting ---------------------------------------------------------
    def wait_until(
        self,
        targets: Iterable[str] | str,
        deadline: float,
        *,
        cancel: Callable[[], bool] | None = None,
    ) -> Classification:
        wanted = {targets} if isinstance(targets, str) else set(targets)
        unknown = sorted(phase for phase in wanted if phase not in PHASES)
        if unknown:
            raise ValueError(f"unknown target phase(s): {', '.join(unknown)}")
        if not wanted:
            raise ValueError("wait_until requires at least one target phase")
        if self._last is not None and self._last.phase in wanted:
            self.cancelled = False
            return self._last
        while True:
            if cancel is not None and cancel():
                self.cancelled = True
                return self._last if self._last is not None else self.read()
            classification = self.read()
            if classification.phase in wanted:
                self.cancelled = False
                return classification
            remaining = float(deadline) - self.clock.now()
            if remaining <= 0:
                self.cancelled = False
                return self.observe(deadline_exceeded=True)
            self.sleeper.sleep(min(self.poll_s, remaining))

    def settle(
        self,
        deadline: float,
        *,
        until: str = "auto",
        cancel: Callable[[], bool] | None = None,
    ) -> Classification:
        """Observe once and optionally wait for a self-solving challenge.

        ``until="none"`` returns the first observation.  ``until="auto"`` waits
        when the page is ``navigating``, ``unknown`` or ``managed_challenge``; an
        ``interactive_challenge`` is returned immediately.  A concrete phase
        also stops on every other settled phase, so a ``login_wall`` never
        turns into an eight-second wait just because the caller wanted
        ``ready``.
        """
        if until not in ("auto", "none") and until not in PHASES:
            raise ValueError(
                f"until must be auto, none or one of {', '.join(PHASES)}"
            )
        current = self._last if self._last is not None else self.read()
        if until == "none":
            return current
        if until == "auto":
            if current.phase not in WAITING_PHASES:
                return current
            return self.wait_until(SETTLED_PHASES, deadline, cancel=cancel)
        targets = set(SETTLED_PHASES)
        targets.add(until)
        return self.wait_until(targets, deadline, cancel=cancel)

    # -- reporting -------------------------------------------------------
    def mark_burned(self) -> None:
        self.tracker.mark_burned()

    def snapshot(self, *, transition_limit: int = 20) -> dict[str, object]:
        classification = self._last
        evidence = self._evidence
        now = self.clock.now()
        return {
            "phase": None if classification is None else classification.phase,
            "reason": None if classification is None else classification.reason,
            "first_status": self.tracker.first_status,
            "status": None if evidence is None else evidence.status,
            "title": "" if evidence is None else _safe_text(evidence.title),
            "url": "" if evidence is None else _safe_url(evidence.url),
            "text_len": 0 if evidence is None else len((evidence.text or "").strip()),
            "probe_ok": True if evidence is None else bool(evidence.probe_ok),
            "waited_ms": max(0, int((now - self._started) * 1000)),
            "transitions": self.tracker.transitions(limit=transition_limit),
            "challenge": None if classification is None else classification.challenge,
            "cf_mitigated": None if classification is None else classification.cf_mitigated,
            "deadline_exceeded": bool(
                classification is not None and classification.deadline_exceeded
            ),
            "cancelled": self.cancelled,
        }
