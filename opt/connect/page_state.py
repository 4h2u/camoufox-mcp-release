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
* :class:`PageStateMachine` observes and waits; it is idempotent and
  cancellable.

**A phase label is a hypothesis until it is committed.**  ``classify`` always
returns ``committed=False``; the machine sets ``committed=True`` only after the
same ``(phase, reason, status)`` survived the quiet window Δ (``quiet_s``,
default 750 ms) without contradicting evidence.  A deadline keeps the last
hypothesis and forces ``committed=False``: a missing future is not evidence and
never mints ``blocked``/``ready``/``nav_error``.  ``generation`` names the page
generation (one per navigation) so a late event of an old generation can be
dropped.  Cancel and a hard navigation error are irreversible and may commit
immediately.

German/English interstitial strings are evidence signals, not a special case
for one site: a header, a widget, a login form or a refusal status are equally
valid evidence.  A ``2xx`` status is not; ``ready`` needs a document (visible
text, a declared non-HTML response, or an explicit caller predicate).
"""

from __future__ import annotations

import re
import time
import unicodedata
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable, Mapping, Protocol, Sequence
from urllib.parse import parse_qs, urlsplit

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

#: Quiet window (seconds) a hypothesis must survive without contradicting
#: evidence before it is committed.  Configurable per machine; the daemon reads
#: ``CAMOUFOX_PHASE_QUIET_MS`` (default 750).
DEFAULT_QUIET_S = 0.75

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

#: Login paths, whole path segments only (``/login-help`` is not a wall).  A
#: path hit is strong enough to settle as ``login_wall`` even when the body is
#: still an empty shell - a redirect to ``/login`` is the wall.
LOGIN_PATH_PARTS: frozenset[str] = frozenset(
    {"login", "log-in", "signin", "sign-in", "sign_in", "anmelden",
     "einloggen", "auth"}
)

#: Weak login path words: common as a public route (a session page, an OAuth
#: consent screen), so they need login text before they count as a wall.
LOGIN_PATH_WEAK_PARTS: frozenset[str] = frozenset({"authorize", "session"})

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

#: Titles of a page that is still loading or redirecting.  Only used on a 2xx
#: response with too little text; a real document may legitimately keep such a
#: title.
LOADING_TITLE_MARKERS: tuple[tuple[str, str], ...] = (
    ("loading", "en"),
    ("please wait", "en"),
    ("redirecting", "en"),
    ("wird geladen", "de"),
    ("bitte warten", "de"),
    ("weiterleitung", "de"),
)

#: Query parameter names of a JS challenge document.  Only the name is
#: evidence; values are never read, stored or logged.  ``solution`` is generic
#: enough that it only matters on a 2xx document without content.
#: Ordered: the first matching name is reported.
CHALLENGE_QUERY_PARAMS: tuple[str, ...] = ("js_challenge", "jsc_token", "solution")

#: A refusal status with at least this much visible text and no challenge or
#: block evidence is a rendered document ("soft 403"), not a verdict to wait
#: on.  This is the SPA shape: first document 403, client-side render right
#: after it, no navigation to a second response.
RENDERED_TEXT_MIN_CHARS = 200

#: A 2xx status is not proof of a document.  Visible text must reach this many
#: characters before a 2xx page counts as content; a challenge shell, a loading
#: screen and an empty SPA frame stay below it.
READY_TEXT_MIN_CHARS = 80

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
_LOADING_NORM = tuple((_norm(marker), label) for marker, label in LOADING_TITLE_MARKERS)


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
            return (urlsplit(text).path or "/").lower()
        except ValueError:
            pass
    return text.split("?", 1)[0].split("#", 1)[0].lower()


def _login_path(url: str) -> bool:
    path = _url_path(url)
    return any(part in LOGIN_PATH_PARTS for part in path.split("/") if part)


def _weak_login_path(url: str) -> bool:
    path = _url_path(url)
    return any(part in LOGIN_PATH_WEAK_PARTS for part in path.split("/") if part)


def _challenge_query(url: str) -> str | None:
    """Challenge parameter *name* in the URL, never its value."""
    text = (url or "").strip()
    if "?" not in text:
        return None
    try:
        query = urlsplit(text).query
    except ValueError:
        return None
    if not query:
        return None
    try:
        names = {str(name).lower() for name in parse_qs(query, keep_blank_values=True)}
    except ValueError:
        return None
    for name in CHALLENGE_QUERY_PARAMS:
        if name in names:
            return name
    return None


def _non_html_document(headers: object) -> bool:
    """A declared non-HTML 2xx response is a document without DOM text.

    PDFs, images, JSON and plain text have no rendered body text but are
    complete answers.  A missing ``content-type`` is treated as HTML (the
    common case), so this never turns an unknown shell into a document.
    """
    content_type = header_value(headers, "content-type").lower()
    return bool(content_type) and "html" not in content_type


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
    #: Set by ``PageStateMachine`` when a caller predicate, explicitly passed
    #: together with ``until="ready"``, proved the content of a short document.
    content_ready: bool = False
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
    """Result of one observation: a hypothesis until it is committed.

    ``committed`` is the only field that says the phase is an answer.  It is
    set by :class:`PageStateMachine` after the same hypothesis (phase, reason
    and final status) survived the quiet window without contradicting
    evidence.  ``classify`` itself always returns ``committed=False``: one
    observation is never enough.  ``quiet_ms`` is the observed stable time and
    ``generation`` names the page generation (one per navigation).
    """

    phase: str
    reason: str
    markers: tuple[str, ...] = ()
    cf_mitigated: str | None = None
    deadline_exceeded: bool = False
    committed: bool = False
    quiet_ms: int = 0
    generation: int = 0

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
            "committed": self.committed,
            "quiet_ms": self.quiet_ms,
            "generation": self.generation,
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
    #    a rendered document.  On a content-rich 2xx page a solved token is
    #    normal content.  On a content-poor 2xx page (empty shell, loading
    #    frame, JS-challenge query) the token belongs to an interactive widget
    #    that still needs a human, so waiting/burning it would be wrong.
    content_evident = (
        evidence.content_ready
        or len(text.strip()) >= READY_TEXT_MIN_CHARS
        or _non_html_document(evidence.headers)
    )
    if evidence.probe_ok and evidence.widget_visible and (
        not evidence.token_present
        or refusal
        or not content_evident
        or bool(_challenge_query(url))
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

    # 5. Login walls.  A visible auth form is strong evidence on any status.  A
    #    login/auth path is a wall even when the body is still an empty shell
    #    (the usual shape of a redirect to ``/login?reason=...``); weak path
    #    words such as ``/session`` need login text as well.
    if evidence.login_fields:
        return _classification("login_wall", "login:form", cf=cf)

    # 6. Explicit rate limiting is an answer, even on a login URL.
    if status == 429:
        return _classification("rate_limited", "http-429", [], cf)

    if _login_path(url) and (
        status is None or 200 <= status < 400 or status == 401
    ):
        return _classification("login_wall", "login:url", cf=cf)
    if _weak_login_path(url):
        login_marker = _find_marker(f"{title} {text}", _LOGIN_NORM)
        if login_marker:
            return _classification(
                "login_wall", f"login:url+{login_marker}", [f"login:{login_marker}"], cf
            )
    if status == 401:
        # The server demands a credential; a browser auth dialog is a wall too.
        return _classification("login_wall", "login:http-401", cf=cf)

    # 7. A refusal with explicit block text is evidence for ``blocked``.  It
    #    is a hypothesis like every other one: it commits only after the quiet
    #    window, and a following document can still replace it.
    blocked_title = _find_marker(title, _BLOCKED_NORM)
    blocked_text = _find_marker(text, _BLOCKED_NORM) if refusal else None
    blocked = blocked_title or blocked_text
    if blocked:
        label = f"title:{blocked}" if blocked_title else f"text:{blocked}"
        return _classification("blocked", f"blocked-evidence:{blocked}", [label], cf)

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

    # 11. A 2xx status is not ready evidence on its own.  The document needs
    #     visible text, a declared non-HTML content type, or (for a caller that
    #     explicitly waits for ``ready``) a predicate that proves the content.
    #     A JS-challenge query on a still empty 2xx document is a challenge
    #     shell, not an answer.
    if status is not None and 200 <= status < 300:
        text_len = len(text.strip())
        if evidence.content_ready:
            return _classification("ready", "ready:caller-predicate", cf=cf)
        query_marker = _challenge_query(url)
        if text_len < READY_TEXT_MIN_CHARS and query_marker:
            marker = f"query:{query_marker}"
            return _classification("managed_challenge", marker, [marker], cf)
        if text_len >= READY_TEXT_MIN_CHARS:
            return _classification("ready", f"http-{status}", cf=cf)
        if _non_html_document(evidence.headers):
            return _classification("ready", "document:content-type", cf=cf)
        loading = _find_marker(title, _LOADING_NORM)
        if loading:
            return _classification(
                "unknown", f"loading:{loading}", [f"title:{loading}"], cf
            )
        return _classification("unknown", "document-too-short", cf=cf)

    # 12. Nothing loaded yet.
    if status is None and not title and not text and not evidence.login_fields:
        reason = "no-document" if evidence.probe_ok else "probe-failed"
        return _classification("navigating", reason, cf=cf)

    # 13. Any other status without enough text is still not a document.  A
    #     rendered 404 page with content is ready; an empty one is not.
    if len(text.strip()) < READY_TEXT_MIN_CHARS:
        return _classification("unknown", "document-too-short", cf=cf)

    return _classification("ready", f"http-{status}" if status is not None else "ready", cf=cf)


def classify(evidence: Evidence, *, deadline_exceeded: bool = False) -> Classification:
    """Classify one observation; pure and side-effect free.

    Order matters: a verified widget wins over a challenge header, a header
    wins over a generic 403, and a bare 403 is ``unknown`` (waiting), not
    ``blocked``.  A ``2xx`` page without content evidence is ``unknown`` (or
    ``managed_challenge`` for a JS-challenge query), never ``ready``.

    The result is always a *hypothesis* (``committed=False``).  A missing
    future is not evidence: ``deadline_exceeded`` only marks the deadline and
    never changes the phase, so a deadline can not mint ``blocked``/``ready``.
    ``blocked`` needs explicit block evidence and a quiet window like every
    other phase.
    """
    if not isinstance(evidence, Evidence):
        raise TypeError("classify() expects Evidence")

    return _apply_deadline(_classify_base(evidence), deadline_exceeded, evidence.status)


def _apply_deadline(
    result: Classification, deadline_exceeded: bool, status: int | None
) -> Classification:
    if not deadline_exceeded:
        return result
    # Deliberately no phase escalation.  ``status`` stays in the signature so
    # callers/tests can see the deadline decision does not depend on it.
    del status
    return replace(result, deadline_exceeded=True, committed=False)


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
    committed: bool = False
    quiet_ms: int = 0
    generation: int = 0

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
            "committed": self.committed,
            "quiet_ms": self.quiet_ms,
            "generation": self.generation,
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
            committed=bool(classification.committed),
            quiet_ms=int(classification.quiet_ms),
            generation=int(classification.generation),
        )
        self._transitions.append(transition)
        if len(self._transitions) > self.capacity:
            del self._transitions[: len(self._transitions) - self.capacity]
        self._last = transition
        return transition

    def mark_burned(self) -> None:
        if self._last is not None:
            self._last.burned = True

    def mark_committed(self, quiet_ms: int = 0) -> None:
        """Mark the newest transition committed without adding a row."""
        if self._last is not None:
            self._last.committed = True
            self._last.quiet_ms = max(0, int(quiet_ms))

    def mark_provisional(self) -> None:
        """The newest transition is a hypothesis again (deadline/until=none)."""
        if self._last is not None:
            self._last.committed = False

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
        quiet_s: float = DEFAULT_QUIET_S,
        generation: int = 0,
    ) -> None:
        self.reader = reader
        self.clock = clock or SystemClock()
        self.sleeper = sleeper or SystemSleeper()
        self.poll_s = max(0.01, float(poll_s))
        self.quiet_s = max(0.0, float(quiet_s))
        self.generation = int(generation)
        self.tracker = PhaseTracker(clock=self.clock, capacity=capacity)
        self.first_status = first_status
        self.on_transition = on_transition
        self._last: Classification | None = None
        self._evidence: Evidence | None = None
        self._started = self.clock.now()
        self._ready_when: Callable[[Evidence], bool] | None = None
        self._observed_by: str | None = None
        self._committed = False
        self._hypothesis_key: tuple[object, object, object] | None = None
        self._hypothesis_since = self._started
        self.cancelled = False

    # -- observation -----------------------------------------------------
    def observe(
        self,
        evidence: Evidence | None = None,
        *,
        deadline_exceeded: bool = False,
        reason: str | None = None,
        provisional: bool = False,
    ) -> Classification:
        """Classify one observation and update the transition tracker.

        ``reason`` is the caller-side trigger (``open``, ``probe``, ``solve``,
        ``wait``, ``click``, ...).  It is metadata only: it never changes the
        classification and is reported back as ``observed_by``.  ``provisional``
        forces ``committed=False`` and restarts the quiet window; it is the
        explicit ``until="none"`` path, never a way to skip commitment.
        """
        if evidence is None:
            evidence = self.reader.read()
        if not isinstance(evidence, Evidence):
            raise TypeError("reader must return Evidence")
        evidence = evidence.with_timestamp(self.clock.now())
        if self._ready_when is not None and not evidence.content_ready:
            # A caller predicate only ever adds evidence; a challenge, block or
            # login classification still wins above it in ``classify``.  A
            # broken predicate is simply not evidence.
            try:
                if self._ready_when(evidence):
                    evidence = replace(evidence, content_ready=True)
            except Exception:
                pass
        classification = classify(evidence, deadline_exceeded=deadline_exceeded)
        self._provisional = bool(provisional)
        try:
            classification = self._with_commitment(classification, evidence)
        finally:
            self._provisional = False
        self._evidence = evidence
        self._last = classification
        self._observed_by = reason
        transition = self.tracker.record(
            classification,
            evidence,
            first_status=self.first_status,
            final_status=evidence.status,
        )
        if transition is None:
            if classification.committed:
                # The hypothesis did not change but just became an answer; the
                # transition row must say so too.
                self.tracker.mark_committed(classification.quiet_ms)
            elif classification.deadline_exceeded or provisional:
                self.tracker.mark_provisional()
        if transition is not None and self.on_transition is not None:
            try:
                self.on_transition(transition.as_dict())
            except Exception:
                pass
        return classification

    def _with_commitment(
        self, classification: Classification, evidence: Evidence
    ) -> Classification:
        """Fold one observation into the hypothesis/commitment state.

        The hypothesis key is (phase, reason, final status): any change is
        contradicting evidence and restarts the quiet window.  A hard
        navigation error commits immediately (an irreversible event), a
        deadline observation is always provisional, and ``until="none"`` is
        the explicit provisional path.
        """
        now = evidence.timestamp if evidence.timestamp is not None else self.clock.now()
        key = (classification.phase, classification.reason, evidence.status)
        provisional = bool(getattr(self, "_provisional", False))
        if key != self._hypothesis_key:
            # Contradicting evidence (a different phase, reason or status)
            # restarts the quiet window.
            self._hypothesis_key = key
            self._hypothesis_since = now
            self._committed = False
        quiet = max(0.0, now - self._hypothesis_since)
        if provisional:
            # `until="none"`: an explicit snapshot, not a stability claim.
            self._hypothesis_since = now
            quiet = 0.0
            self._committed = False
        elif classification.deadline_exceeded:
            # The deadline keeps the hypothesis information (quiet_ms) but it
            # is not an answer any more: a missing future is not evidence.
            self._committed = False
        elif classification.phase == "nav_error":
            # A hard navigation failure is irreversible evidence.
            self._committed = True
        elif not self._committed and quiet + 1e-9 >= self.quiet_s:
            self._committed = True
        return replace(
            classification,
            committed=bool(self._committed),
            quiet_ms=int(max(0.0, quiet) * 1000),
            generation=self.generation,
        )

    def read(self) -> Classification:
        return self.observe()

    def refresh(self, *, deadline_exceeded: bool = False, reason: str | None = None) -> Classification:
        """Re-read the page and update the tracker (one fresh observation).

        The page itself is read by the injected ``EvidenceReader``; this method
        never touches a browser.  It exists so long-lived callers (an action
        that changes the DOM, a probe, a ``wait for=phase`` poll) can ask for a
        new observation without rebuilding the machine and losing its
        transition log.
        """
        return self.observe(deadline_exceeded=deadline_exceeded, reason=reason)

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
        if (
            self._last is not None
            and self._last.phase in wanted
            and self._last.committed
        ):
            self.cancelled = False
            return self._last
        while True:
            if cancel is not None and cancel():
                # Cancel is an irreversible event: the current hypothesis is
                # reported immediately, marked committed, instead of waiting
                # out the quiet window.
                self.cancelled = True
                current = self._last if self._last is not None else self.read()
                return self.force_commit(current)
            classification = self.read()
            if classification.phase in wanted and classification.committed:
                self.cancelled = False
                return classification
            remaining = float(deadline) - self.clock.now()
            if remaining <= 0:
                # A deadline is not evidence.  Return the last hypothesis
                # provisionally; never mint blocked/ready/nav_error from it.
                self.cancelled = False
                return self.observe(deadline_exceeded=True)
            self.sleeper.sleep(min(self.poll_s, remaining))

    def settle(
        self,
        deadline: float,
        *,
        until: str = "settled",
        cancel: Callable[[], bool] | None = None,
        ready_when: Callable[[Evidence], bool] | None = None,
    ) -> Classification:
        """Observe and wait until the phase is committed or the deadline hits.

        A phase name is only an answer after the same hypothesis survived the
        quiet window (``quiet_s``, default 750 ms) without contradicting
        evidence.  ``until="settled"`` (the default; ``"auto"`` is the legacy
        spelling) waits for any settled phase and its commitment.
        ``until=<phase>`` also accepts every other settled phase, so a
        ``login_wall`` never turns into an eight-second wait just because the
        caller wanted ``ready``.  ``until="none"`` is the only explicit
        provisional snapshot: one observation, ``committed=False``.

        At the deadline the last hypothesis is returned with
        ``committed=False`` and ``deadline_exceeded=True``.  A deadline never
        invents a phase.

        ``ready_when`` is the explicit caller predicate for ``until="ready"``:
        it may vouch for a short document (an app shell whose readiness is not
        visible text).  It is ignored for every other ``until`` value and never
        overrides a challenge, block or login wall.
        """
        if until not in ("auto", "settled", "none") and until not in PHASES:
            raise ValueError(
                "until must be auto, settled, none or one of "
                + ", ".join(PHASES)
            )
        self._ready_when = ready_when if until == "ready" else None
        try:
            if until == "none":
                return self.observe(provisional=True)
            if until in ("auto", "settled"):
                targets = SETTLED_PHASES
            else:
                targets = (*SETTLED_PHASES, until)
            return self.wait_until(targets, deadline, cancel=cancel)
        finally:
            self._ready_when = None

    # -- explicit commitment --------------------------------------------
    def force_commit(
        self, classification: Classification | None = None
    ) -> Classification:
        """Commit the current hypothesis without waiting (irreversible event).

        Used for cancel/close/crash handling.  It does not invent a phase: it
        only marks the already observed one as an answer.
        """
        current = classification or self._last
        if current is None:
            current = self.observe(provisional=True)
        current = replace(current, committed=True, generation=self.generation)
        self._committed = True
        self._last = current
        self.tracker.mark_committed(current.quiet_ms)
        return current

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
            "committed": bool(classification is not None and classification.committed),
            "quiet_ms": 0 if classification is None else classification.quiet_ms,
            "generation": self.generation,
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
            "observed_by": self._observed_by,
        }
