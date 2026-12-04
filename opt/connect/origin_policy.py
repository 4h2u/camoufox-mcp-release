"""Pre-navigation origin policy for ``goto`` / ``new_page``.

The daemon's ``net_policy`` filters requests after Playwright has issued them.
This module adds the missing check *before* a navigation starts: it decides
whether a target URL may be opened at all. It is stdlib-only and can be
imported without Playwright.

Matching rules
--------------
* An entry is ``scheme://host[:port]`` where scheme is ``http`` or ``https``.
  An entry without a scheme is treated as ``https://host``.
* Hosts compare case-insensitively. ``*.example.com`` matches every subdomain
  (``a.example.com`` and ``a.b.example.com``) but not the apex ``example.com``.
  A bare ``*`` matches every http(s) host and port; ``https://*`` and
  ``http://*`` restrict that to one scheme.
* An entry without a port matches only the scheme default (80/443). An
  explicit port must match exactly; ``:*`` matches any port.
* Blocked entries win over allowed entries. An empty allowed list permits
  every http(s) URL.
* Only http(s) URLs are accepted; anything else raises ``OriginPolicyError``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import NamedTuple
from urllib.parse import urlsplit

__all__ = ["OriginPolicy", "OriginPolicyError"]

_MAX_ENTRY_LEN = 256
_MAX_URL_LEN = 8192
_DEFAULT_PORTS = {"http": 80, "https": 443}
_SCHEME_PREFIX = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*)://")
_HOST_LABEL = re.compile(r"\A[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\Z")


class OriginPolicyError(ValueError):
    """Malformed policy entry, unsupported URL, or denied navigation target."""


class _Pattern(NamedTuple):
    """Compiled origin entry."""

    scheme: str  # "http" or "https"; "" for the bare "*" pattern
    host: str  # lowercase, "*", "*.suffix", or an exact host
    port: int | None  # None means the scheme default unless any_port is set
    any_port: bool = False


def _origin_text(scheme: str, host: str, port: int | None) -> str:
    """Render an origin for error messages, omitting the default port."""
    default = _DEFAULT_PORTS[scheme]
    suffix = "" if port is None or port == default else f":{port}"
    return f"{scheme}://{host}{suffix}"


def _ascii_host(host: str, *, source: str) -> str:
    """Lowercase and validate a single host; IDNA-encode non-ASCII names."""
    lowered = host.lower()
    try:
        lowered.encode("ascii")
    except UnicodeEncodeError:
        try:
            lowered = lowered.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise OriginPolicyError(f"invalid host in {source!r}: {host!r}") from exc
    if ":" in lowered or "%" in lowered:
        raise OriginPolicyError(f"unsupported host in {source!r}: {host!r}")
    labels = lowered.split(".")
    if not labels or any(_HOST_LABEL.fullmatch(label) is None for label in labels):
        raise OriginPolicyError(f"invalid host in {source!r}: {host!r}")
    return lowered


def _normalize_host(host: str, *, source: str) -> str:
    """Validate a pattern host, keeping an optional leading ``*.`` wildcard."""
    if host.startswith("*."):
        suffix = host[2:]
        if not suffix:
            raise OriginPolicyError(f"wildcard without a domain in {source!r}")
        return "*." + _ascii_host(suffix, source=source)
    if "*" in host:
        raise OriginPolicyError(
            f"wildcard must be the leading label in {source!r}: {host!r}"
        )
    return _ascii_host(host, source=source)


def _parse_pattern(entry: object) -> _Pattern:
    """Compile one allow/block entry; raise on anything ambiguous."""
    if not isinstance(entry, str):
        raise OriginPolicyError(
            f"origin entry must be a string, got {type(entry).__name__}"
        )
    text = entry.strip()
    if not text:
        raise OriginPolicyError("origin entry must not be empty")
    if len(text) > _MAX_ENTRY_LEN:
        raise OriginPolicyError(f"origin entry is too long: {text[:40]!r}...")
    if any(ch.isspace() or ord(ch) < 0x20 for ch in text):
        raise OriginPolicyError(f"origin entry contains whitespace: {text!r}")
    if "\\" in text or "%" in text:
        raise OriginPolicyError(f"origin entry contains unsupported characters: {text!r}")
    if text == "*":
        return _Pattern("", "*", None, True)

    match = _SCHEME_PREFIX.match(text)
    if match is None:
        scheme = "https"
        text = "https://" + text
    else:
        scheme = match.group(1).lower()
        if scheme not in _DEFAULT_PORTS:
            raise OriginPolicyError(
                f"unsupported scheme {scheme!r} in origin entry {entry!r}"
            )

    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise OriginPolicyError(f"invalid origin entry: {entry!r}") from exc
    if parts.scheme.lower() not in _DEFAULT_PORTS:
        raise OriginPolicyError(f"unsupported scheme in origin entry: {entry!r}")
    if parts.username is not None or parts.password is not None:
        raise OriginPolicyError(f"origin entry must not contain userinfo: {entry!r}")
    if parts.path or "?" in text or "#" in text:
        raise OriginPolicyError(f"origin entry must not contain a path/query: {entry!r}")

    host = parts.hostname
    if not host:
        raise OriginPolicyError(f"origin entry has no host: {entry!r}")
    try:
        port = parts.port
    except ValueError:
        if parts.netloc.endswith(":*"):
            port = None
            any_port = True
        else:
            raise OriginPolicyError(f"invalid port in origin entry: {entry!r}") from None
    else:
        any_port = False
    if port is not None and not 1 <= port <= 65535:
        raise OriginPolicyError(f"invalid port in origin entry: {entry!r}")
    if host == "*":
        return _Pattern(scheme, "*", port, any_port or port is None)
    return _Pattern(scheme, _normalize_host(host, source=entry), port, any_port)


def _parse_target(url: object) -> tuple[str, str, int]:
    """Return ``(scheme, host, effective_port)`` for a navigation URL."""
    if not isinstance(url, str):
        raise OriginPolicyError(f"url must be a string, got {type(url).__name__}")
    if not url:
        raise OriginPolicyError("url must not be empty")
    if len(url) > _MAX_URL_LEN:
        raise OriginPolicyError("url is too long")
    if any(ch.isspace() or ord(ch) < 0x20 for ch in url):
        raise OriginPolicyError(f"url contains whitespace or control characters: {url[:80]!r}")
    if "\\" in url:
        raise OriginPolicyError(f"url contains a backslash: {url[:80]!r}")

    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise OriginPolicyError(f"invalid url: {url[:80]!r}") from exc
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise OriginPolicyError(f"unsupported url scheme {scheme!r}: {url[:80]!r}")
    if parts.username is not None or parts.password is not None:
        raise OriginPolicyError(f"url must not contain userinfo: {url[:80]!r}")
    host = parts.hostname
    if not host:
        raise OriginPolicyError(f"url has no host: {url[:80]!r}")
    try:
        port = parts.port
    except ValueError as exc:
        raise OriginPolicyError(f"invalid port in url: {url[:80]!r}") from exc
    normalized = _ascii_host(host, source=url[:80])
    return scheme, normalized, _DEFAULT_PORTS[scheme] if port is None else port


def _matches(pattern: _Pattern, scheme: str, host: str, port: int) -> bool:
    """Whether a parsed target is covered by one compiled pattern."""
    if pattern.scheme and pattern.scheme != scheme:
        return False
    if pattern.any_port:
        pass
    elif pattern.port is None:
        if port != _DEFAULT_PORTS[scheme]:
            return False
    elif port != pattern.port:
        return False
    if pattern.host == "*":
        return True
    if pattern.host.startswith("*."):
        suffix = pattern.host[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == pattern.host


def _policy_origins(policy: Mapping[str, object], key: str) -> tuple[str, ...]:
    """Extract one origin list from a ``net_policy`` mapping."""
    raw = policy.get(key, ())
    if raw is None:
        return ()
    if isinstance(raw, str) or not isinstance(raw, Sequence):
        raise OriginPolicyError(f"{key} must be a list of origin strings")
    if not all(isinstance(item, str) for item in raw):
        raise OriginPolicyError(f"{key} must be a list of origin strings")
    return tuple(raw)


class OriginPolicy:
    """Allow/block decision for navigation targets.

    ``blocked`` always wins. An empty ``allowed`` sequence permits every
    http(s) URL that is not blocked. Entries are validated eagerly so a typo
    cannot silently widen or disable the policy.
    """

    def __init__(
        self,
        allowed: Sequence[str] = (),
        blocked: Sequence[str] = (),
    ) -> None:
        """Compile the allow and block entries."""
        self._allowed = self._compile(allowed, "allowed")
        self._blocked = self._compile(blocked, "blocked")

    @classmethod
    def from_net_policy(cls, policy: dict) -> "OriginPolicy":
        """Build from a daemon ``net_policy`` blob.

        Only ``allowed_origins`` and ``blocked_origins`` matter for
        navigation; ``block_resources`` still applies per request.
        """
        if not isinstance(policy, Mapping):
            raise OriginPolicyError("net policy must be a mapping")
        return cls(
            allowed=_policy_origins(policy, "allowed_origins"),
            blocked=_policy_origins(policy, "blocked_origins"),
        )

    @staticmethod
    def _compile(entries: Sequence[str], label: str) -> tuple[_Pattern, ...]:
        """Validate a whole entry list."""
        if isinstance(entries, str):
            entries = (entries,)
        try:
            items = tuple(entries)
        except TypeError as exc:
            raise OriginPolicyError(
                f"{label} must be a sequence of origin strings"
            ) from exc
        return tuple(_parse_pattern(item) for item in items)

    def check(self, url: str) -> bool:
        """Return ``True`` if navigating to ``url`` is allowed.

        Raises:
            OriginPolicyError: if the URL is invalid/unsupported, blocked, or
                missing from a non-empty allowlist.
        """
        scheme, host, port = _parse_target(url)
        origin = _origin_text(scheme, host, port)
        for pattern in self._blocked:
            if _matches(pattern, scheme, host, port):
                raise OriginPolicyError(f"blocked by origin policy: {origin}")
        if self._allowed and not any(
            _matches(pattern, scheme, host, port) for pattern in self._allowed
        ):
            raise OriginPolicyError(f"not in allowed origins: {origin}")
        return True

    def allows(self, url: str) -> bool:
        """Boolean form of :meth:`check`; invalid or denied URLs yield False."""
        try:
            return self.check(url)
        except OriginPolicyError:
            return False

    def __repr__(self) -> str:
        """Short debug representation without leaking full URL lists."""
        return (
            f"OriginPolicy(allowed={len(self._allowed)}, "
            f"blocked={len(self._blocked)})"
        )
