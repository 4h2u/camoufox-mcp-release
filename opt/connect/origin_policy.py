"""Egress origin policy for tool navigation, page navigation and subresources.

The daemon's ``net_policy`` filters requests after Playwright has issued them.
This module is the pure decision layer used both before a tool navigation and
inside the context-wide request route (redirects, ``window.open``,
``history.back`` and subresources all arrive as requests there). It is
stdlib-only and can be imported without Playwright.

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
* URL userinfo (``https://user:pw@host``) is always rejected.
* IP literals and private/local targets are denied by default, even when the
  allowlist is empty: ``127.0.0.1``, ``10/8``, ``172.16/12``, ``192.168/16``,
  ``169.254/16``, ``::1``, ``fc00::/7``, ``fe80::/10``, IPv4-mapped IPv6
  (``::ffff:127.0.0.1``), decimal/octal/hex/short IPv4 forms, ``localhost``
  and ``*.local``/``*.internal``/``*.home.arpa``. An *exact* allowlist entry
  (for example ``http://127.0.0.1:8080``) is the explicit opt-in; the bare
  ``*`` wildcard is not.
* Hostnames are not resolved. DNS-based targets and DNS rebinding are outside
  what this layer can decide; see ``EGRESS_LIMITS``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from typing import NamedTuple
from urllib.parse import urlsplit

__all__ = [
    "EGRESS_LIMITS",
    "OriginPolicy",
    "OriginPolicyError",
    "host_is_private",
    "ip_literal",
]

_MAX_ENTRY_LEN = 256
_MAX_URL_LEN = 8192
_DEFAULT_PORTS = {"http": 80, "https": 443}
_SCHEME_PREFIX = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*)://")
_HOST_LABEL = re.compile(r"\A[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\Z")
_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

EGRESS_LIMITS = (
    "Hostnames are not resolved: a public name that resolves to a private IP "
    "is not detected (DNS rebinding and DNS-based SSRF remain possible).",
    "The gate sees Playwright requests. Traffic that never reaches that layer "
    "(for example a browser-internal page or an extension) is outside it.",
    "Exact allowlist entries are the explicit opt-in for private targets; a "
    "wildcard or an empty allowlist never authorises a private target.",
)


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
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}{suffix}"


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


def _loose_ipv4(text: str) -> ipaddress.IPv4Address | None:
    """Parse the numeric IPv4 spellings a browser/OS may accept.

    ``inet_aton`` allows one to four parts, decimal/octal/hex numbers and a
    final part that fills the remaining bytes. ``ipaddress`` only accepts the
    canonical dotted-quad, so ``127.1``, ``0177.0.0.1``, ``0x7f000001`` and
    ``2130706433`` would otherwise slip past a hostname-only check.
    """
    if not text or len(text) > 64:
        return None
    parts = text.split(".")
    if not 1 <= len(parts) <= 4 or any(not part for part in parts):
        return None
    values: list[int] = []
    for part in parts:
        lowered = part.lower()
        try:
            if lowered.startswith("0x"):
                value = int(lowered[2:], 16)
            elif len(lowered) > 1 and lowered.startswith("0"):
                value = int(lowered[1:], 8)
            else:
                value = int(lowered, 10)
        except ValueError:
            return None
        if value < 0:
            return None
        values.append(value)
    if any(value > 255 for value in values[:-1]):
        return None
    remaining = 4 - (len(values) - 1)
    if values[-1] >= 256 ** remaining:
        return None
    packed = 0
    for value in values[:-1]:
        packed = (packed << 8) | value
    packed = (packed << (8 * remaining)) | values[-1]
    return ipaddress.IPv4Address(packed)


def ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return the address when ``host`` is an IP literal, else ``None``.

    Accepts canonical IPv4/IPv6 plus the loose IPv4 forms browsers accept.
    Brackets around IPv6 are optional because ``urlsplit`` already removes
    them for ``hostname``.
    """
    if not isinstance(host, str) or not host:
        return None
    text = host.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if ":" in text:
        try:
            return ipaddress.ip_address(text)
        except ValueError:
            return None
    # Only dotted/hex-looking strings can be numeric IPv4; a domain label
    # such as "example" must not be interpreted as a number.
    if not re.fullmatch(r"[0-9A-Fa-fxX.]+", text):
        return None
    return _loose_ipv4(text)


def host_is_private(host: str) -> bool:
    """Whether ``host`` is a private/local literal or local hostname.

    No DNS lookup: the function is deterministic and cheap enough for every
    request. IPv4-mapped IPv6 is unwrapped so ``::ffff:127.0.0.1`` cannot hide
    a loopback target.
    """
    address = ip_literal(host)
    if address is not None:
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return not address.is_global
    lowered = host.lower().rstrip(".")
    if lowered == "localhost" or any(lowered.endswith(suffix) for suffix in _PRIVATE_SUFFIXES):
        return True
    return False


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
    if ":" in host:
        parsed_ip = ip_literal(host)
        if parsed_ip is None or not isinstance(parsed_ip, ipaddress.IPv6Address):
            raise OriginPolicyError(f"invalid IPv6 host in origin entry: {entry!r}")
        return _Pattern(scheme, str(parsed_ip), port, any_port)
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
    if ":" in host:
        # IPv6 literal: urlsplit already stripped the brackets. Validate it as
        # an address instead of rejecting the colon as an invalid host label.
        parsed_ip = ip_literal(host)
        if parsed_ip is None:
            raise OriginPolicyError(f"invalid IPv6 host in url: {url[:80]!r}")
        normalized = str(parsed_ip)
    else:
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
    public http(s) URL that is not blocked. Private/IP targets are denied
    unless an exact allowed entry names them; ``block_private=False`` is only
    for a caller that explicitly opted out. Entries are validated eagerly so a
    typo cannot silently widen or disable the policy.
    """

    def __init__(
        self,
        allowed: Sequence[str] = (),
        blocked: Sequence[str] = (),
        block_private: bool = True,
    ) -> None:
        """Compile the allow and block entries."""
        self._allowed = self._compile(allowed, "allowed")
        self._blocked = self._compile(blocked, "blocked")
        self._block_private = bool(block_private)

    @classmethod
    def from_net_policy(cls, policy: dict, block_private: bool = True) -> "OriginPolicy":
        """Build from a daemon ``net_policy`` blob.

        Only ``allowed_origins`` and ``blocked_origins`` matter for
        navigation; ``block_resources`` still applies per request.
        """
        if not isinstance(policy, Mapping):
            raise OriginPolicyError("net policy must be a mapping")
        return cls(
            allowed=_policy_origins(policy, "allowed_origins"),
            blocked=_policy_origins(policy, "blocked_origins"),
            block_private=block_private,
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
        if (
            self._block_private
            and host_is_private(host)
            and not self._explicit_private_allow(scheme, host, port)
        ):
            raise OriginPolicyError(
                f"blocked private address by egress policy: {origin}"
            )
        return True

    def _explicit_private_allow(self, scheme: str, host: str, port: int) -> bool:
        """An exact allow entry is the only opt-in for a private target."""
        return any(
            pattern.host == host
            and pattern.host not in ("*",)
            and not pattern.host.startswith("*.")
            and _matches(pattern, scheme, host, port)
            for pattern in self._allowed
        )

    def check_redirect_chain(self, urls: Sequence[str]) -> bool:
        """Check every hop of a redirect chain, naming the failing hop.

        The request route already sees each hop; this method is for callers
        that only have the final chain (``page.goto`` responses and the HTTP
        helper) and for tests.
        """
        for index, url in enumerate(urls):
            try:
                self.check(url)
            except OriginPolicyError as exc:
                raise OriginPolicyError(
                    f"redirect hop {index} denied: {exc}"
                ) from exc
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
