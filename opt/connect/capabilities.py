"""Command-level capability gates for the Camoufox session daemon.

The module is deliberately pure policy logic: it imports neither Playwright nor
the daemon, so it can be unit-tested and reused by the MCP bridge.  A policy
maps daemon commands to one of three built-in profiles and makes the decision
for a context id.  Example environment value::

    CAMOUFOX_CAPABILITIES='{"default":"readonly","contexts":{"agent-1":"agent"}}'

The environment variable is ``CAMOUFOX_CAPABILITIES``.  A missing or empty
value means the legacy ``full`` profile, so the gate is opt-in and existing
deployments keep working.  Unknown commands are denied (fail-closed) and an
invalid spec raises :class:`CapabilityError` at startup instead of silently
falling back to full access.

This is *not* a sandbox.  It complements the session guard and the path jail by
restricting which protocol commands a context may call; argument-level checks
(URLs, paths, JavaScript) remain the daemon's job.

``ALL_COMMANDS`` mirrors the command dispatch in ``camoufox-session.py``
(``_dispatch``).  Add new daemon commands here as well; otherwise they are
denied for every profile until explicitly listed in a spec's ``allow`` list.
"""

from __future__ import annotations

import json
import os
from collections.abc import Collection, Mapping
from types import MappingProxyType
from typing import Any, Final

__all__ = [
    "AGENT_BLOCKED",
    "ALL_COMMANDS",
    "CapabilityError",
    "CapabilityPolicy",
    "DEFAULT_PROFILES",
    "ENV_VAR",
    "READONLY_COMMANDS",
]

ENV_VAR: Final = "CAMOUFOX_CAPABILITIES"

# Keep in sync with the ``cmd`` dispatch in camoufox-session.py (_dispatch).
# Sorted for readability only; the profile values are sets.
ALL_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "act",
        "artifacts",
        "attach-challenge",
        "burn-clear",
        "cancel-challenge",
        "center",
        "challenge-frames",
        "challenge-input",
        "challenge-solved",
        "challenge-surface",
        "challenge-target",
        "click",
        "close",
        "console",
        "console-clear",
        "cookies-clear",
        "cookies-import",
        "cookies-load",
        "cookies-save",
        "dialog-accept",
        "dialog-dismiss",
        "downloads",
        "drag",
        "eval",
        "fingerprint",
        "frame-click",
        "frames-dom",
        "goto",
        "http-get",
        "key",
        "list",
        "list-challenges",
        "net-policy",
        "net-policy-get",
        "network",
        "network-clear",
        "open",
        "pdf",
        "probe",
        "registry",
        "registry-prune",
        "screenshot",
        "session-close",
        "session-create",
        "session-init-script",
        "session-list",
        "sessions",
        "snapshot",
        "solve",
        "solve-turnstile",
        "storage-clear",
        "storage-delete",
        "storage-list",
        "storage-set",
        "trace-start",
        "trace-stop",
        "type",
        "upload",
        "verify",
        "wait",
        "wait-session",
    }
)

# Observational commands.  They do not mutate pages, storage, cookies, or the
# session registry.  File-writing ("screenshot") and navigation are
# intentionally absent.  "wait" is absent because its ``for=js`` mode evaluates
# arbitrary JavaScript.
READONLY_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "artifacts",
        "challenge-frames",
        "challenge-surface",
        "challenge-target",
        "console",
        "downloads",
        "fingerprint",
        "frames-dom",
        "list",
        "list-challenges",
        "net-policy-get",
        "network",
        "snapshot",
        "storage-list",
        "probe",
        "verify",
        "wait-session",
    }
)

# An agent may browse, click, capture and read, but must not get an arbitrary
# execution or credential-movement channel.  Blocked:
#   * eval/type/key/act/upload  -- arbitrary code, text, or keystrokes
#   * challenge-input                    -- the same keystroke channel into a
#     challenge frame (a human mirror may still use the full profile)
#   * attach/cancel/dismiss-challenge    -- would let an agent take or release
#     the single context lease without a human in the loop
#   * cookies-import                    -- moves a whole cookie jar
#   * session-create/close/list/sessions, registry*  -- cross-context metadata
#     and privilege escalation (a new context would use the *default* profile)
#   * session-init-script               -- persistent JS in every future page
#     and frame of the context; an explicit spec `allow` can opt in
#   * burn-clear                        -- would defeat host pacing/cooldowns
# "act" can send a key, so it is blocked as a whole.  If an integration wants
# to allow click-only "act", it must gate the inner action ("click"/"key")
# itself instead of trusting the outer command name.
AGENT_BLOCKED: Final[frozenset[str]] = frozenset(
    {
        "act",
        "attach-challenge",
        "burn-clear",
        "cancel-challenge",
        "challenge-input",
        "cookies-import",
        "eval",
        "http-get",
        "key",
        "net-policy",
        "registry",
        "registry-prune",
        "session-close",
        "session-create",
        "session-init-script",
        "session-list",
        "sessions",
        "trace-start",
        "trace-stop",
        "pdf",
        "type",
        "upload",
    }
)

#: Built-in profiles.  ``full`` covers every known daemon command; ``readonly``
#: is observational only; ``agent`` is full minus :data:`AGENT_BLOCKED`.
DEFAULT_PROFILES: dict[str, frozenset[str]] = {
    "full": ALL_COMMANDS,
    "readonly": READONLY_COMMANDS,
    "agent": ALL_COMMANDS - AGENT_BLOCKED,
}

_SPEC_KEYS: Final = frozenset({"default", "contexts", "allow", "deny"})


class CapabilityError(Exception):
    """Raised for invalid policy specs and denied commands.

    For denials, ``command``, ``context_id``, ``profile`` and ``reason`` carry
    structured details; configuration errors leave them as ``None``.  The
    daemon should turn a denied check into a protocol error and should refuse
    to start when :meth:`CapabilityPolicy.from_env` raises.
    """

    def __init__(
        self,
        message: str,
        *,
        command: str | None = None,
        context_id: str | None = None,
        profile: str | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(message)
        self.command = command
        self.context_id = context_id
        self.profile = profile
        self.reason = reason


class CapabilityPolicy:
    """Immutable command policy with per-context profile overrides.

    Resolution order for a command:

    1. the global ``deny`` set always wins;
    2. the global ``allow`` set may grant a command outside the profile;
    3. otherwise the command must be contained in the context's profile.

    Unknown profile names are rejected by the constructor.  Unknown command
    names are denied unless a spec explicitly allows them, which keeps future
    daemon commands closed by default.
    """

    __slots__ = ("_allow", "_context_profiles", "_default_profile", "_deny")

    def __init__(
        self,
        default_profile: str = "full",
        context_profiles: Mapping[str, str] | None = None,
        allow: Collection[str] = (),
        deny: Collection[str] = (),
    ) -> None:
        self._default_profile = _validate_profile(default_profile, "default profile")
        self._context_profiles = _validate_contexts(context_profiles)
        self._allow = _freeze_commands(allow, "allow")
        self._deny = _freeze_commands(deny, "deny")

    @classmethod
    def from_spec(cls, spec: Mapping[str, Any] | None = None) -> CapabilityPolicy:
        """Build a policy from a parsed spec.

        Accepted shape::

            {
              "default": "full" | "readonly" | "agent",
              "contexts": {"<context-id>": "<profile>"},
              "allow": ["<command>", ...],
              "deny": ["<command>", ...],
            }

        Every key is optional; ``{}`` means ``{"default": "full"}``.  Extra keys
        are rejected so typos cannot silently weaken a policy.  ``allow`` and
        ``deny`` accept unknown command names as a forward-compatible escape
        hatch; ``deny`` still wins.
        """
        if spec is None:
            spec = {}
        if not isinstance(spec, Mapping):
            raise CapabilityError(
                f"capability spec must be a mapping, got {type(spec).__name__}"
            )

        unknown = [
            key for key in spec if not isinstance(key, str) or key not in _SPEC_KEYS
        ]
        if unknown:
            names = ", ".join(sorted(repr(key) for key in unknown))
            raise CapabilityError(
                f"unknown capability spec key(s): {names}; "
                f"allowed: {', '.join(sorted(_SPEC_KEYS))}"
            )

        default_profile = spec.get("default", "full")
        raw_contexts = spec.get("contexts", {})
        allow = spec.get("allow", ())
        deny = spec.get("deny", ())
        return cls(
            default_profile=default_profile,
            context_profiles=raw_contexts,
            allow=allow,
            deny=deny,
        )

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> CapabilityPolicy:
        """Build a policy from ``CAMOUFOX_CAPABILITIES`` (JSON).

        Missing, empty, or whitespace-only values mean ``full``.  Invalid JSON,
        non-object JSON, and invalid specs raise :class:`CapabilityError`; the
        daemon should treat that as a startup error, not fall back to full.
        """
        environ: Mapping[str, str] = os.environ if env is None else env
        raw = environ.get(ENV_VAR)
        if raw is None:
            return cls.from_spec({})
        if not isinstance(raw, str):
            raise CapabilityError(
                f"{ENV_VAR} must be a string, got {type(raw).__name__}"
            )
        if not raw.strip():
            return cls.from_spec({})
        try:
            spec = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CapabilityError(f"{ENV_VAR} is not valid JSON: {exc}") from exc
        if not isinstance(spec, Mapping):
            raise CapabilityError(
                f"{ENV_VAR} must contain a JSON object, got {type(spec).__name__}"
            )
        return cls.from_spec(spec)

    @property
    def default_profile(self) -> str:
        """Profile used when no context override matches."""
        return self._default_profile

    @property
    def context_profiles(self) -> Mapping[str, str]:
        """Read-only mapping of context id to profile name."""
        return self._context_profiles

    @property
    def allow(self) -> frozenset[str]:
        """Commands granted globally, in addition to the profile."""
        return self._allow

    @property
    def deny(self) -> frozenset[str]:
        """Commands denied globally; this set always wins."""
        return self._deny

    def profile_for(self, context_id: str | None = None) -> str:
        """Return the profile name for *context_id*.

        ``None``, an empty string, and unknown context ids fall back to the
        default profile.  A spec entry for ``"default"`` overrides that
        fallback, which makes it possible to restrict the default context while
        granting named contexts more access.
        """
        if context_id is None:
            return self._default_profile
        if not isinstance(context_id, str):
            raise CapabilityError(
                f"context_id must be a string, got {type(context_id).__name__}"
            )
        cid = context_id.strip()
        if not cid:
            return self._default_profile
        return self._context_profiles.get(cid, self._default_profile)

    def allows(self, command: str, context_id: str | None = None) -> bool:
        """Return whether *command* is allowed for *context_id*.

        Invalid command values (``None``, empty, non-string) yield ``False``.
        Invalid ``context_id`` values raise :class:`CapabilityError`, matching
        :meth:`profile_for`; daemon callers pass the normalized session id.
        """
        name = _normalize_command(command)
        if name is None:
            return False
        profile = self.profile_for(context_id)
        return self._denial(name, profile) is None

    def check(self, command: str, context_id: str | None = None) -> None:
        """Raise :class:`CapabilityError` unless *command* is allowed."""
        name = _normalize_command(command)
        if name is None:
            raise CapabilityError(
                f"capability denied: invalid command {command!r}",
                command=None,
                context_id=context_id if isinstance(context_id, str) else None,
                reason="invalid",
            )
        profile = self.profile_for(context_id)
        denial = self._denial(name, profile)
        if denial is None:
            return
        reason, detail = denial
        cid = context_id.strip() if isinstance(context_id, str) else None
        where = f"context {cid!r}" if cid else "the default context"
        raise CapabilityError(
            f"capability denied: {name!r} for {where} "
            f"(profile {profile!r}): {detail}",
            command=name,
            context_id=cid,
            profile=profile,
            reason=reason,
        )

    def check_message(
        self,
        message: Mapping[str, object],
        context_id: str | None = None,
    ) -> None:
        """Check a complete daemon message, including delegated capabilities.

        Some commands multiplex capabilities: ``act`` delegates to ``click`` or
        ``key``; ``act`` and ``wait`` with ``for="js"`` evaluate caller-supplied
        JavaScript and therefore require the ``eval`` capability too.  Dispatch
        code should use this method instead of :meth:`check`, otherwise a
        restricted profile can reach ``eval`` through one of those secondary
        channels.  ``probe`` is read-only metadata (health, frames, workers,
        inventory) and never evaluates JavaScript.
        """
        if not isinstance(message, Mapping):
            raise CapabilityError(
                f"message must be a mapping, got {type(message).__name__}"
            )
        raw_command = message.get("cmd")
        command = raw_command if isinstance(raw_command, str) else ""
        self.check(command, context_id)
        if command == "act":
            action = message.get("action")
            if isinstance(action, str):
                self.check(action, context_id)
        if command in ("act", "wait") and message.get("for") == "js":
            self.check("eval", context_id)

    def allows_message(
        self,
        message: Mapping[str, object],
        context_id: str | None = None,
    ) -> bool:
        """Boolean variant of :meth:`check_message`."""
        try:
            self.check_message(message, context_id)
        except CapabilityError:
            return False
        return True

    def allowed_commands(self, context_id: str | None = None) -> frozenset[str]:
        """Return the effective command set for *context_id*.

        The result is ``profile | allow - deny``.  It may contain unknown
        command names if a spec explicitly allowed them.
        """
        profile = self.profile_for(context_id)
        return frozenset((DEFAULT_PROFILES[profile] | self._allow) - self._deny)

    def to_spec(self) -> dict[str, Any]:
        """Return a canonical, JSON-serializable spec for logging or round trips."""
        return {
            "default": self._default_profile,
            "contexts": dict(self._context_profiles),
            "allow": sorted(self._allow),
            "deny": sorted(self._deny),
        }

    def _denial(self, command: str, profile: str) -> tuple[str, str] | None:
        if command in self._deny:
            return ("deny", "command is on the global deny list")
        if command in self._allow:
            return None
        if command in DEFAULT_PROFILES[profile]:
            return None
        if command not in ALL_COMMANDS:
            return ("unknown", "unknown command (fail-closed)")
        return ("profile", f"not in profile {profile!r}")

    def __repr__(self) -> str:
        return (
            "CapabilityPolicy("
            f"default_profile={self._default_profile!r}, "
            f"context_profiles={dict(self._context_profiles)!r}, "
            f"allow={sorted(self._allow)!r}, deny={sorted(self._deny)!r})"
        )


def _normalize_command(command: object) -> str | None:
    if not isinstance(command, str):
        return None
    name = command.strip()
    return name or None


def _validate_profile(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CapabilityError(
            f"{label} must be a profile name, got {type(value).__name__}"
        )
    name = value.strip()
    if name not in DEFAULT_PROFILES:
        expected = ", ".join(sorted(DEFAULT_PROFILES))
        raise CapabilityError(
            f"{label}: unknown profile {name!r}; expected one of: {expected}"
        )
    return name


def _validate_contexts(raw: Mapping[str, str] | None) -> Mapping[str, str]:
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise CapabilityError(
            f"contexts must be a mapping, got {type(raw).__name__}"
        )
    cleaned: dict[str, str] = {}
    for context_id, profile in raw.items():
        if not isinstance(context_id, str) or not context_id.strip():
            raise CapabilityError(
                f"context ids must be non-empty strings, got {context_id!r}"
            )
        cid = context_id.strip()
        cleaned[cid] = _validate_profile(profile, f"context {cid!r}")
    return MappingProxyType(cleaned)


def _freeze_commands(values: Collection[str], label: str) -> frozenset[str]:
    if isinstance(values, (str, bytes)):
        raise CapabilityError(f"{label} must be a collection of commands, not a string")
    try:
        items = list(values)
    except TypeError as exc:
        raise CapabilityError(
            f"{label} must be a collection of commands, got {type(values).__name__}"
        ) from exc
    commands: set[str] = set()
    for item in items:
        name = _normalize_command(item)
        if name is None:
            raise CapabilityError(
                f"{label} entries must be non-empty strings, got {item!r}"
            )
        commands.add(name)
    return frozenset(commands)
