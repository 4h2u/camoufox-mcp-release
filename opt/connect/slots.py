"""Server-side slot tokens: a capability identity, not a client claim.

A slot token proves *which* agent slot is talking to the daemon.  The daemon
must stop deriving identity from ``session_id``, because every client can send
any session id it likes.  Instead, each client sends its token with every
message::

    {"cmd": "open", "session_id": "scout-1", "slot_token": "<token>", ...}

or the same value in a transport header (``X-Slot-Token``).  The daemon calls
:func:`require_token` on the message (or ``{"slot_token": header}``), then
checks that ``session_id`` is listed in the returned entry's ``contexts``.
``session_id`` merely selects a browser context *after* the token has proven
which slot may use it.

Store format (default ``~/.local/share/camoufox-mcp/slots.json``, mode 0600)::

    {"slots": {"<sha256(token)>": {
        "name": "scout-1",
        "profile": "alpha",
        "contexts": ["scout-1"],
        "created": "2026-11-25T02:36:25+00:00"
    }}}

Only the SHA-256 of a token is stored, never the token itself.  The raw token
lives on the client side (``multiagent/slot.py`` writes it to the slot's
private ``slot.token``/``.env``, both 0600).  The store path can be overridden
with ``CAMOUFOX_SLOTS_FILE``.

For a context-mode slot ``profile`` is only the seed profile (informational)
and ``contexts`` is the security boundary.  For a profile-mode slot the profile
itself is the boundary and the token is scoped to the daemon's ``default``
context.  ``multiagent/slot.py`` always writes at least one context id, so the
daemon can use the strict rule ``session_id in entry["contexts"]`` and deny a
token whose list is empty.

Writes are serialised with ``fcntl`` on ``<store>.lock`` and applied with a
temporary file plus ``os.replace`` (atomic on POSIX, mode 0600), so a reader
never observes a half-written store and a crash cannot truncate it.

An entry may carry an optional ISO-8601 ``expires`` timestamp;
:func:`lookup` treats such an entry as absent once it has passed.  This module
never writes ``expires`` itself; it is a forward-compatible extension for
short-lived slots.

The module is deliberately pure policy/storage logic: it imports neither
Playwright nor the daemon and opens no network sockets.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import tempfile
from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

__all__ = [
    "ENV_PATH",
    "DEFAULT_PATH",
    "SlotsError",
    "add_slot",
    "hash_token",
    "load_slots",
    "lookup",
    "remove_slot",
    "require_token",
]

#: Environment variable that overrides the slot store location.
ENV_PATH: Final[str] = "CAMOUFOX_SLOTS_FILE"

#: Default store; created lazily by :func:`add_slot`.
DEFAULT_PATH: Final[Path] = (
    Path(os.environ.get("CAMOUFOX_HOME") or Path.home() / ".local/share/camoufox-mcp")
    / "slots.json"
)

#: Accepted keys for :func:`require_token`, in priority order.  The first two
#: are the JSON field and the exported environment variable; the last two are
#: common spellings of a transport header (headers are usually lower-cased).
TOKEN_KEYS: Final[tuple[str, ...]] = (
    "slot_token",
    "CF_SLOT_TOKEN",
    "x-slot-token",
    "X-Slot-Token",
)

PathLike = str | os.PathLike[str]
_ISO_KEYS: Final[tuple[str, ...]] = ("created", "expires")


class SlotsError(RuntimeError):
    """Malformed token, unreadable store, or invalid store contents."""


def _store_path(path: PathLike | None = None) -> Path:
    """Resolve the store location: explicit *path*, then env, then default.

    ``~`` is expanded and the path is made absolute.  Resolution happens per
    call, so a caller (or a test) may change ``CAMOUFOX_SLOTS_FILE`` at runtime
    without reloading this module.
    """
    if path is not None:
        try:
            raw = os.fspath(path)
        except TypeError as exc:
            raise SlotsError(
                f"slot store path must be str or os.PathLike, "
                f"got {type(path).__name__}"
            ) from exc
        if isinstance(raw, bytes):
            raise SlotsError("slot store path must be text, not bytes")
        if not raw.strip():
            raise SlotsError("slot store path must not be empty")
    else:
        raw = os.environ.get(ENV_PATH) or str(DEFAULT_PATH)
    try:
        return Path(os.path.expanduser(raw)).resolve(strict=False)
    except (OSError, RuntimeError) as exc:  # symlink loops, permissions, ...
        raise SlotsError(f"cannot resolve slot store path {raw!r}: {exc}") from exc


def _text(value: object, *, field: str) -> str:
    """Return *value* as a non-empty string without NUL bytes or padding."""
    if not isinstance(value, str):
        raise SlotsError(
            f"{field} must be a string, got {type(value).__name__}"
        )
    if (
        not value
        or value != value.strip()
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    ):
        raise SlotsError(
            f"{field} must be a non-empty string without control characters, "
            "NUL bytes, or surrounding whitespace"
        )
    return value


def _parse_time(value: object, *, field: str) -> datetime:
    """Parse an ISO-8601 timestamp; naive values are taken as UTC."""
    text = _text(value, field=field)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SlotsError(f"{field} is not ISO-8601: {text!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _entry(raw: object, digest: str, source: Path) -> dict[str, Any]:
    """Validate one stored entry and return a shallow copy.

    Unknown extra keys survive so a newer writer can add metadata without
    older readers destroying it on rewrite.  Bad types fail closed: a corrupt
    store raises instead of silently authenticating nobody or everybody.
    """
    if not isinstance(raw, dict):
        raise SlotsError(
            f"{source}: entry for {digest[:12]}… must be an object"
        )
    entry = dict(raw)
    entry["name"] = _text(entry.get("name"), field="name")
    profile = entry.get("profile")
    if not isinstance(profile, str) or profile != profile.strip() or any(
        ord(char) < 0x20 or ord(char) == 0x7F for char in profile
    ):
        raise SlotsError(
            f"{source}: profile for {digest[:12]}… must be a string "
            "without control characters or surrounding whitespace"
        )
    contexts = entry.get("contexts")
    if not isinstance(contexts, list):
        raise SlotsError(
            f"{source}: contexts for {digest[:12]}… must be a list of strings"
        )
    cleaned_contexts: list[str] = []
    for item in contexts:
        text = _text(item, field="context")
        if text not in cleaned_contexts:
            cleaned_contexts.append(text)
    entry["contexts"] = cleaned_contexts
    if "created" not in entry:
        raise SlotsError(f"{source}: entry for {digest[:12]}… lacks 'created'")
    for key in _ISO_KEYS:
        if key in entry and entry[key] is not None:
            _parse_time(entry[key], field=key)
    return entry


def _normalise(data: object, source: Path) -> dict[str, dict[str, Any]]:
    """Validate the whole document and return ``{hash: entry}``."""
    if not isinstance(data, dict):
        raise SlotsError(f"{source}: store must be a JSON object")
    slots = data.get("slots")
    if not isinstance(slots, dict):
        raise SlotsError(f"{source}: 'slots' must be a JSON object")
    cleaned: dict[str, dict[str, Any]] = {}
    for digest, raw in slots.items():
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise SlotsError(f"{source}: invalid token hash {digest!r}")
        cleaned[digest] = _entry(raw, digest, source)
    return cleaned


def hash_token(token: str) -> str:
    """Return the lowercase hex SHA-256 of *token*.

    The result is the only form in which a token is stored.  Rejects empty
    strings, non-strings, embedded NULs, and surrounding whitespace: those are
    almost always client bugs and must not silently authenticate.
    """
    if not isinstance(token, str):
        raise SlotsError(f"token must be a string, got {type(token).__name__}")
    if not token or token != token.strip() or any(
        ord(char) < 0x20 or ord(char) == 0x7F for char in token
    ):
        raise SlotsError(
            "token must be a non-empty string without control characters, "
            "NUL bytes, or surrounding whitespace"
        )
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_slots(path: PathLike | None = None) -> dict[str, Any]:
    """Load and validate the store.

    A missing file is not an error: it returns ``{"slots": {}}`` and does not
    create anything.  A present but unreadable, empty, or malformed file
    raises :class:`SlotsError` (fail closed).
    """
    source = _store_path(path)
    try:
        raw = source.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"slots": {}}
    except OSError as exc:
        raise SlotsError(f"cannot read slot store {source}: {exc}") from exc
    if not raw.strip():
        raise SlotsError(f"slot store {source} is empty")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SlotsError(f"slot store {source} is not valid JSON: {exc}") from exc
    return {"slots": _normalise(data, source)}


def _is_expired(entry: Mapping[str, Any]) -> bool:
    """True if the optional ``expires`` timestamp has passed."""
    expires = entry.get("expires")
    if not expires:
        return False
    return _parse_time(expires, field="expires") <= datetime.now(timezone.utc)


def lookup(token: str, path: PathLike | None = None) -> dict[str, Any] | None:
    """Return the slot entry for *token*, or ``None`` if unknown/expired.

    Malformed tokens raise :class:`SlotsError` from :func:`hash_token`; callers
    on a trust boundary should catch it and treat it as "denied".
    """
    digest = hash_token(token)
    entry = load_slots(path)["slots"].get(digest)
    if entry is None or _is_expired(entry):
        return None
    return dict(entry)


def _contexts(value: Iterable[str]) -> list[str]:
    """Validate context ids and remove duplicates while preserving order."""
    if isinstance(value, (str, bytes)):
        raise SlotsError("contexts must be an iterable of strings, not a string")
    try:
        items = list(value)
    except TypeError as exc:
        raise SlotsError("contexts must be an iterable of strings") from exc
    cleaned: list[str] = []
    for item in items:
        text = _text(item, field="context")
        if text not in cleaned:
            cleaned.append(text)
    return cleaned


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _fsync_dir(directory: Path) -> None:
    """Best-effort fsync of *directory* so the rename itself is durable."""
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write(path: Path, data: Mapping[str, Any]) -> None:
    """Write *data* as JSON to *path* via a 0600 temp file plus rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    temp = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload.encode("utf-8"))
        while view:
            written = os.write(fd, view)
            if written <= 0:  # pragma: no cover - regular files always progress
                raise OSError("short write to slot store temp file")
            view = view[written:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        temp.unlink(missing_ok=True)
        raise
    else:
        os.close(fd)
    try:
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    # mkstemp already used 0600; chmod defensively in case of a permissive umask
    # or a pre-existing target with a broader mode.
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    _fsync_dir(path.parent)


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Hold an exclusive ``fcntl`` lock for the duration of a write."""
    lock_path = path.with_name(path.name + ".lock")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as exc:
        raise SlotsError(f"cannot open slot lock {lock_path}: {exc}") from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def add_slot(
    name: str,
    profile: str,
    contexts: Iterable[str],
    path: PathLike | None = None,
) -> str:
    """Create a token for *name* and return it in plaintext exactly once.

    Only the token hash is persisted.  Re-adding an existing name revokes its
    previous token(s): a slot has at most one live capability identity.  Any
    ``expires`` field is intentionally not written; short-lived tokens can be
    added by editing the store or by a future parameter.
    """
    clean_name = _text(name, field="name")
    if not isinstance(profile, str) or profile != profile.strip() or any(
        ord(char) < 0x20 or ord(char) == 0x7F for char in profile
    ):
        raise SlotsError(
            f"profile must be a string without control characters or "
            f"surrounding whitespace, got {type(profile).__name__}"
        )
    clean_contexts = _contexts(contexts)
    source = _store_path(path)
    token = secrets.token_urlsafe(32)
    digest = hash_token(token)
    entry: dict[str, Any] = {
        "name": clean_name,
        "profile": profile,
        "contexts": clean_contexts,
        "created": _now(),
    }
    with _locked(source):
        slots = load_slots(source)["slots"]
        # Revoke older tokens of the same slot name, then bind the new one.
        for old in [key for key, item in slots.items() if item.get("name") == clean_name]:
            del slots[old]
        if digest in slots:  # pragma: no cover - 2**256 collision
            raise SlotsError("token collision; generate a new token")
        slots[digest] = entry
        _atomic_write(source, {"slots": slots})
    return token


def remove_slot(name: str, path: PathLike | None = None) -> bool:
    """Remove every token bound to *name*; return whether anything changed.

    A missing store returns ``False`` and is left missing.  Used by
    ``slot.py release`` so a released slot cannot authenticate anymore.
    """
    clean_name = _text(name, field="name")
    source = _store_path(path)
    with _locked(source):
        slots = load_slots(source)["slots"]
        keep = {
            digest: entry
            for digest, entry in slots.items()
            if entry.get("name") != clean_name
        }
        if len(keep) == len(slots):
            return False
        _atomic_write(source, {"slots": keep})
        return True


def require_token(
    env: Mapping[str, object], path: PathLike | None = None
) -> dict[str, Any]:
    """Return the slot entry for the token in *env*, or raise.

    *env* may be a daemon message (``{"slot_token": ...}``), ``os.environ``
    (``CF_SLOT_TOKEN``), or transport headers (``X-Slot-Token``).  Missing,
    malformed, unknown, and expired tokens all raise :class:`SlotsError`;
    callers should answer with an opaque auth error and close the connection,
    never fall back to ``session_id``.
    """
    if not isinstance(env, Mapping):
        raise SlotsError("env must be a mapping")
    token = ""
    for key in TOKEN_KEYS:
        value = env.get(key)
        if isinstance(value, str) and value.strip():
            # Be lenient about header padding, but never hash padded values.
            token = value.strip()
            break
    if not token:
        raise SlotsError("slot token missing (slot_token / CF_SLOT_TOKEN)")
    entry = lookup(token, path=path)
    if entry is None:
        raise SlotsError("unknown or expired slot token")
    return entry
