"""Global session registry shared by every Camoufox profile.

The registry used to live inside each session directory
(``<session-dir>/registry/<name>.json``), so ``camoufox-profile list`` and the
MCP tools could only see the daemons that happened to share a directory.  This
module stores all of them below one global root instead::

    <root>/<profile>/<name>.json
    <root>/.lock

``<root>`` defaults to ``~/.local/share/camoufox-mcp/registry`` and can be
overridden with the ``CAMOUFOX_REGISTRY_DIR`` environment variable.  The
override is read on every call, which keeps tests isolated and lets one shell
point at a different tree without re-importing the module.

An entry is a JSON object with at least ``name``, ``profile``, ``socket``,
``pid``, ``started_at``, ``version`` and ``updated_at``.  Additional keys are
preserved.  ``profile`` names the profile directory (for example ``alpha`` or
``session``), not the browser profile path; the storage location is
authoritative and ``write_entry`` always sets both ``profile`` and
``updated_at`` itself.

Safety properties:

* Writes are atomic: a ``mkstemp`` file in the target directory is written,
  ``fsync``-ed and ``os.replace``-d over the target.  Readers therefore only
  ever see complete JSON files and do not need the lock.
* Entry files are created with mode ``0600``.
* Every mutating operation (``write_entry``, ``prune``, ``migrate_from``)
  serialises on an exclusive ``fcntl.flock`` on ``<root>/.lock``.
* Profile names and entry names must match ``[A-Za-z0-9_.-]{1,64}``.  Invalid
  names raise :class:`RegistryError` instead of being silently rewritten, so a
  typo cannot merge two sessions or escape the registry root.  A trailing
  ``.json`` on ``name`` is accepted for convenience and dropped; the stored
  entry name is always the bare component.
* ``prune`` only deletes entries whose socket is missing.  Corrupt JSON is
  left alone because its socket cannot be determined.

Typical daemon startup::

    migrate_from(ROOT / "registry", profile_name_from_env())
    write_entry(profile_name_from_env(), payload)

Typical monitor use::

    for entry in read_entries():
        ...
    removed = prune()
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import logging
import os
import re
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

__all__ = [
    "RegistryError",
    "registry_root",
    "entry_path",
    "write_entry",
    "read_entries",
    "prune",
    "migrate_from",
]

_LOGGER = logging.getLogger(__name__)

#: Allowed component: 1..64 characters, no path separators, no spaces.
_COMPONENT = re.compile(r"[A-Za-z0-9_.-]{1,64}")
#: Entry file name: the component plus the mandatory ``.json`` suffix.
_ENTRY_FILE = re.compile(r"[A-Za-z0-9_.-]{1,64}\.json")
_JSON_SUFFIX = ".json"
_LOCK_FILE = ".lock"
_MAX_COMPONENT = 64


class RegistryError(Exception):
    """Invalid registry input or a failed registry storage operation."""


def registry_root() -> Path:
    """Return the global registry root.

    ``CAMOUFOX_REGISTRY_DIR`` wins when it contains non-whitespace text;
    ``~`` is expanded.  Otherwise ``~/.local/share/camoufox-mcp/registry`` is
    used.  The path is not created here.
    """
    raw = os.environ.get("CAMOUFOX_REGISTRY_DIR")
    text = raw.strip() if isinstance(raw, str) else ""
    if text:
        return Path(os.path.expanduser(text))
    return Path.home() / ".local" / "share" / "camoufox-mcp" / "registry"


def _component(value: object, field: str) -> str:
    """Validate one path component (profile or bare entry name)."""
    if not isinstance(value, str):
        raise RegistryError(f"{field} must be a string, got {type(value).__name__}")
    if not _COMPONENT.fullmatch(value) or value in {".", ".."}:
        raise RegistryError(
            f"{field} must match [A-Za-z0-9_.-]{{1,{_MAX_COMPONENT}}}, got {value!r}"
        )
    return value


def _logical_name(name: object) -> str:
    """Return the bare entry name; accept an optional ``.json`` suffix."""
    if not isinstance(name, str):
        raise RegistryError(f"name must be a string, got {type(name).__name__}")
    text = name[: -len(_JSON_SUFFIX)] if name.endswith(_JSON_SUFFIX) else name
    return _component(text, "name")


def entry_path(profile: str, name: str) -> Path:
    """Return ``<root>/<profile>/<name>.json`` after validating both names.

    ``name`` may be given with or without the ``.json`` suffix.  The returned
    path is the only place this module stores that entry; it is not created by
    this function.
    """
    clean_profile = _component(profile, "profile")
    clean_name = _logical_name(name)
    return registry_root() / clean_profile / f"{clean_name}{_JSON_SUFFIX}"


def _is_entry_file(path: Path) -> bool:
    """True for a regular, non-symlink file whose name matches the pattern."""
    if not _ENTRY_FILE.fullmatch(path.name):
        return False
    if path.stem in {".", ".."}:
        return False
    try:
        return path.is_file() and not path.is_symlink()
    except OSError:
        return False


def _entry_files(directory: Path) -> list[Path]:
    """Sorted entry files inside *directory*; missing directories yield []."""
    try:
        candidates = sorted(directory.glob("*.json"), key=lambda item: item.name)
    except OSError as exc:
        _LOGGER.warning("registry: cannot list %s: %s", directory, exc)
        return []
    return [path for path in candidates if _is_entry_file(path)]


def _is_profile_dir(path: Path) -> bool:
    """True for a valid profile directory (not a symlink)."""
    if not _COMPONENT.fullmatch(path.name) or path.name in {".", ".."}:
        return False
    try:
        return path.is_dir() and not path.is_symlink()
    except OSError:
        return False


def _profile_names(root: Path, profile: str | None = None) -> list[str]:
    """Profiles to inspect: the requested one or every directory under root."""
    if profile is not None:
        return [_component(profile, "profile")]
    try:
        children = sorted(root.iterdir(), key=lambda item: item.name)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise RegistryError(f"cannot list registry root {root}: {exc}") from exc
    return [child.name for child in children if _is_profile_dir(child)]


def _read_entry_file(path: Path) -> dict[str, Any] | None:
    """Parse one entry file; return None (and log) for unusable files."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        _LOGGER.warning("registry: skipping %s: %s", path, exc)
        return None
    if not isinstance(data, dict):
        _LOGGER.warning("registry: skipping %s: not a JSON object", path)
        return None
    return data


def _sort_key(entry: Mapping[str, Any]) -> tuple[int, float, str, str, str]:
    """Stable order: numeric ``started_at`` first, then strings, then unknown."""
    started = entry.get("started_at")
    profile = str(entry.get("profile", ""))
    name = str(entry.get("name", ""))
    if isinstance(started, (int, float)) and not isinstance(started, bool):
        return (0, float(started), "", profile, name)
    if isinstance(started, str) and started:
        return (1, 0.0, started, profile, name)
    return (2, 0.0, "", profile, name)


def read_entries(profile: str | None = None) -> list[dict[str, Any]]:
    """Return registry entries, optionally restricted to one profile.

    With ``profile=None`` every profile directory is read and each returned
    entry carries its directory name in ``profile``.  Reads take no lock: the
    rename-based writes guarantee complete files.  Unreadable, non-object or
    foreign files are skipped.  A missing root yields an empty list; an
    unreadable root raises :class:`RegistryError`.

    Entries are sorted by ``started_at`` (numeric values before strings), then
    by profile and name.
    """
    root = registry_root()
    entries: list[dict[str, Any]] = []
    for clean_profile in _profile_names(root, profile):
        for path in _entry_files(root / clean_profile):
            data = _read_entry_file(path)
            if data is None:
                continue
            item = dict(data)
            item["profile"] = clean_profile
            name = item.get("name")
            if not isinstance(name, str) or not name:
                item["name"] = path.stem
            entries.append(item)
    entries.sort(key=_sort_key)
    return entries


@contextlib.contextmanager
def _write_lock() -> Iterator[None]:
    """Exclusive ``fcntl`` lock for every mutating registry operation."""
    root = registry_root()
    try:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise RegistryError(f"cannot create registry root {root}: {exc}") from exc
    lock_path = root / _LOCK_FILE
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        raise RegistryError(f"cannot open registry lock {lock_path}: {exc}") from exc
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise RegistryError(f"cannot lock registry {lock_path}: {exc}") from exc
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _fsync_dir(directory: Path) -> None:
    """Best-effort directory fsync so a rename survives a crash."""
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(fd)
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _atomic_write(path: Path, payload: Mapping[str, Any]) -> None:
    """Write *payload* as JSON to *path* via temp file, fsync and rename."""
    try:
        text = json.dumps(dict(payload), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        data = text.encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RegistryError(f"entry is not JSON serialisable: {exc}") from exc
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RegistryError(
            f"cannot create registry profile directory {path.parent}: {exc}"
        ) from exc

    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        try:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(fd)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)
        os.replace(tmp_path, path)
        tmp_path = None
        _fsync_dir(path.parent)
    except OSError as exc:
        raise RegistryError(f"cannot write registry entry {path}: {exc}") from exc
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()


def _prepare_payload(
    profile: str, data: Mapping[str, Any]
) -> tuple[dict[str, Any], str]:
    """Validate an entry and fill the fields the store owns."""
    if not isinstance(data, Mapping):
        raise RegistryError(f"entry must be a mapping, got {type(data).__name__}")
    payload = dict(data)
    name = _logical_name(payload.get("name"))
    declared = payload.get("profile")
    if declared is not None and declared != profile:
        raise RegistryError(
            f"entry profile {declared!r} does not match target profile {profile!r}"
        )
    socket = payload.get("socket")
    if not isinstance(socket, str) or not socket.strip():
        raise RegistryError("entry socket must be a non-empty string")
    pid = payload.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
        raise RegistryError("entry pid must be a non-negative integer")
    started = payload.get("started_at")
    if (
        isinstance(started, bool)
        or not isinstance(started, (int, float, str))
        or (isinstance(started, str) and not started)
    ):
        raise RegistryError("entry started_at must be a number or a non-empty string")
    version = payload.get("version")
    if not isinstance(version, str) or not version:
        raise RegistryError("entry version must be a non-empty string")

    payload["name"] = name
    payload["profile"] = profile
    payload["updated_at"] = time.time()
    return payload, name


def write_entry(profile: str, data: Mapping[str, Any]) -> Path:
    """Atomically write one entry and return its path.

    *profile* must be the profile directory name.  *data* must contain
    ``name``, ``socket``, ``pid``, ``started_at`` and ``version``; extra keys
    are preserved.  ``profile`` and ``updated_at`` are always set by the
    store, and a conflicting ``profile`` value in *data* is rejected.  A
    failure (validation, serialisation or I/O) raises :class:`RegistryError`
    and leaves any previous entry untouched.
    """
    clean_profile = _component(profile, "profile")
    with _write_lock():
        payload, name = _prepare_payload(clean_profile, data)
        path = registry_root() / clean_profile / f"{name}{_JSON_SUFFIX}"
        _atomic_write(path, payload)
        return path


def _socket_present(socket: object) -> bool:
    """Default liveness check: only the socket file's existence is inspected."""
    if not isinstance(socket, str) or not socket.strip():
        return False
    try:
        return Path(socket).exists()
    except OSError:
        return False


def _socket_missing(socket: object, check: Callable[[object], bool]) -> bool:
    """True when *check* says the socket is gone; check errors count as present."""
    if not isinstance(socket, str) or not socket.strip():
        return True
    try:
        return not bool(check(socket))
    except OSError as exc:
        _LOGGER.warning("registry: socket check failed for %r: %s", socket, exc)
        return False


def prune(
    profile: str | None = None,
    socket_exists: Callable[[object], bool] | None = None,
) -> list[str]:
    """Remove entries whose socket no longer exists and return their paths.

    ``profile`` limits the sweep to one profile.  ``socket_exists`` is an
    injectable predicate (for tests or PID-namespace-aware checks); it defaults
    to plain :meth:`Path.exists`.  Entries without a usable ``socket`` value
    are removed, corrupt JSON is kept because its socket cannot be evaluated.
    Removed paths are absolute strings in deterministic order.  A second run
    returns an empty list.
    """
    clean_profile = _component(profile, "profile") if profile is not None else None
    if socket_exists is None:
        check: Callable[[object], bool] = _socket_present
    elif callable(socket_exists):
        check = socket_exists
    else:
        raise RegistryError("socket_exists must be callable")

    root = registry_root()
    if not root.is_dir():
        return []

    removed: list[str] = []
    with _write_lock():
        for current in _profile_names(root, clean_profile):
            for path in _entry_files(root / current):
                data = _read_entry_file(path)
                if data is None:
                    continue
                if not _socket_missing(data.get("socket"), check):
                    continue
                try:
                    path.unlink()
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    _LOGGER.warning("registry: cannot prune %s: %s", path, exc)
                    continue
                removed.append(str(path))
    return removed


def _sanitize_component(value: object) -> str:
    """Best-effort legacy name cleanup (never used for new writes)."""
    text = value if isinstance(value, str) else ""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", text.strip())
    if cleaned.endswith(_JSON_SUFFIX):
        cleaned = cleaned[: -len(_JSON_SUFFIX)]
    if len(cleaned) > _MAX_COMPONENT:
        cleaned = cleaned[:_MAX_COMPONENT]
    if cleaned in {"", ".", ".."}:
        cleaned = "session"
    return cleaned


def _legacy_payload(
    profile: str, data: Mapping[str, Any], fallback_name: str
) -> dict[str, Any] | None:
    """Convert one flat legacy entry for the new layout.

    Returns ``None`` when the entry has no usable socket (it could never be
    pruned or reached).  Missing ``pid``/``started_at``/``version`` values are
    filled so old files remain readable; ``started_at`` is preserved when it
    is a number or a string.
    """
    socket = data.get("socket")
    if not isinstance(socket, str) or not socket.strip():
        return None

    raw_name = data.get("name")
    if not isinstance(raw_name, str) or not raw_name:
        raw_name = fallback_name
    name = _sanitize_component(raw_name)

    payload = dict(data)
    payload["name"] = name
    payload["profile"] = profile

    pid = data.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
        payload["pid"] = 0

    started = data.get("started_at")
    if (
        isinstance(started, bool)
        or not isinstance(started, (int, float, str))
        or (isinstance(started, str) and not started)
    ):
        payload["started_at"] = time.time()

    version = data.get("version")
    if not isinstance(version, str) or not version:
        payload["version"] = "unknown"

    payload["updated_at"] = time.time()
    return payload


def migrate_from(old_dir: str | Path, profile: str) -> list[Path]:
    """Move entries from a flat legacy registry directory into *profile*.

    ``old_dir`` is the former per-session ``<session-dir>/registry`` directory
    containing ``*.json`` files.  Each readable entry is written atomically to
    ``<root>/<profile>/<name>.json``; the source files are left untouched, so
    a repeated call is safe and simply rewrites the targets with a fresh
    ``updated_at``.

    A missing ``old_dir`` is not an error (fresh installs return ``[]``).
    Corrupt entries and entries without a socket are skipped with a log line
    and do not abort the migration.  The returned paths are the files written,
    in sorted source order.  An invalid *profile* raises
    :class:`RegistryError`.
    """
    clean_profile = _component(profile, "profile")
    try:
        source = Path(old_dir).expanduser()
    except (TypeError, ValueError) as exc:
        raise RegistryError(f"old_dir must be a path, got {old_dir!r}") from exc
    if not source.is_dir():
        return []

    try:
        candidates = sorted(source.glob("*.json"), key=lambda item: item.name)
    except OSError as exc:
        raise RegistryError(f"cannot list legacy registry {source}: {exc}") from exc

    written: list[Path] = []
    with _write_lock():
        root = registry_root()
        for path in candidates:
            if path.is_symlink() or not path.is_file():
                continue
            data = _read_entry_file(path)
            if data is None:
                continue
            payload = _legacy_payload(clean_profile, data, path.stem)
            if payload is None:
                _LOGGER.warning("registry: cannot migrate %s: no socket", path)
                continue
            target = root / clean_profile / f"{payload['name']}{_JSON_SUFFIX}"
            _atomic_write(target, payload)
            written.append(target)
    return written
