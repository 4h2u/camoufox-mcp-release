"""Filesystem path jail for daemon path arguments.

A caller-supplied path is only accepted when its fully resolved form is equal
to one of the configured roots or lies below such a root. Because resolution
happens before the containment check, symlinks cannot be used to escape the
jail, and a path that is itself a symlink is returned as its target.

The module is deliberately pure: no directory or file is created, nothing is
written, and the process working directory is never changed. The only
filesystem reads are ``expanduser``, ``realpath`` (via ``Path.resolve``) and,
with ``must_exist=True``, an existence check.

Typical use::

    roots = [ROOT, ROOT / "inbox"]
    dest = resolve_path(msg["path"], roots, base=ROOT)

The returned path is safe to hand to a browser or to ``open()``; callers must
use it directly and must not re-expand it later (a jail check is not a
replacement for keeping the parent directory private).
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

__all__ = ["PathJailError", "resolve_path", "assert_under", "OUTSIDE_ROOTS_MESSAGE"]

#: Stable error prefix for containment failures (callers may match on it).
OUTSIDE_ROOTS_MESSAGE = "path outside allowed roots"


class PathJailError(ValueError):
    """A path argument is empty, malformed, missing, or outside the jail."""


def _as_text(value: object, *, field: str) -> str:
    """Return *value* as a non-empty string without NUL bytes.

    Accepts ``str`` and ``os.PathLike[str]``. ``bytes`` and arbitrary objects
    are rejected so that encoding mistakes cannot smuggle a different path in.
    """
    try:
        text = os.fspath(value)
    except TypeError as exc:
        raise PathJailError(
            f"{field} must be a string or os.PathLike, got {type(value).__name__}"
        ) from exc
    if isinstance(text, bytes):
        raise PathJailError(f"{field} must be text, not bytes")
    if not isinstance(text, str):
        raise PathJailError(
            f"{field} must be a string or os.PathLike, got {type(text).__name__}"
        )
    if "\x00" in text:
        raise PathJailError(f"{field} must not contain NUL bytes")
    if not text.strip():
        raise PathJailError(f"{field} must not be empty")
    return text


def _resolve_text(text: str, *, field: str) -> Path:
    """Expand ``~`` and resolve *text* against the current process directory."""
    try:
        return Path(os.path.expanduser(text)).resolve(strict=False)
    except (OSError, RuntimeError) as exc:  # symlink loops, permissions, ...
        raise PathJailError(f"cannot resolve {field} {text!r}: {exc}") from exc


def _base_dir(base: Path | None) -> Path:
    """Resolve the base directory, defaulting to the current working directory."""
    if base is None:
        try:
            return Path.cwd()
        except OSError as exc:
            raise PathJailError(f"cannot determine current directory: {exc}") from exc
    return _resolve_text(_as_text(base, field="base"), field="base")


def _resolve_roots(roots: Sequence[Path]) -> tuple[Path, ...]:
    """Resolve every root once; reject an empty or malformed root list."""
    if isinstance(roots, (str, bytes, os.PathLike)):
        raise PathJailError("roots must be a sequence of paths, not a single path")
    try:
        items = list(roots)
    except TypeError as exc:
        raise PathJailError("roots must be a sequence of paths") from exc
    if not items:
        raise PathJailError("at least one root is required")
    return tuple(
        _resolve_text(_as_text(item, field="root"), field="root") for item in items
    )


def _candidate(raw: str | os.PathLike[str], base: Path | None) -> Path:
    """Turn *raw* into an absolute, symlink-resolved path."""
    text = _as_text(raw, field="path")
    candidate = Path(os.path.expanduser(text))
    if not candidate.is_absolute():
        candidate = _base_dir(base) / candidate
    try:
        return candidate.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise PathJailError(f"cannot resolve path {text!r}: {exc}") from exc


def _check_under(target: Path, roots: Sequence[Path]) -> Path:
    """Return *target* when it is a root or below a root, else raise."""
    for root in roots:
        if target == root or root in target.parents:
            return target
    raise PathJailError(f"{OUTSIDE_ROOTS_MESSAGE}: {str(target)!r}")


def assert_under(path: str | os.PathLike[str], roots: Sequence[Path]) -> Path:
    """Resolve *path* (relative to the current directory) and enforce *roots*.

    Args:
        path: Absolute or relative path to verify.
        roots: Allowed directories. Equality with a root is allowed.

    Returns:
        The resolved ``Path``.

    Raises:
        PathJailError: If *path* is empty, contains NUL, cannot be resolved, or
            resolves outside every root (including through symlinks).
    """
    target = _candidate(path, base=None)
    return _check_under(target, _resolve_roots(roots))


def resolve_path(
    raw: str | os.PathLike[str],
    roots: Sequence[Path],
    *,
    must_exist: bool = False,
    base: Path | None = None,
) -> Path:
    """Expand, resolve, and jail *raw* inside *roots*.

    Relative paths are joined onto *base* (default: the current working
    directory) before resolution, so ``..`` segments are evaluated against the
    real filesystem. ``~`` is expanded first. Symlinks are followed and the
    resolved target must still be a root or below one; a link inside a root
    that points outside is therefore rejected.

    Args:
        raw: Path to check. ``str`` and ``os.PathLike[str]`` are accepted;
            empty strings, whitespace-only strings, NUL bytes, and ``bytes``
            are rejected.
        roots: Allowed directories. A path equal to a root is allowed.
        must_exist: If true, the resolved path must exist (a broken symlink
            counts as missing). Existence is never created as a side effect.
        base: Directory used for relative *raw* values. ``None`` means the
            current working directory.

    Returns:
        The absolute, resolved ``Path``. No file or directory is created.

    Raises:
        PathJailError: For malformed input, unresolvable paths, missing paths
            when ``must_exist`` is set, or paths outside all roots. Note that
            containment is checked before existence, so an outside path is
            reported as outside even when ``must_exist`` is true.
    """
    resolved_roots = _resolve_roots(roots)
    target = _candidate(raw, base=base)
    _check_under(target, resolved_roots)
    if must_exist and not target.exists():
        raise PathJailError(f"path does not exist: {str(target)!r}")
    return target
