"""Bounded MCP tool output plus on-disk artifacts for oversized answers.

The stdio MCP server used to cut every text answer at 20 000 characters.  A
silent cut loses data: a large DOM snapshot or a captured JSON dump arrives
truncated with no way to recover the rest.  This module makes the cut explicit.

* A result that fits the byte (and optional character) budget is returned
  unchanged.
* A larger result is written to ``<CAMOUFOX_HOME>/artifacts/`` with mode
  ``0600``.  The tool answer keeps a bounded preview and names the artifact
  path plus ``total``/``returned``/``truncated`` in bytes.

The text that is written is the text the caller already has: the MCP server
redacts a reply before it reaches this module, so an artifact never contains a
raw token that the inline answer would have redacted.  Snapshot artifacts
contain no form values either, because the snapshot reply never carries them.

Only files created by this module (``out-*.txt``) are evicted.  A foreign file
in the artifact directory is left alone.  Names are generated here and pass a
strict allowlist, so a tool name can never steer a write outside the directory.
"""

from __future__ import annotations

import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "ARTIFACT_PREFIX",
    "ARTIFACT_SUFFIX",
    "ArtifactNameError",
    "DEFAULT_ARTIFACT_MAX",
    "DEFAULT_MAX_BYTES",
    "ENV_ARTIFACT_MAX",
    "ENV_MAX_BYTES",
    "Fit",
    "OutputBudgetError",
    "apply_budget",
    "artifact_dir",
    "artifact_max",
    "evict_artifacts",
    "max_bytes",
    "safe_name",
    "truncate",
    "unique_name",
    "write_artifact",
]

ENV_MAX_BYTES = "CAMOUFOX_OUTPUT_MAX_BYTES"
ENV_ARTIFACT_MAX = "CAMOUFOX_ARTIFACT_MAX"
ENV_HOME = "CAMOUFOX_HOME"

DEFAULT_MAX_BYTES = 200_000
DEFAULT_ARTIFACT_MAX = 100

ARTIFACT_PREFIX = "out-"
ARTIFACT_SUFFIX = ".txt"

#: A generated artifact name: starts with a letter or digit, then a bounded
#: set of characters.  ``..`` is rejected separately, so no name can climb out
#: of the artifact directory even before the resolved-path check.
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_MAX_NAME = 120


class OutputBudgetError(Exception):
    """An oversized answer could not be stored or measured."""


class ArtifactNameError(ValueError):
    """An artifact name is empty, too long, or could escape the directory."""


@dataclass(frozen=True)
class Fit:
    """The bounded text plus the numbers reported to the client."""

    text: str
    total: int
    returned: int
    truncated: bool
    path: Path | None = None


def _env_int(env: Any, name: str, default: int, low: int) -> int:
    raw = env.get(name) if hasattr(env, "get") else None
    if raw in (None, ""):
        return default
    try:
        value = int(str(raw).strip(), 10)
    except (TypeError, ValueError):
        return default
    if value < low:
        return default
    return value


def max_bytes(env: Any = None) -> int:
    """Inline byte budget per tool answer (``CAMOUFOX_OUTPUT_MAX_BYTES``)."""
    environ = os.environ if env is None else env
    return _env_int(environ, ENV_MAX_BYTES, DEFAULT_MAX_BYTES, 1)


def artifact_max(env: Any = None) -> int:
    """Number of kept output artifacts (``CAMOUFOX_ARTIFACT_MAX``).

    ``0`` disables eviction; a negative or non-numeric value falls back to the
    default.  Only artifacts written by this module are counted.
    """
    environ = os.environ if env is None else env
    raw = environ.get(ENV_ARTIFACT_MAX) if hasattr(environ, "get") else None
    if raw in (None, ""):
        return DEFAULT_ARTIFACT_MAX
    try:
        value = int(str(raw).strip(), 10)
    except (TypeError, ValueError):
        return DEFAULT_ARTIFACT_MAX
    if value < 0:
        return DEFAULT_ARTIFACT_MAX
    return value


def artifact_dir(home: str | os.PathLike[str] | None = None) -> Path:
    """Return ``<CAMOUFOX_HOME>/artifacts`` without creating it."""
    if home is None:
        home = os.environ.get(ENV_HOME) or (
            Path.home() / ".local/share/camoufox-mcp"
        )
    return Path(home) / "artifacts"


def safe_name(name: object) -> str:
    """Validate one artifact file name and return it.

    Raises:
        ArtifactNameError: The name is not a plain file name.  Separators,
            ``..``, a leading dot, control characters and overlong names are
            rejected instead of being rewritten, so a caller cannot silently
            end up with a different file than it asked for.
    """
    if not isinstance(name, str):
        raise ArtifactNameError("artifact name must be a string")
    if not name:
        raise ArtifactNameError("artifact name must not be empty")
    if len(name) > _MAX_NAME:
        raise ArtifactNameError(f"artifact name must be at most {_MAX_NAME} characters")
    if name in (".", "..") or ".." in name:
        raise ArtifactNameError("artifact name must not contain '..'")
    if "/" in name or "\\" in name or "\x00" in name:
        raise ArtifactNameError("artifact name must not contain a path separator")
    if name.startswith("."):
        raise ArtifactNameError("artifact name must not start with a dot")
    if not _NAME_RE.fullmatch(name):
        raise ArtifactNameError(
            "artifact name may only contain letters, digits, dot, dash and underscore"
        )
    return name


def unique_name(tool: object, *, now: float | None = None, token: str | None = None) -> str:
    """Return a collision-resistant ``out-*.txt`` name for *tool*.

    The tool part is reduced to a short slug; the timestamp and random token
    keep two calls in the same second apart.  The result always passes
    :func:`safe_name`.
    """
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() if now is None else now))
    slug = re.sub(r"[^a-z0-9]+", "-", str(tool or "").lower()).strip("-")[:40]
    if not slug:
        slug = "output"
    nonce = token if token is not None else secrets.token_hex(4)
    nonce = re.sub(r"[^a-z0-9]+", "", str(nonce).lower())[:16] or "0"
    return safe_name(f"{ARTIFACT_PREFIX}{stamp}-{slug}-{nonce}{ARTIFACT_SUFFIX}")


def evict_artifacts(
    directory: str | os.PathLike[str],
    max_files: int,
    *,
    prefix: str = ARTIFACT_PREFIX,
    suffix: str = ARTIFACT_SUFFIX,
    keep: str | os.PathLike[str] | None = None,
) -> list[Path]:
    """Delete the oldest ``prefix*suffix`` regular files until *max_files* remain.

    ``max_files <= 0`` disables eviction.  Symlinks and foreign files are
    ignored (and never followed).  Only the module's own ``out-*.txt`` output
    files match by default; a foreign ``out-note.log`` is left alone.  *keep*
    (the file just written) is never evicted and still counts toward the
    limit.  A file that disappears during the scan is skipped; the function
    returns the paths it removed.
    """
    if max_files <= 0:
        return []
    root = Path(directory)
    try:
        entries = list(root.iterdir())
    except OSError:
        return []
    protected = Path(keep) if keep is not None else None
    candidates: list[tuple[int, str, Path]] = []
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_file():
                continue
            if protected is not None and entry == protected:
                continue
            if not entry.name.startswith(prefix):
                continue
            if suffix and not entry.name.endswith(suffix):
                continue
            candidates.append((entry.stat().st_mtime_ns, entry.name, entry))
        except OSError:
            continue
    limit = max_files
    if protected is not None and protected.exists():
        # The protected file already occupies one slot.
        limit = max(0, max_files - 1)
    if len(candidates) <= limit:
        return []
    candidates.sort()
    removed: list[Path] = []
    for _mtime, _name, path in candidates[: len(candidates) - limit]:
        try:
            path.unlink()
        except OSError:
            continue
        removed.append(path)
    return removed


def write_artifact(
    name: object,
    text: str,
    *,
    directory: str | os.PathLike[str] | None = None,
    max_files: int | None = None,
    prefix: str = ARTIFACT_PREFIX,
) -> Path:
    """Write *text* as a mode-0600 artifact and return its path.

    The directory is created with mode 0700 when missing.  The target is
    opened with ``O_CREAT|O_EXCL``, so an existing file or symlink is never
    followed, and the resolved path is checked against the artifact directory
    as a second line of defence against traversal.

    Raises:
        ArtifactNameError: The name is unsafe.
        OutputBudgetError: The directory or file could not be written.
    """
    if not isinstance(text, str):
        raise TypeError("artifact text must be a string")
    filename = safe_name(name)
    root = Path(directory) if directory is not None else artifact_dir()
    created = not root.exists()
    try:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if created:
            os.chmod(root, 0o700)
    except OSError as exc:
        raise OutputBudgetError(f"cannot create artifact directory {root}: {exc}") from exc
    target = root / filename
    try:
        resolved_root = root.resolve()
        resolved_target = target.resolve()
        if resolved_target.parent != resolved_root:
            raise ArtifactNameError("artifact path escapes the artifact directory")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except ArtifactNameError:
        raise
    except OSError as exc:
        raise OutputBudgetError(f"cannot create artifact {target}: {exc}") from exc
    try:
        os.fchmod(fd, 0o600)
    except OSError as exc:
        os.close(fd)
        raise OutputBudgetError(f"cannot set mode on artifact {target}: {exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    except OSError as exc:
        raise OutputBudgetError(f"cannot write artifact {target}: {exc}") from exc
    evict_artifacts(
        root,
        artifact_max() if max_files is None else max_files,
        prefix=prefix,
        suffix=ARTIFACT_SUFFIX,
        keep=target,
    )
    # The just-written file is protected even if the clock moved backwards and
    # its mtime is not the newest.  If an operator sets 0, eviction is off.
    return target


def truncate(text: str, byte_limit: int, char_limit: int | None = None) -> str:
    """Cut *text* to at most *byte_limit* UTF-8 bytes and *char_limit* chars.

    A multibyte character is never split: the byte cut is decoded with
    ``errors="ignore"`` and the result is what ``returned`` reports.
    """
    if byte_limit < 0:
        byte_limit = 0
    if char_limit is not None:
        if char_limit < 0:
            char_limit = 0
        text = text[:char_limit]
    raw = text.encode("utf-8")
    if len(raw) <= byte_limit:
        return text
    return raw[:byte_limit].decode("utf-8", "ignore")


def _header(path: Path, total: int, returned: int) -> str:
    return (
        f"[camoufox output] total={total} returned={returned} truncated=true\n"
        f"artifact: {path} (0600)\n"
    )


def _fit(text: str, *, byte_limit: int, char_limit: int | None, path: Path) -> Fit:
    """Build the bounded preview for *text*, which is already on disk."""
    total = len(text.encode("utf-8"))
    # Reserve the widest header the final ``returned`` value can need, so the
    # header length never depends on the number it reports.  The real header
    # is then at most as long as the reservation.
    reserve = _header(path, total, byte_limit)
    text_budget = max(0, byte_limit - len(reserve.encode("utf-8")))
    if char_limit is None:
        text_budget_chars = None
    else:
        text_budget_chars = max(0, char_limit - len(reserve))
    preview = truncate(text, text_budget, text_budget_chars)
    returned = len(preview.encode("utf-8"))
    header = _header(path, total, returned)
    return Fit(
        text=header + preview,
        total=total,
        returned=returned,
        truncated=True,
        path=path,
    )


def apply_budget(
    tool: str,
    payload: dict[str, Any],
    *,
    env: Any = None,
    directory: str | os.PathLike[str] | None = None,
    max_files: int | None = None,
    char_limit: int | None = None,
) -> dict[str, Any]:
    """Bound the text blocks of an MCP tool result.

    Args:
        tool: Tool name, used for the artifact file name.
        payload: MCP result with a ``content`` list (or string).
        env: Environment mapping; ``os.environ`` by default.
        directory: Artifact directory; ``CAMOUFOX_HOME/artifacts`` by default.
        max_files: Kept artifact count; ``CAMOUFOX_ARTIFACT_MAX`` by default.
        char_limit: Extra character cap for fenced page content.  The MCP
            server passes ``untrusted.MAX_INLINE`` for content tools so the
            fencing layer never has to cut a second time.

    Returns:
        The original object when everything fits; otherwise a shallow copy
        whose first text block carries the header and preview.  Additional
        text blocks are merged into the artifact and removed from the answer.
    """
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dict")
    content = payload.get("content")
    if isinstance(content, str):
        texts = [content]
        string_content = True
    elif isinstance(content, list):
        texts = [
            block["text"]
            for block in content
            if isinstance(block, dict)
            and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        ]
        string_content = False
    else:
        return payload
    if not texts:
        return payload

    joined = "\n".join(texts)
    byte_limit = max_bytes(env)
    total = len(joined.encode("utf-8"))
    if total <= byte_limit and (char_limit is None or len(joined) <= char_limit):
        return payload

    target_dir = directory
    if target_dir is None:
        environ = os.environ if env is None else env
        home = environ.get(ENV_HOME) if hasattr(environ, "get") else None
        target_dir = Path(home) / "artifacts" if home else artifact_dir()
    path = write_artifact(
        unique_name(tool),
        joined,
        directory=target_dir,
        max_files=artifact_max(env) if max_files is None else max_files,
    )
    fit = _fit(joined, byte_limit=byte_limit, char_limit=char_limit, path=path)

    if string_content:
        return {**payload, "content": fit.text}

    first = None
    output: list[Any] = []
    for block in content:
        if (
            isinstance(block, dict)
            and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        ):
            if first is None:
                first = True
                output.append({**block, "text": fit.text})
            continue
        output.append(block)
    return {**payload, "content": output}
