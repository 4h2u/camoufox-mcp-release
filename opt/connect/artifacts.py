"""Playwright artifact helpers: tracing, PDF and the video-recording rule.

The module deliberately uses duck typing (``Any``) instead of importing
Playwright.  Production code passes real ``BrowserContext``/``Page`` objects;
tests pass small fakes, so no browser is required to exercise the logic.

All helpers validate that they produced a non-empty file.  Callers can handle
every expected failure through :class:`ArtifactError`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

__all__ = [
    "ArtifactError",
    "UnsupportedArtifact",
    "save_pdf",
    "save_video_note",
    "start_trace",
    "stop_trace",
]

# Playwright reports "chromium" for Chromium and its branded channels.
_CHROMIUM_NAMES = frozenset({"chromium", "chrome"})


class ArtifactError(Exception):
    """An artifact could not be started, written, or verified."""


class UnsupportedArtifact(ArtifactError):
    """The current browser or context cannot produce the requested artifact."""


def _tracing(context: Any) -> Any:
    """Return ``context.tracing`` or raise :class:`ArtifactError`."""
    tracing = getattr(context, "tracing", None)
    if tracing is None:
        raise ArtifactError("context has no tracing")
    return tracing


def _prepare_parent(path: Path, kind: str) -> None:
    """Create the artifact's parent directory, mapping OS errors."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ArtifactError(
            f"cannot create {kind} directory {path.parent}: {exc}"
        ) from exc


def _require_artifact(path: Path, kind: str) -> Path:
    """Return *path* if it is an existing non-empty file.

    Raises:
        ArtifactError: The path is missing, not a regular file, or empty.
    """
    if not path.exists():
        raise ArtifactError(f"{kind} artifact not found: {path}")
    if not path.is_file():
        raise ArtifactError(f"{kind} artifact is not a file: {path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ArtifactError(f"cannot stat {kind} artifact {path}: {exc}") from exc
    if size <= 0:
        raise ArtifactError(f"{kind} artifact is empty: {path}")
    return path


def start_trace(
    context: Any,
    *,
    screenshots: bool = True,
    snapshots: bool = True,
    sources: bool = True,
) -> None:
    """Start Playwright tracing on *context*.

    Args:
        context: A Playwright ``BrowserContext`` (or a duck-typed fake).
        screenshots: Capture a screenshot for each trace step.
        snapshots: Capture DOM snapshots for each trace step.
        sources: Include application sources in the trace.

    Raises:
        ArtifactError: The context has no usable ``tracing.start``.
    """
    start = getattr(_tracing(context), "start", None)
    if not callable(start):
        raise ArtifactError("context.tracing.start is not callable")
    start(screenshots=screenshots, snapshots=snapshots, sources=sources)


def stop_trace(context: Any, path: Path) -> Path:
    """Stop tracing and write the trace archive to *path*.

    The parent directory is created when missing.  The archive is verified to
    exist and to be non-empty before it is returned.

    Args:
        context: A Playwright ``BrowserContext`` (or a duck-typed fake).
        path: Destination for the ``.zip`` trace archive.

    Returns:
        The verified trace path as passed in.

    Raises:
        ArtifactError: Tracing is unavailable, or the file is missing/empty.
    """
    target = Path(path)
    stop = getattr(_tracing(context), "stop", None)
    if not callable(stop):
        raise ArtifactError("context.tracing.stop is not callable")
    _prepare_parent(target, "trace")
    stop(path=str(target))
    return _require_artifact(target, "trace")


def _browser_name(page: Any) -> str | None:
    """Best-effort browser name for *page*, without requiring Playwright.

    Checks ``page.context.browser.browser_type.name`` first, then falls back
    to ``page.browser`` (which some wrappers expose directly).  ``None`` means
    the browser could not be identified.
    """
    sources: list[Any] = []
    context = getattr(page, "context", None)
    if context is not None:
        sources.append(context)
    sources.append(page)

    for source in sources:
        try:
            browser = getattr(source, "browser", None)
        except Exception:
            continue
        if browser is None:
            continue
        browser_type = getattr(browser, "browser_type", None)
        name = getattr(browser_type, "name", None)
        if isinstance(name, str) and name.strip():
            return name.strip().lower()
        name = getattr(browser, "name", None)
        if isinstance(name, str) and name.strip():
            return name.strip().lower()
    return None


def save_pdf(page: Any, path: Path) -> Path:
    """Render *page* to a PDF file (Chromium only).

    Args:
        page: A Playwright ``Page`` (or a duck-typed fake).
        path: Destination for the PDF.

    Returns:
        The verified PDF path as passed in.

    Raises:
        UnsupportedArtifact: The page does not belong to Chromium.
        ArtifactError: The PDF could not be written or is empty.
    """
    target = Path(path)
    if _browser_name(page) not in _CHROMIUM_NAMES:
        raise UnsupportedArtifact("pdf requires chromium")
    pdf = getattr(page, "pdf", None)
    if not callable(pdf):
        raise ArtifactError("page has no callable pdf()")
    _prepare_parent(target, "pdf")
    pdf(path=str(target))
    return _require_artifact(target, "pdf")


_VIDEO_NOTE = """\
Video recording is a context-creation option, not a runtime artifact.

Pass record_video_dir=<dir> (and optionally record_video_size={"width": ...,
"height": ...}) to browser.new_context() or launch_persistent_context() before
opening any page. Playwright then writes one .webm file per page. Recording
cannot be enabled on an already running context, and the file is flushed only
when the page or context is closed. Close the context before reading or moving
the video, and keep the directory inside the session path jail.
"""


def save_video_note() -> str:
    """Return the rule for video recording, which cannot be started later.

    The note is documentation, not an action: Playwright only records video
    when the context is created with ``record_video_dir``.
    """
    return _VIDEO_NOTE
