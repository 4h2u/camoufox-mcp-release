"""Tests for ``opt/connect/artifacts.py`` using duck-typed fakes.

No real browser or Playwright import is needed.  Run with::

    python3 -m unittest tests.test_artifacts -v
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from opt.connect.artifacts import (  # noqa: E402
    ArtifactError,
    UnsupportedArtifact,
    save_pdf,
    save_video_note,
    start_trace,
    stop_trace,
)


class FakeTracing:
    """Records Playwright tracing calls and optionally writes a fake archive."""

    def __init__(self, writer: Callable[[Path], None] | None = None) -> None:
        self.start_kwargs: dict[str, Any] = {}
        self.stopped_path: str | None = None
        self._writer = writer

    def start(
        self,
        *,
        screenshots: bool = True,
        snapshots: bool = True,
        sources: bool = True,
    ) -> None:
        self.start_kwargs = {
            "screenshots": screenshots,
            "snapshots": snapshots,
            "sources": sources,
        }

    def stop(self, *, path: str) -> None:
        self.stopped_path = path
        if self._writer is not None:
            self._writer(Path(path))


class FakeTracingContext:
    """Minimal BrowserContext stand-in exposing ``tracing``."""

    def __init__(self, writer: Callable[[Path], None] | None = None) -> None:
        self.tracing = FakeTracing(writer)


class FakeBrowserType:
    """Minimal BrowserType stand-in with a Playwright-style ``name``."""

    def __init__(self, name: str | None) -> None:
        self.name = name


class FakeBrowser:
    """Minimal Browser stand-in exposing ``browser_type``."""

    def __init__(self, name: str | None) -> None:
        self.browser_type = FakeBrowserType(name)


class FakePageContext:
    """Minimal BrowserContext stand-in exposing ``browser``."""

    def __init__(self, browser: FakeBrowser | None) -> None:
        self.browser = browser


class FakePage:
    """Minimal Page stand-in with Playwright-compatible ``pdf``."""

    def __init__(
        self,
        browser: FakeBrowser | None = None,
        *,
        via_page: FakeBrowser | None = None,
    ) -> None:
        self.context = FakePageContext(browser)
        if via_page is not None:
            self.browser = via_page
        self.pdf_paths: list[str] = []

    def pdf(self, *, path: str) -> None:
        self.pdf_paths.append(path)
        Path(path).write_bytes(b"%PDF-1.7\n%%EOF\n")


class TracingTests(unittest.TestCase):
    """start_trace/stop_trace call the tracing API and verify the archive."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_start_trace_defaults(self) -> None:
        """Defaults enable screenshots, snapshots and sources."""
        context = FakeTracingContext()
        start_trace(context)
        self.assertEqual(
            context.tracing.start_kwargs,
            {"screenshots": True, "snapshots": True, "sources": True},
        )

    def test_start_trace_overrides(self) -> None:
        """Explicit flags are forwarded unchanged."""
        context = FakeTracingContext()
        start_trace(context, screenshots=False, snapshots=False, sources=False)
        self.assertEqual(
            context.tracing.start_kwargs,
            {"screenshots": False, "snapshots": False, "sources": False},
        )

    def test_start_trace_without_tracing(self) -> None:
        """A context without tracing yields ArtifactError."""

        class NoTracing:
            pass

        with self.assertRaises(ArtifactError) as caught:
            start_trace(NoTracing())
        self.assertIn("tracing", str(caught.exception))

    def test_stop_trace_creates_parent_and_verifies_file(self) -> None:
        """stop_trace creates missing parents and returns the written path."""
        target = self.base / "traces" / "nested" / "trace.zip"
        context = FakeTracingContext(
            writer=lambda path: path.write_bytes(b"PK\x03\x04trace")
        )
        result = stop_trace(context, target)
        self.assertEqual(result, target)
        self.assertEqual(target.read_bytes(), b"PK\x03\x04trace")
        self.assertEqual(context.tracing.stopped_path, str(target))
        self.assertTrue(target.parent.is_dir())

    def test_stop_trace_missing_file(self) -> None:
        """A stop call that creates no file raises ArtifactError."""
        target = self.base / "trace.zip"
        context = FakeTracingContext()
        with self.assertRaises(ArtifactError) as caught:
            stop_trace(context, target)
        self.assertIn("not found", str(caught.exception))
        self.assertEqual(context.tracing.stopped_path, str(target))

    def test_stop_trace_empty_file(self) -> None:
        """An empty trace archive raises ArtifactError."""
        target = self.base / "empty.zip"
        context = FakeTracingContext(writer=lambda path: path.write_bytes(b""))
        with self.assertRaises(ArtifactError) as caught:
            stop_trace(context, target)
        self.assertIn("empty", str(caught.exception))


class PdfTests(unittest.TestCase):
    """PDF support is gated on Chromium and produces a verified file."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_pdf_on_firefox_is_unsupported(self) -> None:
        """Firefox pages are rejected before pdf() is called."""
        page = FakePage(FakeBrowser("firefox"))
        target = self.base / "page.pdf"
        with self.assertRaises(UnsupportedArtifact) as caught:
            save_pdf(page, target)
        self.assertEqual(str(caught.exception), "pdf requires chromium")
        self.assertEqual(page.pdf_paths, [])
        self.assertFalse(target.exists())

    def test_pdf_unknown_browser_is_unsupported(self) -> None:
        """A page without browser metadata is treated as unsupported."""
        page = FakePage(None)
        with self.assertRaises(UnsupportedArtifact) as caught:
            save_pdf(page, self.base / "page.pdf")
        self.assertEqual(str(caught.exception), "pdf requires chromium")
        self.assertEqual(page.pdf_paths, [])

    def test_pdf_on_chromium_returns_path(self) -> None:
        """A Chromium page writes a PDF into a newly created parent."""
        page = FakePage(FakeBrowser("chromium"))
        target = self.base / "pdfs" / "nested" / "page.pdf"
        result = save_pdf(page, target)
        self.assertEqual(result, target)
        self.assertEqual(page.pdf_paths, [str(target)])
        self.assertEqual(target.read_bytes(), b"%PDF-1.7\n%%EOF\n")

    def test_pdf_context_browser_none_uses_page_browser(self) -> None:
        """Detection falls back to ``page.browser`` when the context has none."""
        page = FakePage(None, via_page=FakeBrowser("chromium"))
        target = self.base / "fallback.pdf"
        result = save_pdf(page, target)
        self.assertEqual(result, target)
        self.assertEqual(page.pdf_paths, [str(target)])

    def test_unsupported_is_artifact_error(self) -> None:
        """UnsupportedArtifact is catchable as ArtifactError."""
        self.assertTrue(issubclass(UnsupportedArtifact, ArtifactError))


class VideoNoteTests(unittest.TestCase):
    """The video note documents the context-start-only constraint."""

    def test_note_mentions_record_video_dir(self) -> None:
        """The note names record_video_dir and the real ordering constraint."""
        note = save_video_note()
        self.assertIsInstance(note, str)
        self.assertIn("record_video_dir", note)
        self.assertIn("new_context", note)
        self.assertIn("launch_persistent_context", note)
        self.assertIn("close", note.lower())
        self.assertGreater(len(note), 100)


if __name__ == "__main__":
    unittest.main()
