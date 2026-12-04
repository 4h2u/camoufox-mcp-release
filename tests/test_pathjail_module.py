"""Tests for opt/connect/pathjail.py.

Run from the repository root::

    python3 -m unittest tests.test_pathjail_module -v

The tests only touch a temporary directory and never start the daemon.
"""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from opt.connect.pathjail import (  # noqa: E402  (path bootstrap above)
    OUTSIDE_ROOTS_MESSAGE,
    PathJailError,
    assert_under,
    resolve_path,
)


class PathJailTestBase(unittest.TestCase):
    """Creates ``base/session/inbox`` plus ``base/outside`` in a tmpdir."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.root = self.base / "session"
        self.inbox = self.root / "inbox"
        self.inbox.mkdir(parents=True)
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.note = self.inbox / "note.txt"
        self.note.write_text("ok", encoding="utf-8")
        self.roots = [self.root, self.inbox]


class ApiShapeTests(PathJailTestBase):
    def test_error_is_value_error(self) -> None:
        self.assertTrue(issubclass(PathJailError, ValueError))
        self.assertTrue(issubclass(PathJailError, Exception))

    def test_result_is_resolved_path(self) -> None:
        got = resolve_path(self.note, self.roots)
        self.assertIsInstance(got, Path)
        self.assertTrue(got.is_absolute())
        self.assertEqual(got, self.note.resolve())


class RelativeAndAbsoluteTests(PathJailTestBase):
    def test_relative_against_base(self) -> None:
        self.assertEqual(
            resolve_path("inbox/note.txt", self.roots, base=self.root),
            self.note.resolve(),
        )
        self.assertEqual(
            resolve_path("note.txt", self.roots, base=self.inbox),
            self.note.resolve(),
        )
        self.assertEqual(
            resolve_path(Path("inbox/note.txt"), self.roots, base=self.root),
            self.note.resolve(),
        )

    def test_relative_default_base_is_cwd(self) -> None:
        with contextlib.chdir(self.root):
            self.assertEqual(
                resolve_path("inbox/note.txt", self.roots), self.note.resolve()
            )
            self.assertEqual(assert_under("inbox/note.txt", self.roots), self.note.resolve())

    def test_absolute_accepted(self) -> None:
        self.assertEqual(resolve_path(str(self.note), self.roots), self.note.resolve())
        self.assertEqual(resolve_path(self.note, self.roots), self.note.resolve())

    def test_root_equality(self) -> None:
        self.assertEqual(resolve_path(self.root, self.roots), self.root.resolve())
        self.assertEqual(resolve_path(str(self.inbox), self.roots), self.inbox.resolve())
        self.assertEqual(resolve_path(str(self.inbox) + "/", self.roots), self.inbox.resolve())

    def test_dotdot_staying_inside_allowed(self) -> None:
        self.assertEqual(
            resolve_path("inbox/../inbox/note.txt", self.roots, base=self.root),
            self.note.resolve(),
        )

    def test_multiple_roots(self) -> None:
        other = self.base / "other"
        other.mkdir()
        payload = other / "payload.bin"
        payload.write_bytes(b"x")
        gone = self.base / "gone"
        gone.mkdir()
        self.assertEqual(
            resolve_path(payload, [self.root, other]), payload.resolve()
        )
        with self.assertRaises(PathJailError):
            resolve_path(payload, [self.root, gone])


class DotDotEscapeTests(PathJailTestBase):
    def test_relative_escape(self) -> None:
        target = self.outside / "secret.txt"
        target.write_text("no", encoding="utf-8")
        with self.assertRaises(PathJailError) as ctx:
            resolve_path("../../outside/secret.txt", self.roots, base=self.inbox)
        self.assertIn(OUTSIDE_ROOTS_MESSAGE, str(ctx.exception))
        with self.assertRaises(PathJailError):
            resolve_path("inbox/../../outside/secret.txt", self.roots, base=self.root)

    def test_absolute_escape(self) -> None:
        with self.assertRaises(PathJailError) as ctx:
            resolve_path(str(self.outside / "secret.txt"), self.roots)
        self.assertIn(OUTSIDE_ROOTS_MESSAGE, str(ctx.exception))

    def test_prefix_sibling_is_not_a_child(self) -> None:
        sibling = Path(str(self.root) + "-evil")
        sibling.mkdir()
        with self.assertRaises(PathJailError):
            resolve_path(sibling, self.roots)
        with self.assertRaises(PathJailError):
            resolve_path(sibling / "file", self.roots)


class SymlinkTests(PathJailTestBase):
    def test_symlink_to_file_outside_rejected(self) -> None:
        secret = self.outside / "secret.txt"
        secret.write_text("no", encoding="utf-8")
        link = self.inbox / "link.txt"
        link.symlink_to(secret)
        for raw in (str(link), "inbox/link.txt"):
            with self.assertRaises(PathJailError):
                resolve_path(raw, self.roots, base=self.root)

    def test_symlinked_directory_escape_rejected(self) -> None:
        link_dir = self.inbox / "drop"
        link_dir.symlink_to(self.outside, target_is_directory=True)
        # The leaf does not exist yet: resolution must still follow the parent.
        with self.assertRaises(PathJailError):
            resolve_path("inbox/drop/not-created.txt", self.roots, base=self.root)
        self.assertFalse((self.outside / "not-created.txt").exists())

    def test_symlink_inside_jail_is_resolved(self) -> None:
        target = self.root / "data.txt"
        target.write_text("data", encoding="utf-8")
        link = self.inbox / "alias.txt"
        link.symlink_to(target)
        got = resolve_path(link, self.roots)
        self.assertEqual(got, target.resolve())
        self.assertNotEqual(got, link.absolute())

    def test_symlinked_root_alias(self) -> None:
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(
            resolve_path(self.note, [alias]), self.note.resolve()
        )


class MustExistTests(PathJailTestBase):
    def test_missing_with_must_exist_raises(self) -> None:
        missing = self.inbox / "missing.txt"
        with self.assertRaises(PathJailError) as ctx:
            resolve_path(missing, self.roots, must_exist=True)
        self.assertIn("does not exist", str(ctx.exception))
        self.assertFalse(missing.exists())

    def test_missing_without_must_exist_returns_path(self) -> None:
        missing = self.inbox / "missing.txt"
        got = resolve_path(missing, self.roots)
        self.assertEqual(got, missing.resolve())
        self.assertFalse(got.exists())

    def test_broken_symlink_counts_as_missing(self) -> None:
        link = self.inbox / "broken"
        link.symlink_to(self.inbox / "nowhere")
        with self.assertRaises(PathJailError):
            resolve_path(link, self.roots, must_exist=True)

    def test_existing_path_with_must_exist(self) -> None:
        self.assertEqual(
            resolve_path(self.note, self.roots, must_exist=True), self.note.resolve()
        )
        self.assertEqual(
            resolve_path(self.inbox, self.roots, must_exist=True),
            self.inbox.resolve(),
        )

    def test_outside_missing_path_reports_jail_escape(self) -> None:
        with self.assertRaises(PathJailError) as ctx:
            resolve_path(self.outside / "nope", self.roots, must_exist=True)
        self.assertIn(OUTSIDE_ROOTS_MESSAGE, str(ctx.exception))


class InvalidInputTests(PathJailTestBase):
    def test_nul_rejected(self) -> None:
        for raw in ("inbox/bad\x00name.txt", str(self.inbox) + "/x\x00", "\x00"):
            with self.assertRaises(PathJailError) as ctx:
                resolve_path(raw, self.roots, base=self.root)
            self.assertIn("NUL", str(ctx.exception))

    def test_empty_string_rejected(self) -> None:
        for raw in ("", "   ", "\t"):
            with self.assertRaises(PathJailError) as ctx:
                resolve_path(raw, self.roots, base=self.root)
            self.assertIn("empty", str(ctx.exception))

    def test_bytes_rejected(self) -> None:
        with self.assertRaises(PathJailError):
            resolve_path(b"inbox/note.txt", self.roots, base=self.root)  # type: ignore[arg-type]

    def test_empty_roots_rejected(self) -> None:
        with self.assertRaises(PathJailError):
            resolve_path(self.note, [])
        with self.assertRaises(PathJailError):
            assert_under(self.note, [])

    def test_single_root_instead_of_sequence_rejected(self) -> None:
        with self.assertRaises(PathJailError):
            resolve_path(self.note, self.root)  # type: ignore[arg-type]
        with self.assertRaises(PathJailError):
            resolve_path(self.note, str(self.root))  # type: ignore[arg-type]

    def test_root_with_nul_rejected(self) -> None:
        with self.assertRaises(PathJailError):
            resolve_path(self.note, [Path(str(self.root) + "\x00")])


class AssertUnderTests(PathJailTestBase):
    def test_accepts_root_and_children(self) -> None:
        self.assertEqual(assert_under(self.root, self.roots), self.root.resolve())
        self.assertEqual(assert_under(self.note, self.roots), self.note.resolve())
        nested = self.inbox / "nested" / "deeper" / "file.txt"
        self.assertEqual(assert_under(nested, self.roots), nested.resolve())

    def test_rejects_outside(self) -> None:
        with self.assertRaises(PathJailError) as ctx:
            assert_under(self.outside / "secret.txt", self.roots)
        self.assertIn(OUTSIDE_ROOTS_MESSAGE, str(ctx.exception))

    def test_rejects_symlink_escape(self) -> None:
        secret = self.outside / "secret.txt"
        secret.write_text("no", encoding="utf-8")
        link = self.inbox / "link.txt"
        link.symlink_to(secret)
        with self.assertRaises(PathJailError):
            assert_under(link, self.roots)

    def test_accepts_relative_to_cwd(self) -> None:
        with contextlib.chdir(self.inbox):
            self.assertEqual(assert_under("note.txt", self.roots), self.note.resolve())
            with self.assertRaises(PathJailError):
                assert_under("../../outside", self.roots)


class NoSideEffectTests(PathJailTestBase):
    def test_does_not_create_directories_or_files(self) -> None:
        before = set(self.base.rglob("*"))
        nested = self.root / "new-a" / "new-b" / "file.txt"
        got = resolve_path(nested, self.roots, base=self.root)
        self.assertEqual(got, nested.resolve())
        self.assertFalse((self.root / "new-a").exists())
        self.assertEqual(set(self.base.rglob("*")), before)

    def test_does_not_change_cwd(self) -> None:
        before = Path.cwd()
        resolve_path("inbox/note.txt", self.roots, base=self.root)
        self.assertEqual(Path.cwd(), before)

    def test_expanduser_is_applied(self) -> None:
        old_home = os.environ.get("HOME")
        os.environ["HOME"] = str(self.root)
        self.addCleanup(self._restore_home, old_home)
        got = resolve_path("~/inbox/note.txt", self.roots)
        self.assertEqual(got, self.note.resolve())
        self.assertEqual(assert_under("~/inbox/note.txt", self.roots), self.note.resolve())

    @staticmethod
    def _restore_home(old_home: str | None) -> None:
        if old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
