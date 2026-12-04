"""Tests for the global registry store (``opt/connect/registry_store.py``).

The store is loaded by path because ``opt/connect`` is not a package.  Every
test points ``CAMOUFOX_REGISTRY_DIR`` at a temporary directory, so the real
``~/.local/share/camoufox-mcp/registry`` is never touched.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

STORE_PATH = (
    Path(__file__).resolve().parents[1] / "opt" / "connect" / "registry_store.py"
)


def load_store() -> Any:
    """Import the module under test without executing its (nonexistent) main."""
    spec = importlib.util.spec_from_file_location("registry_store_under_test", STORE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {STORE_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STORE: Any = load_store()


@contextlib.contextmanager
def registry_env(value: str | Path | None):
    """Temporarily set ``CAMOUFOX_REGISTRY_DIR`` (None removes it)."""
    old = os.environ.get("CAMOUFOX_REGISTRY_DIR")
    try:
        if value is None:
            os.environ.pop("CAMOUFOX_REGISTRY_DIR", None)
        else:
            os.environ["CAMOUFOX_REGISTRY_DIR"] = str(value)
        yield
    finally:
        if old is None:
            os.environ.pop("CAMOUFOX_REGISTRY_DIR", None)
        else:
            os.environ["CAMOUFOX_REGISTRY_DIR"] = old


class StoreTestCase(unittest.TestCase):
    """Shared temporary root and entry factory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "registry"
        env = registry_env(self.root)
        env.__enter__()
        self.addCleanup(env.__exit__, None, None, None)

    def entry(self, **overrides: Any) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": "session",
            "socket": str(self.tmp / "session.sock"),
            "pid": os.getpid(),
            "started_at": 1000.0,
            "version": "1",
        }
        data.update(overrides)
        return data

    def write(self, profile: str, **overrides: Any) -> Path:
        return STORE.write_entry(profile, self.entry(**overrides))


class RegistryRootTests(StoreTestCase):
    def test_env_override_wins_and_is_stripped(self) -> None:
        self.assertEqual(STORE.registry_root(), self.root)
        with registry_env(f"  {self.root}  "):
            self.assertEqual(STORE.registry_root(), self.root)

    def test_default_is_global_share_path(self) -> None:
        home = self.tmp / "home"
        home.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            os.environ.pop("CAMOUFOX_REGISTRY_DIR", None)
            expected = home / ".local" / "share" / "camoufox-mcp" / "registry"
            self.assertEqual(STORE.registry_root(), expected)

    def test_tilde_in_override_is_expanded(self) -> None:
        home = self.tmp / "home"
        home.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            os.environ["CAMOUFOX_REGISTRY_DIR"] = "~/registry-test"
            self.assertEqual(STORE.registry_root(), home / "registry-test")

    def test_blank_override_falls_back_to_default(self) -> None:
        home = self.tmp / "home"
        home.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            os.environ["CAMOUFOX_REGISTRY_DIR"] = "   "
            expected = home / ".local" / "share" / "camoufox-mcp" / "registry"
            self.assertEqual(STORE.registry_root(), expected)


class EntryPathTests(StoreTestCase):
    def test_valid_path_and_suffix(self) -> None:
        path = STORE.entry_path("alpha", "session")
        self.assertEqual(path, self.root / "alpha" / "session.json")
        self.assertTrue(path.is_relative_to(self.root))
        self.assertRegex(path.name, r"^[A-Za-z0-9_.-]{1,64}\.json$")
        self.assertEqual(STORE.entry_path("alpha", "session.json"), path)

    def test_max_length_name_is_allowed(self) -> None:
        name = "p" * 64
        path = STORE.entry_path("alpha", name)
        self.assertEqual(path.name, name + ".json")
        self.assertEqual(len(path.name), 69)

    def test_invalid_names_raise(self) -> None:
        bad_names = (
            "",
            ".",
            "..",
            ".json",
            "a/b",
            "a\\b",
            "a b",
            " alpha",
            "alpha ",
            "a\x00b",
            "x" * 65,
            None,
            42,
            Path("x"),
        )
        for bad in bad_names:
            with self.subTest(name=bad):
                with self.assertRaises(STORE.RegistryError):
                    STORE.entry_path("alpha", bad)

    def test_invalid_profiles_raise(self) -> None:
        bad_profiles = ("", ".", "..", "a/b", "a b", "x" * 65, None, 1)
        for bad in bad_profiles:
            with self.subTest(profile=bad):
                with self.assertRaises(STORE.RegistryError):
                    STORE.entry_path(bad, "session")

    def test_registry_error_is_an_exception(self) -> None:
        self.assertTrue(issubclass(STORE.RegistryError, Exception))


class WriteReadTests(StoreTestCase):
    def test_roundtrip_sets_fields_and_mode(self) -> None:
        path = STORE.write_entry(
            "alpha", self.entry(idle_timeout=30.0, headless=False)
        )
        self.assertEqual(path, self.root / "alpha" / "session.json")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        entries = STORE.read_entries("alpha")
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        for key in (
            "name",
            "profile",
            "socket",
            "pid",
            "started_at",
            "version",
            "updated_at",
        ):
            self.assertIn(key, entry)
        self.assertEqual(entry["name"], "session")
        self.assertEqual(entry["profile"], "alpha")
        self.assertEqual(entry["socket"], str(self.tmp / "session.sock"))
        self.assertEqual(entry["pid"], os.getpid())
        self.assertEqual(entry["started_at"], 1000.0)
        self.assertEqual(entry["version"], "1")
        self.assertIsInstance(entry["updated_at"], float)
        # Unknown keys survive a round trip.
        self.assertEqual(entry["idle_timeout"], 30.0)
        self.assertIs(entry["headless"], False)
        self.assertEqual(STORE.read_entries(), entries)

    def test_no_temp_files_remain(self) -> None:
        self.write("alpha")
        leftovers = [path for path in self.root.rglob("*") if path.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_lock_file_is_private(self) -> None:
        self.write("alpha")
        lock = self.root / ".lock"
        self.assertTrue(lock.is_file())
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)

    def test_updated_at_is_store_owned(self) -> None:
        with mock.patch.object(STORE.time, "time", return_value=1234.5):
            path = STORE.write_entry("alpha", self.entry(updated_at=1.0))
        stored = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(stored["updated_at"], 1234.5)

    def test_overwrite_keeps_one_entry(self) -> None:
        first = self.write("alpha", pid=1)
        second = self.write("alpha", pid=2)
        self.assertEqual(first, second)
        entries = STORE.read_entries("alpha")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["pid"], 2)

    def test_json_suffix_is_normalised(self) -> None:
        path = self.write("alpha", name="session.json")
        self.assertEqual(path.name, "session.json")
        self.assertEqual(STORE.read_entries("alpha")[0]["name"], "session")

    def test_required_fields_are_enforced(self) -> None:
        base = self.entry()
        for field in ("name", "socket", "pid", "started_at", "version"):
            data = dict(base)
            data.pop(field)
            with self.subTest(missing=field):
                with self.assertRaises(STORE.RegistryError):
                    STORE.write_entry("alpha", data)
        self.assertEqual(STORE.read_entries(), [])

    def test_bad_field_values_are_rejected(self) -> None:
        bad_values = (
            {"socket": ""},
            {"socket": 5},
            {"pid": True},
            {"pid": -1},
            {"pid": "1"},
            {"started_at": None},
            {"started_at": []},
            {"started_at": ""},
            {"version": ""},
            {"version": 1},
            {"name": 5},
        )
        for overrides in bad_values:
            with self.subTest(overrides=overrides):
                with self.assertRaises(STORE.RegistryError):
                    STORE.write_entry("alpha", self.entry(**overrides))

    def test_started_at_accepts_iso_string(self) -> None:
        path = self.write("alpha", started_at="2026-01-01T00:00:00Z")
        stored = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(stored["started_at"], "2026-01-01T00:00:00Z")

    def test_conflicting_profile_is_rejected(self) -> None:
        with self.assertRaises(STORE.RegistryError):
            STORE.write_entry("alpha", self.entry(profile="beta"))
        with self.assertRaises(STORE.RegistryError):
            STORE.write_entry("alpha", self.entry(profile=""))
        self.assertEqual(STORE.read_entries(), [])

    def test_non_mapping_and_non_serialisable_are_rejected(self) -> None:
        with self.assertRaises(STORE.RegistryError):
            STORE.write_entry("alpha", [])
        with self.assertRaises(STORE.RegistryError):
            STORE.write_entry("alpha", self.entry(extra=object()))
        self.assertFalse((self.root / "alpha").exists())

    def test_atomic_failure_keeps_previous_entry(self) -> None:
        path = self.write("alpha", pid=1)
        before = path.read_bytes()
        with mock.patch.object(STORE.os, "replace", side_effect=OSError("boom")):
            with self.assertRaises(STORE.RegistryError):
                STORE.write_entry("alpha", self.entry(pid=2))
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(path.parent.glob(".*.tmp")), [])
        self.assertEqual(STORE.read_entries("alpha")[0]["pid"], 1)

    def test_concurrent_writes_leave_a_valid_file(self) -> None:
        count = 8
        barrier = threading.Barrier(count)
        errors: list[BaseException] = []

        def worker(pid: int) -> None:
            try:
                barrier.wait(timeout=10)
                STORE.write_entry("alpha", self.entry(pid=pid))
            except BaseException as exc:  # noqa: BLE001 - collected for assertion
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(pid,)) for pid in range(1, count + 1)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)

        self.assertEqual(errors, [])
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        path = self.root / "alpha" / "session.json"
        stored = json.loads(path.read_text(encoding="utf-8"))
        self.assertIn(stored["pid"], range(1, count + 1))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(list(path.parent.glob(".*.tmp")), [])


class ProfileSeparationTests(StoreTestCase):
    def test_profiles_are_isolated_and_global_read_merges_them(self) -> None:
        STORE.write_entry("alpha", self.entry(started_at=2.0))
        STORE.write_entry("beta", self.entry(started_at=1.0))
        STORE.write_entry("alpha", self.entry(name="second", started_at=3.0))

        alpha = STORE.read_entries("alpha")
        self.assertEqual([entry["name"] for entry in alpha], ["session", "second"])
        self.assertTrue(all(entry["profile"] == "alpha" for entry in alpha))

        beta = STORE.read_entries("beta")
        self.assertEqual([entry["name"] for entry in beta], ["session"])
        self.assertEqual(beta[0]["profile"], "beta")

        everything = STORE.read_entries()
        self.assertEqual(
            [(entry["profile"], entry["name"]) for entry in everything],
            [("beta", "session"), ("alpha", "session"), ("alpha", "second")],
        )

    def test_global_read_ignores_foreign_and_broken_files(self) -> None:
        valid = self.write("alpha")
        alpha_dir = valid.parent
        (alpha_dir / "notes.txt").write_text("not an entry", encoding="utf-8")
        (alpha_dir / "broken.json").write_text("{not json", encoding="utf-8")
        (alpha_dir / "not-an-object.json").write_text("[1, 2]", encoding="utf-8")
        (alpha_dir / "bad name.json").write_text(
            json.dumps(self.entry(name="bad name")), encoding="utf-8"
        )
        nested = alpha_dir / "nested"
        nested.mkdir()
        (nested / "deep.json").write_text(
            json.dumps(self.entry(name="deep")), encoding="utf-8"
        )

        bad_profile = self.root / "bad name"
        bad_profile.mkdir()
        (bad_profile / "session.json").write_text(
            json.dumps(self.entry()), encoding="utf-8"
        )
        (self.root / ".lock").write_text("", encoding="utf-8")

        entries = STORE.read_entries()
        self.assertEqual([entry["name"] for entry in entries], ["session"])
        self.assertEqual(entries[0]["profile"], "alpha")

    def test_missing_name_falls_back_to_filename(self) -> None:
        directory = self.root / "alpha"
        directory.mkdir(parents=True)
        (directory / "anon.json").write_text(
            json.dumps({"socket": str(self.tmp / "anon.sock"), "pid": 7}),
            encoding="utf-8",
        )
        entries = STORE.read_entries("alpha")
        self.assertEqual(entries[0]["name"], "anon")
        self.assertEqual(entries[0]["profile"], "alpha")

    def test_string_started_at_sorts_after_numbers(self) -> None:
        self.write("alpha", started_at=2.0)
        STORE.write_entry("beta", self.entry(started_at="2026-01-01T00:00:00Z"))
        self.write("gamma", started_at=1.0)
        order = [
            (entry["profile"], entry["started_at"]) for entry in STORE.read_entries()
        ]
        self.assertEqual(
            order,
            [("gamma", 1.0), ("alpha", 2.0), ("beta", "2026-01-01T00:00:00Z")],
        )

    def test_unknown_profile_is_empty(self) -> None:
        self.write("alpha")
        self.assertEqual(STORE.read_entries("missing"), [])


class PruneTests(StoreTestCase):
    def test_fake_socket_exists_removes_only_dead_entries(self) -> None:
        live = str(self.tmp / "live.sock")
        dead = str(self.tmp / "dead.sock")
        dead2 = str(self.tmp / "dead2.sock")
        self.write("alpha", socket=live)
        self.write("alpha", name="dead", socket=dead)
        self.write("beta", name="dead2", socket=dead2)

        def socket_exists(socket: object) -> bool:
            return isinstance(socket, str) and socket.endswith("live.sock")

        removed = STORE.prune(socket_exists=socket_exists)
        self.assertEqual(
            removed,
            [
                str(STORE.entry_path("alpha", "dead")),
                str(STORE.entry_path("beta", "dead2")),
            ],
        )
        self.assertTrue(all(isinstance(path, str) for path in removed))
        self.assertEqual(
            [(entry["profile"], entry["name"]) for entry in STORE.read_entries()],
            [("alpha", "session")],
        )
        self.assertEqual(STORE.prune(socket_exists=socket_exists), [])

    def test_profile_scoped_prune(self) -> None:
        dead = str(self.tmp / "dead.sock")
        self.write("alpha", name="dead", socket=dead)
        self.write("beta", name="dead", socket=dead)

        removed = STORE.prune(profile="alpha", socket_exists=lambda _socket: False)
        self.assertEqual(removed, [str(STORE.entry_path("alpha", "dead"))])
        self.assertEqual(
            [(entry["profile"], entry["name"]) for entry in STORE.read_entries()],
            [("beta", "dead")],
        )

    def test_default_check_uses_socket_path(self) -> None:
        live_socket = self.tmp / "live.sock"
        live_socket.touch()
        self.write("alpha", name="live", socket=str(live_socket))
        self.write("alpha", name="dead", socket=str(self.tmp / "missing.sock"))

        removed = STORE.prune()
        self.assertEqual(removed, [str(STORE.entry_path("alpha", "dead"))])
        self.assertEqual(
            [entry["name"] for entry in STORE.read_entries("alpha")], ["live"]
        )

    def test_missing_socket_is_removed_but_corrupt_json_is_kept(self) -> None:
        directory = self.root / "alpha"
        directory.mkdir(parents=True)
        (directory / "nosocket.json").write_text(
            json.dumps({"name": "nosocket"}), encoding="utf-8"
        )
        (directory / "broken.json").write_text("{not json", encoding="utf-8")
        self.write("alpha", socket=str(self.tmp / "live.sock"))
        (self.tmp / "live.sock").touch()

        removed = STORE.prune()
        self.assertEqual(removed, [str(directory / "nosocket.json")])
        self.assertTrue((directory / "broken.json").exists())
        self.assertTrue((directory / "session.json").exists())

    def test_non_callable_socket_exists_is_rejected(self) -> None:
        with self.assertRaises(STORE.RegistryError):
            STORE.prune(socket_exists=False)

    def test_invalid_profile_is_rejected(self) -> None:
        with self.assertRaises(STORE.RegistryError):
            STORE.prune(profile="../escape")


class MigrationTests(StoreTestCase):
    def legacy(self, **overrides: Any) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": "session",
            "profile": str(self.tmp / "old-profile"),
            "socket": str(self.tmp / "session.sock"),
            "pid": 4242,
            "started_at": 123.5,
            "version": "1",
            "headless": True,
            "idle_timeout": 0.0,
        }
        data.update(overrides)
        return data

    def make_old_dir(self) -> Path:
        old = self.tmp / "old-registry"
        old.mkdir()
        (old / "session.json").write_text(
            json.dumps(self.legacy()), encoding="utf-8"
        )
        (old / "second.json").write_text(
            json.dumps(
                self.legacy(name="second", socket=str(self.tmp / "second.sock"))
            ),
            encoding="utf-8",
        )
        return old

    def test_migrates_flat_layout_into_profile_subdir(self) -> None:
        old = self.make_old_dir()
        written = STORE.migrate_from(old, "alpha")

        self.assertEqual(
            written,
            [
                self.root / "alpha" / "second.json",
                self.root / "alpha" / "session.json",
            ],
        )
        for path in written:
            self.assertTrue(path.is_file())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        # The legacy files are not deleted.
        self.assertTrue((old / "session.json").is_file())

        entries = {entry["name"]: entry for entry in STORE.read_entries("alpha")}
        self.assertEqual(set(entries), {"session", "second"})
        for entry in entries.values():
            self.assertEqual(entry["profile"], "alpha")
            self.assertEqual(entry["pid"], 4242)
            self.assertEqual(entry["started_at"], 123.5)
            self.assertEqual(entry["version"], "1")
            self.assertIs(entry["headless"], True)
            self.assertIsInstance(entry["updated_at"], float)

    def test_missing_old_dir_is_a_noop(self) -> None:
        self.assertEqual(STORE.migrate_from(self.tmp / "missing", "alpha"), [])
        self.assertFalse(self.root.exists())

    def test_corrupt_and_socketless_entries_are_skipped(self) -> None:
        old = self.tmp / "old-registry"
        old.mkdir()
        (old / "broken.json").write_text("{not json", encoding="utf-8")
        (old / "nosocket.json").write_text(
            json.dumps({"name": "nosocket", "pid": 1}), encoding="utf-8"
        )
        (old / "good.json").write_text(
            json.dumps(self.legacy(name="good")), encoding="utf-8"
        )

        written = STORE.migrate_from(old, "alpha")
        self.assertEqual(written, [self.root / "alpha" / "good.json"])
        self.assertFalse((self.root / "alpha" / "broken.json").exists())
        self.assertFalse((self.root / "alpha" / "nosocket.json").exists())

    def test_legacy_names_are_sanitised_and_defaults_filled(self) -> None:
        old = self.tmp / "old-registry"
        old.mkdir()
        (old / "weird name.json").write_text(
            json.dumps(self.legacy(name="weird name")), encoding="utf-8"
        )
        (old / "incomplete.json").write_text(
            json.dumps(
                {
                    "name": "incomplete",
                    "socket": str(self.tmp / "incomplete.sock"),
                    "pid": "not-a-pid",
                    "started_at": None,
                    "version": None,
                }
            ),
            encoding="utf-8",
        )

        written = STORE.migrate_from(old, "alpha")
        self.assertEqual(
            written,
            [
                self.root / "alpha" / "incomplete.json",
                self.root / "alpha" / "weird_name.json",
            ],
        )
        entries = {entry["name"]: entry for entry in STORE.read_entries("alpha")}
        self.assertEqual(entries["weird_name"]["profile"], "alpha")
        self.assertEqual(entries["incomplete"]["pid"], 0)
        self.assertEqual(entries["incomplete"]["version"], "unknown")
        self.assertIsInstance(entries["incomplete"]["started_at"], float)
        for path in written:
            self.assertRegex(path.name, r"^[A-Za-z0-9_.-]{1,64}\.json$")

    def test_migration_is_idempotent(self) -> None:
        old = self.make_old_dir()
        first = STORE.migrate_from(old, "alpha")
        second = STORE.migrate_from(old, "alpha")
        self.assertEqual(first, second)
        self.assertEqual(len(list((self.root / "alpha").glob("*.json"))), 2)
        self.assertEqual(len(STORE.read_entries("alpha")), 2)

    def test_started_at_string_is_preserved(self) -> None:
        old = self.tmp / "old-registry"
        old.mkdir()
        (old / "session.json").write_text(
            json.dumps(self.legacy(started_at="2026-01-01T00:00:00Z")),
            encoding="utf-8",
        )
        STORE.migrate_from(old, "alpha")
        self.assertEqual(
            STORE.read_entries("alpha")[0]["started_at"], "2026-01-01T00:00:00Z"
        )

    def test_invalid_profile_is_rejected(self) -> None:
        old = self.make_old_dir()
        for bad in ("", "../escape", "a/b", "x" * 65, None):
            with self.subTest(profile=bad):
                with self.assertRaises(STORE.RegistryError):
                    STORE.migrate_from(old, bad)


if __name__ == "__main__":
    unittest.main()
