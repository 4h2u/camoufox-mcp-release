"""Tests for server-side slot tokens and the slot.py token export.

Covers ``opt/connect/slots.py`` (add/lookup/remove, hash-only storage,
unknown/expired tokens, missing store, atomic writes, locking) and the
integration in ``multiagent/slot.py`` (alloc creates the token, slot.json gets
only the hash, ``env`` exports it, release revokes it).

Everything runs in a temporary directory; neither the real ``slots.json`` nor
``multiagent/agents/`` is touched.

Run with::

    python3 -m unittest tests.test_slots -v
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from opt.connect import slots  # noqa: E402


def _load_slot_cli() -> Any:
    """Load ``multiagent/slot.py`` as a module without running ``main``."""
    spec = importlib.util.spec_from_file_location(
        "multiagent_slot_for_tests", ROOT / "multiagent" / "slot.py"
    )
    if spec is None or spec.loader is None:  # pragma: no cover - file exists
        raise RuntimeError("cannot load multiagent/slot.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


slot_cli = _load_slot_cli()


def mode_of(path: Path) -> int:
    """Return the permission bits of *path*."""
    return stat.S_IMODE(path.stat().st_mode)


class SlotStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.store = self.tmp / "slots.json"

    def _write_store(self, entries: dict[str, Any]) -> None:
        self.store.write_text(
            json.dumps({"slots": entries}), encoding="utf-8"
        )
        os.chmod(self.store, 0o600)

    def _entries(self) -> dict[str, Any]:
        return slots.load_slots(self.store)["slots"]

    def test_add_lookup_remove(self) -> None:
        token = slots.add_slot(
            "scout-1", "alpha", ["scout-1", "default"], self.store
        )
        self.assertTrue(token)
        entry = slots.lookup(token, self.store)
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry["name"], "scout-1")
        self.assertEqual(entry["profile"], "alpha")
        self.assertEqual(entry["contexts"], ["scout-1", "default"])
        self.assertTrue(entry["created"])
        self.assertEqual(mode_of(self.store), 0o600)

        self.assertTrue(slots.remove_slot("scout-1", self.store))
        self.assertIsNone(slots.lookup(token, self.store))
        self.assertEqual(self._entries(), {})
        self.assertFalse(slots.remove_slot("scout-1", self.store))

    def test_store_contains_hash_not_plaintext(self) -> None:
        token = slots.add_slot("scout-1", "", ["scout-1"], self.store)
        raw = self.store.read_text(encoding="utf-8")
        self.assertNotIn(token, raw)
        self.assertIn(slots.hash_token(token), raw)
        self.assertEqual(set(self._entries()), {slots.hash_token(token)})
        stored = self._entries()[slots.hash_token(token)]
        self.assertEqual(
            set(stored), {"name", "profile", "contexts", "created"}
        )

    def test_realloc_revokes_previous_token(self) -> None:
        first = slots.add_slot("scout-1", "", ["scout-1"], self.store)
        second = slots.add_slot("scout-1", "", ["scout-1"], self.store)
        self.assertNotEqual(first, second)
        self.assertIsNone(slots.lookup(first, self.store))
        self.assertIsNotNone(slots.lookup(second, self.store))
        self.assertEqual(len(self._entries()), 1)

    def test_unknown_and_malformed_tokens(self) -> None:
        self.assertIsNone(slots.lookup("unknown-token", self.store))
        with self.assertRaises(slots.SlotsError):
            slots.require_token({"CF_SLOT_TOKEN": "unknown-token"}, self.store)
        with self.assertRaises(slots.SlotsError):
            slots.require_token({}, self.store)
        with self.assertRaises(slots.SlotsError):
            slots.hash_token("")
        with self.assertRaises(slots.SlotsError):
            slots.hash_token(" padded ")
        with self.assertRaises(slots.SlotsError):
            slots.lookup(b"non-text", self.store)  # type: ignore[arg-type]

    def test_missing_store_is_empty_and_not_created(self) -> None:
        self.assertEqual(slots.load_slots(self.store), {"slots": {}})
        self.assertFalse(self.store.exists())
        self.assertIsNone(slots.lookup("anything", self.store))
        self.assertFalse(slots.remove_slot("ghost", self.store))
        self.assertFalse(self.store.exists())

    def test_expired_entry_is_not_found(self) -> None:
        token = "expired-token-value"
        digest = slots.hash_token(token)
        self._write_store(
            {
                digest: {
                    "name": "old",
                    "profile": "",
                    "contexts": ["old"],
                    "created": "2026-01-01T00:00:00+00:00",
                    "expires": "2026-01-02T00:00:00+00:00",
                }
            }
        )
        self.assertIsNone(slots.lookup(token, self.store))
        with self.assertRaises(slots.SlotsError):
            slots.require_token({"slot_token": token}, self.store)

        self._write_store(
            {
                digest: {
                    "name": "fresh",
                    "profile": "",
                    "contexts": ["fresh"],
                    "created": "2026-01-01T00:00:00+00:00",
                    "expires": "2999-01-01T00:00:00+00:00",
                }
            }
        )
        entry = slots.lookup(token, self.store)
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry["name"], "fresh")

    def test_require_token_accepts_message_field_and_headers(self) -> None:
        token = slots.add_slot("scout-1", "", ["scout-1"], self.store)
        message = {"cmd": "list", "slot_token": token, "session_id": "scout-1"}
        self.assertEqual(
            slots.require_token(message, self.store)["name"], "scout-1"
        )
        self.assertEqual(
            slots.require_token({"CF_SLOT_TOKEN": token}, self.store)["name"],
            "scout-1",
        )
        self.assertEqual(
            slots.require_token({"x-slot-token": token}, self.store)["name"],
            "scout-1",
        )

    def test_env_override_selects_store(self) -> None:
        with mock.patch.dict(
            os.environ, {"CAMOUFOX_SLOTS_FILE": str(self.store)}
        ):
            token = slots.add_slot("scout-env", "", ["scout-env"])
            self.assertTrue(self.store.exists())
            self.assertEqual(slots.lookup(token)["name"], "scout-env")
            self.assertEqual(mode_of(self.store), 0o600)

    def test_atomic_write_leaves_no_temp_files_and_lock_is_private(self) -> None:
        slots.add_slot("scout-1", "", ["scout-1"], self.store)
        leftovers = [path.name for path in self.tmp.iterdir() if path.suffix == ".tmp"]
        self.assertEqual(leftovers, [])
        lock = self.store.with_name(self.store.name + ".lock")
        self.assertTrue(lock.exists())
        self.assertEqual(mode_of(lock), 0o600)
        self.assertEqual(mode_of(self.store), 0o600)

    def test_failed_replace_keeps_previous_store(self) -> None:
        first = slots.add_slot("scout-1", "", ["scout-1"], self.store)
        before = self.store.read_bytes()
        with mock.patch.object(
            slots.os, "replace", side_effect=OSError("disk full")
        ):
            with self.assertRaises(OSError):
                slots.add_slot("scout-2", "", ["scout-2"], self.store)
        self.assertEqual(self.store.read_bytes(), before)
        self.assertIsNotNone(slots.lookup(first, self.store))
        self.assertEqual(
            {entry["name"] for entry in self._entries().values()},
            {"scout-1"},
        )
        leftovers = [path.name for path in self.tmp.iterdir() if path.suffix == ".tmp"]
        self.assertEqual(leftovers, [])

    def test_corrupt_or_plaintext_store_fails_closed(self) -> None:
        self.store.write_text("{not json", encoding="utf-8")
        with self.assertRaises(slots.SlotsError):
            slots.load_slots(self.store)

        self.store.write_text('{"slots": []}', encoding="utf-8")
        with self.assertRaises(slots.SlotsError):
            slots.load_slots(self.store)

        self._write_store(
            {
                "plaintext-token": {
                    "name": "leak",
                    "profile": "",
                    "contexts": ["leak"],
                    "created": "2026-01-01T00:00:00+00:00",
                }
            }
        )
        with self.assertRaises(slots.SlotsError):
            slots.load_slots(self.store)


class SlotCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.slots_dir = self.tmp / "agents"
        self.store = self.tmp / "slots.json"

        patches = [
            mock.patch.object(slot_cli, "SLOTS", self.slots_dir),
            mock.patch.object(slot_cli, "LOCK", self.tmp / ".slots.lock"),
            mock.patch.dict(
                os.environ, {"CAMOUFOX_SLOTS_FILE": str(self.store)}
            ),
            mock.patch.object(slot_cli, "context_ids", return_value=set()),
            mock.patch.object(slot_cli, "create_context"),
            mock.patch.object(slot_cli, "close_context"),
            mock.patch.object(slot_cli, "memory_init"),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def _alloc_args(self, name: str = "scout-smoke") -> argparse.Namespace:
        return argparse.Namespace(
            name=name,
            model="agent",
            profile="",
            mode="context",
            account="",
            headed=False,
            reuse=False,
        )

    def _alloc(self, name: str = "scout-smoke") -> str:
        with contextlib.redirect_stdout(io.StringIO()):
            slot_cli.cmd_alloc(self._alloc_args(name))
        return slot_cli.read_token(name)

    def test_env_text_exports_token_and_name(self) -> None:
        data = {
            "name": "scout-1",
            "model": "agent",
            "mode": "context",
            "session": "scout-1",
            "profile": "",
            "socket": "/tmp/does-not-exist.sock",
            "memory": str(self.tmp / "memory.sqlite"),
            "workspace": str(self.tmp / "workspace"),
        }
        text = slot_cli.env_text(data, "token-value")
        self.assertIn(
            f"export CF_SLOT_TOKEN={json.dumps('token-value')}", text
        )
        self.assertIn(f"export CF_SLOT_NAME={json.dumps('scout-1')}", text)
        self.assertIn("export CF_SESSION=", text)
        # A legacy slot without a token must not invent an empty credential.
        self.assertNotIn("CF_SLOT_TOKEN", slot_cli.env_text(data))

    def test_alloc_writes_hash_private_token_and_env(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as output:
            slot_cli.cmd_alloc(self._alloc_args())
        data = json.loads(
            (self.slots_dir / "scout-smoke" / "slot.json").read_text(
                encoding="utf-8"
            )
        )
        token = slot_cli.read_token("scout-smoke")
        self.assertTrue(token)
        self.assertEqual(data["slot_token_hash"], slots.hash_token(token))
        self.assertNotIn(token, json.dumps(data))
        self.assertNotIn(token, self.store.read_text(encoding="utf-8"))
        self.assertNotIn(token, output.getvalue())

        private = slot_cli.token_path("scout-smoke")
        self.assertEqual(mode_of(private), 0o600)
        env_file = self.slots_dir / "scout-smoke" / ".env"
        self.assertEqual(mode_of(env_file), 0o600)
        self.assertIn(
            f"export CF_SLOT_TOKEN={json.dumps(token)}",
            env_file.read_text(encoding="utf-8"),
        )

        entry = slots.lookup(token)
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry["name"], "scout-smoke")
        self.assertEqual(entry["contexts"], ["scout-smoke"])

    def test_env_command_outputs_token(self) -> None:
        token = self._alloc()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            slot_cli.cmd_env(argparse.Namespace(name="scout-smoke"))
        text = output.getvalue()
        self.assertIn(f"export CF_SLOT_TOKEN={json.dumps(token)}", text)
        self.assertIn(
            f"export CF_SLOT_NAME={json.dumps('scout-smoke')}", text
        )

    def test_failed_alloc_leaves_no_live_token(self) -> None:
        with mock.patch.object(
            slot_cli, "write_slot", side_effect=OSError("disk full")
        ):
            with self.assertRaises(OSError):
                with contextlib.redirect_stdout(io.StringIO()):
                    slot_cli.cmd_alloc(self._alloc_args())
        self.assertEqual(slots.load_slots()["slots"], {})
        self.assertFalse(slot_cli.token_path("scout-smoke").exists())

    def test_release_revokes_token(self) -> None:
        token = self._alloc()
        with contextlib.redirect_stdout(io.StringIO()):
            slot_cli.cmd_release(
                argparse.Namespace(
                    name="scout-smoke", stop_profile=False, purge=False
                )
            )
        self.assertIsNone(slots.lookup(token))
        self.assertEqual(slots.load_slots()["slots"], {})
        self.assertFalse(slot_cli.token_path("scout-smoke").exists())
        data = json.loads(
            (self.slots_dir / "scout-smoke" / "slot.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(data["status"], "released")
        self.assertNotIn("slot_token_hash", data)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
