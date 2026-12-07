"""Local recipe cache and LLM-free replay.

The module stores declarative steps in SQLite; the MCP layer replays them
through the daemon. These tests cover CRUD, expiry, input validation, value
policy, toolset gating and success/failure/partial replay with a fake daemon.
No real browser or network is used.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CONNECT = ROOT / "opt" / "connect"
MCP_PATH = CONNECT / "camoufox-mcp.py"

if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))

import recipe_cache  # noqa: E402


def load_mcp() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_mcp_recipe", MCP_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MCP_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MCP: Any = load_mcp()

# Assembled at runtime so the repository leak scan never sees a token literal.
FAKE_TOKEN_BODY = "a" * 32
FAKE_BEARER = "Bearer " + FAKE_TOKEN_BODY
FAKE_SK = "sk-" + "a1" * 16

_FRAME_RE = re.compile(
    r"\A<untrusted-[0-9a-f]{12}>\n.*?\n\n(.*)\n</untrusted-[0-9a-f]{12}>\Z",
    re.DOTALL,
)


def tool_text(result: dict) -> str:
    """Strip the untrusted fence from a recipe tool's text block."""
    text = result["content"][0]["text"]
    match = _FRAME_RE.match(text)
    return match.group(1) if match else text


def tool_payload(result: dict) -> dict:
    return json.loads(tool_text(result))


class CacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        # Values are opt-in since the hardened field policy; individual tests
        # clear this again to prove the fail-closed default.
        self._env = mock.patch.dict(
            os.environ, {recipe_cache.ENV_ALLOW_VALUES: "1"}
        )
        self._env.start()
        self.addCleanup(self._env.stop)
        self.path = Path(self._tmp.name) / "recipes.db"
        self.cache = recipe_cache.RecipeCache(self.path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_roundtrip_and_metadata(self) -> None:
        saved = self.cache.save(
            "login-check",
            "https://example.test/",
            [
                {"action": "goto", "url": "https://example.test/login"},
                {"action": "click", "selector": "button#go"},
                {"action": "wait", "for": "selector", "selector": "#done"},
                {"action": "verify", "selector": "#done"},
            ],
        )
        self.assertEqual(saved["name"], "login-check")
        self.assertEqual(saved["step_count"], 4)
        self.assertEqual(saved["schema_version"], recipe_cache.SCHEMA_VERSION)
        loaded = self.cache.get("login-check")
        assert loaded is not None
        self.assertEqual([s["action"] for s in loaded["steps"]],
                         ["goto", "click", "wait", "verify"])

        listed = self.cache.list()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["step_count"], 4)
        self.assertNotIn("steps", listed[0])

        self.assertTrue(self.cache.delete("login-check"))
        self.assertFalse(self.cache.delete("login-check"))
        self.assertIsNone(self.cache.get("login-check"))

    def test_upsert_keeps_created_at_and_hits_but_resets_verified(self) -> None:
        first = self.cache.save(
            "r", "https://example.test/", [{"action": "key", "key": "Enter"}],
            now=1000.0,
        )
        self.cache.bump_hit("r", verified=True)
        second = self.cache.save(
            "r", "https://example.test/2", [{"action": "key", "key": "Tab"}],
            now=2000.0,
        )
        self.assertEqual(second["created_at"], first["created_at"])
        self.assertEqual(second["updated_at"], 2000.0)
        self.assertEqual(second["hits"], 1)
        self.assertFalse(second["verified"])
        self.assertIsNone(second["last_error"])

    def test_default_does_not_store_values(self) -> None:
        with self.assertRaises(recipe_cache.RecipeError):
            self.cache.save(
                "r", "https://example.test/",
                [{"action": "type", "selector": "input[name=q]",
                  "value": "hunter2-ok"}],
            )
        self.assertFalse(self.path.exists())

    def test_value_requires_opt_in_and_survives_only_then(self) -> None:
        saved = self.cache.save(
            "r", "https://example.test/",
            [{"action": "type", "selector": "input[type=text][name=q]",
              "value": "hunter2-ok",
              "store_value": True}],
        )
        assert saved["steps"][0]["value"] == "hunter2-ok"
        raw = self.path.read_bytes()
        self.assertIn(b"hunter2-ok", raw)  # explicitly opted in, local only

    def test_values_require_the_operator_env(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(recipe_cache.ENV_ALLOW_VALUES, None)
            with self.assertRaisesRegex(
                recipe_cache.RecipeError, "CAMOUFOX_RECIPE_ALLOW_VALUES"
            ):
                self.cache.save(
                    "r", "https://example.test/",
                    [{"action": "type", "selector": "input[type=text]",
                      "value": "hunter2-ok", "store_value": True}],
                )
        self.assertFalse(self.path.exists())

    def test_value_selectors_must_prove_a_plain_text_field(self) -> None:
        refused = (
            "input:nth-of-type(2)",
            "input[name=kennwort]",
            "input[type=text][name=kennwort]",
            "textarea[name=passwort]",
            "input[type=password]",
            "input[type=hidden]",
            "input",
            "div[contenteditable]",
            "input[type=text], textarea",
            "input[type=text i]",
            ":is(input[type=text])",
            "input[type=text][type=password]",
            "[type=text]",
        )
        for selector in refused:
            with self.subTest(selector=selector):
                with self.assertRaises(recipe_cache.RecipeError):
                    self.cache.save(
                        "r", "https://example.test/",
                        [{"action": "type", "selector": selector,
                          "value": "long-enough", "store_value": True}],
                    )
        allowed = (
            "input[type=text]",
            "input[type=email][name=email]",
            "TEXTAREA#comment",
            "form input[type=tel].phone",
            "input[type='search'].q",
        )
        for selector in allowed:
            with self.subTest(selector=selector):
                saved = self.cache.save(
                    "ok", "https://example.test/",
                    [{"action": "type", "selector": selector,
                      "value": "long-enough", "store_value": True}],
                )
                self.assertEqual(saved["steps"][0]["value"], "long-enough")

    def test_secret_values_are_refused_even_with_opt_in(self) -> None:
        for step in (
            {"action": "type", "selector": "input[type=password]", "value": "x",
             "store_value": True},
            {"action": "type", "selector": "input[type=text][name=q]", "value": "x",
             "store_value": True, "secret": True},
            {"action": "type", "selector": "input[name=authorization]",
             "value": "x", "store_value": True},
            {"action": "type", "ref": "e1", "value": "x", "store_value": True},
            {"action": "type", "value": "x", "store_value": True},
            {"action": "type", "selector": "input[type=text][name=q]",
             "value": FAKE_BEARER,
             "store_value": True},
            {"action": "type", "selector": "input[type=text][name=q]",
             "value": FAKE_SK,
             "store_value": True},
            {"action": "type", "selector": "input[type=text][name=q]", "value": "1234",
             "store_value": True},
        ):
            with self.subTest(step=step):
                with self.assertRaises(recipe_cache.RecipeError):
                    self.cache.save("r", "https://example.test/", [step])
        self.assertFalse(self.path.exists())

    def test_css_escaped_and_short_sensitive_selectors_are_refused(self) -> None:
        for selector in (
            "input[name=pass\\000077ord]",
            "input[name=p\\61ssword]",
            "input[name=pin]",
            "#userPin",
            "input[name=cvv]",
            "input[name=pwd]",
        ):
            with self.subTest(selector=selector):
                with self.assertRaises(recipe_cache.RecipeError):
                    self.cache.save(
                        "r", "https://example.test/",
                        [{"action": "type", "selector": selector,
                          "value": "long-enough", "store_value": True}],
                    )
        # A harmless selector must still work.
        self.cache.save(
            "ok", "https://example.test/",
            [{"action": "type", "selector": "input[type=text]#compass",
              "value": "long-enough", "store_value": True}],
        )

    def test_instruction_fields_are_secret_checked(self) -> None:
        bad = [
            [{"action": "verify", "text": FAKE_BEARER}],
            [{"action": "wait", "for": "url",
              "pattern": "https://example.test/?token=abc"}],
            [{"action": "key", "key": FAKE_BEARER}],
            [{"action": "verify", "selector": "input[type=password]",
              "text": "Welcome"}],
            [{"action": "wait", "for": "network-idle",
              "ignore_url": "https://example.test/?token=abc"}],
        ]
        for steps in bad:
            with self.subTest(steps=steps):
                with self.assertRaises(recipe_cache.RecipeError):
                    self.cache.save("r", "https://example.test/", steps)

    def test_urls_are_fail_closed_without_redaction(self) -> None:
        previous = recipe_cache._REDACTION_AVAILABLE
        recipe_cache._REDACTION_AVAILABLE = False
        try:
            for steps in (
                [],
                [{"action": "goto", "url": "https://example.test/next"}],
            ):
                with self.subTest(steps=steps):
                    with self.assertRaises(recipe_cache.RecipeError):
                        self.cache.save("r", "https://example.test/", steps)
        finally:
            recipe_cache._REDACTION_AVAILABLE = previous
        self.assertFalse(self.path.exists())

    def test_values_are_fail_closed_without_redaction(self) -> None:
        previous = recipe_cache._REDACTION_AVAILABLE
        recipe_cache._REDACTION_AVAILABLE = False
        try:
            with self.assertRaises(recipe_cache.RecipeError):
                self.cache.save(
                    "r", "https://example.test/",
                    [{"action": "type", "selector": "input[type=text]#q",
                      "value": "x",
                      "store_value": True}],
                )
        finally:
            recipe_cache._REDACTION_AVAILABLE = previous
        self.assertFalse(self.path.exists())

    def test_values_are_fail_closed_when_redaction_raises(self) -> None:
        def broken(_text: str) -> str:
            raise RuntimeError("redactor unavailable")

        previous = recipe_cache._redact_text
        recipe_cache._redact_text = broken
        try:
            with self.assertRaises(recipe_cache.RecipeError):
                self.cache.save(
                    "r", "https://example.test/",
                    [{"action": "type", "selector": "input[type=text]#q",
                      "value": "x",
                      "store_value": True}],
                )
        finally:
            recipe_cache._redact_text = previous
        self.assertFalse(self.path.exists())

    def test_type_without_value_is_saved_but_not_replayable(self) -> None:
        saved = self.cache.save(
            "r", "https://example.test/",
            [{"action": "type", "selector": "#q"}],
        )
        self.assertEqual(saved["steps"], [{"action": "type", "selector": "#q"}])

    def test_ref_steps_are_rejected_because_they_are_not_replayable(self) -> None:
        for step in (
            {"action": "click", "ref": "e1"},
            {"action": "type", "ref": "e1", "value": "x", "store_value": True},
        ):
            with self.subTest(step=step):
                with self.assertRaisesRegex(
                    recipe_cache.RecipeError, "ref"
                ):
                    self.cache.save("r", "https://example.test/", [step])

    def test_invalid_steps_are_rejected(self) -> None:
        bad = [
            [{"action": "eval", "expr": "document.cookie"}],
            [{"action": "click", "selector": "#x", "expr": "alert(1)"}],
            [{"action": "click", "selector": "#x", "path": "/etc/passwd"}],
            [{"action": "click"}],
            [{"action": "click", "selector": "#x", "ref": "e1"}],
            [{"action": "click", "ref": "e100000"}],
            [{"action": "type", "ref": "e1", "value": "x", "store_value": True}],
            [{"action": "type", "selector": "input[name=authorization]",
              "value": "x", "store_value": True}],
            [{"action": "goto", "url": "file:///etc/passwd"}],
            [{"action": "goto", "url": "https://user:pw@example.test/"}],
            [{"action": "goto", "url": "https://example.test/?token=abc"}],
            [{"action": "wait", "for": "js", "pattern": "x"}],
            [{"action": "wait", "for": "url"}],
            [{"action": "key", "key": "Enter", "value": "x"}],
            [{"action": "verify"}],
            [{"action": "click", "selector": "x" * 1025}],
            [{"action": "click", "selector": "#x", "timeout": 0}],
        ]
        for steps in bad:
            with self.subTest(steps=steps):
                with self.assertRaises(recipe_cache.RecipeError):
                    self.cache.save("r", "https://example.test/", steps)

    def test_step_and_size_limits(self) -> None:
        with self.assertRaises(recipe_cache.RecipeError):
            self.cache.save(
                "r", "https://example.test/",
                [{"action": "key", "key": "Enter"}] * 51,
            )
        huge = [{"action": "type", "selector": "input[type=text]#q",
                 "value": "x" * 4096,
                 "store_value": True} for _ in range(20)]
        with self.assertRaises(recipe_cache.RecipeError):
            self.cache.save("r", "https://example.test/", huge, store_value=True)

    def test_names_reject_paths_and_traversal(self) -> None:
        for name in ("../x", "a/b", ".", "..", "", "with space", "x" * 65):
            with self.subTest(name=name):
                with self.assertRaises(recipe_cache.RecipeError):
                    self.cache.save(name, "https://example.test/", [])

    def test_expiry_hides_and_purges(self) -> None:
        self.cache.save(
            "old", "https://example.test/", [{"action": "key", "key": "Enter"}],
            expires_at=1000.0,
        )
        self.cache.save(
            "new", "https://example.test/", [{"action": "key", "key": "Enter"}],
            expires_at=3000.0,
        )
        # include_expired is the only way to inspect a refused row: it returns
        # the snapshot and removes the row in the same call.
        self.assertIsNotNone(
            self.cache.get("old", now=2000.0, include_expired=True)
        )
        conn = sqlite3.connect(self.path)
        try:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM recipes WHERE name = 'old'"
                ).fetchone()[0],
                0,
            )
        finally:
            conn.close()
        # A normal get/list is an access, and an access purges expired rows.
        self.assertIsNone(self.cache.get("old", now=2000.0))
        self.assertIsNone(
            self.cache.get("old", now=2000.0, include_expired=True)
        )
        self.assertEqual([r["name"] for r in self.cache.list(now=2000.0)], ["new"])
        self.assertTrue(self.cache.is_expired("new", now=4000.0))
        self.cache.list(now=4000.0)  # purges "new" too
        self.assertIsNone(
            self.cache.get("new", now=4000.0, include_expired=True)
        )
        self.assertFalse(self.cache.is_expired("new", now=2000.0))
        conn = sqlite3.connect(self.path)
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM recipes").fetchone()[0], 0
            )
        finally:
            conn.close()

    def test_list_include_expired_purges_and_reports_the_snapshot(self) -> None:
        self.cache.save(
            "old", "https://example.test/", [{"action": "key", "key": "Enter"}],
            expires_at=1000.0,
        )
        self.cache.save(
            "new", "https://example.test/", [{"action": "key", "key": "Enter"}],
            expires_at=3000.0,
        )
        listed = self.cache.list(now=2000.0, include_expired=True)
        # The snapshot still names the row that was just removed ...
        self.assertEqual([row["name"] for row in listed], ["new", "old"])
        # ... but it no longer survives in the database.
        conn = sqlite3.connect(self.path)
        try:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM recipes WHERE name = 'old'"
                ).fetchone()[0],
                0,
            )
        finally:
            conn.close()
        # A second call has no expired snapshot left to report.
        self.assertEqual(
            [row["name"] for row in self.cache.list(now=2000.0, include_expired=True)],
            ["new"],
        )
        # Once "new" expires too, include_expired=True still empties the table.
        self.cache.list(now=4000.0, include_expired=True)
        conn = sqlite3.connect(self.path)
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM recipes").fetchone()[0], 0
            )
        finally:
            conn.close()

    def test_list_include_expired_purge_failure_falls_back_to_delete(self) -> None:
        self.cache.save(
            "old", "https://example.test/", [{"action": "key", "key": "Enter"}],
            expires_at=1000.0,
        )
        with mock.patch.object(
            recipe_cache.RecipeCache,
            "purge_expired",
            side_effect=recipe_cache.RecipeError("db locked"),
        ):
            listed = self.cache.list(now=2000.0, include_expired=True)
        self.assertEqual([row["name"] for row in listed], ["old"])
        self.assertIsNone(self.cache.get("old", include_expired=True))

    def test_expiry_accepts_iso(self) -> None:
        stamp = recipe_cache.parse_expires_at("2030-01-02T03:04:05Z")
        self.assertIsInstance(stamp, float)
        self.cache.save(
            "iso", "https://example.test/", [{"action": "key", "key": "Enter"}],
            expires_at="2030-01-02T03:04:05Z",
        )
        self.assertGreater(self.cache.get("iso")["expires_at"], time.time())

    def test_purge_expired_returns_the_removed_count(self) -> None:
        for index, expiry in enumerate(
            (1000.0, 1001.0, time.time() + 1000.0)
        ):
            self.cache.save(
                f"r{index}", "https://example.test/",
                [{"action": "key", "key": "Enter"}], expires_at=expiry,
            )
        self.assertEqual(self.cache.purge_expired(now=2000.0), 2)
        self.assertEqual([r["name"] for r in self.cache.list()], ["r2"])

    def test_bump_hit_redacts_last_error(self) -> None:
        self.cache.save("r", "https://example.test/",
                        [{"action": "key", "key": "Enter"}])
        self.assertTrue(self.cache.bump_hit(
            "r", error="failed with " + FAKE_BEARER,
            verified=False,
        ))
        loaded = self.cache.get("r")
        self.assertEqual(loaded["hits"], 1)
        self.assertIn("Bearer <redacted>", loaded["last_error"])
        self.assertNotIn(FAKE_TOKEN_BODY, loaded["last_error"])

    def test_bump_hit_does_not_store_raw_error_without_redaction(self) -> None:
        self.cache.save("r", "https://example.test/",
                        [{"action": "key", "key": "Enter"}])
        previous = recipe_cache._REDACTION_AVAILABLE
        recipe_cache._REDACTION_AVAILABLE = False
        try:
            self.cache.bump_hit("r", error=FAKE_BEARER, verified=False)
        finally:
            recipe_cache._REDACTION_AVAILABLE = previous
        loaded = self.cache.get("r")
        self.assertEqual(loaded["last_error"], "<redaction unavailable>")
        self.assertNotIn(FAKE_TOKEN_BODY, loaded["last_error"])

    def test_database_is_0600(self) -> None:
        self.cache.save("r", "https://example.test/",
                        [{"action": "key", "key": "Enter"}])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_database_is_0600_even_with_open_umask(self) -> None:
        path = Path(self._tmp.name) / "umask.db"
        previous = os.umask(0)
        try:
            recipe_cache.RecipeCache(path).list()
        finally:
            os.umask(previous)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_new_parent_directory_is_0700(self) -> None:
        parent = Path(self._tmp.name) / "nested"
        recipe_cache.RecipeCache(parent / "recipes.db").list()
        self.assertEqual(parent.stat().st_mode & 0o777, 0o700)

    def test_group_writable_parent_is_refused(self) -> None:
        parent = Path(self._tmp.name) / "shared"
        parent.mkdir()
        parent.chmod(0o777)
        with self.assertRaises(recipe_cache.RecipeError):
            recipe_cache.RecipeCache(parent / "recipes.db").list()

    def test_existing_file_mode_is_fixed(self) -> None:
        target = Path(self._tmp.name) / "existing.db"
        target.write_bytes(b"")
        target.chmod(0o644)
        recipe_cache.RecipeCache(target).list()
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_symlinked_database_is_refused(self) -> None:
        target = Path(self._tmp.name) / "real.db"
        target.write_bytes(b"")
        link = Path(self._tmp.name) / "link.db"
        link.symlink_to(target)
        with self.assertRaises(recipe_cache.RecipeError):
            recipe_cache.RecipeCache(link)

    def test_unknown_schema_version_is_refused(self) -> None:
        conn = sqlite3.connect(self.path)
        with conn:
            conn.execute("PRAGMA user_version=99")
        conn.close()
        with self.assertRaises(recipe_cache.RecipeError):
            self.cache.list()

    def test_env_path_override(self) -> None:
        target = Path(self._tmp.name) / "custom.db"
        with mock.patch.dict(os.environ, {"CAMOUFOX_RECIPES_DB": str(target)}):
            self.assertEqual(recipe_cache.db_path(), target)
        home = Path(self._tmp.name) / "home"
        env = {"CAMOUFOX_HOME": str(home)}
        self.assertEqual(recipe_cache.db_path(env), home / "recipes.db")

    def test_list_never_returns_steps_or_values(self) -> None:
        self.cache.save(
            "r", "https://example.test/",
            [{"action": "type", "selector": "input[type=text]#q",
              "value": "sentinel-value",
              "store_value": True}],
        )
        payload = json.dumps(self.cache.list())
        self.assertNotIn("sentinel-value", payload)
        self.assertNotIn('"steps"', payload)
        self.assertNotIn("value", payload)


class ToolsetGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._env = mock.patch.dict(
            os.environ,
            {
                "CAMOUFOX_HOME": self._tmp.name,
                "CAMOUFOX_RECIPES_DB": str(Path(self._tmp.name) / "recipes.db"),
                "CAMOUFOX_TOOLSET": "full",
            },
        )
        self._env.start()
        self.messages: list[dict] = []
        self._send = MCP.send
        MCP.send = lambda message: self.messages.append(message)

    def tearDown(self) -> None:
        MCP.send = self._send
        self._env.stop()
        self._tmp.cleanup()

    def names(self, toolset: str) -> list[str]:
        os.environ["CAMOUFOX_TOOLSET"] = toolset
        return [tool["name"] for tool in MCP.tools_list()["tools"]]

    def call(self, name: str, args: dict) -> dict:
        MCP.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args},
        })
        return self.messages[-1]

    def test_recipe_tools_are_full_only(self) -> None:
        recipe_tools = {"recipe_save", "recipe_list", "recipe_run", "recipe_delete"}
        self.assertTrue(recipe_tools <= set(MCP.TOOLS))
        self.assertTrue(recipe_tools <= set(MCP.CONTENT_TOOLS))
        self.assertTrue(recipe_tools <= set(self.names("full")))
        self.assertFalse(recipe_tools & set(self.names("core")))
        self.assertFalse(recipe_tools & set(self.names("readonly")))

    def test_save_list_delete_via_mcp(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "full"
        saved = self.call("recipe_save", {
            "name": "demo",
            "start_url": "https://example.test/",
            "steps": [{"action": "click", "selector": "#go"}],
        })
        result = saved["result"]
        self.assertFalse(result["isError"])
        self.assertTrue(result["content"][0]["text"].startswith("<untrusted-"))
        payload = tool_payload(result)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["recipe"]["step_count"], 1)
        self.assertNotIn("steps", payload["recipe"])
        self.assertNotIn("last_error", payload["recipe"])

        listed = self.call("recipe_list", {})
        payload = tool_payload(listed["result"])
        self.assertEqual(payload["recipes"][0]["name"], "demo")
        self.assertNotIn("steps", payload["recipes"][0])
        self.assertNotIn("last_error", payload["recipes"][0])

        deleted = self.call("recipe_delete", {"name": "demo"})
        payload = tool_payload(deleted["result"])
        self.assertTrue(payload["deleted"])

    def test_recipe_list_include_expired_purges_via_tool(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "full"
        saved = self.call("recipe_save", {
            "name": "stale",
            "start_url": "https://example.test/",
            "steps": [{"action": "key", "key": "Enter"}],
            "expires_at": 1000.0,
        })
        self.assertFalse(saved["result"]["isError"])
        listed = self.call("recipe_list", {"include_expired": True})
        payload = tool_payload(listed["result"])
        # The expired row is still reported once ...
        self.assertEqual([row["name"] for row in payload["recipes"]], ["stale"])
        # ... and removed from the database in the same call.
        conn = sqlite3.connect(Path(self._tmp.name) / "recipes.db")
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM recipes").fetchone()[0], 0
            )
        finally:
            conn.close()

    def test_save_errors_are_tool_errors(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "full"
        reply = self.call("recipe_save", {
            "name": "bad",
            "start_url": "https://example.test/",
            "steps": [{"action": "eval", "expr": "1"}],
        })
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("action", tool_text(reply["result"]))

    def test_hidden_recipe_tool_is_rejected(self) -> None:
        os.environ["CAMOUFOX_TOOLSET"] = "core"
        reply = self.call("recipe_save", {
            "name": "demo",
            "start_url": "https://example.test/",
            "steps": [],
        })
        self.assertEqual(reply["error"]["code"], -32602)
        self.assertIn("recipe_save", reply["error"]["message"])
        self.assertFalse((Path(self._tmp.name) / "recipes.db").exists())


class FakeDaemon:
    """AF_UNIX socket that answers each command from a handler and records it."""

    def __init__(self, handler: Any) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "session.sock"
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        self.server.listen(16)
        self.server.settimeout(0.2)
        self.handler = handler
        self.received: list[dict] = []
        self._stop = False
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> "FakeDaemon":
        self._thread.start()
        return self

    def _loop(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.server.accept()
            except (OSError, socket.timeout):
                continue
            try:
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                message = json.loads(buf.decode())
                self.received.append(message)
                reply = self.handler(message)
                conn.sendall((json.dumps(reply) + "\n").encode())
            finally:
                conn.close()

    def close(self) -> None:
        self._stop = True
        self._thread.join(timeout=2)
        self.server.close()
        self.tmp.cleanup()

    def commands(self) -> list[str]:
        return [str(message.get("cmd")) for message in self.received]


class ReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._env = mock.patch.dict(
            os.environ,
            {
                "CAMOUFOX_HOME": self._tmp.name,
                "CAMOUFOX_RECIPES_DB": str(Path(self._tmp.name) / "recipes.db"),
                recipe_cache.ENV_ALLOW_VALUES: "1",
            },
        )
        self._env.start()
        self.cache = recipe_cache.RecipeCache()
        self._sock = MCP.SOCK_PATH
        self._session = MCP.SESSION_ID
        MCP.SESSION_ID = ""
        self.daemon = FakeDaemon(self.ok_handler()).start()
        MCP.SOCK_PATH = self.daemon.path

    def tearDown(self) -> None:
        MCP.SOCK_PATH = self._sock
        MCP.SESSION_ID = self._session
        self.daemon.close()
        self._env.stop()
        self._tmp.cleanup()

    def ok_handler(self) -> Any:
        def handler(message: dict) -> dict:
            cmd = message.get("cmd")
            if cmd == "open":
                return {"ok": True, "id": 7, "url": message.get("url")}
            if cmd == "center":
                return {"ok": True, "id": 7, "x": 10, "y": 20}
            if cmd == "verify":
                return {"ok": True, "id": 7, "matched": True}
            return {"ok": True, "id": 7}
        return handler

    def swap_handler(self, handler: Any) -> None:
        self.daemon.handler = handler

    def payload(self, result: dict) -> dict:
        return json.loads(result["content"][0]["text"])

    def test_success_runs_steps_and_records_hit(self) -> None:
        self.cache.save(
            "flow", "https://example.test/start",
            [
                {"action": "goto", "url": "https://example.test/login"},
                {"action": "click", "selector": "button#go"},
                {"action": "type", "selector": "input[type=text][name=q]",
                 "value": "hello-world",
                 "store_value": True},
                {"action": "wait", "for": "selector", "selector": "#done",
                 "timeout": 5000},
                {"action": "key", "key": "Enter"},
                {"action": "verify", "selector": "#done", "text": "Done"},
            ],
            store_value=True,
        )
        result = MCP.recipe_run({"name": "flow"})
        payload = self.payload(result)
        self.assertTrue(payload["ok"], payload)
        self.assertFalse(payload["partial"])
        self.assertTrue(payload["verified"])
        self.assertEqual(payload["steps_done"], 6)
        self.assertEqual(payload["steps_total"], 6)
        self.assertIsNone(payload["error"])
        self.assertIsNone(payload["close_error"])
        self.assertEqual(
            self.daemon.commands(),
            ["open", "goto", "center", "click", "center", "click", "type",
             "wait", "key", "verify", "close"],
        )
        self.assertNotIn("eval", self.daemon.commands())
        stored = self.cache.get("flow")
        self.assertEqual(stored["hits"], 1)
        self.assertTrue(stored["verified"])
        self.assertIsNone(stored["last_error"])

    def test_close_failure_is_reported_without_failing_the_replay(self) -> None:
        def handler(message: dict) -> dict:
            if message.get("cmd") == "open":
                return {"ok": True, "id": 7}
            if message.get("cmd") == "close":
                return {"ok": False, "error": "tab already gone"}
            return {"ok": True, "id": 7}

        self.swap_handler(handler)
        self.cache.save(
            "flow", "https://example.test/",
            [{"action": "key", "key": "Enter"}],
        )
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertTrue(payload["ok"], payload)
        self.assertFalse(payload["partial"])
        self.assertIsNone(payload["error"])
        self.assertEqual(payload["close_error"], "tab already gone")
        stored = self.cache.get("flow")
        self.assertEqual(stored["hits"], 1)
        self.assertIsNone(stored["last_error"])

    def test_close_error_is_redacted(self) -> None:
        def handler(message: dict) -> dict:
            if message.get("cmd") == "open":
                return {"ok": True, "id": 7}
            if message.get("cmd") == "close":
                return {"ok": False, "error": "close rejected " + FAKE_BEARER}
            return {"ok": True, "id": 7}

        self.swap_handler(handler)
        self.cache.save(
            "flow", "https://example.test/",
            [{"action": "key", "key": "Enter"}],
        )
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertTrue(payload["ok"], payload)
        self.assertIn("Bearer <redacted>", payload["close_error"])
        self.assertNotIn(FAKE_TOKEN_BODY, payload["close_error"])

    def test_close_exception_is_reported_as_close_error(self) -> None:
        self.cache.save(
            "flow", "https://example.test/",
            [{"action": "key", "key": "Enter"}],
        )
        original = MCP.daemon

        def flaky(message: dict, timeout: float = 90.0) -> dict:
            if message.get("cmd") == "close":
                raise TimeoutError("daemon stopped responding")
            return original(message, timeout=timeout)

        with mock.patch.object(MCP, "daemon", flaky):
            payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertTrue(payload["ok"], payload)
        self.assertIsNone(payload["error"])
        self.assertIn("daemon stopped responding", payload["close_error"])

    def test_session_id_is_forwarded_to_open(self) -> None:
        self.cache.save("flow", "https://example.test/",
                        [{"action": "verify", "selector": "#done"}])
        MCP.recipe_run({"name": "flow", "session_id": "agent-1"})
        self.assertEqual(self.daemon.received[0]["session_id"], "agent-1")

    def test_failure_stops_immediately_without_retry(self) -> None:
        def handler(message: dict) -> dict:
            if message.get("cmd") == "open":
                return {"ok": True, "id": 7}
            if message.get("cmd") == "center":
                return {"ok": False, "error": "no element"}
            return {"ok": True, "id": 7}

        self.swap_handler(handler)
        self.cache.save(
            "flow", "https://example.test/",
            [
                {"action": "goto", "url": "https://example.test/next"},
                {"action": "click", "selector": "#missing"},
                {"action": "verify", "selector": "#done"},
            ],
        )
        result = MCP.recipe_run({"name": "flow"})
        payload = self.payload(result)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["partial"])
        self.assertFalse(payload["verified"])
        self.assertEqual(payload["steps_done"], 1)
        self.assertIn("step 2 click", payload["error"])
        self.assertEqual(
            self.daemon.commands(), ["open", "goto", "center", "close"]
        )
        stored = self.cache.get("flow")
        self.assertEqual(stored["hits"], 1)
        self.assertFalse(stored["verified"])
        self.assertIn("no element", stored["last_error"])

    def test_failure_on_first_step_is_not_partial(self) -> None:
        def handler(message: dict) -> dict:
            if message.get("cmd") == "open":
                return {"ok": True, "id": 7}
            if message.get("cmd") == "center":
                return {"ok": False, "error": "no element"}
            return {"ok": True, "id": 7}

        self.swap_handler(handler)
        self.cache.save("flow", "https://example.test/",
                        [{"action": "click", "selector": "#missing"}])
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["partial"])
        self.assertEqual(payload["steps_done"], 0)

    def test_missing_type_value_fails_without_daemon_type(self) -> None:
        self.cache.save("flow", "https://example.test/",
                        [{"action": "type", "selector": "#q"}])
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertIn("no stored value", payload["error"])
        self.assertNotIn("type", self.daemon.commands())
        self.assertEqual(self.daemon.commands(), ["open", "close"])

    def test_replay_rechecks_the_value_switch(self) -> None:
        self.cache.save(
            "flow", "https://example.test/",
            [{"action": "type", "selector": "input[type=text]#q",
              "value": "long-enough", "store_value": True}],
            store_value=True,
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(recipe_cache.ENV_ALLOW_VALUES, None)
            payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["steps_done"], 0)
        self.assertIn(recipe_cache.ENV_ALLOW_VALUES, payload["error"])
        # The row is untouched (not expired); re-enabling the switch replays it.
        self.assertIsNotNone(self.cache.get("flow"))
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertTrue(payload["ok"], payload)

    def test_verify_mismatch_is_a_failure(self) -> None:
        def handler(message: dict) -> dict:
            if message.get("cmd") == "open":
                return {"ok": True, "id": 7}
            if message.get("cmd") == "verify":
                return {"ok": False, "matched": False, "error": "not found"}
            return {"ok": True, "id": 7}

        self.swap_handler(handler)
        self.cache.save("flow", "https://example.test/",
                        [{"action": "verify", "selector": "#done"}])
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["verified"])
        self.assertEqual(payload["steps_done"], 0)
        self.assertIn("verify failed", payload["error"])
        self.assertEqual(self.daemon.commands(), ["open", "verify", "close"])

    def test_expired_recipe_never_opens_a_page(self) -> None:
        self.cache.save(
            "flow", "https://example.test/",
            [{"action": "key", "key": "Enter"}], expires_at=1000.0,
        )
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"], "recipe is expired")
        self.assertEqual(self.daemon.received, [])
        self.assertIsNone(
            self.cache.get("flow", include_expired=True)
        )

    def test_expired_purge_failure_falls_back_to_targeted_delete(self) -> None:
        self.cache.save(
            "flow", "https://example.test/",
            [{"action": "type", "selector": "input[type=text]#q",
              "value": "long-enough",
              "store_value": True}],
            store_value=True, expires_at=1000.0,
        )
        with mock.patch.object(
            recipe_cache.RecipeCache,
            "purge_expired",
            side_effect=recipe_cache.RecipeError("db locked"),
        ):
            payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertIn("expired", payload["error"])
        self.assertIsNone(
            self.cache.get("flow", include_expired=True)
        )
        self.assertEqual(self.daemon.received, [])

    def test_expired_purge_failure_is_reported_if_delete_also_fails(self) -> None:
        self.cache.save(
            "flow", "https://example.test/",
            [{"action": "key", "key": "Enter"}], expires_at=1000.0,
        )
        with (
            mock.patch.object(
                recipe_cache.RecipeCache,
                "purge_expired",
                side_effect=recipe_cache.RecipeError("purge locked"),
            ),
            mock.patch.object(
                recipe_cache.RecipeCache,
                "delete",
                side_effect=recipe_cache.RecipeError("delete locked"),
            ),
        ):
            payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertIn("could not be removed", payload["error"])
        self.assertIn("purge locked", payload["error"])
        self.assertIn("delete locked", payload["error"])
        self.assertEqual(self.daemon.received, [])

    def test_unknown_recipe_is_reported(self) -> None:
        payload = self.payload(MCP.recipe_run({"name": "nope"}))
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"], "recipe not found")
        self.assertEqual(self.daemon.received, [])

    def test_replay_revalidates_steps_from_the_database(self) -> None:
        self.cache.save(
            "flow", "https://example.test/",
            [{"action": "key", "key": "Enter"}],
        )
        conn = sqlite3.connect(self.cache.path)
        try:
            with conn:
                conn.execute(
                    "UPDATE recipes SET steps_json = ? WHERE name = ?",
                    (json.dumps([{"action": "click", "ref": "e1"}]), "flow"),
                )
        finally:
            conn.close()
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertIn("recipe steps are invalid", payload["error"])
        self.assertIn("ref", payload["error"])
        self.assertEqual(self.daemon.received, [])

    def test_daemon_error_is_redacted_in_result_and_database(self) -> None:
        def handler(message: dict) -> dict:
            if message.get("cmd") == "open":
                return {"ok": True, "id": 7}
            if message.get("cmd") == "center":
                return {
                    "ok": False,
                    "error": FAKE_BEARER,
                }
            return {"ok": True, "id": 7}

        self.swap_handler(handler)
        self.cache.save("flow", "https://example.test/",
                        [{"action": "click", "selector": "#go"}])
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertIn("Bearer <redacted>", payload["error"])
        self.assertNotIn(FAKE_TOKEN_BODY, payload["error"])
        stored = self.cache.get("flow")
        self.assertIn("Bearer <redacted>", stored["last_error"])
        self.assertNotIn(FAKE_TOKEN_BODY, stored["last_error"])

    def test_open_failure_is_partial_false(self) -> None:
        def handler(message: dict) -> dict:
            return {"ok": False, "error": "blocked by capability"}

        self.swap_handler(handler)
        self.cache.save("flow", "https://example.test/",
                        [{"action": "key", "key": "Enter"}])
        payload = self.payload(MCP.recipe_run({"name": "flow"}))
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["partial"])
        self.assertEqual(payload["steps_done"], 0)
        self.assertIn("blocked by capability", payload["error"])
        self.assertEqual(self.daemon.commands(), ["open"])
        self.assertEqual(self.cache.get("flow")["hits"], 0)


if __name__ == "__main__":
    unittest.main()
