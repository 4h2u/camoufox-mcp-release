"""Tests for the pure capability policy in ``opt/connect/capabilities.py``.

The module is loaded by path, like the other daemon tests, so importing it has
no side effects and does not start the session daemon.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "opt" / "connect" / "capabilities.py"


def load_capabilities() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_capabilities", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MODULE_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MOD: Any = load_capabilities()


class CommandCatalogTests(unittest.TestCase):
    def test_all_commands_matches_dispatch(self) -> None:
        source = (ROOT / "opt" / "connect" / "camoufox-session.py").read_text(
            encoding="utf-8"
        )
        start = source.index("def _dispatch(")
        end = source.index("def handle_request(", start)
        segment = source[start:end]
        found: set[str] = set()
        for line in segment.splitlines():
            match = re.match(r'\s*if cmd == "([^"]+)":', line)
            if match:
                found.add(match.group(1))
            tuple_match = re.match(r"\s*if cmd in \(([^)]*)\):", line)
            if tuple_match:
                found.update(re.findall(r'"([^"]+)"', tuple_match.group(1)))
        self.assertEqual(
            found,
            set(MOD.ALL_COMMANDS),
            "capabilities.ALL_COMMANDS is out of sync with _dispatch",
        )


class DefaultProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = MOD.CapabilityPolicy.from_spec({})

    def test_empty_spec_keeps_legacy_full_access(self) -> None:
        self.assertEqual(self.policy.default_profile, "full")
        self.assertEqual(dict(self.policy.context_profiles), {})
        self.assertEqual(self.policy.allow, frozenset())
        self.assertEqual(self.policy.deny, frozenset())
        for command in ("eval", "upload", "type", "goto", "snapshot"):
            self.assertTrue(self.policy.allows(command), command)

    def test_required_profiles_exist(self) -> None:
        self.assertLessEqual({"full", "readonly", "agent"}, set(MOD.DEFAULT_PROFILES))

    def test_full_contains_every_known_command(self) -> None:
        self.assertEqual(MOD.DEFAULT_PROFILES["full"], MOD.ALL_COMMANDS)
        self.assertEqual(MOD.CapabilityPolicy.from_spec({}).allowed_commands(), MOD.ALL_COMMANDS)
        for command in MOD.ALL_COMMANDS:
            self.assertTrue(self.policy.allows(command), command)

    def test_unknown_command_is_denied_even_in_full(self) -> None:
        self.assertFalse(self.policy.allows("not-a-daemon-command"))
        with self.assertRaises(MOD.CapabilityError) as caught:
            self.policy.check("not-a-daemon-command")
        self.assertEqual(caught.exception.reason, "unknown")

    def test_readonly_allows_observational_commands(self) -> None:
        policy = self.policy
        self.assertEqual(policy.profile_for("any"), "full")
        readonly = MOD.CapabilityPolicy.from_spec({"default": "readonly"})
        for command in MOD.READONLY_COMMANDS:
            self.assertTrue(readonly.allows(command), command)
        for command in (
            "list",
            "snapshot",
            "console",
            "downloads",
            "network",
            "storage-list",
        ):
            self.assertTrue(readonly.allows(command), command)

    def test_readonly_denies_mutation_and_navigation(self) -> None:
        readonly = MOD.CapabilityPolicy.from_spec({"default": "readonly"})
        for command in (
            "eval",
            "type",
            "key",
            "upload",
            "goto",
            "open",
            "click",
            "act",
            "wait",
            "screenshot",
            "storage-set",
            "storage-delete",
            "storage-clear",
            "cookies-save",
            "cookies-load",
            "session-create",
            "registry-prune",
        ):
            self.assertFalse(readonly.allows(command), command)

    def test_agent_allows_browsing_and_observation(self) -> None:
        agent = MOD.CapabilityPolicy.from_spec({"default": "agent"})
        for command in (
            "list",
            "snapshot",
            "goto",
            "open",
            "click",
            "center",
            "screenshot",
            "wait",
            "console",
            "network",
            "downloads",
            "storage-set",
            "storage-clear",
            "cookies-save",
            "cookies-load",
            "solve",
        ):
            self.assertTrue(agent.allows(command), command)

    def test_agent_blocks_code_input_and_credentials(self) -> None:
        agent = MOD.CapabilityPolicy.from_spec({"default": "agent"})
        for command in (
            "eval",
            "upload",
            "type",
            "key",
            "act",
            "cookies-import",
            "net-policy",
            "http-get",
            "trace-start",
            "trace-stop",
            "pdf",
        ):
            self.assertFalse(agent.allows(command), command)

    def test_agent_blocks_cross_context_and_maintenance_commands(self) -> None:
        agent = MOD.CapabilityPolicy.from_spec({"default": "agent"})
        for command in (
            "session-create",
            "session-close",
            "session-list",
            "sessions",
            "registry",
            "registry-prune",
            "burn-clear",
        ):
            self.assertFalse(agent.allows(command), command)

    def test_agent_is_full_minus_blocklist(self) -> None:
        expected = MOD.ALL_COMMANDS - MOD.AGENT_BLOCKED
        self.assertEqual(MOD.DEFAULT_PROFILES["agent"], expected)
        self.assertFalse(expected & MOD.AGENT_BLOCKED)

    def test_profiles_contain_only_known_commands(self) -> None:
        for name, commands in MOD.DEFAULT_PROFILES.items():
            self.assertLessEqual(commands, MOD.ALL_COMMANDS, name)


class ContextOverrideTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = MOD.CapabilityPolicy.from_spec(
            {
                "default": "full",
                "contexts": {
                    "readonly-1": "readonly",
                    "agent-1": "agent",
                    "full-1": "full",
                },
            }
        )

    def test_profile_for_known_contexts(self) -> None:
        self.assertEqual(self.policy.profile_for("readonly-1"), "readonly")
        self.assertEqual(self.policy.profile_for("agent-1"), "agent")
        self.assertEqual(self.policy.profile_for("full-1"), "full")

    def test_unknown_or_missing_context_uses_default(self) -> None:
        self.assertEqual(self.policy.profile_for(None), "full")
        self.assertEqual(self.policy.profile_for(""), "full")
        self.assertEqual(self.policy.profile_for("   "), "full")
        self.assertEqual(self.policy.profile_for("unknown"), "full")
        self.assertTrue(self.policy.allows("eval", "unknown"))

    def test_context_override_wins_over_default(self) -> None:
        self.assertFalse(self.policy.allows("eval", "readonly-1"))
        self.assertFalse(self.policy.allows("type", "agent-1"))
        self.assertTrue(self.policy.allows("eval", "full-1"))
        self.assertTrue(self.policy.allows("eval", None))
        self.assertTrue(self.policy.allows("list", "readonly-1"))

    def test_explicit_default_context_override(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "full", "contexts": {"default": "readonly"}}
        )
        self.assertEqual(policy.profile_for(None), "full")
        self.assertEqual(policy.profile_for("default"), "readonly")
        self.assertFalse(policy.allows("eval", "default"))
        self.assertTrue(policy.allows("eval"))

    def test_context_ids_are_stripped(self) -> None:
        self.assertEqual(self.policy.profile_for(" readonly-1 "), "readonly")

    def test_non_string_context_is_rejected(self) -> None:
        with self.assertRaises(MOD.CapabilityError):
            self.policy.profile_for(123)  # type: ignore[arg-type]
        with self.assertRaises(MOD.CapabilityError):
            self.policy.allows("list", 123)  # type: ignore[arg-type]


class AllowDenyTests(unittest.TestCase):
    def test_allow_grants_command_outside_profile(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "readonly", "allow": ["eval"]}
        )
        self.assertTrue(policy.allows("eval"))
        self.assertFalse(policy.allows("type"))

    def test_deny_wins_over_allow(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "full", "allow": ["eval"], "deny": ["eval"]}
        )
        self.assertFalse(policy.allows("eval"))
        with self.assertRaises(MOD.CapabilityError) as caught:
            policy.check("eval")
        self.assertEqual(caught.exception.reason, "deny")

    def test_deny_applies_to_every_context(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {
                "default": "full",
                "contexts": {"a": "readonly", "b": "agent"},
                "deny": ["storage-set"],
            }
        )
        self.assertFalse(policy.allows("storage-set"))
        self.assertFalse(policy.allows("storage-set", "a"))
        self.assertFalse(policy.allows("storage-set", "b"))
        self.assertTrue(policy.allows("storage-list", "a"))

    def test_allow_can_grant_future_unknown_command(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "readonly", "allow": ["future-command"]}
        )
        self.assertTrue(policy.allows("future-command"))
        self.assertIn("future-command", policy.allowed_commands())

    def test_deny_can_block_unknown_command(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "agent", "deny": ["future-command"]}
        )
        self.assertFalse(policy.allows("future-command"))
        with self.assertRaises(MOD.CapabilityError) as caught:
            policy.check("future-command")
        self.assertEqual(caught.exception.reason, "deny")

    def test_allowed_commands_reflects_profile_allow_and_deny(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "readonly", "allow": ["eval"], "deny": ["list"]}
        )
        commands = policy.allowed_commands()
        self.assertIn("eval", commands)
        self.assertIn("snapshot", commands)
        self.assertNotIn("list", commands)
        self.assertNotIn("goto", commands)

    def test_allow_and_deny_are_copied_and_deduplicated(self) -> None:
        allow = ["eval", "eval", "upload"]
        deny = ["upload", "upload"]
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "readonly", "allow": allow, "deny": deny}
        )
        allow.append("type")
        deny.clear()
        self.assertEqual(policy.allow, frozenset({"eval", "upload"}))
        self.assertEqual(policy.deny, frozenset({"upload"}))
        self.assertTrue(policy.allows("eval"))
        self.assertFalse(policy.allows("type"))


class SpecValidationTests(unittest.TestCase):
    def assert_invalid(self, spec: object, needle: str = "") -> None:
        with self.assertRaises(MOD.CapabilityError) as caught:
            MOD.CapabilityPolicy.from_spec(spec)  # type: ignore[arg-type]
        if needle:
            self.assertIn(needle, str(caught.exception))

    def test_spec_must_be_a_mapping(self) -> None:
        self.assert_invalid([])
        self.assert_invalid("readonly")
        self.assert_invalid(42)

    def test_unknown_default_profile(self) -> None:
        self.assert_invalid({"default": "root"}, "unknown profile")

    def test_unknown_context_profile(self) -> None:
        self.assert_invalid(
            {"contexts": {"agent-1": "superuser"}}, "unknown profile"
        )

    def test_default_profile_must_be_a_string(self) -> None:
        self.assert_invalid({"default": None}, "default profile")
        self.assert_invalid({"default": 1}, "default profile")

    def test_unknown_spec_key_is_rejected(self) -> None:
        self.assert_invalid({"alow": ["eval"]}, "unknown capability spec key")

    def test_contexts_must_be_a_mapping(self) -> None:
        self.assert_invalid({"contexts": ["readonly"]}, "contexts must be a mapping")

    def test_context_ids_must_be_non_empty_strings(self) -> None:
        self.assert_invalid({"contexts": {"": "readonly"}}, "context ids")
        self.assert_invalid({"contexts": {1: "readonly"}}, "context ids")

    def test_allow_and_deny_must_be_collections(self) -> None:
        self.assert_invalid({"allow": "eval"}, "allow must be a collection")
        self.assert_invalid({"deny": 42}, "deny must be a collection")
        self.assert_invalid({"allow": None}, "allow must be a collection")

    def test_allow_and_deny_entries_must_be_non_empty_strings(self) -> None:
        self.assert_invalid({"allow": [None]}, "allow entries")
        self.assert_invalid({"deny": [""]}, "deny entries")

    def test_context_profiles_are_immutable(self) -> None:
        contexts = {"a": "readonly"}
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "full", "contexts": contexts}
        )
        contexts["a"] = "full"
        self.assertEqual(policy.profile_for("a"), "readonly")
        with self.assertRaises(TypeError):
            policy.context_profiles["b"] = "full"  # type: ignore[index]


class EnvTests(unittest.TestCase):
    def test_env_variable_name(self) -> None:
        self.assertEqual(MOD.ENV_VAR, "CAMOUFOX_CAPABILITIES")

    def test_missing_and_empty_env_mean_full(self) -> None:
        for env in ({}, {MOD.ENV_VAR: ""}, {MOD.ENV_VAR: "   "}):
            policy = MOD.CapabilityPolicy.from_env(env)
            self.assertEqual(policy.default_profile, "full")
            self.assertTrue(policy.allows("eval"))

    def test_none_env_reads_os_environ(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            policy = MOD.CapabilityPolicy.from_env()
        self.assertEqual(policy.default_profile, "full")

    def test_valid_json_env(self) -> None:
        raw = json.dumps(
            {
                "default": "readonly",
                "contexts": {"agent-1": "agent"},
                "allow": ["eval"],
                "deny": ["storage-set"],
            }
        )
        policy = MOD.CapabilityPolicy.from_env({MOD.ENV_VAR: raw})
        self.assertEqual(policy.default_profile, "readonly")
        self.assertEqual(policy.profile_for("agent-1"), "agent")
        self.assertTrue(policy.allows("eval"))
        self.assertFalse(policy.allows("storage-set"))

    def test_invalid_json_raises(self) -> None:
        for raw in ("{", "not json", '{"default": "full"'):
            with self.assertRaises(MOD.CapabilityError) as caught:
                MOD.CapabilityPolicy.from_env({MOD.ENV_VAR: raw})
            self.assertIn("not valid JSON", str(caught.exception))

    def test_non_object_json_raises(self) -> None:
        for raw in ("[]", "null", '"readonly"', "42"):
            with self.assertRaises(MOD.CapabilityError) as caught:
                MOD.CapabilityPolicy.from_env({MOD.ENV_VAR: raw})
            self.assertIn("must contain a JSON object", str(caught.exception))

    def test_invalid_profile_in_env_raises(self) -> None:
        with self.assertRaises(MOD.CapabilityError):
            MOD.CapabilityPolicy.from_env(
                {MOD.ENV_VAR: '{"default": "superuser"}'}
            )

    def test_non_string_env_value_raises(self) -> None:
        with self.assertRaises(MOD.CapabilityError):
            MOD.CapabilityPolicy.from_env({MOD.ENV_VAR: 1})  # type: ignore[dict-item]


class CheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = MOD.CapabilityPolicy.from_spec(
            {"default": "readonly", "contexts": {"agent-1": "agent"}}
        )

    def test_check_returns_none_when_allowed(self) -> None:
        self.assertIsNone(self.policy.check("snapshot"))
        self.assertIsNone(self.policy.check("goto", "agent-1"))

    def test_check_raises_with_structured_details(self) -> None:
        with self.assertRaises(MOD.CapabilityError) as caught:
            self.policy.check("eval", "agent-1")
        error = caught.exception
        self.assertIsInstance(error, Exception)
        self.assertEqual(error.command, "eval")
        self.assertEqual(error.context_id, "agent-1")
        self.assertEqual(error.profile, "agent")
        self.assertEqual(error.reason, "profile")
        self.assertIn("eval", str(error))
        self.assertIn("agent-1", str(error))

    def test_check_deny_reason(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "full", "deny": ["eval"]}
        )
        with self.assertRaises(MOD.CapabilityError) as caught:
            policy.check("eval")
        self.assertEqual(caught.exception.reason, "deny")

    def test_check_unknown_reason(self) -> None:
        with self.assertRaises(MOD.CapabilityError) as caught:
            self.policy.check("no-such-command")
        self.assertEqual(caught.exception.reason, "unknown")

    def test_invalid_command_values_are_denied(self) -> None:
        for command in (None, "", "   ", 42):
            self.assertFalse(self.policy.allows(command), repr(command))
            with self.assertRaises(MOD.CapabilityError) as caught:
                self.policy.check(command)  # type: ignore[arg-type]
            self.assertEqual(caught.exception.reason, "invalid")

    def test_command_names_are_stripped(self) -> None:
        self.assertTrue(self.policy.allows(" snapshot "))
        self.assertIsNone(self.policy.check(" snapshot "))

    def test_config_errors_have_no_denial_metadata(self) -> None:
        with self.assertRaises(MOD.CapabilityError) as caught:
            MOD.CapabilityPolicy.from_spec({"default": "root"})
        error = caught.exception
        self.assertIsNone(error.command)
        self.assertIsNone(error.context_id)
        self.assertIsNone(error.profile)
        self.assertIsNone(error.reason)


class MultiplexedCommandTests(unittest.TestCase):
    def test_act_checks_inner_action(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "full", "deny": ["key"]}
        )
        self.assertTrue(policy.allows_message({"cmd": "act", "action": "click"}))
        self.assertFalse(policy.allows_message({"cmd": "act", "action": "key"}))
        with self.assertRaises(MOD.CapabilityError) as caught:
            policy.check_message({"cmd": "act", "action": "key"})
        self.assertEqual(caught.exception.command, "key")
        self.assertEqual(caught.exception.reason, "deny")

    def test_agent_blocks_act_as_a_whole(self) -> None:
        agent = MOD.CapabilityPolicy.from_spec({"default": "agent"})
        self.assertFalse(agent.allows_message({"cmd": "act", "action": "click"}))
        self.assertFalse(agent.allows_message({"cmd": "act", "action": "key"}))

    def test_wait_js_requires_eval(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "full", "deny": ["eval"]}
        )
        self.assertFalse(
            policy.allows_message(
                {"cmd": "wait", "for": "js", "expr": "() => true"}
            )
        )
        with self.assertRaises(MOD.CapabilityError) as caught:
            policy.check_message({"cmd": "wait", "for": "js", "expr": "() => true"})
        self.assertEqual(caught.exception.command, "eval")
        self.assertEqual(caught.exception.reason, "deny")
        self.assertTrue(
            policy.allows_message({"cmd": "wait", "for": "selector", "selector": "#x"})
        )

    def test_agent_cannot_reach_eval_through_wait_js(self) -> None:
        agent = MOD.CapabilityPolicy.from_spec({"default": "agent"})
        self.assertTrue(agent.allows_message({"cmd": "wait", "for": "url"}))
        self.assertFalse(
            agent.allows_message({"cmd": "wait", "for": "js", "expr": "1"})
        )

    def test_act_js_requires_eval_even_when_click_is_allowed(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "full", "deny": ["eval"]}
        )
        self.assertFalse(
            policy.allows_message(
                {"cmd": "act", "action": "click", "for": "js", "expr": "1"}
            )
        )

    def test_probe_is_read_only_metadata(self) -> None:
        # probe no longer offers a JS channel: its ops are metadata only, so a
        # policy that denies eval still allows them.
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "full", "deny": ["eval"]}
        )
        for op in ("inventory", "frames", "workers"):
            self.assertTrue(policy.allows_message({"cmd": "probe", "op": op}), op)

    def test_credential_commands_are_not_advertised(self) -> None:
        # The public daemon has no token/auth-trace/login-check command.
        for command in ("token", "auth-trace", "login-check"):
            self.assertNotIn(command, MOD.ALL_COMMANDS)
            self.assertNotIn(command, MOD.READONLY_COMMANDS)

    def test_missing_or_invalid_command_in_message_is_denied(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec({"default": "full"})
        self.assertFalse(policy.allows_message({}))
        self.assertFalse(policy.allows_message({"cmd": None}))
        self.assertFalse(policy.allows_message({"cmd": 42}))
        with self.assertRaises(MOD.CapabilityError):
            policy.check_message({})
        with self.assertRaises(MOD.CapabilityError):
            policy.check_message([])  # type: ignore[arg-type]


class RoundTripTests(unittest.TestCase):
    def test_to_spec_is_json_serializable_and_round_trips(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {
                "default": "readonly",
                "contexts": {"agent-1": "agent", "full-1": "full"},
                "allow": ["eval"],
                "deny": ["storage-set"],
            }
        )
        spec = policy.to_spec()
        json.dumps(spec)
        self.assertEqual(spec["default"], "readonly")
        self.assertEqual(spec["contexts"], {"agent-1": "agent", "full-1": "full"})
        self.assertEqual(spec["allow"], ["eval"])
        self.assertEqual(spec["deny"], ["storage-set"])

        restored = MOD.CapabilityPolicy.from_spec(spec)
        self.assertEqual(restored.to_spec(), spec)
        for context in (None, "agent-1", "full-1", "unknown"):
            self.assertEqual(
                restored.allowed_commands(context),
                policy.allowed_commands(context),
                context,
            )

    def test_repr_contains_policy_fields(self) -> None:
        policy = MOD.CapabilityPolicy.from_spec(
            {"default": "agent", "contexts": {"a": "readonly"}}
        )
        text = repr(policy)
        self.assertIn("CapabilityPolicy", text)
        self.assertIn("agent", text)
        self.assertIn("readonly", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
