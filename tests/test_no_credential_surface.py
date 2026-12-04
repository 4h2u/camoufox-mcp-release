"""The public daemon and MCP server must not expose credential extraction.

These are source-level invariants: the removal of the token/auth-trace hooks is
a security property of the release, so it gets a test that fails loudly if the
code comes back.
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / "opt" / "connect" / "camoufox-session.py"
MCP = ROOT / "opt" / "connect" / "camoufox-mcp.py"
CAPS = ROOT / "opt" / "connect" / "capabilities.py"
MONITOR = ROOT / "monitor" / "monitor.py"
MULTIAGENT = ROOT / "multiagent"


class DaemonSurfaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = SESSION.read_text(encoding="utf-8")

    def test_no_credential_commands(self) -> None:
        for command in ("token", "auth-trace", "login-check"):
            self.assertIsNone(
                re.search(rf'cmd\s*==\s*"{re.escape(command)}"', self.source),
                f"daemon still dispatches {command!r}",
            )

    def test_no_token_capture_hooks(self) -> None:
        for marker in (
            "__discordToken",
            "IDENTIFY",
            "auth_token",
            "TOKEN_HOOK",
            "CONTENT_HOOK_JS",
            "cwtrace",
        ):
            self.assertNotIn(marker, self.source)

    def test_probe_has_no_javascript_ops(self) -> None:
        # probe is liveness + metadata only. Every op is a literal comparison;
        # none of them may run caller-supplied JS or fetch page content.
        for op in (
            "content-hook",
            "content-boot",
            "content-eval",
            "content-trace",
            "worker-eval",
            "eval_all",
        ):
            self.assertNotIn(f'op == "{op}"', self.source)
        self.assertIn('op == "inventory"', self.source)

    def test_network_capture_keeps_only_the_header_length(self) -> None:
        self.assertIn('"auth_len": len(auth_header)', self.source)
        self.assertNotIn('"auth": auth_header', self.source)


class McpSurfaceTests(unittest.TestCase):
    def test_no_token_tool(self) -> None:
        source = MCP.read_text(encoding="utf-8")
        self.assertNotRegex(source, r'"name":\s*"token"')
        for command in ("token", "auth-trace", "login-check"):
            self.assertNotIn(f'"cmd": "{command}"', source)

    def test_redaction_is_a_hard_import(self) -> None:
        # A silent no-op fallback would turn a packaging mistake into a leak.
        source = MCP.read_text(encoding="utf-8")
        self.assertNotRegex(source, r"except ImportError:.*return text\s*$")
        self.assertIn("from redaction import redact_obj, redact_text", source)


class AccountLayerTests(unittest.TestCase):
    """The public release has no account/login layer."""

    ALLOWED = {
        "agents.example.json",
        "orchestrator.py",
        "session_guard.py",
        "site_tool.py",
        "slot.py",
    }

    def test_multiagent_contains_no_account_modules(self) -> None:
        shipped = {path.name for path in MULTIAGENT.iterdir() if path.is_file()}
        self.assertEqual(shipped, self.ALLOWED)

    def test_no_saved_login_store_is_read(self) -> None:
        source = MONITOR.read_text(encoding="utf-8")
        for marker in ('"logins.db"', '"logins.json"', "login-status.json",
                       "login-events.jsonl"):
            self.assertNotIn(marker, source)


class StorageSurfaceTests(unittest.TestCase):
    """Storage values never come back through the socket or the MCP server."""

    def test_daemon_has_no_value_commands(self) -> None:
        source = SESSION.read_text(encoding="utf-8")
        for name in ("cmd_storage_get", "cmd_storage_state_save"):
            self.assertNotIn(name, source)
        for command in ("storage-get", "storage-state-save"):
            self.assertNotIn(f'cmd == "{command}"', source)

    def test_storage_list_has_no_include_values(self) -> None:
        source = SESSION.read_text(encoding="utf-8")
        self.assertNotIn("include_values", source)

    def test_mcp_has_no_value_tools(self) -> None:
        source = MCP.read_text(encoding="utf-8")
        for tool in ("storage_get", "storage_state_save"):
            self.assertNotIn(f'"{tool}": {{', source)
            self.assertNotIn(f"def {tool}(", source)


class CapabilitySurfaceTests(unittest.TestCase):
    def test_credential_commands_are_unknown(self) -> None:
        source = CAPS.read_text(encoding="utf-8")
        for command in ("token", "auth-trace", "login-check",
                        "storage-get", "storage-state-save"):
            self.assertNotIn(f'"{command}",', source)


if __name__ == "__main__":
    unittest.main()
