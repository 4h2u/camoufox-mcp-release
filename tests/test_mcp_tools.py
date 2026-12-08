"""MCP surface must expose the daemon hardening commands with valid schemas.

Also checks that the wrapper forwards the per-agent parameters instead of
silently dropping them: `proxy` on session_create, `session_id`/`session` on
capture_network (and via the generic binding on every other tool).
"""
import importlib.util
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

MODULE = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-mcp.py"

REQUIRED = {
    "console_messages", "console_clear", "downloads_list",
    "storage_list", "storage_set", "storage_delete", "storage_clear",
    "net_policy_get", "net_policy_set", "dialog_accept", "dialog_dismiss",
    "snapshot", "registry", "registry_prune", "solve_turnstile", "frame_click", "frames_dom",
    "challenge_frames", "challenge_surface", "challenge_input",
    "challenge_target",
    "wait_session", "list_challenges", "attach_challenge",
    "challenge_solved", "cancel_challenge", "dismiss_challenge",
    "trace_start", "trace_stop", "save_pdf",
    "session_create", "session_list", "session_close",
}


def load_module():
    spec = importlib.util.spec_from_file_location("camoufox_mcp_tools", MODULE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MODULE}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_module()


class ToolSurfaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tools = MOD.tools_list()["tools"]
        self.by_name = {tool["name"]: tool for tool in self.tools}

    def test_required_tools_present(self) -> None:
        missing = REQUIRED - set(self.by_name)
        self.assertFalse(missing, f"missing MCP tools: {sorted(missing)}")

    def test_unique_names(self) -> None:
        names = [tool["name"] for tool in self.tools]
        self.assertEqual(len(names), len(set(names)))

    def test_schemas_are_objects(self) -> None:
        for tool in self.tools:
            schema = tool.get("inputSchema") or {}
            self.assertEqual(schema.get("type"), "object", tool["name"])
            self.assertIs(schema.get("additionalProperties"), False, tool["name"])
            self.assertIn("description", tool, tool["name"])

    def test_session_create_exposes_proxy(self) -> None:
        props = self.by_name["session_create"]["inputSchema"]["properties"]
        self.assertIn("proxy", props)
        self.assertEqual(props["proxy"]["type"], ["string", "object"])

    def test_capture_network_exposes_context(self) -> None:
        props = self.by_name["capture_network"]["inputSchema"]["properties"]
        self.assertEqual(props["session_id"]["type"], "string")
        self.assertEqual(props["session"]["type"], "string")

    def test_challenge_solved_exposes_allow_login_wall(self) -> None:
        props = self.by_name["challenge_solved"]["inputSchema"]["properties"]
        self.assertEqual(props["allow_login_wall"]["type"], "boolean")

    def test_challenge_target_is_a_readonly_point_report(self) -> None:
        tool = self.by_name["challenge_target"]
        schema = tool["inputSchema"]
        self.assertEqual(schema["required"], ["id", "node_id"])
        props = schema["properties"]
        for key in ("frame_id", "frame_index", "rel_x", "rel_y", "surface_id"):
            self.assertIn(key, props)
        self.assertIn("covered_by", tool["description"])
        self.assertIn("skip_node_id", tool["description"])
        self.assertIn("challenge_target", MOD.TOOLSETS["readonly"])
        self.assertNotIn("challenge_target", MOD.TOOLSETS["core"])

    def test_every_tool_accepts_the_session_alias(self) -> None:
        for tool in self.tools:
            props = tool["inputSchema"].get("properties") or {}
            self.assertIn("session_id", props, tool["name"])
            self.assertIn("session", props, tool["name"])


class FakeDaemon:
    """AF_UNIX socket that records requests and answers {"ok": true}."""

    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "session.sock"
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        self.server.listen(8)
        self.server.settimeout(0.2)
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
                self.received.append(json.loads(buf.decode()))
                conn.sendall(b'{"ok": true, "pages": [], "active": null}\n')
            finally:
                conn.close()

    def close(self) -> None:
        self._stop = True
        self._thread.join(timeout=2)
        self.server.close()
        self.tmp.cleanup()

    def last(self) -> dict:
        if not self.received:
            raise AssertionError("the wrapper sent no daemon command")
        return self.received[-1]


class PassthroughTests(unittest.TestCase):
    """The wrapper must not drop proxy/session parameters."""

    def setUp(self) -> None:
        self.fake = FakeDaemon().start()
        self._sock = MOD.SOCK_PATH
        self._session = MOD.SESSION_ID
        self._reply = MOD.reply
        self._wrap = MOD.wrap_tool_result
        MOD.SOCK_PATH = self.fake.path
        MOD.SESSION_ID = ""
        MOD.reply = lambda _request_id, _result: None
        MOD.wrap_tool_result = lambda _name, result: result
        MOD._CALL_SESSION.sid = ""

    def tearDown(self) -> None:
        MOD.SOCK_PATH = self._sock
        MOD.SESSION_ID = self._session
        MOD.reply = self._reply
        MOD.wrap_tool_result = self._wrap
        MOD._CALL_SESSION.sid = ""
        self.fake.close()

    def test_session_create_forwards_proxy_string(self) -> None:
        MOD.session_create({"id": "agentx", "name": "agentx",
                            "proxy": "http://user:pw@127.0.0.1:8080"})
        msg = self.fake.last()
        self.assertEqual(msg["cmd"], "session-create")
        self.assertEqual(msg["proxy"], "http://user:pw@127.0.0.1:8080")

    def test_session_create_forwards_proxy_dict(self) -> None:
        proxy = {"server": "http://127.0.0.1:3128", "username": "u", "password": "p"}
        MOD.session_create({"id": "agenty", "proxy": proxy})
        self.assertEqual(self.fake.last()["proxy"], proxy)

    def test_capture_network_forwards_session_id(self) -> None:
        MOD.capture_network({"session_id": "agenta", "limit": 5})
        msg = self.fake.last()
        self.assertEqual(msg["cmd"], "network")
        self.assertEqual(msg["session_id"], "agenta")
        self.assertEqual(msg["limit"], 5)

    def test_capture_network_forwards_session_alias(self) -> None:
        MOD.capture_network({"session": "agentb"})
        self.assertEqual(self.fake.last()["session_id"], "agentb")

    def test_challenge_target_forwards_the_inspection_point(self) -> None:
        MOD.challenge_target(
            {
                "id": 7,
                "frame_id": "frame-1",
                "node_id": "0.0",
                "rel_x": 5,
                "rel_y": 6,
                "surface_id": "abc123",
            }
        )
        msg = self.fake.last()
        self.assertEqual(msg["cmd"], "challenge-target")
        self.assertEqual(msg["id"], 7)
        self.assertEqual(msg["node_id"], "0.0")
        self.assertEqual(msg["rel_x"], 5)
        self.assertEqual(msg["rel_y"], 6)
        self.assertEqual(msg["surface_id"], "abc123")

    def test_capture_network_without_context_stays_default(self) -> None:
        MOD.capture_network({})
        self.assertNotIn("session_id", self.fake.last())

    def test_capture_network_omits_an_absent_bodies_flag(self) -> None:
        MOD.capture_network({})
        self.assertNotIn("bodies", self.fake.last())

    def test_capture_network_forwards_an_explicit_false(self) -> None:
        MOD.capture_network({"bodies": False})
        self.assertIs(self.fake.last()["bodies"], False)

    def test_capture_network_rejects_empty_context(self) -> None:
        with self.assertRaises(ValueError):
            MOD.capture_network({"session_id": "   "})

    def test_call_tool_binds_session_alias_for_every_tool(self) -> None:
        # list_pages does not forward a context itself; the generic binding has
        # to place it on the daemon command.
        MOD.call_tool({"id": 1, "params": {"name": "list_pages",
                                           "arguments": {"session": "agentc"}}})
        msg = self.fake.last()
        self.assertEqual(msg["cmd"], "list")
        self.assertEqual(msg["session_id"], "agentc")

    def test_call_tool_keeps_session_id_binding(self) -> None:
        MOD.call_tool({"id": 1, "params": {"name": "list_pages",
                                           "arguments": {"session_id": "agentd"}}})
        self.assertEqual(self.fake.last()["session_id"], "agentd")

    def test_call_tool_binds_context_for_artifacts(self) -> None:
        # save_artifacts also writes network.json, so it must resolve the same
        # context even though it builds its command without a session id.
        MOD.call_tool({"id": 1, "params": {"name": "save_artifacts",
                                           "arguments": {"id": 5, "session": "agentc"}}})
        msg = self.fake.last()
        self.assertEqual(msg["cmd"], "artifacts")
        self.assertEqual(msg["session_id"], "agentc")
        self.assertEqual(msg["id"], 5)


class ChallengeLeaseToolTests(unittest.TestCase):
    def test_challenge_solved_forwards_allow_login_wall(self) -> None:
        with mock.patch.object(
            MOD, "daemon", return_value={"ok": True}
        ) as daemon:
            MOD.challenge_solved(
                {"challenge_id": "ch-1", "allow_login_wall": True}
            )
            forwarded = daemon.call_args.args[0]
            self.assertIs(forwarded["allow_login_wall"], True)

            MOD.challenge_solved({"challenge_id": "ch-1"})
            default = daemon.call_args.args[0]
            self.assertNotIn("allow_login_wall", default)

    def test_attach_grant_survives_the_redaction_layer(self) -> None:
        grant = "a" * 32
        reply = {
            "ok": True,
            "challenge_id": "ch-1",
            "lease_grant": grant,
            "page_id": 2,
        }
        with mock.patch.object(
            MOD, "daemon", lambda message, timeout=90.0: dict(reply)
        ):
            result = MOD.attach_challenge({"challenge_id": "ch-1"})
        self.assertFalse(result["isError"])
        text = result["content"][0]["text"]
        self.assertIn(grant, text)
        self.assertIn("lease_grant", text)

    def test_wait_session_deadline_is_not_an_error_result(self) -> None:
        reply = {
            "ok": True,
            "for": "challenge",
            "challenge_pending": False,
            "ready": False,
            "deadline_exceeded": True,
        }
        with mock.patch.object(
            MOD, "daemon", lambda message, timeout=90.0: dict(reply)
        ):
            result = MOD.wait_session({"timeout": 0})
        self.assertFalse(result["isError"])
        self.assertIn("deadline_exceeded", result["content"][0]["text"])

    def test_readiness_code_survives_the_mcp_json_redaction(self) -> None:
        reply = {
            "ok": False,
            "id": 1,
            "error": "stage_incomplete",
            "code": "stage_incomplete",
            "error_code": "stage_incomplete",
            "stage": "L2_frame_bound",
            "blocker": "offscreen_box",
            "retryable": True,
            "frames": [],
        }
        with mock.patch.object(
            MOD, "daemon", lambda message, timeout=90.0: dict(reply)
        ):
            frames = MOD.challenge_frames({"id": 1})
            surface = MOD.challenge_surface({"id": 1})
        for result in (frames, surface):
            self.assertTrue(result["isError"])
            text = result["content"][0]["text"]
            self.assertIn('"code": "stage_incomplete"', text)
            self.assertNotIn('"code": "<redacted>"', text)
            self.assertIn('"error_code": "stage_incomplete"', text)

    def test_wait_for_challenge_rejects_phase_and_phases(self) -> None:
        with mock.patch.object(MOD, "daemon") as daemon:
            with self.assertRaisesRegex(ValueError, "phase/phases"):
                MOD.wait_for(
                    {"for": "challenge", "phase": "interactive_challenge"}
                )
            with self.assertRaisesRegex(ValueError, "phase/phases"):
                MOD.wait_for(
                    {"for": "challenge", "phases": ["interactive_challenge"]}
                )
        daemon.assert_not_called()


if __name__ == "__main__":
    unittest.main()
