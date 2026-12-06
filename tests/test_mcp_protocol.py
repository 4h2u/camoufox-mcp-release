"""Dual-era MCP: legacy initialize and the stateless 2026-07-28 surface.

No browser and no daemon: a tiny AF_UNIX server answers the wrapper's socket
calls, and ``reply``/``fail`` are captured before they reach stdout.
"""
import importlib.util
import json
import socket
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path
from typing import Any

MODULE = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-mcp.py"


def load_module() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_mcp_protocol", MODULE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MODULE}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD: Any = load_module()


class FakeDaemon:
    """Answers one newline-JSON request with a fixed reply."""

    def __init__(self, reply: dict) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "session.sock"
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        self.server.listen(4)
        self.server.settimeout(0.2)
        self.reply = reply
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
                conn.sendall((json.dumps(self.reply) + "\n").encode())
            finally:
                conn.close()

    def close(self) -> None:
        self._stop = True
        self._thread.join(timeout=2)
        self.server.close()
        self.tmp.cleanup()


class ProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.replies: list[tuple[object, dict]] = []
        self.errors: list[tuple[object, int, str]] = []
        self._reply = MOD.reply
        self._fail = MOD.fail
        MOD.reply = lambda request_id, result: self.replies.append((request_id, result))
        MOD.fail = lambda request_id, code, message: self.errors.append((request_id, code, message))
        MOD._NEGOTIATED_VERSION = ""

    def tearDown(self) -> None:
        MOD.reply = self._reply
        MOD.fail = self._fail
        MOD._NEGOTIATED_VERSION = ""

    def last(self) -> dict:
        self.assertTrue(self.replies, "no reply was produced")
        return self.replies[-1][1]

    def test_legacy_initialize_keeps_the_requested_version(self) -> None:
        MOD.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"}})
        result = self.last()
        self.assertEqual(result["protocolVersion"], "2025-06-18")
        self.assertEqual(result["resultType"], "complete")
        self.assertEqual(result["serverInfo"]["name"], "camoufox")
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(result["_meta"]["io.modelcontextprotocol/protocolVersion"],
                         "2025-06-18")

    def test_legacy_initialize_unknown_version_uses_the_old_fallback(self) -> None:
        MOD.handle({"jsonrpc": "2.0", "id": 2, "method": "initialize",
                    "params": {"protocolVersion": "1999-01-01"}})
        self.assertEqual(self.last()["protocolVersion"], "2025-03-26")
        self.assertEqual(self.errors, [])

    def test_modern_discover_without_initialize(self) -> None:
        MOD.handle({"jsonrpc": "2.0", "id": 3, "method": "server/discover",
                    "params": {}})
        result = self.last()
        self.assertEqual(result["protocolVersion"], MOD.LATEST_PROTOCOL)
        self.assertIn("2025-11-25", result["supportedVersions"])
        self.assertIn(MOD.LATEST_PROTOCOL, result["supportedVersions"])
        self.assertEqual(result["resultType"], "complete")
        self.assertEqual(result["_meta"]["io.modelcontextprotocol/serverInfo"]["version"],
                         MOD.VERSION)

    def test_server_version_matches_pyproject(self) -> None:
        # The version is reported in serverInfo and in the package metadata;
        # two literals would drift on the next release.
        root = MODULE.parents[2]
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(MOD.VERSION, project["project"]["version"])

    def test_discover_honours_a_meta_version(self) -> None:
        MOD.handle({"jsonrpc": "2.0", "id": 4, "method": "server/discover",
                    "params": {"_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2025-11-25"}}})
        self.assertEqual(self.last()["protocolVersion"], "2025-11-25")

    def test_unknown_version_is_rejected_not_downgraded(self) -> None:
        MOD.handle({"jsonrpc": "2.0", "id": 5, "method": "server/discover",
                    "params": {"_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2099-01-01"}}})
        self.assertTrue(self.errors)
        self.assertEqual(self.errors[-1][1], -32600)
        self.assertIn("supported", self.errors[-1][2])

    def test_stateless_tools_list_and_call_have_result_type(self) -> None:
        MOD.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}})
        listed = self.last()
        self.assertEqual(listed["resultType"], "complete")
        by_name = {tool["name"]: tool for tool in listed["tools"]}
        self.assertIn("outputSchema", by_name["session_list"])
        self.assertEqual(by_name["session_list"]["outputSchema"]["type"], "object")

    def test_legacy_ping_and_unknown_method_are_unchanged(self) -> None:
        MOD.handle({"jsonrpc": "2.0", "id": 7, "method": "ping"})
        self.assertEqual(self.last(), {})
        MOD.handle({"jsonrpc": "2.0", "id": 8, "method": "no/such"})
        self.assertEqual(self.errors[-1][1], -32601)


class ToolResultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeDaemon({"ok": True, "pages": [], "active": None,
                                "sessions": [
                                    {"id": "default", "name": "default", "pages": 0,
                                     "active": None, "current": True, "created_at": 1.5},
                                ],
                                "current": "default"}).start()
        self._sock = MOD.SOCK_PATH
        self._session = MOD.SESSION_ID
        self._reply = MOD.reply
        MOD.SOCK_PATH = self.fake.path
        MOD.SESSION_ID = ""
        MOD._NEGOTIATED_VERSION = ""
        self.results: list[dict] = []
        MOD.reply = lambda _request_id, result: self.results.append(result)

    def tearDown(self) -> None:
        MOD.SOCK_PATH = self._sock
        MOD.SESSION_ID = self._session
        MOD.reply = self._reply
        MOD._NEGOTIATED_VERSION = ""
        self.fake.close()

    def call(self, name: str, arguments: dict | None = None) -> dict:
        MOD.call_tool({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                       "params": {"name": name, "arguments": arguments or {}}})
        self.assertTrue(self.results)
        return self.results[-1]

    def test_old_list_pages_text_is_unchanged_and_not_structured(self) -> None:
        result = self.call("list_pages")
        # list_pages is a page-content tool, so its text stays inside the
        # untrusted frame; the payload itself must not gain structuredContent.
        self.assertIn("0 pages (active: None)", result["content"][0]["text"])
        self.assertFalse(result["isError"])
        self.assertNotIn("structuredContent", result)
        self.assertEqual(result["resultType"], "complete")

    def test_session_list_keeps_text_and_adds_structured_content(self) -> None:
        result = self.call("session_list")
        self.assertTrue(result["content"][0]["text"].startswith("{"))
        structured = result["structuredContent"]
        self.assertEqual(structured["current"], "default")
        self.assertEqual(structured["sessions"][0]["id"], "default")
        self.assertEqual(structured["sessions"][0]["pages"], 0)
        schema = next(tool for tool in MOD.tools_list()["tools"]
                      if tool["name"] == "session_list")["outputSchema"]
        self.assertEqual(set(structured), set(schema["required"]))
        self.assertEqual(set(structured["sessions"][0]),
                         set(schema["properties"]["sessions"]["items"]["required"]))

    def test_stateless_tool_call_uses_latest_when_no_initialize_happened(self) -> None:
        result = self.call("list_pages")
        self.assertEqual(result["_meta"]["io.modelcontextprotocol/protocolVersion"],
                         MOD.LATEST_PROTOCOL)


if __name__ == "__main__":
    unittest.main()
