"""Socket deadlines, stalls and the single bidi_displaced retry.

All sockets are fake AF_UNIX servers in this process; no daemon, no browser.
"""
import contextlib
import importlib.util
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

MCP = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-mcp.py"
SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MCPMOD: Any = load(MCP, "camoufox_mcp_deadline")
SESSIONMOD: Any = load(SESSION, "camoufox_session_deadline")


class FakeServer:
    """AF_UNIX listener with a per-connection behaviour callback."""

    def __init__(self, behaviour) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "session.sock"
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        self.server.listen(8)
        self.server.settimeout(0.1)
        self.behaviour = behaviour
        self.received: list[dict] = []
        self._stop = False
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> "FakeServer":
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
                message = json.loads(buf.decode()) if buf.strip() else {}
                self.received.append(message)
                try:
                    self.behaviour(conn, message, len(self.received))
                except OSError:
                    pass  # the client already gave up and closed its end
            finally:
                conn.close()

    def close(self) -> None:
        self._stop = True
        self._thread.join(timeout=2)
        self.server.close()
        self.tmp.cleanup()


class DeadlineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._sock = MCPMOD.SOCK_PATH
        self._stall = MCPMOD.DAEMON_STALL_S
        self._session = MCPMOD.SESSION_ID
        MCPMOD.SESSION_ID = ""

    def tearDown(self) -> None:
        MCPMOD.SOCK_PATH = self._sock
        MCPMOD.DAEMON_STALL_S = self._stall
        MCPMOD.SESSION_ID = self._session

    def use(self, server: FakeServer) -> FakeServer:
        MCPMOD.SOCK_PATH = server.path
        return server.start()

    def test_never_answering_socket_fails_as_a_stall(self) -> None:
        def never(conn, _message, _n):
            time.sleep(1.0)

        server = self.use(FakeServer(never))
        MCPMOD.DAEMON_STALL_S = 0.1
        started = time.monotonic()
        with self.assertRaises(RuntimeError) as caught:
            MCPMOD.daemon({"cmd": "probe"}, timeout=0.5)
        elapsed = time.monotonic() - started
        server.close()
        self.assertLess(elapsed, 0.5, elapsed)
        self.assertIn("stalled", str(caught.exception))

    def test_late_answer_does_not_outlive_the_deadline(self) -> None:
        def late(conn, _message, _n):
            time.sleep(0.4)
            conn.sendall(b'{"ok": true}\n')

        server = self.use(FakeServer(late))
        MCPMOD.DAEMON_STALL_S = 0.5
        started = time.monotonic()
        with self.assertRaises(RuntimeError):
            MCPMOD.daemon({"cmd": "probe"}, timeout=0.1)
        self.assertLess(time.monotonic() - started, 0.4)
        server.close()

    def test_closed_without_reply_is_an_error(self) -> None:
        server = self.use(FakeServer(lambda conn, _m, _n: None))
        with self.assertRaises(RuntimeError) as caught:
            MCPMOD.daemon({"cmd": "probe"}, timeout=0.5)
        server.close()
        self.assertIn("without a reply", str(caught.exception))

    def test_bidi_displaced_is_retried_exactly_once(self) -> None:
        def displaced_then_ok(conn, _message, n):
            if n == 1:
                conn.sendall(b'{"ok": false, "error": "bidi_displaced",'
                             b' "retry_after_ms": 10}\n')
            else:
                conn.sendall(b'{"ok": true, "value": "second"}\n')

        server = self.use(FakeServer(displaced_then_ok))
        reply = MCPMOD.daemon({"cmd": "eval"}, timeout=1.0)
        server.close()
        self.assertEqual(reply, {"ok": True, "value": "second"})
        self.assertEqual(len(server.received), 2)

    def test_persistent_bidi_displaced_stops_after_one_retry(self) -> None:
        def always(conn, _message, _n):
            conn.sendall(b'{"ok": false, "error": "bidi_displaced",'
                         b' "retry_after_ms": 10}\n')

        server = self.use(FakeServer(always))
        reply = MCPMOD.daemon({"cmd": "eval"}, timeout=1.0)
        server.close()
        self.assertEqual(reply.get("error"), "bidi_displaced")
        self.assertEqual(len(server.received), 2)

    def test_wait_uses_the_overall_deadline_not_a_midcommand_stall(self) -> None:
        deadline = time.monotonic() + 5.0
        window = MCPMOD._stall_window({"cmd": "wait"}, deadline)
        self.assertGreater(window, 4.0)


class ClientThreadDeadlineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._wait = SESSIONMOD._client_wait_s
        SESSIONMOD._client_wait_s = lambda _raw: 0.1

    def tearDown(self) -> None:
        SESSIONMOD._client_wait_s = self._wait

    def test_unanswered_request_returns_a_clear_timeout(self) -> None:
        session = SESSIONMOD.Session()
        session.ready = True
        session.contexts = {}
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            thread = threading.Thread(
                target=SESSIONMOD.client_thread, args=(session, right), daemon=True)
            thread.start()
            left.sendall(b'{"cmd": "eval", "expr": "1"}\n')
            # Leave the request in session.requests unanswered: the socket
            # thread must give up instead of waiting forever.
            item = session.requests.get(timeout=1)
            self.assertEqual(item["raw"].strip(), b'{"cmd": "eval", "expr": "1"}')
            left.settimeout(1)
            reply = json.loads(left.recv(65536).decode())
            self.assertEqual(reply.get("error"), "request_timeout")
            self.assertFalse(reply.get("retryable"))
            # The queued item is cancelled, so a later worker does not run a
            # command for a client that already got its timeout.
            self.assertTrue(item.get("abandoned"))
            self.assertEqual(item.get("reply", {}).get("error"), "request_timeout")
            thread.join(1)
            self.assertFalse(thread.is_alive())
        finally:
            left.close()
            right.close()

    def test_client_wait_is_capped(self) -> None:
        raw = json.dumps({"cmd": "wait", "timeout": 3_000_000}).encode()
        self.assertLessEqual(SESSIONMOD._client_wait_s(raw), SESSIONMOD.CLIENT_WAIT_MAX_S)

    def test_client_disconnect_abandons_without_the_full_wait(self) -> None:
        session = SESSIONMOD.Session()
        session.ready = True
        session.contexts = {}
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            thread = threading.Thread(
                target=SESSIONMOD.client_thread, args=(session, right), daemon=True)
            thread.start()
            left.sendall(b'{"cmd": "eval", "expr": "1"}\n')
            item = session.requests.get(timeout=1)
            left.close()
            thread.join(1)
            self.assertFalse(thread.is_alive(), "client thread waited for the full timeout")
            self.assertTrue(item.get("abandoned"))
            self.assertEqual(item.get("abandon_reason"), "disconnect")
        finally:
            with contextlib.suppress(OSError):
                left.close()
            right.close()


if __name__ == "__main__":
    unittest.main()
