"""In-process AF_UNIX daemon for wire-level tests.

The fake speaks the daemon protocol: one JSON object per newline over a UNIX
stream socket.  It records every decoded request in ``received`` and answers
from a per-``cmd`` mapping, a default reply, or a callable.  Failure modes
(``bad_json``, ``non_object``, ``partial``, ``no_newline``, ``close``,
``timeout``) make the client's error handling testable without a browser or
the real daemon.

The socket lives in a fresh temporary directory, is created ``0600`` and is
removed together with the accepting thread in :meth:`FakeDaemon.close`.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

Reply = dict[str, Any] | bytes | None
ReplySource = Reply | Callable[[dict[str, Any]], Reply]

#: A reply with the fields the MCP tools read after a successful command.
#: Tests override only the fields that matter for their case.
DEFAULT_REPLY: dict[str, Any] = {
    "ok": True,
    "id": 1,
    "url": "about:blank",
    "title": "Fake page",
    "status": 200,
    "navigated": True,
    "elapsed_ms": 1,
    "x": 1,
    "y": 2,
    "chars": 2,
    "count": 0,
    "hosts": [],
    "source": "fake",
    "path": "",
    "bytes": 0,
    "files": [],
    "dir": "",
    "result": {"title": "Fake page", "url": "about:blank", "text": "hello"},
}

MODES = frozenset(
    {"normal", "bad_json", "non_object", "partial", "no_newline", "close", "timeout"}
)
_UNSET = object()


class FakeDaemon:
    """NDJSON server on a temporary ``AF_UNIX`` socket.

    ``replies`` maps a request's ``cmd`` to a dict, bytes (sent verbatim, a
    newline is appended when missing), ``None`` (answer as unknown command), or
    a callable taking the decoded request.  When a command has no entry,
    ``default_reply`` is used; ``None`` there produces the daemon's
    ``unknown cmd`` error.
    """

    def __init__(
        self,
        replies: dict[str, ReplySource] | None = None,
        *,
        default_reply: ReplySource = _UNSET,  # type: ignore[assignment]
        mode: str = "normal",
        timeout_s: float = 2.0,
        socket_mode: int = 0o600,
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {sorted(MODES)}")
        self.tmp = tempfile.TemporaryDirectory(prefix="camoufox-fake-daemon-")
        self.path = Path(self.tmp.name) / "session.sock"
        self.replies = dict(replies or {})
        self.default_reply: ReplySource = (
            DEFAULT_REPLY if default_reply is _UNSET else default_reply
        )
        self.mode = mode
        self.timeout_s = timeout_s
        self.socket_mode = socket_mode

        self.received: list[dict[str, Any]] = []
        self.raw_received: list[bytes] = []
        self.connections = 0

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._conns: set[socket.socket] = set()
        self._handlers: list[threading.Thread] = []
        self._closed = False

        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        os.chmod(self.path, socket_mode)
        self.server.listen(8)
        self.server.settimeout(0.1)

        self._thread = threading.Thread(
            target=self._accept_loop, name="fake-daemon-accept", daemon=True
        )

    # -- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "FakeDaemon":
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def start(self) -> "FakeDaemon":
        if self._closed:
            raise RuntimeError("FakeDaemon is already closed")
        if not self._thread.is_alive():
            self._thread.start()
        return self

    def close(self) -> None:
        """Stop accepting, wake blocked readers, join threads, unlink socket."""
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        try:
            self.server.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        if self._thread.is_alive():
            self._thread.join(timeout=2.0)
        for handler in list(self._handlers):
            handler.join(timeout=2.0)
        self.tmp.cleanup()

    # -- assertions helpers ------------------------------------------------

    @property
    def socket_mode_bits(self) -> int:
        return stat.S_IMODE(os.stat(self.path).st_mode)

    def wait_for_requests(self, count: int, timeout: float = 2.0) -> list[dict[str, Any]]:
        """Block until at least ``count`` requests arrived, then return them."""
        deadline = time.monotonic() + timeout
        while len(self.received) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        if len(self.received) < count:
            raise AssertionError(
                f"expected {count} daemon requests, got {len(self.received)}: "
                f"{self.received!r}"
            )
        return self.received

    # -- server ------------------------------------------------------------

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self.connections += 1
                self._conns.add(conn)
            handler = threading.Thread(
                target=self._handle, args=(conn,), name="fake-daemon-conn", daemon=True
            )
            self._handlers.append(handler)
            handler.start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            raw = self._read_request(conn)
            if raw is None:
                return
            try:
                message = json.loads(raw.decode("utf-8", "replace"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.raw_received.append(raw)
                message = {}
            if isinstance(message, dict):
                self.received.append(message)
            else:
                self.raw_received.append(raw)
                message = {}

            if self.mode == "close":
                return
            if self.mode == "timeout":
                # Wakes early on close(), so a blocked client never outlives
                # the test teardown.
                self._stop.wait(self.timeout_s)
                return
            if self.mode == "bad_json":
                self._send_bytes(conn, b"this is not json\n")
                return
            if self.mode == "non_object":
                self._send_bytes(conn, b'["not", "an", "object"]\n')
                return

            reply = self._resolve(message)
            payload = self._encode(reply)
            if self.mode == "no_newline":
                # A complete JSON object without the NDJSON terminator: the
                # client must reject the framing, not merely the JSON.
                self._send_bytes(conn, payload.rstrip(b"\n"))
                return
            if self.mode == "partial":
                # Deliberately no newline: the client must not accept an
                # unterminated JSON frame.
                payload = payload[: max(1, len(payload) // 2)]
            self._send_bytes(conn, payload)
        except OSError:
            # The client may close first (for example after its stall window).
            pass
        finally:
            with self._lock:
                self._conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _read_request(self, conn: socket.socket) -> bytes | None:
        conn.settimeout(10.0)
        buf = b""
        while b"\n" not in buf:
            try:
                chunk = conn.recv(65536)
            except (OSError, socket.timeout):
                return None
            if not chunk:
                return None
            buf += chunk
        return buf.split(b"\n", 1)[0]

    def _resolve(self, message: dict[str, Any]) -> Reply:
        command = message.get("cmd")
        source = self.replies.get(command, self.default_reply) if isinstance(
            command, str
        ) else self.default_reply
        reply = source(message) if callable(source) else source
        if reply is None:
            return {"ok": False, "error": f"unknown cmd {command!r}"}
        return reply

    @staticmethod
    def _encode(reply: Reply) -> bytes:
        if isinstance(reply, bytes):
            return reply if reply.endswith(b"\n") else reply + b"\n"
        return (json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8")

    @staticmethod
    def _send_bytes(conn: socket.socket, payload: bytes) -> None:
        conn.sendall(payload)
