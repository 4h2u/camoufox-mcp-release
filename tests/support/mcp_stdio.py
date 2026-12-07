"""Start the real MCP stdio server as a subprocess and speak JSON-RPC to it.

No monkeypatching and no in-process import: every test drives
``opt/connect/camoufox-mcp.py`` exactly like a client would.  ``CF_SOCK`` points
at a :class:`tests.support.fake_daemon.FakeDaemon`, ``CAMOUFOX_HOME``/``HOME``
point into a temporary directory, and :meth:`McpProcess.close` always reaps the
child.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "opt" / "connect" / "camoufox-mcp.py"
_UNSET = object()


class McpProcess:
    """One ``camoufox-mcp.py`` child process with line-based JSON-RPC I/O."""

    def __init__(
        self,
        sock_path: str | os.PathLike[str],
        *,
        home: str | os.PathLike[str] | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 10.0,
        python: str | None = None,
    ) -> None:
        self.timeout = float(timeout)
        self._owned_tmp: tempfile.TemporaryDirectory[str] | None = None
        if home is None:
            self._owned_tmp = tempfile.TemporaryDirectory(prefix="camoufox-mcp-home-")
            home = self._owned_tmp.name
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)

        child_env = dict(os.environ)
        # A test must never inherit a real session, slot token or recipe DB.
        for key in (
            "CF_SESSION",
            "AGENT_SLOT",
            "CF_SLOT_TOKEN",
            "CAMOUFOX_RECIPES_DB",
            "CAMOUFOX_MCP_STALL",
        ):
            child_env.pop(key, None)
        child_env["CF_SOCK"] = str(sock_path)
        child_env["CAMOUFOX_HOME"] = str(self.home)
        child_env["HOME"] = str(self.home)
        child_env["CAMOUFOX_TOOLSET"] = "full"
        child_env["PYTHONUNBUFFERED"] = "1"
        if env:
            child_env.update(env)

        self.proc = subprocess.Popen(
            [python or sys.executable, str(SERVER)],
            cwd=str(ROOT),
            env=child_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self._next_id = 0
        self._messages: queue.Queue[str | None] = queue.Queue()
        self._stderr: deque[str] = deque(maxlen=80)
        self._closed = False

        self._stdout_thread = threading.Thread(
            target=self._read_stdout, name="mcp-stdout", daemon=True
        )
        self._stderr_thread = threading.Thread(
            target=self._read_stderr, name="mcp-stderr", daemon=True
        )
        self._stdout_thread.start()
        self._stderr_thread.start()

    # -- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "McpProcess":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> int:
        """Close stdin, reap the child and release the temporary home."""
        if self._closed:
            return self.proc.returncode if self.proc.returncode is not None else -1
        self._closed = True
        if self.proc.poll() is None:
            try:
                if self.proc.stdin is not None:
                    self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
        self._stdout_thread.join(timeout=2.0)
        self._stderr_thread.join(timeout=2.0)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass
        if self._owned_tmp is not None:
            self._owned_tmp.cleanup()
        return self.proc.returncode if self.proc.returncode is not None else -1

    # -- protocol ----------------------------------------------------------

    def send_raw(self, line: str) -> None:
        """Write one raw line (without adding JSON semantics)."""
        if self.proc.stdin is None:
            raise RuntimeError("MCP stdin is closed")
        self.proc.stdin.write(line.rstrip("\n") + "\n")
        self.proc.stdin.flush()

    def send(self, message: dict[str, Any]) -> None:
        self.send_raw(json.dumps(message, ensure_ascii=False))

    def request(
        self,
        method: str,
        params: object = _UNSET,
        *,
        request_id: int | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Send a request and return its full JSON-RPC response object."""
        if request_id is None:
            self._next_id += 1
            request_id = self._next_id
        message: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
        }
        if params is not _UNSET:
            message["params"] = params
        self.send(message)
        return self.read_response(request_id, timeout=timeout)

    def read_response(
        self, request_id: object, *, timeout: float | None = None
    ) -> dict[str, Any]:
        """Return the next JSON object whose ``id`` matches ``request_id``."""
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            message = self._next_message(deadline)
            if message.get("id") == request_id:
                return message

    def read_any(self, *, timeout: float | None = None) -> dict[str, Any]:
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        return self._next_message(deadline)

    def poll_any(self, *, timeout: float = 0.2) -> dict[str, Any] | None:
        """Return a message if one arrives within ``timeout``, else ``None``."""
        deadline = time.monotonic() + timeout
        try:
            return self._next_message(deadline)
        except TimeoutError:
            return None

    def _next_message(self, deadline: float) -> dict[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(self.diagnostics("timed out waiting for MCP output"))
        try:
            line = self._messages.get(timeout=remaining)
        except queue.Empty:
            raise TimeoutError(
                self.diagnostics("timed out waiting for MCP output")
            ) from None
        if line is None:
            raise EOFError(self.diagnostics("MCP process closed stdout"))
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                self.diagnostics(f"MCP wrote a non-JSON line: {line!r} ({exc})")
            ) from None
        if not isinstance(message, dict):
            raise RuntimeError(
                self.diagnostics(f"MCP wrote a non-object message: {line!r}")
            )
        return message

    # -- diagnostics -------------------------------------------------------

    def stderr_tail(self, limit: int = 20) -> str:
        return "\n".join(list(self._stderr)[-limit:])

    def diagnostics(self, reason: str) -> str:
        code = self.proc.poll()
        return (
            f"{reason}; exit={code}; stderr tail:\n{self.stderr_tail() or '<empty>'}"
        )

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        try:
            for line in self.proc.stdout:
                self._messages.put(line.rstrip("\n"))
        finally:
            self._messages.put(None)

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self._stderr.append(line.rstrip("\n"))
