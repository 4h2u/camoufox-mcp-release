"""Drive the real ``captcha_mcp.py`` stdio server from a test."""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import threading
from collections import deque
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "opt" / "connect" / "captcha_mcp.py"


class CaptchaMcpProcess:
    def __init__(
        self,
        *,
        env: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.timeout = float(timeout)
        child_env = dict(os.environ)
        child_env["PYTHONUNBUFFERED"] = "1"
        child_env["PYTHONPATH"] = str(ROOT) + (
            os.pathsep + child_env["PYTHONPATH"]
            if child_env.get("PYTHONPATH")
            else ""
        )
        if env:
            child_env.update(env)
        self.proc = subprocess.Popen(
            [sys.executable, str(SERVER)],
            cwd=str(ROOT),
            env=child_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._stderr: deque[str] = deque(maxlen=100)
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr, name="captcha-mcp-stderr", daemon=True
        )
        self._stderr_thread.start()
        self._next_id = 0

    # -- lifecycle -------------------------------------------------------
    def __enter__(self) -> "CaptchaMcpProcess":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> int:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
        self._stderr_thread.join(timeout=2.0)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None and not stream.closed:
                    stream.close()
            except OSError:
                pass
        return self.proc.returncode if self.proc.returncode is not None else -1

    # -- framing ---------------------------------------------------------
    def send_raw(self, data: bytes) -> None:
        if self.proc.stdin is None:
            raise RuntimeError("stdin is closed")
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, payload: dict[str, Any], *, framed: bool = False) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if framed:
            self.send_raw(
                b"Content-Length: "
                + str(len(data)).encode("ascii")
                + b"\r\n\r\n"
                + data
            )
        else:
            self.send_raw(data + b"\n")

    def read(self, *, timeout: float | None = None) -> dict[str, Any]:
        assert self.proc.stdout is not None
        wait = self.timeout if timeout is None else timeout
        ready, _, _ = select.select([self.proc.stdout], [], [], wait)
        if not ready:
            raise TimeoutError(self.diagnostics("timed out waiting for MCP output"))
        first = self.proc.stdout.readline()
        if not first:
            raise EOFError(self.diagnostics("MCP stdout closed"))
        if first.lower().startswith(b"content-length:"):
            headers = {}
            line = first
            while True:
                if b":" not in line:
                    raise RuntimeError(f"bad response header: {line!r}")
                name, value = line.split(b":", 1)
                headers[name.strip().lower()] = value.strip()
                line = self.proc.stdout.readline()
                if line in (b"\r\n", b"\n", b""):
                    break
            length = int(headers[b"content-length"])
            chunks = []
            remaining = length
            while remaining > 0:
                chunk = self.proc.stdout.read(remaining)
                if not chunk:
                    raise EOFError(self.diagnostics("MCP framed body truncated"))
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
        else:
            data = first
        try:
            message = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                self.diagnostics(f"non-JSON response: {data[:200]!r} ({exc})")
            ) from None
        if not isinstance(message, dict):
            raise RuntimeError(self.diagnostics("response is not an object"))
        return message

    def request(
        self,
        method: str,
        params: object = None,
        *,
        request_id: int | None = None,
        framed: bool = False,
    ) -> dict[str, Any]:
        if request_id is None:
            self._next_id += 1
            request_id = self._next_id
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params
        self.send(payload, framed=framed)
        message = self.read()
        if message.get("id") != request_id:
            raise RuntimeError(
                self.diagnostics(
                    f"unexpected response id {message.get('id')!r}, "
                    f"wanted {request_id!r}"
                )
            )
        return message

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        response = self.request(
            "tools/call", {"name": name, "arguments": arguments}
        )
        return response.get("result") or {}

    # -- diagnostics -----------------------------------------------------
    def stderr_tail(self, limit: int = 20) -> str:
        return "\n".join(list(self._stderr)[-limit:])

    def diagnostics(self, reason: str) -> str:
        return (
            f"{reason}; exit={self.proc.poll()}; "
            f"stderr tail:\n{self.stderr_tail() or '<empty>'}"
        )

    def _drain_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self._stderr.append(line.decode("utf-8", "replace").rstrip("\n"))
