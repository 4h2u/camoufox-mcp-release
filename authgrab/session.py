"""Lokaler Client fuer den Camoufox-Session-Daemon.

Der Client kennt nur den Unix-Socket und eine optionale session_id. Er
protokolliert keine Token- oder Cookie-Werte.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

DEFAULT_SOCK = str(Path.home() / ".local/share/camoufox-mcp/opt/connect/session/session.sock")


class SessionError(RuntimeError):
    pass


class BrowserSession:
    def __init__(self, socket_path: str | Path | None = None, session_id: str = "") -> None:
        self.socket_path = Path(socket_path or os.environ.get("CF_SOCK") or DEFAULT_SOCK)
        self.session_id = (session_id or os.environ.get("CF_SESSION") or "").strip()

    def call(self, payload: dict, timeout: float = 30.0) -> dict:
        if not self.socket_path.exists():
            raise SessionError(f"Socket fehlt: {self.socket_path}")
        message = dict(payload)
        if self.session_id and message.get("cmd") not in (
            "sessions",
            "session-list",
            "session-create",
            "session-close",
        ):
            message.setdefault("session_id", self.session_id)
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(timeout)
        try:
            conn.connect(str(self.socket_path))
            conn.sendall((json.dumps(message) + "\n").encode())
            buf = b""
            while b"\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
        finally:
            conn.close()
        try:
            reply = json.loads(buf.decode().split("\n", 1)[0] or "{}")
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SessionError("Daemon antwortet unlesbar") from exc
        if not isinstance(reply, dict):
            raise SessionError("Daemon-Antwort ist kein Objekt")
        return reply

    def pages(self) -> list[dict]:
        return [item for item in self.call({"cmd": "list"}).get("pages") or [] if isinstance(item, dict)]

    def page_for(self, domains: tuple[str, ...]) -> dict | None:
        for page in self.pages():
            url = str(page.get("url") or "").lower()
            if any(domain in url for domain in domains):
                return page
        pages = self.pages()
        return pages[-1] if pages else None

    def evaluate(self, expr: str, page_id: int | None = None, timeout: float = 30.0) -> str:
        page = {"id": page_id} if page_id is not None else self.page_for(())
        if not page:
            raise SessionError("Keine Seite in der Session")
        reply = self.call(
            {"cmd": "eval", "id": int(page["id"]), "expr": expr},
            timeout=timeout,
        )
        if not reply.get("ok"):
            raise SessionError(str(reply.get("error") or "eval fehlgeschlagen"))
        value = reply.get("result")
        return value if isinstance(value, str) else ""

    def goto(self, url: str, page_id: int | None = None, timeout: float = 60.0) -> dict:
        if page_id is None:
            page = self.page_for(())
            page_id = int(page["id"]) if page else None
        if page_id is not None:
            return self.call({"cmd": "goto", "id": page_id, "url": url}, timeout=timeout)
        return self.call({"cmd": "open", "url": url}, timeout=timeout)
