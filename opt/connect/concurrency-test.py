#!/usr/bin/env python3
"""Prove Playwright and MCP can share one Camoufox daemon. Rerunnable."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(os.environ.get("CAMOUFOX_SESSION_DIR") or Path(__file__).resolve().parent / "session")
SOCK = ROOT / "session.sock"
LOG = ROOT / "session.log"
PIDFILE = ROOT / "session.pid"
HERE = Path(__file__).resolve().parent
DAEMON = HERE / "camoufox-session.py"
PY = os.environ.get("CAMOUFOX_PYTHON", sys.executable)
PORT = 2828
INIT_TIMEOUT = 180
TOOL_TIMEOUT = 90
UTILITY = "utilityScript is undefined"
PROFILE_MARK = str(ROOT / "profile")

results: list[tuple[bool, str]] = []


def record(ok: bool, name: str, detail: str = "") -> None:
    results.append((ok, name))
    line = f"{'PASS' if ok else 'FAIL'} {name}"
    if detail:
        line = f"{line}: {detail}"
    print(line, flush=True)


class MCPError(Exception):
    pass


class MCPClient:
    def __init__(self, argv: list[str]) -> None:
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        if self.proc.stdin is None or self.proc.stdout is None or self.proc.stderr is None:
            raise MCPError("MCP pipes were not created")
        self._stdin = self.proc.stdin
        self._stdout = self.proc.stdout
        self._stderr = self.proc.stderr
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, dict[str, object]] = {}
        self._next_id = 1
        self.stderr_lines: list[str] = []
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        while True:
            line = self._stdout.readline()
            if not line:
                break
            raw = line.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw.decode("utf-8", "replace"))
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue
            if "method" in msg and "id" in msg and "result" not in msg and "error" not in msg:
                self._write(
                    {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {"code": -32601, "message": "unsupported"},
                    }
                )
                continue
            msg_id = msg.get("id")
            if not isinstance(msg_id, int):
                continue
            with self._pending_lock:
                slot = self._pending.get(msg_id)
            if slot is None:
                continue
            slot["msg"] = msg
            event = slot.get("event")
            if isinstance(event, threading.Event):
                event.set()

    def _read_stderr(self) -> None:
        while True:
            line = self._stderr.readline()
            if not line:
                break
            self.stderr_lines.append(line.decode("utf-8", "replace").rstrip("\r\n"))

    def _write(self, msg: dict[str, object]) -> None:
        data = (json.dumps(msg, separators=(",", ":")) + "\n").encode()
        with self._write_lock:
            self._stdin.write(data)
            self._stdin.flush()

    def request(
        self,
        method: str,
        params: dict[str, object] | None = None,
        timeout: int = TOOL_TIMEOUT,
    ) -> dict[str, object]:
        msg_id = self._next_id
        self._next_id += 1
        event = threading.Event()
        slot: dict[str, object] = {"event": event, "msg": None}
        with self._pending_lock:
            self._pending[msg_id] = slot
        body: dict[str, object] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            body["params"] = params
        self._write(body)
        if not event.wait(timeout):
            raise TimeoutError(f"timeout {timeout}s waiting for {method}")
        with self._pending_lock:
            self._pending.pop(msg_id, None)
        msg = slot.get("msg")
        if not isinstance(msg, dict):
            raise MCPError(f"stdout closed before {method} (exit {self.proc.poll()})")
        return msg

    def notify(self, method: str) -> None:
        self._write({"jsonrpc": "2.0", "method": method})

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._stdin.close()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.proc.pid, signal.SIGKILL)


def port_open() -> bool:
    try:
        sock = socket.create_connection(("127.0.0.1", PORT), timeout=1)
    except OSError:
        return False
    sock.close()
    return True


def sock_cmd(payload: dict[str, object], timeout: float = 90) -> dict[str, object]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(SOCK))
        sock.sendall((json.dumps(payload) + "\n").encode())
        buf = b""
        while b"\n" not in buf and len(buf) < 2_000_000:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        sock.close()
    if not buf:
        raise RuntimeError("empty socket reply")
    try:
        msg = json.loads(buf.split(b"\n", 1)[0].decode())
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"socket reply was not JSON: {exc}") from exc
    if not isinstance(msg, dict):
        raise RuntimeError("socket reply was not an object")
    return msg


def read_pid() -> int | None:
    try:
        text = PIDFILE.read_text()
    except OSError:
        return None
    text = text.strip()
    if not text.isdigit():
        return None
    return int(text)


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def descendants(pid: int) -> set[int]:
    children: dict[int, list[int]] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text()
        except OSError:
            continue
        ppid = 0
        for line in status.splitlines():
            if line.startswith("PPid:"):
                parts = line.split()
                if len(parts) > 1 and parts[1].isdigit():
                    ppid = int(parts[1])
                break
        children.setdefault(ppid, []).append(int(entry.name))
    found = {pid}
    stack = [pid]
    while stack:
        current = stack.pop()
        for child in children.get(current, []):
            if child not in found:
                found.add(child)
                stack.append(child)
    return found


def cmdline(pid: int) -> str:
    path = Path("/proc") / str(pid) / "cmdline"
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    return raw.replace(b"\x00", b" ").decode("utf-8", "replace")


def stray_pids() -> list[str]:
    skip = descendants(os.getpid())
    found: list[str] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in skip:
            continue
        cmd = cmdline(pid)
        owns_profile = PROFILE_MARK in cmd or "camoufox-session.py" in cmd
        owns_marionette = "geckodriver" in cmd and "2828" in cmd
        if owns_profile or owns_marionette:
            found.append(f"{pid} {cmd[:180]}")
    return found


def stop_pid(pid: int) -> None:
    if not alive(pid):
        return
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 15
    while alive(pid) and time.monotonic() < deadline:
        time.sleep(0.1)
    if alive(pid):
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)


def stop_existing() -> None:
    pid = read_pid()
    if pid is not None:
        stop_pid(pid)
    for line in stray_pids():
        head = line.split(" ", 1)[0]
        if head.isdigit():
            stop_pid(int(head))
    deadline = time.monotonic() + 15
    while port_open() and time.monotonic() < deadline:
        time.sleep(0.1)
    with contextlib.suppress(OSError):
        if SOCK.exists() or SOCK.is_symlink():
            SOCK.unlink()


def start_daemon() -> None:
    stop_existing()
    ROOT.mkdir(parents=True, exist_ok=True)
    try:
        LOG.write_text("")
    except OSError as exc:
        raise RuntimeError(f"cannot reset log: {exc}") from exc
    with contextlib.suppress(OSError):
        PIDFILE.unlink()
    try:
        log = LOG.open("ab", buffering=0)
    except OSError as exc:
        raise RuntimeError(f"cannot open log: {exc}") from exc
    subprocess.Popen(
        [PY, "-u", str(DAEMON)],
        stdout=log,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            text = LOG.read_text(errors="replace")
        except OSError:
            text = ""
        if "READY 2828" in text and port_open() and SOCK.exists():
            return
        if "launch failed" in text or "Traceback (most recent call last)" in text:
            raise RuntimeError(text[-2000:])
        time.sleep(0.3)
    try:
        tail = LOG.read_text(errors="replace")[-2000:]
    except OSError as exc:
        tail = str(exc)
    raise RuntimeError(f"daemon did not become READY: {tail}")


def tool_summary(msg: dict[str, object]) -> dict[str, object]:
    if "error" in msg:
        return {
            "ok": False,
            "text": "",
            "images": 0,
            "image_bytes": 0,
            "error": json.dumps(msg["error"])[:800],
        }
    result = msg.get("result")
    if not isinstance(result, dict):
        result = {}
    texts: list[str] = []
    images = 0
    image_bytes = 0
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            text = item.get("text")
            data = item.get("data")
            if item.get("type") == "text" and isinstance(text, str):
                texts.append(text)
            elif item.get("type") == "image" and isinstance(data, str):
                images += 1
                try:
                    image_bytes += len(__import__("base64").b64decode(data))
                except Exception:
                    image_bytes = -1
    return {
        "ok": not result.get("isError"),
        "text": "\n".join(texts),
        "images": images,
        "image_bytes": image_bytes,
        "error": "",
    }


def call_tool(client: MCPClient, name: str, arguments: dict[str, object]) -> dict[str, object]:
    msg = client.request("tools/call", {"name": name, "arguments": arguments}, timeout=TOOL_TIMEOUT)
    return tool_summary(msg)


def find_page(pages: object, needle: str) -> dict[str, object] | None:
    if not isinstance(pages, list):
        return None
    for item in pages:
        if not isinstance(item, dict):
            continue
        url = item.get("url")
        if isinstance(url, str) and needle in url:
            return item
    return None


def teardown() -> None:
    pid = read_pid()
    if pid is not None:
        stop_pid(pid)
    for _ in range(3):
        leftovers = stray_pids()
        if not leftovers:
            break
        for line in leftovers:
            head = line.split(" ", 1)[0]
            if head.isdigit():
                stop_pid(int(head))
        time.sleep(0.3)
    with contextlib.suppress(OSError):
        if SOCK.exists() or SOCK.is_symlink():
            SOCK.unlink()
    remaining = stray_pids()
    port = port_open()
    detail = f"port={port} strays={remaining or 'none'}"
    record(not remaining and not port, "teardown", detail)


def main() -> int:
    client: MCPClient | None = None
    try:
        start_daemon()
        record(True, "daemon ready")
    except Exception as exc:
        record(False, "daemon ready", f"{type(exc).__name__}: {exc}")
        teardown()
        return 1

    try:
        opened = sock_cmd({"cmd": "open", "url": "https://example.com/"})
        page_id = opened.get("id")
        record(
            bool(opened.get("ok")) and isinstance(page_id, int),
            "socket open",
            json.dumps({key: opened.get(key) for key in ("ok", "id", "url", "error", "status")}),
        )
        listed = sock_cmd({"cmd": "list"})
        found = find_page(listed.get("pages"), "example.com")
        listed_id = found.get("id") if isinstance(found, dict) else None
        found_url = found.get("url") if isinstance(found, dict) else None
        record(
            bool(listed.get("ok")) and listed_id == page_id and isinstance(found_url, str) and "example.com" in found_url,
            "socket list",
            json.dumps({"ok": listed.get("ok"), "active": listed.get("active"), "match": found, "error": listed.get("error")}),
        )

        os.environ["CAMOUFOX_MCP_IDLE"] = "8"
        client = MCPClient([str(HERE / "mcp-camoufox-connect.sh")])
        init = client.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "concurrency-test", "version": "1"},
            },
            timeout=INIT_TIMEOUT,
        )
        if "error" in init:
            raise MCPError(f"initialize failed: {json.dumps(init['error'])[:500]}")
        client.notify("notifications/initialized")
        pages = call_tool(client, "list_pages", {})
        record(
            bool(pages["ok"]) and "example.com" in str(pages["text"]),
            "mcp list_pages",
            str(pages["text"])[:300] or str(pages["error"]),
        )
        selected = call_tool(client, "select_page", {"url": "example.com"})
        record(
            bool(selected["ok"]) and "selected" in str(selected["text"]),
            "mcp select_page",
            str(selected["text"])[:200] or str(selected["error"]),
        )
        snapshot = call_tool(client, "take_snapshot", {"maxLines": 40})
        snap_text = str(snapshot["text"])
        record(
            bool(snapshot["ok"]) and ("Learn more" in snap_text or "iana.org" in snap_text or "domain" in snap_text.lower()),
            "mcp take_snapshot",
            snap_text[:240] or str(snapshot["error"]),
        )
        shot = call_tool(client, "screenshot_page", {})
        shot_bytes = shot["image_bytes"] if isinstance(shot["image_bytes"], int) else 0
        record(bool(shot["ok"]) and shot_bytes > 1000, "mcp screenshot_page", f"bytes={shot_bytes} {shot['error']}")

        evaluated = sock_cmd({"cmd": "eval", "id": page_id, "expr": "location.href"})
        value = evaluated.get("result")
        record(
            bool(evaluated.get("ok")) and isinstance(value, str) and "example.com" in value,
            "socket eval while MCP open",
            json.dumps(
                {
                    "ok": evaluated.get("ok"),
                    "source": evaluated.get("source"),
                    "result": value,
                    "error": evaluated.get("error"),
                }
            ),
        )

        created = call_tool(client, "new_page", {"url": "https://example.org/?from=mcp", "wait": "complete"})
        record(
            bool(created["ok"]) and "example.org" in str(created["text"]),
            "mcp new_page",
            str(created["text"])[:240] or str(created["error"]),
        )
        foreign = None
        listed_foreign: dict[str, object] | None = None
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            listed_foreign = sock_cmd({"cmd": "list"})
            foreign = find_page(listed_foreign.get("pages"), "example.org")
            if foreign is not None:
                break
            time.sleep(0.25)
        urls: list[object] = []
        pages_field = listed_foreign.get("pages") if isinstance(listed_foreign, dict) else None
        if isinstance(pages_field, list):
            urls = [item.get("url") for item in pages_field if isinstance(item, dict)]
        foreign_url = foreign.get("url") if isinstance(foreign, dict) else None
        record(
            isinstance(foreign_url, str) and "example.org" in foreign_url,
            "socket list sees MCP page",
            json.dumps({"urls": urls, "match": foreign}),
        )
        foreign_id = foreign.get("id") if isinstance(foreign, dict) else None
        if not isinstance(foreign_id, int):
            record(False, "socket eval on MCP page", "no id")
        else:
            foreign_eval = sock_cmd({"cmd": "eval", "id": foreign_id, "expr": "location.href"})
            foreign_value = foreign_eval.get("result")
            foreign_error = str(foreign_eval.get("error") or "")
            worked = bool(foreign_eval.get("ok")) and isinstance(foreign_value, str) and "example.org" in foreign_value
            documented = (not foreign_eval.get("ok")) and UTILITY in foreign_error and "Traceback" not in foreign_error
            record(
                worked or documented,
                "socket eval on MCP page",
                json.dumps(
                    {
                        "ok": foreign_eval.get("ok"),
                        "source": foreign_eval.get("source"),
                        "result": foreign_value,
                        "error": foreign_error,
                    }
                ),
            )
    except Exception as exc:
        record(False, "unexpected", f"{type(exc).__name__}: {exc}")
    finally:
        if client is not None:
            with contextlib.suppress(Exception):
                client.close()
        teardown()
    failed = [name for ok, name in results if not ok]
    print(f"RESULT {'PASS' if not failed else 'FAIL'}", flush=True)
    return 0 if not failed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"FAIL harness: {type(exc).__name__}: {exc}", flush=True)
        sys.exit(1)
