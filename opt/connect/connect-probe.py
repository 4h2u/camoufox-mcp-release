#!/usr/bin/env python3
"""Probe firefox-devtools-mcp attached to the Camoufox Playwright session."""

import base64
import json
import os
import socket
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path


URL = "https://example.com"
INIT_TIMEOUT = 360
TOOL_TIMEOUT = 150
SHUTDOWN_WAIT = 25
INTEREST = re.compile(
    r"camoufox|firefox[-_ ]path|marionette|juggler|bidi|webSocketUrl|remote-debugging|\berror\b|\bbusy\b",
    re.IGNORECASE,
)
PAGE_IDX_RE = re.compile(r"\[(\d+)\]")


class MCPError(Exception):
    pass


class MCPClient:
    def __init__(self, argv):
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending = {}
        self._next_id = 1
        self.stderr_lines = []
        self.stdout_non_json = []
        self.notifications = []
        self._stdout_eof = threading.Event()
        self._stderr_eof = threading.Event()
        self._threads = [
            threading.Thread(target=self._read_stdout, name="stdout", daemon=True),
            threading.Thread(target=self._read_stderr, name="stderr", daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def _read_stdout(self):
        try:
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    break
                raw = line.strip()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    self.stdout_non_json.append(raw[:300].decode("utf-8", errors="replace"))
                    continue
                if not isinstance(msg, dict):
                    continue
                if "method" in msg and "id" in msg and "result" not in msg and "error" not in msg:
                    self._reject_server_request(msg)
                    continue
                msg_id = msg.get("id")
                if msg_id is None:
                    method = msg.get("method")
                    if method:
                        self.notifications.append(method)
                    continue
                with self._pending_lock:
                    slot = self._pending.get(msg_id)
                if slot is None:
                    continue
                slot["msg"] = msg
                slot["event"].set()
        finally:
            self._stdout_eof.set()
            with self._pending_lock:
                slots = list(self._pending.values())
            for slot in slots:
                slot["event"].set()

    def _read_stderr(self):
        try:
            while True:
                line = self.proc.stderr.readline()
                if not line:
                    break
                self.stderr_lines.append(line.decode("utf-8", errors="replace").rstrip("\r\n"))
        finally:
            self._stderr_eof.set()

    def _reject_server_request(self, msg):
        self._write(
            {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32601,
                    "message": "client does not implement %s" % msg.get("method"),
                },
            }
        )

    def _write(self, msg):
        data = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        with self._write_lock:
            if self.proc.stdin is None or self.proc.poll() is not None:
                raise MCPError("child stdin is closed")
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def request(self, method, params=None, timeout=TOOL_TIMEOUT):
        msg_id = self._next_id
        self._next_id += 1
        event = threading.Event()
        slot = {"event": event, "msg": None}
        with self._pending_lock:
            self._pending[msg_id] = slot
        body = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            body["params"] = params
        try:
            self._write(body)
        except Exception:
            with self._pending_lock:
                self._pending.pop(msg_id, None)
            raise
        if not event.wait(timeout):
            with self._pending_lock:
                self._pending.pop(msg_id, None)
            raise TimeoutError("timeout after %ss waiting for %s id=%s" % (timeout, method, msg_id))
        with self._pending_lock:
            self._pending.pop(msg_id, None)
        if slot["msg"] is None:
            code = self.proc.poll()
            raise MCPError(
                "stdout closed before response to %s id=%s (child exit %s)"
                % (method, msg_id, code)
            )
        return slot["msg"]

    def notify(self, method, params=None):
        body = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        self._write(body)

    def close(self):
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        deadline = time.monotonic() + SHUTDOWN_WAIT
        while self.proc.poll() is None and time.monotonic() < deadline:
            try:
                self.proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                continue
        if self.proc.poll() is None:
            _signal_tree(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if self.proc.poll() is None:
                    _signal_tree(self.proc.pid, signal.SIGKILL)
                    try:
                        self.proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
        for pid in _descendants(self.proc.pid):
            if not _alive(pid):
                continue
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        self._stdout_eof.wait(timeout=2)
        self._stderr_eof.wait(timeout=2)


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _descendants(pid):
    children = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return []
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/status" % name, "r", encoding="utf-8", errors="replace") as handle:
                ppid = None
                for line in handle:
                    if line.startswith("PPid:"):
                        ppid = int(line.split()[1])
                        break
            if ppid is not None:
                children.setdefault(ppid, []).append(int(name))
        except (OSError, ValueError, IndexError):
            continue
    found = []
    stack = [pid]
    seen = {pid}
    while stack:
        current = stack.pop()
        for child in children.get(current, []):
            if child in seen:
                continue
            seen.add(child)
            found.append(child)
            stack.append(child)
    return found


def _signal_tree(pid, sig):
    targets = _descendants(pid)
    targets.append(pid)
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    for target in targets:
        try:
            os.kill(target, sig)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _schema(tool):
    return tool.get("inputSchema") or {}


def _props(tool):
    props = _schema(tool).get("properties") or {}
    return props if isinstance(props, dict) else {}


def _required(tool):
    req = _schema(tool).get("required") or []
    return list(req) if isinstance(req, list) else []


def _text_of(msg):
    result = msg.get("result") if isinstance(msg, dict) else None
    if not isinstance(result, dict):
        return ""
    parts = []
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(item.get("text") or "")
    return "\n".join(parts)


def _is_tool_error(msg):
    if not isinstance(msg, dict):
        return True
    if "error" in msg:
        return True
    result = msg.get("result")
    return isinstance(result, dict) and bool(result.get("isError"))


def _error_summary(msg):
    if not isinstance(msg, dict):
        return str(msg)
    if "error" in msg:
        err = msg["error"]
        if isinstance(err, dict):
            return "%s: %s" % (err.get("code"), err.get("message"))
        return str(err)
    text = _text_of(msg)
    if text:
        return text[:500]
    return json.dumps(msg.get("result"), default=str)[:500]


def _image_bytes(msg):
    result = msg.get("result") if isinstance(msg, dict) else None
    if not isinstance(result, dict):
        return None
    sizes = []
    for item in result.get("content") or []:
        if not isinstance(item, dict) or item.get("type") != "image":
            continue
        data = item.get("data")
        if not isinstance(data, str) or not data:
            continue
        if data.startswith("data:"):
            data = data.split(",", 1)[-1]
        try:
            sizes.append(len(base64.b64decode(data, validate=False)))
        except Exception:
            continue
    if not sizes:
        return None
    return sizes[0] if len(sizes) == 1 else sum(sizes)


def _pick_open(tools):
    ranked = []
    for tool in tools:
        name = tool.get("name") or ""
        desc = (tool.get("description") or "").lower()
        blob = (name + " " + desc).lower()
        props = _props(tool)
        url_name = None
        if "url" in props:
            url_name = "url"
        else:
            for prop, spec in props.items():
                spec = spec if isinstance(spec, dict) else {}
                prop_desc = (spec.get("description") or "").lower()
                if "url" in prop.lower() or "url" in prop_desc:
                    url_name = prop
                    break
        if url_name is None:
            continue
        score = 0
        if "new" in blob and ("page" in blob or "tab" in blob):
            score += 8
        if "open" in blob and ("page" in blob or "tab" in blob):
            score += 6
        if name == "new_page":
            score += 4
        if "navigate" in blob and "new" not in blob and "open" not in blob:
            score += 1
        if score:
            ranked.append((score, tool, url_name))
    ranked.sort(key=lambda item: -item[0])
    return ranked[0] if ranked else None


def _pick_named(tools, needle, reject):
    ranked = []
    for tool in tools:
        name = tool.get("name") or ""
        desc = (tool.get("description") or "").lower()
        blob = (name + " " + desc).lower()
        if needle not in blob:
            continue
        if any(word in name.lower() for word in reject):
            continue
        req = _required(tool)
        score = 10 - len(req)
        if needle in name.lower():
            score += 3
        if "page" in name.lower() or "take_" in name.lower() or "capture" in desc:
            score += 2
        if "uid" in req:
            score -= 20
        ranked.append((score, tool))
    ranked.sort(key=lambda item: -item[0])
    return ranked[0][1] if ranked else None


def _pick_close(tools):
    for tool in tools:
        if tool.get("name") == "close_page":
            return tool
    for tool in tools:
        name = (tool.get("name") or "").lower()
        desc = (tool.get("description") or "").lower()
        if "close" in name and ("page" in name or "tab" in desc or "page" in desc):
            return tool
    return None


def _open_arguments(tool, url_name):
    props = _props(tool)
    args = {url_name: URL}
    wait = props.get("wait")
    if isinstance(wait, dict):
        enum = wait.get("enum") or []
        if "complete" in enum:
            args["wait"] = "complete"
        elif "interactive" in enum:
            args["wait"] = "interactive"
    return args


def _snapshot_arguments(tool):
    props = _props(tool)
    args = {}
    if "includeText" in props:
        args["includeText"] = True
    return args


def _screenshot_arguments(tool):
    # Defaults return an inline viewport PNG. Do not set saveTo.
    props = _props(tool)
    args = {}
    required = _required(tool)
    missing = [name for name in required if name not in args and name in props]
    return args, missing


def _close_arguments(tool, page_idx):
    props = _props(tool)
    required = _required(tool)
    index_name = None
    for name in list(required) + list(props):
        spec = props.get(name) if isinstance(props.get(name), dict) else {}
        type_name = spec.get("type")
        low = name.lower()
        if type_name == "number" and any(token in low for token in ("idx", "index", "page")):
            index_name = name
            break
    args = {}
    if index_name is not None and page_idx is not None:
        args[index_name] = page_idx
    missing = [name for name in required if name not in args]
    return args, missing


def _parse_page_idx(text):
    match = PAGE_IDX_RE.search(text or "")
    if not match:
        return None
    return int(match.group(1))


def _list_tools(client):
    tools = []
    cursor = None
    seen = set()
    while True:
        params = {}
        if cursor:
            params["cursor"] = cursor
        msg = client.request("tools/list", params, timeout=INIT_TIMEOUT)
        if "error" in msg:
            raise MCPError("tools/list failed: %s" % _error_summary(msg))
        result = msg.get("result") or {}
        batch = result.get("tools") or []
        if not isinstance(batch, list):
            raise MCPError("tools/list result.tools is not a list")
        for tool in batch:
            if isinstance(tool, dict) and tool.get("name"):
                tools.append(tool)
        cursor = result.get("nextCursor")
        if not cursor or cursor in seen:
            break
        seen.add(cursor)
    return tools


def _call_tool(client, name, arguments):
    return client.request(
        "tools/call",
        {"name": name, "arguments": arguments},
        timeout=TOOL_TIMEOUT,
    )


def _filtered_stderr(lines):
    return [line for line in lines if INTEREST.search(line)]


CONNECT_SH = Path(__file__).resolve().parent / "mcp-camoufox-connect.sh"
SOCK = os.environ.get("CF_SOCK") or str(
    Path(os.environ.get("CAMOUFOX_SESSION_DIR") or "/tmp/camoufox-probe").resolve()
    / "session.sock"
)


def read_fingerprint(timeout=45):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(SOCK)
        sock.sendall(b'{"cmd":"fingerprint"}\n')
        buf = b""
        while b"\n" not in buf and len(buf) < 1_000_000:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        sock.close()
    if not buf.strip():
        return {"ok": False, "error": "empty fingerprint reply"}
    return json.loads(buf.decode("utf-8"))


def format_fingerprint(payload):
    lines = ["fingerprint:"]
    if not isinstance(payload, dict):
        lines.append("  error: %r" % (payload,))
        return lines
    if not payload.get("ok"):
        lines.append("  error: %s" % payload.get("error"))
        if payload.get("pages") is not None:
            lines.append("  pages: %s" % json.dumps(payload.get("pages")))
        return lines
    screen = payload.get("screen") or {}
    lines.append("  page: %s" % payload.get("pageUrl"))
    lines.append("  title: %s" % payload.get("title"))
    lines.append("  pages: %s" % json.dumps(payload.get("pages")))
    lines.append("  webdriver: %s" % json.dumps(payload.get("webdriver")))
    lines.append("  userAgent: %s" % payload.get("userAgent"))
    lines.append("  timezone: %s" % payload.get("timezone"))
    lines.append("  locale: %s" % payload.get("locale"))
    lines.append("  languages: %s" % json.dumps(payload.get("languages")))
    lines.append(
        "  screen: %sx%s avail %sx%s depth %s"
        % (
            screen.get("width"),
            screen.get("height"),
            screen.get("availWidth"),
            screen.get("availHeight"),
            screen.get("colorDepth"),
        )
    )
    lines.append("  hardwareConcurrency: %s" % payload.get("hardwareConcurrency"))
    lines.append("  canvas sha256: %s" % payload.get("canvasSha256"))
    lines.append("  canvas sha256 repeat: %s" % payload.get("canvasSha256Repeat"))
    lines.append("  canvas stable: %s" % payload.get("canvasStable"))
    if payload.get("canvasError"):
        lines.append("  canvas error: %s" % payload.get("canvasError"))
    lines.append("  webgl vendor: %s" % payload.get("webglVendor"))
    lines.append("  webgl renderer: %s" % payload.get("webglRenderer"))
    if payload.get("webglError"):
        lines.append("  webgl error: %s" % payload.get("webglError"))
    if payload.get("source"):
        lines.append("  source: %s" % payload.get("source"))
    if payload.get("playwrightError"):
        lines.append("  playwright: %s" % payload.get("playwrightError"))
    return lines


def close_open_page(page_idx):
    closer = MCPClient([str(CONNECT_SH)])
    try:
        init = closer.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "connect-probe-close", "version": "0"},
            },
            timeout=INIT_TIMEOUT,
        )
        if "error" in init:
            return "ERROR close reconnect: %s" % _error_summary(init)
        closer.notify("notifications/initialized")
        tools = _list_tools(closer)
        close = next((tool for tool in tools if tool.get("name") == "close_page"), None)
        if close is None:
            return "ERROR close_page missing on reconnect"
        args, missing = _close_arguments(close, page_idx)
        if missing:
            return "ERROR close skipped; schema requires %s and page index was %s" % (
                missing,
                page_idx,
            )
        msg = _call_tool(closer, close["name"], args)
        text = _text_of(msg)
        if _is_tool_error(msg):
            return "ERROR %s %s: %s" % (close["name"], json.dumps(args), (text or "")[:300])
        return "%s %s ok: %s" % (close["name"], json.dumps(args), (text or "(no text)")[:200])
    finally:
        closer.close()


def main():
    client = MCPClient([str(CONNECT_SH)])
    report = []
    exit_code = 1
    tool_names = []
    page_text = ""
    screenshot_size = None
    fingerprint = None
    call_notes = []

    def note(label, msg):
        if _is_tool_error(msg):
            call_notes.append("%s ERROR: %s" % (label, _error_summary(msg)))
        else:
            text = _text_of(msg)
            preview = text.replace("\n", " ")[:180]
            call_notes.append("%s ok: %s" % (label, preview or "(no text)"))

    try:
        init = client.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "mcp-probe", "version": "0.1.0"},
            },
            timeout=INIT_TIMEOUT,
        )
        if "error" in init:
            raise MCPError("initialize failed: %s" % _error_summary(init))
        server = (init.get("result") or {}).get("serverInfo") or {}
        report.append(
            "server: %s %s protocol %s"
            % (
                server.get("name"),
                server.get("version"),
                (init.get("result") or {}).get("protocolVersion"),
            )
        )
        client.notify("notifications/initialized")
        tools = _list_tools(client)
        tool_names = [tool.get("name") for tool in tools]
        report.append("tools (%d): %s" % (len(tool_names), ", ".join(tool_names)))

        opened = _pick_open(tools)
        snapshot = _pick_named(tools, "snapshot", ("clear", "resolve"))
        screenshot = _pick_named(tools, "screenshot", ("uid",))
        close = _pick_close(tools)
        if opened is None or snapshot is None or screenshot is None or close is None:
            missing = []
            if opened is None:
                missing.append("page-opening")
            if snapshot is None:
                missing.append("snapshot")
            if screenshot is None:
                missing.append("screenshot")
            if close is None:
                missing.append("close")
            raise MCPError("tools/list missing: %s" % ", ".join(missing))

        _score, open_tool, url_name = opened
        open_args = _open_arguments(open_tool, url_name)
        snap_args = _snapshot_arguments(snapshot)
        shot_args, shot_missing = _screenshot_arguments(screenshot)
        report.append(
            "selected: %s %s -> %s %s -> %s %s -> %s"
            % (
                open_tool.get("name"),
                json.dumps(open_args),
                snapshot.get("name"),
                json.dumps(snap_args),
                screenshot.get("name"),
                json.dumps(shot_args),
                close.get("name"),
            )
        )
        if shot_missing:
            call_notes.append(
                "screenshot schema requires %s; not calling with a guess" % shot_missing
            )

        page_idx = None
        open_msg = _call_tool(client, open_tool["name"], open_args)
        note(open_tool["name"], open_msg)
        if not _is_tool_error(open_msg):
            page_idx = _parse_page_idx(_text_of(open_msg))

        snap_msg = _call_tool(client, snapshot["name"], snap_args)
        note(snapshot["name"], snap_msg)
        if not _is_tool_error(snap_msg):
            page_text = _text_of(snap_msg)

        if not shot_missing:
            shot_msg = _call_tool(client, screenshot["name"], shot_args)
            note(screenshot["name"], shot_msg)
            if not _is_tool_error(shot_msg):
                screenshot_size = _image_bytes(shot_msg)
                if screenshot_size is None:
                    call_notes.append("screenshot returned no image payload")
        else:
            shot_msg = None
        # Playwright cannot script the tab while geckodriver holds Marionette.
        # Drop this client first; connect-existing does not close the page.
        try:
            client.close()
        except Exception as exc:
            call_notes.append("ERROR release before fingerprint: %s" % exc)
        try:
            fingerprint = read_fingerprint()
        except Exception as exc:
            fingerprint = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
        example_ok = any(
            token in page_text
            for token in ("Example Domain", "example.com", "This domain is for use")
        )
        fp_ok = isinstance(fingerprint, dict) and bool(fingerprint.get("ok"))
        errored = any(line.startswith("ERROR") or " ERROR" in line for line in call_notes)
        if example_ok and screenshot_size and fp_ok and not errored:
            exit_code = 0
        else:
            exit_code = 1
            if not example_ok:
                call_notes.append("snapshot missing example.com text")
            if not screenshot_size:
                call_notes.append("screenshot missing")
            if not fp_ok:
                call_notes.append("fingerprint was not read")
        call_notes.append(close_open_page(page_idx))
        if any(line.startswith("ERROR") or " ERROR" in line for line in call_notes):
            exit_code = 1

        if any("ERROR" in line for line in call_notes):
            exit_code = 1
    except Exception as exc:
        report.append("failure: %s: %s" % (type(exc).__name__, exc))
        exit_code = 1
        if fingerprint is None:
            try:
                fingerprint = read_fingerprint()
            except Exception as fp_exc:
                fingerprint = {"ok": False, "error": "%s: %s" % (type(fp_exc).__name__, fp_exc)}
    finally:
        try:
            client.close()
        except Exception as exc:
            report.append("close failure: %s" % exc)
        child_exit = client.proc.poll()
        filtered = _filtered_stderr(client.stderr_lines)
        report.extend(format_fingerprint(fingerprint))
        report.append("page text (first 200): %s" % (page_text[:200] if page_text else "(none)"))
        if screenshot_size is None:
            report.append("screenshot bytes: (none)")
        else:
            report.append("screenshot bytes: %d" % screenshot_size)
        if call_notes:
            report.append("calls:")
            report.extend("  " + line for line in call_notes)
        report.append("stderr matches (%d):" % len(filtered))
        if filtered:
            report.extend("  " + line for line in filtered)
        else:
            report.append("  (none)")
        report.append("child exit: %s" % child_exit)
        if client.stdout_non_json:
            report.append("non-json stdout lines: %d" % len(client.stdout_non_json))
        sys.stdout.write("\n".join(report) + "\n")
        sys.stdout.write("--- stderr ---\n")
        if client.stderr_lines:
            sys.stdout.write("\n".join(client.stderr_lines) + "\n")
        else:
            sys.stdout.write("(empty)\n")
        sys.stdout.flush()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
