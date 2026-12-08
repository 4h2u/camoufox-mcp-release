#!/usr/bin/env python3
"""stdio MCP for the Camoufox session socket.

Firefox allows one WebDriver BiDi session. The MCP client already holds it on
Marionette 2828, so this server does not attach DevTools. It sends list, open,
goto, eval, screenshot, close, wait, network, and artifacts to the daemon socket, which waits out the
handoff.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import sys
import time
from pathlib import Path

_MCP_HOME = Path(os.environ.get("CAMOUFOX_HOME") or Path.home() / ".local/share/camoufox-mcp")
SOCK_PATH = Path(
    os.environ.get("CF_SOCK")
    or _MCP_HOME / "opt/connect/session/session.sock"
)
SESSION_ID = (
    os.environ.get("CF_SESSION")
    or os.environ.get("AGENT_SLOT")
    or ""
).strip()
# Dual-era MCP: the stateless 2026-07-28 revision has no initialize handshake,
# while older clients still send initialize and a 2025-* version. Both paths
# are served from this one process; see docs/MCP-COMPAT.md.
LATEST_PROTOCOL = "2026-07-28"
LEGACY_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
SUPPORTED = frozenset((*LEGACY_PROTOCOLS, LATEST_PROTOCOL))
FALLBACK_PROTOCOL = "2025-03-26"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
import threading

_CALL_SESSION = threading.local()
_NEGOTIATED_VERSION = ""

# Page-text read cap for ``get_page_text``/``maxLength``.  Output truncation is
# the separate byte budget in output_budget.py; do not reuse this constant for
# reply sizing or a large answer would be cut without an artifact.
TEXT_CAP = 20000
VERSION = "0.2.26"

# Redaction is a hard requirement: every reply that leaves this process goes
# through it. A silent fallback would turn a packaging mistake into a leak.
try:
    from redaction import redact_obj, redact_text
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from redaction import redact_obj, redact_text

try:
    from untrusted import CONTENT_TOOLS, MAX_INLINE, wrap_tool_result
except ImportError:  # script dir is on sys.path when run normally
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from untrusted import CONTENT_TOOLS, MAX_INLINE, wrap_tool_result

try:
    from a11y_snapshot import A11Y_FORMATS, build_outline
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from a11y_snapshot import A11Y_FORMATS, build_outline

try:
    from output_budget import apply_budget
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from output_budget import apply_budget

try:
    from recipe_cache import RecipeCache, RecipeError, validate_steps
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from recipe_cache import RecipeCache, RecipeError, validate_steps

try:
    import page_state
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import page_state

IMAGE_CAP = 1_500_000

INSTRUCTIONS = (
    "Camoufox session. These tools drive that browser through its session socket. "
    "firefox-devtools is a different Firefox profile. Do not open a second "
    "WebDriver session on Marionette 2828."
)


def send(message: dict) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def reply(request_id: object, result: dict) -> None:
    send({"jsonrpc": "2.0", "id": request_id, "result": result})


def fail(request_id: object, code: int, message: str) -> None:
    send({"jsonrpc": "2.0", "id": request_id,
          "error": {"code": code, "message": redact_text(str(message))}})


def server_info() -> dict:
    return {"name": "camoufox", "version": VERSION}


def request_meta(message: dict) -> dict:
    """Return the per-request ``_meta`` object, wherever the client put it."""
    params = message.get("params")
    if isinstance(params, dict):
        meta = params.get("_meta")
        if isinstance(meta, dict):
            return meta
    meta = message.get("_meta")
    return meta if isinstance(meta, dict) else {}


def requested_protocol(message: dict) -> str:
    """Protocol version advertised by a request, or ``""``.

    The 2026-07-28 revision puts it into ``_meta``; legacy ``initialize`` uses
    ``params.protocolVersion``. Both spellings are accepted so a client cannot
    end up in the wrong era because of one missing field.
    """
    params = message.get("params")
    if isinstance(params, dict):
        raw = params.get("protocolVersion")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    meta = request_meta(message)
    for key in (META_VERSION, "protocolVersion"):
        raw = meta.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return ""


def protocol_meta(version: str) -> dict:
    return {META_SERVER_INFO: server_info(), META_VERSION: version}


def complete(result: dict, version: str) -> dict:
    """Add the 2026 fields to a result without touching legacy members."""
    result["resultType"] = "complete"
    result["_meta"] = protocol_meta(version)
    return result



def _timeout_env(name: str, default: float) -> float:
    raw = os.environ.get(name)
    try:
        value = float(raw) if raw not in (None, "") else default
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


DAEMON_STALL_S = _timeout_env("CAMOUFOX_MCP_STALL", 30.0)
MAX_REPLY_BYTES = 8 << 20
BIDI_RETRY_MAX_MS = 2000


def _stall_window(message: dict, deadline: float) -> float:
    """Seconds without a byte before a command counts as stalled.

    ``wait`` is a deliberate long poll, so it relies on the overall deadline
    instead of a mid-command stall. Context creation and evaluation may
    legitimately take tens of seconds; they get a wider window than cheap
    probes.
    """
    remaining = max(0.1, deadline - time.monotonic())
    command = message.get("cmd")
    if command in ("wait", "wait-session"):
        return remaining
    if command in ("eval", "screenshot", "session-create", "goto", "open", "act"):
        return max(DAEMON_STALL_S, min(60.0, remaining))
    return min(DAEMON_STALL_S, remaining)


def _daemon_once(message: dict, deadline: float, stall_s: float | None = None) -> dict:
    """One request/response round-trip bounded by ``deadline`` (monotonic)."""
    stall = DAEMON_STALL_S if stall_s is None else stall_s
    if not SOCK_PATH.exists():
        raise RuntimeError(f"Camoufox daemon socket is not there: {SOCK_PATH}")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("Camoufox daemon deadline exceeded before connect")
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(remaining)
    try:
        conn.connect(str(SOCK_PATH))
        conn.sendall((json.dumps(message) + "\n").encode())
        data = b""
        while b"\n" not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(
                    f"Camoufox daemon deadline exceeded after {len(data)} bytes"
                )
            # A socket that accepts but never sends is a stall, not a slow
            # answer: fail after the stall window instead of the full deadline.
            conn.settimeout(min(remaining, stall))
            try:
                chunk = conn.recv(1 << 20)
            except TimeoutError:
                raise RuntimeError(
                    f"Camoufox daemon stalled: no data for {stall:g}s"
                ) from None
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_REPLY_BYTES:
                raise RuntimeError("Camoufox daemon reply is too large")
    finally:
        conn.close()
    if not data:
        raise RuntimeError("Camoufox daemon closed without a reply")
    if b"\n" not in data:
        # NDJSON is the protocol.  A complete-looking object without the
        # terminating newline is an incomplete frame, not a valid reply; the
        # peer may have crashed between the payload and the terminator.
        raise RuntimeError(
            f"Camoufox daemon reply ended without a newline after {len(data)} bytes"
        )
    try:
        parsed = json.loads(data.split(b"\n", 1)[0])
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Camoufox daemon reply was not JSON: {exc}") from None
    if not isinstance(parsed, dict):
        raise RuntimeError("Camoufox daemon reply was not an object")
    return parsed


def daemon(message: dict, timeout: float = 90.0) -> dict:
    """Send one daemon command with a hard deadline and one stalled-retry.

    The total wait (including the single ``bidi_displaced`` retry) never
    exceeds ``timeout``. Retrying exactly once prevents an endless loop while
    still covering the documented handoff case.
    """
    token = os.environ.get("CF_SLOT_TOKEN", "").strip()
    if token and not message.get("slot_token"):
        message = {**message, "slot_token": token}
    call_session = getattr(_CALL_SESSION, "sid", "")
    if call_session and not message.get("session_id"):
        if message.get("cmd") not in ("sessions", "session-list", "session-create", "session-close"):
            message = {**message, "session_id": call_session}
    if SESSION_ID and not message.get("session_id"):
        if message.get("cmd") not in ("sessions", "session-list", "session-create", "session-close"):
            message = {**message, "session_id": SESSION_ID}
    try:
        deadline = time.monotonic() + max(0.1, float(timeout))
    except (TypeError, ValueError):
        deadline = time.monotonic() + 90.0
    for attempt in (1, 2):
        parsed = _daemon_once(message, deadline, _stall_window(message, deadline))
        if parsed.get("error") != "bidi_displaced" or attempt == 2:
            return parsed
        retry_ms = parsed.get("retry_after_ms")
        if isinstance(retry_ms, bool) or not isinstance(retry_ms, (int, float)):
            retry_ms = 500
        delay = min(BIDI_RETRY_MAX_MS, max(0, int(retry_ms))) / 1000.0
        if time.monotonic() + delay >= deadline:
            return parsed
        time.sleep(delay)
    return parsed  # pragma: no cover - the loop always returns


def as_int(value: object, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    raise ValueError(f"{name} must be an integer")


def require_url(args: dict) -> str:
    url = args.get("url")
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url is required")
    return url.strip()


def _nav_phase_args(args: dict, msg: dict) -> None:
    """Forward the optional navigation phase contract to the daemon."""
    if "timeout_ms" in args:
        raise ValueError("unknown field timeout_ms: use timeout in milliseconds")
    if args.get("until") is not None:
        until = args["until"]
        if not isinstance(until, str) or until not in (
            "auto", "settled", "none", *page_state.PHASES
        ):
            raise ValueError(
                "until must be settled, auto, none or one of "
                + ", ".join(page_state.PHASES)
            )
        msg["until"] = until
    if args.get("timeout") is not None:
        raw_timeout = args["timeout"]
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            raise ValueError("timeout must be a number of milliseconds")
        timeout = float(raw_timeout)
        if timeout < 0 or timeout > 30_000:
            raise ValueError("timeout must be between 0 and 30000 ms")
        msg["timeout"] = int(timeout) if isinstance(raw_timeout, int) else timeout


def _phase_note(reply: dict) -> str:
    """Short human note; phase fields stay in the daemon reply for scripts."""
    bits: list[str] = []
    phase = reply.get("phase")
    if isinstance(phase, str) and phase:
        label = phase if reply.get("committed") else f"{phase} provisional"
        bits.append(f"phase {label}")
    generation = reply.get("generation")
    if isinstance(generation, int) and not isinstance(generation, bool):
        bits.append(f"gen {generation}")
    first = reply.get("first_status")
    final = reply.get("status")
    if first is not None and first != final:
        bits.append(f"first status {first}")
    waited = reply.get("waited_ms")
    if isinstance(waited, int) and waited > 0:
        bits.append(f"waited {waited}ms")
    if reply.get("challenge"):
        bits.append(f"challenge {reply.get('challenge')}")
    if reply.get("soft_403"):
        bits.append("soft 403, rendered")
    if reply.get("burned"):
        bits.append("burned")
    return f" ({', '.join(bits)})" if bits else ""


def _phase_structured(reply: dict) -> dict | None:
    """Machine-readable phase snapshot for modern MCP clients."""
    if not isinstance(reply, dict) or not reply.get("ok"):
        return None
    safe = redact_obj(reply)
    if not isinstance(safe, dict):
        return None
    fields = {
        "ok": True,
        "id": safe.get("id"),
        "url": safe.get("url"),
        "title": safe.get("title"),
        "phase": safe.get("phase"),
        "committed": safe.get("committed"),
        "quiet_ms": safe.get("quiet_ms"),
        "generation": safe.get("generation"),
        "reason": safe.get("reason"),
        "first_status": safe.get("first_status"),
        "status": safe.get("status"),
        "waited_ms": safe.get("waited_ms"),
        "challenge": safe.get("challenge"),
        "cf_mitigated": safe.get("cf_mitigated"),
        "deadline_exceeded": safe.get("deadline_exceeded"),
        "soft_403": safe.get("soft_403"),
        "transitions": safe.get("transitions") or [],
    }
    return {key: value for key, value in fields.items() if value is not None}


def _nav_call_timeout(msg: dict) -> float:
    """Socket budget: navigation budget plus the optional challenge deadline."""
    extra = msg.get("timeout")
    if isinstance(extra, (int, float)) and not isinstance(extra, bool):
        seconds = float(extra) / 1000.0
    else:
        try:
            seconds = float(os.environ.get("CAMOUFOX_CHALLENGE_WAIT_MS", "8000")) / 1000.0
        except (TypeError, ValueError):
            seconds = 8.0
    seconds = min(max(0.0, seconds), 30.0)
    return max(45.0, 40.0 + seconds)


def page_id(args: dict) -> int:
    if "id" in args and args["id"] is not None:
        return as_int(args["id"], "id")
    listed = daemon({"cmd": "list"}, timeout=15)
    if not listed.get("ok"):
        raise RuntimeError(str(listed.get("error") or "list failed"))
    active = listed.get("active")
    if isinstance(active, int):
        return active
    pages = listed.get("pages") or []
    if pages and isinstance(pages[-1].get("id"), int):
        return pages[-1]["id"]
    raise RuntimeError("no open Camoufox page")


def text_result(body: str, is_error: bool = False) -> dict:
    return {
        # Do not cut here: the byte budget in output_budget either returns the
        # full answer or stores it as an artifact with an explicit preview.
        "content": [{"type": "text", "text": redact_text(body)}],
        "isError": is_error,
    }


def tool_error(reply_body: dict) -> dict:
    text = str(reply_body.get("error") or reply_body)
    phase = reply_body.get("phase")
    if isinstance(phase, str) and phase and phase not in text:
        label = phase if reply_body.get("committed") else f"{phase} provisional"
        text = f"{text} (phase {label})"
    status = reply_body.get("status")
    if isinstance(status, int) and not isinstance(status, bool):
        text = f"{text} (status {status})"
    retry = reply_body.get("retry_after_ms")
    if retry:
        text = f"{text} (retry_after_ms={retry})"
    detail = reply_body.get("detail")
    if detail and str(detail) not in text:
        text = f"{text}: {detail}"
    return text_result(text, True)


def list_pages(_args: dict) -> dict:
    listed = daemon({"cmd": "list"}, timeout=15)
    if not listed.get("ok"):
        return tool_error(listed)
    pages = listed.get("pages") or []
    active = listed.get("active")
    lines = [f"{len(pages)} pages (active: {active})"]
    for page in pages:
        mark = ">" if page.get("id") == active else " "
        title = page.get("title") or "Untitled"
        phase = page.get("phase")
        suffix = f" [phase {phase}]" if phase else ""
        lines.append(f"{mark}[{page.get('id')}] {title} ({page.get('url')}){suffix}")
    return text_result("\n".join(lines))


def session_arg(args: dict) -> str:
    """`session_id` oder Alias `session` aus den Tool-Argumenten.

    Leer, wenn keins gesetzt ist. Ein explizit gesetzter, aber leerer oder
    nicht-string Wert ist ein Fehler (wie in `new_page`).
    """
    for key in ("session_id", "session"):
        if key not in args or args[key] is None:
            continue
        value = args[key]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{key} must be a non-empty string")
        return value.strip()
    return ""


def session_create(args: dict) -> dict:
    msg: dict = {"cmd": "session-create"}
    # `proxy` goes through unchanged: the daemon validates scheme and shape
    # (http/https/socks5, credentials, TLS relaxation). No second validation
    # here, otherwise the two layers could drift apart.
    for key in ("id", "name", "storage_state", "proxy"):
        if key in args and args[key] not in (None, ""):
            msg[key] = args[key]
    return _json_result(daemon(msg, timeout=60))


def session_list(_args: dict) -> dict:
    reply = daemon({"cmd": "sessions"}, timeout=30)
    result = _json_result(reply)
    # Modern clients can consume the same data without parsing the text block.
    # Only fields that are stable across daemon versions are projected, and
    # every value still goes through redaction.
    safe = redact_obj(reply) if isinstance(reply, dict) else {}
    sessions = []
    raw_sessions = safe.get("sessions") if isinstance(safe, dict) else None
    for item in raw_sessions or []:
        if not isinstance(item, dict):
            continue
        active = item.get("active")
        created = item.get("created_at")
        sessions.append({
            "id": str(item.get("id") or ""),
            "name": str(item.get("name") or ""),
            "pages": (
                item.get("pages")
                if isinstance(item.get("pages"), int)
                and not isinstance(item.get("pages"), bool)
                else 0
            ),
            "active": active if isinstance(active, int) and not isinstance(active, bool) else None,
            "current": bool(item.get("current")),
            "created_at": float(created) if isinstance(created, (int, float)) and not isinstance(created, bool) else None,
        })
    result["structuredContent"] = {
        "ok": bool(isinstance(safe, dict) and safe.get("ok")),
        "current": str((safe or {}).get("current") or "") if isinstance(safe, dict) else "",
        "sessions": sessions,
    }
    return result


def session_close(args: dict) -> dict:
    cid = args.get("session_id") or args.get("id")
    if not isinstance(cid, str) or not cid.strip():
        raise ValueError("session_id is required")
    return _json_result(daemon({"cmd": "session-close", "session_id": cid.strip()}, timeout=60))


def new_page(args: dict) -> dict:
    msg: dict = {"cmd": "open", "url": require_url(args)}
    if "session_id" in args:
        sid = args["session_id"]
        if not isinstance(sid, str) or not sid.strip():
            raise ValueError("session_id must be a non-empty string")
        msg["session_id"] = sid.strip()
    if "wait" in args:
        wait = args["wait"]
        if wait not in ("commit", "domcontentloaded", "load"):
            raise ValueError("wait must be one of commit, domcontentloaded, load")
        msg["wait"] = wait
    _nav_phase_args(args, msg)
    opened = daemon(msg, timeout=_nav_call_timeout(msg))
    if not opened.get("ok"):
        return tool_error(opened)
    result = text_result(
        f"[{opened.get('id')}] {opened.get('title') or ''} ({opened.get('url')}) "
        f"status {opened.get('status')}{_phase_note(opened)}"
    )
    structured = _phase_structured(opened)
    if structured is not None:
        result["structuredContent"] = structured
    return result


def navigate_page(args: dict) -> dict:
    pid = page_id(args)
    msg: dict = {"cmd": "goto", "id": pid, "url": require_url(args)}
    if "wait" in args:
        wait = args["wait"]
        if wait not in ("commit", "domcontentloaded", "load"):
            raise ValueError("wait must be one of commit, domcontentloaded, load")
        msg["wait"] = wait
    _nav_phase_args(args, msg)
    navigated = daemon(msg, timeout=_nav_call_timeout(msg))
    if not navigated.get("ok"):
        return tool_error(navigated)
    result = text_result(
        f"[{navigated.get('id')}] {navigated.get('url')} "
        f"status {navigated.get('status')}{_phase_note(navigated)}"
    )
    structured = _phase_structured(navigated)
    if structured is not None:
        result["structuredContent"] = structured
    return result


def close_page(args: dict) -> dict:
    pid = page_id(args)
    closed = daemon({"cmd": "close", "id": pid}, timeout=20)
    if not closed.get("ok"):
        return tool_error(closed)
    return text_result(f"closed [{closed.get('id')}]")


def get_page_text(args: dict) -> dict:
    pid = page_id(args)
    limit = 8000
    if "maxLength" in args and args["maxLength"] is not None:
        limit = min(as_int(args["maxLength"], "maxLength"), TEXT_CAP)
        if limit < 1:
            raise ValueError("maxLength must be positive")
    expr = (
        "() => {"
        "const root = document.querySelector('main') || document.body;"
        f"const text = ((root && root.innerText) || '').slice(0, {limit});"
        "return {title: document.title, url: location.href, text};"
        "}"
    )
    evaluated = daemon({"cmd": "eval", "id": pid, "expr": expr})
    if not evaluated.get("ok"):
        return tool_error(evaluated)
    result = evaluated.get("result")
    if not isinstance(result, dict):
        return text_result(json.dumps(redact_obj(result), ensure_ascii=False))
    title = result.get("title") or ""
    url = result.get("url") or ""
    body = result.get("text") or ""
    return text_result(f"[{pid}] {title}\n{url}\n\n{body}")


def screenshot_page(args: dict) -> dict:
    pid = page_id(args)
    relative = f"shots/mcp-{pid}-{time.time_ns()}.png"
    shot = daemon({"cmd": "screenshot", "id": pid, "path": relative})
    if not shot.get("ok"):
        return tool_error(shot)
    path = Path(str(shot.get("path") or ""))
    content: list[dict] = [
        {
            "type": "text",
            "text": (
                f"[{pid}] {path} ({shot.get('bytes')} bytes, {shot.get('source')})"
            ),
        }
    ]
    if path.is_file() and path.stat().st_size <= IMAGE_CAP:
        content.append(
            {
                "type": "image",
                "data": base64.b64encode(path.read_bytes()).decode("ascii"),
                "mimeType": "image/png",
            }
        )
    return {"content": content, "isError": False}


def eval_page(args: dict) -> dict:
    expr = args.get("expr")
    if not isinstance(expr, str) or not expr.strip():
        raise ValueError("expr is required")
    pid = page_id(args)
    eval_msg: dict = {"cmd": "eval", "id": pid, "expr": expr}
    _observe_window_args(args, eval_msg)
    evaluated = daemon(eval_msg)
    if not evaluated.get("ok"):
        return tool_error(evaluated)
    rendered = json.dumps(redact_obj(evaluated.get("result")), ensure_ascii=False)
    return text_result(
        f"[{pid}] source {evaluated.get('source')}{_phase_suffix(evaluated)}\n{rendered}"
    )



def _observe_window_args(args: dict, msg: dict) -> None:
    """Forward the optional short post-action observation window."""
    if args.get("observe_ms") is None:
        return
    window = args["observe_ms"]
    if isinstance(window, bool) or not isinstance(window, (int, float)):
        raise ValueError("observe_ms must be a number")
    msg["observe_ms"] = window


def _phase_suffix(reply: dict) -> str:
    phase = reply.get("phase")
    if not isinstance(phase, str) or not phase:
        return ""
    # A missing field is not proof of commitment: only an explicit `true` is
    # an answer.  This also keeps older daemons honest.
    if reply.get("committed") is not True:
        return f", phase {phase} (provisional)"
    return f", phase {phase}"


def click_element(args: dict) -> dict:
    """Trusted mouse click on a selector, a snapshot ref or viewport x/y.

    The daemon scrolls a selector/ref into view, verifies the element under
    the click point and only then dispatches the trusted mouse event.  A
    coordinate outside the viewport or a non-actionable target is an error;
    ``force``/``require_target=false`` permit a deliberate neutral-surface
    click and mark the reply unverified.
    """
    pid = page_id(args)
    click_msg: dict = {"cmd": "click", "id": pid}
    if args.get("ref"):
        click_msg["ref"] = args["ref"]
    else:
        selector = args.get("selector")
        has_x = args.get("x") is not None
        has_y = args.get("y") is not None
        if isinstance(selector, str) and selector.strip():
            click_msg["selector"] = selector
        elif has_x and has_y:
            click_msg["x"] = as_int(args["x"], "x")
            click_msg["y"] = as_int(args["y"], "y")
        else:
            raise ValueError("selector, ref or both x and y are required")
    for key in ("steps", "delay", "hover_ms"):
        if args.get(key) is not None:
            click_msg[key] = as_int(args[key], key)
    if args.get("force") is not None:
        if not isinstance(args["force"], bool):
            raise ValueError("force must be a boolean")
        click_msg["force"] = args["force"]
    if args.get("require_target") is not None:
        if not isinstance(args["require_target"], bool):
            raise ValueError("require_target must be a boolean")
        click_msg["require_target"] = args["require_target"]
    _observe_window_args(args, click_msg)
    clicked = daemon(click_msg, timeout=45)
    if not clicked.get("ok"):
        return tool_error(clicked)
    target = clicked.get("target") if isinstance(clicked.get("target"), dict) else {}
    label = (
        str(target.get("text") or "").strip()
        or str(target.get("id") or "").strip()
        or str(target.get("tag") or "").strip()
        or (args.get("ref") or args.get("selector") or "coordinates")
    )
    if clicked.get("verified") is True:
        status = "verified"
    else:
        status = f"unverified: {clicked.get('unverified_reason') or 'target not checked'}"
    return text_result(
        f"clicked {label!r} at {int(clicked.get('x', 0))},{int(clicked.get('y', 0))} "
        f"({status})"
        f"{_phase_suffix(clicked)}"
    )


def act(args: dict) -> dict:
    """Arm the navigation wait, then trusted click or key, in one daemon command."""
    action = args.get("action")
    if action not in ("click", "key"):
        raise ValueError("action must be click or key")
    pid = page_id(args)
    timeout_ms = 15000 if args.get("timeout") is None else as_int(args["timeout"], "timeout")
    msg: dict = {"cmd": "act", "id": pid, "action": action, "timeout": timeout_ms}
    for key in ("selector", "key", "for", "pattern", "state", "expr"):
        if args.get(key) is not None:
            msg[key] = args[key]
    if args.get("idle_ms") is not None:
        idle = args["idle_ms"]
        if isinstance(idle, bool) or not isinstance(idle, (int, float)):
            raise ValueError("idle_ms must be a number")
        msg["idle_ms"] = idle
    if "ignore_url" in args and args["ignore_url"] is not None:
        ignore = args["ignore_url"]
        if isinstance(ignore, str) or (
            isinstance(ignore, list) and all(isinstance(item, str) for item in ignore)
        ):
            msg["ignore_url"] = ignore
        else:
            raise ValueError("ignore_url must be a string or list of strings")
    result = daemon(msg, timeout=max(30.0, timeout_ms / 1000.0 + 20.0))
    if not result.get("ok"):
        return tool_error(result)
    return text_result(
        f"[{result.get('id')}] {result.get('url')} navigated={result.get('navigated')} "
        f"in {result.get('elapsed_ms')}ms{_phase_suffix(result)}"
    )


def type_text(args: dict) -> dict:
    text = args.get("text")
    if not isinstance(text, str):
        raise ValueError("text is required")
    pid = page_id(args)
    typed_msg: dict = {"cmd": "type", "id": pid, "text": text, "delay": args.get("delay")}
    _observe_window_args(args, typed_msg)
    typed = daemon(typed_msg)
    if not typed.get("ok"):
        return tool_error(typed)
    return text_result(f"typed {typed.get('chars')} chars{_phase_suffix(typed)}")


def press_key(args: dict) -> dict:
    key = args.get("key")
    if not isinstance(key, str) or not key:
        raise ValueError("key is required")
    pid = page_id(args)
    pressed = daemon({"cmd": "key", "id": pid, "key": key})
    if not pressed.get("ok"):
        return tool_error(pressed)
    return text_result(f"pressed {key}{_phase_suffix(pressed)}")



def import_cookies(args: dict) -> dict:
    """Import cookies from a Firefox cookies.sqlite, filtered by host substring."""
    path = args.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path is required")
    reply = daemon({"cmd": "cookies-import", "path": path, "host_contains": args.get("host_contains") or ""})
    if not reply.get("ok"):
        return tool_error(reply)
    return text_result(f"imported {reply.get('count')} cookies for {', '.join(reply.get('hosts') or []) or '-'}")


def wait_for(args: dict) -> dict:
    kind = args.get("for")
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError("for is required")
    if "timeout_ms" in args:
        raise ValueError("unknown field timeout_ms: use timeout in milliseconds")
    if kind == "challenge" and (
        args.get("phase") is not None or args.get("phases") is not None
    ):
        raise ValueError(
            "for=challenge does not accept phase/phases; use until=detected, "
            "surface_ready, input_ready or none, or for=phase"
        )
    pid = page_id(args)
    timeout_ms = 15000 if args.get("timeout") is None else as_int(args["timeout"], "timeout")
    msg: dict = {"cmd": "wait", "id": pid, "for": kind, "timeout": timeout_ms}
    for key in ("selector", "state", "pattern", "expr", "phase", "phases",
                "until"):
        if args.get(key) is not None:
            msg[key] = args[key]
    if args.get("idle_ms") is not None:
        idle = args["idle_ms"]
        if isinstance(idle, bool) or not isinstance(idle, (int, float)):
            raise ValueError("idle_ms must be a number")
        msg["idle_ms"] = idle
    if "ignore_url" in args and args["ignore_url"] is not None:
        ignore = args["ignore_url"]
        if isinstance(ignore, str) or (
            isinstance(ignore, list) and all(isinstance(item, str) for item in ignore)
        ):
            msg["ignore_url"] = ignore
        else:
            raise ValueError("ignore_url must be a string or list of strings")
    result = daemon(msg, timeout=max(30.0, timeout_ms / 1000.0 + 20.0))
    if not result.get("ok"):
        return tool_error(result)
    phase = result.get("phase")
    suffix = f", phase {phase}" if isinstance(phase, str) and phase else ""
    stage = result.get("stage")
    if isinstance(stage, str) and stage:
        suffix += f", stage {stage}"
        blocker = result.get("blocker")
        if isinstance(blocker, str) and blocker:
            suffix += f" ({blocker})"
    if isinstance(phase, str) and phase and result.get("committed") is not True:
        suffix += " (provisional)"
    detected = result.get("detected")
    if isinstance(detected, list) and detected:
        labels = ", ".join(str(item) for item in detected[:5])
        suffix += f", detected {labels}"
    if result.get("human_required"):
        suffix += ", human_required"
    return text_result(
        f"[{pid}] waited for {kind} in {result.get('elapsed_ms')}ms{suffix}"
    )


def capture_network(args: dict) -> dict:
    filt: dict = {}
    if args.get("filter_url") is not None:
        url = args["filter_url"]
        if not isinstance(url, str):
            raise ValueError("filter_url must be a string")
        filt["url"] = url
    if args.get("status") is not None:
        filt["status"] = as_int(args["status"], "status")
    if args.get("method") is not None:
        method = args["method"]
        if not isinstance(method, str):
            raise ValueError("method must be a string")
        filt["method"] = method
    raw_bodies = args.get("bodies")
    if raw_bodies is not None and not isinstance(raw_bodies, bool):
        raise ValueError("bodies must be a boolean")
    # Omit the flag when the caller did not set it: the daemon may have its
    # operator opt-in (CAMOUFOX_CAPTURE_BODIES=1).  An explicit false still
    # wins there, so it must be forwarded, not dropped.
    msg: dict = {"cmd": "network"}
    if raw_bodies is not None:
        msg["bodies"] = raw_bodies
    bodies = raw_bodies is True or (
        raw_bodies is None
        and (os.environ.get("CAMOUFOX_CAPTURE_BODIES") or "").strip() == "1"
    )
    if filt:
        msg["filter"] = filt
    if args.get("limit") is not None:
        msg["limit"] = as_int(args["limit"], "limit")
    if args.get("id") is not None:
        msg["id"] = as_int(args["id"], "id")
    # Capture is per context (server side: missing id means `default`). Send the
    # context explicitly instead of relying on the generic daemon binding.
    sid = session_arg(args)
    if sid:
        msg["session_id"] = sid
    result = daemon(msg, timeout=90.0 if bodies else 20.0)
    if not result.get("ok"):
        return tool_error(result)
    return text_result(json.dumps(redact_obj(result), ensure_ascii=False))


def save_artifacts(args: dict) -> dict:
    pid = page_id(args)
    msg: dict = {"cmd": "artifacts", "id": pid}
    label = args.get("label")
    if label is not None:
        if not isinstance(label, str):
            raise ValueError("label must be a string")
        msg["label"] = label
    result = daemon(msg, timeout=60.0)
    if not result.get("ok"):
        return tool_error(result)
    names = result.get("files") or []
    extra = ""
    if result.get("errors"):
        extra = "\nmissing: " + "; ".join(str(item) for item in result["errors"])
    return text_result(f"[{pid}] {result.get('dir')}\n" + ", ".join(names) + extra)



def _json_result(reply: dict) -> dict:
    return text_result(json.dumps(redact_obj(reply), ensure_ascii=False), is_error=not reply.get("ok"))


def console_messages(args: dict) -> dict:
    msg = {"cmd": "console"}
    for key in ("id", "level", "limit", "redact"):
        if key in args:
            msg[key] = args[key]
    return _json_result(daemon(msg))


def console_clear(args: dict) -> dict:
    msg = {"cmd": "console-clear"}
    if "id" in args:
        msg["id"] = args["id"]
    return _json_result(daemon(msg))


def downloads_list(args: dict) -> dict:
    msg = {"cmd": "downloads"}
    if "limit" in args:
        msg["limit"] = args["limit"]
    return _json_result(daemon(msg))


def storage_list(args: dict) -> dict:
    return _json_result(daemon({"cmd": "storage-list", **args}))


def storage_set(args: dict) -> dict:
    return _json_result(daemon({"cmd": "storage-set", **args}))


def storage_delete(args: dict) -> dict:
    return _json_result(daemon({"cmd": "storage-delete", **args}))


def storage_clear(args: dict) -> dict:
    return _json_result(daemon({"cmd": "storage-clear", **args}))


def net_policy_get(_args: dict) -> dict:
    return _json_result(daemon({"cmd": "net-policy-get"}))


def net_policy_set(args: dict) -> dict:
    return _json_result(daemon({"cmd": "net-policy", **args}))


def dialog_accept(args: dict) -> dict:
    msg = {"cmd": "dialog-accept"}
    if "prompt_text" in args:
        msg["prompt_text"] = args["prompt_text"]
    return _json_result(daemon(msg))


def dialog_dismiss(_args: dict) -> dict:
    return _json_result(daemon({"cmd": "dialog-dismiss"}))



def snapshot_page(args: dict) -> dict:
    fmt = args.get("format", "dom")
    if fmt not in A11Y_FORMATS:
        raise ValueError("format must be one of dom, a11y")
    msg = {"cmd": "snapshot"}
    for key in ("id", "max_nodes", "max_depth"):
        if key in args:
            msg[key] = args[key]
    reply = daemon(msg)
    if fmt == "a11y":
        if not reply.get("ok"):
            return tool_error(reply)
        return text_result(build_outline(reply))
    # "dom" is the historical answer and stays byte-for-byte the same.
    return _json_result(reply)


def registry_list(_args: dict) -> dict:
    return _json_result(daemon({"cmd": "registry"}))


def registry_prune(_args: dict) -> dict:
    return _json_result(daemon({"cmd": "registry-prune"}))



def solve_turnstile(args: dict) -> dict:
    msg = {"cmd": "solve-turnstile"}
    for key in ("id", "timeout_s"):
        if key in args:
            msg[key] = args[key]
    return _json_result(daemon(msg, timeout=90))


def frame_click(args: dict) -> dict:
    return _json_result(daemon({"cmd": "frame-click", **args}, timeout=45))


def frames_dom(args: dict) -> dict:
    return _json_result(daemon({"cmd": "frames-dom", **args}, timeout=45))


def challenge_frames(args: dict) -> dict:
    """Discover challenge vendor frames on the committed readiness model."""
    msg: dict = {"cmd": "challenge-frames", "id": page_id(args)}
    frame_url = args.get("frame_url")
    if isinstance(frame_url, str) and frame_url:
        msg["frame_url"] = frame_url
    if args.get("include_hidden") is True:
        msg["include_hidden"] = True
    if args.get("timeout") is not None:
        msg["timeout"] = as_int(args["timeout"], "timeout")
    return _json_result(daemon(msg, timeout=30))


def challenge_surface(args: dict) -> dict:
    """Serialize one challenge frame after committed L4 readiness."""
    msg: dict = {"cmd": "challenge-surface", "id": page_id(args)}
    for key in ("frame_id",):
        if args.get(key) is not None:
            msg[key] = args[key]
    if args.get("frame_index") is not None:
        msg["frame_index"] = as_int(args["frame_index"], "frame_index")
    if args.get("max_nodes") is not None:
        msg["max_nodes"] = as_int(args["max_nodes"], "max_nodes")
    if args.get("timeout") is not None:
        msg["timeout"] = as_int(args["timeout"], "timeout")
    return _json_result(daemon(msg, timeout=60))


def challenge_input(args: dict) -> dict:
    """Forward one mouse/keyboard event to the real challenge frame."""
    msg: dict = {"cmd": "challenge-input", "id": page_id(args)}
    for key in ("frame_id", "node_id", "kind", "rel_x", "rel_y",
                "key", "text", "surface_id", "lease_token", "challenge_id"):
        if key in args:
            msg[key] = args[key]
    if args.get("frame_index") is not None:
        msg["frame_index"] = as_int(args["frame_index"], "frame_index")
    return _json_result(daemon(msg, timeout=45))


def challenge_target(args: dict) -> dict:
    """Report the real target, hit and disabled state (read-only)."""
    msg: dict = {"cmd": "challenge-target", "id": page_id(args)}
    for key in ("frame_id", "node_id", "rel_x", "rel_y", "surface_id"):
        if key in args:
            msg[key] = args[key]
    if args.get("frame_index") is not None:
        msg["frame_index"] = as_int(args["frame_index"], "frame_index")
    return _json_result(daemon(msg, timeout=45))


def wait_session(args: dict) -> dict:
    """Wait for a popup challenge, for ready or for a settled opener."""
    msg: dict = {"cmd": "wait-session", "for": args.get("for") or "challenge"}
    if args.get("opener_id") is not None:
        msg["opener_id"] = as_int(args["opener_id"], "opener_id")
    timeout_ms = 8000
    if args.get("timeout") is not None:
        timeout_ms = as_int(args["timeout"], "timeout")
        if timeout_ms < 0 or timeout_ms > 30000:
            raise ValueError("timeout must be 0..30000 milliseconds")
        msg["timeout"] = timeout_ms
    result = daemon(msg, timeout=max(30.0, timeout_ms / 1000.0 + 20.0))
    return _json_result(result)


def list_challenges(args: dict) -> dict:
    """List context-wide challenge tickets without any lease token."""
    msg: dict = {"cmd": "list-challenges"}
    if args.get("opener_id") is not None:
        msg["opener_id"] = as_int(args["opener_id"], "opener_id")
    if args.get("include_resolved") is True:
        msg["include_resolved"] = True
    return _json_result(daemon(msg, timeout=30))


def attach_challenge(args: dict) -> dict:
    """Lease one open challenge and bind it to the phase-1 mirror surface."""
    msg: dict = {"cmd": "attach-challenge"}
    for key in ("challenge_id", "lease_token", "mirror_url", "mirror_token"):
        if args.get(key) is not None:
            msg[key] = args[key]
    if args.get("page_id") is not None:
        msg["page_id"] = as_int(args["page_id"], "page_id")
    if args.get("viewport") is not None:
        viewport = args["viewport"]
        if not isinstance(viewport, dict):
            raise ValueError("viewport must be an object with w/h")
        msg["viewport"] = viewport
    if args.get("timeout") is not None:
        msg["timeout"] = as_int(args["timeout"], "timeout")
    return _json_result(daemon(msg, timeout=60))


def challenge_solved(args: dict) -> dict:
    """Resolve a lease after token, popup and opener re-observation checks."""
    challenge_id = args.get("challenge_id")
    if not isinstance(challenge_id, str) or not challenge_id.strip():
        raise ValueError("challenge_id is required")
    msg: dict = {"cmd": "challenge-solved", "challenge_id": challenge_id}
    if args.get("lease_token") is not None:
        msg["lease_token"] = args["lease_token"]
    if args.get("allow_login_wall") is True:
        msg["allow_login_wall"] = True
    return _json_result(daemon(msg, timeout=45))


def cancel_challenge(args: dict, *, dismiss: bool = False) -> dict:
    """Cancel/dismiss a ticket without closing the popup or burning a host."""
    challenge_id = args.get("challenge_id")
    if not isinstance(challenge_id, str) or not challenge_id.strip():
        raise ValueError("challenge_id is required")
    msg: dict = {"cmd": "cancel-challenge", "challenge_id": challenge_id}
    if dismiss:
        msg["dismiss"] = True
    if args.get("reason") is not None:
        msg["reason"] = str(args["reason"])
    if args.get("lease_token") is not None:
        msg["lease_token"] = args["lease_token"]
    return _json_result(daemon(msg, timeout=30))


def dismiss_challenge(args: dict) -> dict:
    return cancel_challenge(args, dismiss=True)


def trace_start(args: dict) -> dict:
    return _json_result(daemon({"cmd": "trace-start", **args}, timeout=60))


def trace_stop(args: dict) -> dict:
    return _json_result(daemon({"cmd": "trace-stop", **args}, timeout=120))


def save_pdf(args: dict) -> dict:
    return _json_result(daemon({"cmd": "pdf", **args}, timeout=120))


def _recipe_cache() -> RecipeCache:
    return RecipeCache()


def _recipe_metadata(recipe: dict) -> dict:
    """Metadata safe to return from save/list (never steps or values)."""
    return {
        "name": recipe.get("name"),
        "start_url": recipe.get("start_url"),
        "url_pattern": recipe.get("url_pattern"),
        "created_at": recipe.get("created_at"),
        "updated_at": recipe.get("updated_at"),
        "expires_at": recipe.get("expires_at"),
        "verified": bool(recipe.get("verified")),
        "hits": recipe.get("hits"),
        "step_count": recipe.get("step_count"),
        "schema_version": recipe.get("schema_version"),
    }


def recipe_save(args: dict) -> dict:
    """Persist explicit steps; never auto-record a session or a secret."""
    name = args.get("name")
    start_url = args.get("start_url")
    steps = args.get("steps")
    store_value = args.get("store_value", False)
    if not isinstance(store_value, bool):
        return text_result("store_value must be a boolean", True)
    try:
        recipe = _recipe_cache().save(
            name,
            start_url,
            steps,
            url_pattern=args.get("url_pattern"),
            expires_at=args.get("expires_at"),
            store_value=store_value,
        )
    except RecipeError as exc:
        return text_result(str(exc), True)
    return _json_result({"ok": True, "recipe": _recipe_metadata(recipe)})


def recipe_list(args: dict) -> dict:
    include_expired = args.get("include_expired", False)
    if not isinstance(include_expired, bool):
        return text_result("include_expired must be a boolean", True)
    try:
        recipes = _recipe_cache().list(include_expired=include_expired)
    except RecipeError as exc:
        return text_result(str(exc), True)
    return _json_result({
        "ok": True,
        "recipes": [_recipe_metadata(recipe) for recipe in recipes],
    })


def recipe_delete(args: dict) -> dict:
    try:
        deleted = _recipe_cache().delete(args.get("name"))
    except RecipeError as exc:
        return text_result(str(exc), True)
    return _json_result({"ok": True, "deleted": deleted, "name": args.get("name")})


def _recipe_reply_error(reply: dict) -> str:
    text = str(reply.get("error") or "step failed")
    detail = reply.get("detail")
    if detail and str(detail) not in text:
        text = f"{text}: {detail}"
    return redact_text(text)[:500]


def _recipe_status(
    *,
    name: str,
    ok: bool,
    steps_done: int,
    steps_total: int,
    verified: bool,
    error: str | None,
    close_error: str | None = None,
) -> dict:
    return {
        "ok": ok,
        "partial": (not ok) and steps_done > 0,
        "verified": verified,
        "steps_done": steps_done,
        "steps_total": steps_total,
        "error": error,
        "close_error": close_error,
        "name": name,
    }


def recipe_run(args: dict) -> dict:
    """Replay a stored recipe through the daemon, without any LLM/JS step."""
    name = args.get("name")
    if not isinstance(name, str) or not name.strip():
        return text_result("name is required", True)
    try:
        cache = _recipe_cache()
        recipe = cache.get(name, include_expired=True)
    except RecipeError as exc:
        return _json_result(_recipe_status(
            name=name, ok=False, steps_done=0, steps_total=0,
            verified=False, error=redact_text(str(exc)),
        ))
    if recipe is None:
        return _json_result(_recipe_status(
            name=name, ok=False, steps_done=0, steps_total=0,
            verified=False, error="recipe not found",
        ))
    expires = recipe.get("expires_at")
    if expires is not None and float(expires) <= time.time():
        # ``get(include_expired=True)`` above already removed the row (and
        # reported a purge failure instead of hiding it). The snapshot is
        # only used to report why the replay was refused.
        return _json_result(_recipe_status(
            name=name, ok=False, steps_done=0,
            steps_total=int(recipe.get("step_count") or 0),
            verified=False, error="recipe is expired",
        ))

    raw = recipe.get("steps")
    if not isinstance(raw, list):
        return _json_result(_recipe_status(
            name=name, ok=False, steps_done=0, steps_total=0,
            verified=False, error="recipe steps are missing or invalid",
        ))
    raw_steps = raw
    try:
        # Re-validate on every replay: the database is operator-writable and
        # may predate a validation change. The value gate is re-evaluated too:
        # ``store_value=True`` only permits stored values, it does not replace
        # CAMOUFOX_RECIPE_ALLOW_VALUES. Removing the switch therefore refuses
        # the replay (fail-closed) instead of silently typing the value or
        # dropping the step.
        steps = validate_steps(raw_steps, store_value=True)
    except RecipeError as exc:
        return _json_result(_recipe_status(
            name=name, ok=False, steps_done=0, steps_total=len(raw_steps),
            verified=False, error=f"recipe steps are invalid: {exc}",
        ))
    total = len(steps)
    try:
        sid = session_arg(args)
    except ValueError as exc:
        return _json_result(_recipe_status(
            name=name, ok=False, steps_done=0, steps_total=total,
            verified=False, error=redact_text(str(exc)),
        ))

    def send(message: dict, timeout: float) -> dict:
        # Bind the context explicitly. In a normal MCP call `_CALL_SESSION`
        # already does this, but a direct call (and the final close) must land
        # in the same context too.
        if sid:
            message = {**message, "session_id": sid}
        return daemon(message, timeout=timeout)

    steps_done = 0
    verify_seen = False
    verify_passed = True
    error: str | None = None
    pid: int | None = None
    close_error: str | None = None

    try:
        try:
            opened = send({"cmd": "open", "url": recipe["start_url"]}, 60.0)
            if not opened.get("ok"):
                error = _recipe_reply_error(opened)
            else:
                opened_id = opened.get("id")
                if isinstance(opened_id, int) and not isinstance(opened_id, bool):
                    pid = opened_id
                else:
                    error = "daemon returned no page id for the start URL"
        except Exception as exc:
            error = redact_text(str(exc))[:500]

        if error is None and pid is not None:
            for index, step in enumerate(steps, start=1):
                action = step.get("action")
                timeout_ms = step.get("timeout")
                if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool):
                    timeout_ms = 15000
                call_timeout = max(45.0, timeout_ms / 1000.0 + 20.0)
                try:
                    # Refs are rejected at save/replay validation. Keep this
                    # guard for a database edited outside this module.
                    if step.get("ref"):
                        error = (
                            f"step {index} uses a snapshot ref; "
                            "refs cannot be replayed, use a selector"
                        )
                        break
                    if action == "goto":
                        reply = send(
                            {"cmd": "goto", "id": pid, "url": step["url"],
                             **({"wait": step["wait"]} if "wait" in step else {})},
                            call_timeout,
                        )
                        if reply.get("ok"):
                            new_id = reply.get("id")
                            if isinstance(new_id, int) and not isinstance(new_id, bool):
                                pid = new_id
                    elif action == "click":
                        box = send(
                            {"cmd": "center", "id": pid,
                             "selector": step["selector"]},
                            call_timeout,
                        )
                        if not box.get("ok"):
                            error = f"step {index} click: {_recipe_reply_error(box)}"
                            break
                        reply = send(
                            {"cmd": "click", "id": pid, "x": box["x"],
                             "y": box["y"]},
                            call_timeout,
                        )
                    elif action == "type":
                        value = step.get("value")
                        if not isinstance(value, str):
                            error = (
                                f"step {index} type has no stored value "
                                "(save with store_value=true to replay it)"
                            )
                            break
                        if step.get("selector"):
                            box = send(
                                {"cmd": "center", "id": pid,
                                 "selector": step["selector"]},
                                call_timeout,
                            )
                            if not box.get("ok"):
                                error = (
                                    f"step {index} type: "
                                    f"{_recipe_reply_error(box)}"
                                )
                                break
                            focused = send(
                                {"cmd": "click", "id": pid, "x": box["x"],
                                 "y": box["y"]},
                                call_timeout,
                            )
                            if not focused.get("ok"):
                                error = (
                                    f"step {index} type: "
                                    f"{_recipe_reply_error(focused)}"
                                )
                                break
                        reply = send(
                            {"cmd": "type", "id": pid, "text": value},
                            call_timeout,
                        )
                    elif action == "wait":
                        wait_msg: dict = {
                            "cmd": "wait", "id": pid, "for": step["for"],
                            "timeout": timeout_ms,
                        }
                        for key in ("selector", "pattern", "state", "idle_ms",
                                    "ignore_url"):
                            if key in step:
                                wait_msg[key] = step[key]
                        reply = send(wait_msg, call_timeout)
                    elif action == "key":
                        reply = send(
                            {"cmd": "key", "id": pid, "key": step["key"]},
                            call_timeout,
                        )
                    elif action == "verify":
                        verify_msg: dict = {"cmd": "verify", "id": pid}
                        if "url" in step:
                            verify_msg["url_substr"] = step["url"]
                        if "selector" in step:
                            verify_msg["selector"] = step["selector"]
                        if "text" in step:
                            verify_msg["text"] = step["text"]
                        reply = send(verify_msg, call_timeout)
                        verify_seen = True
                        if not reply.get("ok"):
                            verify_passed = False
                            error = (
                                f"step {index} verify failed: "
                                f"{_recipe_reply_error(reply)}"
                            )
                            break
                    else:
                        error = f"step {index} has unsupported action {action!r}"
                        break

                    if not reply.get("ok"):
                        error = (
                            f"step {index} {action}: "
                            f"{_recipe_reply_error(reply)}"
                        )
                        break
                    steps_done += 1
                except Exception as exc:
                    error = (
                        f"step {index} {action}: "
                        f"{redact_text(str(exc))[:400]}"
                    )
                    break
    finally:
        # The recipe owns the tab it opened. Close it even after a failed
        # step; a close failure must not change the replay result, but it must
        # be visible instead of silently swallowed.
        if pid is not None:
            try:
                closed = send({"cmd": "close", "id": pid}, 20.0)
            except Exception as exc:
                close_error = redact_text(str(exc))[:500]
            else:
                if isinstance(closed, dict) and not closed.get("ok"):
                    close_error = _recipe_reply_error(closed)

    ok = error is None and steps_done == total
    if error is None and not ok:
        error = "recipe run stopped before the last step"
    verified = bool(ok and verify_seen and verify_passed)
    # An open failure is not a replay hit: nothing ran. Only count a run that
    # actually got a page.
    if pid is not None:
        try:
            cache.bump_hit(name, error=None if ok else error, verified=verified)
        except RecipeError:
            # A broken database must not turn a completed replay into a failure.
            pass
    return _json_result(_recipe_status(
        name=name, ok=ok, steps_done=steps_done, steps_total=total,
        verified=verified, error=error, close_error=close_error,
    ))

TOOLS = {
    "list_pages": {
        "description": "List Camoufox tabs. The active tab is marked with >.",
        "schema": {"type": "object", "properties": {}, "additionalProperties": False},
        "call": list_pages,
    },
    "session_create": {
        "description": "Create an isolated browser context (own cookie jar) in the running profile.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "string"},
                "name": {"type": "string"},
                "storage_state": {"type": "string"},
                "proxy": {
                    "type": ["string", "object"],
                    "description": (
                        "Proxy for this context: http(s)://host:port or "
                        "{server, username?, password?}. Validated by the daemon."
                    ),
                },
            },
            "additionalProperties": False,
        },
        "call": session_create,
    },
    "session_list": {
        "description": "List browser contexts in the running profile.",
        "schema": {"type": "object", "properties": {}, "additionalProperties": False},
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "current": {"type": "string"},
                "sessions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "name": {"type": "string"},
                            "pages": {"type": "integer", "minimum": 0},
                            "active": {"type": ["integer", "null"]},
                            "current": {"type": "boolean"},
                            "created_at": {"type": ["number", "null"]},
                        },
                        "required": ["id", "name", "pages", "active", "current", "created_at"],
                        "additionalProperties": False,
                    },
                },
            },
            "required": ["ok", "current", "sessions"],
            "additionalProperties": False,
        },
        "call": session_list,
    },
    "session_close": {
        "description": "Close an isolated browser context by id.",
        "schema": {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
            "additionalProperties": False,
        },
        "call": session_close,
    },
    "new_page": {
        "description": (
            "Open a URL in a new Camoufox tab, optionally in an isolated context. "
            "The reply carries committed, phase, quiet_ms, generation, "
            "first_status, status, waited_ms and transitions; until=settled "
            "(default) waits for a committed phase, until=none returns a "
            "provisional snapshot. A first status of 403 can be a managed "
            "challenge that resolves to the real document."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "wait": {"type": "string", "enum": ["commit", "domcontentloaded", "load"]},
                "session_id": {"type": "string"},
                "until": {
                    "type": "string",
                    "enum": ["settled", "auto", "none", *page_state.PHASES],
                    "description": "settled (default) waits until a phase hypothesis was stable over the quiet window; none returns the explicit provisional snapshot at once; a phase name waits until that phase (or another settled phase) is committed.",
                },
                "timeout": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 30000,
                    "description": "Maximum wait for a self-solving challenge in milliseconds (default CAMOUFOX_CHALLENGE_WAIT_MS, 8000).",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        "call": new_page,
    },
    "navigate_page": {
        "description": (
            "Navigate a Camoufox tab. Omit id to use the active tab. Returns "
            "committed/phase/quiet_ms/generation/first_status/status/waited_ms/"
            "transitions. A new navigation starts a new page generation."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "url": {"type": "string"},
                "wait": {"type": "string", "enum": ["commit", "domcontentloaded", "load"]},
                "until": {
                    "type": "string",
                    "enum": ["settled", "auto", "none", *page_state.PHASES],
                    "description": "settled (default) waits until a phase hypothesis was stable over the quiet window; none returns the explicit provisional snapshot at once; a phase name waits until that phase (or another settled phase) is committed.",
                },
                "timeout": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 30000,
                    "description": "Maximum wait for a self-solving challenge in milliseconds (default CAMOUFOX_CHALLENGE_WAIT_MS, 8000).",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        "call": navigate_page,
    },
    "close_page": {
        "description": "Close a Camoufox tab. Omit id to close the active tab.",
        "schema": {
            "type": "object",
            "properties": {"id": {"type": "integer"}},
            "additionalProperties": False,
        },
        "call": close_page,
    },
    "get_page_text": {
        "description": "Read the visible text of a Camoufox tab. Omit id for the active tab.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "maxLength": {"type": "integer", "minimum": 1, "maximum": TEXT_CAP},
            },
            "additionalProperties": False,
        },
        "call": get_page_text,
    },
    "screenshot_page": {
        "description": "Screenshot a Camoufox tab into the session shots directory. Omit id for the active tab.",
        "schema": {
            "type": "object",
            "properties": {"id": {"type": "integer"}},
            "additionalProperties": False,
        },
        "call": screenshot_page,
    },
    "import_cookies": {
        "description": "Import cookies from a Firefox profile's cookies.sqlite into the Camoufox browser (the file may be locked; it is copied first). Filter with host_contains.",
        "schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "host_contains": {"type": "string"},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "call": import_cookies,
    },
    "click_element": {
        "description": (
            "Click a selector, a snapshot ref or viewport x/y with a real "
            "(trusted) mouse event. A selector/ref is scrolled into view; the "
            "element under the click point is verified before the click. A "
            "coordinate outside the viewport or a non-actionable target "
            "(html/body, invisible, disabled, canvas/iframe/svg) is an error, "
            "never ok:true. Use force=true or require_target=false only for a "
            "deliberate neutral-surface click; the reply is then unverified. "
            "Does not wait for navigation; use act when the click navigates. "
            "observe_ms (0-5000) keeps observing for a popup after the click."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "selector": {"type": "string"},
                "ref": {"type": "string"},
                "x": {"type": "integer"},
                "y": {"type": "integer"},
                "steps": {"type": "integer", "minimum": 1, "maximum": 100},
                "delay": {"type": "integer", "minimum": 0, "maximum": 2000},
                "hover_ms": {"type": "integer", "minimum": 0, "maximum": 2000},
                "force": {"type": "boolean"},
                "require_target": {"type": "boolean"},
                "observe_ms": {"type": "integer", "minimum": 0, "maximum": 5000},
            },
            "additionalProperties": False,
        },
        "call": click_element,
    },
    "act": {
        "description": "One daemon command that arms the navigation wait before the trusted click or key. for=nav also accepts pushState, replaceState and hashchange. for=selector succeeds only when the match appears or changes, not when it was already present.",
        "schema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["click", "key"]},
                "id": {"type": "integer"},
                "selector": {"type": "string"},
                "key": {"type": "string"},
                "for": {"type": "string", "enum": ["url", "selector", "js", "nav", "settle", "none"]},
                "pattern": {"type": "string"},
                "state": {"type": "string", "enum": ["visible", "hidden", "attached"]},
                "expr": {"type": "string"},
                "idle_ms": {"type": "number", "minimum": 0},
                "ignore_url": {
                    "anyOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ]
                },
                "timeout": {"type": "integer", "minimum": 1, "maximum": 60000},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "call": act,
    },
    "type_text": {
        "description": (
            "Type text through the keyboard (trusted key events), not by "
            "setting input.value. The reply refreshes the page phase; "
            "observe_ms (0-5000) keeps observing for a short window."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "text": {"type": "string"},
                "delay": {"type": "number", "minimum": 0},
                "observe_ms": {"type": "integer", "minimum": 0, "maximum": 5000},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "call": type_text,
    },
    "press_key": {
        "description": "Press a key such as Enter or Tab in the page.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "key": {"type": "string"},
            },
            "required": ["key"],
            "additionalProperties": False,
        },
        "call": press_key,
    },
    "eval_page": {
        "description": (
            "Evaluate JavaScript in a Camoufox tab. A function expression is "
            "called. Omit id for the active tab. Use this to click or fill; "
            "there is no UID snapshot. The reply refreshes the page phase; "
            "observe_ms (0-5000) keeps observing for a short window."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "expr": {"type": "string"},
                "observe_ms": {"type": "integer", "minimum": 0, "maximum": 5000},
            },
            "required": ["expr"],
            "additionalProperties": False,
        },
        "call": eval_page,
    },
    "wait_for": {
        "description": (
            "Wait for a selector, URL, network-idle, JS predicate, settle "
            "(document not loading, optional selector visible, network quiet; "
            "analytics hosts ignored by default), or a page phase "
            "(for=phase with phase/phases, or for=challenge for an embedded or "
            "managed challenge) in a Camoufox tab. Omit id for the active tab. "
            "Phase waits re-observe the page until the target is committed "
            "(same hypothesis across the quiet window) or the deadline "
            "expires, so a popup that arrives after a click is caught. "
            "for=challenge waits on the committed readiness model: default "
            "until=input_ready (L5: hydrated surface, unobstructed hit target), "
            "until=surface_ready (L4), until=detected (L1 diagnostic) or "
            "until=none (provisional). A deadline returns stage_incomplete "
            "with stage/blocker, never ok with a partial state. "
            "for=settled waits for any committed settled phase. "
            "The only timeout field is `timeout` in milliseconds; "
            "`timeout_ms` is rejected."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "for": {
                    "type": "string",
                    "enum": [
                        "selector", "url", "network-idle", "js", "settle",
                        "phase", "challenge", "settled",
                    ],
                },
                "selector": {"type": "string"},
                "state": {"type": "string", "enum": ["visible", "hidden", "attached"]},
                "pattern": {"type": "string"},
                "expr": {"type": "string"},
                "phase": {"type": "string", "enum": list(page_state.PHASES)},
                "phases": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(page_state.PHASES)},
                    "minItems": 1,
                },
                "idle_ms": {"type": "number", "minimum": 0},
                "until": {
                    "type": "string",
                    "enum": ["detected", "surface_ready", "input_ready", "none"],
                    "description": (
                        "for=challenge readiness target. detected=L1 "
                        "diagnostic, surface_ready=L4, input_ready=L5 "
                        "(default), none=provisional snapshot."
                    ),
                },
                "timeout": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300000,
                    "description": "Timeout in milliseconds (canonical field). There is no timeout_ms alias.",
                },
                "ignore_url": {
                    "anyOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ]
                },
            },
            "required": ["for"],
            "additionalProperties": False,
        },
        "call": wait_for,
    },
    "capture_network": {
        "description": "Return recent network responses of one browser context (session_id; without one the context is `default`). Bodies are omitted unless bodies is true.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "filter_url": {"type": "string"},
                "status": {"type": "integer"},
                "method": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                "bodies": {"type": "boolean"},
                "session_id": {"type": "string"},
                "session": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "call": capture_network,
    },
    "save_artifacts": {
        "description": "Save screenshot, HTML, text, network, console, and meta for a Camoufox tab into the session artifacts directory.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "label": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "call": save_artifacts,
    },
    "console_messages": {
        "description": "Read captured console messages for a Camoufox tab (level filter, limit, token redaction).",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "level": {"type": ["string", "array"]},
                "limit": {"type": "integer", "minimum": 1},
                "redact": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        "call": console_messages,
    },
    "console_clear": {
        "description": "Clear captured console messages for a tab (or all tabs).",
        "schema": {"type": "object", "properties": {"id": {"type": "integer"}}, "additionalProperties": False},
        "call": console_clear,
    },
    "downloads_list": {
        "description": "List captured downloads (path, bytes, page) that were saved to the session artifacts directory.",
        "schema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1}}, "additionalProperties": False},
        "call": downloads_list,
    },
    "storage_list": {
        "description": "List localStorage or sessionStorage keys for the current origin.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "kind": {"type": "string", "enum": ["local", "session"]},
            },
            "additionalProperties": False,
        },
        "call": storage_list,
    },
    "storage_set": {
        "description": "Write one web-storage value.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "kind": {"type": "string", "enum": ["local", "session"]},
                "key": {"type": "string"},
                "value": {"type": "string"},
            },
            "required": ["key", "value"],
            "additionalProperties": False,
        },
        "call": storage_set,
    },
    "storage_delete": {
        "description": "Delete one web-storage key.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "kind": {"type": "string", "enum": ["local", "session"]},
                "key": {"type": "string"},
            },
            "required": ["key"],
            "additionalProperties": False,
        },
        "call": storage_delete,
    },
    "storage_clear": {
        "description": "Clear localStorage or sessionStorage for the current origin.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "kind": {"type": "string", "enum": ["local", "session"]},
            },
            "additionalProperties": False,
        },
        "call": storage_clear,
    },
    "net_policy_get": {
        "description": "Read the active network policy of the current context.",
        "schema": {"type": "object", "properties": {}, "additionalProperties": False},
        "call": net_policy_get,
    },
    "net_policy_set": {
        "description": "Set allowed/blocked origins and blocked resource types for the current context.",
        "schema": {
            "type": "object",
            "properties": {
                "allowed_origins": {"type": "array", "items": {"type": "string"}},
                "blocked_origins": {"type": "array", "items": {"type": "string"}},
                "block_resources": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        "call": net_policy_set,
    },
    "dialog_accept": {
        "description": "Accept the open JS dialog, optionally with prompt text.",
        "schema": {
            "type": "object",
            "properties": {"prompt_text": {"type": "string"}},
            "additionalProperties": False,
        },
        "call": dialog_accept,
    },
    "dialog_dismiss": {
        "description": "Dismiss the open JS dialog.",
        "schema": {"type": "object", "properties": {}, "additionalProperties": False},
        "call": dialog_dismiss,
    },
    "snapshot": {
        "description": "Return interactive elements with stable refs (e1..eN) and bounding boxes; click/type accept those refs. format=dom (default) returns the JSON snapshot, format=a11y a compact accessibility outline without form values.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": 800},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 256},
                "format": {"type": "string", "enum": ["dom", "a11y"], "default": "dom"},
            },
            "additionalProperties": False,
        },
        "call": snapshot_page,
    },
    "registry": {
        "description": "List session registry entries (socket, pid, version, stale).",
        "schema": {"type": "object", "properties": {}, "additionalProperties": False},
        "call": registry_list,
    },
    "registry_prune": {
        "description": "Remove registry entries whose socket is gone.",
        "schema": {"type": "object", "properties": {}, "additionalProperties": False},
        "call": registry_prune,
    },
    "solve_turnstile": {
        "description": "Click the Turnstile checkbox inside its Cloudflare frame and return token/latency (human_required when the frame is opaque).",
        "schema": {
            "type": "object",
            "properties": {"id": {"type": "integer"}, "timeout_s": {"type": "number"}},
            "additionalProperties": False,
        },
        "call": solve_turnstile,
    },
    "frame_click": {
        "description": "Click a selector inside a frame matched by URL substring or index.",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "frame_url": {"type": "string"},
                "frame_index": {"type": "integer"},
                "selector": {"type": "string"},
            },
            "required": ["selector"],
            "additionalProperties": False,
        },
        "call": frame_click,
    },
    "frames_dom": {
        "description": "List frames and their interactive elements (for opaque/embedded widgets).",
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "frame_url": {"type": "string"},
                "frame_index": {"type": "integer"},
            },
            "additionalProperties": False,
        },
        "call": frames_dom,
    },
    "challenge_frames": {
        "description": (
            "List challenge frames (hCaptcha, Turnstile, reCAPTCHA, Arkose, "
            "GeeTest, DataDome) with redacted URL, viewport box and visibility. "
            "Read-only. Uses the committed readiness model: it waits for a "
            "stable visible viewport clip (L3) and returns stage_incomplete "
            "with stage/blocker when only a marker or a 0x0/offscreen frame "
            "exists. Never ok with an empty list for a hidden-only challenge."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "frame_url": {"type": "string"},
                "include_hidden": {"type": "boolean"},
                "timeout": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 15000,
                    "description": "Readiness deadline in milliseconds (default 1500).",
                },
            },
            "additionalProperties": False,
        },
        "call": challenge_frames,
    },
    "challenge_surface": {
        "description": (
            "Serialize one challenge frame into a sanitized live DOM surface "
            "(stable node ids, safe attributes, boxes, open shadow roots; "
            "canvas and closed-shadow hosts opaque). On a same-tab iframe "
            "without an active ticket it also returns a surface-scoped "
            "lease_grant (pass it as lease_token to challenge_input). On a "
            "page with an open/leased/verifying ticket it returns "
            "challenge_active: use attach_challenge, not a second input path. "
            "After the committed L4 gate it starts a loopback MirrorServer and "
            "tries to open it in the user's visible browser (best effort; no "
            "headed Camoufox, no screenshot). The reply adds mirror_url, "
            "mirror_opened, mirror_port and mirror_token_required; the URL "
            "path is the capability and is not logged. A headless daemon or "
            "CAMOUFOX_MIRROR_AUTO_OPEN=0 returns the URL with "
            "mirror_opened=false. "
            "Waits for committed L4 readiness (visible, stable, hydrated DOM "
            "with at least 15 nodes and one interactive target); an early or "
            "animating frame returns stage_incomplete with no surface and no "
            "lease. "
            "No value, cookie, canvas readback or asset fetch."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "frame_id": {"type": "string"},
                "frame_index": {"type": "integer"},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": 800},
                "timeout": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 30000,
                    "description": "Readiness deadline in milliseconds (default 4000).",
                },
            },
            "additionalProperties": False,
        },
        "call": challenge_surface,
    },
    "challenge_input": {
        "description": (
            "Send one mirror event (click/move/down/up/key/text) back to the "
            "real challenge frame through trusted page.mouse/page.keyboard. "
            "Requires the lease_token of an attached challenge (or of a "
            "ticketless same-tab surface) and the leased page id; another page "
            "is rejected, and a surface token is rejected while that page has "
            "an active ticket. The node is re-resolved first; stale node ids "
            "are rejected. This direct agent path is target-guarded: a "
            "covered/disabled target or a missed in-frame hit returns "
            "target_covered/target_disabled/hit_test_failed with diagnostics "
            "and sends no event. The loopback human mirror uses the human "
            "lease instead (frame box + parent hit test are the hard guards; "
            "covered/disabled are diagnostics and a detached node may fall "
            "back to the client's frame-relative point)."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "frame_id": {"type": "string"},
                "frame_index": {"type": "integer"},
                "node_id": {"type": "string"},
                "kind": {
                    "type": "string",
                    "enum": ["click", "move", "down", "up", "key", "text"],
                },
                "rel_x": {"type": "number"},
                "rel_y": {"type": "number"},
                "key": {"type": "string"},
                "text": {"type": "string"},
                "surface_id": {"type": "string"},
                "lease_token": {"type": "string", "minLength": 8, "maxLength": 128},
                "challenge_id": {"type": "string"},
            },
            "required": ["id", "kind", "surface_id", "lease_token"],
            "additionalProperties": False,
        },
        "call": challenge_input,
    },
    "challenge_target": {
        "description": (
            "Read-only target/overlay report for one challenge node. "
            "Re-resolves the frame, captures a fresh surface and asks the "
            "browser's own hit test at the mapped point. Returns the target "
            "(tag/id/class/role/text/disabled), the actual hit, matched, "
            "covered_by, disabled, suggested_action (click or skip_or_retry) "
            "and skip_node_id when the surface offers a visible Skip/"
            "Überspringen control. No mouse/key event is sent and no lease "
            "token is consumed. This is the same target state that the direct "
            "agent challenge_input checks before a trusted click (the human "
            "mirror lease reports it as diagnostics instead of rejecting); "
            "it never clicks, forces a DOM event, removes a node or changes "
            "the page."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "frame_id": {"type": "string"},
                "frame_index": {"type": "integer"},
                "node_id": {"type": "string"},
                "rel_x": {"type": "number"},
                "rel_y": {"type": "number"},
                "surface_id": {"type": "string"},
            },
            "required": ["id", "node_id"],
            "additionalProperties": False,
        },
        "call": challenge_target,
    },
    "wait_session": {
        "description": (
            "Wait context-wide for a challenge popup/tab (for=challenge), for a "
            "ready opener (for=ready) or for any settled opener phase "
            "(for=settled). Returns challenge_pending plus challenge ids, or "
            "ready/resumed. A deadline is a normal answer, never blocked."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "for": {
                    "type": "string",
                    "enum": ["challenge", "ready", "settled"],
                },
                "opener_id": {"type": "integer"},
                "timeout": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 30000,
                    "description": "Milliseconds; default CAMOUFOX_CHALLENGE_WAIT_MS.",
                },
            },
            "additionalProperties": False,
        },
        "call": wait_session,
    },
    "list_challenges": {
        "description": (
            "List challenge tickets of the current context (opener/page ids, "
            "lineage confidence, state, phase, expiry, lease presence). Never "
            "returns a lease token or a page value."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "opener_id": {"type": "integer"},
                "include_resolved": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        "call": list_challenges,
    },
    "attach_challenge": {
        "description": (
            "Lease one open challenge ticket (FIFO by default) and bind it to "
            "the phase-1 mirror: returns challenge_id, lease_grant (pass it as "
            "lease_token to challenge_input/challenge_solved), surface_id and "
            "the sanitized surface. Only one ticket may be leased; an "
            "unlinked popup or a ticket without a committed challenge frame is "
            "refused. The lease is issued only after committed input-ready "
            "(L5) readiness; otherwise stage_incomplete with stage/blocker. "
            "After the gate it starts a loopback MirrorServer and tries to "
            "open it in the user's visible browser (best effort; no headed "
            "Camoufox, no screenshot): mirror_url, mirror_opened, mirror_port "
            "and mirror_token_required are added. The URL path is the "
            "capability and is not logged; a headless daemon or "
            "CAMOUFOX_MIRROR_AUTO_OPEN=0 returns mirror_opened=false. The "
            "server stops on challenge_solved, cancel/dismiss, page close or "
            "its idle TTL."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "challenge_id": {"type": "string"},
                "page_id": {"type": "integer"},
                "lease_token": {"type": "string", "minLength": 8, "maxLength": 128},
                "mirror_url": {"type": "string"},
                "mirror_token": {"type": "string"},
                "timeout": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 30000,
                    "description": "L5 readiness deadline in milliseconds (default 5000).",
                },
                "viewport": {
                    "type": "object",
                    "properties": {
                        "w": {"type": "integer"},
                        "h": {"type": "integer"},
                        "width": {"type": "integer"},
                        "height": {"type": "integer"},
                    },
                    "additionalProperties": False,
                },
            },
            "additionalProperties": False,
        },
        "call": attach_challenge,
    },
    "challenge_solved": {
        "description": (
            "Resolve a challenge lease after the human solved it. Requires the "
            "target to have left the challenge with a committed phase, a "
            "freshly non-empty vendor token (a disappeared token clears the "
            "evidence), a closed popup and a freshly committed opener in a "
            "resume-capable phase (ready). A login wall is rejected with "
            "opener_not_resumed unless allow_login_wall is explicitly true. "
            "On success the gate opens and resumed fields are returned; no "
            "context save is needed."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "challenge_id": {"type": "string"},
                "lease_token": {"type": "string"},
                "allow_login_wall": {"type": "boolean"},
            },
            "required": ["challenge_id"],
            "additionalProperties": False,
        },
        "call": challenge_solved,
    },
    "cancel_challenge": {
        "description": (
            "Cancel an active challenge lease. A live lease requires its "
            "lease_token. Releases the gate but never closes the popup and "
            "never burns the host."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "challenge_id": {"type": "string"},
                "lease_token": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["challenge_id"],
            "additionalProperties": False,
        },
        "call": cancel_challenge,
    },
    "dismiss_challenge": {
        "description": (
            "Dismiss a false-positive challenge ticket; same no-close/no-burn "
            "contract as cancel_challenge."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "challenge_id": {"type": "string"},
                "lease_token": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["challenge_id"],
            "additionalProperties": False,
        },
        "call": dismiss_challenge,
    },
    "trace_start": {
        "description": "Start Playwright tracing for a tab/context (screenshots, snapshots, sources).",
        "schema": {"type": "object", "properties": {"id": {"type": "integer"}}, "additionalProperties": False},
        "call": trace_start,
    },
    "trace_stop": {
        "description": "Stop tracing and write a trace ZIP under artifacts (0600).",
        "schema": {"type": "object", "properties": {"id": {"type": "integer"}, "path": {"type": "string"}}, "additionalProperties": False},
        "call": trace_stop,
    },
    "save_pdf": {
        "description": "Save the current page as PDF (Chromium only; Camoufox/Firefox returns unsupported).",
        "schema": {"type": "object", "properties": {"id": {"type": "integer"}, "path": {"type": "string"}}, "additionalProperties": False},
        "call": save_pdf,
    },
    "recipe_save": {
        "description": (
            "Save or update a local, declarative replay recipe (goto/click/type/"
            "wait/key/verify only; no eval/JS/file/network step). Typed values "
            "are stored only with store_value=true, CAMOUFOX_RECIPE_ALLOW_VALUES=1 "
            "and a plain text field (input[type=text|email|search|tel] or "
            "textarea); never for password/token fields. No session is recorded "
            "automatically."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "start_url": {"type": "string"},
                "steps": {
                    "type": "array",
                    "items": {"type": "object", "additionalProperties": True},
                },
                "url_pattern": {"type": "string"},
                "expires_at": {"type": ["number", "string"]},
                "store_value": {"type": "boolean"},
            },
            "required": ["name", "start_url", "steps"],
            "additionalProperties": False,
        },
        "call": recipe_save,
    },
    "recipe_list": {
        "description": (
            "List local recipe metadata (name, URL, expiry, verified, hits). "
            "Steps and stored values are never returned."
        ),
        "schema": {
            "type": "object",
            "properties": {"include_expired": {"type": "boolean"}},
            "additionalProperties": False,
        },
        "call": recipe_list,
    },
    "recipe_run": {
        "description": (
            "Replay a saved recipe through the daemon without an LLM: opens the "
            "start URL in the selected context and runs the stored steps once. "
            "Stops at the first failure (no retry) and returns "
            "{ok, partial, verified, steps_done, error, close_error}."
        ),
        "schema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
            "additionalProperties": False,
        },
        "call": recipe_run,
    },
    "recipe_delete": {
        "description": "Delete one local recipe by name.",
        "schema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
            "additionalProperties": False,
        },
        "call": recipe_delete,
    },

}


TOOLSET_ENV = "CAMOUFOX_TOOLSET"

#: Minimal browsing loop.  The names map to new_page/list_pages/eval_page/
#: screenshot_page/snapshot/close_page/wait_for/session_list.
TOOLSET_CORE = frozenset(
    {
        "new_page",
        "list_pages",
        "eval_page",
        "screenshot_page",
        "snapshot",
        "close_page",
        "wait_for",
        "session_list",
    }
)

#: Observational tools only: no navigation, clicks, typing, evaluation,
#: storage/cookie writes, dialogs, tracing, PDFs or screenshot files.
TOOLSET_READONLY = frozenset(
    {
        "list_pages",
        "session_list",
        "get_page_text",
        "snapshot",
        "capture_network",
        "console_messages",
        "downloads_list",
        "storage_list",
        "net_policy_get",
        "frames_dom",
        "challenge_frames",
        "challenge_surface",
        "challenge_target",
        "wait_session",
        "list_challenges",
        "registry",
    }
)

TOOLSETS: dict[str, frozenset[str]] = {
    "full": frozenset(TOOLS),
    "core": TOOLSET_CORE,
    "readonly": TOOLSET_READONLY,
}

_MISSING_TOOLSET_TOOLS = (TOOLSET_CORE | TOOLSET_READONLY) - set(TOOLS)
if _MISSING_TOOLSET_TOOLS:  # a typo must fail at import, not lock a tool silently
    raise RuntimeError(
        "toolset references unknown tools: "
        + ", ".join(sorted(_MISSING_TOOLSET_TOOLS))
    )


class ToolsetError(ValueError):
    """``CAMOUFOX_TOOLSET`` is set to an unknown value."""


def active_toolset(env: object = None) -> tuple[str, frozenset[str]]:
    """Return ``(name, tools)`` for the configured MCP tool subset.

    ``full`` is the default and keeps the complete historical surface.  An
    unknown value raises instead of falling back to full access; the caller
    turns that into a protocol error naming the variable and the valid values.
    """
    environ = os.environ if env is None else env
    raw = environ.get(TOOLSET_ENV) if hasattr(environ, "get") else None
    name = raw.strip().lower() if isinstance(raw, str) else ""
    if not name:
        name = "full"
    allowed = TOOLSETS.get(name)
    if allowed is None:
        expected = ", ".join(TOOLSETS)
        raise ToolsetError(
            f"invalid {TOOLSET_ENV}={raw!r}; expected one of: {expected}"
        )
    return name, allowed


def tools_list(version: str = "") -> dict:
    _toolset, allowed = active_toolset()
    tools = []
    for name, spec in TOOLS.items():
        if name not in allowed:
            continue
        schema = spec["schema"]
        if isinstance(schema, dict):
            schema = json.loads(json.dumps(schema))
            props = schema.setdefault("properties", {})
            if isinstance(props, dict):
                props.setdefault("session_id", {"type": "string"})
                props.setdefault("session", {"type": "string"})
        tool = {"name": name, "description": spec["description"], "inputSchema": schema}
        if isinstance(spec.get("outputSchema"), dict):
            # JSON Schema 2020-12; the matching data is in structuredContent.
            tool["outputSchema"] = json.loads(json.dumps(spec["outputSchema"]))
        tools.append(tool)
    return complete({"tools": tools}, version or LATEST_PROTOCOL)


def initialize(message: dict) -> None:
    global _NEGOTIATED_VERSION
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    requested = params.get("protocolVersion")
    # Legacy clients that ask for an unknown version keep the historical
    # fallback; a modern client gets its version echoed when it is supported.
    version = requested if requested in SUPPORTED else FALLBACK_PROTOCOL
    _NEGOTIATED_VERSION = version
    reply(
        message.get("id"),
        complete({
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": server_info(),
            "instructions": INSTRUCTIONS,
        }, version),
    )


def discover(message: dict) -> None:
    """``server/discover`` for the stateless 2026-07-28 revision.

    A modern client asks for versions and capabilities without an initialize
    handshake. An unsupported requested version is rejected instead of being
    silently downgraded, so a client never believes it is in the new era while
    the server is answering with legacy semantics.
    """
    global _NEGOTIATED_VERSION
    requested = requested_protocol(message)
    if requested and requested not in SUPPORTED:
        fail(
            message.get("id"),
            -32600,
            f"unsupported protocol version {requested!r}; "
            f"supported: {', '.join(sorted(SUPPORTED))}",
        )
        return
    version = requested or LATEST_PROTOCOL
    _NEGOTIATED_VERSION = version
    reply(
        message.get("id"),
        complete({
            "protocolVersion": version,
            "supportedVersions": sorted(SUPPORTED),
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": server_info(),
            "instructions": INSTRUCTIONS,
        }, version),
    )


def call_tool(message: dict) -> None:
    global _NEGOTIATED_VERSION
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    requested = requested_protocol(message)
    if requested and requested not in SUPPORTED:
        fail(
            message.get("id"),
            -32600,
            f"unsupported protocol version {requested!r}; "
            f"supported: {', '.join(sorted(SUPPORTED))}",
        )
        return
    version = requested or _NEGOTIATED_VERSION or LATEST_PROTOCOL
    name = params.get("name")
    try:
        toolset, allowed = active_toolset()
    except ToolsetError as exc:
        fail(message.get("id"), -32602, str(exc))
        return
    spec = TOOLS.get(name) if isinstance(name, str) else None
    if spec is None:
        fail(message.get("id"), -32602, f"unknown tool {name!r}")
        return
    if name not in allowed:
        fail(
            message.get("id"),
            -32602,
            f"tool {name!r} is not available in toolset {toolset!r} "
            f"({TOOLSET_ENV})",
        )
        return
    args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    sid = args.get("session_id")
    if not isinstance(sid, str) or not sid.strip():
        # `session` is the daemon's alias for the same field (see _session_id in
        # camoufox-session.py). Bind it here so every tool lands in that context,
        # not only the tools that forward the id themselves.
        alias = args.get("session")
        sid = alias if isinstance(alias, str) else ""
    _CALL_SESSION.sid = sid.strip()
    try:
        result = spec["call"](args)
    except Exception as exc:
        result = text_result(str(exc), True)
    finally:
        _CALL_SESSION.sid = ""
    try:
        # Bound before fencing: the fencing layer has its own 20 000-character
        # limit, and a content tool must never be cut there without an artifact.
        result = apply_budget(
            name,
            result,
            char_limit=MAX_INLINE if name in CONTENT_TOOLS else None,
        )
    except Exception as exc:
        result = text_result(f"output budget failed: {exc}", True)
    try:
        result = wrap_tool_result(name, result)
    except Exception as exc:
        result = text_result(f"untrusted fencing failed: {exc}", True)
    reply(message.get("id"), complete(result, version))


def handle(message: object) -> None:
    if not isinstance(message, dict):
        fail(None, -32600, "invalid request")
        return
    method = message.get("method")
    request_id = message.get("id")
    if not isinstance(method, str):
        if "id" in message:
            fail(request_id, -32600, "invalid request")
        return
    if method == "initialize":
        initialize(message)
        return
    if method == "server/discover":
        discover(message)
        return
    if method == "tools/list":
        requested = requested_protocol(message)
        if requested and requested not in SUPPORTED:
            fail(
                request_id,
                -32600,
                f"unsupported protocol version {requested!r}; "
                f"supported: {', '.join(sorted(SUPPORTED))}",
            )
            return
        version = requested or _NEGOTIATED_VERSION or LATEST_PROTOCOL
        try:
            reply(request_id, tools_list(version))
        except ToolsetError as exc:
            fail(request_id, -32602, str(exc))
        return
    if method == "tools/call":
        call_tool(message)
        return
    if method == "ping":
        reply(request_id, {})
        return
    if "id" not in message:
        return
    fail(request_id, -32601, f"method not found: {method}")


def main() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            fail(None, -32700, "parse error")
            continue
        try:
            handle(message)
        except Exception as exc:
            request_id = message.get("id") if isinstance(message, dict) else None
            if request_id is not None or (isinstance(message, dict) and "id" in message):
                fail(request_id, -32603, str(exc))
            print(f"camoufox-mcp: {exc}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
