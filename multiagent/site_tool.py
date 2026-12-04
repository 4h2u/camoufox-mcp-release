#!/usr/bin/env python3
"""Adapter-Werkzeug fuer sites.json.

Ein KI-Agent soll eine Seite in wenigen Schritten anbinden koennen:

    python3 multiagent/site_tool.py probe --site example --profile session
    python3 multiagent/site_tool.py add --site example --auth cookie \
        --domain example.com --origin https://example.com --login-path /login

`probe` ist read-only: es oeffnet einen Tab, sammelt Fakten (URL, Login-Wand,
Cookies, localStorage-Keys, Selector-Treffer) und schliesst den Tab wieder.
`add` schreibt/aktualisiert den Eintrag in `sites.json` und validiert ihn.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sqlite3
import shutil
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(os.environ.get("CAMOUFOX_HOME") or Path.home() / ".local/share/camoufox-mcp")
SITES = Path(__file__).resolve().parent / "sites.json"
SOCK_ENV = os.environ.get("CF_SOCK") or ""
MAIN_SOCK = Path(SOCK_ENV) if SOCK_ENV else BASE / "opt/connect/session/session.sock"

sys.path.insert(0, str(Path(__file__).resolve().parent))


def default_context(explicit: str | None) -> str:
    """Explicit flag, then CF_SESSION (agent slot), then the default context."""
    return str(explicit or os.environ.get("CF_SESSION") or "default")


def sock_for(profile: str) -> Path:
    return MAIN_SOCK if profile == "session" else BASE / "profiles" / profile / "session.sock"


def cmd(sock: Path, payload: dict, timeout: float = 40.0) -> dict:
    conn = socket.socket(socket.AF_UNIX)
    conn.settimeout(timeout)
    try:
        conn.connect(str(sock))
        conn.sendall((json.dumps(payload) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        conn.close()
    try:
        return json.loads(buf.decode().split("\n", 1)[0] or "{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {"ok": False, "error": "unlesbare Antwort"}


def cookies_for(profile: str, domain: str, context: str = "") -> dict | None:
    db = (BASE / "opt/connect/session/profile/cookies.sqlite") if profile == "session" else (
        BASE / "profiles" / profile / "profile" / "cookies.sqlite")
    if not db.is_file():
        return None
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as handle:
            tmp = Path(handle.name)
        shutil.copyfile(db, tmp)
        conn = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT host, name, expiry FROM moz_cookies WHERE lower(host) LIKE ?",
                (f"%{domain.lower()}%",),
            ).fetchall()
        finally:
            conn.close()
    except (OSError, sqlite3.Error):
        return None
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    return {
        "count": len(rows),
        "session": sum(1 for _, _, expiry in rows if not expiry),
        "names": sorted({name for _, name, _ in rows})[:10],
    }


def probe(args: argparse.Namespace) -> int:
    site = args.site
    profile = args.profile
    sock = sock_for(profile)
    if not sock.exists():
        print(json.dumps({"ok": False, "error": f"kein Socket: {sock}"}))
        return 3
    url = args.url or f"https://{args.domain or site}"
    opened = cmd(sock, {"cmd": "open", "url": url, "session_id": default_context(args.context)})
    if not opened.get("ok"):
        print(json.dumps(opened))
        return 3
    pid = int(opened["id"])
    try:
        time.sleep(args.wait)
        base = cmd(sock, {"cmd": "eval", "id": pid, "session_id": default_context(args.context),
                          "expr": "({url:location.href,path:location.pathname,title:document.title,"
                                  "pw:!!document.querySelector('input[type=password]'),"
                                  "body:(document.body.innerText||'').slice(0,160),"
                                  "ls:Object.keys(localStorage)})"})
        info = base.get("result") or {}
        selectors = {}
        for name, sel in (args.selector or {}).items():
            hit = cmd(sock, {"cmd": "eval", "id": pid,
                             "session_id": default_context(args.context),
                             "expr": f"document.querySelectorAll({json.dumps(sel)}).length"})
            selectors[name] = hit.get("result")
        cookies = cookies_for(profile, args.domain or site, args.context or "")
        result = {
            "ok": True,
            "site": site,
            "profile": profile,
            "page": {k: info.get(k) for k in ("url", "path", "title", "pw")},
            "login_wall": bool(info.get("pw")) or any(
                p in str(info.get("path") or "") for p in ("/login", "/signin", "/auth")),
            "body": info.get("body"),
            "local_storage_keys": info.get("ls") or [],
            "token_like_keys": [k for k in (info.get("ls") or [])
                                if any(x in k.lower() for x in ("token", "auth", "session"))],
            "cookies": cookies,
            "selectors": selectors,
        }
        print(json.dumps(result, ensure_ascii=False, indent=1))
        return 0
    finally:
        cmd(sock, {"cmd": "close", "id": pid, "session_id": default_context(args.context)})


def check(args: argparse.Namespace) -> int:
    """Login-Zustand einer Seite pruefen: Selector oder Logout-Text."""
    data = json.loads(SITES.read_text()) if SITES.is_file() else {}
    entry = data.get(args.site) or {}
    sock = sock_for(args.profile)
    if not sock.exists():
        print(json.dumps({"ok": False, "error": f"kein Socket: {sock}"}))
        return 3
    url = (args.url
           or str(entry.get("check_url") or "")
           or str(entry.get("origin") or f"https://{entry.get('domain') or args.site}"))
    opened = cmd(sock, {"cmd": "open", "url": url, "session_id": default_context(args.context)})
    if not opened.get("ok"):
        print(json.dumps(opened))
        return 3
    pid = int(opened["id"])
    try:
        time.sleep(args.wait)
        selector = args.logged_in_selector or str(entry.get("logged_in_selector") or "")
        logout_text = args.logged_out_text or str(entry.get("logged_out_text") or "")
        info = cmd(sock, {"cmd": "eval", "id": pid, "session_id": default_context(args.context),
                          "expr": "({path:location.pathname,pw:!!document.querySelector('input[type=password]'),"
                                  "body:(document.body.innerText|| '').slice(0,400)})"}).get("result") or {}
        hits = None
        if selector:
            hits = cmd(sock, {"cmd": "eval", "id": pid, "session_id": default_context(args.context),
                              "expr": f"document.querySelectorAll({json.dumps(selector)}).length"}).get("result")
        user = None
        user_meta = str(entry.get("user_meta") or "")
        if user_meta:
            user = cmd(sock, {"cmd": "eval", "id": pid, "session_id": default_context(args.context),
                              "expr": "(() => { const e = document.querySelector(" + json.dumps(user_meta) + ");"
                                      " return e ? (e.getAttribute('content') || e.textContent || '') : ''; })()"}).get("result")
            if isinstance(user, str):
                user = user.strip() or None
        user_selector = str(entry.get("user_selector") or "")
        if user_selector:
            user = cmd(sock, {"cmd": "eval", "id": pid, "session_id": default_context(args.context),
                              "expr": "(() => { const e = document.querySelector(" + json.dumps(user_selector) + ");"
                                      " if (!e) return ''; return (e.getAttribute('href') || e.textContent || ''); })()"}).get("result")
            if isinstance(user, str):
                user = user.lstrip("/").strip() or None
        wall = bool(info.get("pw")) or any(p in str(info.get("path") or "")
                                          for p in ("/login", "/signin", "/auth"))
        text_hit = bool(logout_text) and logout_text.lower() in str(info.get("body") or "").lower()
        logged_in = None
        if selector:
            logged_in = bool(hits)
        elif logout_text:
            logged_in = not text_hit
        elif wall:
            logged_in = False
        result = {
            "ok": True, "site": args.site, "profile": args.profile,
            "url": url, "path": info.get("path"), "login_wall": wall,
            "selector": selector or None, "selector_hits": hits,
            "logged_out_text": logout_text or None, "logged_out_text_seen": text_hit,
            "logged_in": logged_in,
            "user": user,
        }
        print(json.dumps(result, ensure_ascii=False, indent=1))
        return 0
    finally:
        cmd(sock, {"cmd": "close", "id": pid, "session_id": default_context(args.context)})


def add(args: argparse.Namespace) -> int:
    data = json.loads(SITES.read_text()) if SITES.is_file() else {}
    entry = data.get(args.site) if isinstance(data.get(args.site), dict) else {}
    for key, value in (
        ("auth", args.auth), ("domain", args.domain), ("origin", args.origin),
        ("api", args.api), ("token_key", args.token_key),
        ("login_path", args.login_path), ("logged_in_selector", args.logged_in_selector),
        ("logged_out_text", args.logged_out_text),
        ("note", args.note),
    ):
        if value:
            entry[key] = value
    entry.setdefault("auth", "cookie")
    data[args.site] = entry
    SITES.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({"ok": True, "site": args.site, "entry": entry}, ensure_ascii=False, indent=1))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="site_tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("probe", help="Seite read-only untersuchen")
    p.add_argument("--site", required=True)
    p.add_argument("--profile", default="session")
    p.add_argument("--context", default="")
    p.add_argument("--domain", default="")
    p.add_argument("--url", default="")
    p.add_argument("--wait", type=float, default=6.0)
    p.add_argument("--selector", action="append", default=[],
                   help="name=CSS, mehrfach moeglich")

    a = sub.add_parser("add", help="Adapter in sites.json schreiben")
    a.add_argument("--site", required=True)
    a.add_argument("--auth", choices=("token", "cookie"), default="cookie")
    a.add_argument("--domain", default="")
    a.add_argument("--origin", default="")
    a.add_argument("--api", default="")
    a.add_argument("--token-key", default="")
    a.add_argument("--login-path", default="")
    a.add_argument("--logged-in-selector", default="")
    a.add_argument("--logged-out-text", default="")
    a.add_argument("--note", default="")

    c = sub.add_parser("check", help="Login-Zustand pruefen (Selector/Text)")
    c.add_argument("--site", required=True)
    c.add_argument("--profile", default="session")
    c.add_argument("--context", default="")
    c.add_argument("--url", default="")
    c.add_argument("--wait", type=float, default=6.0)
    c.add_argument("--logged-in-selector", default="")
    c.add_argument("--logged-out-text", default="")

    args = parser.parse_args(argv)
    if args.cmd == "check":
        return check(args)
    if args.cmd == "probe":
        selectors = {}
        for item in args.selector:
            name, _, sel = item.partition("=")
            if sel:
                selectors[name] = sel
        args.selector = selectors
        return probe(args)
    return add(args)


if __name__ == "__main__":
    raise SystemExit(main())
