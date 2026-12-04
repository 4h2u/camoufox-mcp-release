#!/usr/bin/env python3
"""Agent-Slots: ein Browser, viele Kontexte, getrennter Speicher.

Standard ist ein eigener Browser-Kontext im laufenden Daemon (wenig RAM,
getrennte Cookies). Mit --mode profile bekommt der Slot einen eigenen
Profil-Daemon (eigener Fingerprint, mehr RAM).

    ./slot.py alloc --name scout-1 --model agent --profile alpha
    ./slot.py list
    eval "$(./slot.py env scout-1)"
    ./slot.py run scout-1 -- omp -p "..."
    ./slot.py memory scout-1 set last_task "counting"
    ./slot.py release scout-1 --stop-profile
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
PROFILES = BASE / "profiles"
SLOTS = Path(__file__).resolve().parent / "agents"
LOCK = Path(__file__).resolve().parent / ".slots.lock"
PROFILE_CLI = os.environ.get("CAMOUFOX_PROFILE_CLI", "camoufox-profile")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")

if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from opt.connect import slots as slot_store  # noqa: E402

TOKEN_FILE = "slot.token"

#: Slot token for the command currently running. `daemon()` injects it into
#: every request, so a slot command works under CAMOUFOX_REQUIRE_SLOT=1 without
#: every call site remembering the field.
_SLOT_TOKEN: str = os.environ.get("CF_SLOT_TOKEN", "")


def use_token(token: str) -> None:
    """Use *token* for all daemon requests issued by this process."""
    global _SLOT_TOKEN
    _SLOT_TOKEN = str(token or "")


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def fail(message: str) -> "NoReturn":
    print(f"Fehler: {message}", file=sys.stderr)
    raise SystemExit(1)


def slot_dir(name: str) -> Path:
    return SLOTS / name


def profile_dir(name: str) -> Path:
    return PROFILES / name


def socket_for(profile: str) -> Path:
    return profile_dir(profile) / "session.sock"


def read_slot(name: str) -> dict:
    path = slot_dir(name) / "slot.json"
    if not path.exists():
        fail(f"Slot {name} existiert nicht")
    return json.loads(path.read_text())


def write_slot(name: str, data: dict) -> None:
    path = slot_dir(name) / "slot.json"
    data["updated"] = now()
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def token_path(name: str) -> Path:
    """Private file holding the raw slot token (0600, never in slot.json)."""
    return slot_dir(name) / TOKEN_FILE


def read_token(name: str) -> str:
    """Read the raw slot token from the slot directory; empty if absent."""
    try:
        token = token_path(name).read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return token


def write_private(path: Path, text: str) -> None:
    """Atomically write *text* to *path* with mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(text.encode("utf-8"))
        while view:
            written = os.write(fd, view)
            if written <= 0:  # pragma: no cover - regular files always progress
                raise OSError(f"short write to {temp}")
            view = view[written:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        temp.unlink(missing_ok=True)
        raise
    else:
        os.close(fd)
    os.replace(temp, path)


def slot_contexts(name: str, mode: str) -> list[str]:
    """Context ids the new token may drive.

    A ``context`` slot owns the browser context named after it.  A ``profile``
    slot runs in its own profile daemon whose default context is ``default``;
    the profile itself is the isolation boundary.
    """
    return [name] if mode == "context" else ["default"]


def profile_busy(profile: str, own: str = "") -> str:
    lock = profile_dir(profile) / ".slot"
    if not lock.exists():
        return ""
    try:
        holder = lock.read_text().strip()
    except OSError:
        return ""
    if holder and holder != own:
        slot_file = SLOTS / holder / "slot.json"
        try:
            status = json.loads(slot_file.read_text()).get("status")
        except (OSError, ValueError):
            status = ""
        if status == "active":
            return holder
        # Verwaiste Sperre eines beendeten Slots.
        lock.unlink(missing_ok=True)
    return ""


def free_profiles() -> list[str]:
    names: list[str] = []
    if not PROFILES.is_dir():
        return names
    for child in sorted(PROFILES.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        if (child / "profile").is_dir() and not profile_busy(child.name):
            names.append(child.name)
    return names


def socket_answers(path: Path | str, payload: dict | None = None, timeout: float = 4.0) -> bool:
    """True only if the daemon on this socket answers a probe.

    File checks lie twice: a crashed daemon leaves the socket behind, and a
    shell inside a PID namespace cannot see host processes at all. Never use
    `socket.exists()` or a pid file to decide whether a browser is alive.
    """
    path = Path(path)
    if not path.exists():
        return False
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(timeout)
    try:
        conn.connect(str(path))
        conn.sendall((json.dumps(payload or {"cmd": "probe"}) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
        reply = json.loads(buf.decode().split("\n", 1)[0] or "{}")
    except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return False
    finally:
        conn.close()
    return bool(isinstance(reply, dict) and reply.get("ok"))


def profile_running(profile: str) -> bool:
    return socket_answers(socket_for(profile))


def start_profile(profile: str, headed: bool = False) -> None:
    if profile_running(profile):
        return
    if not profile_dir(profile).is_dir():
        profile_dir(profile).mkdir(parents=True, exist_ok=True)
    print(f"starte Profil {profile} …", flush=True)
    env = os.environ.copy()
    if headed:
        env["CAMOUFOX_HEADLESS"] = "0"
    result = subprocess.run(
        [PROFILE_CLI, profile, "start"],
        text=True,
        capture_output=True,
        env=env,
    )
    if result.returncode != 0 or not profile_running(profile):
        fail(
            f"Profil {profile} startet nicht: "
            f"{(result.stderr or result.stdout).strip()[:500]}"
        )
    print((result.stdout or "").strip(), flush=True)


def stop_profile(profile: str) -> None:
    if not profile_dir(profile).is_dir():
        return
    result = subprocess.run(
        [PROFILE_CLI, profile, "stop"], text=True, capture_output=True
    )
    if result.returncode != 0:
        print(f"Profil {profile} stop: {(result.stderr or result.stdout).strip()[:300]}")


def profile_daemon(profile: str, payload: dict, timeout: float = 30.0) -> dict:
    path = socket_for(profile)
    if not path.exists():
        fail(f"Profil-Daemon {profile} läuft nicht")
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(timeout)
    try:
        conn.connect(str(path))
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
        parsed = json.loads(buf.decode().split("\n", 1)[0] or "{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        fail("Profil-Daemon antwortet unlesbar")
    return parsed if isinstance(parsed, dict) else {}


def detect_challenge(profile: str) -> dict:
    pages = profile_daemon(profile, {"cmd": "list"}, timeout=8).get("pages") or []
    if not pages:
        return {}
    pid = int(pages[-1]["id"])
    return profile_daemon(
        profile,
        {"cmd": "solve", "id": pid, "detect": True},
        timeout=15,
    )


def solve_headed(data: dict, timeout_s: float = 600.0) -> dict:
    """Headless war nicht loesbar: headed starten, Seite oeffnen, auf Mensch warten."""
    profile = data["profile"]
    detected = detect_challenge(profile)
    url = str(detected.get("url") or "")
    markers = detected.get("detected") or []
    if not markers:
        return {"ok": True, "solved": True, "note": "keine Challenge"}
    print(
        f"Challenge erkannt ({', '.join(markers)}); starte {profile} sichtbar",
        flush=True,
    )
    stop_profile(profile)
    start_profile(profile, headed=True)
    page_id = None
    if url:
        opened = profile_daemon(profile, {"cmd": "open", "url": url}, timeout=60)
        if opened.get("ok") and isinstance(opened.get("id"), int):
            page_id = opened["id"]
    if page_id is None:
        pages = profile_daemon(profile, {"cmd": "list"}, timeout=10).get("pages") or []
        if not pages:
            fail("Keine Seite zum Lösen der Challenge")
        page_id = int(pages[-1]["id"])
    result = profile_daemon(
        profile,
        {"cmd": "solve", "id": page_id, "timeout_s": timeout_s},
        timeout=timeout_s + 30,
    )
    if result.get("solved"):
        print("Challenge gelöst; Browser bleibt sichtbar für diesen Lauf.", flush=True)
    else:
        print(f"Challenge nicht gelöst: {result.get('error')}", file=sys.stderr)
    return result


def challenge_watch(data: dict, stop: threading.Event) -> None:
    """Läuft neben dem Agenten: headless beobachten, bei Captcha einmal headed werden."""
    profile = data.get("profile") or ""
    if not profile:
        return
    while not stop.wait(2.0):
        try:
            detected = detect_challenge(profile)
        except SystemExit:
            continue
        if not detected.get("detected"):
            continue
        if not detected.get("headless", True):
            continue
        solve_headed(data)
        return


def lock_slot(fn):
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with LOCK.open("w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            return fn()
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def memory_init(path: Path) -> None:
    with sqlite3.connect(path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS notes (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL,
              updated TEXT NOT NULL
            )
            """
        )


def memory_command(slot: str, action: str, key: str = "", value: str = "") -> None:
    data = read_slot(slot)
    path = Path(data["memory"])
    memory_init(path)
    with sqlite3.connect(path) as conn:
        if action == "set":
            if not key:
                fail("key fehlt")
            if not value and not sys.stdin.isatty():
                value = sys.stdin.read().strip()
            if not value:
                fail("value fehlt")
            conn.execute(
                "INSERT INTO notes (key, value, updated) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
                (key, value, now()),
            )
            print(f"{key} gespeichert")
        elif action == "get":
            row = conn.execute("SELECT value FROM notes WHERE key = ?", (key,)).fetchone()
            if row is None:
                raise SystemExit(2)
            print(row[0])
        elif action == "list":
            rows = conn.execute("SELECT key, value, updated FROM notes ORDER BY key").fetchall()
            for item in rows:
                print(f"{item[0]}\t{item[2]}\t{item[1]}")
        else:
            fail(f"unbekannte Aktion {action}")


SOCK_MAIN = Path(
    os.environ.get("CF_SOCK")
    or BASE / "opt/connect/session/session.sock"
)


def daemon(payload: dict, timeout: float = 30.0) -> dict:
    if not SOCK_MAIN.exists():
        fail(f"Daemon-Socket fehlt: {SOCK_MAIN}")
    if _SLOT_TOKEN and "slot_token" not in payload:
        payload = {**payload, "slot_token": _SLOT_TOKEN}
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(timeout)
    try:
        conn.connect(str(SOCK_MAIN))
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
        parsed = json.loads(buf.decode().split("\n", 1)[0] or "{}")
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        fail(f"Daemon-Antwort unlesbar: {exc}")
    return parsed if isinstance(parsed, dict) else {}


def context_ids() -> set[str]:
    if not SOCK_MAIN.exists():
        return set()
    try:
        result = daemon({"cmd": "sessions"}, timeout=8)
    except SystemExit:
        return set()
    return {
        str(item.get("id"))
        for item in result.get("sessions") or []
        if isinstance(item, dict)
    }


def close_context(name: str) -> None:
    if name not in context_ids():
        return
    result = daemon({"cmd": "session-close", "session_id": name}, timeout=20)
    if not result.get("ok"):
        print(f"Kontext {name} close: {result.get('error')}", file=sys.stderr)


def seed_cookies(profile: str) -> list[dict]:
    path = profile_dir(profile) / "cookies.json"
    if not path.exists():
        return []
    try:
        jar = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Seed-Cookies {path} unlesbar: {exc}", file=sys.stderr)
        return []
    if not isinstance(jar, list):
        return []
    allowed = ("name", "value", "domain", "path", "expires", "httpOnly", "secure", "sameSite")
    cookies = []
    for item in jar:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        if not item.get("domain") and not item.get("url"):
            continue
        cookies.append({key: item[key] for key in allowed if key in item})
    return cookies


def create_context(name: str, profile: str, seed: bool = True) -> None:
    payload = {"cmd": "session-create", "id": name, "name": name}
    if profile and seed:
        cookies = seed_cookies(profile)
        if cookies:
            payload["cookies"] = cookies
    result = daemon(payload, timeout=30)
    if not result.get("ok"):
        error = str(result.get("error") or "unbekannt")
        if "unknown cmd" in error:
            error += " — Daemon neu starten (Branch feat/multi-context)"
        fail(f"Kontext {name} nicht angelegt: {error}")


def guard_bind(account: str, context: str) -> str:
    """Bind a guard account to this slot's context. Browser profile stays optional."""
    if not account:
        return ""
    cli = Path(__file__).resolve().parent / "session_guard.py"
    env = os.environ.copy()
    base = [sys.executable, str(cli)]
    bound = subprocess.run(
        base + ["bind-context", "--account", account, "--context", context],
        capture_output=True, text=True, env=env, timeout=20,
    )
    if bound.returncode == 0:
        return "bound"
    registered = subprocess.run(
        base + ["register", "--account", account, "--context", context],
        capture_output=True, text=True, env=env, timeout=20,
    )
    return "registered" if registered.returncode == 0 else ""


def cmd_alloc(args: argparse.Namespace) -> None:
    def body() -> None:
        name = args.name
        if not NAME.fullmatch(name):
            fail("Name: 2–32 Zeichen, a-z, 0-9, Bindestrich")
        directory = slot_dir(name)
        existing_path = directory / "slot.json"
        existing = json.loads(existing_path.read_text()) if existing_path.exists() else {}
        if existing:
            if existing.get("status") == "active":
                fail(f"Slot {name} ist aktiv; erst release")
            if not args.reuse:
                fail(f"Slot {name} existiert; mit --reuse weiterverwenden")
        mode = args.mode or existing.get("mode") or "context"
        model = args.model
        if not model:
            fail("--model fehlt (z. B. agent, scout)")
        profile = args.profile or existing.get("profile") or ""
        account = getattr(args, "account", "") or existing.get("account") or ""

        # The token must exist *before* session-create: with
        # CAMOUFOX_REQUIRE_SLOT=1 the daemon refuses a create without one.
        try:
            token = slot_store.add_slot(name, profile, slot_contexts(name, mode))
        except slot_store.SlotsError as exc:
            fail(f"Slot-Token nicht angelegt: {exc}")
        use_token(token)

        if mode == "context":
            if profile and not profile_dir(profile).is_dir():
                fail(f"Seed-Profil {profile} fehlt")
            if name in context_ids():
                close_context(name)
            try:
                create_context(name, profile, seed=not bool(existing))
            except BaseException:
                # Never leave a live token without a slot that references it.
                with contextlib.suppress(slot_store.SlotsError):
                    slot_store.remove_slot(name)
                raise
            socket_path = str(SOCK_MAIN)
        else:
            if profile:
                if not profile_dir(profile).is_dir():
                    profile_dir(profile).mkdir(parents=True, exist_ok=True)
                    print(f"neues Profil {profile} angelegt", flush=True)
                holder = profile_busy(profile, own=name)
                if holder:
                    fail(f"Profil {profile} gehoert bereits Slot {holder}")
            else:
                free = free_profiles()
                if not free:
                    fail("Kein freies Profil. Neues anlegen: --profile <neu>")
                profile = free[0]
            (profile_dir(profile) / ".slot").write_text(name + "\n")
            try:
                start_profile(profile, headed=args.headed)
            except SystemExit:
                (profile_dir(profile) / ".slot").unlink(missing_ok=True)
                raise
            socket_path = str(socket_for(profile))

        directory.mkdir(parents=True, exist_ok=True)
        for sub in ("workspace", "sessions", "artifacts"):
            (directory / sub).mkdir(exist_ok=True)
        memory = directory / "memory.sqlite"
        memory_init(memory)
        data = {
            "name": name,
            "model": model,
            "mode": mode,
            "session": name if mode == "context" else "",
            "profile": profile,
            "socket": socket_path,
            "workspace": str(directory / "workspace"),
            "sessions": str(directory / "sessions"),
            "artifacts": str(directory / "artifacts"),
            "memory": str(memory),
            "status": "active",
            "headed": bool(args.headed) if mode == "profile" else False,
            "created": existing.get("created") or now(),
        }
        # The daemon binds capabilities to this token, not to session_id.
        # Only the hash goes into the shared registry and slot.json; the raw
        # token lives exclusively in the slot's private 0600 files.
        data["slot_token_hash"] = slot_store.hash_token(token)
        if account:
            data["account"] = account
        try:
            write_slot(name, data)
            write_private(token_path(name), token + "\n")
            write_private(directory / ".env", env_text(data, token) + "\n")
        except BaseException:
            # Never leave a live token without a slot that references it.
            try:
                slot_store.remove_slot(name)
            except slot_store.SlotsError:
                pass
            token_path(name).unlink(missing_ok=True)
            raise
        if mode == "context" and getattr(args, "account", ""):
            result = guard_bind(args.account, name)
            if result:
                print(f"Guard: {args.account} -> Kontext {name} ({result})")
            else:
                print(
                    f"Guard: {args.account} nicht gebunden (siehe session_guard.py status)",
                    file=sys.stderr,
                )
        print(
            f"Slot {name}: Modell {model}, "
            + (f"Kontext {name}" if mode == "context" else f"Profil {profile}")
        )
        if profile and mode == "context":
            print(f"Seed-Profil: {profile}")
        if mode == "profile":
            print(f"Browser: {'sichtbar (HITL)' if data.get('headed') else 'headless'}")
        print(f"Socket: {data['socket']}")
        print(f"Memory: {data['memory']}")
        print(f"Workspace: {data['workspace']}")
        print('Aktivieren: eval "$(slot.py env ' + name + ')"')

    lock_slot(body)


def cmd_resume(args: argparse.Namespace) -> None:
    args.reuse = True
    data = read_slot(args.name)
    args.model = data["model"]
    args.mode = data.get("mode") or "context"
    args.profile = data.get("profile") or ""
    args.headed = bool(data.get("headed"))
    cmd_alloc(args)


def env_text(data: dict, token: str = "") -> str:
    mode = data.get("mode") or "context"
    values = {
        "CF_SOCK": data["socket"],
        "CF_SLOT_NAME": data["name"],
        "AGENT_SLOT": data["name"],
        "AGENT_MODEL": data["model"],
        "AGENT_HOME": str(slot_dir(data["name"])),
        "AGENT_MEMORY": data["memory"],
        "AGENT_WORKSPACE": data["workspace"],
        "MONITOR_URL": "http://127.0.0.1:8788",
        "PYTHONPATH": os.pathsep.join(
            item
            for item in (
                str(Path(os.environ.get("CAMOUFOX_HOME")
                         or Path.home() / ".local/share/camoufox-mcp") / "monitor"),
                os.environ.get("PYTHONPATH", ""),
            )
            if item
        ),
    }
    if token:
        values["CF_SLOT_TOKEN"] = token
    if data.get("account"):
        values["CF_ACCOUNT"] = str(data["account"])
    if mode == "context":
        values["CF_SESSION"] = data.get("session") or data["name"]
        values["AGENT_SESSION"] = values["CF_SESSION"]
        if data.get("profile"):
            values["AGENT_PROFILE"] = data["profile"]
    else:
        values["CF_PROFILE"] = data["profile"]
        values["AGENT_PROFILE"] = data["profile"]
        values["CAMOUFOX_SESSION_DIR"] = str(profile_dir(data["profile"]))
    return "\n".join(f"export {key}={json.dumps(value)}" for key, value in values.items())


def cmd_env(args: argparse.Namespace) -> None:
    data = read_slot(args.name)
    token = read_token(args.name)
    if not token:
        print(
            f"Warnung: Slot {args.name} hat keinen Token (vor der Token-Bindung "
            "angelegt); neu allokieren mit --reuse",
            file=sys.stderr,
        )
    print(env_text(data, token))


def cmd_show(args: argparse.Namespace) -> None:
    data = read_slot(args.name)
    print(json.dumps(data, indent=2, ensure_ascii=False))


def cmd_list(args: argparse.Namespace) -> None:
    if not SLOTS.is_dir():
        return
    live_contexts = context_ids()
    print(f"{'SLOT':<16} {'MODELL':<10} {'MODUS':<8} {'PROFIL':<10} {'STATUS':<9} TARGET")
    for directory in sorted(SLOTS.iterdir()):
        path = directory / "slot.json"
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text())
        except ValueError:
            continue
        target = data.get("profile") or ""
        if (data.get("mode") or "context") == "context":
            ready = "yes" if data["name"] in live_contexts else "no"
        else:
            ready = "yes" if socket_answers(data["socket"]) else "no"
        print(
            f"{data['name']:<16} {data['model']:<10} {data.get('mode', 'context'):<8} "
            f"{target:<10} {data['status']:<9} {ready} {data['socket']}"
        )


def cmd_release(args: argparse.Namespace) -> None:
    def body() -> None:
        data = read_slot(args.name)
        mode = data.get("mode") or "context"
        # Closing the context is a slot command: send this slot's token.
        use_token(read_token(args.name))
        if mode == "context":
            close_context(args.name)
        else:
            lock = profile_dir(data["profile"]) / ".slot"
            try:
                if lock.read_text().strip() == args.name:
                    lock.unlink()
            except OSError:
                pass
            if args.stop_profile:
                stop_profile(data["profile"])
        # Release revokes the capability before the slot is marked released:
        # a token that survives release would keep working forever.
        try:
            slot_store.remove_slot(args.name)
        except slot_store.SlotsError as exc:
            fail(f"Slot-Token nicht entfernt: {exc}")
        token_path(args.name).unlink(missing_ok=True)
        data.pop("slot_token_hash", None)
        data["status"] = "released"
        write_slot(args.name, data)
        print(f"Slot {args.name} freigegeben ({mode})")
        if args.purge:
            shutil.rmtree(slot_dir(args.name), ignore_errors=True)
            print(f"Slot {args.name} geloescht")

    lock_slot(body)


def cmd_solve(args: argparse.Namespace) -> None:
    data = read_slot(args.name)
    if (data.get("mode") or "context") != "profile":
        fail("solve ist nur für Profil-Slots (eigener Browser) gedacht")
    if not profile_running(data["profile"]):
        start_profile(data["profile"], headed=False)
    result = solve_headed(data, timeout_s=args.timeout)
    print(json.dumps(result, ensure_ascii=False))
    if not result.get("solved"):
        raise SystemExit(1)


def cmd_run(args: argparse.Namespace) -> None:
    data = read_slot(args.name)
    if data["status"] != "active":
        fail(f"Slot {args.name} ist nicht aktiv (status {data['status']})")
    mode = data.get("mode") or "context"
    if mode == "context":
        if args.name not in context_ids():
            create_context(args.name, data.get("profile") or "", seed=False)
    else:
        start_profile(data["profile"], headed=bool(data.get("headed")))
    env = os.environ.copy()
    for line in env_text(data, read_token(args.name)).splitlines():
        key, value = line.removeprefix("export ").split("=", 1)
        env[key] = json.loads(value)
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        fail("Kommando fehlt: slot.py run <name> -- <kommando>")
    print(
        f"Slot {args.name} | Modell {data['model']} | "
        + (f"Kontext {args.name}" if mode == "context" else f"Profil {data['profile']}"),
        flush=True,
    )
    stop_watch = threading.Event()
    watcher = None
    if mode == "profile":
        watcher = threading.Thread(
            target=challenge_watch,
            args=(data, stop_watch),
            name="challenge-watch",
            daemon=True,
        )
        watcher.start()
    try:
        result = subprocess.run(command, cwd=data["workspace"], env=env)
    finally:
        stop_watch.set()
    raise SystemExit(result.returncode)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Agent-Slots: eigener Browser-Kontext oder Profil, eigener Speicher"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    alloc = sub.add_parser("alloc", help="Slot anlegen")
    alloc.add_argument("--name", required=True)
    alloc.add_argument("--model", required=True)
    alloc.add_argument("--profile", default="")
    alloc.add_argument("--mode", choices=("context", "profile"), default=None,
                       help="Standard ist context (ein Browser, eigener Cookie-Jar); "
                            "profile nur wenn ein eigener Fingerprint/Browser noetig ist")
    alloc.add_argument("--account", default="",
                       help="Guard-Konto an den Slot-Kontext binden (z. B. example:main)")
    alloc.add_argument("--headed", action="store_true", help="Profil-Browser sichtbar starten (HITL)")
    alloc.add_argument("--reuse", action="store_true")

    resume = sub.add_parser("resume", help="bestehenden Slot wieder aktivieren")
    resume.add_argument("name")

    sub.add_parser("list", help="Slots anzeigen")

    show = sub.add_parser("show", help="Slot als JSON")
    show.add_argument("name")

    envp = sub.add_parser("env", help="Export-Zeilen ausgeben")
    envp.add_argument("name")

    solve = sub.add_parser("solve", help="Challenge headless erkennen und headed loesen")
    solve.add_argument("name")
    solve.add_argument("--timeout", type=float, default=600.0)

    run = sub.add_parser("run", help="Kommando im Slot ausfuehren")
    run.add_argument("name")
    run.add_argument("command", nargs=argparse.REMAINDER)

    release = sub.add_parser("release", help="Slot freigeben")
    release.add_argument("name")
    release.add_argument("--stop-profile", action="store_true")
    release.add_argument("--purge", action="store_true")

    memory = sub.add_parser("memory", help="Slot-Memory lesen/schreiben")
    memory.add_argument("name")
    memory.add_argument("action", choices=("set", "get", "list"))
    memory.add_argument("key", nargs="?", default="")
    memory.add_argument("value", nargs="?", default="")

    args = parser.parse_args()
    handlers = {
        "alloc": cmd_alloc,
        "resume": cmd_resume,
        "list": cmd_list,
        "show": cmd_show,
        "env": cmd_env,
        "run": cmd_run,
        "solve": cmd_solve,
        "release": cmd_release,
        "memory": lambda a: memory_command(a.name, a.action, a.key, a.value),
    }
    handlers[args.cmd](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
