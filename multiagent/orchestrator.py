#!/usr/bin/env python3
"""Gemischte Agent-Slots aus JSON starten, ohne slot.py oder den Daemon anzufassen.

up:    python3 slot.py alloc, Umgebung aus slot.py env, Kommando im Workspace.
down:  SIGTERM, nach 5 s SIGKILL, danach slot.py release.
status: Slot-Status (slot.py show) und ob die gespeicherte PID lebt.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import NoReturn

HERE = Path(__file__).resolve().parent
SLOT_PY = HERE / "slot.py"
STATE_PATH = HERE / ".orchestrator.json"
def _monitor_path() -> Path:
    """Monitor dir for this run: $CAMOUFOX_HOME, the tree this file lives in, or
    the default install. The checkout works without any environment set."""
    env = os.environ.get("CAMOUFOX_HOME")
    candidates = ([Path(env) / "monitor"] if env else []) + [
        HERE.parent / "monitor",
        Path.home() / ".local/share/camoufox-mcp" / "monitor",
    ]
    for candidate in candidates:
        if (candidate / "agent_client.py").is_file():
            return candidate
    return HERE.parent / "monitor"


MONITOR_PATH = str(_monitor_path())
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
MODES = ("context", "profile")
FIELDS = ("name", "model", "mode", "profile", "command", "register")
KILL_WAIT_S = 5.0


def fail(message: str) -> NoReturn:
    print(f"Fehler: {message}", file=sys.stderr)
    raise SystemExit(1)


def announce(dry_run: bool, message: str) -> None:
    print(("plan: " if dry_run else "run: ") + message)


def read_json(path: Path) -> object:
    if not path.is_file():
        print(f"Fehler: Datei fehlt: {path}", file=sys.stderr)
        raise SystemExit(1)
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        print(f"Fehler: kein JSON: {path} ({exc})", file=sys.stderr)
        raise SystemExit(1) from exc


def load_config(path: Path) -> list[dict]:
    raw = read_json(path)
    agents: object = raw.get("agents") if isinstance(raw, dict) else raw
    if not isinstance(agents, list) or not agents:
        print(
            'Fehler: Config braucht eine nichtleere Liste (oder {"agents": [...]})',
            file=sys.stderr,
        )
        raise SystemExit(1)
    seen: set[str] = set()
    entries: list[dict] = []
    for index, entry in enumerate(agents, 1):
        if not isinstance(entry, dict):
            fail(f"Eintrag {index} ist kein Objekt")
        missing = [field for field in FIELDS if field not in entry]
        if missing:
            fail(f"Eintrag {index}: Felder fehlen: {', '.join(missing)}")
        name = entry["name"]
        if not isinstance(name, str) or not NAME.fullmatch(name):
            fail(f"Eintrag {index}: Name ungültig ({name!r}); 2–32 Zeichen, a-z, 0-9, Bindestrich")
        if name in seen:
            fail(f"Name doppelt: {name}")
        seen.add(name)
        model = entry["model"]
        if not isinstance(model, str) or not model.strip():
            fail(f"{name}: model fehlt")
        mode = entry["mode"]
        if mode not in MODES:
            fail(f"{name}: mode muss context oder profile sein, nicht {mode!r}")
        profile = entry["profile"]
        if not isinstance(profile, str):
            fail(f"{name}: profile muss ein String sein (leer erlaubt)")
        command = entry["command"]
        if (
            not isinstance(command, list)
            or not command
            or not all(isinstance(part, str) and part for part in command)
        ):
            fail(f"{name}: command muss eine nichtleere Liste von Strings sein")
        register = entry["register"]
        if not isinstance(register, bool):
            fail(f"{name}: register muss true oder false sein")
        entries.append(
            {
                "name": name,
                "model": model,
                "mode": mode,
                "profile": profile,
                "command": list(command),
                "register": register,
            }
        )
    return entries


def load_state() -> dict:
    if not STATE_PATH.is_file():
        return {"agents": {}}
    data = read_json(STATE_PATH)
    if not isinstance(data, dict):
        print(f"Fehler: State kein Objekt: {STATE_PATH}", file=sys.stderr)
        raise SystemExit(1)
    agents = data.get("agents")
    if not isinstance(agents, dict):
        data["agents"] = {}
    return data


def save_state(state: dict) -> None:
    STATE_PATH.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n")


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def recorded_pid(state: dict, name: str) -> int:
    entry = state.get("agents", {}).get(name) or {}
    pid = entry.get("pid") or 0
    return pid if isinstance(pid, int) else 0


def parse_exports(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if not line.startswith("export ") or "=" not in line:
            print(f"Fehler: slot.py env Zeile {lineno} nicht parsebar: {line}", file=sys.stderr)
            raise SystemExit(1)
        key, value = line.removeprefix("export ").split("=", 1)
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            print(f"Fehler: slot.py env: Wert von {key} ist kein JSON ({exc})", file=sys.stderr)
            raise SystemExit(1) from exc
        if not isinstance(parsed, str):
            fail(f"slot.py env: {key} ist kein String")
        env[key] = parsed
    if "AGENT_WORKSPACE" not in env:
        fail("slot.py env ohne AGENT_WORKSPACE")
    return env


def slot_argv(*args: str) -> list[str]:
    return ["python3", str(SLOT_PY), *args]


def slot_exists(name: str) -> bool:
    """True when slot.py knows a slot directory for *name* (active or released)."""
    return show_slot(name)[0] != "fehlt"


def alloc_argv(entry: dict) -> list[str]:
    argv = ["alloc", "--name", entry["name"], "--model", entry["model"], "--mode", entry["mode"]]
    if entry["profile"]:
        argv.extend(["--profile", entry["profile"]])
    # `down` releases a slot but keeps its directory; a second `up` must reuse
    # it instead of failing with "Slot existiert".
    if slot_exists(entry["name"]):
        argv.append("--reuse")
    return slot_argv(*argv)


def child_argv(entry: dict) -> list[str]:
    command = list(entry["command"])
    if not entry["register"]:
        return command
    return [sys.executable, str(Path(__file__).resolve()), "--monitor-wrap", "--", *command]


def run_slot(argv: list[str], dry_run: bool) -> subprocess.CompletedProcess[str] | None:
    announce(dry_run, shlex.join(argv))
    if dry_run:
        return None
    result = subprocess.run(argv, text=True, capture_output=True)
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.returncode != 0:
        if result.stderr:
            print(result.stderr, file=sys.stderr, end="" if result.stderr.endswith("\n") else "\n")
        fail(f"{shlex.join(argv)} exit {result.returncode}")
    return result


def release_slot(name: str, dry_run: bool, mode: str = "context") -> bool:
    argv = slot_argv("release", name)
    if mode == "profile":
        argv.append("--stop-profile")
    announce(dry_run, shlex.join(argv))
    if dry_run:
        return True
    result = subprocess.run(argv, text=True, capture_output=True)
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.returncode != 0:
        if result.stderr:
            print(result.stderr, file=sys.stderr, end="" if result.stderr.endswith("\n") else "\n")
        print(f"Fehler: release {name} exit {result.returncode}", file=sys.stderr)
        return False
    return True


def show_slot(name: str) -> tuple[str, str]:
    result = subprocess.run(slot_argv("show", name), text=True, capture_output=True)
    if result.returncode != 0:
        return "fehlt", ""
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return "unlesbar", ""
    if not isinstance(data, dict):
        return "unlesbar", ""
    status = str(data.get("status") or "?")
    mode = str(data.get("mode") or "")
    return status, mode


def remember(name: str, payload: dict) -> None:
    state = load_state()
    state.setdefault("agents", {})[name] = payload
    save_state(state)


def forget(name: str) -> None:
    state = load_state()
    agents = state.setdefault("agents", {})
    agents.pop(name, None)
    save_state(state)


def cmd_up(entries: list[dict], dry_run: bool) -> int:
    state = load_state()
    for entry in entries:
        name = entry["name"]
        pid = recorded_pid(state, name)
        if pid and pid_alive(pid):
            fail(f"{name} läuft bereits (PID {pid}); erst down")
        run_slot(alloc_argv(entry), dry_run)
        env_argv = slot_argv("env", name)
        announce(dry_run, shlex.join(env_argv))
        argv = child_argv(entry)
        if dry_run:
            announce(dry_run, f"{name} cwd=$AGENT_WORKSPACE {shlex.join(argv)}")
            announce(dry_run, f"{name} PID -> {STATE_PATH}")
            continue
        result = subprocess.run(env_argv, text=True, capture_output=True)
        if result.returncode != 0:
            if result.stderr:
                print(result.stderr, file=sys.stderr, end="" if result.stderr.endswith("\n") else "\n")
            release_slot(name, dry_run=False, mode=entry["mode"])
            fail(f"slot.py env {name} exit {result.returncode}")
        try:
            slot_env = parse_exports(result.stdout)
        except SystemExit:
            release_slot(name, dry_run=False, mode=entry["mode"])
            raise
        workspace = slot_env["AGENT_WORKSPACE"]
        if not Path(workspace).is_dir():
            release_slot(name, dry_run=False, mode=entry["mode"])
            fail(f"{name}: Workspace fehlt: {workspace}")
        env = os.environ.copy()
        env.update(slot_env)
        announce(False, f"{name} cwd={workspace} {shlex.join(argv)}")
        try:
            proc = subprocess.Popen(
                argv,
                cwd=workspace,
                env=env,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            release_slot(name, dry_run=False, mode=entry["mode"])
            fail(f"{name}: Start fehlgeschlagen: {exc}")
        remember(
            name,
            {
                "pid": proc.pid,
                "command": entry["command"],
                "register": entry["register"],
                "mode": entry["mode"],
                "model": entry["model"],
                "profile": entry["profile"],
                "workspace": workspace,
                "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
        )
        print(f"{name}: PID {proc.pid}{' (Monitor-Wrapper)' if entry['register'] else ''}")
    return 0


def terminate_pid(pid: int, dry_run: bool, name: str) -> None:
    label = f"PID {pid}" if pid else "PID aus " + str(STATE_PATH)
    announce(dry_run, f"{name} SIGTERM {label}, nach {KILL_WAIT_S:.0f}s SIGKILL")
    if dry_run or pid <= 0:
        return
    if not pid_alive(pid):
        print(f"{name}: PID {pid} bereits tot")
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        print(f"{name}: PID {pid} bereits tot")
        return
    except PermissionError as exc:
        print(f"Fehler: {name} SIGTERM {pid}: {exc}", file=sys.stderr)
        return
    deadline = time.monotonic() + KILL_WAIT_S
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            print(f"{name}: PID {pid} nach SIGTERM beendet")
            return
        time.sleep(0.1)
    if not pid_alive(pid):
        print(f"{name}: PID {pid} nach SIGTERM beendet")
        return
    try:
        # Session-Leader (start_new_session): SIGKILL der Gruppe, sonst bleibt das Kind.
        if os.getpgid(pid) == pid:
            os.killpg(pid, signal.SIGKILL)
        else:
            os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        print(f"{name}: PID {pid} nach SIGTERM beendet")
        return
    except PermissionError as exc:
        print(f"Fehler: {name} SIGKILL {pid}: {exc}", file=sys.stderr)
        return
    time.sleep(0.1)
    if pid_alive(pid):
        print(f"Fehler: {name} PID {pid} lebt nach SIGKILL", file=sys.stderr)
    else:
        print(f"{name}: PID {pid} nach SIGKILL beendet")


def cmd_down(entries: list[dict], dry_run: bool) -> int:
    state = load_state()
    failed = False
    for entry in entries:
        name = entry["name"]
        pid = recorded_pid(state, name)
        terminate_pid(pid, dry_run, name)
        if not release_slot(name, dry_run, entry["mode"]):
            failed = True
        if dry_run:
            continue
        if pid_alive(pid):
            print(f"Fehler: {name} PID {pid} lebt, State behalten", file=sys.stderr)
            failed = True
            continue
        forget(name)
    return 1 if failed else 0


def cmd_status(entries: list[dict], dry_run: bool) -> int:
    state = load_state()
    if dry_run:
        for entry in entries:
            name = entry["name"]
            announce(True, shlex.join(slot_argv("show", name)))
            announce(True, f"{name} PID-Check in {STATE_PATH} via os.kill(pid, 0)")
        return 0
    print(
        f"{'NAME':<16} {'MODE':<8} {'MODEL':<10} {'PROFIL':<10} "
        f"{'SLOT':<10} {'PID':>8} {'LEBT':<5} WRAPPER"
    )
    for entry in entries:
        name = entry["name"]
        slot_status, slot_mode = show_slot(name)
        mode = slot_mode or entry["mode"]
        pid = recorded_pid(state, name)
        alive = "ja" if pid and pid_alive(pid) else "nein"
        recorded = state.get("agents", {}).get(name) or {}
        wrapper = "ja" if recorded.get("register") else "nein"
        profile = entry["profile"] or "-"
        print(
            f"{name:<16} {mode:<8} {entry['model']:<10} {profile:<10} "
            f"{slot_status:<10} {pid or '-':>8} {alive:<5} {wrapper}"
        )
    return 0


def monitor_wrap(command: list[str]) -> int:
    """Registriert MonitorAgent, startet command, hält den Heartbeat, trägt im finally aus."""
    if not command:
        print("Fehler: --monitor-wrap ohne Kommando", file=sys.stderr)
        return 2
    sys.path.insert(0, MONITOR_PATH)
    try:
        agent_client = importlib.import_module("agent_client")
    except ImportError as exc:
        print(f"Fehler: MonitorAgent nicht importierbar ({MONITOR_PATH}): {exc}", file=sys.stderr)
        return 1
    monitor_agent = agent_client.MonitorAgent

    name = os.environ.get("AGENT_SLOT") or "orchestrator"
    agent = monitor_agent(name, kind="ai-agent", meta={"role": "orchestrator"})
    proc: subprocess.Popen[bytes] | None = None
    stop = threading.Event()
    caught = 0

    def _on_signal(signum: int, _frame: object) -> None:
        nonlocal caught
        caught = signum
        stop.set()
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    rc = 1
    try:
        try:
            agent.register()
        except RuntimeError as exc:
            print(f"Monitor nicht erreichbar: {exc}", file=sys.stderr)
        proc = subprocess.Popen(command, env=os.environ.copy())
        if agent.id:
            try:
                agent.script(Path(command[0]).name or name, pid=proc.pid, path=command[0])
            except RuntimeError as exc:
                print(f"Skriptmeldung fehlgeschlagen: {exc}", file=sys.stderr)
        while True:
            try:
                rc = proc.wait(timeout=1)
                break
            except subprocess.TimeoutExpired:
                if stop.is_set():
                    break
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=2)
        try:
            agent.close()
        except RuntimeError as exc:
            print(f"Austragen fehlgeschlagen: {exc}", file=sys.stderr)
    if caught:
        return 128 + caught
    return rc


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--monitor-wrap":
        if "--" not in argv:
            print("Fehler: --monitor-wrap erwartet -- <kommando>", file=sys.stderr)
            return 2
        return monitor_wrap(argv[argv.index("--") + 1 :])

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", required=True, type=Path)
    common.add_argument("--dry-run", action="store_true", help="nur geplante Aktionen ausgeben")

    parser = argparse.ArgumentParser(
        description="Slots aus JSON allokieren, Kommandos starten, PIDs stoppen. slot.py bleibt unverändert."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("up", parents=[common], help="alloc, env, Kommando im Workspace starten")
    sub.add_parser("down", parents=[common], help="PID beenden und Slot freigeben")
    sub.add_parser("status", parents=[common], help="Slot-Status und PID")
    args = parser.parse_args(argv)
    entries = load_config(args.config)
    if args.cmd == "up":
        return cmd_up(entries, args.dry_run)
    if args.cmd == "down":
        return cmd_down(entries, args.dry_run)
    return cmd_status(entries, args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
