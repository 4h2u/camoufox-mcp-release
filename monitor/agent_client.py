#!/usr/bin/env python3
"""Kleiner Client fuer die Camoufox-Monitor-Registry.

Jeder Agent traegt sich mit eindeutigem Namen und Aufgabenbeschreibung ein,
haelt sich per Heartbeat online und traegt sich beim Beenden wieder aus.
Skripte werden mit Name, PID und Pfad gemeldet.

    from agent_client import MonitorAgent

    agent = MonitorAgent(
        "scout-1",
        task="Naechste ganze Zahl im Counting-Channel schreiben",
        kind="ai-agent",
    )
    agent.register()
    try:
        agent.script("example-watch", pid=1234)
        agent.set_task("Wartet auf die naechste Zahl")
        ...                     # Arbeit
    finally:
        agent.close()           # traegt aus und beendet den Heartbeat

Als eigenstaendiges Programm:

    python3 agent_client.py --name scout-1 --task "Counting-Channel"
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
import urllib.error
import urllib.request

BASE = os.environ.get("MONITOR_URL", "http://127.0.0.1:8788").rstrip("/")


class MonitorAgent:
    def __init__(
        self,
        name: str,
        *,
        task: str = "",
        kind: str = "agent",
        pid: int | None = None,
        meta: dict | None = None,
        base: str = BASE,
        heartbeat_s: float = 5.0,
    ) -> None:
        self.name = name.strip()
        self.task = task.strip()
        self.kind = kind
        self.pid = pid if pid is not None else os.getpid()
        self.meta = dict(meta or {})
        if not self.task:
            self.task = str(self.meta.get("task") or self.meta.get("role") or name).strip()
        for env, key in (
            ("AGENT_SLOT", "slot"),
            ("AGENT_MODEL", "model"),
            ("AGENT_PROFILE", "profile"),
            ("CF_PROFILE", "profile"),
            ("CF_SESSION", "session"),
            ("AGENT_SESSION", "session"),
        ):
            value = os.environ.get(env)
            if value:
                self.meta.setdefault(key, value)
        self.base = base.rstrip("/")
        self.heartbeat_s = max(1.0, heartbeat_s)
        self.id = ""
        self.token = ""
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- HTTP ------------------------------------------------------------
    def _call(self, path: str, payload: dict, timeout: float = 5.0) -> dict:
        raw = json.dumps(payload).encode()
        request = urllib.request.Request(
            f"{self.base}{path}",
            data=raw,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            try:
                data = json.loads(exc.read().decode() or "{}")
            except (ValueError, OSError):
                data = {}
            raise RuntimeError(data.get("error") or f"HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise RuntimeError(f"Monitor nicht erreichbar: {exc}") from exc
        if not data.get("ok"):
            raise RuntimeError(data.get("error") or "Monitor lehnt ab")
        return data

    # -- Lifecycle -------------------------------------------------------
    def register(self) -> "MonitorAgent":
        data = self._call(
            "/api/agents/register",
            {
                "name": self.name,
                "task": self.task,
                "kind": self.kind,
                "pid": self.pid,
                "meta": self.meta,
            },
        )
        self.id = str(data["id"])
        self.token = str(data["token"])
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="monitor-heartbeat", daemon=True)
        self._thread.start()
        return self

    def _loop(self) -> None:
        while not self._stop.wait(self.heartbeat_s):
            try:
                self.heartbeat()
            except RuntimeError:
                pass

    def set_task(self, task: str) -> None:
        self.task = task.strip()
        self.heartbeat()

    def heartbeat(self, status: str = "") -> None:
        if not self.id:
            return
        self._call(
            "/api/agents/heartbeat",
            {
                "agent_id": self.id,
                "token": self.token,
                "status": status,
                "name": self.name,
                "task": self.task,
            },
            timeout=3.0,
        )

    def script(
        self,
        name: str,
        *,
        pid: int | None = None,
        path: str = "",
        status: str = "running",
        session: str = "",
        binding: str = "",
    ) -> str:
        data = self._call(
            "/api/scripts/register",
            {
                "agent_id": self.id,
                "token": self.token,
                "name": name,
                "pid": pid if pid is not None else os.getpid(),
                "path": path,
                "status": status,
                "session": session or os.environ.get("MONITOR_TARGET") or "main",
                "binding": binding,
            },
        )
        return str(data["id"])

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.heartbeat_s + 1)
        if self.id:
            try:
                self._call(
                    "/api/agents/deregister",
                    {"agent_id": self.id, "token": self.token},
                    timeout=3.0,
                )
            finally:
                self.id = ""
                self.token = ""

    def __enter__(self) -> "MonitorAgent":
        return self.register()

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Agent bei Camoufox Monitor anmelden")
    parser.add_argument("--name", required=True)
    parser.add_argument("--task", default="", help="Was der Agent gerade tut")
    parser.add_argument("--kind", default="ai-agent")
    parser.add_argument("--base", default=BASE)
    parser.add_argument("--script", default="")
    parser.add_argument("--script-pid", type=int, default=0)
    parser.add_argument("--script-path", default="")
    args = parser.parse_args()
    agent = MonitorAgent(args.name, task=args.task, kind=args.kind, base=args.base)
    try:
        agent.register()
        print(f"eingetragen: {agent.id}")
        if args.script:
            sid = agent.script(
                args.script,
                pid=args.script_pid or None,
                path=args.script_path,
            )
            print(f"skript: {sid}")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        agent.close()
        print("ausgetragen")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
