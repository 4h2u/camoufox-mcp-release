# SCRIPTS — how to write an automation script

A script that drives the browser is a short-lived client of the session
daemon. Two rules matter: **read the socket from the environment** and
**announce yourself to the monitor**.

## The contract

| Variable | Required | Meaning |
| --- | --- | --- |
| `CF_SOCK` | yes | UNIX socket of the daemon to talk to |
| `CF_SESSION` | for agent work | Context id (an agent slot) |
| `CF_PROFILE` | no | Profile name, when not the main session |
| `CF_ACCOUNT` | no | Guard account the script acts for |
| `CF_SLOT_TOKEN` | with `CAMOUFOX_REQUIRE_SLOT=1` | Proof of slot ownership |

Never hardcode the socket, the home directory or a profile name. If `CF_SOCK`
is unset, fail loudly instead of guessing a default.

```python
import json
import os
import socket


def call(payload: dict, timeout: float = 30.0) -> dict:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect(os.environ["CF_SOCK"])          # no default on purpose
    with sock:
        sock.sendall((json.dumps(payload) + "\n").encode())
        data = b""
        while b"\n" not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data.decode())
```

The protocol is one JSON object per line. `eval` can take up to 25 s; pass a
generous timeout. A reply of `{"ok": false, "error": "bidi_displaced",
"retry_after_ms": 500}` means: wait that long, retry once, then give up.

## One script per step, not one call per click

Each MCP tool call costs a model turn. Put the whole flow into one script:
open the page, evaluate, fill fields, submit, collect results, close the tab.

```python
page = call({"cmd": "open", "url": "https://example.com"})["page"]
try:
    call({"cmd": "eval", "page": page["id"], "expr": "document.title"})
    ...
finally:
    call({"cmd": "close", "page": page["id"]})
```

## Announce the run

```python
import sys
sys.path.insert(0, "<repo>/monitor")
from agent_client import MonitorAgent

agent = MonitorAgent("scout-1", kind="ai-agent", meta={"role": "scrape"})
agent.register()
try:
    agent.script("my-task", pid=os.getpid(), path=__file__)
    ...
finally:
    agent.close()
```

Short runs count too: register before the first browser action, close in
`finally`. The monitor marks an agent offline after 20 s without a heartbeat.

## Hygiene

- **Close your tabs** when done. A tab left behind keeps memory and a session
  alive. Automatic cleanup only happens when the daemon is started with an
  idle timeout (`CAMOUFOX_IDLE_TIMEOUT`).
- **Do not close other agents' tabs.** Only tabs your script opened.
- **Pace per host.** Defaults: `CAMOUFOX_HOST_PACE=2` (seconds between
  requests), `CAMOUFOX_HOST_COOLDOWN=300` after a 403/429. Respect the
  cooldown; check `probe` before retrying a burned host.
- **No credentials in argv, logs or filenames.** Read them from the
  environment or the OS keyring, and never print them.
- **Do not write with a user token.** UI actions (`type` + `Enter`) are fine;
  a raw `POST`/`PATCH`/`PUT`/`DELETE` with a personal token is the spam-ban
  pattern. If the operator sets `CAMOUFOX_USER_API_HOSTS`, the monitor refuses
  such a start (`monitor.user_write_risk`).
- **Log the path, not the content.** Log files are for progress, not for
  cookies or page bodies.

## Output

A script that produces data should write a file with a stable name and print
its path, so the caller can pick it up without parsing prose:

```
wrote /path/to/out.csv (rows=42, cols=7)
```

Report what was checked, not just success: row count, duplicate check, empty
columns.

## Starting a script through the monitor

Register it (`/api/scripts/register`), bind it to a session or account
(`/api/scripts/bind`), then start it (`/api/scripts/start`). The monitor
re-checks the path root, the guard state, the account kind and the write guard
before every start. A script outside `CAMOUFOX_SCRIPTS_DIR` /
`CAMOUFOX_EXTRA_SCRIPT_ROOTS` is refused.
