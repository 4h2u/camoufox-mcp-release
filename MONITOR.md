# MONITOR — local dashboard for the session

`monitor/monitor.py` is a single-process, standard-library-only HTTP server.
It shows what the daemon is doing and lets an agent announce itself. It binds
`127.0.0.1` by default and has **no authentication** — it is a local developer
tool, not a service to expose. A Host/Origin gate (see below) keeps browsers
from reaching it through DNS rebinding or CSRF; it is not a substitute for
authentication or for binding loopback.

```bash
python3 monitor/monitor.py --host 127.0.0.1 --port 8788
# or
./monitor/run.sh                       # PORT=8788 by default
```

Then open <http://127.0.0.1:8788>.

## What it shows

- **Daemon**: socket, pid, version, ready state, heartbeat age, idle timeout.
- **Profiles**: per-profile daemons from `bin/camoufox-profile`, with socket
  state (`running` / `stale` / `stopped`).
- **Tabs**: id, context, URL, title, age. Close, open, and prune.
- **Agents**: every registered agent with task, heartbeat, kind (`agent`,
  `ai-agent`, `human`), and its scripts.
- **Scripts**: name, path, pid, status, log path, bound account/profile.
- **Accounts**: the session guard's account ↔ profile mapping and leases.
- **Events**: the tail of what happened (starts, stops, failures).

Data lives in SQLite (`MONITOR_DB`, default `monitor/monitor.db`), which is
git-ignored. Deleting it resets the dashboard, nothing else.

## Agent contract

Any process that drives the browser **should** register, heartbeat, and
deregister. Without it the dashboard shows a browser with no owner, and an
operator cannot tell an active run from a leak.

```python
import sys
sys.path.insert(0, "<repo>/monitor")
from agent_client import MonitorAgent

agent = MonitorAgent("scout-1", kind="ai-agent", meta={"role": "scrape"})
try:
    agent.register()                       # before the first browser action
    agent.script("my-task", pid=1234, path="/path/to/my_task.py")
    agent.set_task("reading page 3")
    ...
finally:
    agent.close()                           # deregister + stop the heartbeat
```

As a program:

```bash
python3 monitor/agent_client.py --name scout-1 --task "counting-channel" --kind ai-agent
```

Rules:

- One unique name per agent (`scout-1`, not `agent`). The server rejects the
  literal name `agent` and requires a task.
- Heartbeat every 5 s; after `MONITOR_AGENT_TIMEOUT` (default 20 s) without a
  heartbeat the agent is shown as offline.
- Report scripts with a real pid and path so they can be stopped.
- `finally: agent.close()` — a crashed agent disappears after the timeout, but
  a clean exit should not rely on it.

## HTTP API

All bodies are JSON. Errors return `{"ok": false, "error": "..."}`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Dashboard (static assets from `monitor/static/`) |
| GET | `/api/state` | Full state snapshot |
| GET | `/api/health` | Liveness probe |
| GET | `/api/profiles/<name>` | One profile daemon |
| POST | `/api/agents/register` | `{name, task, kind?, pid?, meta?}` → `{id, token}` |
| POST | `/api/agents/heartbeat` | `{agent_id, token, name?, task?, status?, scripts?}` |
| POST | `/api/agents/deregister` | `{agent_id, token}` — remove the calling agent |
| POST | `/api/agents/prune` | Drop agents past the timeout |
| POST | `/api/agents/remove` | Remove one agent by id |
| POST | `/api/scripts/register` | `{name, pid, path, session?, binding?}` |
| POST | `/api/scripts/bind` | Bind a script to a session or guard account |
| POST | `/api/scripts/unbind` | Remove the binding |
| POST | `/api/scripts/start` | Start a bound script |
| POST | `/api/scripts/stop` | Stop a script by id |
| POST | `/api/tabs/open`, `/api/tabs/close`, `/api/tabs/prune` | Tab control |
| POST | `/api/daemons/restart` | Restart a profile daemon |
| POST | `/api/refresh` | Invalidate the state caches |

## Host and Origin gate

The monitor is plain HTTP on loopback and has no login. Every request is
therefore checked against the host it claims to address:

- **Host (all requests).** The `Host` header must name the configured bind
  host, `localhost`, `[::1]`, or an entry from
  `CAMOUFOX_MONITOR_ALLOWED_HOSTS`. Matching is exact and case-insensitive:
  no subdomain wildcards, no prefix/suffix rules. A port is allowed but not
  part of the comparison (`127.0.0.1`, `127.0.0.1:8788`, `[::1]:8788` are all
  fine). A missing or foreign Host is answered with `403` and a JSON error.
- **Origin (mutating requests).** A `POST` that carries an `Origin` is
  accepted only when the origin host is in the same allowlist and its
  explicit port is the monitor port (default ports 80/443 are accepted for a
  reverse proxy). `Origin: null`, an unknown host, or a different port is
  answered with `403`. Requests without `Origin` (curl, CLI tools,
  `agent_client.py`) keep working.
- **`Sec-Fetch-Site: cross-site`** on a mutating request is rejected,
  regardless of Origin.
- **No CORS.** There are no `Access-Control-*` headers; `OPTIONS`, `HEAD` and
  other methods answer `405` after the Host check.
- **`X-Forwarded-Host` is not read.** Only the real `Host` header counts, so a
  proxy or attacker cannot promote an arbitrary name by adding a header.

Defaults are loopback-only. `CAMOUFOX_MONITOR_ALLOWED_HOSTS` is the explicit
escape hatch for a reverse proxy or a non-loopback bind; it takes a
comma-separated list of exact hostnames (an optional port is ignored, since
ports are not compared):

```bash
# monitor stays on loopback; the proxy terminates TLS for monitor.example.com
CAMOUFOX_MONITOR_ALLOWED_HOSTS=monitor.example.com \
  python3 monitor/monitor.py --host 127.0.0.1 --port 8788
```

The proxy must pass the original `Host` through. With that setting,
`Origin: https://monitor.example.com` is accepted and
`Origin: https://evil.example` is still rejected. Wildcards (`*`,
`*.example.com`) and URLs in the variable are refused at startup.

## Scripts directory

The monitor only starts a script that lives under a known root:

- `CAMOUFOX_SCRIPTS_DIR` (default `<CAMOUFOX_HOME>/monitor/scripts/`, created
  by `install.sh`), and
- every path in `CAMOUFOX_EXTRA_SCRIPT_ROOTS` (`os.pathsep` separated).

Everything else is refused with `403 Start nicht erlaubt`. A script is listed
in the *scripts* panel automatically when it lives under a root, is a `.py`
file, and has a `__main__` block. It starts unbound (`general`) and must be
bound explicitly.

## Safety gates before a script starts

The monitor refuses to start a script when:

- its path is outside the known roots, or the file is gone;
- a user-kind account script performs API writes to a configured host
  (`user_write_risk`) — the spam-ban pattern. The gate is **off by default**:
  set `CAMOUFOX_USER_API_HOSTS` (comma separated) to enable it;
- the bound account is not `ready` in the guard (`login_required`, `blocked`).
  This applies to **every** account, bots included: a blocked bot must not
  start work either.

There is no login checker in this release: the monitor trusts the guard state
(`ready` / `login_required` / `blocked`). A human sets `login_required` back to
`ready` after logging in; the monitor never retries a credential.

## Operating notes

- Bind loopback only. There is no auth; anything that can reach the port can
  start and stop scripts. The Host/Origin gate stops a *browser page* from
  doing that from another origin, not a local process that can connect
  directly.
- The dashboard is read-mostly: killing the monitor does not affect the
  browser or running scripts, it only stops the bookkeeping.
- `monitor.db` keeps at most `MAX_EVENTS` (500) event rows; older rows are
  deleted on write. Deleting the DB is always safe.
