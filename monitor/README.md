# monitor

Local dashboard for the session daemon: tabs, agents, scripts, profiles,
accounts. Standard library only.

```bash
python3 monitor.py --host 127.0.0.1 --port 8788
# or: ./run.sh
```

Open <http://127.0.0.1:8788>. `agent_client.py` is the client agents use to
register, heartbeat, report scripts, and deregister.

Full documentation — data model, HTTP API, agent contract, safety gates:
[../MONITOR.md](../MONITOR.md).

State lives in `monitor.db` (git-ignored). The server has no authentication;
keep it on loopback. Requests are gated by `Host` (loopback names plus
`CAMOUFOX_MONITOR_ALLOWED_HOSTS`) and mutating requests by `Origin`; foreign
names get `403`. See [../MONITOR.md](../MONITOR.md#host-and-origin-gate).
