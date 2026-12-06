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
keep it on loopback. A public bind needs `CAMOUFOX_MONITOR_ALLOW_REMOTE=1`
plus a peer allowlist (`CAMOUFOX_MONITOR_ALLOWED_PEERS`); every request is
gated by TCP peer, `Host` (loopback names plus `CAMOUFOX_MONITOR_ALLOWED_HOSTS`)
and, for mutations, `Origin`; foreign peers/names get `403`. See
[../MONITOR.md](../MONITOR.md#bind-peer-host-and-origin-gate).
