# MULTIAGENT — one browser, many agents

One Camoufox process can serve several agents as long as each one gets its own
**browser context**: separate cookie jar, separate storage, separate cache. A
context is cheap; a second browser is not.

```
camoufox-session (one process, one profile)
├── context: default      ← the human / the main client
├── context: scout-1      ← agent A  (cookies A)
├── context: scout-2      ← agent B  (cookies B)
└── context: review       ← agent C  (cookies C)
```

## Slots

`multiagent/slot.py` allocates a context for an agent and prints the environment
that points at it.

```bash
python3 multiagent/slot.py alloc --name scout-1 --model agent
# optional: --profile <existing-profile> to seed cookies from it
python3 multiagent/slot.py list
eval "$(python3 multiagent/slot.py env scout-1)"
python3 multiagent/slot.py run scout-1 -- python3 my_task.py
python3 multiagent/slot.py show scout-1          # JSON
python3 multiagent/slot.py memory scout-1 set last_task counting
python3 multiagent/slot.py release scout-1
```

`env` exports:

| Variable | Meaning |
| --- | --- |
| `CF_SOCK` | Socket of the daemon that owns the context |
| `CF_SESSION` | Context id (also `AGENT_SESSION`) |
| `CF_PROFILE` | Profile name (empty for the main session) |
| `CF_SLOT_TOKEN` | Proof that this process owns the slot (see below) |
| `CF_ACCOUNT` | Guard account bound to the slot, if any |

### Modes

- `--mode context` (default): a context inside the running daemon. Low memory,
  instant start, shares the profile's fingerprint.
- `--mode profile`: a dedicated profile daemon (`bin/camoufox-profile`), own
  fingerprint and own ports. More RAM, more isolation, slower start.

Use `profile` mode when the site fingerprints the browser aggressively or when
two agents must look like two different machines:

```bash
python3 multiagent/slot.py alloc --name scout-2 --model agent --mode profile --profile alpha
```

The profile directory is created when it does not exist. In `context` mode an
explicit `--profile` must already exist (it is only used for seeding).

### Slot tokens

A slot token (`CF_SLOT_TOKEN`) is stored `0600` in the slot directory and
checked by the daemon for context-scoped commands. With

```bash
export CAMOUFOX_REQUIRE_SLOT=1
```

the daemon refuses context work without a valid token (`slot_token_required`,
`slot_token_invalid`), so an agent cannot silently drive someone else's
context.

### Naming

`alloc --name` accepts `^[a-z0-9][a-z0-9-]{1,31}$`. Use one name per agent
(`scout-1`, `review-2`), never `agent`.

## Rules

- **Never** use the `default` context for agent work. It holds the human's
  cookies.
- **One agent, one slot.** Re-`alloc` after a crash instead of sharing a name.
- **Release when done.** A leaked slot keeps a context (and its lease) alive.
- **No second browser on the same profile.** Start a profile daemon instead
  (`--mode profile`), never a second daemon on the same session directory.
- **Do not close other agents' tabs.** The daemon owns them.

## Orchestrating from a config file

`multiagent/orchestrator.py` reads a JSON file (see
`multiagent/agents.example.json`) and brings a fixed set of agents up or down:

```bash
cp multiagent/agents.example.json multiagent/agents.json
python3 multiagent/orchestrator.py up --config multiagent/agents.json
python3 multiagent/orchestrator.py status --config multiagent/agents.json
python3 multiagent/orchestrator.py down --config multiagent/agents.json
```

Without `--dry-run`, `up` creates real slots and starts real processes.
`agents.json` and `.orchestrator.json` are git-ignored; only the example is
shipped.

## Why not just open more tabs?

Tabs in one context share cookies, localStorage, the cache and the same login.
Two agents that both need a login would fight over one session. Contexts are
the smallest unit that isolates storage.

## Related

- [SCRIPTS.md](SCRIPTS.md) — how a script reads `CF_SOCK`.
- [MONITOR.md](MONITOR.md) — see who holds which context.
- [SESSION-GUARD.md](SESSION-GUARD.md) — bind a slot to an account safely.
