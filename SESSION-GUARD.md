# SESSION-GUARD — one account, one profile, one lease

`multiagent/session_guard.py` is a small SQLite state machine that answers two
questions before any browser work starts:

1. **May this account be driven right now?** (state + lease)
2. **Which browser belongs to this account?** (profile or context)

It exists because the failure mode is expensive: an agent switched profiles,
stopped a live browser, retried a 401 with a password, and the platform
disabled the account. The guard is deliberately boring — SQLite, no network,
no credentials.

## Model

```
account ── profile (or context)
   │
   ├── kind: user | bot
   ├── state: ready | login_required | blocked
   ├── auth_failures: counter
   └── lease: one owner at a time, TTL 900 s
```

- **`user`** — a human account. Its token must never perform write
  automation (`token`, `post`, `react`, `script`). Reading is allowed inside a
  lease.
- **`bot`** — an official bot account. Token/post automation is allowed inside
  a lease.
- **`login`, `reauth`, `password-reset`** are human-only actions. The guard
  refuses them for every agent.

Several accounts may point at the same profile (one browser can hold several
site logins); what is exclusive is the **lease**: only one owner drives an
account at a time. The main daemon is the profile named `session`; anything
else is a profile directory.

## CLI

```bash
# register an account and the browser it may use
python3 multiagent/session_guard.py register \
    --account example-token:main --profile session --kind user --label "Example"

# or register it on a shared-browser context instead of an own profile
python3 multiagent/session_guard.py register \
    --account example:alt --context ctx-alt --kind user
python3 multiagent/session_guard.py bind-context --account example:alt --context ctx-alt

# take a lease before working
python3 multiagent/session_guard.py acquire \
    --account example-token:main --owner scout-1 --purpose "read dashboard"

# ... work ...

# give it back
python3 multiagent/session_guard.py release \
    --account example-token:main --owner scout-1 --outcome ok

# ask before acting (used by scripts and the monitor)
python3 multiagent/session_guard.py check-action \
    --account example-token:main --action post --owner scout-1
```

Other commands:

| Command | Effect |
| --- | --- |
| `status [--account A]` | JSON view of accounts, states and leases |
| `auth-failure --account A --reason 401` | `login_required`, lease released, `auth_failures` +1 |
| `human-ready --account A --note "…"` | back to `ready` (a human logged in) |
| `block --account A --reason "…"` | hard stop; a human clears it with `human-ready` |
| `profile-action --profile P --action start\|stop\|restart` | may a daemon be started/stopped? |

`bin/camoufox-profile` calls `profile-action` before `start`/`stop`, so a
blocked account cannot have its profile restarted by a script.

## Rules

- **Never retry a login automatically.** A 401, a CAPTCHA or a 2FA prompt ends
  the run: `release --outcome auth_failure` (or `auth-failure`), then a human
  takes over.
- **Never start a second browser for the same account.** Acquire the lease
  first; the second `acquire` is refused while a lease is active.
- **Release on every path**, including exceptions (`finally`).
- **Do not reuse an account for two agents.** Register one account per browser
  identity instead.
- **`human-ready` is for a human.** An agent that calls it after a failed
  login is hiding the problem, not fixing it.

## States

| State | Meaning | How to leave |
| --- | --- | --- |
| `ready` | logged in, usable | – |
| `login_required` | logged out, or a token was rejected (`auth_failures` counts) | a human logs in, then `human-ready` |
| `blocked` | an operator stopped it for a reason | a human clears it with `human-ready` |

`auth_failed` and `cooldown` exist in the schema as reserved values; the
current code only writes the three states above.

The monitor surfaces these states and refuses to start a script for an account
that is not `ready`.

## Database

`CAMOUFOX_GUARD_DB`, default `<CAMOUFOX_HOME>/session-guard.db`, mode `0600`.
Tables: `guard_account`, `guard_lease`, `guard_event` (append-only audit).
Deleting the file resets all state — do that only when no lease matters, and
never to "fix" a 401.
