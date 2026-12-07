# Changelog

Notable changes to camoufox-mcp. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.3 — 2026-12-07

### Fixed

- The browser pin now names the build that `camoufox==0.5.10b2` actually
  fetches (`159.0-beta.43`); the previous `159.0-beta.44` made the live
  workflow fail its own pin check. Verified with a real Ubuntu 24.04 cloud
  VM: clean install, 994-test suite and both live classes passed.

## 0.2.2 — 2026-12-07

### Added

- A real MCP-stdio contract suite: `tests/support/fake_daemon.py`,
  `tests/support/mcp_stdio.py`, and tests that exercise 38 of 42 tools through
  the JSON-RPC dispatcher, including toolset gating, session binding, budget
  wrapping and result fencing.
- A daemon-wire suite for malformed JSON, unknown commands, capability and
  slot denials, dialog blocking, partial lines and missing-newline framing.
- Install/upgrade coverage with a managed-file manifest, plus a platform
  contract test and an opt-in live smoke test against the local auction
  market.

### Fixed

- MCP socket replies must now end in a newline; an unterminated JSON frame is
  rejected instead of being silently accepted.
- `install.sh --force` prunes files recorded by the previous install manifest,
  so removed modules no longer survive an upgrade.

## 0.2.1 — 2026-12-06

### Added

- An opt-in live browser workflow (`.github/workflows/live.yml`) for
  `workflow_dispatch` and a weekly run, plus `docs/PLATFORMS.md` with the
  supported matrix: Linux/systemd is supported, Windows and macOS are not.
  The live job covers Python 3.11-3.13, runs both live classes
  (`test_init_script`, `test_last_tab`), verifies that the fetched browser
  reports the `159.0-beta.43` build and fails on any skipped live test.

### Fixed

- **Closing the last tab.** `close`/`close_page` now creates a fresh
  `about:blank` page in the same context before closing the only remaining
  page of the default or an agent context. Previously the last close ended
  the Camoufox context/browser and the daemon died (systemd restarted it).
  The reply still carries the closed page id; the old id is gone and exactly
  one blank page is registered. If the replacement cannot be created, the
  target stays open and the call reports an error instead.
- **Recipe values.** `store_value=true` now also requires the operator switch
  `CAMOUFOX_RECIPE_ALLOW_VALUES=1`, and only selectors that prove a plain
  text field are accepted (`input[type=text|email|search|tel]`, `textarea`).
  Bypass shapes such as `input:nth-of-type(2)` and `input[name=kennwort]` are
  refused. Replay re-checks the switch, so removing it after a save refuses
  the replay instead of typing the stored value.
- **Expired recipes.** `get(include_expired=True)`,
  `list(include_expired=True)` and `recipe_run` delete an expired row instead
  of hiding it; `include_expired` only keeps the removed snapshot in the
  reply. A failed purge falls back to a targeted delete and reports a double
  failure.
- **Recipe close errors.** `recipe_run` reports a failed tab close as a
  redacted `close_error` instead of swallowing it; the replay result itself
  is unchanged.

## 0.2.0 — 2026-12-06

First hardening release after the 0.1.0 preview. The MCP surface serves both
protocol eras, the runtime bounds contexts, deadlines and output, and every
browser request passes the egress gate.

### P0 — protocol, security, lifecycle

- **Dual-era MCP.** One process serves the stateless `2026-07-28` revision
  (`server/discover`, per-request `_meta`, `resultType`, `structuredContent`)
  and the legacy `initialize` handshake (`2024-11-05` through `2025-11-25`).
  A legacy `initialize` for an unknown version falls back to `2025-03-26`
  (the only downgrade path); `server/discover` and stateless requests with an
  unknown `_meta` version are rejected with `-32600`, never downgraded. See
  `docs/MCP-COMPAT.md`.
- **Egress gate.** Every Playwright request is checked, including redirect
  hops, page-initiated navigation, `history.back()`, `window.open()` documents
  and subresources. Private, loopback and IP-literal targets fail closed;
  an exact allowlist entry is the explicit opt-in.
- **Context lifecycle.** A hard admission cap rejects a `session_create` past
  `CAMOUFOX_MAX_CONTEXTS` instead of silently opening another context. The
  idle reaper leaves tombstones and closes race-safely.
- **Deadlines.** The MCP server has per-call deadlines and stall detection,
  retries `bidi_displaced` once with a bound, and gives one navigation a
  single total budget across all retries.
- **Pins.** Python >= 3.11, Playwright < 1.63, Camoufox 0.5.10b2 and browser
  159.0-beta.43; `doctor` reports the versions actually installed.
- **Monitor Host/Origin gate.** The unauthenticated local dashboard rejects a
  foreign `Host` header and cross-origin browser writes, closing the DNS
  rebinding and CSRF path. `CAMOUFOX_MONITOR_ALLOWED_HOSTS` is the exact
  reverse-proxy opt-in; `X-Forwarded-Host` is never trusted.

### P1 — runtime and tools

- **Output budgets and artifacts.** A text or JSON answer above
  `CAMOUFOX_OUTPUT_MAX_BYTES` spills to an artifact with bounded retention
  (`CAMOUFOX_ARTIFACT_MAX`); large replies are no longer truncated silently.
- **Accessibility snapshots.** `snapshot` offers a compact `a11y` outline
  alongside the `dom` refs. Form values are never returned — only presence
  and length — and secret fields expose neither.
- **MCP toolsets.** `CAMOUFOX_TOOLSET=full|core|readonly` filters `tools/list`
  and rejects calls to hidden tools. An unknown value is a protocol error,
  not a fallback to `full`.
- **Freshness, logs, capture, verify.** Actions are bound to a fresh
  observation, daemon log lines are stripped of control sequences, network
  capture defaults to metadata only, and `verify` steps report a mismatch
  instead of claiming success.
- **Redaction boundary.** Snapshot and frame replies are key-whitelisted and
  run through the redaction layer; passwords, hidden fields, userinfo and
  secret query values never reach the socket.
- **Install roots with spaces.** systemd values are rendered with the
  escaping each setting uses, so `ExecStart=`, `Environment=`,
  `WorkingDirectory=`, `StandardOutput=` and `Documentation=` survive spaces,
  `%` and UTF-8. The default path renders byte-for-byte as before.
- **Telemetry fallback.** Camoufox releases that reject `telemetry=False`
  with a `TypeError` are launched without the keyword, and `doctor` records
  that fallback next to the driver version.

### P2 — replay and local cache

- **Recipe cache.** A local SQLite cache (`CAMOUFOX_RECIPES_DB`, mode `0600`)
  replays deterministic steps without an LLM. Stored values need an explicit
  `store_value=true`, recipes carry an expiry and schema version, and a
  changed DOM fails the recipe instead of guessing.

### Fixes

- Monitor: tab health (URL and title only) works again, so `/api/state` no
  longer raises while a tab is open.
- Slots: the slot token is created before `session_create`, sent on every
  daemon request and not required for bootstrap calls.
- Guard: a blocked account cannot start or stop its profile; profile control
  follows the guard state.
- Orchestrator: a released slot can be reused, and the monitor directory is
  resolved from the tree that runs it.
- Capture: captured URLs lose userinfo and secret query values; old output
  artifacts are evicted at the configured limit.
- Installer: credentials, cookies, storage state, databases and profiles are
  never copied (case-insensitive filters); `.env.example` is copied back
  explicitly.
- `authgrab` and the optional login helper report presence only and attach
  the slot token; no token value is read out or logged.

## 0.1.0 — 2026-12-04

Initial public release: session daemon, stdio MCP server, per-profile
daemons, monitoring dashboard, agent slots and the session guard. No profile
data and no credentials in the tree; paths are configurable through
`CAMOUFOX_HOME`/`CF_SOCK` and systemd `%h`.
