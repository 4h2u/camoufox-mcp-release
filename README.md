# camoufox-mcp

> **Note for humans and agents:** This README is intentionally long and
> detailed. It is written as an operating and reference manual for LLM agents
> (tool contracts, boundary rules, failure modes, safety constraints), not
> only as a short landing page. Humans can start with
> [Components](#components), [Install](#install) and
> [Quickstart](#quickstart); the later sections are the detailed contract.

A local control plane for the [Camoufox](https://github.com/daijro/camoufox)
browser: a long-running session daemon, a stdio MCP server, per-profile
daemons, a small monitoring dashboard, and a guard that keeps one account on
one profile.

Everything runs on your machine and talks over a UNIX socket. There is no
server, no account, and no telemetry of its own. The Camoufox launcher is
started with `telemetry=False` when supported; older Camoufox releases that
lack the keyword fall back to a normal launch with a warning, so their
upstream anti-bot telemetry stays on (the project does not claim more than
that: the browser build itself is upstream code). `probe`/`doctor` reports
whether the running launcher accepted the switch.

> **Project status — work in progress**
>
> This is a local developer tool, not a production security product. The
> daemon, MCP server, profile isolation and guard are the most mature parts.
> **Human-in-the-loop challenge mirrors, challenge leases, the captcha mirror
> MCP and the CV drag solver are experimental / work in progress.** They can
> help a human or an agent inspect and test a challenge, but they are not a
> reliable universal captcha solver, do not bypass vendor verification and
> may fail on new layouts, animated canvases or browser updates. Use them only
> on systems you own or are explicitly authorized to test.

## Capabilities at a glance

- **Non-image challenges:** this is not limited to image grids. It works with
  the real interactive challenge flow — checkbox/one-click gates, sliders,
  drag/tap challenges, multi-step rounds and other non-image challenge UIs —
  in the browser session where the site renders them.
- **Classic bot defenses:** it is designed to get through common bot-defense
  systems such as **DataDome, AWS WAF and Akamai-backed checks** as part of a
  real Camoufox session: real page JavaScript, real cookies and storage, real
  frames and the normal challenge flow instead of a detached HTTP solver or
  synthetic DOM click.
- **Image challenges too:** the human-in-the-loop mirror and the experimental
  captcha mirror MCP can surface image/canvas challenges, capture frames,
  map input back into the real frame and attach proof/round state to a
  ticket.
- **Not a magic bypass:** “getting through” means reaching and completing the
  site's genuine challenge in an authorized browser profile. It is not a
  guarantee for every deployment, vendor update or risk decision; human
  verification, profile reputation and the site's own rules still apply.

```
MCP client (Claude, any stdio MCP host)
      │  stdio JSON-RPC
      ▼
opt/connect/camoufox-mcp.py ── UNIX socket ──► camoufox-session.py ──► Camoufox
                                                    │  (Playwright, Marionette 2828, BiDi 9222)
                                                    ├─ contexts  (one per agent, own cookie jar)
                                                    └─ artifacts, network metadata, storage
monitor/monitor.py  ◄── HTTP 127.0.0.1:8788 ──  agents, scripts, profiles
```

## Components

| Path | What it does |
| --- | --- |
| `opt/connect/camoufox-session.py` | The session daemon. Owns one Camoufox profile, N isolated contexts, tabs, network metadata, storage, artifacts. Speaks newline-delimited JSON over a UNIX socket. |
| `opt/connect/camoufox-mcp.py` | stdio MCP server. Forwards tool calls to the daemon socket, redacts secrets, fences untrusted page content. |
| `opt/connect/challenge_mirror.py` | **Experimental / work in progress:** phase-1 human-in-the-loop challenge DOM mirror: frame discovery, sanitised surface serializer, bounded compositor textures for opaque nodes, trusted input mapper and a loopback mirror client/server. |
| `opt/connect/challenge_lease.py` | **Experimental / work in progress:** phase-2 context challenge leases: popup/tab detection, opener lineage, one lease per context, action gate, deadline waits and resumed state. |
| `opt/connect/captcha_solver.py` | **Experimental / work in progress:** CV analysis and drag planning for a subset of image challenges. It does not solve arbitrary captchas. |
| `opt/connect/captcha_mcp.py`, `bin/captcha-mcp` | **Experimental / work in progress:** standalone stdio MCP for testing the loopback challenge mirror (attach/state/capture/act/diff/wait/release/grid/analyze/solve-round). |
| `bin/camoufox-profile` | Start/stop/status for per-profile daemons (own profile, own ports, own cookie jar). |
| `opt/connect/mcp-camoufox-connect.sh` | One-shot launcher: start the daemon if needed, then hand the process to `@mozilla/firefox-devtools-mcp` in `--connect-existing` mode. |
| `opt/connect/mcp-stock-firefox.sh` | Same, but attaches the DevTools MCP to a plain Firefox on Marionette 2841 (a cache-only profile, no logins). |
| `cf-env.py`, `mcp-camoufox.sh` | Generate the Camoufox fingerprint environment and launch the DevTools MCP directly on the Camoufox binary. |
| `install.sh` | Copies the tree to `$CAMOUFOX_HOME` and, with `--units`, installs the systemd user units. |
| `monitor/` | Local dashboard plus `agent_client.py` for agents that register, heartbeat, and report scripts. |
| `multiagent/` | Agent slots (`slot.py`), the account/profile guard (`session_guard.py`), the site-adapter helper (`site_tool.py`) and the orchestrator. |
| `authgrab/` | Reads cookie *metadata* and reports token *presence* — never a token value. |

## Optional extras

These are opt-in helpers, **not** core, **not** default, and not installed as
services. They are plain scripts you call yourself.

| Extra | What it does |
| --- | --- |
| [`extras/login/`](extras/login/README.md) | One-shot generic login helper for your own or explicitly authorized accounts: credentials from the keyring or a mode-0600 JSON file, one attempt, generic errors. It reads no tokens, exports no cookies/storage, and does not bypass 2FA or CAPTCHAs. |

## Requirements

- Linux. Supported and tested on EndeavourOS/Arch and Ubuntu; systemd user
  units are included but optional. Windows and macOS are **not supported**
  (there is no Windows installer; WSL counts as Linux). See
  [docs/PLATFORMS.md](docs/PLATFORMS.md).
- Python 3.11+ with the `camoufox` package installed in the interpreter that
  launches the browser (`CAMOUFOX_PYTHON`). The daemon refuses to start on
  older interpreters instead of running an unsupported launcher.
- A Camoufox build at `CAMOUFOX_BIN` (default
  `~/.local/share/camoufox-mcp/browser/camoufox`).
- Optional: Node.js/`npx` for the `firefox-devtools-mcp` launch scripts.
- Headless by default. Set `CAMOUFOX_HEADLESS=0` for a visible browser; that
  needs a display (`DISPLAY`/`WAYLAND_DISPLAY`).

### Tested pins

| Component | Pin | Why |
| --- | --- | --- |
| Python | `>=3.11` | The upstream launcher no longer supports 3.10. |
| Playwright | `<1.63` | The Camoufox driver is not compatible with 1.63+. |
| Camoufox browser | `159.0-beta.43` | Upstream prerelease; the tested build. |
| Camoufox launcher | `0.5.10b2` | Optional extra: `pip install .[camoufox]`. |

`probe` (and the daemon health payload) reports the actual driver and browser
version plus `pins`/`doctor` blocks, so drift is visible before a navigation
fails. `doctor.telemetry.supported` is `true` when `telemetry=False` was
accepted, `false` when an older launcher forced the warning fallback, and
`null` before launch. An unknown or mismatched version appears in
`doctor.drift` and keeps `doctor.ok` false; only the exact browser pin counts
as `ok`. The pins live in `opt/connect/version_pins.py`.

## Install

The systemd units run the tree from `$CAMOUFOX_HOME`, so install it there
instead of running it out of the checkout:

```bash
git clone https://github.com/4h2u/camoufox-mcp-release camoufox-mcp
cd camoufox-mcp

export CAMOUFOX_HOME="$HOME/.local/share/camoufox-mcp"
export CAMOUFOX_PYTHON="/path/to/python/with/camoufox"   # e.g. a uv tool venv

./install.sh                # copy tree -> $CAMOUFOX_HOME, create logs/
./install.sh --units        # ... and install + enable the systemd user units

# optional: run the browser with a visible window (default is headless)
./install.sh --units --headed
```

`install.sh` rewrites the unit paths for the target directory and the
interpreter you pass, creates `logs/` before systemd starts writing to it, and
writes `20-headed.conf` only when you ask for a visible browser. Re-running with `--force`
updates an existing install.

An install root with spaces or non-ASCII characters works too: the rendered
`ExecStart=`, `Environment=`, `WorkingDirectory=` and `StandardOutput=` /
`StandardError=` values are escaped for the way systemd parses each setting,
and the `Documentation=` path is percent-encoded as a `file://` URI. Without
such characters the rendered units are unchanged. systemd itself rejects `'`,
`"` and `\` in an executable path, so an install root containing those cannot
be used by `camoufox-profile@.service`.

### Upgrade and uninstall

An update is a fresh copy into the same install root; the data directories are
not part of the copy and stay untouched:

```bash
git pull
./install.sh --force --units     # re-render the units for this checkout
```

Remove the installed tree and the systemd user units again:

```bash
./uninstall.sh --dry-run    # print the plan, change nothing
./uninstall.sh              # code + units; data stays
./uninstall.sh --purge      # additionally remove profiles, cookies, secrets, state, recipes, logs
```

The default keeps browser profiles, cookies, session state, secrets,
snapshots, artifacts, recipes, logs and the browser build, so a reinstall
keeps existing logins. `--purge` removes the complete `$CAMOUFOX_HOME` and
cannot be undone. Both modes are non-interactive; `--no-systemctl` skips the
`systemctl` calls and only removes the unit files. `make uninstall` runs the
default mode (`make uninstall UNINSTALL_ARGS=--purge` for the full removal).

The script refuses to run against `/`, `$HOME`, an ancestor of `$HOME`, a
system directory, a symlinked root or a directory that does not look like a
camoufox-mcp install. A second run is a no-op.

## Quickstart

The checkout is **not** the install path: `install.sh` copies the tree to
`$CAMOUFOX_HOME`, and that copy is what the units, `bin/camoufox-profile` and
the monitor run. Install first, then start from there.

```bash
# 1. Clone and install (one-time, re-run after an update)
git clone https://github.com/4h2u/camoufox-mcp-release camoufox-mcp
cd camoufox-mcp
export CAMOUFOX_HOME="$HOME/.local/share/camoufox-mcp"
export CAMOUFOX_PYTHON="python3"        # or a venv path with camoufox installed
./install.sh --units                    # omit --units to skip systemd

# 2. Start the main daemon (either systemd, or in the foreground)
systemctl --user start camoufox-session
#    foreground alternative (Ctrl-C stops it):
#    "$CAMOUFOX_PYTHON" "$CAMOUFOX_HOME/opt/connect/camoufox-session.py"

# 3. Run the MCP server (foreground, stdio) from the installed tree
python3 "$CAMOUFOX_HOME/opt/connect/camoufox-mcp.py"
```

Check that the daemon answers:

```bash
"$CAMOUFOX_HOME/bin/camoufox-profile" session status    # ready=True pages=… on success
```

### Run it with an MCP client

Register `python3 <install>/opt/connect/camoufox-mcp.py` as a stdio MCP server.
The server exposes `list_pages`, `new_page`, `navigate_page`, `get_page_text`,
`eval_page`, `screenshot_page`, `click_element`, `type_text`, `capture_network`,
`storage_list`/`storage_set`/`storage_delete`/`storage_clear`, `net_policy_*`, `session_create`/`session_list`/`session_close`,
`save_artifacts`, `trace_*`, `registry*`, `solve_turnstile` and a few more. The
full list is in `opt/connect/camoufox-mcp.py` (`TOOLS`). Closing the last tab
of a context (`close_page`) first opens a fresh `about:blank` page in the same
context, so the tab close does not tear down the Camoufox context/browser (and
with it the daemon). The reply still names the closed page id.

### Captcha mirror test MCP (work in progress)

The optional standalone test server is separate from the main MCP:

```bash
"$CAMOUFOX_HOME/bin/captcha-mcp"
# or: python3 "$CAMOUFOX_HOME/opt/connect/captcha_mcp.py"
```

It talks only to a loopback challenge mirror and exposes
`captcha_attach`, `captcha_state`, `captcha_capture`, `captcha_act`,
`captcha_diff`, `captcha_wait`, `captcha_release`, `captcha_grid`,
`captcha_analyze`, `captcha_solve_round`, `captcha_round` and
`captcha_verify`. Frames, actions and proof paths stay in a ticket; typed
text is not journaled; no challenge JavaScript or cookie/token value crosses
the boundary.

This path is **experimental**:

- the human-in-the-loop mirror and its lease/proof state machine are still
  being hardened against vendor DOM changes, hidden/transition frames and
  animated canvases;
- `captcha_solve_round` / the CV solver currently handle only a subset of
  layouts (for example simple 5x4 drag puzzles) and can return
  `analysis_uncertain` or `no_plan` on real challenges;
- no automatic captcha solve or vendor bypass is promised, and an `effective`
  image change is not proof of a valid challenge answer. `solved` requires an
  explicit mirror/ready signal; a failed or unproven round never becomes a
  success;
- the mirror is for authorized debugging and human testing, not for
  bypassing access controls or terms of service.

See [docs/CAPTCHA-MCP.md](docs/CAPTCHA-MCP.md) for the tool contract, ticket
state and proof rules.

### Isolated agents

One browser, many contexts — one context per agent, each with its own cookie
jar and storage:

```bash
python3 "$CAMOUFOX_HOME/multiagent/slot.py" alloc --name scout-1 --model agent
# with an existing seed profile: add --profile <name>
eval "$(python3 "$CAMOUFOX_HOME/multiagent/slot.py" env scout-1)"
python3 "$CAMOUFOX_HOME/multiagent/slot.py" release scout-1
```

See [MULTIAGENT.md](MULTIAGENT.md).

### Multiple profiles

A profile is a separate browser with its own profile directory and derived
ports (`2828+n`, `9222+n`), so profiles never share cookies:

```bash
"$CAMOUFOX_HOME/bin/camoufox-profile" alpha start
"$CAMOUFOX_HOME/bin/camoufox-profile" list
"$CAMOUFOX_HOME/bin/camoufox-profile" alpha stop
```

`session` is reserved: it is the main systemd daemon, not a profile.
`camoufox-profile session start|stop` is refused on purpose.

## Architecture

- **One writer per profile.** The daemon binds the socket `session.sock`; a
  second daemon on the same directory refuses to start. Liveness is decided by
  a socket `probe`, never by a pid file (pids lie after a crash and are
  invisible inside PID namespaces).
- **Isolated contexts.** `session_create` creates a context with its own
  storage state and optional proxy. Tabs belong to a context; the default
  context is what a plain `open` uses.
- **Redaction at the boundary.** `redaction.py` removes URLs, headers, bearer
  tokens, JWTs, base64 blobs and labelled key/value pairs before a reply leaves
  the MCP server (see `wire_audit.py`). The import is mandatory: if it is
  missing, the MCP server refuses to start instead of passing raw data through.
- **No credential read path.** The daemon does not read, cache, or return
  access tokens. There is no `token`, `auth-trace` or `login-check` command and
  no JavaScript hook that captures an `Authorization` header or a WebSocket
  token. `authgrab` reduces a stored token to a boolean marker inside the page;
  the value never crosses the socket.
- **Network capture is metadata plus optional bodies.** Each entry carries
  method, a redacted request URL, status, content type, size, resource type,
  a redacted frame URL, the request/response headers and the *length* of the
  `Authorization` header. Both URLs go through `redaction.redact_url` **at
  capture time**: URL userinfo and secret query/fragment values (`code`,
  `access_token`, `token`, …) never enter the deque or `network.json`.
  `Authorization`, `Proxy-Authorization`, `Cookie`,
  `Set-Cookie` and secret-named headers (`x-api-key`, `x-csrf-token`, …) are
  redacted **at capture time**: only the redacted copy is stored in the
  capture entry. `Set-Cookie` keeps only its attributes (`Path`, `HttpOnly`,
  `SameSite`); other header values are capped at 2 KiB and 64 headers per
  direction. Bodies are **off by default** and require an explicit opt-in:
  either `capture_network`/`network` with `bodies: true`, or the daemon
  environment variable `CAMOUFOX_CAPTURE_BODIES=1` for clients that cannot
  send the flag. An explicit `bodies: false` wins over the environment
  opt-in. With an opt-in the daemon returns the response body **text**
  for non-sensitive, text-like responses (JSON/HTML/plain text), capped at
  256 KiB per body (`body_error: body_too_large` above that; binary content
  types are omitted). URLs matching auth/login/oauth/token/session patterns
  are never copied and return `body_error: redacted_sensitive`. The MCP server
  runs `redact_obj` over the whole reply, so a token-looking string inside a
  body is redacted too. Treat captured bodies as page data: they can contain
  personal content even when no credential is present.
- **Storage is metadata-only.** `storage-list` returns key names and value
  *lengths*. `storage-get` and `storage-state-save` (which returned values and
  wrote cookies + localStorage to disk) are not part of this release, and
  `storage-list` has no flag that returns a value. `storage-set/delete/clear`
  write or remove keys; they never read a value back.
- **Session persistence is on disk.** To survive a daemon restart, every
  context's cookies **and** localStorage are written to
  `<session>/contexts/<id>.state.json` with mode `0600`. That file is
  credential material: it stays inside the session directory (git-ignored), and
  `CAMOUFOX_PERSIST_CONTEXT_STATE=0` disables the snapshot (contexts then start
  logged out after a restart).
- **Untrusted content fencing.** Page text and tool output that come from a
  website are wrapped and labelled as untrusted data (`untrusted.py`), so a
  model does not mistake them for instructions.
- **Freshness before an action.** The daemon protocol accepts optional
  preconditions on `click`, `type` and `act`:
  `expect_url` (by default an exact normalized origin+path match; a query in
  the expected value must match too, while a queryless expectation ignores
  tracking parameters; substring matching only with
  `{"value": "...", "mode": "substring"}`, or the legacy `{"exact": false}` /
  `{"mode": "contains"}` spellings), `expect_ref` (a ref string or
  `{"ref": "e12", "epoch": 7}`) and `expect_epoch`. `expect_ref`
  must name the same ref the action actually targets; a selector-only `act`
  or a coordinate click cannot be bound to it. The check runs *before*
  the trusted click/keydown. A stale ref, a changed snapshot epoch or a
  different URL refuses the action with `error: "stale_ref"` or
  `error: "url_mismatch"`, including `expected`/`actual`; nothing is clicked
  or typed. Calls without expectations behave exactly as before. A successful
  action whose check was actually bound carries `verified: true`. When `act`
  performed the
  click/key but its observation window timed out, the reply is
  `ok: false` plus `partial: true` and `action_performed: true` — do not
  retry blindly. The same marker is set when the trusted input was already
  dispatched but a navigation aborted the protocol call; `act` does not repeat
  an input that may have run. `open`, `goto` and snapshot bump the snapshot epoch, so a
  ref taken before a full navigation is no longer current.
- **A click must hit a real target.** `click` accepts a CSS `selector`, a
  snapshot `ref` or viewport `x`/`y`. A selector/ref is scrolled into view
  (`scroll_into_view_if_needed`, then the bounding-box centre) *before* the
  trusted mouse event. Numeric coordinates are checked against
  `window.innerWidth`/`innerHeight` first. Outside the viewport the reply is
  an error (`click coordinates outside viewport (x,y viewport WxH); target not
  clicked`) and **no mouse event is sent**. After the scroll,
  `document.elementFromPoint(x,y)` must name an actionable element: `html`,
  `body`, `null`, an invisible or disabled element, or a `canvas`/`iframe`/
  `svg` surface fails with `click target is not actionable: <tag>` instead of
  `ok: true`. `force=true` or `require_target=false` permits such a
  deliberate neutral-surface click; that reply is then explicitly
  `verified: false` with an `unverified_reason`. On success the reply carries
  `verified: true` and `target: {tag, role, id, text}` (text capped at 80
  characters). Human trajectory fields (`steps`, `hover_ms`, `delay`) run only
  after the target check. `ok: true` therefore means "the trusted event was
  dispatched at a verified target", not merely "a mouse event was sent".
- **Post-run verification.** The daemon command `verify` checks
  `url_substr`, `selector` and `text` (substring of visible page text) and
  returns `{ok, matched, expected, actual}` plus a `checks` block. A mismatch
  is a normal result (`ok: false`, no `error`); invalid arguments are errors.
  `read_back` accepts refs/CSS selectors and reports form-field presence,
  length and a fixed `***` mask. The field value never leaves the page, and a
  sensitive field reports no length either.
- **No terminal control sequences in output.** `logsafe.py` strips
  CSI/OSC/DCS/SOS/PM/APC, C0/C1 controls and converts U+2028/U+2029 to a
  newline, including dict keys in `eval` results; the depth bound returns a
  `<max-depth>` marker instead of raw nested values. Page titles, page text
  (including `eval` string results), URLs,
  console messages, error details, daemon logs and monitor events all pass
  through it; tab/newline are preserved.

  These are daemon-protocol capabilities. The MCP tool schemas in this tree
  do not forward the optional `expect_*` fields and do not expose `verify`
  yet; a client that needs them speaks the daemon's newline-JSON protocol.
- **Bounded output, explicit artifacts.** Every text answer has one byte
  budget (`CAMOUFOX_OUTPUT_MAX_BYTES`, default `200000`). An answer that fits
  is unchanged. A larger snapshot or JSON dump is written to
  `<CAMOUFOX_HOME>/artifacts/` (file mode `0600`; the directory is created
  `0700`) and the tool answer carries `total`/`returned`/`truncated` in bytes
  plus the artifact path, instead of silently cutting the text. Only the MCP
  server's own `out-*.txt` files are evicted (`CAMOUFOX_ARTIFACT_MAX`, default
  `100`; `0` disables eviction). The MCP server redacts before this path, so
  the artifact contains the same redacted text as the inline answer, and its
  name is generated server-side, so a tool name cannot escape the directory.
  Artifacts are redacted page data but are *not* fenced: treat them like the
  page itself and delete them when done.
- **Accessibility outline.** `snapshot` accepts `format="a11y"` (the default
  `"dom"` is unchanged) and returns one compact line per node:
  `[ref] role "name"` plus states such as `disabled`, `checked`, `sensitive`,
  `value_present`/`value_len`. It uses the same stable `eN` refs as the DOM
  snapshot and never carries a form value; a password field stays `sensitive`
  without a length. Frame/shadow-root markers appear only when a daemon node
  actually carries that information.
- **Local recipe cache (no LLM).** `recipe_save` stores a named, declarative
  step list in `<CAMOUFOX_HOME>/recipes.db` (SQLite, `0600`; override with
  `CAMOUFOX_RECIPES_DB`). `recipe_run` opens the stored start URL and replays
  the steps through the daemon, one at a time, stopping at the first failure
  and never retrying; the tab it opened is closed afterwards. Only `goto`,
  `click`, `type`, `wait`, `key` and `verify` are valid, and selectors are
  required because snapshot refs are not replayable. There is no
  `eval`/JS/file/network step. Typed values are not stored by default: they
  require both `store_value=true` and the operator switch
  `CAMOUFOX_RECIPE_ALLOW_VALUES=1`, and are only accepted for a field the
  selector proves to be plain text (`input[type=text|email|search|tel]` or
  `textarea`). Selectors such as `input:nth-of-type(2)` or
  `input[name=kennwort]` are refused, as are password/token fields; stored
  values need at least 8 characters, and both values and URLs are refused
  when the redaction layer is unavailable. The cache is deterministic but has
  no vision and no self-healing: a changed DOM makes the recipe fail, and
  `verify` steps report the mismatch.
- **Tool subsets.** `CAMOUFOX_TOOLSET=full|core|readonly` filters `tools/list`
  and rejects calls to hidden tools. `full` is the default and keeps the whole
  historical surface; `core` is the browsing loop
  (`new_page`, `list_pages`, `eval_page`, `screenshot_page`, `snapshot`,
  `close_page`, `wait_for`, `session_list`); `readonly` omits every action that
  navigates, clicks, types, evaluates, writes storage/cookies, or creates a
  file. An unknown value is a protocol error, never a fallback to `full`. The
  toolset is an MCP-surface filter, not a sandbox: combine it with
  `CAMOUFOX_CAPABILITIES` (daemon commands) when both layers matter.
- **Path jail + origin policy.** File artifacts must resolve under the session
  directory (`pathjail.py`); navigations are checked before they happen
  (`origin_policy.py`), and a per-context network policy can deny origins.
- **Capability profiles.** `CAMOUFOX_CAPABILITIES` selects `full`, `readonly`,
  `agent`, or a per-context policy; `opt/connect/capabilities.py` is the single
  decision point.
- **Monitoring is local-only by default.** The dashboard binds `127.0.0.1` and
  has no authentication, CORS or TLS; treat it as a local developer tool. A
  bind/peer/Host/Origin gate rejects public binds without
  `CAMOUFOX_MONITOR_ALLOW_REMOTE=1`, non-loopback TCP peers outside
  `CAMOUFOX_MONITOR_ALLOWED_PEERS`, foreign `Host` headers and browser `POST`s
  from another origin (DNS rebinding / CSRF). `CAMOUFOX_MONITOR_ALLOWED_HOSTS`
  adds exact hostnames for a reverse proxy. `X-Forwarded-For` and
  `X-Forwarded-Host` are never trusted. Remote access is opt-in and needs a
  peer allowlist; a reverse proxy on loopback is still a loopback peer.

### Navigation phases

An HTTP status alone is not a verdict. Many bot checks answer the first
document with `403` and navigate to the real document a few seconds later, so
`open`/`goto` classify the page and report a snapshot instead of freezing the
first status line:

| Field | Meaning |
| --- | --- |
| `phase` | `navigating`, `unknown`, `managed_challenge`, `interactive_challenge`, `blocked`, `login_wall`, `ready`, `nav_error`, or `rate_limited` |
| `committed` | `true` only when the same hypothesis survived the quiet window; a provisional label is never an answer |
| `quiet_ms` | how long the current hypothesis has been stable |
| `generation` | page generation: one per navigation of that tab; late events of an older generation are dropped |
| `first_status` | the first main-document status (may be `403`) |
| `status` | the newest main-document status after the wait (may be `200`) |
| `waited_ms` | time spent observing the page |
| `transitions` | bounded `(phase, status, title, url, reason, burned, committed, quiet_ms, generation)` log |

**A phase label is a hypothesis until it is committed.** The page state
machine keeps observing for a quiet window Δ (`CAMOUFOX_PHASE_QUIET_MS`,
default `750`, `0`–`5000`) and only sets `committed: true` when the same
`(phase, reason, status)` survived that window without contradicting
evidence. A single observation is never an answer. `settle()` therefore no
longer returns at the first matching phase, and `open`/`goto` default to
`until=settled`: wait for a settled phase **and** its commitment. `auto` is
the legacy spelling of `settled`. `until=<phase>` waits for that phase or
another settled phase, in both cases committed. `until=none` is the only
explicitly provisional snapshot: one observation, `committed: false`,
`quiet_ms: 0`. Cancel and a hard navigation error are irreversible events
and may commit immediately; closing a tab discards its observer.

**A deadline does not invent a phase.** When the budget expires the reply
carries the last hypothesis with `committed: false` and
`deadline_exceeded: true`; it never turns a missing future into `blocked`,
`ready` or `nav_error`. `blocked` needs explicit block evidence (a block
title/text on a refusal) and the same quiet window as every other phase. So
does `rate_limited`. A bare `403`/`451` is **`unknown`**, not `blocked`: a
second document, a rendered SPA document or a login form may still appear.
`timeout` on `open`/`goto` is that budget in milliseconds; `timeout_ms` is
rejected.

**The page is observed continuously, not once per navigation.** Every page has
a long-lived observer (response tracker + state machine) with its own
generation. `open`/`goto` create it after the navigation; `click`, `type`,
`key`, `act`, `eval`, `wait`, `solve` and `probe` refresh it.
`click`/`type`/`key` start a bounded watch of the same generation (`CAMOUFOX_ACTION_WATCH_MS`, default `1200`; the
optional `observe_ms` overrides it, `0` disables it), so a popup that appears
right after a submit is caught. A delayed popup beyond that window is caught
by `wait for=challenge` / `for=phase`, which polls the same observer until the
target is committed or the deadline expires. `probe op=phase` performs an
explicit refresh and returns `phase`, `committed`, `quiet_ms`, `generation`,
`reason`, `detected`, `iframes`, `token` (presence only) and `transitions`; a
bare `probe`/`list` reports the last observed phase without touching the page.
A popup tab gets its own observer and generation; it never inherits the
opener's phase. A late response of an old generation is dropped.

**Side effects require commitment.** A host cooldown/burn is derived only from
a committed `blocked` or `rate_limited` phase whose reply is not
deadline-derived; a provisional phase, a deadline, a first `403`, a pending
`unknown`, a soft-403 and any challenge that is still being observed never burn
on their own. `probe`, `wait` and `solve` never burn, close or click. A
navigation budget/Playwright timeout is provisional too: it leaves the tab
open, reports `navigating` with `committed: false` and derives no cooldown from
the missing future. Every action reply (`click`, `type`, `key`, `act`, `eval`)
carries `committed`, `quiet_ms`, `generation` and `deadline_exceeded`; the MCP
layer labels a provisional action answer as such. A visible
Turnstile/hCaptcha/DataDome widget
(`interactive_challenge`) is returned to the caller and is **not** clicked or
waited out; `solve detect` reports `human_required` without auto-clicking.

**A `2xx` status is not ready evidence**: a `200` with an empty or very short
body, a loading title or a JS-challenge query (`js_challenge`, `jsc_token`,
`solution`) is a shell and stays `unknown`/`managed_challenge` until content
appears or the budget expires. Only a document with content counts as
`ready`: enough visible text (at least 80 characters) without a
challenge/login marker, a declared non-HTML response (PDF, image, JSON, plain
text), or a rendered `403` document (`reason: soft-403`, never burns the
host). A login/auth URL path (`/login`, `/signin`, `/auth`, `/anmelden`, …) is
`login_wall` even when its body is still empty; so is a visible password
field or an e-mail/username field next to a sign-in control. A non-empty
token (`widget:token`) on a content-poor `2xx` page — empty or short body, or
a `js_challenge`/`jsc_token`/`solution` query — is the same interactive case,
not a self-solving managed challenge; only a content-rich `2xx` document with
a solved token classifies as `ready`. With `until=ready`, the library API also
accepts a caller predicate for content that is not visible text; it is
ignored for other `until` values and never overrides a challenge, block or
login wall.

Evidence is generic: `cf-mitigated`/`cf-ray`, visible German or English
interstitial text, challenge frames/resources, a verified visible embedded
widget/token and a login URL/form all count. Cloudflare interstitial
containers (`#challenge-stage`, `#challenge-form`, `#cf-challenge-running`)
are `managed_challenge` evidence, not an interactive widget; an empty hidden
`cf-turnstile-response`-style input is likewise not a widget. An iframe
response never overwrites the main document status, and a failed DOM probe
means `unknown` (keep observing), never `interactive_challenge`. The
implementation is `opt/connect/page_state.py`.

`wait` keeps the canonical `timeout` field **in milliseconds**
(`timeout: 45` is 45 ms, `timeout: 45000` is 45 s). The unknown `timeout_ms`
alias is rejected with an error instead of silently using the 15 s default.
`wait` targets are `selector`, `url`, `network-idle`, `js`, `settle`,
`phase`/`phases`, `challenge` (alias for an embedded or managed challenge)
and `settled` (any committed settled phase). A phase wait does not return
just because the last hypothesis already matched; it waits for that
hypothesis to commit.

`wait for=challenge` runs on the committed readiness model (L1 page phase →
L2 frame bound → L3 geometry → L4 hydrated surface → L5 input ready). The
default is `until=input_ready`; `until=detected` is the L1 diagnostic,
`until=surface_ready` stops at L4 and `until=none` returns a provisional
snapshot. `phase`/`phases` with `for=challenge` is rejected (use `for=phase`).
A marker or a 0×0/offscreen frame is not an answer: a deadline
returns `ok:false, code:"stage_incomplete"` with `stage`, `blocker` and
`retryable:true`, never `ok` with a partial state. See
[ARCHITECTURE.md](ARCHITECTURE.md) section 9.

### Challenge DOM mirror (phase 1 — experimental, work in progress)

A visible challenge iframe can be mirrored to a local client as a bounded DOM
tree instead of a full-page screenshot. `challenge-frames` finds vendor frames
(hCaptcha, Turnstile, reCAPTCHA, Arkose/FunCaptcha, GeeTest, DataDome),
`challenge-frames` waits for a stable visible viewport clip (L3) and
`challenge-surface` for a hydrated DOM (L4); otherwise both return
`stage_incomplete` with the level and blocker instead of an empty/partial
`ok`. `challenge-surface` serialises the frame with stable node ids, safe attributes,
open shadow roots and opaque canvas/closed-shadow markers. Opacity is no
longer a dead end: the mirror path adds a **bounded compositor texture** for
every opaque node (a single `page.screenshot(clip=node_box)`, never a
full-page screenshot and never `toDataURL`), so a canvas image grid or a video
challenge is visible and clickable. A texture is the node's visible clip:
`clip_offset`/`clip_size` keep a partly visible canvas anchored inside its
node instead of stretching it, and only the visible part is clickable.
Textures are capped in count (4), area (2 MP) and timeout (2.5 s), refreshed
only for visible nodes at `CAMOUFOX_MIRROR_TEXTURE_FPS` (default 4) and fail
closed per node with `texture_error`. A refresh compares the live frame URL,
index and root/element box against the captured `frame_bind` (2 px), so a
scrolled or moved frame yields `texture_surface_stale` instead of a stale
clip. `challenge-input` maps a click/drag/key/text event back through
`page.mouse`/`page.keyboard` (never a synthetic DOM click). Every path re-checks
that the resolved frame is a visible vendor challenge (an explicit ordinary
frame index is rejected), pointer input is hit-tested in the parent document
and inside the frame, and text/key require `document.hasFocus()` plus
target/descendant focus (never `html`/`body`). The mirror client is a
loopback-only `MirrorServer` with a random path token and a restrictive CSP; it
requires the rendered `surface_id`, rejects stale surfaces, runs no challenge
JavaScript and never sees a cookie, storage value or form value. There is no
automatic solver: replies carry `human_required`.

The direct agent call and the human mirror deliberately have different
trust levels. `challenge_input` stays target-guarded: a covered/disabled
target, a missed in-frame hit or an unfocused field sends no event. The
loopback mirror is the **human lease**: the person can see the real widget, so
an in-frame cover or a vendor `aria-disabled` label is returned as
`diagnostics`, not used as a veto. Only the committed challenge frame box and
the parent-document hit test stay hard; a host-page overlay still yields
`page_hit_test_failed`. Every mirror pointer event also carries
`frame_rel_x`/`frame_rel_y`; the human path always clicks that frame point
inside the committed box (`mapping: "frame_rel"`, `node_id_ignored: true`)
and never re-resolves the `node_id`, so a widget that replaced its nodes or
reused a path between render and click cannot redirect the click. The agent
schema does not expose those fields. The HTTP mirror does not answer such a
stale pointer event with `409`: it re-authorizes it against the current
surface. Without that point, for `key`/`text`, or for agent input the stale
render stays `stale_surface`.

The read-only `challenge_target` tool reports the real target state before a
click: target and hit descriptors, `matched`, `covered_by`,
`disabled`/`aria-disabled`, the suggested action and a `skip_node_id` when the
surface offers a visible Skip/Überspringen control. `challenge_input` uses the
same state and returns `target_covered` or `target_disabled` with those
details (no event, no `verified`) instead of a generic hit-test error. The
skip control is a hint only; nothing is clicked or forced automatically.
Visible controls are never pruned from the surface: hidden/decoy markup is
dropped first and an interactive node or opaque pixel target survives the
soft node budget up to its hard cap.

Phase 1 deliberately has no lease, popup, resume or asset pipeline. It does
not read canvas pixels: a texture is composited by the browser from the node's
own box, and the client cannot ask for any other clip. See
[docs/CHALLENGE-MIRROR.md](docs/CHALLENGE-MIRROR.md) for the surface format,
input mapping, security model and phase-2 limits.

**Auto-open.** After the committed L4 gate (`challenge-surface`) or L5 gate
(`attach_challenge`) the daemon starts a loopback `MirrorServer` and returns
`mirror_url`, `mirror_opened`, `mirror_port`, `mirror_token_required` and
`mirror_texture_fps`. On a
desktop it opens that URL with `xdg-open`/`webbrowser.open`; Camoufox stays
headless, so the human sees the challenge in their normal browser and the
input still comes back through the daemon. One server is kept per
`(page, frame)` (a second call reuses it and does not open again), the URL
path token is never logged, and `challenge_solved`, cancel/dismiss, a page
close, a context switch/close or `CAMOUFOX_MIRROR_TTL_S` stops it. A headless
host or `CAMOUFOX_MIRROR_AUTO_OPEN=0` returns the URL with
`mirror_opened: false`; an opener error never fails the surface.
`mirror_opened: true` means the launch command (`xdg-open`/`webbrowser`) was
started, not that the window has rendered; a reused mirror reports the stored
state. HTTP requests never touch Playwright: surface refresh and input go
through a queue to the daemon dispatcher with
`CAMOUFOX_MIRROR_BRIDGE_TIMEOUT_MS`. The event's own `surface_id` is kept
through the bridge (a parallel GET cannot swap it), the surface is
re-serialised after each input and always returned, so the client patches its
DOM by `data-node-id`; a label-only change (`Skip` → `Weiter`) therefore
reaches the screen without a rebuild, and focus, an active drag and decoded
textures survive the update. A monotonic `surface_rev` stamps each surface
generation; a texture reply for an older generation is discarded, and two
one-shot refresh ticks (60 ms/300 ms) plus a forced repaint of opaque nodes
follow each input while the fps-bounded long-term timer stays the only loop.
A visible texture is
refreshed through `GET /<token>/texture?node_id=…` (also on the daemon owner
thread, rate-limited to `CAMOUFOX_MIRROR_TEXTURE_FPS`, `429` above it); the
refresh stops on solve, cancel/dismiss, page close, context switch, TTL and
`session-close`.

### Challenge lease (phase 2 — experimental, work in progress)

A challenge is not always in the current tab. Login walls and form submits
often open a **new tab/popup** whose challenge iframe must be handled before
the original flow can continue. `challenge_lease.py` watches new pages per
browser context, links a popup to its opener (`opener()` plus the last agent
action and a per-tab `tab_epoch`), and creates a bounded FIFO ticket.
Confidence is `exact` (opener plus the action of the current epoch),
`epoch_window` (linked but weaker evidence) or `unlinked` (no opener; never
auto-attached).

While a ticket is `open`, `leased` or `verifying`, the daemon blocks the
mutating agent commands `click`, `type`, `key`, `goto`, `eval`, `act`,
`frame-click`, `center`, `drag`, `solve-turnstile` and `close` on the opener
**and** the challenge page with `challenge_active` plus the `challenge_id`. `probe`, `wait_session`, `list_challenges` and observation
commands stay allowed. Exactly one ticket may be leased; `attach_challenge`
binds it to the phase-1 surface and returns a lease capability in
`lease_grant` (passed back as `lease_token`). A same-tab iframe from phase 1
has no popup ticket; `challenge-surface` grants a surface-scoped
`lease_grant` bound to `(page_id, surface_id)`, so the phase-1 input path
keeps working while every input stays token-bound. As soon as a ticket for
that page is `open`/`leased`/`verifying`, `challenge-surface` returns
`challenge_active` and no grant, and a stale surface token is rejected by
`challenge-input`; only the `attach_challenge` lease is accepted. `challenge-input` rejects
any other page, a missing/foreign lease, the wrong surface and a stale token. `wait_session`
supports `for=challenge|ready|settled`; a deadline is a normal answer with
`deadline_exceeded: true`, never `blocked`.

`challenge_solved` resolves only when the target has left the challenge with
a committed phase, a vendor token is non-empty (boolean only, never the
value), the popup is closed and the opener was freshly observed as committed
**`ready`**. A committed `login_wall`, `blocked`, `nav_error`,
`interactive_challenge`, `unknown` or `rate_limited` opener is not a resume:
the call returns `resolved: false`, `reason: "opener_not_resumed"` and keeps
the gate closed. The explicit `allow_login_wall: true` option is the only way
to continue on a login wall. `retry_after_ms` tells the caller when to retry.
On success the gate opens in the **same context** (`resume_mode:
"same_context"`, `save_context_state_required: false`). Timeout,
`cancel_challenge` and `dismiss_challenge` never close a page and never burn
a host.

### Automated logins and multiple profiles

There is no universal login runner, because sites do not share one login
model. Plan for a small, site-specific runner or token grabber per flow
instead of one script that tries to cover every website:

- **Plain form + optional TOTP.** A one-shot form submitter such as
  [`extras/login/`](extras/login/README.md) can handle email/password and a
  TOTP field. Keep credentials in a keyring or a `0600` secret file, never in
  the repository or a prompt.
- **SSO/OAuth with a trusted browser.** Often the first login must be done by
  a human in the profile; afterwards the profile keeps the session. Reuse the
  same profile instead of copying cookies or tokens into a new one.
- **Passkeys/WebAuthn, QR/device approval, CAPTCHA or bot challenges.** These
  are deliberately manual or need a human-in-the-loop step. Do not build a
  bypass; open the profile headed, let the operator finish, then continue.
- **Token-only SPAs.** Some sites only expose an in-memory or
  `localStorage` token. The core does not extract tokens; use your own
  private runner/token grabber if your deployment needs it. Tokens are
  per-session: when the navigation phase is `blocked` or `login_wall`, stop
  and let a human log in again instead of retrying the same bearer. A first
  `403` can still be a challenge that resolves to `200`; read `phase`, not the
  first status line.
- **Sites with unusual device checks.** Use one browser profile per account
  and keep its cookies/state stable. A new profile, cleared storage or a
  copied token often triggers a re-login or a lock.

Run each account in its own profile (or a dedicated context where the site
allows it), acquire the account lease before automation, and keep the
login/session check outside the browser core. The optional
[`extras/login/`](extras/login/README.md) helper is a separate, opt-in
one-shot script: it submits a login form once and reads no tokens, cookies,
or storage. A private deployment's login inventory/research notes are useful
for deciding which flow a site needs; they are intentionally not shipped
with this release.

## Security

- Nothing listens on a public interface. The socket is `0600` in the session
  directory; the dashboard binds loopback.
- No token value is read out of the browser by the daemon, and none is
  returned by the MCP server or `authgrab`.
- The session guard refuses automation on `user`-kind accounts
  (`token`/`post`/`react`/`script`), enforces one lease per account, and turns
  a 401 into `login_required` + a human-only `login` action. It never retries a
  login by itself.
- Token files, cookie stores, profiles, logs and snapshots are git-ignored.
- **Egress gate:** every Playwright request is checked, not only MCP
  navigation. Redirect hops, page-initiated navigation, `history.back()`,
  `window.open()` documents and subresources are aborted when they leave the
  allowed origins. IP literals and private/local targets (`127.0.0.1`,
  `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `::1`, `fc00::/7`,
  `fe80::/10`, IPv4-mapped IPv6, decimal/octal/hex/short IPv4 forms,
  `localhost`, `*.local`, `*.internal`) are denied even with an empty
  allowlist. An exact allowlist entry (for example
  `http://127.0.0.1:8080`) is the explicit opt-in;
  `CAMOUFOX_EGRESS_ALLOW_PRIVATE=1` is the global operator opt-out.
- The egress gate does **not** resolve hostnames. DNS rebinding and a public
  name that resolves to a private address are outside this layer; traffic that
  never reaches Playwright (browser-internal pages, extensions) is outside it
  too. See `EGRESS_LIMITS` in `opt/connect/origin_policy.py`.
- The request route is the primary enforcement point. A page-level
  `framenavigated` guard blanks/closes a page whose final main-frame URL is
  denied, covering Firefox versions where `history.back()`/`window.open()`
  does not reach the route. `context.request` bypasses routes by design and is
  checked separately by the daemon's HTTP helper (including every redirect
  hop it follows).
- Do not expose the dashboard or the socket to a network. Do not run an
  untrusted MCP client against a profile that holds real logins.

## Configuration

All knobs are environment variables; `.env.example` documents every one.

| Variable | Default | Meaning |
| --- | --- | --- |
| `CAMOUFOX_HOME` | `~/.local/share/camoufox-mcp` | Installation root (profiles, logs, state) |
| `CAMOUFOX_PYTHON` | `python3` | Interpreter with the `camoufox` package |
| `CAMOUFOX_BIN` | `<HOME>/browser/camoufox` | Browser **binary** |
| `CAMOUFOX_LOCALE` | `en-US` | Fingerprint locale |
| `CAMOUFOX_SESSION_DIR` | `<HOME>/opt/connect/session` | Session dir: socket, profile, artifacts |
| `CF_SOCK` | `<session>/session.sock` | Socket used by clients |
| `CF_SESSION` | – | Context id for an agent |
| `CAMOUFOX_MARIONETTE_PORT` | `2828` | Marionette port |
| `CAMOUFOX_BIDI_PORT` | `9222` | WebDriver BiDi / CDP port |
| `CAMOUFOX_HEADLESS` | `1` | Headless browser (`0` = visible, needs a display) |
| `CAMOUFOX_IDLE_TIMEOUT` | `0` | Stop an idle daemon after N seconds |
| `CAMOUFOX_MAX_CONTEXTS` | `16` | Hard cap on live contexts; further `session_create` calls are rejected |
| `CAMOUFOX_CONTEXT_IDLE_S` | `1800` | Close empty, idle non-default contexts after N seconds (`0` = off) |
| `CAMOUFOX_EGRESS_ALLOW_PRIVATE` | `0` | Global opt-out for the private-address block (prefer an exact allowlist entry) |
| `CAMOUFOX_NAV_BUDGET` | `35` | Total seconds for one `open`/`goto`, all retries included |
| `CAMOUFOX_CHALLENGE_WAIT_MS` | `8000` | Milliseconds to wait for a self-solving `managed_challenge` (hard cap `30000`; per-call `timeout` overrides) |
| `CAMOUFOX_MIRROR_AUTO_OPEN` | `1` | Open a ready challenge mirror in the user's browser (`0` = return the URL only; headless hosts never open) |
| `CAMOUFOX_MIRROR_TTL_S` | `300` | Stop an unused loopback mirror after N seconds |
| `CAMOUFOX_MIRROR_BRIDGE_TIMEOUT_MS` | `10000` | Max wait for the daemon owner thread to answer a mirror surface/input request |
| `CAMOUFOX_MIRROR_TEXTURE_FPS` | `4` | Texture refresh rate for visible opaque nodes (`0.1..10`; `429` above it) |
| `CAMOUFOX_MIRROR_TEXTURE_MAX_NODES` | `4` | Opaque nodes textured per surface (`1..8`) |
| `CAMOUFOX_MIRROR_TEXTURE_MAX_AREA` | `2000000` | Largest texture clip in CSS pixels (`256..2 MP`) |
| `CAMOUFOX_MIRROR_TEXTURE_TIMEOUT_MS` | `2500` | Per-texture screenshot timeout (`100..10000`) |
| `CAMOUFOX_CANVAS` | `native` | `native` or `cover` (constant-time canvas) |
| `CAMOUFOX_TIMEZONE` | `UTC` | Fingerprint timezone |
| `CAMOUFOX_CAPABILITIES` | empty (`full`) | JSON capability policy |
| `CAMOUFOX_TOOLSET` | `full` | MCP tool subset: `full`, `core`, or `readonly` |
| `CAMOUFOX_RECIPES_DB` | `<HOME>/recipes.db` | Local replay-recipe SQLite database (`0600`) |
| `CAMOUFOX_RECIPE_ALLOW_VALUES` | empty (`0`) | `1` permits `store_value=true` for plain text fields; without it every recipe value is refused |
| `CAMOUFOX_OUTPUT_MAX_BYTES` | `200000` | Inline byte budget per text/JSON answer; larger answers go to an artifact |
| `CAMOUFOX_ARTIFACT_MAX` | `100` | Kept output artifacts in `<HOME>/artifacts` (oldest evicted; `0` = off) |
| `CAMOUFOX_PROXY` | empty | Browser-wide default proxy |
| `CAMOUFOX_DIALOG_POLICY` | `auto` | `auto`, `gate`, or answer/dismiss per dialog type |
| `CAMOUFOX_REMOTE` | `1` | Wait for Marionette/BiDi before READY (`0` = skip) |
| `CAMOUFOX_PERSIST_CONTEXT_STATE` | `1` | Write `contexts/<id>.state.json` (0600, credentials) |
| `CAMOUFOX_CAPTURE_BODIES` | `0` | `1` enables network response bodies without a per-call `bodies: true` |
| `CAMOUFOX_MAIN_WORLD` | `0` | Allow `mw:` init scripts in the page's main world |
| `CAMOUFOX_VARIANT` | empty | Per-profile identity variant (screen/GPU/cores, e.g. `alpha`) |
| `CAMOUFOX_CANVAS_NOISE` | `0` | Random canvas noise per read (only with a variant; less stable) |
| `CAMOUFOX_SLOTS_FILE` | `<HOME>/slots.json` | Slot registry used by `slot.py` |
| `CAMOUFOX_REQUIRE_SLOT` | `0` | Refuse context work without a slot token |
| `CAMOUFOX_GUARD_DB` | `<HOME>/session-guard.db` | Guard database |
| `MONITOR_URL`, `MONITOR_DB` | loopback :8788, `<HOME>/monitor/monitor.db` | Dashboard |
| `CAMOUFOX_SCRIPTS_DIR`, `CAMOUFOX_EXTRA_SCRIPT_ROOTS` | `<HOME>/monitor/scripts`, – | Where the monitor finds automation scripts |
| `CAMOUFOX_MONITOR_ALLOWED_HOSTS` | empty (loopback names only) | Extra exact `Host`/`Origin` names for the monitor (reverse proxy) |
| `CAMOUFOX_MONITOR_ALLOW_REMOTE` | `0` (loopback bind and peers only) | `1` allows a public bind and remote peers from the allowlist |
| `CAMOUFOX_MONITOR_ALLOWED_PEERS` | empty | Comma-separated IPs/CIDRs allowed to connect when remote mode is on |
| `CAMOUFOX_MONITOR_PROXY` | `0` | `1` accepts loopback `Origin`s on port 80/443 behind a proxy |
| `CAMOUFOX_USER_API_HOSTS` | empty (gate off) | Hosts where a user-token write is refused by the monitor |
| `CAMOUFOX_BOT_TOKEN_MARKERS` | empty | Markers that identify an official bot token |
| `CAMOUFOX_HOST_PACE`, `CAMOUFOX_HOST_COOLDOWN`, `CAMOUFOX_HOST_BURN` | `2`, `300`, `1800` | Per-host pacing |

Deadlines: `CAMOUFOX_MCP_STALL` (default `30` s without a byte from the
daemon) and the per-call deadline in `daemon()`. A navigation (all retries
included) has one total budget, `CAMOUFOX_NAV_BUDGET` (default `35` s), and
keeps the watchdog heartbeat fresh inside that bound. A self-solving challenge
adds at most `CAMOUFOX_CHALLENGE_WAIT_MS` (default `8000` ms, cap `30000`).
The daemon socket waits
120 s per request (up to 320 s for an explicit `wait`); when a client deadline
expires or the client socket disconnects, the request is marked abandoned
under a per-request lock and is skipped if the worker has not started it.
Running work is bounded by the command's own budget instead of a second,
larger socket deadline.

## Repository layout

```
opt/connect/   daemon, MCP servers, challenge mirror/lease, CV solver, policy/redaction/artifact modules
bin/           camoufox-profile, captcha-mcp
deploy/user/   systemd user units and drop-ins
monitor/       dashboard, static assets, agent client
multiagent/    slots, session guard, site-adapter helper, example config
authgrab/      cookie metadata and token presence reader
extras/login/  optional generic login helper (not core)
docs/          protocol/platform notes and the challenge-mirror design
tests/         unit tests; opt-in browser tests in tests/live/
install.sh     copy to $CAMOUFOX_HOME (+ optional units)
uninstall.sh   remove the installed tree (+ --purge for profiles/secrets/state)
CHANGELOG.md   release notes
MULTIAGENT.md, MONITOR.md, SCRIPTS.md, SESSION-GUARD.md
```

## Tests

```bash
make test        # compileall + the unit tests in tests/
./tests/run_all.sh
make leak        # cheap pre-release scan for leaked literals
```

The shipped unit tests are host-independent: no browser, no daemon, no
network, no credentials, and anything that needs a live profile lives outside
this repository. The opt-in browser tests are skipped by default:

- `LiveInitScriptTests` (`tests/test_init_script.py`, `CAMOUFOX_INIT_LIVE=1`)
  and `LiveLastTabTests` (`tests/test_last_tab.py`,
  `CAMOUFOX_LAST_TAB_LIVE=1`) run from `.github/workflows/live.yml` (manual
  dispatch or weekly, on a GitHub-hosted or self-hosted Linux runner), never
  on push.
- `LiveAuctionSmokeTests` (`tests/live/test_auction_smoke.py`,
  `CAMOUFOX_AUCTION_LIVE=1`) is a local smoke test of the release daemon
  against an auction market app running on loopback. It is read-only, not
  collected by `tests/run_all.sh`, and not part of `live.yml` because it needs
  that app. Without the opt-in it skips; with `CAMOUFOX_AUCTION_LIVE=1` a dead
  app, a missing browser or a daemon that cannot start fails the run.
- `ChallengeMirrorLiveTests` (`tests/live/test_challenge_mirror_live.py`,
  `CAMOUFOX_CHALLENGE_MIRROR_LIVE=1`) serves three loopback origins (opener,
  auth, captcha body) and fulfils a vendor challenge URL from the local captcha
  server. It builds a surface, renders the mirror in a real page and proves
  trusted click/text input in the real cross-origin frame, including parent
  overlay, focus and hit-test rejections. It aborts every non-loopback
  request and is
  skipped by default.
- `ChallengeTextureLiveTests`
  (`tests/live/test_challenge_texture_live.py`,
  `CAMOUFOX_CHALLENGE_TEXTURE_LIVE=1`) puts a fixed-pattern canvas, an animated
  canvas and a `<video>` (fed by `canvas.captureStream()`) into a vendor-URL
  iframe fulfilled from memory. It decodes the PNG texture, asserts every
  `page.screenshot` call is a node clip (no `full_page`), renders the mirror
  and finds `data:image/png` images instead of `opaque` placeholders, refreshes
  a texture through `GET /texture` (including `429`), and clicks the canvas
  through the mirror into the real iframe (`isTrusted`). No external request.
- `ChallengeLeaseLiveTests` (`tests/live/test_challenge_lease_live.py`,
  `CAMOUFOX_CHALLENGE_LEASE_LIVE=1`) drives the phase-2 popup lease end to end
  in a real Camoufox context: a loopback opener opens a real popup with a
  trusted click, the popup's `hcaptcha.com` iframe is fulfilled from loopback,
  and `wait-session`/`attach-challenge`/`challenge-input`/`challenge-solved`
  are exercised through the daemon dispatch. It also proves the opener gate,
  wrong page/lease rejection, an unlinked page that cannot be attached, a
  `login_wall` rejection when the popup closes (with `retry_after_ms`) before
  the same-context resume on committed `ready`, and that the opener is not
  closed or burned. No external request is made; the test is skipped by
  default.

```bash
# App: http://127.0.0.1:8766, title: Handwerksgilde
# (override with CAMOUFOX_AUCTION_URL / CAMOUFOX_AUCTION_TITLE).
# Free loopback ports are picked automatically (never 2828/9222).
CAMOUFOX_AUCTION_LIVE=1 \
CAMOUFOX_AUCTION_URL="http://127.0.0.1:8766" \
CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \
CAMOUFOX_BIN="$HOME/.local/share/camoufox-mcp/browser/camoufox" \
python3 -m unittest discover -s tests/live -p 'test_*.py' -v
```

`CAMOUFOX_PYTHON` must point at the interpreter that has the `camoufox`
launcher installed; `CAMOUFOX_BIN` overrides the browser binary. The test
checks `/healthz`, the homepage, a DOM snapshot, a screenshot and the captured
loopback traffic, then closes every tab and verifies the last-tab fix with a
fresh navigation. `CAMOUFOX_AUCTION_URL` and `CAMOUFOX_AUCTION_TITLE` adapt the
app under test; the title defaults to `Handwerksgilde`.

```bash
# Challenge mirror live proof (no external request, loopback only).
CAMOUFOX_CHALLENGE_MIRROR_LIVE=1 \
"$HOME/.local/share/uv/tools/camoufox/bin/python" -m unittest discover -s tests/live \
  -p 'test_challenge_mirror_live.py' -v
```

```bash
# Compositor texture live proof (canvas + video, clip-only screenshots).
CAMOUFOX_CHALLENGE_TEXTURE_LIVE=1 \
"$HOME/.local/share/uv/tools/camoufox/bin/python" -m unittest discover -s tests/live \
  -p 'test_challenge_texture_live.py' -v
```

```bash
# Phase-2 popup lease live proof (loopback opener/popup, vendor-URL iframe).
CAMOUFOX_CHALLENGE_LEASE_LIVE=1 \
"$HOME/.local/share/uv/tools/camoufox/bin/python" -m unittest discover -s tests/live \
  -p 'test_challenge_lease_live.py' -v
```

The MCP stdio server is also tested as a real subprocess against an in-process
AF_UNIX fake daemon (`tests/support/`): the wire roundtrip, the tool-to-command
matrix derived from `TOOLS`, daemon failure/denial replies,
`install.sh --force` upgrades and the Linux-only platform contract all run in
that suite. No real socket, browser or network is used.

## Documentation

- [MULTIAGENT.md](MULTIAGENT.md) — slots, contexts, and running several agents
  on one browser.
- [MONITOR.md](MONITOR.md) — dashboard, HTTP API, and the agent contract.
- [SCRIPTS.md](SCRIPTS.md) — how an automation script should read `CF_SOCK`
  and report itself.
- [SESSION-GUARD.md](SESSION-GUARD.md) — accounts, leases, and failure states.
- [SECURITY.md](SECURITY.md) — reporting a vulnerability.
- [CONTRIBUTING.md](CONTRIBUTING.md) — development workflow.
- [docs/PLATFORMS.md](docs/PLATFORMS.md) — supported platforms, Windows/macOS
  status, and the test matrix.
- [docs/CHALLENGE-MIRROR.md](docs/CHALLENGE-MIRROR.md) — challenge frame
  discovery, sanitised surface, trusted input, mirror client and phase-1
  limits.
- [docs/CAPTCHA-MCP.md](docs/CAPTCHA-MCP.md) — experimental captcha mirror
  MCP: tools, tickets, frame capture and proof rules.
- [CHANGELOG.md](CHANGELOG.md) — release notes.

## License

**GPL-2.0-only** © 2026 camoufox-mcp contributors — see [LICENSE](LICENSE).

This program is free software; you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, version 2 of the License. It is distributed without any warranty;
see the LICENSE file for the full terms.

Releases up to `v0.2.27` were published under the MIT License. Starting with
`0.2.28`, the project is licensed under GPL-2.0-only; old release snapshots
remain under the license they shipped with.

Camoufox and Firefox are licensed under the Mozilla Public License 2.0. This
project is not affiliated with Mozilla or with the Camoufox authors; it only
drives the browser.
