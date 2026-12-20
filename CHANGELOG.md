# Changelog

Notable changes to camoufox-mcp. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.28 — 2026-12-20

### Changed

- Relicensed the project from MIT to **GPL-2.0-only**. Releases up to
  v0.2.27 remain available under MIT; the 0.2.28 snapshot and later use the
  GNU General Public License version 2.

## Unreleased

### Added

- **Mirror-drag grab probe and generic tile segmentation.**
  `captcha_solve_round` no longer drags blindly from an estimated point.
  After pointer-down it sends a 6px probe and reads an after-frame; no
  highlight or tile motion means `grab_missed` and an immediate pointer-up,
  not a full drag. A confirmed grab hovers, crosses a 3px threshold, then
  uses at least eight short moves. Source candidates come from connected
  components outside the grid (interior point, area score). Saturated
  non-plus/star shapes, including animal tiles, group by hue bin. A 5x4
  lattice tolerates off-lattice outliers. Retries (`auto`, max 3) switch
  candidate and jitter; an empty target or a missed grab is never
  `solved_round`. No verify, no cookies, no challenge JS. Tests in
  `tests/test_captcha_solver.py`.

- **CV drag solver for the captcha mirror MCP.** New
  `opt/connect/captcha_solver.py` analyses a canvas PNG with only stdlib,
  NumPy and ImageMagick (`convert … rgb:-`, no PIL): it separates the cream
  background and the prompt header, derives the 5x4 cell lattice from the
  saturated tile centers (no site coordinates), classifies `plus`
  (pink/magenta), `star` (yellow/orange), `empty` and `unknown` cells, finds
  the external move tile and plans a row with two equal tiles plus one empty
  cell. The new read-only `captcha_analyze` exposes grid/tiles/external/plan
  plus a debug overlay; `captcha_solve_round` captures → analyses → drags the
  move tile with `from_point`/`to_cell` → proves the after-frame by
  re-analysis (target cell type + three equal in a row) and returns
  `solved_round`, `plan`, `attempt`, `proof`, `board_after`,
  `next_action`. Optional `auto=true` enables up to `max_retries` (≤3)
  deterministic jitter retries (`jitter_px` ≤ 8) only while the target is
  still unrecognised. It never verifies, never advances a round, reads no
  cookies/token, runs no challenge JS and calls no external API. Synthetic
  500x470 fixtures and MCP stdio tests in `tests/test_captcha_solver.py`;
  docs in `docs/CAPTCHA-MCP.md`.
- **Mixed drag for the captcha mirror MCP (`drag_cell`).** `captcha_act`
  accepts a frame-coordinate `action.from_point` instead of `from_cell` when
  the tile to move lies **outside** the declared grid (hCaptcha move puzzle):
  the drag starts at that point, still ends exactly on the `to_cell` center,
  and the result/proof carries `source_point`, `to_center`, `cell_center`
  and `target_cell` with `source_cell: null`. Exactly one of
  `from_cell`/`from_point` is required (`bad_argument` otherwise); a
  `from_point` is clamped into the canvas box but fails closed
  (`outside_frame`) outside the committed frame, before any POST. No split
  action and no auto-solve; proof and two-round gates are unchanged. Docs in
  `docs/CAPTCHA-MCP.md`; tests in `tests/test_captcha_mcp.py`.
- **Grid-cell drags for the captcha mirror MCP.** `captcha_act` accepts
  `action.kind="drag_cell"` with a frame-coordinate `grid` plus 0-based
  `from_cell`/`to_cell`; the drag is sent down/move/up at the exact cell
  centers and the result/proof carries `cell_center`, `target_cell`,
  `source_cell`, `from_center`/`to_center` and the normalized grid. Cells
  outside the declared grid fail closed (`cell_out_of_range`,
  `grid_outside_canvas`) with no POST. New read-only `captcha_grid` returns
  the canvas box, all cell centers and an optional cell-numbered overlay
  (PNG via ImageMagick, SVG fallback). Tests in `tests/test_captcha_mcp.py`.
- **Two-round state and verify gate for the captcha mirror MCP.** Each ticket
  tracks `rounds_completed`, `round_proofs` and `phase`
  (`round1|round2|verify|verify_pending|solved`). `captcha_round`
  (`next|status|reset`) records one explicitly confirmed, proven round and may
  press a visible "next challenge/round" control; `captcha_verify` posts the
  verify control only when two round proofs exist, otherwise it fails closed
  with `two_rounds_required` and no POST. `captcha_act` blocks a verify/submit
  control before two rounds (`two_rounds_required`), `captcha_state` exposes
  the round fields and `can_verify`, and `solved` is only set on an explicit
  mirror token/ready/committed signal. Nothing advances automatically.
  Docs in `docs/CAPTCHA-MCP.md`; tests in `tests/test_captcha_mcp.py`.
- **Mini captcha mirror MCP.** `opt/connect/captcha_mcp.py` (entry
  `bin/captcha-mcp`) is a standalone stdio MCP server for testing an existing
  loopback challenge mirror. It accepts only
  `http://127.0.0.1:<port>/<token>/`, reads the mirror HTML surface, polls
  `/texture` for PNG frames (single/burst, sha256 dedup, contact sheet), posts
  click/drag/type/key to `/input` with an expected surface id, diffs before/
  after frames with ambient masking, runs revision/prompt/control waits, and
  keeps per-ticket scratch frames until an explicit `purge`/TTL. It never
  imports the browser stack, executes challenge JS, reads cookies or solves a
  challenge.
  Docs in `docs/CAPTCHA-MCP.md`; tests in `tests/test_captcha_mcp.py` plus an
  opt-in live smoke test.
- **Read-only challenge target/overlay report.** The new `challenge-target`
  daemon command and `challenge_target` MCP tool report the real state at a
  mapped challenge point: target and hit descriptors (tag/id/first class/role/
  aria-label/short text), the hit's ancestor chain, `matched`, `covered_by`,
  `disabled`/`aria-disabled`, `suggested_action` and a `skip_node_id` when the
  surface offers a visible Skip/Überspringen control. `challenge-input` runs
  the same check before `page.mouse`: a covered target is `target_covered`, a
  disabled target is `target_disabled`, both with details and **no event and
  no `verified`**; the mirror client shows `covered by …` and the suggested
  action instead of a generic hit-test error. The skip control is a hint only
  (no auto-skip), and there is still no `element.click()`/`dispatchEvent`
  path. Tests in `tests/test_challenge_mirror.py`, `tests/test_mcp_tools.py`
  and `tests/test_toolset.py`.
- **Canvas/video textures in the challenge mirror.** Opaque nodes (canvas,
  video, closed-shadow hosts) are no longer a dead placeholder. The mirror
  path adds a bounded compositor texture per node: one
  `page.screenshot(type="png", clip=node_box)` with the same projection as
  input, clipped to the visible frame box and the viewport. No `toDataURL`,
  no WebGL/canvas readback, no full-page screenshot. Nodes carry `texture`
  (`data:image/png`, `source: "compositor"`, `w`/`h`, `updated_at`) or a
  per-node `texture_error`; the surface stays usable and `surface_id` is not
  affected (an animated canvas must not invalidate a lease). A texture is the
  node's **visible clip**: `clip_offset`/`clip_size` anchor it inside the node,
  so a partly visible canvas is neither stretched over its full box nor
  clickable outside the visible part. Limits default to 4 nodes / 2 MP / 2.5 s
  and are configurable via
  `CAMOUFOX_MIRROR_TEXTURE_{FPS,MAX_NODES,MAX_AREA,TIMEOUT_MS}`. The client
  renders `data:image/png` images (CSP `img-src data:`, PNG enforced by the
  server sanitiser) at the clip offset and polls only visible textures through
  `GET /<token>/texture?node_id=…` at the configured FPS (`429` above it,
  `409` for a stale surface, sanitised replacement surface). The refresh runs
  on the daemon owner thread, re-checks the frame URL, index and the live
  `:root`/element box against the captured `frame_bind` (2 px tolerance,
  `texture_surface_stale`) so a scroll/move cannot screenshot a stale clip,
  and stops with solved/cancel/close/TTL; a hidden page schedules no timer
  and `pagehide` stops it. Only the initial mirror GET
  captures textures; input replies stay DOM-only and the client carries
  unchanged textures over. Canvas/video are now valid pointer targets (the real
  in-frame hit test still decides; there is no blind placeholder click). Tests
  in `tests/test_challenge_mirror.py`, `tests/test_auto_mirror.py` and the
  opt-in live test `tests/live/test_challenge_texture_live.py`.
- **Automatic loopback challenge mirror.** `challenge-surface` (L4) and
  `attach-challenge` (L5) now start a `MirrorServer` on `127.0.0.1:0` and try
  to open its URL in the user's visible browser while Camoufox stays headless.
  Replies add `mirror_url`, `mirror_opened`, `mirror_port` and
  `mirror_token_required`. One server per `(context, page, frame)`; a duplicate
  surface reuses it without a second open and reports the stored
  `mirror_opened`. `CAMOUFOX_MIRROR_AUTO_OPEN=0` and headless hosts return the
  URL with `mirror_opened: false`; opener errors never fail the surface. HTTP
  surface/input requests go through a queue to the daemon dispatcher
  (`CAMOUFOX_MIRROR_BRIDGE_TIMEOUT_MS`); the client's `surface_id` is kept
  through the bridge, a timeout cancels the queued item, and the surface is
  re-serialised after input. A changed surface is returned so the client
  updates its DOM/geometry before the next event; the surface lease is
  reissued against it on the first new event. Input fails closed in an
  inactive context, and context switch/close stops that context's mirrors.
  The path token is never logged. The server stops on `challenge-solved`,
  cancel/dismiss (target and opener), page close and `CAMOUFOX_MIRROR_TTL_S`.
  New module `opt/connect/mirror_host.py`, tests in
  `tests/test_auto_mirror.py`.
- A browser-agnostic page state machine (`opt/connect/page_state.py`) with
  phases `navigating`, `unknown`, `managed_challenge`,
  `interactive_challenge`, `blocked`, `login_wall`, `ready`, `nav_error` and
  `rate_limited`.
  Classification is a pure function of status, response headers
  (`cf-mitigated`, `server`, `cf-ray`), title, visible text, URL, challenge
  resources/frames, widget/token presence and login fields. German/English
  interstitial markers are evidence signals, not a per-site rule.
- Injectable `Clock`/`Sleeper` (`SystemClock`, `FakeClock`) and a
  `PageStateMachine` with an idempotent, cancellable `wait_until(targets,
  deadline)`. `PhaseTracker` keeps a bounded transition log per page without
  bodies or secrets.
- `open`/`goto` replies carry `phase`, `first_status`, the newest `status`,
  `waited_ms`, `transitions`, `challenge` and `cf_mitigated`. The optional
  `until` argument is `auto` (default), `none` or a phase name; the challenge
  deadline is `timeout` in milliseconds (default
  `CAMOUFOX_CHALLENGE_WAIT_MS=8000`).
- `probe` and `list` expose the last phase per page and a bounded transition
  log; the monitor shows the phase per tab.
- **Hypothesis vs. commitment.** A phase label is only an answer when it was
  stable over a quiet window Δ (`CAMOUFOX_PHASE_QUIET_MS`, default `750`).
  Replies carry `committed`, `quiet_ms` and `generation`; `settle()` waits for
  commitment instead of returning the first matching phase; `until=none` is
  the only explicit provisional snapshot. A deadline keeps the last
  hypothesis with `committed: false` and never mints `blocked`/`ready`/
  `nav_error`.
- **Continuous page observation.** Every tab has a long-lived observer
  (response tracker + state machine) with one generation per navigation:
  `open`/`goto` create it, `click`/`type`/`eval`/`wait`/`solve`/`probe`
  refresh it, `click`/`type` watch the same generation for a bounded window,
  and `wait for=phase|challenge|settled` polls until commitment or deadline.
  `probe op=phase` refreshes and returns `phase`, `committed`, `quiet_ms`,
  `generation` and `transitions`; a new popup tab gets its own observer and
  never inherits the opener's phase.
- **Side effects only on commitment.** A host cooldown/burn is derived only
  from a committed `blocked` or `rate_limited` phase; provisional snapshots
  and deadlines never burn, close or click.
- `tests/test_phase_watch.py`: fake-clock coverage for a login wall that shows
  a popup and hCaptcha iframe seconds later, delayed iframes, a 6 s popup,
  `wait for=challenge`/`phase`/`settled`, click/type watch, generation and the
  side-effect gate.
- `tests/support/challenge_server.py`: a deterministic loopback HTTP server
  (first `403` + `cf-mitigated: challenge`, then `200` + login form) for
  integration tests without Cloudflare or internet access.
- **Phase-1 challenge DOM mirror** (`opt/connect/challenge_mirror.py`):
  `challenge-frames`, `challenge-surface` and `challenge-input` plus the MCP
  tools `challenge_frames`/`challenge_surface`/`challenge_input`. Discovery is
  vendor-host based (hCaptcha, Turnstile, reCAPTCHA, Arkose, GeeTest,
  DataDome); matching is host-only (never a query marker) and every surface/
  input path re-checks the resolved frame URL and visible box, so an explicit
  ordinary frame index is `not_a_challenge_frame`. A surface carries stable
  node ids, redacted URLs, allow-listed attributes/style values, open shadow
  roots and `opaque` markers for canvas and closed-shadow hosts. Input is
  mapped through `page.mouse`/`page.keyboard`, never
  `element.click()`/`dispatchEvent`; pointer events are hit-tested in the
  parent document (iframe must be the top hit) and inside the frame, and
  key/text require `document.hasFocus()`, a non-root active element and
  target/descendant focus.
- The mirror client is a loopback-only `MirrorServer` with a random path
  token, a restrictive CSP, inert JSON in a Shadow DOM and a fixed client
  script. It requires the rendered `surface_id`, rejects a stale surface
  without an event, never reads cookies/storage/form values or canvas pixels,
  never loads assets and does not solve a challenge (`human_required`). A
  `lease` object is a phase-1 placeholder; there is no token yet.
- `tests/test_challenge_mirror.py` covers discovery, URL negative cases,
  non-challenge frame rejection, sanitising, node ids, box mapping,
  hit-test/focus rejection, stale surfaces, trusted input, opaque content, the
  HTTP app and daemon dispatch. `tests/live/test_challenge_mirror_live.py` is
  opt-in (`CAMOUFOX_CHALLENGE_MIRROR_LIVE=1`) and proves trusted click/text in
  a real cross-origin iframe over three loopback origins, including parent
  overlay, focus and hit-test rejections, with no external request.

### Fixed

- **Captcha MCP: a `cell_center` alone no longer proves a round.** A
  `drag_cell` is only a round proof when the after-frame shows a real effect
  (effective image change or stable control/prompt transition); the cell
  metadata names the target, not the movement. An applied but ineffective
  drag now fails `captcha_round next` with `round_proof_required` instead of
  being banked as a round. Tests in `tests/test_captcha_mcp.py` use a fake
  mirror whose real drag changes the canvas and whose no-op drag leaves it
  unchanged.
- **Captcha MCP: an applied action without an after-frame is unproven.**
  After every accepted POST `captcha_act` now actively waits (bounded,
  `proof_timeout_ms`, default 6 s) for a visible after-frame while re-reading
  the surface and re-polling `/texture`, so a briefly hidden/re-rendering
  frame no longer yields `after_path: null`/`SHEET None`. If no after-frame
  can be delivered, the tool returns `isError` with
  `error_code: "after_frame_missing"`, `effective: false`,
  `proof_missing: true` and `applied_but_unproven: true`—the event may have
  happened, but it is never reported as success. A surface change also
  returns the new surface id plus the before/after paths and a `proof`
  object (`after_path`, `after_sha256`, `changed_bbox`, `roi_delta_pct`,
  `prompt`, `controls`), and never `ok`/`effective` without the image.
  `captcha_capture` in single mode waits out a hidden frame (`timeout_ms`),
  `captcha_state`/`captcha_wait` expose `proof_ready`, and a normal
  `captcha_release` retains the proof frames until the ticket TTL
  (`purge: true` deletes them immediately). `effective`/`stable_roi_change`
  now require **two real post samples**: the second frame is never
  duplicated from the first, so the ambient mask can never be empty and a
  lone animated frame cannot become a stable ROI change. A generic
  verify/submit label (or `require_proof: true`) gates `click`, `key`
  (Enter/Space), `type` and `drag` (start and end point). The gate resolves
  the **actual control at the posted frame point**, not the caller's
  `node_id`: the mirror maps human pointers by `frame_rel` and discards
  `node_id`, so a foreign id or explicit coordinates on the button cannot
  bypass it. Without a current before/after proof from the same ticket and
  surface the tool returns `proof_required`/`proof_stale`/`proof_missing`
  and sends no event. A verify proof now requires a **stable control/prompt
  transition** and a complete before/after capture (two real post samples):
  a pure ROI step—even with two pixel-identical posts—or a hash-only/
  animated delta may leave `effective: true` but is `proof_not_effective`
  and keeps the gate closed. Tests cover
  hidden-frame wait, missing after-frame, single-post animation as
  non-proof, point-based verify detection (foreign node id, canvas, drag
  start/end), prove-by-click/key/type gate with and without proof, stale
  proof, capture wait and proof retention.
- **Captcha MCP rejects a stale POST that the mirror tolerated.** The mini
  MCP re-reads the mirror surface immediately before every `captcha_act`
  POST, not only once before the texture samples. If the mirror returns 200
  with `stale_surface_tolerated: true` (the human lease re-authorizes a stale
  pointer) or the reply `surface_id` differs from `expected_surface_id`, the
  tool now returns `stale_surface`/`surface_changed` with `isError`,
  `effective: false`, `surface_changed: true` and the new handle/after frame
  instead of reporting a successful click. `captcha_wait` also reports
  `surface_changed`, and an aborted drag releases the pointer with a
  best-effort `up`. Fake mirror tests cover the race, the tolerated 200, the
  action-induced surface change and the drag release.
- **A login wall is not a resume.** `challenge_solved` now requires the
  opener's freshly committed phase to be resume-capable (`ready`). A committed
  `login_wall`, `blocked`, `nav_error`, `interactive_challenge`, `unknown` or
  `rate_limited` opener returns `resolved: false`, `reason:
  "opener_not_resumed"`, `retry_after_ms` and keeps the gate and the ticket
  active. The explicit `allow_login_wall: true` option (MCP/daemon/solve) is
  the only login-wall override and still requires commitment. The opt-in live
  test now proves this production path: the first `challenge_solved` after the
  popup closes is rejected on `login_wall`, and a bounded retry resolves once
  the opener is committed `ready`.
- **The action boundary keeps the commitment contract.** Action replies
  (`click`, `type`, `key`, `act`, `eval`) always carry `committed`,
  `quiet_ms`, `generation` and `deadline_exceeded`. The bounded watch no
  longer stops on a provisional `interactive_challenge` sample: it continues
  until that hypothesis commits (or a committed hard error), so a reply never
  presents a one-sample phase as an answer. MCP labels a missing or `false`
  commitment as `provisional`.
- **A navigation timeout is not a verdict.** `open`/`goto` budget and
  Playwright timeouts now return the provisional `navigating` hypothesis
  (`committed: false`, `deadline_exceeded: true`), keep the tab open and
  derive no cooldown. They no longer mint a committed `nav_error` and no
  longer close the tab; only real irreversible events (cancel, tab close,
  hard crash) may commit.
- **No side effect from a deadline.** Burn/cooldown requires
  `committed: true` **and** `deadline_exceeded: false`; a committed phase
  reported at the deadline never burns. `wait for=challenge` no longer matches
  a marker on a committed non-challenge phase (e.g. a login wall); it needs a
  committed `interactive_challenge`/`managed_challenge`. `key` presses get the
  same bounded post-action observation as `click`/`type`, including the
  combined `act` key path.
- **A `2xx` status is not ready evidence.** `ready` now needs a document:
  enough visible text (at least 80 characters) without a challenge/login
  marker, a declared non-HTML response (PDF, image, JSON, plain text), or a
  rendered `403` (`soft-403`). A `200` with an empty body, a loading title or a
  JS-challenge query (`js_challenge`, `jsc_token`, `solution`) is
  `unknown`/`managed_challenge` and keeps being observed until content appears
  or the budget expires. A `2xx` page that never produced content stays a
  provisional `unknown` at the deadline; the deadline does not invent
  `nav_error` and does not burn the host.
- **Login walls are detected from the URL.** A login/auth path (`/login`,
  `/signin`, `/auth`, `/anmelden`, …) is `login_wall` even when the final body
  is an almost empty `200` shell, as in `302 → /login/?reason=…`. Weak path
  words (`/authorize`, `/session`) still need login text. The DOM probe also
  detects an e-mail/username field next to a sign-in control, not only a
  password input.
- **Caller predicate for `until="ready"`.** The state machine accepts a
  predicate that can vouch for a short document when the caller explicitly
  waits for `ready`; it is ignored for `auto`/`none` and never overrides a
  challenge, block or login wall.
- **A first `403` is no longer a verdict.** `open`/`goto` used to keep the
  first status and return `403` while a managed challenge was still resolving;
  agents treated the page as blocked. They now wait for the second document
  state, report `phase`/`first_status`/`status` and a transition log. A bare
  `403`/`451` is `unknown` and stays observed until the deadline; it is not
  `blocked` before then. A rendered `403` document is `ready` (`reason:
  soft-403`). An `interactive_challenge` is returned immediately and is never
  clicked automatically.
- **Probe failures keep observing.** A failed DOM probe is `unknown`, not
  `interactive_challenge`; only a verified visible widget/token makes a page
  interactive. Iframe document responses are tracked separately and never
  overwrite the main-document status.
- **Widget beats header.** A verified visible widget is classified before
  `cf-mitigated`, so an interactive page is not waited out and burned.
- **A token on a content-poor `2xx` page is interactive, not managed.** A
  non-empty reCAPTCHA/hCaptcha/Turnstile token on a `2xx` page that has not
  produced content (empty body, visible text below 80 characters, or a
  `js_challenge`/`jsc_token`/`solution` query) is an
  `interactive_challenge`: `open` returns it at once with
  `challenge: widget:token`, never clicks or solves it and never burns the
  host. Only a content-rich `2xx` document treats a solved token as `ready`.
  Previously such a page fell through to `managed_challenge` and became
  `blocked`/burned after the deadline.
- **Interstitial containers are not widgets.** Cloudflare's
  `#challenge-stage`, `#challenge-form` and `#cf-challenge-running` count as
  `managed_challenge` evidence, not as an interactive Turnstile/hCaptcha
  widget. An empty hidden `cf-turnstile-response`/token input is not a widget
  either; only a visible/actionable challenge frame or container, or a
  non-empty token value, does.
- **Frame tracking is fail-closed.** A document response whose frame cannot be
  proven to be the main frame never overwrites the main status; it is logged
  separately. `_nav_call_timeout` accepts int and float challenge timeouts.
- **Burn only from the final phase.** The per-host cooldown is no longer
  derived from the first `403` and no extra soft-403 probe runs after the
  state machine. Only the final `blocked` (produced after the deadline) or
  `rate_limited` phase burns.
- **Budgets.** The watchdog grace and the MCP socket deadline include the
  configured challenge wait, including the default 8 s.
- **`wait` timeout contract.** `timeout` is the single canonical field, in
  milliseconds. The unknown `timeout_ms` alias is rejected with a clear error
  instead of silently falling back to 15 s, and `timeout: 45` is documented as
  45 ms.

## 0.2.27 — 2026-12-07

### Added

- Grab probing and generic tile segmentation for the captcha mirror: pointer
  down is verified with a short probe move before the full drag; source points
  come from connected components, animal tiles group by hue, and grid
  calibration tolerates one outlier. Retries only swap candidates.

## 0.2.26 — 2026-12-07

### Fixed

- Include the CV drag solver and the strict round-proof change in the release;
  0.2.25 was an intermediate commit without the solver.

## 0.2.25 — 2026-12-07

### Added

- CV drag solver (`captcha_analyze`, `captcha_solve_round`): detects a 5x4
  board, classifies plus/star/empty tiles, finds the external move tile and
  plans "three equal in a row" with jitter retries and after-frame checks.

### Fixed

- A round is only confirmed by an effective action or a stable control
  transition; a cell center alone is no longer accepted.

## 0.2.24 — 2026-12-07

### Added

- Mixed grid drag in the captcha MCP: `drag_cell` accepts either `from_cell`
  or an exact `from_point` for a source outside the grid, while the target is
  a calibrated cell center. This closes the external-tile-to-grid case.

## 0.2.23 — 2026-12-07

### Added

- Captcha MCP grid calibration (`captcha_grid`) and `drag_cell` actions using
  exact cell centers (0-based rows/cols), with optional overlay image.
- Two-round state (`captcha_round`, `captcha_verify`): verify is refused until
  two proved rounds exist; `solved` still requires an explicit ready/token
  signal.

## 0.2.22 — 2026-12-07

### Fixed

- Captcha MCP actions now require an after-frame proof; verify/submit controls
  need two real post samples and a stable control/prompt transition. Hidden
  frames are polled, not treated as terminal, and ROI-only animation deltas can
  no longer satisfy the verify gate.

## 0.2.21 — 2026-12-07

### Added

- Standalone captcha mirror MCP (`bin/captcha-mcp`): attach/state/capture
  (single/burst/contact sheet), act (click/drag/type/key with causal
  pre/post diff), diff, wait and release. It talks only to a loopback mirror,
  keeps ticket/frame/lease context, tolerates no stale surface as a success
  and wipes scratch frames on release/TTL.

## 0.2.20 — 2026-12-07

### Fixed

- Human mirror input is no longer rejected by synthetic covered/disabled
  target checks; only frame-box and parent-hit guards remain. Pointer events
  carry a frame-relative point and never reuse a stale node path, so canvas
  selection, skip/next buttons and visual feedback survive surface updates.
  Keyed DOM patching and forced DOM/texture refresh keep the live challenge
  interactive.

## 0.2.19 — 2026-12-07

### Added

- Read-only `challenge-target`/`challenge_target` reports why a DOM control
  cannot be clicked: matched target, real hit element, covering descriptor,
  disabled state and a skip hint. Covered/disabled inputs are rejected before
  any mouse event and never reported as verified.

## 0.2.18 — 2026-12-07

### Fixed

- Mirror input errors referenced the module-level `_clean_text` helper without
  importing it, turning every rejected click into a `NameError`. The daemon
  now aliases the sanitizer, so mirror clicks/typing reach the real challenge
  frame and return actionable errors.

## 0.2.17 — 2026-12-07

### Added

- Canvas/video/closed-shadow challenge nodes are rendered as compositor
  textures in the mirror. Only a clipped `page.screenshot` per opaque node is
  used (no canvas readback, no full-page screenshot); partial clips are
  anchored at their visible offset, textures refresh at a bounded FPS, and a
  stale frame box fails closed before any screenshot.

## 0.2.16 — 2026-12-07

### Added

- A ready challenge surface automatically starts a loopback-only mirror server
  and opens the mirror in the user's visible browser while Camoufox stays
  headless. Auto-open is configurable, failures do not block the surface, and
  the server is scoped to one page/frame and stopped on solve/cancel/close/TTL.
  Input uses an owner-thread bridge; stale event surface IDs and context
  mismatches are rejected.

## 0.2.15 — 2026-12-07

### Changed

- Challenge waits now use the L1–L5 committed-readiness model: page phase,
  frame bound, visible/stable geometry, serialized surface, and input-ready
  are separate monotone stages with parent fingerprints and a quiet window.
  `wait for=challenge` defaults to `input_ready`; intermediate stages return
  `stage_incomplete` instead of an empty success. Leases are issued only after
  the relevant stage, and readiness codes survive MCP redaction.

## 0.2.14 — 2026-12-07

### Fixed

- Nested and closed-shadow challenge frames now get geometry from Firefox's
  top-level `:root` projection, clipped by ancestor boxes and the viewport;
  no offset addition, 0×0/sibling frames are skipped, depth is limited to 5 and
  unstable geometry fails closed. The mirror client's hit test inverts the
  same scale/shift/local-origin projection, and the live test drives the real
  mirror client with scale, clipping and a closed shadow host.

## 0.2.13 — 2026-12-07

### Fixed

- A challenge lease no longer resumes merely because the opener has any
  committed phase. `challenge_solved` requires a committed `ready` opener;
  `login_wall`/`unknown`/`blocked`/`rate_limited` keep the gate closed and
  return `opener_not_resumed` with a retry hint. The real Popup live test now
  exercises this production path.

## 0.2.12 — 2026-12-07

### Fixed

- **Surface lease cannot bypass the popup gate.** `challenge-surface` issues a
  same-tab surface lease only when the page has no ticket in
  `open`/`leased`/`verifying`; on a challenge page of an active ticket it
  returns `challenge_active` with the `challenge_id` and no grant.
  `challenge-input` rejects a surface token while the page has an active
  ticket (`challenge_lease_required`); only the `attach-challenge` ticket lease
  is accepted. A stale surface token issued before the ticket existed is
  therefore inert. Tests cover no-ticket (works), open ticket (no grant) and an
  old surface token with an active ticket (input refused).

## 0.2.11 — 2026-12-07

### Fixed

- **Fresh token evidence only.** `challenge_solved` no longer ORs a probe with
  the stored ticket flag. A token that disappears clears the earlier evidence,
  so an old challenge cannot resolve on stale token state.
- **No generation desync after a failed `goto`.** The watcher advances its
  epoch/generation only on the successful navigation path, adopting the phase
  observer's real generation. A failed navigation leaves the baseline intact;
  the next real observation is not rejected as stale.
- **Phase-1 same-tab input restored.** `challenge-surface` now issues a
  surface-scoped `lease_grant` bound to `(page_id, surface_id)`; a popup uses
  the ticket lease. `challenge-input` requires the explicit page, the matching
  surface and a valid token, so the phase-1 iframe path is not dead while the
  gate/page binding stays strict.
- **`tab_epoch` belongs to the target.** The ticket stores the target page's
  epoch (not the opener's old action epoch), the stale check uses the ticket
  baseline and the page's current epoch, and the daemon refresh passes the real
  `tab_epoch` on every observation.
- **Gate coverage.** `frame-click`, `center`, `drag`, `solve-turnstile` and
  `close` are gated on opener and target; closing a challenge tab requires
  cancel/dismiss (or a resolve).
- **FIFO eviction is explicit.** When the ticket cap is reached, the oldest
  live ticket is marked `abandoned` (reason `evicted`), its gate is released and
  its popup stays open.
- **Cancel needs the owner token.** Cancelling/dismissing a live lease requires
  its `lease_token`; a final/expired ticket remains idempotent without one.

### Added

- `RealObservationTests` drives the real `_sync_pages`/`_refresh`/phase
  observer path with fake pages and an injected phase clock, including a failed
  `goto` and target `tab_epoch` refresh (no browser, no socket, no wall sleep).

## 0.2.10 — 2026-12-07

### Added

- Phase 2 of the challenge handoff: a context-wide `ContextChallengeWatcher`
  (`opt/connect/challenge_lease.py`) detects new pages/popups, links them to
  their opener (`opener()` + last action + `tab_epoch`, confidence
  `exact`/`epoch_window`/`unlinked`) and keeps a bounded FIFO of tickets.
  `detected/open/leased/verifying/resolved/expired/abandoned` states, one
  lease per context, a 120 s ticket TTL and no phase inheritance from the
  opener.
- Action gate for the opener and the challenge page: `click`, `type`, `key`,
  `goto`, `eval` and `act` fail with `challenge_active` + `challenge_id`
  while a ticket is `open`, `leased` or `verifying`. `probe`, `wait_session`,
  `list_challenges` and observation commands stay allowed.
- Daemon commands and MCP tools `wait-session`/`wait_session`,
  `list-challenges`/`list_challenges`, `attach-challenge`/`attach_challenge`,
  `challenge-solved`/`challenge_solved` and
  `cancel-challenge`/`dismiss_challenge`/`cancel_challenge`/
  `dismiss_challenge`. `wait_session` supports `challenge|ready|settled`; a
  deadline is `deadline_exceeded`, never `blocked`.
- `challenge-input` now requires an explicit page id and a valid lease token;
  another page is rejected with `challenge_page_mismatch`. Attach returns the
  capability as `lease_grant` because `redact_obj` blanks `*token` keys.
- Same-context resume: `challenge_solved` requires a committed target exit, a
  boolean-only non-empty vendor token, a closed popup and a freshly committed
  opener; success returns `resumed`, `resume_mode: "same_context"` and
  `save_context_state_required: false`. Timeout/cancel/dismiss never close a
  page and never burn a host.
- Tests: `tests/test_challenge_lease.py` (synthetic multi-origin popup flow,
  fake clock, lineage, gate, lease, input, solve/resume, timeout/cancel, stale
  events, unlinked popup, daemon dispatch). `challenge_mirror.token_present`
  probes a vendor token field without returning its value.

### Changed

- `challenge_mirror.py` gained a boolean token-presence probe used by the
  lease. Phase-1 surface/input behaviour and the placeholder `lease` object
  are unchanged.
- The `readonly` toolset includes `wait_session`, `list_challenges`,
  `challenge_frames` and `challenge_surface`; `attach_challenge` (surface
  result) is fenced as untrusted page content.

## 0.2.9 — 2026-12-07

### Added

- Phase 1 of a live DOM mirror for interactive challenge frames. A challenge
  frame is discovered by vendor host, serialized with stable node IDs, layout
  and sanitized styles, and served through a loopback-only mirror client.
  Pointer/keyboard input is mapped back to the real frame as trusted events;
  stale surfaces, wrong frames, unfocused keyboard input and page-level
  overlays are rejected. Canvas/closed shadow content stays opaque in this
  phase. No captcha auto-solving.

## 0.2.8 — 2026-12-07

### Fixed

- `click` no longer reports success for a blind coordinate click. Selector/ref
  clicks scroll the target into view; coordinates are checked against the
  viewport and `elementFromPoint`, and a non-actionable target is an error
  unless `force`/`require_target=false` is explicit. This prevents a silent
  miss (e.g. a submit button below the viewport) from being mistaken for a
  page state that never changed.

## 0.2.7 — 2026-12-07

### Changed

- A page phase is now a **hypothesis** until it stays stable for a quiet
  window; only then is `committed=true`. Deadlines never mint a phase
  (`blocked`/`ready`/`nav_error`); they return the last hypothesis with
  `committed=false`. A per-tab observer follows navigation generations and
  action-triggered changes, so delayed popups/captchas are observed instead
  of being frozen at the first snapshot.
- `open`/`navigate` default to `until=settled`. Action and wait replies carry
  `committed`, `quiet_ms`, `generation` and transitions; navigation timeouts
  are provisional and keep the tab open. Burn/cooldown and other side effects
  require a committed phase. Tests cover delayed hCaptcha popups, SPA
  replacements, late iframes, probe failures and deadline semantics.

## 0.2.6 — 2026-12-07

### Fixed

- A non-empty captcha token on a 2xx page that has no reliable content (or a
  JS-challenge query) is now `interactive_challenge`, not
  `managed_challenge`. It is passed to the human and never auto-solved or
  burned. A normal long page with a solved token remains `ready`.

## 0.2.5 — 2026-12-07

### Fixed

- A 2xx response is no longer treated as a ready document. Empty or very
  short shell pages, `js_challenge`/`jsc_token` URLs and loading titles keep
  the page in `managed_challenge`/`unknown` until content appears or the
  deadline expires. Login URLs and login forms classify as `login_wall`.
  Verified live against Reddit: the shell becomes readable after the
  JS challenge; the legacy login redirect classifies as a login wall.

## 0.2.4 — 2026-12-07

### Changed

- `open`/`goto` no longer treat the first HTTP response status as a verdict.
  A new page-phase state machine classifies `managed_challenge`,
  `interactive_challenge`, `blocked`, `login_wall`, `ready`, `nav_error` and
  `rate_limited`, records timestamped transitions and waits for self-solving
  Cloudflare interstitials up to a deadline. `blocked` is only set after that
  deadline; a bare 403 is not a verdict.
- MCP navigation results include `phase`, `first_status`, final `status`,
  `waited_ms` and transitions. A hidden empty token input is not treated as
  an interactive widget.
- `wait` uses one documented `timeout` in milliseconds; `timeout_ms` is
  rejected instead of silently falling back to the default.
- Tests include a local challenge server and fake-clock state-machine cases;
  no site-specific or Cloudflare hardcode.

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
