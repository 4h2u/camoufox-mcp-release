# Mini captcha MCP (mirror test driver)

`opt/connect/captcha_mcp.py` is a standalone **stdio MCP server** for exercising
an existing challenge mirror. It speaks to the mirror's loopback HTTP only.

```
MCP client ──stdio JSON-RPC──► captcha_mcp.py ──HTTP──► 127.0.0.1:<port>/<token>/
```

It does **not** import Camoufox or Playwright, does **not** execute challenge
JavaScript, does **not** read cookies or credentials and does **not** solve
anything. A human or an agent inspects the frames and decides what to do next.

## Start

```bash
# From the repository root:
python3 opt/connect/captcha_mcp.py
# or
./bin/captcha-mcp
```

The server uses newline-delimited JSON-RPC. `Content-Length` framing is also
accepted on input, and a framed request is answered with a framed response.

Example client configuration (the exact wrapper differs per MCP client):

```json
{
  "mcpServers": {
    "captcha-mirror": {
      "command": "python3",
      "args": ["/path/to/camoufox-mcp/opt/connect/captcha_mcp.py"]
    }
  }
}
```

## Ticket handle

Every successful tool result contains:

```json
{
  "ticket_id": "0123456789abcdef",
  "surface_rev": 3,
  "frame_epoch": 1,
  "lease_rem_ms": 241500,
  "committed": false
}
```

| Field | Meaning |
| --- | --- |
| `ticket_id` | In-memory ticket. It does not contain the mirror URL token. |
| `surface_rev` | Semantic revision: increments when `surface_id`, frame, prompt or a control's role/label/enabled changes. Polling the mirror does not increment it by itself. |
| `frame_epoch` | Increments when the mirror reports a different `frame_id`. |
| `lease_rem_ms` | Remaining ticket TTL in milliseconds. |
| `committed` | Only true when the mirror explicitly reports `committed`/`solved`/`resolved`, or an input reply does. It is never inferred from pixels. |

## Tools

### `captcha_attach`

`url` must be exactly `http://127.0.0.1:<port>/<8..64 lowercase hex token>/`.
`ttl_ms` defaults to 300000 (max 900000). Returns `prompt`, `text_lines`,
`controls` (`node_id`, `role`, `label`, `box`, `enabled`), `media_nodes`,
`surface` and the handle.

### `captcha_state`

Reads the live mirror HTML snapshot again and returns the current `prompt`,
`controls`, `frame_epoch`, `surface_id`, `mirror_surface_rev`, `committed` and a
small journal summary. `proof_ready` and `proof` describe whether the latest
before/after evidence is still valid for the live surface (see
[Verify gate](#verify-gate)). It also returns `rounds_completed`,
`rounds_required`, `round_proofs`, `phase`, `solved` and `can_verify`
(`true` only after two confirmed rounds while the verify POST is still
pending).

### `captcha_capture`

Polls `/<token>/texture` for one node (default: the first visible
canvas/video/opaque node).

| Argument | Default | Limit |
| --- | --- | --- |
| `mode` | `single` | `single` or `burst` |
| `duration_ms` | `500` (burst) | 5000 |
| `fps` | `4` | 0.1–12 |
| `sheet` | `true` | contact sheet via ImageMagick `montage`, HTML fallback |
| `inline_single` | `false` | base64 only for a single frame |
| `timeout_ms` | `2000` | single-mode wait for a hidden/re-rendering frame (0–10000) |

Frames are written to `/tmp/cf-captcha-<ticket>/` (directory `0700`, files
`0600`), deduplicated by `sha256`, and returned as paths plus hashes and
`t_ms` offsets. A burst is capped at 60 frames.

A frame that is hidden while the challenge re-renders is not an immediate
error: in `single` mode the tool polls `/texture` and reloads the surface until
the frame is visible again or `timeout_ms` expires. A malformed node id still
fails at once.

### `captcha_grid`

Read-only calibration for an image grid. It resolves the canvas node (or
`node_id`), returns the canvas box in **frame coordinates**, every 0-based cell
center and an optional overlay image with cell numbers. It never posts an input
event and does not change the round state.

```json
{
  "ticket": "…",
  "node_id": "0.1",
  "rows": 4,
  "cols": 5,
  "inset": {"top": 0, "right": 0, "bottom": 0, "left": 0},
  "cell_offset": {"x": 0, "y": 0},
  "overlay": true
}
```

The reply contains:

| Field | Meaning |
| --- | --- |
| `canvas` | `{x,y,w,h}` of the canvas node in frame coordinates |
| `grid` | absolute grid box, `rows`, `cols`, `inset`, `cell_offset` |
| `cells` | `number` (= `row * cols + col`), `row`, `col`, frame `center` and texture-pixel `image` coordinates |
| `overlay_path` / `overlay_kind` | PNG via ImageMagick, SVG fallback |

Rows and columns are **0-based**. `grid.x`/`grid.y` are offsets inside the
canvas box; the default grid covers the whole canvas.

### `captcha_analyze`

Read-only CV analysis of the current canvas (one texture capture, no input
event). It calibrates the 5x4 board from the saturated tile centers, classifies
every cell (`plus`, `star`, `empty`, `unknown`), locates the external move tile
and proposes a three-in-a-row drag. Nothing is verified and no round is
advanced.

```json
{"ticket": "…", "overlay": true, "timeout_ms": 2000}
```

| Field | Meaning |
| --- | --- |
| `grid` | `rows`, `cols`, `pitch`, `box_image` and `box_frame` (the detected cell area) |
| `tiles` | every cell with `type`, `confidence`, image and frame center |
| `tiles_grid` | the 4x5 type matrix, row-major |
| `external` | type, confidence and frame `source_point` of the move tile |
| `plan` | `row`, `col`, `type`, `triple_cols`, image + frame `source_point`/`target_center`, or `null` |
| `plan_error` | `{code, message}` when a plan is impossible (e.g. `no_plan`) |
| `analysis_uncertain` / `uncertainty` | fail-closed calibration result |
| `overlay_path` / `overlay_kind` | debug overlay (PNG via ImageMagick, SVG fallback) |
| `read_only`, `policy` | always `true` / no input, no auto-solve |

### `captcha_solve_round`

One bounded solver step: capture → analyse → `drag_cell` from the external
tile's frame point to the detected empty cell → after-frame proof → re-analyse.
It **never** clicks verify and **never** calls `captcha_round next`; on success
`next_action` is `"captcha_round next"` and the caller must ask explicitly.

```json
{
  "ticket": "…",
  "auto": false,
  "max_retries": 2,
  "jitter_px": 4
}
```

`auto: false` (default) makes exactly one drag. `auto: true` allows up to
`max_retries` (0..3) extra attempts. A retry is not a repeat of the same
point: it re-captures, then uses the next scored source candidate
(`(attempt - 1) % n`) plus the existing deterministic jitter
(`2, 4, 6 … px`, capped by `jitter_px` ≤ 8) on the grab and drop point.
There is no blind retry loop and no site-specific coordinate table.

`captcha_solve_round` does not use the coarse 4-step drag. It hovers the
source, sends a 3px threshold move, presses down, then a 6px probe. An
after-frame must show a tile highlight or motion in that window; otherwise
the pointer goes up immediately and the reply is `grab_missed: true` with
`solved_round: false`. A confirmed grab continues with at least eight short
moves and one up. Events are mirror pointer events only.

Source candidates are connected components outside the grid. The score is
the component area (edge contact halves it); the point is the interior, not
a label or the bounding-box edge. Tile types stay `plus` / `star` for the
saturated pink and yellow shapes. Other saturated shapes, including animal
tiles, are grouped as `group:<hue-bin>` from colour and contour, not from a
plus/star-only classifier. A 5x4 lattice is fit from tile centres; a single
off-lattice component is an outlier and does not by itself set
`analysis_uncertain`.

The reply contains `solved_round`, `grab_missed`, `source_candidate`,
`plan`, `attempt`, `attempts`, `proof` (before/after path, `applied`,
`effective`, cell/source metadata), `board_after` (post-drag type matrix,
target, `triple_cols`) and `next_action`. Success is the expected type in
the target cell, or a stable control transition that does not contradict an
empty/unknown target. `grab_missed`, a no-op drag, and a control-label flip
while the target stays empty are never reported as solved. Failures remain
`analysis_uncertain` (no calibratable grid, missing move tile) or `no_plan`.

### `captcha_act`

Requires `expected_surface_id`. The mirror state is re-read both before the
tool starts and immediately before every POST; a changed `surface_id` fails
closed with `stale_surface` and no POST is sent. Supported actions:

* `click` — `node_id` (+ optional `rel_x`/`rel_y`, node-relative) or
  `frame_x`/`frame_y` (frame-relative)
* `drag` — start point plus `to_x`/`to_y` (frame-relative), sent as
  down/move/up
* `drag_cell` — `grid` and `to_cell` (0-based `{row,col}`), plus **exactly
  one** of `from_cell` (0-based `{row,col}`) or `from_point`
  (frame-coordinate `{x,y}`, for a mixed drag). The tool computes the exact
  cell centers and sends the drag as down/move/up. No pixel guessing; a
  `from_point` is clamped into the canvas box only.
* `type` — focuses `node_id` with a click, then sends the text
* `key` — sends one key to `node_id`

`drag_cell` grid coordinates are frame coordinates anchored at the canvas box:

```json
{
  "kind": "drag_cell",
  "node_id": "0.1",
  "grid": {"x": 0, "y": 0, "w": 500, "h": 470, "rows": 4, "cols": 5},
  "from_cell": {"row": 2, "col": 4},
  "to_cell": {"row": 1, "col": 4}
}
```

For hCaptcha-style puzzles the tile to move sits **outside** the grid. Send
its frame-coordinate center instead of `from_cell`; the drag then starts at
that point and still ends exactly on the `to_cell` center:

```json
{
  "kind": "drag_cell",
  "node_id": "0.1",
  "grid": {"x": 110, "y": 0, "w": 390, "h": 470, "rows": 4, "cols": 5},
  "from_point": {"x": 55, "y": 240},
  "to_cell": {"row": 3, "col": 2}
}
```

`from_point` uses the same frame coordinates as `grid` and the cell centers.
It is clamped into the canvas box (a border tile can still be grabbed) but a
point outside the committed challenge frame is a hard `outside_frame` error
with no POST. Supplying neither or both of `from_cell`/`from_point` fails
closed with `bad_argument`.

`center_x = canvas.x + grid.x + inset.left + (col + 0.5) * usable_w / cols`
and `center_y = canvas.y + grid.y + inset.top + (row + 0.5) * usable_h / rows`.
The result and proof carry `cell_center` (target center plus row/col),
`target_cell`, `source_cell` (`null` for a mixed drag), `source_point`,
`from_center`, `to_center` and the normalized grid. A cell outside
`rows`/`cols` or a grid outside the canvas fails closed with
`cell_out_of_range`/`grid_outside_canvas` before any POST.

The mirror receives `surface_id` plus `frame_rel_x`/`frame_rel_y`. The tool
captures two pre and two post texture samples, masks ambient motion, and sets
`effective` only for a stable control transition or a stable ROI change
(pixel delta above the ambient mask, default 0.5%). Typed text is never echoed
or journaled (only its length is kept).

`effective`/`stable_roi_change` require **two real post samples**. If the
second post frame stays hidden, the tool keeps the first after-frame as
evidence (`after_path`/`proof`) but does not duplicate it as `post2`, so the
ambient mask is never empty and an animation cannot be reported as a stable
ROI change. Such an action is `effective: false`; an after-frame alone is not
a proof of effect.

After every accepted POST the tool **waits actively** for a visible
after-frame (`proof_timeout_ms`, default 6000, max 10000) instead of sampling
once. The wait reloads the surface and re-polls `/texture` through a frame
that is briefly hidden, stale or offscreen. `after_path`/`proof` are therefore
present for an applied action whenever the mirror can deliver a texture; if it
never can, the result is `isError` with

```json
{
  "error_code": "after_frame_missing",
  "effective": false,
  "applied": true,
  "applied_but_unproven": true,
  "proof_missing": true,
  "after_path": null
}
```

The event may still have been applied in the mirror; the tool does not claim
an effect without an image. When the surface changed, `previous_surface_id`,
`surface_id` and `proof` describe the new surface and its after-frame:

```json
{
  "previous_surface_id": "…",
  "surface_id": "…",
  "before_path": "/tmp/cf-captcha-…/act-…png",
  "after_path": "/tmp/cf-captcha-…/act-…png",
  "proof": {
    "after_path": "…",
    "after_sha256": "…",
    "changed_bbox": {"x": 0, "y": 0, "w": 0, "h": 0},
    "roi_delta_pct": 0.0,
    "prompt": "…",
    "controls": []
  },
  "applied_but_unproven": true
}
```

The 200 reply is checked too. If it carries `stale_surface_tolerated=true`
(the real human mirror re-authorized a stale pointer against a new surface) or
its `surface_id` differs from `expected_surface_id`, the tool returns
`stale_surface`/`surface_changed` with `isError`, `effective=false`,
`surface_changed=true` and the new handle/after frame. A surface change is
never reported as a verified action. An aborted drag still sends a best-effort
`up` on the current surface so the browser pointer is not left pressed.

### `captcha_round`

Explicitly confirms one image round. Nothing advances automatically.

| `action` | Effect |
| --- | --- |
| `next` | Records the latest proven round, increments `rounds_completed` and sets `phase` to `round2` (after round 1) or `verify` (after round 2). For round 1 it may press a visible "next challenge/round" control; the surface change is the expected effect. |
| `status` | Read-only state, next control and latest proof |
| `reset` | Clears `rounds_completed`/`round_proofs` and returns `phase` to `round1` |

A round is proven by an applied action whose `after_path` exists on the current
surface **and** that shows an effective image change or a stable control/prompt
transition. A `drag_cell` must carry `cell_center`/`target_cell`, but that
metadata only names the target: a drag that leaves the board unchanged is
**not** a round proof (`round_proof_required`). Reusing the same after-frame
for a second round fails with `round_proof_consumed`; `next` without such a
proof fails with `round_proof_required`. The page-1/2 control
(`Nächste Herausforderung`/`Next challenge`) is only pressed by an explicit
`captcha_round next`.

### `captcha_verify`

Submits the challenge only when **two** rounds are confirmed and both round
proofs are on disk. With fewer rounds it fails closed with
`two_rounds_required` and sends **no POST**. `proof_paths` (optional) must match
the recorded round `after_path`s. The verify control is located by its generic
label; the POST is still checked against the live `surface_id`.

On a 200 reply the phase becomes `verify_pending`; `solved` is only set when
the mirror explicitly reports `committed`/`solved`/`token_ready`/`ready` (the
token value is never returned). A second `captcha_verify` without a new state
fails with `verify_already_sent` and does not post again.

### Verify gate

A control labelled with a generic check/submit verb (`verify`, `check`,
`confirm`, `submit`, `überprüfen`, `prüfen`, `bestätigen`, `absenden`,
`vérifier`, `verificar`, …; a verb list, not a site selector) or any action
with `require_proof: true` may only be clicked together with the proof of the
latest applied action:

```json
{
  "action": {"kind": "click", "node_id": "0.2"},
  "require_proof": true,
  "proof_path": "<after_path of the previous captcha_act>"
}
```

`captcha_act` also requires `rounds_completed >= 2` for such a control and
otherwise returns `two_rounds_required` pointing at `captcha_verify`.
`proof.after_path` is accepted as an alternative to `proof_path`. The gate
covers every input kind that addresses the labelled control—`click`, `key`
(Enter/Space on a button), `type` and `drag`—so a verify control cannot be
activated by click, keyboard, text input or a drag down/up without proof.
Because the mirror maps human pointers by `frame_rel_x`/`frame_rel_y` and
discards `node_id`, the gate resolves the **actual target at the posted frame
point** (and both the start and end point of a drag). A foreign `node_id`, or
an explicit `frame_x`/`frame_y` on the button, therefore cannot bypass it;
conversely a verify `node_id` whose posted point is the canvas is not gated.
`require_proof: true` still gates any control and any coordinate-only input.

The gate checks, before any POST, that the proof

* belongs to this ticket's scratch directory and is its latest `after_path`,
* still has both `before_path` and `after_path` on disk,
* was recorded with `applied: true`, `stable_control_transition: true` (a real
  control/prompt transition) and no `surface_changed`; a pure ROI, animation
  or hash-only frame delta is **not** a verify proof even when it makes the
  action `effective`,
* has a complete before/after capture (two real post samples), and
* still describes the live `surface_id`.

Otherwise the tool fails closed with `isError` and `proof_required`,
`proof_missing`, `proof_stale`, `proof_invalid` or `proof_not_effective`, and
**no** input event is sent. `captcha_state` and `captcha_wait` return
`proof_ready` so an agent can check the gate before trying to submit;
`proof_ready` is false once the surface changes, the proof files are gone or
the last action had no stable control/prompt transition (a drag that only
changes pixels, or ambient animation, leaves `effective` possibly true but
`proof_ready` false).

### `captcha_diff`

Pixel diff, changed bbox, mean/max delta and a 64-bit dHash for two PNG frame
paths, with an optional `roi`. Missing decoder support degrades explicitly
(`decoder_unavailable`) instead of inventing a verdict.
It takes no ticket, so its `handle` is `null`; the paths carry the identity.

### `captcha_wait`

Polls until `rev_advance`, `prompt_change`, `controls_change` or `resolved`
(an explicit mirror signal only). `quiet_ms` requires the matched state to stay
unchanged; `timeout_ms` defaults to 5000. Returns `matched`, `committed`,
`timed_out`, `waited_ms`, `surface_changed`, `proof_ready`, `proof` and the
transition list.

### `captcha_release`

Ends the ticket journal. **By default the scratch frames are retained** until
the ticket's original TTL (at least 30 s) so the before/after proof can still
be reviewed; the TTL reaper deletes them afterwards. Pass `purge: true` to
delete them immediately. It never closes the browser or the mirror process.
The result reports `frames_removed`, `frames_retained`,
`retained_until_ms` and `scratch_removed`.

## Safety and limits

* Strict loopback allowlist: `127.0.0.1` only, no `localhost`, no `::1`, no
  userinfo, no query/fragment, no extra path segment, no HTTPS, no redirects.
* The path token is kept in memory and never appears in a tool result, error
  message or log line.
* No cookies, no credentials, no challenge script, no auto-solve.
* At most 8 live tickets, 300 frames per ticket, 8 actions per second per
  ticket, 60 frames per capture.
* Text is capped at 2000 characters; typed text is not journaled.

## Tests

```bash
python3 -m compileall -q opt/connect/captcha_mcp.py opt/connect/captcha_solver.py \
  tests/support/captcha_mirror.py tests/support/captcha_board.py
python3 -m unittest tests.test_captcha_mcp -v
python3 -m unittest discover -s tests -p 'test_captcha_solver.py' -v
./tests/run_all.sh
```

The unit suite uses a fake loopback mirror (HTML snapshot, `/texture`,
`/input`) and the real stdio server as a child process; no browser and no
external network. The solver fixtures are synthetic 500x470 canvases
(NumPy shapes, ImageMagick prompt header/overlay); a canvas that does not
change after a drag is treated as an ineffective drag, never as a solve.

An opt-in live smoke test against an existing mirror is available:

```bash
CAPTCHA_MCP_LIVE=1 CAPTCHA_MCP_URL='http://127.0.0.1:PORT/TOKEN/' \
  python3 -m unittest tests/live/test_captcha_mcp_live.py -v
```

It is not part of `tests/run_all.sh`.
