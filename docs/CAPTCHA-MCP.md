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
small journal summary.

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

Frames are written to `/tmp/cf-captcha-<ticket>/` (directory `0700`, files
`0600`), deduplicated by `sha256`, and returned as paths plus hashes and
`t_ms` offsets. A burst is capped at 60 frames.

### `captcha_act`

Requires `expected_surface_id`. The mirror state is re-read both before the
tool starts and immediately before every POST; a changed `surface_id` fails
closed with `stale_surface` and no POST is sent. Supported actions:

* `click` — `node_id` (+ optional `rel_x`/`rel_y`, node-relative) or
  `frame_x`/`frame_y` (frame-relative)
* `drag` — start point plus `to_x`/`to_y` (frame-relative), sent as
  down/move/up
* `type` — focuses `node_id` with a click, then sends the text
* `key` — sends one key to `node_id`

The mirror receives `surface_id` plus `frame_rel_x`/`frame_rel_y`. The tool
captures two pre and two post texture samples, masks ambient motion, and sets
`effective` only for a stable control transition or a stable ROI change
(pixel delta above the ambient mask, default 0.5%). Typed text is never echoed
or journaled (only its length is kept).

The 200 reply is checked too. If it carries `stale_surface_tolerated=true`
(the real human mirror re-authorized a stale pointer against a new surface) or
its `surface_id` differs from `expected_surface_id`, the tool returns
`stale_surface`/`surface_changed` with `isError`, `effective=false`,
`surface_changed=true` and the new handle/after frame. A surface change is
never reported as a verified action. An aborted drag still sends a best-effort
`up` on the current surface so the browser pointer is not left pressed.

### `captcha_diff`

Pixel diff, changed bbox, mean/max delta and a 64-bit dHash for two PNG frame
paths, with an optional `roi`. Missing decoder support degrades explicitly
(`decoder_unavailable`) instead of inventing a verdict.
It takes no ticket, so its `handle` is `null`; the paths carry the identity.

### `captcha_wait`

Polls until `rev_advance`, `prompt_change`, `controls_change` or `resolved`
(an explicit mirror signal only). `quiet_ms` requires the matched state to stay
unchanged; `timeout_ms` defaults to 5000. Returns `matched`, `committed`,
`timed_out`, `waited_ms`, `surface_changed` and the transition list.

### `captcha_release`

Deletes the scratch frames and the ticket journal. It never closes the browser
or the mirror process. TTL expiry performs the same wipe.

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
python3 -m compileall -q opt/connect/captcha_mcp.py tests/support/captcha_mirror.py
python3 -m unittest tests.test_captcha_mcp -v
./tests/run_all.sh
```

The unit suite uses a fake loopback mirror (HTML snapshot, `/texture`,
`/input`) and the real stdio server as a child process; no browser and no
external network.

An opt-in live smoke test against an existing mirror is available:

```bash
CAPTCHA_MCP_LIVE=1 CAPTCHA_MCP_URL='http://127.0.0.1:PORT/TOKEN/' \
  python3 -m unittest tests/live/test_captcha_mcp_live.py -v
```

It is not part of `tests/run_all.sh`.
