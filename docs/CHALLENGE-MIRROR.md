# Challenge DOM mirror — phase 1

A real challenge frame (hCaptcha, Turnstile, reCAPTCHA, Arkose/FunCaptcha,
GeeTest, DataDome) can be shown to a local client as a **live DOM mirror**,
without a screenshot of the whole page. Mouse and keyboard input goes back to
the real frame as trusted browser events. A human remains in control; nothing
in this feature solves a challenge automatically.

Phase 1 is deliberately small: frame discovery, a sanitised serializer, a
loopback mirror client, input mapping and tests. It has **no** lease, popup,
resume, session or asset pipeline yet. Those are phase 2.

## Flow

```
real page (Camoufox)
  └─ challenge iframe (cross-origin, vendor JS)
        │  frame.evaluate(SERIALIZER_JS)       # DOM tree, no canvas readback
        ▼
  challenge-surface  ──►  MirrorServer (127.0.0.1, random path token)
        │                      │
        │  GET /<token>/       │  self-contained HTML, inert JSON snapshot
        │                      ▼
        │                 mirror page (Shadow DOM; fixed client JS only)
        │                      │  click / drag / key / text
        │  POST /<token>/input │
        ▼                      ▼
  challenge-input  ◄────  event {surface_id, node_id, rel_x, rel_y, kind, …}
        │
        ▼
  page.mouse / page.keyboard  ──►  the real iframe receives a trusted event
```

The snapshot travels **out**. Cookies, storage, form values, canvas pixels and
challenge scripts do not. Input travels **in** through `page.mouse` and
`page.keyboard`; the module has no `element.click()` or `dispatchEvent` path.

## Frame discovery

`challenge-frames` walks `page.frames` and matches vendor hosts, not sites:

| Family | Hosts |
| --- | --- |
| hCaptcha | `hcaptcha.com` and subdomains |
| Turnstile | `challenges.cloudflare.com` |
| reCAPTCHA | `recaptcha.net`, and `google.com` only under the `/recaptcha` path |
| Arkose / FunCaptcha | `arkoselabs.com`, `funcaptcha.com` |
| GeeTest | `geetest.com` |
| DataDome | `captcha-delivery.com`, `datadome.co`, `datadome.com` |

Matching is exact-host or parent-domain suffix.  The query string is never a
marker: `?datadome=`, `?geetest=` or `/recaptcha` on an unrelated host is not a
challenge frame.  The same check is applied again to every resolved frame on
the surface and input paths, so an explicit `frame_id`/`frame_index` for an
ordinary cross-origin frame fails with `not_a_challenge_frame` (or
`frame_not_visible`) instead of serialising or clicking it.  An explicit id is
never redirected to another frame.

Each result carries `frame_id` (`frame-<index>`), the redacted frame URL, the
name, the page box, the content origin (`content_offset`), and `visible`,
`in_viewport` and `area`. Hidden frames are omitted by default and can be
inspected with `include_hidden=true`; they are never a click target on their
own. The main frame is supported when its own URL is a challenge document: its
box is the viewport.

An unknown vendor host is a visible gap, not a silent fallback. Add it to
`CHALLENGE_HOSTS` in `opt/connect/challenge_mirror.py`.

## Surface

`challenge-surface` serialises one frame with `frame.evaluate` and then
sanitises the reply in Python. The public surface is `challenge-surface/1`:

```json
{
  "schema": "challenge-surface/1",
  "surface_id": "16 lowercase hex chars",
  "frame_id": "frame-1",
  "frame_index": 1,
  "frame_url": "https://…",
  "frame_box": {"x": 8, "y": 60, "w": 420, "h": 260},
  "content_offset": {"x": 2, "y": 2, "w": 0, "h": 0},
  "viewport": {"w": 1280, "h": 800},
  "frame_viewport": {"w": 416, "h": 256},
  "nodes": [ {"node_id": "0", "tag": "html", "rect": {"x": 0, "y": 0,
              "w": 416, "h": 256}, "attrs": {}, "style": {"display": "block"},
              "children": [ … ]} ],
  "node_count": 42,
  "opaque_count": 2,
  "truncated": false,
  "lease": {"phase": 1, "token_present": false, "expires_at": null},
  "human_required": true
}
```

Guarantees:

* **Stable path ids.** `0`, `0.1`, light children; `0.s0`, open-shadow
  children. Same DOM → same ids. `find_node` accepts nested or flat input.
* **Bounded.** Default 400 nodes (`max_nodes`, hard cap 800), depth 40, text
  200 characters, attributes 200, each computed-style value 80.
* **Allow-listed attributes.** No `value`, no `srcdoc`, no `style` attribute,
  no `data-*`, no `on*`. `href`/`src` go through `redact_url`; non-web schemes
  become `<asset>`.
* **Allow-listed computed style.** Only the properties needed to draw the
  widget (`display`, `visibility`, `opacity`, colours, border, font,
  alignment, shadow). No full `getComputedStyle` dump. Values containing
  `url(`, `expression`, `javascript:`, `@import` or `behavior:` are dropped.
* **No form data.** Input values are never read. `password`/`hidden` inputs
  carry `secret: true`; textarea/select text is suppressed.
* **No script nodes.** `script`, `style`, `link`, `meta`, `template`,
  `noscript`, `base` and `title` are dropped with their subtrees.
* **Opaque surfaces.** `<canvas>` is `opaque: "canvas"`; video/audio/object/
  embed and nested iframes are `opaque: "embedded"`; a custom element with no
  light DOM and no open shadow root is `opaque: "shadow"`. Opaque nodes never
  carry text or children. A closed shadow root is unreadable from *any*
  script, so it can never be mirror content; a host that survives this check
  is marked opaque instead of pretending its internals are visible.
* **Open shadow roots** are serialised and marked `shadow: "open"`.
* **Text is untrusted.** It is control-character stripped, collapsed, capped
  and redacted (`redact_text`), and the MCP result is fenced like other page
  content. The mirror client renders it with `textContent`, never `innerHTML`.
* **Deterministic id.** `surface_id` hashes the frame index/URL/box, the viewport and the node
  *geometry/structure* (ids, tags, rects,
  display/visibility/opacity).  Text and decorative colours are excluded, so
  a focus ring or a status label does not invalidate the next input; a moved,
  resized or hidden node does.  It is not a secret and carries no timestamp.

Phase 1 does not fetch images, fonts or stylesheets. `<img>` nodes keep a
redacted `src` for a textual placeholder only. There is no `toDataURL`, no
pixel readback and no main-world canvas access.

## Trusted input

`challenge-input` accepts one event; `surface_id` is required and must be the
surface the client rendered:

```json
{"surface_id": "0123456789abcdef", "kind": "click", "node_id": "0.1.1",
 "rel_x": 54.5, "rel_y": 19.5}
```

* The frame is resolved again with the vendor/visible checks.  A new surface
  is captured; if its `surface_id` differs from the request, the event is
  rejected as `stale_surface` and **no input is sent**.
* `click`, `move`, `down`, `up`: `node_id` is resolved against the fresh
  surface; `rel_x`/`rel_y` are CSS pixels from the node's top-left, clamped
  into the node. The point is
  `frame_box + content_offset + node_rect + rel`, checked against the frame
  box and the page viewport.
* **Parent hit test.** Before a trusted pointer event, the challenge iframe's
  own document runs `elementFromPoint(page_x, page_y)`; the hit must be the
  iframe element (or a descendant in the parent document).  A parent overlay
  or `pointer-events:none` on the iframe returns `page_hit_test_failed`; no
  mouse event is sent.
* **In-frame hit test.** The frame then runs `elementFromPoint` at the mapped
  point (descending open shadow roots).  The hit must be the target node or a
  descendant.  An overlay, `pointer-events:none` or a covered widget inside
  the frame returns `hit_test_failed`; no event is sent to the parent page.
* `click` → `page.mouse.click`; `move` → `page.mouse.move`; `down`/`up` →
  `move` then `down`/`up`.
* `key` → `page.keyboard.press(key)`; `text` → `page.keyboard.type(text)`.
  Both require `node_id` and a **focused-document check** in the real frame:
  `document.hasFocus() === true`, `document.activeElement` must be the target
  node or a focused descendant (through open shadow roots), and neither the
  target nor the active element may be `html`/`body`.  Otherwise
  `focus_required` is returned and no page-wide keyboard event is sent; the
  human clicks the field in the mirror first.  This closes the Firefox case
  where an unfocused document reports `body` as `activeElement`.
* The real tab is brought to the front first: a background tab can drop
  trusted pointer/key events.  A missing node is `node_not_found`.
* Replies are `{ok, kind, frame_id, surface_id, x, y, node_id, rel_x, rel_y,
  mode: "trusted", human_required: true}`.

"click" is a real down/up pair from the browser's input pipeline. It is not a
synthetic DOM event, and no challenge JavaScript is executed by the mirror.

## Mirror client

`render_mirror_html(surface, input_path=None)` returns a self-contained page.
It re-runs the node sanitiser defensively (a caller may hand it a hand-built
surface) while preserving the server's `surface_id`.  Without an `input_path`
it is read-only (useful for a saved file). With a server, `input_path` is the
relative POST target.

`MirrorServer(surface_provider, input_handler, host="127.0.0.1", port=0)`
binds `127.0.0.1` only and uses a random 16-hex path token:

* `GET /<token>/` — HTML with the surface in
  `<script id="surface-data" type="application/json">` (JSON is `<`-escaped,
  so page text cannot close the element).
* `POST /<token>/input` — JSON event, ≤ 64 KiB, `application/json` only,
  loopback `Host` only and, when the browser sends `Origin`, exactly the
  server's own origin (a request without `Origin` still needs the path token).
  Unknown keys are dropped.  The client `surface_id` is **not** overwritten:
  it is compared with the current surface, and a mismatch is `409
  stale_surface` before the handler runs. The event is bound to the surface's
  own `frame_id`/`frame_index`; a different one is `409 frame_mismatch`.
* Any other path is 404. Responses are `Cache-Control: no-store`; the HTML
  carries a restrictive CSP (`default-src 'none'`, `script-src
  'unsafe-inline'` for the fixed client, `img-src 'none'`, `connect-src
  'self'`).

Rendering happens in an **open Shadow DOM**. Nodes are drawn as absolutely
positioned `<div>`s; page tags are not recreated, so a page cannot smuggle a
`<script>`, an `on*` handler or an `<img src>` into the client. Canvas/closed
shadow content is a hatched "opaque" box. A single overlay captures pointer
input:

* a short press → one `click` event;
* a drag beyond 5 px → `down`, throttled `move`, `up`;
* toolbar keys (`Enter`, `Tab`, `Escape`, `Backspace`, arrows, `Space`) →
  `key` for the last clicked node;
* a text field and "Send text" → `text` for the last clicked node.

There are no external fonts, images, scripts or modules. Clicking does not
execute page code in the mirror.  The key/text toolbar targets the last clicked
node; the server rejects it unless the real frame has focus on that node (or a
descendant).

### Threading

`surface_provider` and `input_handler` run on the HTTP server thread.
Playwright objects are thread-affine, so a caller in the browser-owning
process must marshal the work (a queue) or, preferably, send
`challenge-surface`/`challenge-input` to the **daemon socket**, which already
serialises all browser commands on its dispatcher thread. The live test uses a
small queue bridge to demonstrate the second pattern.

## Daemon commands

| Command | Reply |
| --- | --- |
| `challenge-frames` | `{ok, id, human_required, frames, viewport}`; options `frame_url`, `include_hidden` |
| `challenge-surface` | `{ok, id, human_required, surface}`; options `frame_id`, `frame_index`, `max_nodes`; without a frame it picks the first visible challenge frame |
| `challenge-input` | `{ok, id, human_required, kind, …}`; requires `surface_id` plus `kind`; options `frame_id`, `frame_index`, `node_id`, `rel_x`, `rel_y`, `key`, `text` |

All three are read/act only on the selected tab; there is no auto-solve, no
retry loop and no click guard tied to a lease (phase 1 has no lease). The
surface reply carries `human_required: true`; the input reply does too because
the human still has to complete the widget.

## MCP tools

`challenge_frames`, `challenge_surface` and `challenge_input` map one-to-one
to the daemon commands. `challenge_frames` and `challenge_surface` are part of
the `readonly` toolset (`snapshot`/`frames_dom` siblings); `challenge_input`
is full-only, like other mutating tools, and is also blocked by the `agent`
capability profile because it is a keystroke channel. Both surface tools are in
`untrusted.CONTENT_TOOLS`, so their result is nonce-fenced and budgeted.

Example:

```json
{"tool": "challenge_frames", "arguments": {"id": 1}}
{"tool": "challenge_surface", "arguments": {"id": 1, "frame_id": "frame-1"}}
{"tool": "challenge_input", "arguments": {"id": 1, "frame_id": "frame-1",
  "surface_id": "0123456789abcdef", "node_id": "0.1.1", "kind": "click",
  "rel_x": 54.5, "rel_y": 19.5}}
```

## Security model

* **Loopback only.** `MirrorServer` refuses any bind host except `127.0.0.1`;
  requests with a non-loopback `Host` are rejected.
* **Vendor frame only.** Every surface and input path re-checks the resolved
  frame URL and visible box. An explicit index for an ordinary cross-origin
  frame is `not_a_challenge_frame`, not a serialiser target.
* **Unguessable path token.** Every endpoint sits under
  `/<random 16-hex>/`; a wrong or missing token is a plain 404. A request
  without `Origin` is still accepted (non-browser clients and old browsers do
  not always send it); for those the path token is the HTTP-layer gate.
* **No credential surface.** The module never calls context cookies, storage,
  downloads or network capture. A surface has no cookie, token or form value.
* **No challenge JavaScript in the client.** The only JS is the fixed client
  in `challenge_mirror.py`; the snapshot is inert JSON and is rendered without
  HTML parsing.
* **Sanitisation on both sides.** The JS allow-lists attributes/style keys and
  skips script-like subtrees; Python re-validates every field, drops unknown
  keys and redacts URLs/text. A malicious page cannot gain a new capability by
  returning a surprising object.
* **No automatic solving.** The feature only transports human input. A missing
  or unknown frame is an error, not a reason to click a guessed coordinate.
* **Fencing.** MCP results from `challenge_frames`/`challenge_surface` are
  wrapped as untrusted page content.

## Phase-1 limits

* No canvas readback, `toDataURL`, asset fetch/CORS proxy or screenshot of the
  whole page.
* No full lease/session/popup/resume architecture. The `lease` object is a
  placeholder (`phase: 1`, `token_present: false`); there is no token, no
  expiry and no exclusive owner.
* No multi-frame composition or cross-origin pixel-perfect layering.  A
  challenge frame must be a direct child of the top-level document; a deeper
  nested challenge frame is `nested_frame_unsupported` (the parent and frame
  coordinate systems would diverge).  Nested iframes inside the surface are
  opaque.
* Closed shadow roots cannot be read; their hosts are opaque or invisible.
* Text composition/IME, pointer pressure, hover-only widgets and
  transform/zoom-scaled iframe content are approximate or unsupported.
* The instance is refreshed on every input; a changed geometry rejects a stale
  `surface_id` with no event, and a missing node is `node_not_found` instead of
  a guessed point.
* Pointer input is hit-tested in the parent document (iframe must be the top
  hit) and inside the frame; keyboard input requires
  `document.hasFocus()`, a non-root active element and target/descendant
  focus.  Missing focus is `focus_required`; a parent overlay is
  `page_hit_test_failed`; a covered in-frame point is `hit_test_failed`.
* `frame_id` is the current frame index (`frame-<index>`). A navigation that
  adds/removes/reorders frames requires a new `challenge-frames`; an explicit
  unknown id is rejected and is never redirected to another frame.
* Unknown challenge vendors are not discovered until their host is added.
  Query parameters are never treated as vendor markers. hCaptcha itself is not
  solved or tested against an external service.
* No persistence of the surface; a page reload requires a new
  `challenge-surface`.

## Tests

```bash
python3 -m compileall -q opt/connect
python3 -m unittest -v tests.test_challenge_mirror
./tests/run_all.sh
```

The unit suite uses fake frames/pages: discovery, URL negative cases,
non-challenge frame rejection, URL redaction, sanitising, node ids, box
mapping, hit-test/focus rejection, stale surfaces, trusted input calls, opaque
canvas/closed shadow, `MirrorApp` routing and daemon dispatch. It binds no
socket. A small Node-based fake-DOM test executes `TARGET_PROBE_JS` itself and
covers unfocused, body-active, root-target and focused-descendant states;
it skips when `node` is not installed.

The opt-in live test builds three loopback origins (opener, auth, captcha body)
and gives the captcha iframe a vendor URL fulfilled from the local server. It
proves a trusted click/text arrives in the real cross-origin frame and that
parent-overlay, focus and hit tests reject unsafe input:

```bash
CAMOUFOX_CHALLENGE_MIRROR_LIVE=1 \
"$HOME/.local/share/uv/tools/camoufox/bin/python" -m unittest discover -s tests/live \
  -p 'test_challenge_mirror_live.py' -v
```

It is skipped without the environment variable, is not collected by
`tests/run_all.sh`, and aborts every non-loopback page request.

## Phase 2 target

The next phase should add an explicit lease and a popup-session model:
one owner per surface, expiry, re-acquire after navigation, a popup/session
tab per challenge, and a resume path that does not reuse stale rectangles. It
should keep the phase-1 boundary: sanitised DOM only, trusted input, no
credential export and no automatic solving.
