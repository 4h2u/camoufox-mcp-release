# Challenge DOM mirror and context lease

A real challenge frame (hCaptcha, Turnstile, reCAPTCHA, Arkose/FunCaptcha,
GeeTest, DataDome) can be shown to a local client as a **live DOM mirror**,
without a screenshot of the whole page. Opaque nodes (canvas, video, closed
shadow hosts) are added as a **bounded compositor texture** of exactly that
node, so an image-grid or video challenge is visible and clickable instead of
an `opaque` placeholder. Mouse and keyboard input goes back to the real frame
as trusted browser events. A human remains in control; nothing in this feature
solves a challenge automatically.

Phase 1 is deliberately small: frame discovery, a sanitised serializer, a
loopback mirror client, input mapping and tests. Phase 2 adds the context
around it: a popup/tab challenge is detected per browser context, bound to one
lease, the opener is paused and the original flow is resumed afterwards. The
browser stays headless; a human still drives the widget.

The two phases stay separate in code:

| Module | Scope |
| --- | --- |
| `challenge_mirror.py` | one visible challenge frame: discovery, surface, trusted input |
| `challenge_lease.py` | context-wide popup detection, tickets, gate, wait and resume |

## Flow

```
real page (Camoufox)
  └─ challenge iframe (cross-origin, vendor JS)
        │  frame.evaluate(SERIALIZER_JS)       # DOM tree, no canvas readback
        │  page.screenshot(clip=opaque node)   # bounded compositor texture
        ▼
  CommittedWait L1–L5 gate (visible, stable, hydrated, hit/focus)
        │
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

The snapshot travels **out** to the loopback client. Cookies, storage, form
values and challenge scripts do not; the only pixels that leave the frame are
the clipped textures of opaque nodes that the human already sees. Input
travels **in** through `page.mouse` and `page.keyboard`; the module has no
`element.click()` or `dispatchEvent` path.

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
name, the clipped visible `box`, the projected `root_box`, the `scale`, the
geometry `source`, `depth`, `owner_chain`, `stable`/`stable_samples`, and
`visible`, `in_viewport` and `area`. Hidden frames are omitted by default and
can be inspected with `include_hidden=true`; they are never a click target on
their own and carry an `error_code` (`frame_not_visible`,
`frame_geometry_unstable`, `frame_geometry_unavailable`, `frame_too_deep`).
The main frame is supported when its own URL is a challenge document: its box
is the viewport.

Discovery walks **every** `page.frames` entry with a vendor URL, including
frames nested up to five levels deep. A 0x0 or CSS-hidden sibling is skipped
and the scan continues; it is never treated as the end of discovery.

### Frame geometry

Firefox/Juggler projects `frame.locator(':root').bounding_box()` and
`frame.frame_element().bounding_box()` into **top-level page coordinates**,
already including every ancestor offset and CSS transform. The resolver
therefore:

1. uses the projected `:root` box as the content origin (fallback: the owner
   element's box, `source: "frame_element"`),
2. clips that box with the frame's own owner-element box, every ancestor's
   projected `:root` **and** owner-element box, and the viewport — it
   **intersects**, never adds, the boxes.  The extra element boxes clip
   content that overflows a scrolling iframe viewport; the `:root` box alone
   is content-sized,
3. drops frames with a visible edge at or below 16 px, a 0x0 box, or
   `opacity: 0`/`visibility: hidden` on a frame in the owner chain.  A
   missing or failed computed style is **not** treated as visible: only an
   explicit `display != none`, `visibility: visible`, `opacity > 0` frame is
   clickable,
4. samples twice across an 80 ms quiet window and accepts only a box and root
   box that agree within 1 px.  The owner chain must reach the main frame; a
   detached chain is `frame_geometry_unavailable`, not an un-clipped box.

The main frame has no owner element; its box is the viewport. Nesting deeper
than five frames is `frame_too_deep`. Missing or moving geometry fails closed
with `frame_geometry_unavailable` or `frame_geometry_unstable`; there is no
blind click and no screenshot fallback.

`scale` is the accumulated CSS scale of the target frame relative to the
top-level page (projected `:root` width / the frame's own root width).
`local_origin` is the root border box in the frame's own viewport coordinates
(HTML margin or scroll); mapping subtracts it before applying the scale.  A
failed local-box/scale evaluation is `frame_geometry_unavailable`, never an
assumed `1.0`.

An unknown vendor host is a visible gap, not a silent fallback. Add it to
`CHALLENGE_HOSTS` in `opt/connect/challenge_mirror.py`.

## Committed readiness (phase-1 gate)

`challenge-frames`, `challenge-surface` and `wait for=challenge` do not treat
the first observable marker, a 0x0 frame or a deadline as an answer.  They run
the generic `CommittedWait` primitive from `committed_wait.py` over the
cumulative L1–L5 levels in `challenge_readiness.py`:

| Level | Stage | What must be true |
| --- | --- | --- |
| L1 | `L1_page_phase` | challenge context: challenge phase, marker, token or a vendor frame in the tree (a committed login wall/block is not overridden by a dormant marker) |
| L2 | `L2_frame_bound` | a vendor challenge frame is in `page.frames`, even hidden or 0x0 |
| L3 | `L3_geometry_ready` | a stable visible viewport clip of at least 32x32, never a 0x0/y=-9999 box |
| L4 | `L4_surface_ready` | serialised, hydrated DOM: at least 15 nodes, at least one interactive target, valid schema/styles |
| L5 | `L5_input_ready` | target visible, mapped box centre inside the frame/viewport, parent hit owner is the challenge frame, in-frame hit hits the target; keyboard targets also pass the existing focus check |

A stage is only committed when the same `(fingerprint, lineage)` survived the
quiet window Δ (default 750 ms).  Each fingerprint contains its parent
fingerprint, and the lineage is `(tab_epoch, page_generation,
frame_generation)`; a frame handover therefore resets the window and is
reported as `transitioning`, never as a resolved surface.  A deadline returns
`ok: false, code: "stage_incomplete", stage, blocker, retryable: true` — never
`ok: true` with a partial state.

| Command | Readiness target | Behaviour before the target |
| --- | --- | --- |
| `challenge-frames` | L3 | `stage_incomplete`; `blocker` is `offscreen_box`, `frame_not_visible`, `unstable_box` or `box_too_small`; hidden-only discovery is not an empty `ok` |
| `challenge-surface` | L4 | `stage_incomplete`; no `surface`, no `lease_grant`, no `lease_scope` |
| `attach-challenge` | L5 | `stage_incomplete`; the popup lease is not issued |
| `wait for=challenge` | L5 default | `until=detected` (L1), `until=surface_ready` (L4), `until=none` (provisional); `phase`/`phases` together with `for=challenge` is rejected (use `for=phase`); a deadline is `stage_incomplete`, never `ok` |

Successful readiness replies carry `stage`, `blocker`, `ready`, `committed`,
`quiet_ms` and `lineage`.  `challenge-frames` and `challenge-surface` accept an
optional `timeout` (milliseconds); `challenge-surface` and `wait` additionally
keep the existing `max_nodes`/`timeout` fields.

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
  "frame_root_box": {"x": 8, "y": 60, "w": 420, "h": 260},
  "frame_scale": {"x": 1.0, "y": 1.0},
  "frame_local_origin": {"x": 0, "y": 0},
  "content_offset": {"x": 0, "y": 0, "w": 0, "h": 0},
  "source": ":root",
  "owner_chain": ["frame-1"],
  "depth": 1,
  "stable": true,
  "stable_samples": 2,
  "viewport": {"w": 1280, "h": 800},
  "frame_viewport": {"w": 416, "h": 256},
  "frame_bind": {"root_box": {"x": 8, "y": 60, "w": 420, "h": 260},
                 "element_box": {"x": 8, "y": 60, "w": 420, "h": 260}},
  "nodes": [ {"node_id": "0", "tag": "html", "rect": {"x": 0, "y": 0,
              "w": 416, "h": 256}, "attrs": {}, "style": {"display": "block"},
              "children": [ … ]} ],
  "node_count": 42,
  "opaque_count": 2,
  "textured_count": 2,
  "truncated": false,
  "lease": {"phase": 1, "token_present": false, "expires_at": null},
  "human_required": true
}
```

Guarantees:

* **Stable path ids.** `0`, `0.1`, light children; `0.s0`, open-shadow
  children. Same DOM → same ids. `find_node` accepts nested or flat input.
* **Bounded, but never at the cost of a control.** Default 400 nodes
  (`max_nodes`, hard cap 800), depth 40, text 200 characters, attributes 200,
  each computed-style value 80.  The serializer only walks the *visible* DOM
  (`display:none`/`visibility:hidden` subtrees are dropped), and visible
  interactive controls (Skip/Weiter/…), opaque pixel targets and the
  ancestors of a kept node survive the soft budget up to the hard cap.  Hidden
  or decorative filler is pruned first, so the node budget can never remove
  the button the human needs.  The sanitizer applies the same priority, and
  `skip_node_id`/the target report are read-only: neither removes or rewrites
  a node.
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
* **Compositor texture.** On the mirror path every opaque node additionally
  carries either a `texture` or a `texture_error`:

  ```json
  "texture": {"data_url": "data:image/png;base64,…", "mime": "image/png",
              "source": "compositor",
              "w": 300, "h": 160,
              "clip_offset": {"x": 0, "y": 0},
              "clip_size": {"w": 300, "h": 160},
              "updated_at": 1765000000.123},
  "texture_error": "texture_too_large"
  ```

  The texture is one `page.screenshot(type="png", clip=…)` of the node's
  **visible part** — never a full-page screenshot and never `toDataURL`, a
  WebGL readback or a page-world canvas access. The clip is projected with the
  same formula as input (`frame_root_box + frame_scale * (node_rect −
  local_origin)`), intersected with the visible frame box and the viewport.
  `w`/`h` are the clip's size in viewport CSS pixels; `clip_offset`/`clip_size`
  describe the same clip in the node's own CSS pixels, so a node at the frame
  or viewport edge is *not* stretched over its full box: the client places the
  image at `clip_offset` and only that part is visible and clickable.
  A failure is per node (`texture_error`, codes `texture_offscreen`,
  `texture_too_large`, `texture_limit`, `texture_timeout`,
  `texture_unavailable`, `screenshot_failed`, `texture_invalid`,
  `node_not_found`, `texture_surface_stale`) and never fails the surface: the
  client keeps the placeholder. At most 4 opaque nodes / 2 MP per surface are
  captured by default, and the source is always `compositor`. Textures are
  excluded from `surface_id`: an animated canvas must not invalidate an
  in-flight input lease. The mirror path also stores `frame_bind`: the live
  projected `:root` box and (for an iframe) its owner-element box the clips
  were taken from. A texture refresh compares the current frame against that
  bind within 2 px (and requires the URL, the frame index and a `:root` box
  ≥ 32 px intersecting the viewport); any deviation is
  `texture_surface_stale` with no screenshot — a page scroll, a moved/resized
  iframe or an internally scrolled challenge frame cannot leak neighbouring
  pixels into the texture.
* **Open shadow roots** are serialised and marked `shadow: "open"`.
* **Text is untrusted.** It is control-character stripped, collapsed, capped
  and redacted (`redact_text`), and the MCP result is fenced like other page
  content. The mirror client renders it with `textContent`, never `innerHTML`.
* **Deterministic id.** `surface_id` hashes the frame index/URL/box/root
  box/scale/local origin, the viewport and the node *geometry/structure*
  (ids, tags, rects,
  display/visibility/opacity).  Text and decorative colours are excluded, so
  a focus ring or a status label does not invalidate the next input; a moved,
  resized or hidden node does.  It is not a secret and carries no timestamp.
* **Projected geometry only.** `frame_root_box` and `frame_scale` come from the
  browser's top-level projection; a surface is produced only from a stable
  sample pair. `content_offset` remains in the schema for compatibility but is
  always zero and is never added during input mapping.

The serializer does not fetch images, fonts or stylesheets. `<img>` nodes keep
a redacted `src` for a textual placeholder only. There is no `toDataURL`, no
pixel readback and no main-world canvas access; a texture is produced by the
browser compositor from the node's own box.

## Trusted input

`challenge-input` accepts one event; `surface_id` is required and must be the
surface the client rendered:

```json
{"surface_id": "0123456789abcdef", "kind": "click", "node_id": "0.1.1",
 "rel_x": 54.5, "rel_y": 19.5}
```

* The frame is resolved again with the vendor/visible checks.  A new surface
  is captured; if its `surface_id` differs from the request, the event is
  rejected as `stale_surface` and **no input is sent** — except on the human
  mirror lease with a `frame_rel_x`/`frame_rel_y` point (see *Human lease*
  below), where the rev has already moved under the person's pointer.
* `click`, `move`, `down`, `up`: `node_id` is resolved against the fresh
  surface; `rel_x`/`rel_y` are CSS pixels from the node's top-left, clamped
  into the node. The point is
  `frame_root_box + frame_scale * (node_rect - frame_local_origin + rel)`,
  checked against the clipped frame box and the page viewport. No ancestor or
  border offset is added: `:root` is already in top-level coordinates, and
  the scale only converts the node's local pixels through an ancestor
  transform.
* **Parent hit test.** Before a trusted pointer event, the challenge iframe's
  owner chain is walked from the top-level document to the challenge frame.
  At every level the parent document runs `elementFromPoint` at the point
  translated into that document's CSS pixels using the projected box, the
  local root origin and the scale: the hit must be the child iframe element
  or a descendant.  A closed shadow host is only accepted after the frame's
  own shadow root (and every crossed host root) reports the expected
  iframe/host at the point; an overlay inside the same closed shadow is
  therefore rejected. A parent overlay or `pointer-events:none` on the iframe
  returns `page_hit_test_failed`; no mouse event is sent. A level whose
  geometry, scale or element handle cannot be resolved also fails closed.
* **In-frame hit test (agent path).** The frame then runs
  `elementFromPoint` at the mapped point (descending open shadow roots).  The
  hit must be the target node or a descendant.  An overlay,
  `pointer-events:none` or a covered widget inside the frame returns
  `target_covered` with the actual hit; a point with no element at all
  returns `hit_test_failed`.  In both cases no event is sent to the parent
  page and no `verified` flag is produced.  The human mirror lease treats the
  same result as a diagnostic instead of a veto (*Human lease*).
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
  mode: "trusted", human_required: true}`.  A human-lease pointer reply adds
  `human_lease`, `mapping` (`"frame_rel"`), `node_id_ignored`, `guards` and
  `diagnostics`.

"click" is a real down/up pair from the browser's input pipeline. It is not a
synthetic DOM event, and no challenge JavaScript is executed by the mirror.

## Target/overlay report

A challenge widget often labels a plain `div` as "Weiter"/"Next".  The
`elementFromPoint` hit at that node can be a different `div` (an overlay or a
wrapper), and the previous error only said "browser hit: div".  The read-only
`challenge-target` command (MCP: `challenge_target`) makes that state
explicit:

```json
{"ok": true, "node_id": "0.1.2",
 "target": {"tag": "div", "id": "target", "class": "button",
            "role": "button", "text": "Weiter", "disabled": false},
 "hit": {"tag": "div", "class": "overlay", "role": "presentation",
         "text": "", "ancestors": ["div.wrap", "body"]},
 "matched": false, "covered_by": "div.overlay", "disabled": false,
 "suggested_action": "skip_or_retry", "skip_node_id": "0.1.3"}
```

It requires `id` and `node_id`, accepts `frame_id`/`frame_index` and an
optional `rel_x`/`rel_y` (default: node centre) and captures a fresh surface
exactly like the input path.  It sends no mouse/key event, consumes no lease
and changes no page state.  A stale `surface_id` is rejected when one is
supplied.

`TARGET_PROBE_JS` returns the target and hit descriptors (tag, id, first
class, role, aria-label and a short text excerpt), the hit's ancestor chain,
`matched`, `covered_by` and `disabled`/`aria-disabled`.  Python re-validates
every field: tags must match the surface tag grammar, descriptors must look
like `div.overlay`/`button[button]`, and all text goes through
`_clean_text` (control-character stripping, cap, redaction).  No cookie,
storage, form value or input value is read.

The direct `challenge-input` agent path uses the same `inspect_target()`
result before it presses the mouse:

* `matched: true`, not disabled → the trusted `page.mouse` click as before.
* `matched: false` with a hit → `target_covered` with `covered_by`,
  `target`, `hit` and `suggested_action`; no event, no `verified`.
* `disabled: true` → `target_disabled` with the same details; no event, no
  `verified`.
* `elementFromPoint` returns nothing → `hit_test_failed` (no element to
  describe); no event.

For a covered/disabled target `suggested_action` is `skip_or_retry`.  The
surface is searched for a visible interactive node whose text or
`aria-label`/`title`/`name` is exactly `Skip`/`Überspringen`; its id is
returned as `skip_node_id`.  This is a **hint only**: nothing is clicked
automatically, and no skip control is synthesized.  The mirror client shows
`target covered by div.overlay` (plus the target text), the suggested action
and the skip node id instead of a generic error.

## Human lease vs agent input

There are two callers with different information, so the target report has
two consequences:

* **Direct agent input (`challenge-input`, MCP `challenge_input`)** is
  target-guarded.  `target_covered`, `target_disabled`, `hit_test_failed` and
  `focus_required` send no event.  The tool schema has no frame-relative
  point, so an agent cannot route around the node/target check.  This is the
  unchanged security path.
* **Human mirror lease.**  The loopback mirror is rendered for a person in
  front of the screen; that person can see the real widget.  A DOM hit test
  that reports a transparent overlay over a canvas, or a `div` labelled
  "Weiter" that a vendor marks `aria-disabled`, is a hint — not a reason to
  swallow the click.  The daemon marks this event `human: true`
  (`_mirror_apply_input` → `apply_input(..., human=True)`); the event object
  itself cannot set that flag.

On the human lease the only hard guards are:

1. the mapped point must lie inside the **committed challenge frame box**
   (`frame_box`, the same box that was probed for stability) and the browser
   viewport; `outside_frame`/`outside_viewport` still send nothing, and
2. the **parent-document hit test** must still resolve to the challenge
   iframe at every owner-chain level (`page_hit_test_failed`).  A host-page
   overlay or a `pointer-events:none` iframe still blocks the click.

`covered_by`, `matched`, `disabled`, `suggested_action` and `skip_node_id`
from the target probe are returned as `diagnostics` next to the successful
reply (`human_lease: true`, `guards: {frame_box, parent_hit}`), so the mirror
can explain what the DOM thinks.  Nothing is synthesized: the event is still
`page.mouse`/`page.keyboard`, and no challenge script runs in the mirror.

**Frame-relative human point.**  The client sends `frame_rel_x`/
`frame_rel_y` (stage coordinates, i.e. CSS pixels from the committed frame
box) with every pointer event.  That point is authoritative: a `node_id` is
only a path into one captured snapshot, the DOM can change between the
provider snapshot and the daemon's own capture (or inside that capture), and
the same path can be reused by a different control in the new tree.  The
human path therefore **always** maps `frame_box + frame_rel` and discards the
node id (`node_id_ignored: true`, `mapping: "frame_rel"`); it never
re-resolves the path, even when the client's `surface_id` still matches.  The
point is clamped into the frame box and a value more than one pixel outside
it is `outside_frame` — a human lease never clicks blindly outside the
challenge.  The agent path has no frame-relative concept (the schema does not
expose the fields) and keeps the node/target mapping.

A `stale_surface` event is handled at **both** layers: `MirrorApp.post` does
not 409 a human pointer event that carries the frame point (it re-authorizes
it against the current surface and marks it `allow_stale_human`), and the
daemon re-leases against the freshly captured surface and returns the new
surface.  Without a frame-relative point the stale render is rejected as
before; a `key`/`text` event stays strict (the point would not identify a
focus target).  A daemon-internal `stale_surface_tolerated: true` marks the
second-layer tolerance.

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
  Unknown keys are dropped.  Normally the client `surface_id` is compared
  with the current surface and a mismatch is `409 stale_surface` before the
  handler runs.  The exception is the **human pointer lease**: a
  `click`/`move`/`down`/`up` event with a finite `frame_rel_x`/`frame_rel_y`
  is re-authorized against the current surface instead of 409ing, because the
  provider recaptures on every POST and a widget that replaced its controls
  would otherwise swallow every click.  The event then carries the current
  `surface_id` plus the server-side marker `allow_stale_human`; the daemon
  maps the frame point into the current frame box (the `node_id` is discarded
  for every human pointer event) and still runs the frame-box/parent-hit
  guards.  Without that point,
  for a `key`/`text` event, or for an agent call, the stale render stays
  `409 stale_surface`.  A client cannot set `allow_stale_human` itself
  (unknown keys are dropped).  The event is bound to the surface's own
  `frame_id`/`frame_index`; a different one is `409 frame_mismatch`.
* `GET /<token>/texture?node_id=…&surface_id=…&rev=…` — one bounded refresh
  of a single opaque node's texture. The same path token applies. `node_id`
  must be a surface path id and `surface_id` (optional) the rendered surface;
  `rev` is the client's `surface_rev` and is echoed in the reply as
  `surface_rev` so the client can drop a texture captured for an older
  generation. Anything else is `400`. Requests are rate-limited to
  `CAMOUFOX_MIRROR_TEXTURE_FPS` (default `4`, range `0.1..10`) across the
  whole server: a too-fast call is `429` with `retry_after_ms` and never
  reaches the page. A stale surface returns `409 stale_surface` plus the
  current surface. Only after the daemon proves the frame is still a
  challenge frame does it take one clipped screenshot; a per-node capture
  failure is `400` with `texture_error`.
* Any other path is 404. Responses are `Cache-Control: no-store`; the HTML
  carries a restrictive CSP (`default-src 'none'`, `script-src
  'unsafe-inline'` for the fixed client, `img-src data:` for the textures,
  `connect-src 'self'`). CSP cannot restrict a `data:` source to a MIME type,
  so the PNG signature and size are enforced in Python (`_sanitize_texture`);
  no remote image source is allowed at all. Every surface that reaches the
  client — the initial HTML, a `409 stale_surface` and an input reply — is
  re-sanitised first, so a handler cannot inject an arbitrary `img.src`.

Rendering happens in an **open Shadow DOM**. Nodes are drawn as absolutely
positioned `<div>`s; page tags are not recreated, so a page cannot smuggle a
`<script>`, an `on*` handler or an `<img src>` into the client. An opaque node
with a texture is filled by an `<img>` whose `src` is the sanitised
`data:image/png` payload from the compositor. The image is positioned
absolutely **at `clip_offset` and sized by `w`/`h`** (the clip), not stretched
over the node: a node that is only partly inside the frame/viewport shows only
its visible part. Without a texture the node stays a hatched box labelled
`opaque: <kind> (<texture_error>)`. A single overlay captures pointer input.
Only the visible clip area of a textured node is clickable; a pointer outside
it falls through to no node and sends no input. Drawing and hit-testing share
one projection:
`stage = shift + (node_rect - frame_local_origin) * frame_scale`; pointer
down/move/up invert it as `rel = (stage - shift) / frame_scale +
frame_local_origin - node_rect`, so the event carries local CSS pixels and
`map_point` applies the scale exactly once:

* a short press → one `click` event;
* a drag beyond 5 px → `down`, throttled `move`, `up`;
* toolbar keys (`Enter`, `Tab`, `Escape`, `Backspace`, arrows, `Space`) →
  `key` for the last clicked node;
* a text field and "Send text" → `text` for the last clicked node.

Surface updates use a **keyed DOM patch by `data-node-id`**, not a rebuild:
an existing node keeps its element and decoded texture, the overlay is never
recreated (so an in-flight drag keeps its pointer capture), and the toolbar
keeps focus.  A node whose label changed is patched in place, so `Skip`
becomes `Weiter` and a newly appeared button is inserted without destroying
the rest of the surface.  A patch that throws restores the previous surface,
projection and DOM (transactional).  The host stamps a monotonic
`surface_rev` on every cached surface replacement; an input reply always
carries the fresh DOM (even when only text changed and `surface_id` stayed
the same) so the client can patch it.  `surface_id` remains the lease/input
identity; `surface_rev` is the texture generation.

The texture client polls only **visible** opaque nodes, one request at a time,
at `data-texture-fps` (server-provided, default 4); a node with a permanent
error (`texture_too_large`, `texture_limit`, `texture_unavailable`,
`texture_invalid`, `texture_offscreen`) is never polled again, and a node that
fails three times is parked as a placeholder. The timer stops after five
consecutive endpoint errors and on `pagehide`; while the page is hidden no new
timer is scheduled, and `visibilitychange` resumes it. A `409` reply replaces
the whole surface (textures included). A read-only page (`input_path=None`)
has `data-texture-path=""` and never polls, so a saved surface file cannot
keep a browser busy. An input reply carries a DOM-only surface (no
screenshots in the input path); the client carries an existing texture over to
a node whose rect did not change.  After **every delivered input** it marks
all opaque nodes for an immediate refresh and fires two one-shot ticks (60 ms
and 300 ms), which covers a canvas redraw and the widget's own transition.
The fps-bounded long-term timer is unchanged, so this is not a hot loop.  A
texture reply whose echoed `surface_rev` is older than the rendered surface is
discarded instead of painting old pixels over a newer DOM; a newer generation
for the same `surface_id` is adopted (the host may have re-rendered the same
DOM without sending a body).

A click on a texture is not a "placeholder click": the event carries the
canvas/video `node_id` and node-local coordinates, and the daemon re-serialises
the frame and maps the point.  On the agent path the browser hit test must
land on that node inside the frame before `page.mouse.click` is called; on
the human lease the frame box and the parent hit test are the hard guards and
an in-frame cover is reported as a diagnostic (a transparent overlay over a
canvas must not swallow the person's click).  A point outside the visible clip
is never sent by the client, so a partly visible canvas cannot be clicked
through its cropped-away area.

There are no external fonts, images, scripts or modules: the only images are
the inline `data:image/png` textures of the surface's own opaque nodes, which
CSP additionally restricts to `img-src data:` (no remote image can load even
if a texture were smuggled in). Clicking does not execute page code in the
mirror.  The key/text toolbar targets the last clicked node; the server
rejects it unless the real frame has focus on that node (or a descendant).

### Threading

`surface_provider` and `input_handler` run on the HTTP server thread.
Playwright objects are thread-affine, so a caller in the browser-owning
process must marshal the work (a queue) or, preferably, send
`challenge-surface`/`challenge-input` to the **daemon socket**, which already
serialises all browser commands on its dispatcher thread. The live test uses a
small queue bridge to demonstrate the second pattern.

### Automatic mirror (daemon)

The daemon does not leave the loopback server to the caller.
`opt/connect/mirror_host.py` adds a `MirrorHost` that is owned by the session:

* `challenge-surface` (L4) and `attach-challenge` (L5) call it after the
  committed gate; the reply adds `mirror_url`, `mirror_opened`, `mirror_port`,
  `mirror_token_required` and `mirror_texture_fps`.
* One `MirrorServer` per `(context_id, page_id, frame_id)`. A second call for
  the same key reuses the server (and its port), does **not** call the opener
  again and reports the stored `mirror_opened` state.
* `CAMOUFOX_MIRROR_AUTO_OPEN` (default `1`) opens the URL on the user's
  desktop with `xdg-open`, falling back to `webbrowser.open`. A host without
  `DISPLAY`/`WAYLAND_DISPLAY`/`DBUS_SESSION_BUS_ADDRESS` (or a CI/headless
  daemon) never opens; the reply still carries the URL with
  `mirror_opened: false`. An opener error never fails the surface.
  `mirror_opened: true` means the launch command started, not that a window
  has rendered. The URL path token is passed to the opener and can be visible
  in that short-lived local process's argv (`ps`) for the same user; the
  server never logs it.
* Camoufox itself stays headless. The mirror is the visible surface; there is
  no headed browser and no second Playwright page. The only screenshot is the
  clipped texture of an opaque node, requested by the mirror client.
* `CAMOUFOX_MIRROR_TTL_S` (default `300`) stops a mirror that saw no request
  for that long. `challenge-solved`, `cancel`/`dismiss` (target **and**
  opener, so a same-tab surface mirror is covered), a page close
  (`_sync_pages`), a context switch or `session-close` stop it earlier.
  Shutdown closes every server and joins the serving thread.
* Texture settings are bounded and overridable (invalid values fall back to
  the default, every value is clamped):

  | Variable | Default | Meaning |
  | --- | --- | --- |
  | `CAMOUFOX_MIRROR_TEXTURE_FPS` | `4` | refresh rate for visible textures (`0.1..10`) |
  | `CAMOUFOX_MIRROR_TEXTURE_MAX_NODES` | `4` | opaque nodes captured per surface (`1..8`) |
  | `CAMOUFOX_MIRROR_TEXTURE_MAX_AREA` | `2000000` | largest clip in CSS pixels (`256..2 MP`) |
  | `CAMOUFOX_MIRROR_TEXTURE_TIMEOUT_MS` | `2500` | per-screenshot timeout (`100..10000`) |

  The refresh stops with the mirror: `challenge-solved`, cancel/dismiss, a
  page close, a context switch, the idle TTL and `session-close` all remove
  the server, so there is no texture polling after close. A closed mirror is
  `mirror_closed` at the bridge, and the client stops its timer on `pagehide`.
  A texture read inherits the mirror's path-token capability without
  consuming the input lease: it can only read the pixels of a node the
  current surface already describes, and it can never send input.

**Thread safety.** The HTTP handler never calls Playwright. Both a GET
(current surface) and a POST (input) go through
`mirror_host.DaemonBridge`: the handler enqueues a work item and waits with
`CAMOUFOX_MIRROR_BRIDGE_TIMEOUT_MS` (default `10000`); the daemon's dispatcher
drains the queue on the owner thread and runs `capture_surface` /
`apply_input_from_page`. A `GET /texture` uses the third bridge kind
`texture`: the handler forwards the cached surface (in-process data, not
client input), the daemon runs the liveness box sample and one
`capture_texture` on the owner thread and returns the PNG. A timeout is
`mirror_timeout`, not a hung request;
the expired/cancelled item is never executed. A queued mirror belongs to one
context: if the active context changed, input fails closed with
`mirror_context_mismatch` instead of hitting a page with the same numeric id
in another context.

The bridge forwards the **client's** `surface_id`, not the cache. A parallel
GET may have moved the cache to surface B after MirrorApp accepted an event
for surface A; the owner thread compares A with its fresh capture and rejects
it as `stale_surface` before any mouse/keyboard call — unless the human event
carries a frame-relative point, in which case the daemon re-leases against the
fresh surface, clicks that point and reports `stale_surface_tolerated`. After
every input the daemon re-serialises the surface and always returns the fresh
nodes/geometry (and `surface_changed`), even when only a label changed and
`surface_id` stayed the same. The client patches its DOM by `data-node-id`
instead of rebuilding it; the surface-scoped lease is reissued on the first
event against that new surface (or on a fresh GET), never before the client
has the new surface.

A texture refresh reuses the geometry of the last full surface capture — the
same geometry the client rendered — instead of taking a second quiet-window
sample on every frame. Before it screenshots, the daemon proves that the
addressed frame still exists at the same index, still matches the redacted
`frame_url`, still has a visible `:root` box (≥ 32 px, intersecting the
viewport) and that its live root/owner-element box equals the captured
`frame_bind` within 2 px (`frame_matches_surface`); a navigation, a vanished
iframe, a page scroll, a moved/resized or internally scrolled frame, a reused
frame index or a collapsed widget yields `texture_surface_stale` and no
pixels. A moved widget is corrected by the next full surface capture (page
GET or input reply), not by a blind texture. Texture content is not part of
`surface_id`, so a video frame or an animated canvas never invalidates a
lease.

Only the mirror's initial GET captures textures (bounded by node count and
timeout); an input re-capture is DOM-only, so a click never waits for up to
four screenshots. Bridge work is checked for cancellation/expiry before the
owner thread executes it, including `texture` items.

**Token.** The URL path carries a random 16-hex token; it is the capability
for the human client. The daemon logs only page/frame/port/opened, never the
URL or token. The mirror event itself carries no lease token: the daemon holds
the lease from `challenge-surface`/`attach-challenge` and re-checks it with
`watcher.check_input` before every event, so the server is not an
unauthenticated agent input path.

## Daemon commands

| Command | Reply |
| --- | --- |
| `challenge-frames` | `{ok, id, human_required, frames, viewport, stage, blocker, ready, committed, quiet_ms, lineage}`; options `frame_url`, `include_hidden`, `timeout`; waits for L3 and returns `stage_incomplete` otherwise |
| `challenge-surface` | `{ok, id, human_required, surface, stage, blocker, ready, committed, quiet_ms, lineage, lease_grant, mirror_url, mirror_opened, mirror_port, mirror_token_required, mirror_texture_fps}`; options `frame_id`, `frame_index`, `max_nodes`, `timeout`; waits for L4 and issues no surface/lease before it |
| `challenge-input` | `{ok, id, human_required, kind, …}`; requires explicit `id`, `surface_id`, `kind` and a valid `lease_token`; options `frame_id`, `frame_index`, `node_id`, `rel_x`, `rel_y`, `key`, `text`. This is the target-guarded agent path. The loopback mirror uses the same mapper with `human=True`; a pointer event maps only `frame_box + frame_rel` and reports `human_lease`, `mapping`, `node_id_ignored`, `guards`, `diagnostics`, `stale_surface_tolerated` and always the fresh `surface` |
| `challenge-target` | `{ok, id, node_id, point, target, hit, matched, covered_by, disabled, suggested_action, skip_node_id}`; requires explicit `id` and `node_id`; options `frame_id`, `frame_index`, `rel_x`, `rel_y`, `surface_id`; read-only, no lease and no event |

`challenge-frames`, `challenge-surface` and `challenge-target` are read-only
on the selected tab.
`challenge-surface` waits for committed L4 readiness and only then returns a
**surface-scoped** `lease_grant` (next to the sanitised surface); pass it back
as `lease_token` to `challenge-input`.  An early/animating frame is
`stage_incomplete` with neither surface nor lease. This is
the same-tab path: a visible iframe in the current tab has no popup ticket, so
the rendered surface itself is the lease. It is bound to `(page_id,
surface_id)` and expires after the lease TTL (120 s). It is only issued when
the page has **no** ticket in `open`/`leased`/`verifying`. A popup challenge
uses the ticket lease from `attach-challenge` instead (see the phase-2
section); `challenge-surface` on such a page returns `challenge_active` with
the `challenge_id` and does not issue a grant.
There is no auto-solve and no retry loop. The surface reply carries
`human_required: true`; the input reply does too because the human still has
to complete the widget.

## MCP tools

`challenge_frames`, `challenge_surface`, `challenge_target` and
`challenge_input` map one-to-one to the daemon commands.
`challenge_frames`, `challenge_surface`,
`challenge_target`, `wait_session` and `list_challenges` are part of the
`readonly` toolset;
`challenge_input`, `attach_challenge`, `challenge_solved`,
`cancel_challenge` and `dismiss_challenge` are full-only. `challenge_input`
is also blocked by the `agent` capability profile, as are
`attach`/`cancel`/`dismiss-challenge`, because they take or release the single
context lease. `challenge_frames`, `challenge_surface` and
`attach_challenge` (the latter returns the surface) are in
`untrusted.CONTENT_TOOLS`, so their result is nonce-fenced and budgeted. The
lease capability is returned as `lease_grant`, because a key ending in
`token` is blanked by `redact_obj`.

Example:

```json
{"tool": "challenge_frames", "arguments": {"id": 1, "timeout": 3000}}
{"tool": "challenge_surface", "arguments": {"id": 1, "frame_id": "frame-1",
  "timeout": 5000}}
{"tool": "wait_for", "arguments": {"id": 1, "for": "challenge",
  "until": "input_ready", "timeout": 15000}}
{"tool": "challenge_input", "arguments": {"id": 1, "frame_id": "frame-1",
  "surface_id": "0123456789abcdef", "node_id": "0.1.1", "kind": "click",
  "rel_x": 54.5, "rel_y": 19.5}}
```

### Standalone mirror test driver

`opt/connect/captcha_mcp.py` (entry: `bin/captcha-mcp`) is a small stdio MCP
server for testing a mirror from a separate client. It attaches only to
`http://127.0.0.1:<port>/<token>/`, reads the same HTML snapshot, polls
`/texture` for PNG frames, posts clicks/drags/keys/text to `/input`, and adds
frame diff/dHash, ambient-masked ROI verdicts, waits and scratch cleanup. It
does not need the daemon socket and never executes challenge JavaScript. See
[CAPTCHA-MCP.md](CAPTCHA-MCP.md) for the tools, limits and test commands.

## Context challenge lease (phase 2)

A challenge frame can live in a **new tab or popup**, opened by a login wall or
a form submit. Phase 1 alone would keep the agent on the opener and never see
the widget. `opt/connect/challenge_lease.py` adds a per-context watcher, one
exclusive lease, a command gate and a same-context resume.

### Detection and lineage

The daemon registers one `context.on("page")` listener and one
`page.on("popup")` listener per page. Listeners run on the browser event
thread and only append `(context_id, page)` to a bounded deque; the dispatcher
drains it on its own thread, binds the daemon page id and creates the ticket.
Playwright objects therefore stay thread-affine.

A ticket's `confidence` is decided once, when the page appears:

| Value | Evidence |
| --- | --- |
| `exact` | `page.opener()` resolves to a known page **and** that page's last agent action is in the current `tab_epoch` inside the epoch window (default 2.5 s) |
| `epoch_window` | An opener is known but the action is older/from another epoch, or there is no `opener()` and exactly one page had a recent action |
| `unlinked` | No opener and no unique recent action (for example a manually opened tab) |

`tab_epoch` is a per-tab navigation counter and `generation` is the page's
phase generation. The ticket stores the **target page's** epoch (the opener
epoch only decides lineage). An observation from an older generation or
`tab_epoch` is rejected as `stale` and does not modify the ticket. The watcher
epoch is advanced only after a **successful** `goto`, with the phase observer's
real generation; a failed navigation therefore cannot make the next real
observation look stale. A new generation also invalidates a token seen in the
previous document.

A ticket starts as `detected` with `phase: "unknown"`, `committed: false` and
no frame. It **never inherits the opener's phase**: only an observation of the
popup itself can move it to `open`. `detected` does not gate the opener, so a
plain OAuth popup does not freeze the session.

### Tickets and states

Tickets are FIFO (oldest first), capped at 8 per context; the oldest finished
ticket is evicted first. Only one may be leased.

| State | Meaning | Gate |
| --- | --- | --- |
| `detected` | popup linked, no committed challenge frame yet | no |
| `open` | committed challenge frame observed on the popup | yes |
| `leased` | `attach_challenge` bound it to one mirror/lease | yes |
| `verifying` | input or an incomplete `challenge_solved` arrived | yes |
| `resolved` | all resume conditions held | no |
| `expired` | TTL passed (default 120 s) | no |
| `abandoned` | `cancel_challenge`/`dismiss_challenge` | no |

A ticket carries `challenge_id`, `session_id`, `opener_id`, `page_id`,
`generation`, `tab_epoch`, `confidence`, `state`, `phase`, `committed`,
`frame` (`frame_id`, redacted URL, visibility), `created_at`, `expires_at`,
`expires_in_ms`, a `lease` object (presence only, never the token), and the
last `opener_phase`/`opener_committed` evidence. `list_challenges` never
returns a lease token or a page value.

### Action gate

While a ticket is `open`, `leased` or `verifying`, these daemon commands are
blocked when their target is the opener **or** the challenge page:

| Blocked | Allowed |
| --- | --- |
| `click`, `type`, `key`, `goto`, `eval`, `act`, `frame-click`, `center`, `drag`, `solve-turnstile`, `close` | `probe`, `wait_session`/`wait-session`, `list_challenges`/`list-challenges`, `snapshot`, `challenge_frames`, `challenge_surface`, `list`, storage/network/console reads, dialogs |

`close` is gated too: closing the challenge popup is only possible after
`cancel_challenge`/`dismiss_challenge` (or after a resolve), never through the
gate. The same applies to the opener while a ticket is active.

`challenge-surface` is not a general gate bypass: on the challenge page of an
active ticket it returns `challenge_active` (+ `challenge_id`) instead of a
surface grant. A stale surface token from before the ticket existed is
rejected by `challenge-input` (`challenge_lease_required`); only the ticket
lease from `attach-challenge` is accepted for that page.

A blocked command returns:

```json
{"ok": false, "error": "challenge_active", "challenge_id": "ch-0001-…",
 "challenge_ids": ["ch-0001-…"], "challenge_state": "open",
 "opener_id": 3, "target_page_id": 7, "page_id": 3, "human_required": true}
```

`challenge-input` is a separate path: it requires an explicit `id` and a valid
`lease_token`. A missing token is `challenge_lease_required`; a token for
another ticket is `challenge_lease_invalid`; the leased page id must match
(`challenge_page_mismatch`); a different `challenge_id` is
`challenge_id_mismatch`. The page is never inferred from the active tab.

### Commands and MCP tools

| Daemon command | MCP tool | Reply |
| --- | --- | --- |
| `wait-session` | `wait_session` | `challenge_pending` + ids, or `ready`/`settled`; deadline is `deadline_exceeded`, never `blocked` |
| `list-challenges` | `list_challenges` | `tickets`, `challenge_pending`, `challenge_ids`, `leased`, `resumed` |
| `attach-challenge` | `attach_challenge` | `challenge_id`, `lease_grant`, `page_id`, `frame`, `surface`, `surface_id`, `mirror_url`, `mirror_opened`, `mirror_port`, `mirror_token_required`, `mirror_texture_fps` |
| `challenge-solved` | `challenge_solved` | `resolved`, `resumed`, `reason`/`retry_after_ms` and `missing` (when incomplete), phase/token/popup fields; optional `allow_login_wall` |
| `cancel-challenge` | `cancel_challenge`, `dismiss_challenge` | `abandoned`, `closed: false`, `burned: false` |

`wait_session` arguments are `for=challenge|ready|settled`, `opener_id`
(optional) and `timeout` in milliseconds (default
`CAMOUFOX_CHALLENGE_WAIT_MS`, cap 30 s). `for=challenge` returns as soon as an
active ticket exists. `for=ready` returns when no ticket is active and the
opener is committed `ready`; `for=settled` also accepts other committed
settled phases (for example `login_wall`). A settled-but-not-ready phase
returns immediately with `ready: false` and `settled: true`, so a caller can
act instead of burning the deadline. A deadline returns
`deadline_exceeded: true` with the last committed/hypothesis phase; it never
mints `blocked`.

A surface lease never overrides a ticket: `challenge-input` checks the page's
active ticket first and rejects a surface token with `challenge_lease_required`
(+ `challenge_id`). The only input path for an active challenge page is the
popup lease from `attach-challenge`.

`attach_challenge` accepts `challenge_id` (default: oldest `open` ticket),
`page_id`, an optional client `lease_token`, `mirror_url` (loopback only),
`mirror_token` (stored as a hash only) and `viewport` (`w`/`h`). The reply's
lease capability is named **`lease_grant`**, because the reply passes through
`redact_obj`, which would blank a key ending in `token`. Pass `lease_grant`
back as `lease_token` to `challenge_input`, `challenge_solved` and
`cancel_challenge`. Attaching an unlinked ticket is
`challenge_unlinked`; attaching before a committed challenge frame is
`challenge_not_open`; a second lease is `challenge_already_leased`.

### Resume

`challenge_solved` re-observes the popup and the opener, then requires all
four conditions:

1. **target left the challenge** — committed phase outside
   `interactive_challenge`/`managed_challenge`/`navigating`/`unknown`, or the
   popup is already closed;
2. **token present** — a **fresh** probe must see a standard vendor token field
   (`h-captcha-response`, `cf-turnstile-response`, `g-recaptcha-response`,
   `fc-token`, GeeTest, DataDome) non-empty. A token that was seen earlier and
   then disappeared is cleared: the probe is authoritative in both directions.
   The probe returns a boolean only; the token value never leaves the page, is
   never logged and is never returned;
3. **popup closed**;
4. **opener freshly committed as `ready`** — a new observation of the opener
   is committed and in `RESUME_PHASES` (`ready`). A committed `login_wall`,
   `blocked`, `nav_error`, `interactive_challenge`, `unknown`,
   `managed_challenge`, `navigating` or `rate_limited` is **not** a resume:
   continuing there would act on the wrong document. The only override is the
   explicit `allow_login_wall: true` argument on `challenge_solved`/`solve()`,
   which does not override commitment or any other phase.

An incomplete call returns `ok: false`, `error: challenge_not_resolved`,
`resolved: false`, `state: verifying`, a `reason` (the first missing
condition) and a `missing` list
(`target_challenge_active`, `challenge_token_missing`, `popup_open`,
`opener_not_resumed`). When `opener_not_resumed` is the missing condition the
reply also carries `retry_after_ms` (250 ms), so a caller can re-observe the
opener without guessing. The gate stays closed and the ticket stays non-final.
On success the ticket becomes `resolved`, `last_resumed` is recorded and the
reply carries `resolved: true`, `resumed: true`, `resumed_at`, `gate_open: true`,
`resume_mode: "same_context"` and `save_context_state_required: false`.
`wait_session(for=ready)` then returns the same resume fields. No new context,
tab or snapshot is created: the original flow simply continues.

A timeout, `cancel_challenge` or `dismiss_challenge` releases the gate and
leaves the popup exactly as it is. Cancelling a **live** lease requires the
owner's `lease_token`; an already expired/final ticket is idempotent without
one. No page is closed, no host is burned, no cooldown is written, and no
credential is read or persisted.

When more tickets than the cap (8) exist, the oldest live ticket is marked
`abandoned` (reason `evicted`) and dropped from the registry; its gate is
released and its popup stays open. This is not a close or burn either.

## Security model

* **Loopback only.** `MirrorServer` refuses any bind host except `127.0.0.1`;
  requests with a non-loopback `Host` are rejected.
* **Auto-open is best effort.** The daemon opens only a loopback URL, only
  when a desktop session exists and auto-open is enabled; the opener runs no
  page code. A failed/refused open returns `mirror_opened: false` and the URL,
  never a failed surface. The token is not logged; the short-lived
  `xdg-open`/browser argv is the only place it can appear locally.
* **Vendor frame only.** Every surface and input path re-checks the resolved
  frame URL and visible box. An explicit index for an ordinary cross-origin
  frame is `not_a_challenge_frame`, not a serialiser target.
* **Unguessable path token.** Every endpoint sits under
  `/<random 16-hex>/`; a wrong or missing token is a plain 404. A request
  without `Origin` is still accepted (non-browser clients and old browsers do
  not always send it); for those the path token is the HTTP-layer gate.
* **No credential surface.** The module never calls context cookies, storage,
  downloads or network capture. A surface has no cookie, token or form value.
* **Compositor textures, not readback.** An opaque node is captured only
  through `page.screenshot(type="png", clip=node_box)`; there is no
  `toDataURL`, no WebGL/canvas readback, no main-world script and no
  full-page screenshot. The clip is intersected with the frame's visible box
  and the viewport, the per-node area, node count and timeout are capped, and
  `clip_offset`/`clip_size` keep a partial clip anchored inside the node
  instead of stretching it. A refresh re-checks the frame URL, index and the
  captured `frame_bind` geometry (2 px), so a scroll or move never
  screenshots a stale clip. A texture is accepted only as a bounded
  `data:image/png;base64,` URI and is re-validated by the sanitiser on every
  boundary (initial HTML, `409` surface, input reply); every other scheme,
  oversize payload or non-PNG signature is dropped. Textures never enter the
  MCP surface reply unless the caller asked for the mirror.
* **No challenge JavaScript in the client.** The only JS is the fixed client
  in `challenge_mirror.py`; the snapshot is inert JSON and is rendered without
  HTML parsing.
* **Sanitisation on both sides.** The JS allow-lists attributes/style keys and
  skips script-like subtrees; Python re-validates every field, drops unknown
  keys and redacts URLs/text. A malicious page cannot gain a new capability by
  returning a surprising object.
* **No automatic solving.** The feature only transports human input. A missing
  or unknown frame is an error, not a reason to click a guessed coordinate.
* **Fencing.** MCP results from
  `challenge_frames`/`challenge_surface`/`attach_challenge` are wrapped as
  untrusted page content.
* **One lease per context.** A second `attach_challenge` is
  `challenge_already_leased`; an `unlinked` popup cannot be leased at all. The
  lease is context-local and in-memory: a daemon restart drops tickets and
  leases without touching the browser.
* **Gate is the daemon's decision.** The check runs before the command
  handler, so a tool cannot bypass it by skipping the MCP wrapper. A blocked
  call does not touch the page.
* **No credential read.** `token_present` asks only whether a known vendor
  token field is non-empty; the value never crosses the frame or daemon
  boundary. Cookies, storage, downloads and network bodies are never read by
  the lease.
* **Timeout is not a destructive action.** Expiry, cancel and dismiss release
  the gate and nothing else. They do not close the popup, do not write a
  cooldown and do not burn a host.

## Limits (both phases)

* No canvas readback, `toDataURL`, asset fetch/CORS proxy or screenshot of the
  whole page. Textures are clipped `page.screenshot` images of opaque nodes,
  capped by count, area and timeout (see the texture settings above).
* A texture is a still image of the node's **visible clip**, anchored at
  `clip_offset` inside the node. A node that is only partly inside the
  frame/viewport is not stretched and only the visible part is clickable. A
  video or an animated canvas updates at most at
  `CAMOUFOX_MIRROR_TEXTURE_FPS` (default 4), one node at a time; it is not a
  video stream and it does not refresh while the page is hidden or after the
  mirror closed. Cross-origin pixels inside a nested iframe are not composed
  beyond the clip the browser already renders.
* Phase 1 itself has no lease/popup/resume; that lives in
  `challenge_lease.py`. A phase-1 surface's `lease` object is still a
  placeholder (`phase: 1`, `token_present: false`).
* No multi-frame composition or cross-origin pixel-perfect layering.  A
  challenge frame may be nested up to five levels deep; its box is the
  intersection of the browser-projected `:root` box with the ancestor boxes
  and the viewport.  Deeper frames are `frame_too_deep`.  Nested iframes
  inside the surface are opaque.
* Closed shadow roots cannot be read; their hosts are opaque or invisible.
  The *outer* geometry of a frame inside a closed shadow host is still
  resolved from the projected `:root` box, and a same-origin frame can expose
  its owner through `window.frameElement` for the parent hit test.  No
  extension and no `openOrClosedShadowRoot` is used.
* Text composition/IME, pointer pressure and hover-only widgets are
  approximate or unsupported.  Uniform CSS scale on an ancestor iframe is
  handled via `frame_scale`, and an HTML margin/scroll offset via
  `frame_local_origin`; rotation, skew and non-uniform transforms are not.
  A frame whose local box/scale cannot be read is `frame_geometry_unavailable`
  (fail closed), never assumed at scale 1.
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
  unknown id is rejected and is never redirected to another frame.  A frame
  whose box or DOM is not ready stays at L2/L3 with `stage_incomplete`; the
  readiness levels are cumulative and a handover is `transitioning`.
* Unknown challenge vendors are not discovered until their host is added.
  Query parameters are never treated as vendor markers. hCaptcha itself is not
  solved or tested against an external service.
* No persistence of the surface; a page reload requires a new
  `challenge-surface`.
* One context watches its own popups only. A challenge that opens in another
  browser context is that context's ticket; there is no cross-context lease or
  automatic context switch.
* The context watcher is not persisted. After a daemon restart, existing
  popups are new pages without tickets; open a fresh flow instead of expecting
  an old lease.
* Lineage is heuristic by design: `unlinked`/ambiguous popups are not
  auto-attached and must be handled explicitly or cancelled.
* The solve check uses a boolean token probe plus phases and popup closure.
  It cannot prove that the *right* token was accepted; the committed opener
  and closed popup remain the deciding evidence.
* Visual mirror polish (full-page composition, IME/pointer pressure, audio)
  and a real hCaptcha/hosted-service solve are out of scope.

## Phase-3 target

Phase 3 could add cross-context handoff, persisted tickets and richer token
evidence. The loopback mirror server now lives inside the daemon
(`mirror_host.py`). It must keep the phase-2 boundary: sanitised DOM only,
trusted input, one lease, no credential export and no automatic solving.

## Tests

```bash
python3 -m compileall -q opt/connect
python3 -m unittest -v tests.test_challenge_mirror
python3 -m unittest -v tests.test_auto_mirror
python3 -m unittest -v tests.test_challenge_lease
python3 -m unittest -v tests.test_committed_wait
python3 -m unittest -v tests.test_challenge_readiness
./tests/run_all.sh

# opt-in, real Camoufox/Firefox, loopback only
CAMOUFOX_FRAME_GEOMETRY_LIVE=1 \\
CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \\
python3 -m unittest -v tests.live.test_frame_geometry_live

CAMOUFOX_CHALLENGE_TEXTURE_LIVE=1 \\
"$HOME/.local/share/uv/tools/camoufox/bin/python" -m unittest discover -s tests/live \\
  -p 'test_challenge_texture_live.py' -v

CAMOUFOX_HUMAN_MIRROR_LIVE=1 \\
"$HOME/.local/share/uv/tools/camoufox/bin/python" -m unittest -v \\
  tests.live.test_human_mirror_live
```

`tests/test_challenge_mirror.py` uses fake frames/pages: discovery, URL negative cases,
non-challenge frame rejection, URL redaction, sanitising, node ids, box
mapping, hit-test/focus rejection, stale surfaces, trusted input calls, opaque
canvas/closed shadow, the texture clip (scale, local origin, viewport/frame
clipping, partial-clip `clip_offset`/`clip_size`), one-screenshot PNG data
URLs, per-node `texture_error` fail-closed behaviour, the node/area limits,
texture re-sanitising (including a `409` replacement surface), the `/texture`
route (token, rate limit, stale surface, invalid payload), the frame liveness
guard (URL/box), canvas/video as pointer targets, DOM-only input replies and
`MirrorApp` routing/daemon dispatch, the human lease (covered/disabled
diagnostics, frame point instead of node id, node-path reuse, parent-hit
guard, agent path still guarded) and the keyed client patch. It binds no
socket. A small
Node-based fake-DOM test executes `TARGET_PROBE_JS` itself and covers
unfocused, body-active, root-target and focused-descendant states; it skips
when `node` is not installed.

`tests/test_auto_mirror.py` covers the automatic host: env/display policy,
opener exactly once, reuse without a second open, URL loopback + path token,
headless/no-open, opener failure, non-loopback bind refusal, wrong
token/origin, no cookie headers, solved/cancel/dismiss/page-close/TTL stop,
the daemon bridge (owner-thread execution, timeout, expired-item cancellation,
close-wakeup), event-vs-cache `surface_id`, a fresh surface in the input reply
for the next click, closed/inactive-context rejection, context-switch cleanup,
surface refresh after input, compositor textures in the daemon capture, the
owner-thread texture bridge (clipped screenshot, stale/non-opaque rejection,
changed frame, capture failure, inactive context) and that the token never
appears in the daemon log.

`tests/test_committed_wait.py` covers the generic primitive with a fake clock:
commit only after the quiet window, fingerprint/lineage resets, stage
regression/`transitioning`, deadline with no `ok`, provisional snapshots,
cancel, the bounded transition log and the parent-fingerprint chain.

`tests/test_challenge_readiness.py` drives a deterministic L1–L5 timeline (no
browser, no wall clock): T+1.2 s marker + 0x0/offscreen frame, T+12 s
520x570 + 400 nodes.  The default L5 wait commits at T+12.75 s, not at L1;
`until=detected`/`until=surface_ready` stop at L1/L4; hydration delay,
0x0 sibling, unstable box, handover gap (`transitioning`, no resolve),
deadline `stage_incomplete`, hidden-only `challenge-frames` and the
"no lease before L5" attach gate are separate cases.

`tests/test_challenge_lease.py` uses a synthetic multi-origin flow
(`app.example` login wall, submit action, popup with an
`hcaptcha.com` challenge frame) and a fake clock. It covers exact/epoch
window/unlinked lineage, no opener-phase inheritance, FIFO tickets, a single
lease, second-attach rejection, the action gate, lease input on the wrong
page, solve with each missing condition, resume fields, deadline without
`blocked`, timeout/cancel without close or burn, stale generation/tab epoch,
the boolean-only token probe and daemon dispatch for `wait-session`,
`list-challenges`, `attach-challenge`, `challenge-solved`, `cancel-challenge`
and `challenge-input`. `tests/test_challenge_lease.py::RealObservationTests`
drives the daemon's real `_sync_pages`/`_refresh`/phase-observer path with
fake pages and an injected phase clock (no browser, no socket, no wall sleep),
including failed-`goto` generation alignment and target `tab_epoch` refresh.
It binds no socket and never sleeps on the wall clock.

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

The opt-in texture live test (`tests/live/test_challenge_texture_live.py`,
`CAMOUFOX_CHALLENGE_TEXTURE_LIVE=1`) fulfils a vendor iframe from memory and
puts a fixed-pattern canvas, a continuously animated canvas, a `<video>` fed
by `canvas.captureStream()` and a canvas that hangs 20 px out of the frame in
it. It decodes the returned PNG and checks the drawn red/blue pattern, asserts
that every `page.screenshot` call carries a node clip and no `full_page`,
checks the partial clip's `clip_offset`/`clip_size` and that a click on its
visible part still lands in the real canvas (and that the clipped-away area is
not clickable), renders the mirror HTML in a real page and finds four
`data:image/png` images instead of `opaque` placeholders, refreshes one
texture through `GET /texture` (including a real `429` and a changed frame
after the rate window), and proves a click on the canvas texture arrives as a
trusted click. A scaled-iframe case pins `frame_scale` against
`clip_offset`/`clip_size` and a crafted partial-clip surface renders the image
at its node offset, only sends the inside-clip click and stops polling on
`pagehide`. Every non-loopback request is aborted and recorded.

The phase-2 live test (`tests/live/test_challenge_lease_live.py`,
`CAMOUFOX_CHALLENGE_LEASE_LIVE=1`) covers the popup chain against real browser
events. A loopback opener starts as a committed `login_wall`; a Playwright
click opens a real popup whose `hcaptcha.com` iframe is fulfilled from the
local popup origin. `context.on("page")` and `page.on("popup")` create the
ticket (`confidence: exact`), the opener is gated, `wait-session`,
`attach-challenge` and a mirrored click are dispatched through the daemon, and
the iframe observes a trusted `isTrusted` event. After the popup's close
button, the first `challenge-solved` still sees the opener as `login_wall` and
is rejected with `resolved: false`/`reason: "opener_not_resumed"` and an open
gate. A bounded retry (`retry_after_ms`) then resolves once the opener is
committed `ready`, returning `resume_mode: "same_context"`; the opener stays
open with its cookie and `localStorage` intact. Two negatives are included: an unlinked page
(`context.new_page`) can never be attached and does not gate the opener, and a
wrong page or lease token is rejected before any input. Every non-loopback
request is aborted and recorded. The test pins `CAMOUFOX_PHASE_QUIET_MS=0`
for its own process so the chain is bounded by browser latency (quiet-window
commitment has its own unit and phase-live coverage), and all waits are
deadline-bounded:

```bash
CAMOUFOX_CHALLENGE_LEASE_LIVE=1 \
"$HOME/.local/share/uv/tools/camoufox/bin/python" -m unittest discover -s tests/live \
  -p 'test_challenge_lease_live.py' -v
```
