# camoufox-mcp Architektur

Stand: 0.2.13 (privater Release-Kandidat)

Diese Datei beschreibt die **Invarianten und Schichten** des Browser-Stacks, nicht
nur die aktuellen Funktionen. Sie ist die Referenz für Änderungen an Navigation,
Captcha-Handoff, Lease und Mirror. Wenn eine Änderung eine Invariante verletzt,
ist sie kein Feature, sondern ein Regressionsrisiko.

## 1. Grundprinzipien

1. **Eine Seite ist ein Prozess, kein Wert.** HTTP-Status, DOM, Titel und Phase
   sind Beobachtungen zu einem Zeitpunkt. Nur ein über ein Quiet-Fenster
   stabiles Commitment ist eine Antwort.
2. **Beobachtung ist nicht Urteil.** Ein Snapshot darf keinen Burn, Close,
   Retry oder Agenten-Erfolg auslösen.
3. **Deadlines erfinden keine Phasen.** Nach Ablauf bleibt die letzte
   Hypothese bestehen, `committed=false`.
4. **Ein Flow endet nicht, solange eine Challenge-Lease oder ein erwarteter
   Popup offen ist.**
5. **Side-Effects nur nach Commitment.** Burn/Cooldown, Tab-Close, Rotation und
   Retry hängen an `committed=true`.
6. **Keine Site-Hardcodes.** Evidenz ist generisch: Status, Header, sichtbarer
   Text, Frames, Widgets, Token, Login-Felder, URL-Hosts.

## 2. Prozess-Topologie

```text
MCP-Client
  │ stdio (JSON-RPC)
  ▼
camoufox-mcp.py  ── UNIX socket ──►  camoufox-session.py
  │                                      │
  │                                      ├─ Playwright → Camoufox/Firefox
  │                                      ├─ Contexts → Pages → Frames
  │                                      ├─ PagePhaseObserver
  │                                      └─ Challenge watcher / leases
  │
  ├─ monitor HTTP 127.0.0.1:8788
  ├─ profile daemons (separate sockets)
  └─ tools / recipes / auth helpers
```

- `camoufox-mcp.py`: MCP-Protokoll, Tool-Schema, Capability-Profile,
  strukturierte Antworten, Fencing/Redaction.
- `camoufox-session.py`: Browser-Daemon; einzige Stelle mit Playwright-Zugriff.
- `challenge_mirror.py`: Frame-Discovery, Serializer, Mirror-HTML, Input-Mapping.
- `challenge_lease.py`: Context-Challenge-Watcher, Popups, Tickets, Leases,
  Action-Gate.
- `page_state.py`: reine Phasenklassifikation, Commitment, Clock, Transitionen.
- `origin_policy.py`, `redaction.py`, `untrusted.py`, `capabilities.py`:
  Security-Schichten.

## 3. Protokoll und Tool-Vertrag

Der Daemon spricht JSON-Zeilen über einen UNIX-Socket. Das MCP-Frontend
übersetzt Tool-Aufrufe in `cmd`-Nachrichten.

Jede navigations-/phasenbezogene Antwort trägt:

```json
{
  "ok": true,
  "id": 2,
  "phase": "managed_challenge",
  "committed": false,
  "quiet_ms": 0,
  "generation": 4,
  "first_status": 403,
  "status": 403,
  "deadline_exceeded": false,
  "transitions": []
}
```

- `phase`: aktuelle Hypothese.
- `committed`: nur `true`, wenn die Hypothese stabil war oder ein
  irreversibles Ereignis vorliegt.
- `quiet_ms`: Dauer der Stabilität.
- `generation`: Navigation/Page-Generation; späte Events alter Generationen
  werden verworfen.
- `transitions`: Zeitachse der Beobachtungen, keine Bodies, keine Secrets.

`probe` ist Health/Beobachtung und darf nie burnen, schließen oder einen
Agenten-Erfolg behaupten.

## 4. Context, Page, Generation

- Ein **Context** entspricht einem Account/Profil-Slot und hat eigene Cookies,
  Storage und Pages.
- Eine **Page** ist ein Tab/Fenster.
- Eine **Generation** wird pro Navigation erhöht. Der PagePhaseObserver hält
  `generation`, `tab_epoch` und die letzte Beobachtung.
- Ein **Popup** ist eine neue Page mit eigener Generation und einem eigenen
  Beobachter. Es erbt nicht die Phase des Openers.

Wichtig:

- `tab_epoch` identifiziert die Tab-Lebenszeit, nicht eine Navigation.
- Ein verspäteter Request/Response der alten Generation darf die neue Page
  nicht klassifizieren.
- Ein neuer Tab ohne Opener ist `unlinked` und wird nicht automatisch an einen
  fremden Flow gehängt.

## 5. Page-Phase und Commitment

### Phasen

```text
navigating
managed_challenge
interactive_challenge
login_wall
ready
blocked
rate_limited
nav_error
unknown
```

### Klassifikation

`page_state.classify(Evidence)` ist **rein**: keine Sleeps, kein I/O. Evidenz
umfasst u. a.:

- Status und `cf-mitigated`/`server`-Header,
- sichtbaren Text und Titel,
- URL/Challenge-Query,
- Frames und sichtbare Challenge-Container,
- Widgets/Token,
- Login-Felder,
- `probe_ok` (DOM-Probe erfolgreich).

### Commitment

Eine Hypothese wird erst `committed`, wenn sie über ein Quiet-Fenster
(Standard ~750 ms) ohne widersprechende Evidenz stabil war. Ein Widerspruch
setzt das Fenster zurück.

- `interactive_challenge` wird nie automatisch geklickt/gelöst.
- `managed_challenge` darf selbstlösend sein und wird bis zur Deadline
  beobachtet.
- `blocked` entsteht nur aus stabiler Evidenz, nicht aus einer Deadline.
- Nach Deadline: letzte Hypothese, `committed=false`,
  `deadline_exceeded=true`.

### Irreversible Ereignisse

Tab-Close, Cancel, harter Navigationsfehler oder Crash dürfen sofort
committen. Sie sind die Ausnahme, nicht die Regel.

## 6. Challenge-Mirror (Phase 1)

Ein Challenge-Frame wird **nicht als normales iframe importiert**. Er bleibt im
echten Browser; der Mensch bekommt einen DOM-Spiegel und der Input geht als
trusted Event zurück.

### Discovery

`discover_frames(page)`:

1. `page.frames` enumerieren,
2. `frame.url` gegen Vendor-Domains prüfen,
3. Geometrie über `frame.frame_element().bounding_box()`,
4. Sichtbarkeit/Viewport-Schnitt prüfen.

`resolve_frame()` ist strenger als `page.frames[i]`: nur ein sichtbarer
Vendor-Challenge-Frame darf gelesen/geklickt werden. Ein expliziter Index eines
beliebigen Frames wird abgelehnt.

### Serializer

Im Frame (Playwright-Evaluate):

- stabile Pfad-`node_id`s,
- sichtbarer Text, begrenzte Styles,
- Attribut-Allowlist ohne `script`, `on*`, `value`,
- open Shadow Roots,
- Canvas/Video/verschachtelte iframes/closed Shadow Roots als `opaque`.

Kein `toDataURL`, kein Canvas-Readback, kein voller `getComputedStyle`-Dump.

### Mirror-Client

- loopback-only HTTP (`127.0.0.1`), zufälliger Pfad-Token,
- exakte Origin-Prüfung, CSP, Shadow DOM,
- rendert nur DOM + Platzhalter; führt kein Challenge-JS aus,
- zeigt keine Cookies/Storage/andere Tabs.

### Input

- Client sendet `(node_id, rel_x, rel_y, kind)`.
- Daemon mappt auf Frame-Box + Parent-Offset.
- Vor Maus: Parent-`elementFromPoint` muss das Challenge-iframe treffen.
- Vor Tastatur: `document.hasFocus()` und ein fokussierbares Ziel im Frame;
  `html`/`body` sind nie Tastaturkanal.
- Dann `page.mouse`/`page.keyboard`, also trusted Events.
- Stale `surface_id`, falsche Page, falscher Frame → Fehler, kein Event.

### Grenzen Phase 1

- Canvas/Video/closed Shadow DOM bleiben undurchsichtig.
- Keine Asset-Fetches/CORS.
- Keine Lease/Popup/Session (kommt in Phase 2).
- Kein Screenshot der ganzen Seite.

## 7. Challenge-Lease und Session (Phase 2)

### Warum eine Lease?

Der Opener kann `login_wall` sein, während in einem Popup eine Challenge
offen ist. Ein tab-lokaler Snapshot darf den Flow nicht beenden.

### Ticket-Zustände

```text
detected → open → leased → verifying → resolved
                              ↘ expired
                              ↘ abandoned
```

Ein Ticket enthält:

```text
challenge_id, opener_page_id, page_id,
generation, tab_epoch, frame,
phase, committed, state, expires_at
```

### Popup-Lineage

| Signal | Confidence |
|---|---|
| `page.on("popup")` / `opener()` | exact |
| letzte Aktion + `tab_epoch` innerhalb Fenster | epoch_window |
| nur `context.on("page")` ohne Opener | unlinked |

Nur `exact`/`epoch_window` werden automatisch an den Opener gebunden;
`unlinked` bleibt sichtbar, aber ohne Auto-Attach.

### Action-Gate

Solange ein Ticket `open`, `leased` oder `verifying` ist, sind Agent-Befehle
auf Opener/Ziel blockiert:

```text
click, type, key, goto, eval, act,
frame-click, center, drag, solve-turnstile, close
```

Erlaubt bleiben `probe`, `wait_session`, `list_challenges`, Lease-Input.

### Resume

`challenge_solved` ist nur erfolgreich, wenn:

1. der Target-Frame die Challenge committed verlassen hat oder ein aktueller
   Token vorliegt,
2. das Popup geschlossen ist oder die Ziel-Challenge weg ist,
3. der Opener frisch committed `ready` ist.

`login_wall`, `unknown`, `blocked`, `rate_limited` sind **kein** Resume.
Fehlschlag: `opener_not_resumed`, Gate bleibt, `retry_after_ms`.
`allow_login_wall=true` ist ein expliziter, dokumentierter Override; Default
false.

### Persistenz

Tickets/Leases sind in-memory pro Context. Kein Cross-Context-Handoff, keine
Persistenz über Daemon-Restart.

## 8. Frame-Geometrie: nested und closed-shadow (offener Kern)

### Umsetzung (Branch `feat/frame-geometry`)

`FrameGeometryResolver` in `opt/connect/challenge_mirror.py` löst die frühere
Beschränkung ab: `:root` ist die primäre Box, `frame.frame_element()` nur noch
Fallback und Zustandsquelle, `resolve_frame` erlaubt nested Frames bis Tiefe 5.
`discover_frames` prüft alle Vendor-Frames, überspringt 0×0-/CSS-unsichtbare
Geschwister und liefert `source`, `depth`, `owner_chain`, `stable` und
`stable_samples`. Die Box schneidet zusätzlich die Owner-Element-Boxen, damit
überlaufender Inhalt eines scrollenden iframe-Viewports nicht als klickbar
gilt. Eine unbekannte/failed CSS-State, eine Owner-Kette ohne Main-Frame oder
eine fehlende lokale Box/Scale sind fail closed (`frame_not_visible` bzw.
`frame_geometry_unavailable`). Die reine `parent == main_frame`-Sperre und
`nested_frame_unsupported` sind entfernt; zu tiefe Ketten sind
`frame_too_deep`.

`frame_scale` und `frame_local_origin` (HTML-Margin/Scroll) werden im
Mapping und im Mirror-Client identisch angewandt; der Client invertiert
`stage = shift + (rect - local_origin) * scale` vor dem Senden, `map_point`
skaliert genau einmal. Der Parent-Hit-Test übersetzt jede Ebene mit
Scale/Local-Origin und prüft Closed-Shadow-Overlays über
`ShadowRoot.elementFromPoint`.

Die Live-Abdeckung liegt in `tests/live/test_frame_geometry_live.py`:
geschlossener Shadow-Host → äußerer iframe (Border 4, `scale(.95)`) → innerer
Vendor-Frame plus 0×0-Geschwister und Clipping; der echte gerenderte
Mirror-Client klickt nachweislich exakt innen (`isTrusted`), ein Overlay im
selben Closed Shadow wird abgelehnt, ohne externen Request.

### Beobachtung bei Discord

`wait for=challenge` erkennt hCaptcha (`interactive_challenge`,
`newassets.hcaptcha.com`), aber `challenge-frames` kann leer sein. Ursache ist
nicht die Challenge-Erkennung, sondern die Geometrie/Discovery:

- der Challenge-Frame liegt verschachtelt oder in einem closed Shadow Host,
- `frame_element()` liefert dann kein normales, sichtbares Element/Box,
- die direkte Kind-Bedingung lehnt nested Frames ab.

### Optionen

| Option | Vorteil | Risiko |
|---|---|---|
| **A. Parent-Chain-Geometrie** | nutzt vorhandene Playwright-Frames; offene Shadow Roots und nested Frames können addiert werden | closed Shadow Host bleibt unsichtbar; `frame_element()` kann trotzdem fehlen |
| **B. Browser-Frame-Tree / Juggler/Playwright-Interna** | Geometrie kommt vom Browser, nicht aus Page-JS | instabil/undokumentiert; Versionskopplung |
| **C. Content-Script/Extension in allen Frames** | kann Host-Rect und closed Shadow Root über `openOrClosedShadowRoot` liefern | Main-World-/Extension-Signale können Bot-Detection triggern; nur isolierte Content-Script-Welt, keine `web_accessible_resources` |
| **D. Geometrie aus visueller Suche** | funktioniert ohne DOM | unzuverlässig, verboten als Primärweg; kein Screenshot der Seite |
| **E. Input ohne absolute Box** | `frame.locator` kann Elemente direkt treffen | Mirror braucht trotzdem eine sichtbare Fläche; kein vollständiger Human-Handoff |

### Empfohlene Architektur (nach Gemini-Carbon-Review)

Wichtig: Firefox/Juggler projiziert `frame.locator(':root').bounding_box()` und
`frame.frame_element().bounding_box()` bereits in **Top-Level-Koordinaten**,
auch durch verschachtelte Frames und CSS-Transforms. Deshalb darf **keine
Offset-Addition** der Ancestor-Boxen erfolgen; sie erzeugt einen
Doppel-Offset-Bug.

Ein eigener **`FrameGeometryResolver`**:

1. **Kandidaten**: alle `page.frames` mit Vendor-Challenge-URL, Tiefe ≤ 5.
2. **Content-Box**: `frame.locator(':root').bounding_box()`; Fallback
   `frame.frame_element().bounding_box()`.
3. **Ancestor-Intersection**: Box mit allen Ancestor-Boxen und dem Viewport
   **schneiden**, nicht addieren. Frames mit Schnittfläche < 16×16 px oder
   `opacity: 0`/`visibility: hidden` werden als 0×0-/RPC-Geschwister
   übersprungen.
4. **Stabilität**: zwei Samples im Abstand eines Quiet-Fensters; Delta ≤ 1 px;
   während Modal-Animationen nicht klicken.
5. **Fail closed**: keine stabile Geometrie → `frame_geometry_unavailable`;
   kein blinder Klick, kein Screenshot-Fallback, kein „irgendwohin“-Input.

Eine Extension/`openOrClosedShadowRoot`-Bridge ist für die **Geometrie nicht
nötig**: die `:root`-Box des Ziel-Frames kennt den Closed-Shadow-Host im
Parent nicht. Sie bleibt höchstens ein späterer Kandidat, um
Closed-Shadow-*Interna innerhalb* eines Turnstile-Frames zu spiegeln — nicht
für die äußere Box.

Der Resolver liefert:

```json
{
  "frame_id": "frame:2",
  "page_id": 3,
  "box": {"x": 100, "y": 200, "w": 400, "h": 300},
  "root_box": {"x": 100, "y": 200, "w": 420, "h": 320},
  "scale": {"x": 0.95, "y": 0.95},
  "local_origin": {"x": 0, "y": 0},
  "content_offset": {"x": 0, "y": 0},
  "owner_chain": ["frame:2", "frame:1"],
  "source": ":root|frame_element|main",
  "stable_samples": 2,
  "visible": true
}
```

### Entscheidung

**Nested-Frames erlauben, 0×0-Geschwister filtern, Geometrie rein über
Playwright/Juggler (`:root`-Box geschnitten mit Ancestor-Boxen und Viewport)
auflösen — ohne Offset-Addition und ohne Shadow-Extension.** Die direkte
`parent == main_frame`-Sperre wird durch eine Tiefenbegrenzung (≤ 5) ersetzt.

Zentrale Invariante:

> Frame-Geometrie wird nie durch JS-Offset-Addition geschätzt und bricht nie
> am ersten 0×0-Geschwisterframe ab. Ein Challenge-Frame ist erst gültig, wenn
> die Schnittmenge seiner browser-projizierten `:root`-Box mit allen
> Ancestor-Boxen und dem Viewport nach dem Quiet-Fenster stabil ≥ 16×16 px
> misst.

## 9. Security-Schichten

- **Egress/Origin-Policy**: Navigation nur erlaubt, wenn Origin-Regeln passen;
  private/loopback nur opt-in.
- **Path-Jail**: Dateizugriffe bleiben im erlaubten Root.
- **Redaction**: Header/Cookies/Tokens/Secrets werden vor Logs/Replies
  entfernt; `lease_grant` ist bewusst nicht `*token`, damit Redaction es nicht
  löscht.
- **Untrusted Fencing**: externe Seiteninhalte werden als Daten markiert,
  nicht als Instruktionen.
- **Capability-Profile**: readonly/agent/full; Challenge-Input nur full.
- **Mirror**: loopback-only, Token-Pfad, Origin/CSP, keine Cookies/Storage,
  keine anderen Tabs.

## 10. Tests

| Ebene | Zweck |
|---|---|
| Unit/Klassifikation | Phasen, Commitment, Evidence, keine Timeline |
| Fake-Page/Fake-Clock | Übergänge, Deadline, Popup, Lease, Gate |
| Challenge-Server | echter HTTP-Übergang 403→200 / Popup |
| Live/Mirror | echter Camoufox, trusted Input in iframe |
| Live/Popup | echter Context, `page.on("popup")`, Lease/Resume |
| Property/Canary | ein Snapshot ist nie Commitment; keine Secrets |

Wichtig: Ein Mock, der statisches JSON zurückgibt, kann keinen zeitabhängigen
Übergang beweisen. Live-Tests sind opt-in und dürfen keine externen Requests
erzeugen.

## 11. Failure-Modi, die strukturell verhindert werden

1. „Erster 403 = blocked“ → `committed=false`/Hypothese.
2. „200 = ready“ → Dokument-Evidenz/Text/Content-Type.
3. „Deadline = blocked/nav_error“ → Deadline ändert keine Phase.
4. „Tab geschlossen, bevor Challenge da ist“ → Action-Watch/Wait/Lease.
5. „Popup öffnet, Opener gilt als fertig“ → Session-Lease.
6. „Klick ins Leere = ok“ → Ziel-/Viewport-/Hit-Test.
7. „Tastatur landet im Parent“ → `hasFocus` + Frame-Fokus.
8. „Challenge-Input umgeht Gate“ → Surface-Lease nur ohne aktives Ticket.
9. „Resume auf login_wall“ → nur committed `ready` (oder expliziter Override).
10. „Beliebiger Frame lesbar“ → Vendor-/Sichtbarkeits-/Geometrie-Resolver.

## 12. Roadmap

1. **FrameGeometryResolver** (direct → ancestor → shadow bridge; fail closed).
2. Nested/closed-shadow hCaptcha-Discovery.
3. Mirror-Phase für Discord/Popup live.
4. Canvas/Compositor-Textur, Assets, closed Shadow.
5. Persistenz/Cross-Context nur mit explizitem Design.
6. Xvfb als dokumentierter Fallback, nicht als Primärweg.

## 13. Entscheidungslog

| Datum | Entscheidung | Grund |
|---|---|---|
| 2026-12-07 | Hypothese ≠ Commitment | wiederkehrender Snapshot-Fehler |
| 2026-12-07 | Deadline mintet keine Phase | fehlende Zukunft ist kein Urteil |
| 2026-12-07 | Side-Effects nur committed | kein Burn/Close aus Zwischenstand |
| 2026-12-07 | Mirror statt DOM-Import | Origin/Canvas/Fingerprint bleiben intakt |
| 2026-12-07 | Lease + Action-Gate | Popup-Challenge darf Opener nicht beenden |
| 2026-12-07 | FrameGeometryResolver fail-closed | kein blinder Klick, keine visuelle Heuristik |
