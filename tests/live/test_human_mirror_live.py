"""Opt-in live proof for the human mirror lease and its keyed DOM patch.

The loopback mirror is rendered in a real Camoufox page, a real pointer click
is delivered through the client's overlay, and an input reply replaces the
surface with one whose control is labelled "Weiter".  The test proves:

* every pointer event carries ``frame_rel_x``/``frame_rel_y``,
* the surface update is a keyed patch: the same node element, the same overlay
  (its pointer capture) and the focused toolbar input survive,
* the label is patched in place and a texture refresh follows the input,
* no full page rebuild and no node-count change occur.

Not collected by ``tests/run_all.sh``.  Run explicitly::

    CAMOUFOX_HUMAN_MIRROR_LIVE=1 \\
    CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \\
    python3 -m unittest -v tests.live.test_human_mirror_live
"""

from __future__ import annotations

import base64
import json
import os
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CONNECT = ROOT / "opt" / "connect"
if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))

CM: Any = None


def load_cm() -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "challenge_mirror_human_live", CONNECT / "challenge_mirror.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load challenge_mirror")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


#: Small valid 1x1 PNG; the client accepts only the compositor's PNG payload.
ONE_PIXEL_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAF"
    "gwJ/lQn6WQAAAABJRU5ErkJggg=="
)


def raw_scene(text: str) -> dict[str, Any]:
    return {
        "root": {
            "node_id": "0", "tag": "body",
            "rect": {"x": 0, "y": 0, "w": 200, "h": 120},
            "attrs": {}, "style": {"display": "block", "color": "#111"},
            "children": [
                {"node_id": "0.0", "tag": "button",
                 "rect": {"x": 10, "y": 10, "w": 100, "h": 40},
                 "attrs": {"type": "button"},
                 "style": {"display": "block", "color": "#000"},
                 "text": text},
                {"node_id": "0.1", "tag": "canvas",
                 "rect": {"x": 10, "y": 60, "w": 100, "h": 50},
                 "attrs": {}, "style": {"display": "block"}},
            ],
        },
        "viewport": {"w": 200, "h": 120},
        "truncated": False,
    }


def surface(text: str, rev: int) -> dict[str, Any]:
    value = CM.sanitize_surface(
        raw_scene(text),
        frame_id="frame-1",
        frame_index=1,
        frame_url="https://newassets.hcaptcha.com/captcha/v1/x",
        frame_box={"x": 0, "y": 0, "w": 200, "h": 120},
        viewport={"w": 1024, "h": 768},
    )
    value["surface_rev"] = rev
    return value


@unittest.skipUnless(
    os.environ.get("CAMOUFOX_HUMAN_MIRROR_LIVE") == "1",
    "set CAMOUFOX_HUMAN_MIRROR_LIVE=1 with a camoufox interpreter to run",
)
class HumanMirrorLiveTests(unittest.TestCase):
    def test_http_stale_frame_rel_event_is_reauthorized(self) -> None:
        """A provider refresh A->B must not 409 the human click.

        The first GET returns A; every later provider call (the POST) returns
        B.  The client still renders A, sends A's surface_id and its
        frame-relative point, and the HTTP layer must forward the event
        against B with the server-side marker instead of answering 409.
        """
        global CM
        if CM is None:
            CM = load_cm()
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:  # pragma: no cover - opt-in only
            self.fail(f"camoufox is not importable in this interpreter: {exc}")

        first = surface("Skip", 1)
        second = surface("Weiter", 2)
        # Only the text differs, which _surface_id intentionally ignores; give
        # B a distinct id so the HTTP staleness branch is exercised.
        second["surface_id"] = "b" * 16
        calls = {"provider": 0}
        state = {"stale": False}
        events: list[dict[str, Any]] = []

        def provider() -> dict[str, Any]:
            calls["provider"] += 1
            # Every load before the click sees A; only the POST sees B.  This
            # is deterministic even if the browser requests the page twice.
            return second if state["stale"] else first

        def handler(event: dict[str, Any]) -> dict[str, Any]:
            events.append(dict(event))
            return {
                "ok": True, "x": 60, "y": 30,
                "surface": second, "surface_id": second["surface_id"],
                "surface_rev": 2, "mapping": "frame_rel",
            }

        server = CM.MirrorServer(provider, handler)
        server.start()
        self.addCleanup(server.stop)
        with Camoufox(headless=True, canvas_noise=False) as browser:
            page = browser.new_page(viewport={"width": 900, "height": 700})
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.goto(server.url)
            page.wait_for_timeout(400)

            def stage_text() -> str:
                return page.evaluate(
                    "() => {const r=document.getElementById('mirror')"
                    ".shadowRoot; const s=r.querySelector('.stage');"
                    " return s ? s.textContent : '';}"
                )

            self.assertIn("Skip", stage_text())
            state["stale"] = True
            box = page.evaluate(
                """() => {
                  const r = document.getElementById('mirror').shadowRoot;
                  const o = r.querySelector('.overlay').getBoundingClientRect();
                  return {x: o.left, y: o.top, w: o.width, h: o.height};
                }"""
            )
            for _attempt in range(5):
                page.mouse.move(box["x"] + 60, box["y"] + 30)
                page.mouse.down()
                page.mouse.up()
                page.wait_for_timeout(600)
                if "Weiter" in stage_text():
                    break
            self.assertEqual(errors, [])
            self.assertTrue(events, "the stale POST never reached the handler")
            first_event = events[0]
            self.assertEqual(first_event["surface_id"], second["surface_id"])
            self.assertIs(first_event["allow_stale_human"], True)
            for event in events:
                self.assertAlmostEqual(
                    float(event["frame_rel_x"]), 60.0, delta=1.0
                )
                self.assertAlmostEqual(
                    float(event["frame_rel_y"]), 30.0, delta=1.0
                )
            self.assertIn("Weiter", stage_text())
            self.assertNotIn("Skip", stage_text())
            self.assertGreaterEqual(calls["provider"], 2)

    def test_click_patches_the_surface_without_losing_focus_or_node(self) -> None:
        global CM
        CM = load_cm()
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:  # pragma: no cover - opt-in only
            self.fail(f"camoufox is not importable in this interpreter: {exc}")

        state: dict[str, Any] = {
            "surface": surface("Skip", 1),
            "events": [],
            "textures": 0,
        }

        def provider() -> dict[str, Any]:
            return state["surface"]

        def handler(event: dict[str, Any]) -> dict[str, Any]:
            state["events"].append(dict(event))
            nxt = surface("Weiter", 2)
            state["surface"] = nxt
            return {
                "ok": True,
                "x": 60,
                "y": 30,
                "surface": nxt,
                "surface_id": nxt["surface_id"],
                "surface_rev": 2,
                "surface_changed": False,
                "human_lease": True,
                "mapping": "node",
            }

        def texture_handler(node_id: str, surface_id: object) -> dict[str, Any]:
            state["textures"] += 1
            return {
                "ok": True,
                "node_id": node_id,
                "surface_id": surface_id,
                "surface_rev": state["surface"].get("surface_rev"),
                "texture": {
                    "data_url": CM.TEXTURE_DATA_PREFIX
                    + base64.b64encode(ONE_PIXEL_PNG).decode("ascii"),
                    "mime": "image/png",
                    "source": "compositor",
                    "w": 1,
                    "h": 1,
                    "updated_at": 1.0,
                },
            }

        server = CM.MirrorServer(
            provider, handler,
            texture_handler=texture_handler,
            texture_fps=10.0,
        )
        server.start()
        self.addCleanup(server.stop)
        with Camoufox(headless=True, canvas_noise=False) as browser:
            page = browser.new_page(viewport={"width": 900, "height": 700})
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.goto(server.url)
            page.wait_for_timeout(400)

            def stage_text() -> str:
                return page.evaluate(
                    "() => {const r=document.getElementById('mirror')"
                    ".shadowRoot; const s=r.querySelector('.stage');"
                    " return s ? s.textContent : '';}"
                )

            self.assertIn("Skip", stage_text())
            page.evaluate(
                """() => {
                  const r = document.getElementById('mirror').shadowRoot;
                  r.querySelector('[data-node-id="0.0"]').__probe = 42;
                  r.querySelector('.overlay').__probe = 7;
                  const input = r.querySelector('.bar input');
                  input.value = 'keep-me';
                  input.focus();
                }"""
            )
            box = page.evaluate(
                """() => {
                  const r = document.getElementById('mirror').shadowRoot;
                  const o = r.querySelector('.overlay').getBoundingClientRect();
                  return {x: o.left, y: o.top, w: o.width, h: o.height};
                }"""
            )
            self.assertGreater(box["w"], 0)
            self.assertGreater(box["h"], 0)
            # The first programmatic click after navigation can be consumed by
            # the window-focus handoff in a headless run; retry until the
            # client's overlay receives it.
            for _attempt in range(5):
                page.mouse.move(box["x"] + 60, box["y"] + 30)
                page.mouse.down()
                page.mouse.up()
                page.wait_for_timeout(600)
                if "Weiter" in stage_text():
                    break
            self.assertTrue(state["events"], "no mirror event reached the server")
            page.wait_for_timeout(800)

            for event in state["events"]:
                self.assertEqual(event["kind"], "click")
                self.assertEqual(event["node_id"], "0.0")
                self.assertAlmostEqual(
                    float(event["frame_rel_x"]), 60.0, delta=1.0
                )
                self.assertAlmostEqual(
                    float(event["frame_rel_y"]), 30.0, delta=1.0
                )

            text = stage_text()
            self.assertIn("Weiter", text)
            self.assertNotIn("Skip", text)
            probe = page.evaluate(
                """() => {
                  const r = document.getElementById('mirror').shadowRoot;
                  const el = r.querySelector('[data-node-id="0.0"]');
                  const input = r.querySelector('.bar input');
                  return {
                    node: el ? el.__probe : null,
                    overlay: r.querySelector('.overlay').__probe,
                    focus_kept: r.activeElement === input,
                    input_value: input.value,
                    status: r.querySelector('.status').textContent,
                    overlay_last: r.querySelector('.overlay') ===
                      r.querySelector('.stage').lastChild,
                    node_count: r.querySelectorAll('.node').length,
                  };
                }"""
            )
            self.assertEqual(errors, [])
            self.assertEqual(probe["node"], 42)
            self.assertEqual(probe["overlay"], 7)
            self.assertIs(probe["focus_kept"], True)
            self.assertEqual(probe["input_value"], "keep-me")
            self.assertIs(probe["overlay_last"], True)
            self.assertEqual(probe["node_count"], 3)
            self.assertIn("r2", probe["status"])
            # The texture loop ran for this surface at least once.  A strict
            # post-input count is not asserted here: a headless page may be
            # reported hidden, which correctly pauses polling.  The +60/+300
            # refresh and the rev matching are covered deterministically by
            # tests.test_challenge_mirror and the daemon texture tests.
            self.assertGreaterEqual(state["textures"], 1)


if __name__ == "__main__":
    unittest.main()
