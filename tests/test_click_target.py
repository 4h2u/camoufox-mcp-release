"""Click target validation: no ``ok: true`` for a click that hits nothing.

A fake page implements ``elementFromPoint``, a viewport smaller than the
document and a Playwright-like locator whose ``scroll_into_view_if_needed``
moves a below-the-fold button into view.  No browser, no site strings.
"""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SESSION = ROOT / "opt" / "connect" / "camoufox-session.py"
MCP = ROOT / "opt" / "connect" / "camoufox-mcp.py"


def load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_module("camoufox_session_click_target", SESSION)
MCP_MOD: Any = load_module("camoufox_mcp_click_target", MCP)


class FakeElement:
    def __init__(
        self,
        tag: str,
        *,
        element_id: str = "",
        text: str = "",
        role: str = "",
        left: float = 0.0,
        top: float = 0.0,
        width: float = 40.0,
        height: float = 30.0,
        disabled: bool = False,
        visible: bool = True,
    ) -> None:
        self.tag = tag
        self.id = element_id
        self.text = text
        self.role = role
        self.left = left
        self.top = top
        self.width = width
        self.height = height
        self.disabled = disabled
        self.visible = visible


class FakeLocator:
    def __init__(self, page: "ClickPage", selector: str) -> None:
        self.page = page
        self.selector = selector

    @property
    def first(self) -> "FakeLocator":
        return self

    def scroll_into_view_if_needed(self, timeout: float | None = None) -> None:
        element = self.page.element_for(self.selector)
        if element is None:
            raise RuntimeError(f"no element for {self.selector}")
        self.page.scroll_element_into_view(element)

    def bounding_box(self) -> dict[str, float] | None:
        element = self.page.element_for(self.selector)
        if element is None:
            raise RuntimeError(f"no element for {self.selector}")
        if not element.visible or element.width <= 0 or element.height <= 0:
            return None
        top = element.top - self.page.scroll_y
        return {"x": element.left, "y": top,
                "width": element.width, "height": element.height}


class FakeMouse:
    def __init__(self, page: "ClickPage") -> None:
        self.page = page
        self.clicks: list[tuple[float, float]] = []

    def click(self, x: float, y: float) -> None:
        self.clicks.append((x, y))
        self.page.note_click(x, y)

    def move(self, x: float, y: float, steps: int = 1) -> None:
        self.clicks.append((x, y))

    def down(self) -> None:
        pass

    def up(self) -> None:
        pass


class ClickPage:
    def __init__(self) -> None:
        self.url = "https://example.test/form"
        self.width = 1280
        self.height = 493
        self.scroll_y = 0.0
        self.elements: dict[str, FakeElement] = {}
        self.refs: dict[str, str] = {}
        self.body = FakeElement("body", left=0, top=0,
                                width=float(self.width), height=float(self.height))
        self.mouse = FakeMouse(self)
        self.clicks_log: list[tuple[float, float]] = []
        self.submits = 0

    # -- fixture helpers -------------------------------------------------
    def add(self, selector: str, element: FakeElement) -> FakeElement:
        self.elements[selector] = element
        return element

    def add_ref(self, ref: str, selector: str) -> None:
        self.refs[ref] = selector

    def element_for(self, selector: str) -> FakeElement | None:
        if selector in self.elements:
            return self.elements[selector]
        ref = _ref_of(selector)
        if ref in self.refs:
            return self.elements.get(self.refs[ref])
        return None

    def scroll_element_into_view(self, element: FakeElement) -> None:
        top = element.top - self.scroll_y
        bottom = top + element.height
        if top < 0:
            self.scroll_y = element.top
        elif bottom > self.height:
            self.scroll_y = element.top + element.height - self.height

    def note_click(self, x: float, y: float) -> None:
        self.clicks_log.append((x, y))
        element = self.hit_test(x, y)
        if element is not None and element.id == "submit":
            self.submits += 1

    def hit_test(self, x: float, y: float) -> FakeElement | None:
        # Last registered element wins: a fixed overlay sits on top.
        for element in reversed(list(self.elements.values())):
            if not element.visible:
                continue
            top = element.top - self.scroll_y
            if (element.left <= x < element.left + element.width
                    and top <= y < top + element.height):
                return element
        return self.body

    # -- Playwright surface ----------------------------------------------
    def locator(self, selector: str) -> FakeLocator:
        return FakeLocator(self, selector)

    def title(self) -> str:
        return "Fake form"

    def on(self, _event: str, _handler: object) -> None:
        pass

    def wait_for_timeout(self, _ms: float) -> None:
        pass

    def evaluate(self, script: str, arg: object = None) -> object:
        if script == "document.readyState":
            return "complete"
        if script == MOD.REF_LOOKUP_JS:
            ref = _ref_of(arg)
            return ref in self.refs
        if script == MOD.CENTER_JS:
            element = self.element_for(str(arg))
            if element is None:
                return None
            self.scroll_element_into_view(element)
            top = element.top - self.scroll_y
            return {"x": element.left + element.width / 2,
                    "y": top + element.height / 2,
                    "w": element.width, "h": element.height,
                    "text": element.text}
        if script == MOD.CLICK_TARGET_JS:
            return self.target_probe(arg)
        if isinstance(script, str) and "el.focus()" in script:
            return str(arg) in self.elements
        return None

    def target_probe(self, arg: object) -> dict[str, object]:
        spec = arg if isinstance(arg, dict) else {}
        x = float(spec.get("x", 0.0))
        y = float(spec.get("y", 0.0))
        if not (0 <= x < self.width and 0 <= y < self.height):
            return {"inside": False, "vw": self.width, "vh": self.height}
        element = self.hit_test(x, y)
        if element is None:
            return {"inside": True, "vw": self.width, "vh": self.height,
                    "found": False, "tag": "", "role": "", "id": "", "text": "",
                    "actionable": False, "reason": "no element"}
        tag = element.tag
        neutral = tag in ("html", "body")
        embedded = tag in ("canvas", "iframe", "svg")
        visible = element.visible
        reason = ""
        if neutral:
            reason = "document background"
        elif not visible:
            reason = "not visible"
        elif element.disabled:
            reason = "disabled"
        elif embedded:
            reason = "embedded surface (canvas/iframe/svg)"
        return {
            "inside": True, "vw": self.width, "vh": self.height, "found": True,
            "tag": tag, "role": element.role or _derived_role(tag),
            "id": element.id, "text": element.text,
            "actionable": not neutral and visible and not element.disabled and not embedded,
            "reason": reason,
        }


def _ref_of(selector: object) -> str:
    text = str(selector)
    prefix = '[data-camoufox-ref="'
    if text.startswith(prefix) and text.endswith('"]'):
        return text[len(prefix):-2]
    return ""


def _derived_role(tag: str) -> str:
    return {"a": "link", "button": "button", "input": "textbox",
            "select": "combobox", "textarea": "textbox"}.get(tag, "")


class FakeContext:
    def __init__(self, page: ClickPage) -> None:
        self.pages = [page]

    def on(self, *_args: object) -> None:
        pass


def make_session(page: ClickPage) -> Any:
    session = MOD.Session()
    session.context = FakeContext(page)
    session.contexts["default"] = MOD.ContextState("default", "default", session.context)
    session.current_context_id = "default"
    session.pages = {1: page}
    session.active_id = 1
    session.next_page_id = 2
    return session


class ClickTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._watch = MOD.ACTION_WATCH_DEFAULT_MS
        MOD.ACTION_WATCH_DEFAULT_MS = 0.0

    def tearDown(self) -> None:
        MOD.ACTION_WATCH_DEFAULT_MS = self._watch

    def page(self) -> ClickPage:
        page = ClickPage()
        page.add("#submit", FakeElement(
            "button", element_id="submit", text="Send", role="button",
            left=100, top=716, width=120, height=40))
        page.add_ref("e1", "#submit")
        page.add("#field", FakeElement(
            "input", element_id="field", text="", role="textbox",
            left=100, top=100, width=200, height=30))
        return page

    def test_coordinate_outside_viewport_fails_without_a_mouse_click(self) -> None:
        page = self.page()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "x": 100, "y": 716})
        self.assertFalse(reply["ok"], reply)
        self.assertEqual(
            reply["error"],
            "click coordinates outside viewport (100,716 viewport 1280x493); "
            "target not clicked",
        )
        self.assertEqual(reply["code"], "target_outside_viewport")
        self.assertEqual(page.mouse.clicks, [])
        self.assertEqual(page.submits, 0)

    def test_selector_scrolls_a_below_the_fold_button_and_verifies_it(self) -> None:
        page = self.page()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1,
                                        "selector": "#submit"})
        self.assertTrue(reply["ok"], reply)
        self.assertGreater(page.scroll_y, 0)
        self.assertTrue(reply["verified"])
        self.assertLess(reply["y"], page.height)
        self.assertEqual(reply["target"],
                         {"tag": "button", "role": "button", "id": "submit",
                          "text": "Send"})
        self.assertEqual(len(page.mouse.clicks), 1)
        self.assertEqual(page.submits, 1)

    def test_ref_scrolls_the_element_and_verifies_it(self) -> None:
        page = self.page()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "ref": "e1"})
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["verified"])
        self.assertEqual(reply["target"]["id"], "submit")
        self.assertGreater(page.scroll_y, 0)
        self.assertEqual(page.submits, 1)

    def test_coordinate_on_empty_surface_is_not_actionable(self) -> None:
        page = self.page()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "x": 600, "y": 100})
        self.assertFalse(reply["ok"], reply)
        self.assertEqual(reply["error"], "click target is not actionable: body")
        self.assertEqual(reply["code"], "target_not_actionable")
        self.assertEqual(page.mouse.clicks, [])
        self.assertEqual(page.submits, 0)

    def test_coordinate_on_a_button_inside_the_viewport_succeeds(self) -> None:
        page = self.page()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "x": 100, "y": 100})
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["verified"])
        self.assertEqual(reply["target"]["id"], "field")
        self.assertEqual(len(page.mouse.clicks), 1)

    def test_force_allows_a_neutral_surface_click_but_marks_it_unverified(self) -> None:
        page = self.page()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1,
                                        "x": 600, "y": 100, "force": True})
        self.assertTrue(reply["ok"], reply)
        self.assertFalse(reply["verified"])
        self.assertTrue(reply["force"])
        self.assertEqual(reply["unverified_reason"], "force")
        self.assertEqual(len(page.mouse.clicks), 1)

    def test_require_target_false_also_bypasses_the_check(self) -> None:
        page = self.page()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1,
                                        "x": 600, "y": 100,
                                        "require_target": False})
        self.assertTrue(reply["ok"], reply)
        self.assertFalse(reply["verified"])
        self.assertEqual(reply["unverified_reason"], "require_target=false")
        self.assertEqual(len(page.mouse.clicks), 1)

    def test_canvas_is_not_actionable_by_default(self) -> None:
        page = ClickPage()
        page.add("#canvas", FakeElement("canvas", element_id="canvas",
                                        left=200, top=200, width=300, height=150))
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "x": 250, "y": 250})
        self.assertFalse(reply["ok"], reply)
        self.assertEqual(reply["error"], "click target is not actionable: canvas")
        self.assertEqual(page.mouse.clicks, [])
        forced = MOD.cmd_click(session, {"cmd": "click", "id": 1,
                                         "x": 250, "y": 250, "force": True})
        self.assertTrue(forced["ok"], forced)
        self.assertFalse(forced["verified"])

    def test_selector_without_an_element_does_not_click(self) -> None:
        page = self.page()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1,
                                        "selector": "#missing"})
        self.assertFalse(reply["ok"], reply)
        self.assertIn("scroll into view failed", reply["error"])
        self.assertEqual(page.mouse.clicks, [])

    def test_human_steps_run_only_after_a_verified_target(self) -> None:
        page = self.page()
        session = make_session(page)
        blocked = MOD.cmd_click(session, {"cmd": "click", "id": 1, "x": 600,
                                          "y": 100, "steps": 8})
        self.assertFalse(blocked["ok"], blocked)
        self.assertEqual(page.mouse.clicks, [])
        allowed = MOD.cmd_click(session, {"cmd": "click", "id": 1, "x": 100,
                                          "y": 100, "steps": 8})
        self.assertTrue(allowed["ok"], allowed)
        self.assertTrue(allowed["human"])
        self.assertTrue(allowed["verified"])


class McpClickSurfaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tools = {tool["name"]: tool for tool in MCP_MOD.tools_list()["tools"]}

    def test_schema_exposes_selector_force_require_target_and_xy(self) -> None:
        props = self.tools["click_element"]["inputSchema"]["properties"]
        for name in ("selector", "ref", "x", "y", "force", "require_target"):
            self.assertIn(name, props)
        self.assertEqual(props["force"]["type"], "boolean")
        self.assertEqual(props["require_target"]["type"], "boolean")

    def _calls(self, args: dict) -> list[dict]:
        calls: list[dict] = []

        def fake_daemon(message: dict, timeout: float = 90.0) -> dict:
            calls.append(dict(message))
            return {"ok": True, "id": 1, "x": 10, "y": 20, "verified": True,
                    "target": {"tag": "button", "role": "button",
                               "id": "submit", "text": "Send"}}

        original = MCP_MOD.daemon
        MCP_MOD.daemon = fake_daemon
        try:
            result = MCP_MOD.click_element(args)
        finally:
            MCP_MOD.daemon = original
        self.assertFalse(result.get("isError"), result)
        return calls

    def test_selector_is_sent_directly_to_the_click_command(self) -> None:
        calls = self._calls({"id": 1, "selector": "#submit", "steps": 4,
                             "force": False, "require_target": True})
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0]["cmd"], "click")
        self.assertEqual(calls[0]["selector"], "#submit")
        self.assertEqual(calls[0]["steps"], 4)
        self.assertFalse(calls[0]["force"])
        self.assertTrue(calls[0]["require_target"])
        self.assertNotIn("x", calls[0])
        self.assertNotIn("y", calls[0])

    def test_coordinate_click_forwards_force(self) -> None:
        calls = self._calls({"id": 1, "x": 600, "y": 100, "force": True})
        self.assertEqual(calls[0]["x"], 600)
        self.assertEqual(calls[0]["y"], 100)
        self.assertTrue(calls[0]["force"])

    def test_daemon_error_stays_an_error_with_the_target_text(self) -> None:
        def fake_daemon(message: dict, timeout: float = 90.0) -> dict:
            return {"ok": False, "id": 1, "error": "click target is not actionable: body"}

        original = MCP_MOD.daemon
        MCP_MOD.daemon = fake_daemon
        try:
            result = MCP_MOD.click_element({"id": 1, "x": 600, "y": 100})
        finally:
            MCP_MOD.daemon = original
        self.assertTrue(result.get("isError"), result)
        self.assertIn("not actionable", result["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
