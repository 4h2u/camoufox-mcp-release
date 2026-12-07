"""Ref freshness and result contract for click/type/act.

No browser: a fake page answers the two JavaScript probes (ref lookup, centre
box) and records every trusted mouse/keyboard action.
"""

import importlib.util
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_session_freshness", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_session()


def ref_of(selector: object) -> str:
    text = str(selector)
    if text.startswith('[data-camoufox-ref="') and text.endswith('"]'):
        return text[len('[data-camoufox-ref="'):-2]
    return ""


class FakeMouse:
    def __init__(self) -> None:
        self.clicks: list[tuple[float, float]] = []
        self.error: Exception | None = None

    def click(self, x: float, y: float) -> None:
        self.clicks.append((x, y))
        if self.error is not None:
            raise self.error

    def move(self, x: float, y: float, steps: int = 1) -> None:
        self.clicks.append((x, y))

    def down(self) -> None:
        pass

    def up(self) -> None:
        pass


class FakeKeyboard:
    def __init__(self) -> None:
        self.typed: list[str] = []
        self.presses: list[str] = []

    def type(self, text: str, delay: float | None = None) -> None:
        self.typed.append(text)

    def press(self, key: str) -> None:
        self.presses.append(key)


class FakePage:
    def __init__(self, url: str = "https://example.test/") -> None:
        self.url = url
        self.refs: set[str] = {"e1"}
        self.mouse = FakeMouse()
        self.keyboard = FakeKeyboard()
        self.evaluate_error: Exception | None = None

    def title(self) -> str:
        return "Fake"

    def on(self, _event: str, _handler: object) -> None:
        pass

    def evaluate(self, script: str, arg: object = None) -> object:
        if self.evaluate_error is not None:
            raise self.evaluate_error
        if script == "document.readyState":
            return "complete"
        if script == MOD.REF_LOOKUP_JS:
            return ref_of(arg) in self.refs
        if script == MOD.CENTER_JS:
            if ref_of(arg) in self.refs:
                return {"x": 10.0, "y": 20.0, "w": 5.0, "h": 5.0, "text": "Save"}
            return None
        if script == MOD.CLICK_TARGET_JS:
            return {
                "inside": True, "vw": 1280, "vh": 852, "found": True,
                "tag": "button", "role": "button", "id": "save", "text": "Save",
                "actionable": True, "reason": "",
            }
        if isinstance(script, str) and "scrollIntoView" in script and "getBoundingClientRect" in script:
            return {"x": 10.0, "y": 20.0}
        if isinstance(script, str) and "el.focus()" in script:
            return ref_of(arg) in self.refs
        return None

    def wait_for_timeout(self, _ms: float) -> None:
        pass


class FakeContext:
    def __init__(self, page: FakePage) -> None:
        self.pages = [page]

    def on(self, *_args: object) -> None:
        pass


def make_session(page: FakePage) -> Any:
    session = MOD.Session()
    session.context = FakeContext(page)
    session.contexts["default"] = MOD.ContextState("default", "default", session.context)
    return session


class ActionTestCase(unittest.TestCase):
    """Actions use a bounded real-time watch by default; disable it here."""

    def setUp(self) -> None:
        self._watch = MOD.ACTION_WATCH_DEFAULT_MS
        MOD.ACTION_WATCH_DEFAULT_MS = 0.0

    def tearDown(self) -> None:
        MOD.ACTION_WATCH_DEFAULT_MS = self._watch


class UrlFreshnessTests(ActionTestCase):
    def test_url_mismatch_blocks_the_click(self) -> None:
        page = FakePage("https://current.test/home")
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": "https://wanted.test/login",
        })
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "url_mismatch")
        self.assertIn("wanted.test", reply["detail"])
        self.assertEqual(page.mouse.clicks, [])

    def test_explicit_substring_mode_is_honoured(self) -> None:
        page = FakePage("https://current.test/home?tab=login")
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": {"value": "/home?tab=login", "mode": "substring"},
        })
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply.get("verified"))
        self.assertEqual(len(page.mouse.clicks), 1)

    def test_default_is_exact_and_rejects_a_spoofed_host_in_the_query(self) -> None:
        page = FakePage("https://evil.test/?q=https://bank.test/pay")
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": "https://bank.test/pay",
        })
        self.assertEqual(reply["error"], "url_mismatch")
        self.assertEqual(page.mouse.clicks, [])

    def test_exact_mode_ignores_query_but_rejects_a_different_path(self) -> None:
        page = FakePage("https://current.test/home?x=1")
        session = make_session(page)
        same = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": "https://current.test/home",
        })
        self.assertTrue(same["ok"], same)
        page.mouse.clicks.clear()
        different = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": "https://current.test/other",
        })
        self.assertEqual(different["error"], "url_mismatch")
        self.assertEqual(page.mouse.clicks, [])

    def test_relative_expect_url_is_bound_to_the_actual_origin(self) -> None:
        page = FakePage("https://current.test/home?tab=login")
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": "/home",
        })
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["verified"])

    def test_an_explicit_query_in_expect_url_must_match(self) -> None:
        page = FakePage("https://current.test/home?step=2")
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": "https://current.test/home?step=1",
        })
        self.assertEqual(reply["error"], "url_mismatch")
        self.assertEqual(page.mouse.clicks, [])

    def test_exact_mode_rejects_a_longer_url(self) -> None:
        page = FakePage("https://current.test/home/extra")
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": {"value": "https://current.test/home", "mode": "exact"},
        })
        self.assertEqual(reply["error"], "url_mismatch")
        self.assertEqual(reply["expected"]["mode"], "exact")
        self.assertEqual(page.mouse.clicks, [])

    def test_exact_mode_success(self) -> None:
        page = FakePage("https://current.test/home")
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_url": {"value": "https://current.test/home", "exact": True},
        })
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["verified"])

    def test_invalid_expect_url(self) -> None:
        page = FakePage()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "ref": "e1",
                                        "expect_url": 12})
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "invalid_expectation")
        self.assertEqual(page.mouse.clicks, [])


class ActObservationTests(ActionTestCase):
    def test_act_key_observes_and_carries_the_commitment_contract(self) -> None:
        page = FakePage()
        session = make_session(page)
        reply = MOD.cmd_act(
            session,
            {
                "cmd": "act",
                "id": 1,
                "action": "key",
                "key": "Enter",
                "for": "none",
                "timeout": 1000,
            },
        )
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(page.keyboard.presses, ["Enter"])
        for field in ("phase", "committed", "quiet_ms", "generation", "deadline_exceeded"):
            self.assertIn(field, reply, reply)


class RefFreshnessTests(ActionTestCase):
    def test_ref_removed_after_navigation_is_stale(self) -> None:
        page = FakePage()
        page.refs.clear()  # a full navigation drops data-camoufox-ref
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1", "expect_ref": "e1",
        })
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "stale_ref")
        self.assertIn("new snapshot", reply["detail"])
        self.assertEqual(page.mouse.clicks, [])

    def test_epoch_change_is_stale_before_the_dom_probe(self) -> None:
        page = FakePage()
        session = make_session(page)
        session.ref_epoch = 9
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_ref": {"ref": "e1", "epoch": 7},
        })
        self.assertEqual(reply["error"], "stale_ref")
        self.assertEqual(reply["expected"]["epoch"], 7)
        self.assertEqual(reply["actual"]["epoch"], 9)
        self.assertEqual(page.mouse.clicks, [])

    def test_expect_epoch_alone_is_checked(self) -> None:
        page = FakePage()
        session = make_session(page)
        session.ref_epoch = 3
        ok = MOD.cmd_click(session, {"cmd": "click", "id": 1, "ref": "e1",
                                     "expect_epoch": 3})
        self.assertTrue(ok["ok"], ok)
        stale = MOD.cmd_click(session, {"cmd": "click", "id": 1, "ref": "e1",
                                        "expect_epoch": 2})
        self.assertEqual(stale["error"], "stale_ref")

    def test_valid_ref_and_epoch(self) -> None:
        page = FakePage()
        session = make_session(page)
        session.ref_epoch = 4
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e1",
            "expect_ref": {"ref": "e1", "epoch": 4},
        })
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["verified"])
        self.assertEqual(len(page.mouse.clicks), 1)

    def test_expect_ref_must_match_the_action_ref(self) -> None:
        page = FakePage()
        page.refs.update({"e1", "e2"})
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "ref": "e2",
            "expect_ref": "e1",
        })
        self.assertEqual(reply["error"], "invalid_expectation")
        self.assertIn("does not match", reply["detail"])
        self.assertEqual(page.mouse.clicks, [])

    def test_expect_ref_cannot_bind_a_coordinate_click(self) -> None:
        page = FakePage()
        session = make_session(page)
        reply = MOD.cmd_click(session, {
            "cmd": "click", "id": 1, "x": 1, "y": 2,
            "expect_ref": "e1",
        })
        self.assertEqual(reply["error"], "invalid_expectation")
        self.assertEqual(page.mouse.clicks, [])

    def test_type_stale_ref_types_nothing(self) -> None:
        page = FakePage()
        page.refs.clear()
        session = make_session(page)
        reply = MOD.cmd_type(session, {
            "cmd": "type", "id": 1, "ref": "e1", "text": "hello",
            "expect_ref": "e1",
        })
        self.assertEqual(reply["error"], "stale_ref")
        self.assertEqual(page.keyboard.typed, [])

    def test_act_url_mismatch_performs_no_click(self) -> None:
        page = FakePage("https://current.test/a")
        session = make_session(page)
        reply = MOD.cmd_act(session, {
            "cmd": "act", "id": 1, "action": "click", "selector": "#go",
            "for": "none", "expect_url": "https://other.test/b",
        })
        self.assertEqual(reply["error"], "url_mismatch")
        self.assertEqual(page.mouse.clicks, [])

    def test_act_url_expectation_marks_verified(self) -> None:
        page = FakePage("https://current.test/a")
        session = make_session(page)
        reply = MOD.cmd_act(session, {
            "cmd": "act", "id": 1, "action": "click", "selector": "#go",
            "for": "none", "expect_url": "/a",
        })
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["verified"])
        self.assertEqual(len(page.mouse.clicks), 1)

    def test_act_cannot_bind_expect_ref_to_a_selector(self) -> None:
        page = FakePage("https://current.test/a")
        session = make_session(page)
        reply = MOD.cmd_act(session, {
            "cmd": "act", "id": 1, "action": "click", "selector": "#go",
            "for": "none", "expect_ref": "e1",
        })
        self.assertEqual(reply["error"], "invalid_expectation")
        self.assertEqual(page.mouse.clicks, [])

    def test_act_does_not_retry_after_a_performed_click_was_aborted(self) -> None:
        page = FakePage("https://current.test/a")
        page.mouse.error = RuntimeError("NS_BINDING_ABORTED")
        session = make_session(page)
        reply = MOD.cmd_act(session, {
            "cmd": "act", "id": 1, "action": "click", "selector": "#go",
            "for": "none",
        })
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "nav_aborted")
        self.assertTrue(reply.get("action_performed"))
        self.assertEqual(len(page.mouse.clicks), 1)

    def test_act_may_retry_when_the_click_never_ran(self) -> None:
        page = FakePage("https://current.test/a")
        page.evaluate_error = RuntimeError("NS_BINDING_ABORTED")
        session = make_session(page)
        reply = MOD.cmd_act(session, {
            "cmd": "act", "id": 1, "action": "click", "selector": "#go",
            "for": "none",
        })
        self.assertEqual(reply["error"], "nav_aborted")
        self.assertNotIn("action_performed", reply)
        self.assertEqual(page.mouse.clicks, [])


class ResultContractTests(unittest.TestCase):
    def test_click_without_expectation_is_still_verified_by_its_target(self) -> None:
        page = FakePage()
        session = make_session(page)
        reply = MOD.cmd_click(session, {"cmd": "click", "id": 1, "ref": "e1"})
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["verified"])
        self.assertEqual(reply["target"]["tag"], "button")

    def test_partial_timeout_marks_action_performed(self) -> None:
        reply = MOD._timeout_result(1, 0.0, 500.0, "selector", partial=True)
        self.assertFalse(reply["ok"])
        self.assertTrue(reply["partial"])
        self.assertTrue(reply["action_performed"])

    def test_plain_timeout_is_not_partial(self) -> None:
        reply = MOD._timeout_result(1, 0.0, 500.0, "selector")
        self.assertFalse(reply["ok"])
        self.assertNotIn("partial", reply)


if __name__ == "__main__":
    unittest.main()
