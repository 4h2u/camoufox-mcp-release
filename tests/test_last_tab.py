"""Closing the last tab must not tear down the context/browser.

No real browser: a fake Playwright context emulates the Camoufox behaviour
where closing the last page ends the context (the daemon then dies). The
replacement page is created before the target page is closed.
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

SESSION = Path(__file__).resolve().parents[1] / "opt" / "connect" / "camoufox-session.py"


def load_session() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_session_last_tab", SESSION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD: Any = load_session()


class FakePage:
    def __init__(self, context: "FakeContext", url: str = "about:blank") -> None:
        self.context = context
        self.url = url
        self.closed = 0
        self.fail_close = False

    def on(self, _event: str, _handler: object) -> None:
        pass

    def title(self) -> str:
        return ""

    def close(self) -> None:
        if self.fail_close:
            raise RuntimeError("page close failed")
        if self.closed:
            return
        self.closed += 1
        if self in self.context.pages:
            self.context.pages.remove(self)
        if not self.context.pages:
            # What Camoufox does with a persistent context: the last page
            # takes the whole context/browser down.
            self.context.closed += 1


class FakeContext:
    def __init__(self) -> None:
        self.pages: list[FakePage] = []
        self.closed = 0
        self.created_pages = 0
        self.fail_new_page = False

    def on(self, _event: str, _handler: object) -> None:
        pass

    def new_page(self) -> FakePage:
        if self.fail_new_page:
            raise RuntimeError("cannot create page")
        self.created_pages += 1
        page = FakePage(self, "about:blank")
        self.pages.append(page)
        return page


class LastTabTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._root = MOD.ROOT
        self._index = MOD.CONTEXT_INDEX
        MOD.ROOT = Path(self._tmp.name) / "session"
        MOD.CONTEXT_INDEX = MOD.ROOT / "contexts" / "index.json"
        self.addCleanup(setattr, MOD, "ROOT", self._root)
        self.addCleanup(setattr, MOD, "CONTEXT_INDEX", self._index)

    def make_session(self, *extra_pages: str) -> tuple[Any, FakeContext]:
        session = MOD.Session()
        context = FakeContext()
        for url in extra_pages or ("about:blank",):
            context.pages.append(FakePage(context, url))
        session.context = context
        session.contexts["default"] = MOD.ContextState("default", "default", context)
        return session, context

    def test_closing_the_only_page_keeps_one_blank_page(self) -> None:
        session, context = self.make_session("https://example.test/only")
        session.pages[1] = context.pages[0]
        session.next_page_id = 2
        session.active_id = 1

        reply = MOD.cmd_close(session, {"cmd": "close", "id": 1})

        self.assertEqual(reply, {"ok": True, "id": 1})
        self.assertEqual(context.closed, 0, "context/browser was torn down")
        self.assertEqual(len(context.pages), 1)
        self.assertEqual(context.pages[0].url, "about:blank")
        self.assertEqual(context.created_pages, 1)
        self.assertNotIn(1, session.pages)
        self.assertEqual(len(session.pages), 1)
        new_id = next(iter(session.pages))
        self.assertNotEqual(new_id, 1)
        self.assertIs(session.pages[new_id], context.pages[0])
        self.assertEqual(
            MOD.cmd_list(session)["pages"],
            [{"id": new_id, "url": "about:blank", "title": ""}],
        )

    def test_two_pages_close_only_the_target(self) -> None:
        session, context = self.make_session()
        second = FakePage(context, "https://example.test/second")
        context.pages.append(second)
        MOD._sync_pages(session)
        ids = {id(page): pid for pid, page in session.pages.items()}
        first_id = ids[id(context.pages[0])]
        second_id = ids[id(second)]

        reply = MOD.cmd_close(session, {"cmd": "close", "id": first_id})

        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["id"], first_id)
        self.assertEqual(context.closed, 0)
        self.assertEqual(context.created_pages, 0, "unexpected replacement page")
        self.assertEqual(context.pages, [second])
        self.assertNotIn(first_id, session.pages)
        self.assertIn(second_id, session.pages)
        self.assertEqual(len(session.pages), 1)

    def test_close_failure_keeps_target_and_removes_replacement(self) -> None:
        session, context = self.make_session("https://example.test/only")
        session.pages[1] = context.pages[0]
        session.active_id = 1
        context.pages[0].fail_close = True

        reply = MOD.cmd_close(session, {"cmd": "close", "id": 1})

        self.assertFalse(reply["ok"], reply)
        self.assertIn("close failed", reply["error"])
        self.assertEqual(context.closed, 0)
        self.assertEqual(len(context.pages), 1)
        self.assertIs(context.pages[0], session.pages[1])
        self.assertEqual(context.pages[0].closed, 0)

    def test_failed_replacement_never_closes_the_last_page(self) -> None:
        session, context = self.make_session("https://example.test/only")
        session.pages[1] = context.pages[0]
        session.active_id = 1
        context.fail_new_page = True

        reply = MOD.cmd_close(session, {"cmd": "close", "id": 1})

        self.assertFalse(reply["ok"], reply)
        self.assertIn("keeping a page open failed", reply["error"])
        self.assertEqual(context.closed, 0)
        self.assertEqual(len(context.pages), 1)
        self.assertEqual(context.pages[0].url, "https://example.test/only")
        self.assertEqual(context.pages[0].closed, 0)

    def test_closing_last_tab_in_agent_context_keeps_that_context(self) -> None:
        session, default_context = self.make_session("https://example.test/default")
        MOD._sync_pages(session)
        agent_context = FakeContext()
        agent_context.pages.append(FakePage(agent_context, "https://agent.test/"))
        state = MOD.ContextState("agent-1", "agent-1", agent_context)
        session.contexts["agent-1"] = state
        # The agent context is not active; handle_request activates it and
        # restores the default context afterwards.
        session.context = default_context
        session.current_context_id = "default"

        reply = MOD.handle_request(
            session,
            json.dumps(
                {"cmd": "close", "id": 1, "session_id": "agent-1"}
            ).encode(),
        )

        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(agent_context.closed, 0)
        self.assertEqual(len(agent_context.pages), 1)
        self.assertEqual(agent_context.pages[0].url, "about:blank")
        self.assertEqual(len(agent_context.pages), 1)
        self.assertEqual(session.current_context_id, "default")
        self.assertEqual(len(default_context.pages), 1)
        self.assertIn("agent-1", session.contexts)


if __name__ == "__main__":
    unittest.main()
