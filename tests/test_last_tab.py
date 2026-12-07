"""Closing the last tab must not tear down the context/browser.

No real browser: a fake Playwright context emulates the Camoufox behaviour
where closing the last page ends the context (the daemon then dies). The
replacement page is created before the target page is closed.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import time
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


# --- live browser -----------------------------------------------------------
#
# The fake context above proves the decision logic.  The live class proves the
# actual Camoufox behaviour: closing the last page of a persistent context
# must not end the browser.  It is opt-in because it starts a daemon and a
# browser; CI sets CAMOUFOX_LAST_TAB_LIVE=1 and fails when the class skips.

LIVE_PY = Path(
    os.environ.get("CAMOUFOX_LIVE_PYTHON")
    or sys.executable
)
BROWSER = Path(
    os.environ.get("CAMOUFOX_BIN")
    or Path(__file__).resolve().parents[1] / "browser" / "camoufox"
)
LIVE_MARIONETTE = int(os.environ.get("CAMOUFOX_LAST_TAB_MARIONETTE_PORT", "2834"))
LIVE_BIDI = int(os.environ.get("CAMOUFOX_LAST_TAB_BIDI_PORT", "9228"))


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


class LiveDaemon:
    def __init__(self, sock: Path, proc: subprocess.Popen, log: Path) -> None:
        self.sock = sock
        self.proc = proc
        self.log = log

    def request(self, payload: dict, timeout: float = 90.0) -> dict:
        raw = (json.dumps(payload) + "\n").encode()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(str(self.sock))
            client.sendall(raw)
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = client.recv(65536)
                if not chunk:
                    break
                buf += chunk
        return json.loads(buf.decode("utf-8", "replace")) if buf.strip() else {}


class LiveLastTabTests(unittest.TestCase):
    daemon: LiveDaemon
    tmp: Path

    @classmethod
    def setUpClass(cls) -> None:
        if os.environ.get("CAMOUFOX_LAST_TAB_LIVE", "0") != "1":
            raise unittest.SkipTest("CAMOUFOX_LAST_TAB_LIVE=1 not set")
        if not LIVE_PY.is_file():
            raise unittest.SkipTest(f"camoufox python missing: {LIVE_PY}")
        if not BROWSER.is_file():
            raise unittest.SkipTest(f"camoufox binary missing: {BROWSER}")
        if not (_port_free(LIVE_MARIONETTE) and _port_free(LIVE_BIDI)):
            raise unittest.SkipTest(
                f"ports {LIVE_MARIONETTE}/{LIVE_BIDI} busy; live test needs its own"
            )

        cls.tmp = Path(tempfile.mkdtemp(prefix="camoufox-last-tab-", dir="/tmp"))
        log_path = cls.tmp / "session.log"
        env = {
            "PATH": str(Path.home() / ".local/bin") + ":/usr/local/bin:/usr/bin:/bin",
            "HOME": str(cls.tmp),
            "XDG_CACHE_HOME": str(cls.tmp / "cache"),
            "XDG_CONFIG_HOME": str(cls.tmp / "config"),
            "CAMOUFOX_SESSION_DIR": str(cls.tmp),
            "CAMOUFOX_SESSION_FOREGROUND": "1",
            "CAMOUFOX_HEADLESS": "1",
            "CAMOUFOX_HOST_PACE": "0",
            "CAMOUFOX_MARIONETTE_PORT": str(LIVE_MARIONETTE),
            "CAMOUFOX_BIDI_PORT": str(LIVE_BIDI),
            "CAMOUFOX_CAPABILITIES": "",
        }
        # The daemon resolves CAMOUFOX_BIN at import time; pass the binary the
        # live test checked instead of its per-user default path.
        if os.environ.get("CAMOUFOX_BIN"):
            env["CAMOUFOX_BIN"] = os.environ["CAMOUFOX_BIN"]
        cls._log_handle = log_path.open("wb")
        cls._proc = subprocess.Popen(
            [str(LIVE_PY), str(SESSION)],
            cwd=str(cls.tmp),
            env=env,
            stdout=cls._log_handle,
            stderr=subprocess.STDOUT,
        )
        cls.daemon = LiveDaemon(cls.tmp / "session.sock", cls._proc, log_path)

        deadline = time.time() + 120
        ready = False
        while time.time() < deadline:
            if cls._proc.poll() is not None:
                break
            if cls.daemon.sock.exists():
                try:
                    # `probe` also answers while the browser is still starting;
                    # a dispatched command is the real readiness gate.
                    probe = cls.daemon.request({"cmd": "list"}, timeout=10)
                except (OSError, ValueError):
                    probe = {}
                if probe and probe.get("error") != "not_ready":
                    ready = True
                    break
            time.sleep(0.5)
        if not ready:
            tail = log_path.read_text(errors="replace")[-2000:]
            cls._stop()
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise unittest.SkipTest(f"browser not startable here; log tail:\n{tail}")

    @classmethod
    def _stop(cls) -> None:
        proc = cls._proc
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(10)
        with contextlib.suppress(Exception):
            cls._log_handle.close()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def list_pages(self) -> list[dict]:
        reply = self.daemon.request({"cmd": "list"}, timeout=60)
        self.assertTrue(reply.get("ok"), reply)
        return reply["pages"]

    def test_closing_the_last_tab_keeps_the_context_and_the_browser(self) -> None:
        pages = self.list_pages()
        if not pages:
            # Defensive: a persistent context normally starts with one page.
            opened = self.daemon.request(
                {"cmd": "open", "url": "about:blank"}, timeout=60
            )
            self.assertTrue(opened.get("ok"), opened)
            pages = self.list_pages()
        self.assertTrue(pages, "daemon has no page to close")
        while len(pages) > 1:
            closed = self.daemon.request(
                {"cmd": "close", "id": pages[0]["id"]}, timeout=60
            )
            self.assertTrue(closed.get("ok"), closed)
            pages = self.list_pages()
            self.assertTrue(pages)

        last = pages[0]
        reply = self.daemon.request({"cmd": "close", "id": last["id"]}, timeout=60)
        self.assertTrue(reply.get("ok"), reply)
        self.assertEqual(reply.get("id"), last["id"])

        after = self.daemon.request({"cmd": "list"}, timeout=60)
        self.assertTrue(after.get("ok"), after)
        self.assertEqual(len(after["pages"]), 1, after)
        replacement = after["pages"][0]
        self.assertEqual(replacement["url"], "about:blank")
        self.assertNotEqual(replacement["id"], last["id"])
        self.assertEqual(after.get("active"), replacement["id"])

        # The closed id is gone and the replacement is a real, live page.
        gone = self.daemon.request({"cmd": "eval", "id": last["id"], "expr": "1 + 1"})
        self.assertFalse(gone.get("ok"), gone)
        self.assertIn("unknown page id", str(gone.get("error")))
        alive = self.daemon.request(
            {"cmd": "eval", "id": replacement["id"], "expr": "1 + 1"}, timeout=60
        )
        self.assertTrue(alive.get("ok"), alive)
        self.assertEqual(alive.get("result"), 2)


if __name__ == "__main__":
    unittest.main()
