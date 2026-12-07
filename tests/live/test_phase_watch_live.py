"""Opt-in live proof: a delayed hCaptcha popup updates the page phase.

The page is a local data document (no site, no account, no external request:
the challenge iframe is routed to ``abort`` so only the DOM element exists).
It starts as a login form and inserts a visible hCaptcha iframe two seconds
later, exactly the shape of the Discord report that started this change.

The test proves the architecture invariant end to end in a real Camoufox:

* the first observation is ``login_wall`` and **not** committed;
* the delayed iframe turns the same page generation into
  ``interactive_challenge``, still provisional;
* after the quiet window the same hypothesis is committed and the transition
  log reads ``login_wall -> interactive_challenge``;
* no burn/close side effect happens and no click is performed.

It is deliberately not collected by ``tests/run_all.sh`` (that suite stays
browser-free and deterministic). Run it explicitly with an interpreter that
has the ``camoufox`` package::

    CAMOUFOX_PHASE_LIVE=1 \\
    CAMOUFOX_PYTHON="$HOME/.local/share/uv/tools/camoufox/bin/python" \\
    python3 -m unittest discover -s tests/live -p 'test_phase_watch_live.py' -v

Without ``CAMOUFOX_PHASE_LIVE=1`` the class skips.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import threading
import time
import types
import unittest
from collections import deque
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
SESSION = REPO / "opt" / "connect" / "camoufox-session.py"

HTML = """<!doctype html><html><head><title>Sign in</title></head><body>
<form><input name="username"><input type="password" name="password">
<button>Sign in</button></form>
<script>
setTimeout(() => {
  const box = document.createElement('div');
  box.id = 'hcaptcha-box';
  box.style.cssText = 'position:fixed;left:20px;top:20px;width:320px;height:90px;' +
    'background:#fff;z-index:9999';
  const frame = document.createElement('iframe');
  frame.src = 'https://newassets.hcaptcha.com/captcha/v1/demo/hcaptcha.html' +
    '?frame=challenge';
  frame.width = '300'; frame.height = '80';
  box.appendChild(frame);
  const msg = document.createElement('div');
  msg.textContent = 'Halt! Bist du ein Mensch?';
  box.appendChild(msg);
  document.body.appendChild(box);
}, 2000);
</script></body></html>"""


def load_session_module() -> Any:
    """Load the daemon module without redirecting the browser cache.

    ``camoufox-session.py`` sets ``XDG_CACHE_HOME`` to its own session
    directory at import time (so a daemon never touches ~/.cache/camoufox).
    For this read-only live test the package cache is the right place: save and
    restore the variable so the repository is not filled with a 1.3 GB browser.
    Import ``camoufox`` before calling this.
    """
    previous = os.environ.get("XDG_CACHE_HOME")
    spec = importlib.util.spec_from_file_location(
        "camoufox_session_phase_live", SESSION
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SESSION}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["camoufox_session_phase_live"] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            os.environ.pop("XDG_CACHE_HOME", None)
        else:
            os.environ["XDG_CACHE_HOME"] = previous
    return module


@unittest.skipUnless(
    os.environ.get("CAMOUFOX_PHASE_LIVE") == "1",
    "set CAMOUFOX_PHASE_LIVE=1 with a camoufox interpreter to run",
)
class PhaseWatchLiveTests(unittest.TestCase):
    def test_delayed_hcaptcha_iframe_becomes_a_committed_interactive_phase(self) -> None:
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:  # pragma: no cover - opt-in only
            self.fail(f"camoufox is not importable in this interpreter: {exc}")

        mod = load_session_module()
        # A local demo does not need the fingerprint identity; stock canvas
        # behaviour keeps the run free of the LeakWarning.
        with Camoufox(headless=True, canvas_noise=False) as browser:
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.route("**/hcaptcha**", lambda route: route.abort())
            page.set_content(HTML, wait_until="domcontentloaded")
            session = types.SimpleNamespace(
                page_observers={},
                page_generations={},
                page_phases={},
                phase_transitions=deque(maxlen=50),
                challenge=None,
                soft_403=deque(maxlen=5),
                stop=threading.Event(),
            )
            observer = mod._PagePhaseObserver(session, page, generation=1)
            session.page_observers[mod._page_key(page)] = observer

            started = time.monotonic()
            first = observer.refresh(reason="live")
            self.assertEqual(first["phase"], "login_wall", first)
            self.assertFalse(first["committed"], first)

            appeared = None
            while time.monotonic() - started < 6.0:
                time.sleep(0.1)
                snapshot = observer.refresh(reason="live")
                if snapshot["phase"] == "interactive_challenge":
                    appeared = time.monotonic() - started
                    self.assertFalse(snapshot["committed"], snapshot)
                    break
            self.assertIsNotNone(appeared, "the delayed iframe never appeared")
            self.assertGreaterEqual(appeared, 1.9)
            self.assertLessEqual(appeared, 4.5)

            while time.monotonic() - started < 10.0:
                time.sleep(0.1)
                snapshot = observer.refresh(reason="live")
                if snapshot["committed"]:
                    break
            self.assertEqual(snapshot["phase"], "interactive_challenge", snapshot)
            self.assertTrue(snapshot["committed"], snapshot)
            self.assertGreaterEqual(snapshot["quiet_ms"], 700, snapshot)
            self.assertEqual(snapshot["generation"], 1, snapshot)
            self.assertEqual(
                [row["phase"] for row in snapshot["transitions"]],
                ["login_wall", "interactive_challenge"],
                snapshot,
            )
            self.assertFalse(session.soft_403)
            self.assertFalse(page.is_closed())


if __name__ == "__main__":
    unittest.main()
