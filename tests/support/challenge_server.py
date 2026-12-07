"""Deterministic local challenge server for tests.

No Cloudflare, no external network: a loopback ``ThreadingHTTPServer`` answers
the first document with ``403`` and ``cf-mitigated: challenge``, then, after a
short wall-clock delay, with ``200`` and a login form.  The delay is relative
to ``start()``/``reset()``, so the sequence is reproducible.

Modes:
* ``managed``    -- 403 challenge, then 200 login after ``delay_s``.
* ``stuck``      -- always 403 managed challenge.
* ``interactive`` -- always 403 with a visible hCaptcha-style widget, no
  ``cf-mitigated`` header (a human must act; the daemon must not wait).
* ``login``      -- always 200 login form.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CHALLENGE_MARKERS = "Sicherheitsüberprüfung"
CHALLENGE_FILLER = "Bitte warten Sie, während Ihre Anfrage geprüft wird. " * 80


def challenge_page(delay_s: float) -> str:
    return f"""<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<title>Nur einen Moment…</title></head>
<body>
<h1>Nur einen Moment…</h1>
<p>{CHALLENGE_MARKERS}</p>
<p>{CHALLENGE_FILLER}</p>
<script>setTimeout(function(){{location.reload();}}, {int(delay_s * 1000)});</script>
</body></html>"""


def interactive_page() -> str:
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Verify you are human</title></head>
<body>
<h1>Verify you are human</h1>
<div class="h-captcha" data-sitekey="test-site-key"></div>
<iframe src="https://hcaptcha.com/1/api.js" width="300" height="80"></iframe>
</body></html>"""


def login_page() -> str:
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Sign in</title></head>
<body>
<h1>Sign in</h1>
<form method="post" action="/login">
<input type="text" name="username" autocomplete="username">
<input type="password" name="password" autocomplete="current-password">
<button type="submit">Sign in</button>
</form>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "ChallengeTestServer/1.0"

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        owner: ChallengeServer = self.server.owner  # type: ignore[attr-defined]
        with owner.lock:
            owner.requests += 1
            elapsed = time.monotonic() - owner.started_at
            mode = owner.mode
            delay_s = owner.delay_s
        status, body, headers = owner.response_for(elapsed, mode, delay_s)
        payload = body.encode("utf-8")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class ChallengeServer:
    def __init__(
        self,
        *,
        mode: str = "managed",
        delay_s: float = 0.5,
        host: str = "127.0.0.1",
    ) -> None:
        if mode not in ("managed", "stuck", "interactive", "login"):
            raise ValueError("mode must be managed, stuck, interactive or login")
        self.mode = mode
        self.delay_s = max(0.0, float(delay_s))
        self.host = host
        self.lock = threading.Lock()
        self.requests = 0
        self.started_at = time.monotonic()
        self._server = ThreadingHTTPServer((host, 0), _Handler)
        self._server.owner = self  # type: ignore[attr-defined]
        self.port = int(self._server.server_address[1])
        self._thread: threading.Thread | None = None

    # -- lifecycle -------------------------------------------------------
    def start(self) -> "ChallengeServer":
        if self._thread is None:
            self.reset()
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name="challenge-test-server",
                daemon=True,
            )
            self._thread.start()
        return self

    def reset(self, delay_s: float | None = None) -> None:
        with self.lock:
            self.requests = 0
            self.started_at = time.monotonic()
            if delay_s is not None:
                self.delay_s = max(0.0, float(delay_s))

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "ChallengeServer":
        return self.start()

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.stop()

    # -- responses -------------------------------------------------------
    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/login"

    def response_for(
        self, elapsed: float, mode: str, delay_s: float
    ) -> tuple[int, str, dict[str, str]]:
        common = {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "Connection": "close",
        }
        if mode == "login":
            return 200, login_page(), {**common, "Set-Cookie": "cf_clearance=test"}
        if mode == "interactive":
            return 403, interactive_page(), common
        if mode == "stuck":
            return 403, challenge_page(delay_s), {
                **common,
                "cf-mitigated": "challenge",
            }
        if elapsed < delay_s:
            return 403, challenge_page(delay_s), {
                **common,
                "cf-mitigated": "challenge",
            }
        return 200, login_page(), {**common, "Set-Cookie": "cf_clearance=test"}
