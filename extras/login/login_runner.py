#!/usr/bin/env python3
"""Optional, generic one-shot login helper for your own/authorized accounts.

The helper drives the Camoufox session daemon over its UNIX socket. It opens
one tab, fills a username and a password field, clicks submit exactly once and
then waits for a success marker.

Security properties:
  * credentials come from the Linux keyring (``secret-tool``) or from a JSON
    file with mode 0600, never from argv, never from the environment;
  * the password is never logged, printed, or included in an error message;
  * no token is read, no cookie/storage value is exported, no screenshot is
    taken;
  * there is exactly one attempt. A missing success marker, a 401 page, 2FA or
    a CAPTCHA ends the run with a generic failure. Nothing is retried.

This module is stdlib-only. It is an optional extra, not part of the core
daemon/MCP surface.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

# Bounds keep a typo from turning into a very long page operation or a huge
# keyring lookup. The values are deliberately generous for real CSS selectors.
MAX_SELECTOR_LENGTH = 512
MAX_TEXT_LENGTH = 512
MAX_URL_LENGTH = 2048
MAX_SERVICE_LENGTH = 200
MAX_SECRET_FILE_BYTES = 16 * 1024
MAX_REPLY_BYTES = 8 * 1024 * 1024

DEFAULT_TIMEOUT = 30.0
MAX_TIMEOUT = 600.0
POLL_INTERVAL = 0.25
EVAL_TIMEOUT = 60.0
OPEN_TIMEOUT = 90.0
CLOSE_TIMEOUT = 10.0

SECRET_FILE_MODE = 0o600

# Flags that would put a credential into the process list. Only exact flag
# names are refused, so ``--user-selector``/``--secret-file`` still work.
CREDENTIAL_FLAGS = frozenset(
    {
        "-u",
        "--user",
        "--username",
        "--password",
        "--passwd",
        "--pass",
        "--token",
        "--cookie",
        "--otp",
        "--totp",
        "--api-key",
        "--apikey",
        "--secret",
    }
)


class LoginError(RuntimeError):
    """Base class for login failures. Messages never contain credentials."""


class ConfigError(LoginError):
    """Invalid command line or configuration."""


class CredentialError(LoginError):
    """Credential source missing, unreadable, or malformed."""


@dataclass(frozen=True)
class Credentials:
    """A username/password pair. Both fields are excluded from repr()."""

    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class LoginConfig:
    sock: str
    url: str
    user_selector: str
    password_selector: str
    submit_selector: str
    success_selector: str = ""
    success_url_substr: str = ""
    timeout: float = DEFAULT_TIMEOUT


def _contains_control(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def validate_text(value: object, name: str, max_length: int = MAX_TEXT_LENGTH) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a string")
    if not value.strip():
        raise ConfigError(f"{name} must not be empty")
    if len(value) > max_length:
        raise ConfigError(f"{name} is too long")
    if _contains_control(value):
        raise ConfigError(f"{name} contains control characters")
    return value


def validate_selector(value: object, name: str = "selector") -> str:
    return validate_text(value, name, MAX_SELECTOR_LENGTH)


def validate_url(value: object) -> str:
    url = validate_text(value, "url", MAX_URL_LENGTH)
    if any(ch.isspace() for ch in url):
        raise ConfigError("url must not contain whitespace")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise ConfigError("url is not valid") from None
    if parts.scheme not in ("http", "https"):
        raise ConfigError("url must use http or https")
    if not parts.hostname:
        raise ConfigError("url must include a host")
    if parts.username or parts.password:
        raise ConfigError("url must not contain credentials")
    return url


def validate_timeout(value: object) -> float:
    try:
        timeout = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ConfigError("timeout must be a number") from None
    if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_TIMEOUT:
        raise ConfigError(f"timeout must be between 0 and {MAX_TIMEOUT:g} seconds")
    return timeout


def reject_argv_credentials(argv: list[str]) -> None:
    """Refuse credential-carrying flags before argparse ever sees them."""
    for arg in argv:
        if not isinstance(arg, str):
            continue
        flag = arg.split("=", 1)[0]
        if flag in CREDENTIAL_FLAGS:
            raise ConfigError(
                "credentials must not be passed on the command line; "
                "use --credential-service or --secret-file"
            )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="login_runner",
        description=(
            "One login attempt through the Camoufox session daemon "
            "(own or explicitly authorized accounts only)."
        ),
    )
    parser.add_argument(
        "--sock",
        default=os.environ.get("CF_SOCK", ""),
        help="daemon UNIX socket (default: $CF_SOCK)",
    )
    parser.add_argument("--url", required=True, help="login page URL (http/https)")
    parser.add_argument("--user-selector", required=True, help="CSS selector for the username field")
    parser.add_argument("--password-selector", required=True, help="CSS selector for the password field")
    parser.add_argument("--submit-selector", required=True, help="CSS selector for the submit control")
    parser.add_argument("--success-selector", default="", help="CSS selector that must become visible")
    parser.add_argument(
        "--success-url-substr",
        default="",
        help="text that location.href must contain after submit",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"seconds to wait for the success marker (default: {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--credential-service",
        default="",
        help="secret-tool service label (username/password fields)",
    )
    parser.add_argument("--secret-file", default="", help="JSON file with username/password, mode 0600")
    return parser


def config_from_args(args: argparse.Namespace) -> LoginConfig:
    sock = args.sock or ""
    if not sock.strip():
        raise ConfigError("socket path missing; pass --sock or set CF_SOCK")
    if "\x00" in sock or "\n" in sock or "\r" in sock:
        raise ConfigError("socket path contains control characters")

    success_selector = ""
    if args.success_selector:
        success_selector = validate_selector(args.success_selector, "success selector")
    success_url_substr = ""
    if args.success_url_substr:
        success_url_substr = validate_text(
            args.success_url_substr, "success URL substring", MAX_TEXT_LENGTH
        )
    if bool(success_selector) == bool(success_url_substr):
        raise ConfigError(
            "exactly one success marker is required: "
            "--success-selector or --success-url-substr"
        )

    return LoginConfig(
        sock=sock,
        url=validate_url(args.url),
        user_selector=validate_selector(args.user_selector, "user selector"),
        password_selector=validate_selector(args.password_selector, "password selector"),
        submit_selector=validate_selector(args.submit_selector, "submit selector"),
        success_selector=success_selector,
        success_url_substr=success_url_substr,
        timeout=validate_timeout(args.timeout),
    )


def _credential_value(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise CredentialError(f"{name} is missing or empty")
    if "\x00" in value:
        raise CredentialError(f"{name} contains a NUL byte")
    if "\n" in value or "\r" in value:
        # A line break would be typed as Enter and could submit the form early.
        raise CredentialError(f"{name} contains a line break")
    return value


def _secret_tool_lookup(service: str, field_name: str) -> str:
    tool = shutil.which("secret-tool")
    if not tool:
        raise CredentialError("credential store is unavailable (secret-tool not found)")
    try:
        completed = subprocess.run(
            [tool, "lookup", "service", service, "field", field_name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise CredentialError("credential store is unavailable") from None
    if completed.returncode != 0:
        raise CredentialError(f"{field_name} not found in the credential store")
    value = completed.stdout
    # secret-tool adds a newline when it writes to a tty. A piped lookup does
    # not; strip at most one line ending so a stored trailing newline is not
    # mistaken for part of the credential.
    if value.endswith("\r\n"):
        value = value[:-2]
    elif value.endswith("\n"):
        value = value[:-1]
    return _credential_value(value, field_name)


def _credentials_from_file(path: str) -> tuple[str, str]:
    candidate = Path(path)
    fd = -1
    try:
        fd = os.open(candidate, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except (OSError, ValueError):
        # Covers missing files, directories, and symlinks (O_NOFOLLOW -> ELOOP).
        raise CredentialError("secret file is unavailable or not a regular file") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CredentialError("secret file must be a regular file")
        if info.st_uid != os.getuid():
            raise CredentialError("secret file must be owned by the current user")
        if stat.S_IMODE(info.st_mode) != SECRET_FILE_MODE:
            raise CredentialError("secret file must have mode 0600")
        if info.st_size > MAX_SECRET_FILE_BYTES:
            raise CredentialError("secret file is too large")
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                raw = handle.read(MAX_SECRET_FILE_BYTES + 1)
        except UnicodeDecodeError:
            raise CredentialError("secret file is not valid UTF-8 JSON") from None
    finally:
        if fd >= 0:
            os.close(fd)

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise CredentialError("secret file is not valid UTF-8 JSON") from None
    if not isinstance(data, dict):
        raise CredentialError("secret file must contain a JSON object")
    extra = set(data) - {"username", "password"}
    if extra:
        raise CredentialError("secret file contains unsupported fields")
    username = _credential_value(data.get("username"), "username")
    password = _credential_value(data.get("password"), "password")
    return username, password


def load_credentials(service: str = "", secret_file: str = "") -> Credentials:
    """Load exactly one credential source. Values never appear in errors."""
    if bool(service) == bool(secret_file):
        raise CredentialError(
            "exactly one credential source is required: "
            "--credential-service or --secret-file"
        )
    if service:
        username = _secret_tool_lookup(service, "username")
        password = _secret_tool_lookup(service, "password")
    else:
        username, password = _credentials_from_file(secret_file)
    return Credentials(username=username, password=password)


class Daemon:
    """Minimal newline-delimited JSON client for the session daemon socket."""

    def __init__(self, socket_path: str, session_id: str = "") -> None:
        self.socket_path = socket_path
        self.session_id = (session_id or os.environ.get("CF_SESSION") or "").strip()
        # With CAMOUFOX_REQUIRE_SLOT=1 the daemon refuses every non-health
        # command without a slot token. Read it from the environment (slot.py
        # exports it) and attach it to each request; never log the value.
        self.slot_token = os.environ.get("CF_SLOT_TOKEN", "").strip()

    def call(self, payload: dict, timeout: float = DEFAULT_TIMEOUT) -> dict:
        if not isinstance(payload, dict):
            raise LoginError("invalid daemon request")
        message = dict(payload)
        if self.slot_token and "slot_token" not in message:
            message["slot_token"] = self.slot_token
        if self.session_id and "session_id" not in message:
            message["session_id"] = self.session_id
        try:
            body = (json.dumps(message, ensure_ascii=True) + "\n").encode("utf-8")
        except (TypeError, ValueError):
            raise LoginError("invalid daemon request") from None

        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(float(timeout))
        chunks: list[bytes] = []
        total = 0
        try:
            try:
                conn.connect(self.socket_path)
                conn.sendall(body)
            except socket.timeout:
                raise LoginError("daemon did not accept the request in time") from None
            except OSError:
                raise LoginError("daemon is unavailable") from None
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_REPLY_BYTES:
                    raise LoginError("daemon reply is too large")
                if b"\n" in chunk:
                    break
        except socket.timeout:
            raise LoginError("daemon did not reply in time") from None
        except OSError:
            raise LoginError("daemon is unavailable") from None
        finally:
            conn.close()

        raw = b"".join(chunks).split(b"\n", 1)[0]
        try:
            reply = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise LoginError("daemon reply is not valid JSON") from None
        if not isinstance(reply, dict):
            raise LoginError("daemon reply is not an object")
        return reply


def _js(value: str) -> str:
    """JSON-encode a value for interpolation into a JS expression."""
    return json.dumps(value, ensure_ascii=True)


def _focus_expression(selector: str) -> str:
    return (
        "(() => {"
        f" const el = document.querySelector({_js(selector)});"
        " if (!el) return 'missing';"
        " el.focus();"
        " try { if (typeof el.select === 'function') el.select(); } catch (e) {}"
        " const active = document.activeElement;"
        " return (active === el || el.contains(active)) ? 'ok' : 'unfocused';"
        "})()"
    )


def _center_expression(selector: str) -> str:
    return (
        "(() => {"
        f" const el = document.querySelector({_js(selector)});"
        " if (!el) return null;"
        " el.scrollIntoView({block: 'center', inline: 'center'});"
        " const rect = el.getBoundingClientRect();"
        " if (rect.width <= 0 || rect.height <= 0) return null;"
        " return {x: rect.left + rect.width / 2, y: rect.top + rect.height / 2};"
        "})()"
    )


def _visible_expression(selector: str) -> str:
    return (
        "(() => {"
        f" const el = document.querySelector({_js(selector)});"
        " if (!el) return false;"
        " const rect = el.getBoundingClientRect();"
        " if (rect.width <= 0 || rect.height <= 0) return false;"
        " const style = getComputedStyle(el);"
        " return style.display !== 'none' && style.visibility !== 'hidden';"
        "})()"
    )


def _url_contains_expression(substring: str) -> str:
    return f"(() => String(location.href).includes({_js(substring)}))()"


class LoginRunner:
    """One tab, one attempt, one success marker."""

    ALLOWED_COMMANDS = frozenset({"open", "eval", "type", "click", "key", "close"})

    def __init__(
        self,
        config: LoginConfig,
        credentials: Credentials,
        daemon: Daemon | None = None,
    ) -> None:
        self.config = config
        self.credentials = credentials
        self.daemon = daemon if daemon is not None else Daemon(config.sock)
        self._page_id: int | None = None

    @property
    def page_id(self) -> int | None:
        return self._page_id

    def run(self) -> bool:
        reply = self.daemon.call(
            {"cmd": "open", "url": self.config.url, "wait": "domcontentloaded"},
            timeout=OPEN_TIMEOUT,
        )
        if not reply.get("ok"):
            raise LoginError("could not open the login page")
        page_id = reply.get("id")
        if isinstance(page_id, bool) or not isinstance(page_id, int):
            raise LoginError("daemon did not return a page id")
        self._page_id = page_id
        try:
            self._fill(self.config.user_selector, self.credentials.username, "username")
            self._fill(self.config.password_selector, self.credentials.password, "password")
            self._submit()
            self._wait_for_success()
        finally:
            self._close()
        return True

    def _page_call(self, command: str, timeout: float, **fields: object) -> dict:
        if self._page_id is None:
            raise LoginError("no login tab is open")
        payload: dict[str, object] = {"cmd": command, "id": self._page_id}
        payload.update(fields)
        return self.daemon.call(payload, timeout=timeout)

    def _eval(self, expression: str) -> object:
        reply = self._page_call("eval", EVAL_TIMEOUT, expr=expression)
        if not reply.get("ok"):
            raise LoginError("page evaluation failed")
        return reply.get("result")

    def _fill(self, selector: str, value: str, label: str) -> None:
        focus = self._eval(_focus_expression(selector))
        if focus != "ok":
            raise LoginError(f"{label} field was not found or could not be focused")
        reply = self._page_call("type", EVAL_TIMEOUT, text=value)
        if not reply.get("ok"):
            raise LoginError(f"could not type the {label}")

    def _submit(self) -> None:
        center = self._eval(_center_expression(self.config.submit_selector))
        if not isinstance(center, dict):
            raise LoginError("submit control was not found")
        x, y = center.get("x"), center.get("y")
        if (
            isinstance(x, bool)
            or isinstance(y, bool)
            or not isinstance(x, (int, float))
            or not isinstance(y, (int, float))
            or not math.isfinite(float(x))
            or not math.isfinite(float(y))
            or x < 0
            or y < 0
        ):
            raise LoginError("submit control is outside the viewport")
        reply = self._page_call("click", EVAL_TIMEOUT, x=float(x), y=float(y))
        if not reply.get("ok"):
            raise LoginError("could not submit the login form")

    def _success_expression(self) -> str:
        if self.config.success_selector:
            return _visible_expression(self.config.success_selector)
        return _url_contains_expression(self.config.success_url_substr)

    def _wait_for_success(self) -> None:
        expression = self._success_expression()
        deadline = time.monotonic() + self.config.timeout
        while True:
            # A navigation in flight makes eval fail; that is "not yet", not a
            # reason to submit again. Socket errors still propagate from call().
            reply = self._page_call("eval", EVAL_TIMEOUT, expr=expression)
            if reply.get("ok") and reply.get("result") is True:
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(POLL_INTERVAL, remaining))
        raise LoginError("login was not confirmed by the success marker")

    def _close(self) -> None:
        if self._page_id is None:
            return
        try:
            self._page_call("close", CLOSE_TIMEOUT)
        except LoginError:
            # Cleanup must not mask the real result.
            pass
        finally:
            self._page_id = None


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        reject_argv_credentials(arguments)
    except ConfigError as exc:
        print(f"login: failed: {exc}", file=sys.stderr)
        return 2

    parser = build_parser()
    args = parser.parse_args(arguments)
    try:
        config = config_from_args(args)
        service = ""
        if args.credential_service:
            service = validate_text(
                args.credential_service, "credential service", MAX_SERVICE_LENGTH
            )
        secret_file = args.secret_file or ""
        if bool(service) == bool(secret_file):
            raise ConfigError(
                "exactly one credential source is required: "
                "--credential-service or --secret-file"
            )
        credentials = load_credentials(service=service, secret_file=secret_file)
        LoginRunner(config, credentials).run()
    except ConfigError as exc:
        print(f"login: failed: {exc}", file=sys.stderr)
        return 2
    except LoginError as exc:
        print(f"login: failed: {exc}", file=sys.stderr)
        return 1

    print("login: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
