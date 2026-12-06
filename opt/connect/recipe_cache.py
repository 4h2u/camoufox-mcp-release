"""Local, deterministic selector recipes (no LLM, no cloud, no secrets).

A recipe is a named list of declarative browser steps plus the URL where the
run starts.  ``recipe_run`` replays those steps through the Camoufox daemon
without asking a model and without reading page content into a prompt.

Storage is one SQLite database per installation:

* ``CAMOUFOX_RECIPES_DB`` wins when set (``~`` is expanded).
* Otherwise ``<CAMOUFOX_HOME>/recipes.db`` is used.
* The file is created ``0600`` and a symlink at that path is refused.

Only declarative actions are accepted: ``goto``, ``click``, ``type``, ``wait``,
``key`` and ``verify``.  There is deliberately no ``eval``/JS/file/network
action; unknown fields are rejected rather than forwarded to the daemon.

Typed values are the only user data that can end up on disk, and only when the
caller opts in with ``store_value=true`` and the value is not secret-flagged.
Everything else (passwords, tokens, cookies) is never persisted.  The
``store_value`` opt-in is a convenience for local, throwaway inputs; the cache
is not a credential store.

This module is stdlib-only and does not import the daemon or any third-party
package.  The MCP layer calls :class:`RecipeCache`; nothing here opens a
browser.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

_MODULE_DIR = Path(__file__).resolve().parent
_REDACTION_AVAILABLE = True
try:
    from redaction import redact_text as _redact_text
except ImportError:  # script directory is on sys.path when run normally
    sys.path.insert(0, str(_MODULE_DIR))
    try:
        from redaction import redact_text as _redact_text
    except ImportError:  # pragma: no cover - only when the module is copied out
        _REDACTION_AVAILABLE = False

        def _redact_text(text: str) -> str:
            return text

__all__ = [
    "ACTIONS",
    "ENV_DB",
    "ENV_HOME",
    "MAX_STEPS",
    "RecipeCache",
    "RecipeError",
    "SCHEMA_VERSION",
    "db_path",
    "parse_expires_at",
    "validate_steps",
]

ENV_DB = "CAMOUFOX_RECIPES_DB"
ENV_HOME = "CAMOUFOX_HOME"

SCHEMA_VERSION = 1
MAX_STEPS = 50

MAX_NAME = 64
MAX_URL = 2048
MAX_SELECTOR = 1024
MAX_REF = 64
MAX_KEY = 64
MAX_TEXT = 2048
MAX_VALUE = 4096
MAX_STEPS_JSON = 64 * 1024
MIN_STORED_VALUE = 8

ACTIONS = ("goto", "click", "type", "wait", "key", "verify")

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_REF_RE = re.compile(r"e[0-9]{1,5}")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CSS_ESCAPE_RE = re.compile(
    r"\\(?:(?P<hex>[0-9a-fA-F]{1,6})(?P<space>\s)?|(?P<char>.))",
    re.DOTALL,
)
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SENSITIVE_PREFIXES = (
    "pass", "pwd", "pin", "cvv", "cvc", "secret", "token", "auth",
    "apikey", "cookie", "session", "otp", "mfa",
)

_WAIT_FOR = ("selector", "url", "network-idle", "settle")
_WAIT_STATE = ("visible", "hidden", "attached")
_NAV_WAIT = ("commit", "domcontentloaded", "load")

_COMMON_FIELDS = {"action", "timeout"}
_ACTION_FIELDS: dict[str, set[str]] = {
    "goto": {"url", "wait"},
    "click": {"selector", "ref"},
    "type": {"selector", "ref", "value", "store_value", "secret"},
    "wait": {"for", "selector", "pattern", "state", "timeout", "idle_ms", "ignore_url"},
    "key": {"key"},
    "verify": {"selector", "text", "url"},
}


class RecipeError(ValueError):
    """Invalid recipe input or a failed storage operation."""


def db_path(env: object = None) -> Path:
    """Return the recipe database path without creating it.

    ``CAMOUFOX_RECIPES_DB`` takes precedence over
    ``<CAMOUFOX_HOME>/recipes.db``.  A symlink at the resolved path is
    refused: a recipe database must be a regular file owned by the operator.
    """
    environ = os.environ if env is None else env

    def _get(name: str) -> str:
        raw = environ.get(name) if hasattr(environ, "get") else None
        return raw.strip() if isinstance(raw, str) else ""

    raw = _get(ENV_DB)
    if raw:
        path = Path(os.path.expanduser(raw))
    else:
        home = _get(ENV_HOME) or "~/.local/share/camoufox-mcp"
        path = Path(os.path.expanduser(home)) / "recipes.db"
    if path.is_symlink():
        raise RecipeError("recipes database path must not be a symlink")
    return path


def parse_expires_at(value: object, *, now: float | None = None) -> float | None:
    """Normalise an expiry to epoch seconds.

    Accepts ``None`` (no expiry), a positive number (epoch seconds) or an
    ISO-8601 string.  A naive ISO timestamp is interpreted as UTC.  A value in
    the past is allowed; the recipe is then simply already expired.
    """
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise RecipeError("expires_at must be a number or an ISO-8601 string")
    if isinstance(value, (int, float)):
        stamp = float(value)
        if stamp <= 0:
            raise RecipeError("expires_at must be positive")
        return stamp
    if not isinstance(value, str):
        raise RecipeError("expires_at must be a number or an ISO-8601 string")
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise RecipeError("expires_at must be ISO-8601 or epoch seconds") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _name(value: object) -> str:
    if not isinstance(value, str):
        raise RecipeError("name must be a string")
    text = value.strip()
    if not _NAME_RE.fullmatch(text) or text in {".", ".."} or ".." in text:
        raise RecipeError(
            "name must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}, got %r" % (value,)
        )
    return text


def _string(value: object, field: str, cap: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise RecipeError(f"{field} must be a string")
    text = value
    if not allow_empty and not text.strip():
        raise RecipeError(f"{field} must not be empty")
    if len(text) > cap:
        raise RecipeError(f"{field} exceeds {cap} characters")
    if _CONTROL_RE.search(text):
        raise RecipeError(f"{field} must not contain control characters")
    return text


def _redacted(value: str) -> bool:
    """True when the shared redaction layer would change this value."""
    try:
        return _redact_text(value) != value
    except Exception:
        # Never treat a broken/missing redactor as "this value is harmless".
        raise RecipeError(
            "redaction layer failed; refusing to store the value"
        ) from None


def _safe_redact(text: str) -> str:
    """Redact for storage; a broken redactor must not persist raw text."""
    if not _REDACTION_AVAILABLE:
        return "<redaction unavailable>"
    try:
        return _redact_text(text)
    except Exception:  # pragma: no cover - redaction is stdlib-only
        return "<redaction failed>"


def _require_redaction(what: str) -> None:
    """Refuse to persist URL/value-like input without the redaction layer."""
    if not _REDACTION_AVAILABLE:
        raise RecipeError(
            f"redaction layer unavailable; refusing to store {what}"
        )


def _decode_css(text: str) -> str:
    """Decode CSS backslash escapes used in selectors.

    ``querySelector`` interprets ``input[name=pass\\000077ord]`` as
    ``password``; the raw string alone would slip past a regex. Hex escapes
    (1..6 digits, optional whitespace terminator) and quoted characters are
    decoded before the sensitive-token check.
    """
    def replacement(match: re.Match[str]) -> str:
        digits = match.group("hex")
        if digits:
            code = int(digits, 16)
            if code == 0 or code > 0x10FFFF:
                return "\ufffd"
            return chr(code)
        return match.group("char") or ""

    return _CSS_ESCAPE_RE.sub(replacement, text)


def _selector_tokens(selector: str) -> set[str]:
    """Tokenise a selector after CSS decoding and camelCase splitting."""
    decoded = _decode_css(selector)
    spaced = _CAMEL_SPLIT_RE.sub(" ", decoded)
    return set(_TOKEN_RE.findall(spaced.lower()))


def _sensitive_selector(selector: str | None) -> bool:
    """True for password/PIN/token-like field selectors, after decoding."""
    if not selector:
        return False
    tokens = _selector_tokens(selector)
    if any(
        token.startswith(prefix)
        for token in tokens
        for prefix in _SENSITIVE_PREFIXES
    ):
        return True
    if "api" in tokens and "key" in tokens:
        return True
    if "one" in tokens and "time" in tokens:
        return True
    lowered = _decode_css(selector).lower()
    return "one-time" in lowered or "onetime" in lowered


def _checked_text(prefix: str, field: str, text: str) -> str:
    """Reject a stored instruction/text field that looks like a secret."""
    _require_redaction(field)
    if _redacted(text):
        raise RecipeError(
            f"{prefix}: {field} looks like a secret; refusing to store it"
        )
    return text


def _url(value: object, field: str) -> str:
    _require_redaction("URLs")
    text = _string(value, field, MAX_URL)
    try:
        parts = urlsplit(text)
    except ValueError:
        raise RecipeError(f"{field} is not a valid URL") from None
    if parts.scheme not in ("http", "https"):
        raise RecipeError(f"{field} must use http or https")
    if not parts.netloc:
        raise RecipeError(f"{field} must contain a host")
    if parts.username is not None or parts.password is not None:
        raise RecipeError(f"{field} must not contain credentials")
    if _redacted(text):
        raise RecipeError(f"{field} looks like it contains a secret")
    return text


def _url_pattern(value: object) -> str:
    _require_redaction("URL patterns")
    text = _string(value, "url_pattern", MAX_URL)
    if not text.startswith(("http://", "https://")):
        raise RecipeError("url_pattern must start with http:// or https://")
    if _redacted(text):
        raise RecipeError("url_pattern looks like it contains a secret")
    return text


def _timeout(value: object, prefix: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RecipeError(f"{prefix}: timeout must be an integer in milliseconds")
    if not 1 <= value <= 120_000:
        raise RecipeError(f"{prefix}: timeout must be between 1 and 120000 ms")
    return value


def _integer(value: object, field: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RecipeError(f"{field} must be an integer")
    if not low <= value <= high:
        raise RecipeError(f"{field} must be between {low} and {high}")
    return value


def _ignore_urls(value: object, prefix: str) -> list[str]:
    items: Iterable[object]
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list):
        items = value
    else:
        raise RecipeError(f"{prefix}: ignore_url must be a string or a list of strings")
    out: list[str] = []
    for item in items:
        out.append(
            _checked_text(
                prefix, "ignore_url",
                _string(item, f"{prefix}: ignore_url", MAX_URL),
            )
        )
    if not out:
        raise RecipeError(f"{prefix}: ignore_url must not be empty")
    return out


def _secret_value(prefix: str, value: str, selector: str | None) -> None:
    _require_redaction("values")
    if _sensitive_selector(selector):
        raise RecipeError(
            f"{prefix}: refusing to store a value for a password/token field"
        )
    if _redacted(value):
        raise RecipeError(f"{prefix}: value looks like a secret; refusing to store it")


def validate_steps(
    steps: object,
    *,
    store_value: bool = False,
) -> list[dict[str, Any]]:
    """Validate and normalise recipe steps.

    Returns fresh dicts containing only fields allowed for their action.  The
    ``store_value``/``secret`` flags are consumed here; a ``value`` survives
    only when the caller explicitly opted in and the value is not secret-like.
    Raises :class:`RecipeError` for any unknown action or field, so a typo can
    never reach the daemon.
    """
    if not isinstance(store_value, bool):
        raise RecipeError("store_value must be a boolean")
    if not isinstance(steps, list):
        raise RecipeError("steps must be a list")
    if len(steps) > MAX_STEPS:
        raise RecipeError(f"steps supports at most {MAX_STEPS} entries")

    out: list[dict[str, Any]] = []
    for index, raw in enumerate(steps):
        prefix = f"step {index + 1}"
        if not isinstance(raw, dict):
            raise RecipeError(f"{prefix} must be an object")
        action = raw.get("action")
        if not isinstance(action, str) or action not in ACTIONS:
            raise RecipeError(
                f"{prefix}: action must be one of {', '.join(ACTIONS)}"
            )
        allowed = _COMMON_FIELDS | _ACTION_FIELDS[action]
        for key in raw:
            if not isinstance(key, str) or key not in allowed:
                raise RecipeError(
                    f"{prefix}: field {key!r} is not allowed for action {action!r}"
                )

        clean: dict[str, Any] = {"action": action}
        if "timeout" in raw:
            clean["timeout"] = _timeout(raw["timeout"], prefix)

        if action == "goto":
            clean["url"] = _url(raw.get("url"), f"{prefix}: url")
            if "wait" in raw:
                wait = raw["wait"]
                if wait not in _NAV_WAIT:
                    raise RecipeError(
                        f"{prefix}: wait must be one of {', '.join(_NAV_WAIT)}"
                    )
                clean["wait"] = wait

        elif action == "click":
            selector = raw.get("selector")
            ref = raw.get("ref")
            if selector is not None and ref is not None:
                raise RecipeError(f"{prefix}: use selector or ref, not both")
            if selector is None and ref is None:
                raise RecipeError(f"{prefix}: click requires selector")
            if selector is not None:
                clean["selector"] = _string(
                    selector, f"{prefix}: selector", MAX_SELECTOR
                )
            if ref is not None:
                _reject_ref(ref, prefix)

        elif action == "type":
            selector = raw.get("selector")
            ref = raw.get("ref")
            if selector is not None and ref is not None:
                raise RecipeError(f"{prefix}: use selector or ref, not both")
            if selector is not None:
                clean["selector"] = _string(
                    selector, f"{prefix}: selector", MAX_SELECTOR
                )
            if ref is not None:
                _reject_ref(ref, prefix)
            step_store = raw.get("store_value", False)
            if not isinstance(step_store, bool):
                raise RecipeError(f"{prefix}: store_value must be a boolean")
            secret = raw.get("secret", False)
            if not isinstance(secret, bool):
                raise RecipeError(f"{prefix}: secret must be a boolean")
            if "value" in raw and raw["value"] is not None:
                value = _string(raw["value"], f"{prefix}: value", MAX_VALUE)
                if len(value.strip()) < MIN_STORED_VALUE:
                    raise RecipeError(
                        f"{prefix}: value is too short to store safely "
                        f"(minimum {MIN_STORED_VALUE} characters)"
                    )
                if secret:
                    raise RecipeError(f"{prefix}: a secret value must not be stored")
                if not (store_value or step_store):
                    raise RecipeError(
                        f"{prefix}: value requires store_value=true"
                    )
                if not clean.get("selector"):
                    raise RecipeError(
                        f"{prefix}: storing a value requires an explicit selector"
                    )
                _secret_value(prefix, value, clean.get("selector"))
                clean["value"] = value

        elif action == "wait":
            kind = raw.get("for")
            if kind not in _WAIT_FOR:
                raise RecipeError(
                    f"{prefix}: for must be one of {', '.join(_WAIT_FOR)}"
                )
            clean["for"] = kind
            if "selector" in raw:
                if kind not in ("selector", "settle"):
                    raise RecipeError(f"{prefix}: selector is not valid for for={kind!r}")
                clean["selector"] = _string(
                    raw["selector"], f"{prefix}: selector", MAX_SELECTOR
                )
            if "pattern" in raw:
                if kind != "url":
                    raise RecipeError(f"{prefix}: pattern is only valid for for='url'")
                clean["pattern"] = _checked_text(
                    prefix, "pattern",
                    _string(raw["pattern"], f"{prefix}: pattern", MAX_TEXT),
                )
            if "state" in raw:
                if kind != "selector":
                    raise RecipeError(f"{prefix}: state is only valid for for='selector'")
                state = raw["state"]
                if state not in _WAIT_STATE:
                    raise RecipeError(
                        f"{prefix}: state must be one of {', '.join(_WAIT_STATE)}"
                    )
                clean["state"] = state
            if "idle_ms" in raw:
                if kind not in ("network-idle", "settle"):
                    raise RecipeError(
                        f"{prefix}: idle_ms is only valid for network-idle/settle"
                    )
                clean["idle_ms"] = _integer(
                    raw["idle_ms"], f"{prefix}: idle_ms", 0, 60_000
                )
            if "ignore_url" in raw:
                if kind not in ("network-idle", "settle"):
                    raise RecipeError(
                        f"{prefix}: ignore_url is only valid for network-idle/settle"
                    )
                clean["ignore_url"] = _ignore_urls(raw["ignore_url"], prefix)
            if kind == "selector" and "selector" not in clean:
                raise RecipeError(f"{prefix}: wait selector requires selector")
            if kind == "url" and "pattern" not in clean:
                raise RecipeError(f"{prefix}: wait url requires pattern")

        elif action == "key":
            clean["key"] = _checked_text(
                prefix, "key",
                _string(raw.get("key"), f"{prefix}: key", MAX_KEY),
            )

        elif action == "verify":
            checks = 0
            if "url" in raw:
                clean["url"] = _checked_text(
                    prefix, "url",
                    _string(raw["url"], f"{prefix}: url", MAX_URL),
                )
                checks += 1
            if "selector" in raw:
                clean["selector"] = _string(
                    raw["selector"], f"{prefix}: selector", MAX_SELECTOR
                )
                checks += 1
            if "text" in raw:
                clean["text"] = _checked_text(
                    prefix, "text",
                    _string(raw["text"], f"{prefix}: text", MAX_TEXT),
                )
                checks += 1
            if (
                "text" in clean
                and "selector" in clean
                and _sensitive_selector(clean["selector"])
            ):
                raise RecipeError(
                    f"{prefix}: refusing to store expected text for a "
                    "password/token field"
                )
            if checks == 0:
                raise RecipeError(
                    f"{prefix}: verify requires url, selector or text"
                )

        out.append(clean)

    try:
        encoded = json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:  # pragma: no cover - values are strings
        raise RecipeError(f"steps cannot be serialised: {exc}") from None
    if len(encoded.encode("utf-8")) > MAX_STEPS_JSON:
        raise RecipeError(f"steps exceed the {MAX_STEPS_JSON} byte limit")
    return out


def _reject_ref(value: object, prefix: str) -> None:
    """Validate the shape, then reject a snapshot-local ref.

    Refs (``e12``) only exist in the snapshot that produced them.  A fresh
    ``open``/``goto`` has no such attributes, so a stored ref would either be
    stale or, worse, point at a different element.  Recipes therefore use
    selectors; the daemon's 1..5 digit ref format is still enforced so the
    error is about the real problem.
    """
    text = _string(value, f"{prefix}: ref", MAX_REF)
    if not _REF_RE.fullmatch(text):
        raise RecipeError(f"{prefix}: ref must look like e1..e99999")
    raise RecipeError(
        f"{prefix}: snapshot refs cannot be replayed; use a selector"
    )


def _row_dict(row: sqlite3.Row, *, include_steps: bool) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    try:
        decoded = json.loads(row["steps_json"])
    except (TypeError, ValueError):
        decoded = []
    if isinstance(decoded, list):
        steps = [step for step in decoded if isinstance(step, dict)]
    expires = row["expires_at"]
    item: dict[str, Any] = {
        "name": row["name"],
        "start_url": row["start_url"],
        "url_pattern": row["url_pattern"],
        "created_at": float(row["created_at"]),
        "updated_at": float(row["updated_at"]),
        "expires_at": float(expires) if expires is not None else None,
        "verified": bool(row["verified"]),
        "hits": int(row["hits"]),
        "last_error": (
            _safe_redact(str(row["last_error"]))[:500]
            if row["last_error"]
            else None
        ),
        "schema_version": int(row["schema_version"]),
        "step_count": len(steps),
    }
    if include_steps:
        item["steps"] = steps
    return item


_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS recipes (
    name TEXT PRIMARY KEY,
    url_pattern TEXT NOT NULL,
    start_url TEXT NOT NULL,
    steps_json TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL,
    verified INTEGER NOT NULL DEFAULT 0,
    hits INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
)
"""


class RecipeCache:
    """SQLite-backed recipe store.

    Every method opens a short-lived connection, so the object is cheap and
    safe to create per MCP call.  All SQL uses parameters; names never become
    part of a statement or a path.
    """

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path is not None else db_path()
        if self.path.is_symlink():
            raise RecipeError("recipes database path must not be a symlink")

    def _connect(self) -> sqlite3.Connection:
        parent = self.path.parent
        existed = parent.exists()
        try:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            raise RecipeError(f"cannot create recipe directory: {exc}") from None
        if not existed:
            try:
                os.chmod(parent, 0o700)
            except OSError as exc:
                raise RecipeError(
                    f"cannot secure recipe directory: {exc}"
                ) from None
        try:
            parent_stat = parent.stat()
        except OSError as exc:
            raise RecipeError(f"cannot inspect recipe directory: {exc}") from None
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise RecipeError("recipe directory is not a directory")
        if (
            parent_stat.st_mode & 0o022
            and not (parent_stat.st_mode & stat.S_ISVTX)
        ):
            raise RecipeError(
                "recipe directory must not be group/world-writable"
            )
        if self.path.is_symlink():
            raise RecipeError("recipes database path must not be a symlink")
        if self.path.exists():
            if not self.path.is_file():
                raise RecipeError("recipes database path is not a regular file")
        else:
            # Create the file with 0600 before SQLite opens it, so there is no
            # window in which a umask allows a group/other-readable database.
            flags = (
                os.O_CREAT
                | os.O_EXCL
                | os.O_WRONLY
                | getattr(os, "O_NOFOLLOW", 0)
            )
            try:
                fd = os.open(self.path, flags, 0o600)
            except FileExistsError:
                pass  # another process won the creation race
            except OSError as exc:
                raise RecipeError(
                    f"cannot create recipe database: {exc}"
                ) from None
            else:
                os.close(fd)
        if self.path.is_symlink():
            raise RecipeError("recipes database path must not be a symlink")
        try:
            file_stat = self.path.stat()
        except OSError as exc:
            raise RecipeError(f"cannot inspect recipe database: {exc}") from None
        if not stat.S_ISREG(file_stat.st_mode):
            raise RecipeError("recipes database path is not a regular file")
        if hasattr(os, "geteuid") and file_stat.st_uid != os.geteuid():
            raise RecipeError("recipes database must belong to the current user")
        try:
            os.chmod(self.path, 0o600)
        except OSError as exc:
            raise RecipeError(f"cannot secure recipe database: {exc}") from None
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(self.path), timeout=10.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=10000")
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA secure_delete=ON")
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if version == 0:
                conn.execute(_CREATE_TABLE)
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                conn.commit()
            elif version != SCHEMA_VERSION:
                conn.close()
                raise RecipeError(
                    f"unsupported recipe schema version {version}; "
                    f"expected {SCHEMA_VERSION}"
                )
            else:
                # A versioned but empty database must still be usable.
                conn.execute(_CREATE_TABLE)
                conn.commit()
            os.chmod(self.path, 0o600)
            return conn
        except RecipeError:
            if conn is not None:
                conn.close()
            raise
        except sqlite3.Error as exc:
            if conn is not None:
                conn.close()
            raise RecipeError(f"cannot open recipe database: {exc}") from None
        except OSError as exc:
            if conn is not None:
                conn.close()
            raise RecipeError(f"cannot secure recipe database: {exc}") from None

    def save(
        self,
        name: object,
        start_url: object,
        steps: object,
        *,
        url_pattern: object = None,
        expires_at: object = None,
        store_value: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Insert or update one recipe and return its metadata."""
        clean_name = _name(name)
        clean_start = _url(start_url, "start_url")
        pattern = (
            _url_pattern(url_pattern)
            if url_pattern is not None
            else clean_start
        )
        clean_steps = validate_steps(steps, store_value=store_value)
        expiry = parse_expires_at(expires_at)
        encoded = json.dumps(clean_steps, ensure_ascii=False, separators=(",", ":"))
        stamp = time.time() if now is None else float(now)

        conn = self._connect()
        try:
            with conn:
                existing = conn.execute(
                    "SELECT created_at FROM recipes WHERE name = ?",
                    (clean_name,),
                ).fetchone()
                created = (
                    float(existing["created_at"]) if existing is not None else stamp
                )
                conn.execute(
                    """
                    INSERT INTO recipes
                        (name, url_pattern, start_url, steps_json, schema_version,
                         created_at, updated_at, expires_at, verified, hits,
                         last_error)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, NULL)
                    ON CONFLICT(name) DO UPDATE SET
                        url_pattern = excluded.url_pattern,
                        start_url = excluded.start_url,
                        steps_json = excluded.steps_json,
                        schema_version = excluded.schema_version,
                        updated_at = excluded.updated_at,
                        expires_at = excluded.expires_at,
                        verified = 0,
                        last_error = NULL
                    """,
                    (
                        clean_name,
                        pattern,
                        clean_start,
                        encoded,
                        SCHEMA_VERSION,
                        created,
                        stamp,
                        expiry,
                    ),
                )
        finally:
            conn.close()
        stored = self.get(clean_name, include_expired=True)
        if stored is None:  # pragma: no cover - the write just succeeded
            raise RecipeError("recipe vanished after save")
        return stored

    def get(
        self,
        name: object,
        *,
        now: float | None = None,
        include_expired: bool = False,
    ) -> dict[str, Any] | None:
        """Return one recipe with steps, or ``None`` when missing/expired."""
        clean_name = _name(name)
        stamp = time.time() if now is None else float(now)
        if not include_expired:
            self.purge_expired(now=stamp)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM recipes WHERE name = ?", (clean_name,)
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        if (
            not include_expired
            and row["expires_at"] is not None
            and float(row["expires_at"]) <= stamp
        ):
            return None
        return _row_dict(row, include_steps=True)

    def is_expired(self, name: object, *, now: float | None = None) -> bool:
        """True when the recipe exists and its expiry has passed."""
        recipe = self.get(name, now=now, include_expired=True)
        if recipe is None:
            return False
        expires = recipe.get("expires_at")
        if expires is None:
            return False
        stamp = time.time() if now is None else float(now)
        return float(expires) <= stamp

    def list(
        self,
        *,
        now: float | None = None,
        include_expired: bool = False,
    ) -> list[dict[str, Any]]:
        """Return recipe metadata without steps, sorted by name."""
        stamp = time.time() if now is None else float(now)
        if not include_expired:
            self.purge_expired(now=stamp)
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM recipes ORDER BY name"
            ).fetchall()
        finally:
            conn.close()
        out = []
        for row in rows:
            if (
                not include_expired
                and row["expires_at"] is not None
                and float(row["expires_at"]) <= stamp
            ):
                continue
            out.append(_row_dict(row, include_steps=False))
        return out

    def delete(self, name: object) -> bool:
        """Delete one recipe; return whether a row existed."""
        clean_name = _name(name)
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    "DELETE FROM recipes WHERE name = ?", (clean_name,)
                )
                return cursor.rowcount > 0
        finally:
            conn.close()

    def bump_hit(
        self,
        name: object,
        *,
        error: object = None,
        verified: bool | None = None,
    ) -> bool:
        """Record one replay: increment ``hits`` and update result fields.

        ``error`` is redacted and truncated before it is stored, so a daemon
        message can never persist a token in the database.
        """
        clean_name = _name(name)
        if error is None:
            last_error = None
        else:
            last_error = _safe_redact(str(error))[:500]
        conn = self._connect()
        try:
            with conn:
                if verified is None:
                    cursor = conn.execute(
                        "UPDATE recipes SET hits = hits + 1, last_error = ? "
                        "WHERE name = ?",
                        (last_error, clean_name),
                    )
                else:
                    cursor = conn.execute(
                        "UPDATE recipes SET hits = hits + 1, last_error = ?, "
                        "verified = ? WHERE name = ?",
                        (last_error, 1 if verified else 0, clean_name),
                    )
                return cursor.rowcount > 0
        finally:
            conn.close()

    def purge_expired(self, *, now: float | None = None) -> int:
        """Delete expired recipes and return the number removed."""
        stamp = time.time() if now is None else float(now)
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    "DELETE FROM recipes WHERE expires_at IS NOT NULL "
                    "AND expires_at <= ?",
                    (stamp,),
                )
                return int(cursor.rowcount)
        finally:
            conn.close()
