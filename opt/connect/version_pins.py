"""Version pins and the doctor report for the Camoufox stack.

The module is stdlib-only and imports neither Playwright nor the browser, so
the daemon, the MCP wrapper and tests can load it without a browser install.

The pins are the versions this release was written and tested against:

* Python ``>=3.11`` -- the upstream launcher no longer supports 3.10.
* Playwright ``<1.63`` -- the Camoufox driver is not compatible with 1.63+.
* Camoufox browser ``159.0-beta.44`` and launcher ``0.5.10b2`` -- both are
  prereleases upstream; the release therefore pins the tested pair instead of
  following ``latest``.

``pin_report`` is used by ``probe``/health so an operator can see a drifted
driver or browser before a navigation fails. Unknown versions are reported as
``"unknown"``, never silently treated as correct.
"""

from __future__ import annotations

import importlib.metadata
import platform
import re
from functools import lru_cache
from typing import Any

__all__ = [
    "CAMOUFOX_BROWSER_PIN",
    "CAMOUFOX_DRIVER_PIN",
    "MIN_PYTHON",
    "PINS",
    "PLAYWRIGHT_MAX_EXCLUSIVE",
    "browser_pin_status",
    "doctor",
    "driver_pin_status",
    "pin_report",
    "playwright_ok",
    "python_ok",
]

MIN_PYTHON: tuple[int, int] = (3, 11)
PLAYWRIGHT_MAX_EXCLUSIVE: tuple[int, int] = (1, 63)
CAMOUFOX_BROWSER_PIN = "159.0-beta.44"
CAMOUFOX_DRIVER_PIN = "0.5.10b2"

PINS: dict[str, str] = {
    "python": ">=3.11",
    "playwright": "<1.63",
    "camoufox-browser": CAMOUFOX_BROWSER_PIN,
    "camoufox-driver": CAMOUFOX_DRIVER_PIN,
}

_VERSION_RE = re.compile(r"\A\s*v?(\d+(?:\.\d+)*)")


def _parse_version(text: object) -> tuple[int, ...] | None:
    """Major/minor/patch numbers from a version string, suffix ignored."""
    if not isinstance(text, str):
        return None
    match = _VERSION_RE.match(text)
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def python_ok(version: tuple[int, int] | None = None) -> bool:
    current = version or (platform.python_version_tuple()[0],
                          platform.python_version_tuple()[1])
    try:
        return tuple(int(part) for part in current) >= MIN_PYTHON
    except (TypeError, ValueError):
        return False


def playwright_ok(version: str | None) -> bool | None:
    """``True`` for <1.63, ``False`` for >=1.63, ``None`` if unknown."""
    parsed = _parse_version(version)
    if parsed is None:
        return None
    return parsed[:2] < PLAYWRIGHT_MAX_EXCLUSIVE


def driver_pin_status(version: str | None) -> str:
    if not version:
        return "unknown"
    return "ok" if version.strip() == CAMOUFOX_DRIVER_PIN else "mismatch"


def browser_pin_status(version: str | None) -> str:
    """Compare the full browser version/build, not only the major.

    ``browser.version`` often reports a plain Firefox version (``159.0``)
    without the prerelease build, while the pin names the exact build
    (``159.0-beta.44``). A plain numeric version cannot confirm the build, so
    it is ``unknown``, never ``ok``. Only an exact match is ``ok``; every
    other version with a build suffix is a ``mismatch``.
    """
    if not version:
        return "unknown"
    actual = version.strip().split("_", 1)[0]
    if not actual:
        return "unknown"
    if actual == CAMOUFOX_BROWSER_PIN:
        return "ok"
    if re.fullmatch(r"\d+(?:\.\d+)*", actual):
        # A plain numeric Firefox version has no build information.
        return "unknown"
    return "mismatch"


def _package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None
    except Exception:
        return None


@lru_cache(maxsize=1)
def pin_report() -> dict[str, Any]:
    """Version/pin snapshot; cached because versions do not change in-process."""
    python_version = platform.python_version()
    playwright_version = _package_version("playwright")
    driver_version = _package_version("camoufox")
    return {
        "required": dict(PINS),
        "python": {
            "current": python_version,
            "required": PINS["python"],
            "ok": python_ok(),
        },
        "playwright": {
            "current": playwright_version,
            "required": PINS["playwright"],
            "ok": playwright_ok(playwright_version),
        },
        "camoufox_driver": {
            "current": driver_version,
            "pin": CAMOUFOX_DRIVER_PIN,
            "ok": driver_pin_status(driver_version),
        },
        "camoufox_browser": {
            "current": None,
            "pin": CAMOUFOX_BROWSER_PIN,
            "ok": "unknown",
        },
    }


def doctor(
    browser_version: str | None = None,
    binary: str | None = None,
    binary_present: bool | None = None,
    telemetry_supported: bool | None = None,
) -> dict[str, Any]:
    """Pin report plus the browser the daemon is actually running.

    ``telemetry_supported`` records what the launcher accepted at startup:
    ``True`` for ``telemetry=False``, ``False`` when an older Camoufox rejected
    the keyword and the daemon fell back with a warning, ``None`` before a
    launch. A fallback is reported, not treated as pin drift: the browser still
    works, the operator only loses the upstream telemetry switch.
    """
    report = {key: (dict(value) if isinstance(value, dict) else value)
              for key, value in pin_report().items()}
    report["camoufox_browser"] = {
        "current": browser_version,
        "pin": CAMOUFOX_BROWSER_PIN,
        "ok": browser_pin_status(browser_version),
    }
    report["telemetry"] = {
        "request": "telemetry=False",
        "supported": telemetry_supported,
        "fallback": telemetry_supported is False,
        "driver_version": report["camoufox_driver"]["current"],
    }
    report["binary"] = binary
    report["binary_present"] = binary_present
    statuses = [
        report["python"]["ok"],
        report["playwright"]["ok"],
        report["camoufox_driver"]["ok"],
        report["camoufox_browser"]["ok"],
    ]
    report["ok"] = all(status is True or status == "ok" for status in statuses)
    report["drift"] = [
        name for name, value in (
            ("python", report["python"]["ok"]),
            ("playwright", report["playwright"]["ok"]),
            ("camoufox-driver", report["camoufox_driver"]["ok"]),
            ("camoufox-browser", report["camoufox_browser"]["ok"]),
        )
        if value is None or value is False or value in ("mismatch", "unknown")
    ]
    return report
