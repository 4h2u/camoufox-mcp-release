#!/usr/bin/env python3
"""Print a POSIX-sourceable Camoufox launch environment. Nothing else on stdout."""

import contextlib
import io
import json
import os
import random
import re
import sys
import warnings
from pathlib import Path

# Read before launch_options so a bad mode fails before any browser work.
_CANVAS = os.environ.get("CAMOUFOX_CANVAS", "native")
if _CANVAS not in ("native", "cover"):
    sys.stderr.write(
        f"cf-env.py: invalid CAMOUFOX_CANVAS {_CANVAS!r}; expected native or cover\n"
    )
    raise SystemExit(1)

_CANVAS_PREF = "privacy.baselineFingerprintingProtection.overrides"
_CANVAS_COVER = (
    "+CanvasImageExtractionPrompt,"
    "+CanvasExtractionBeforeUserInputIsBlocked,"
    "+CanvasExtractionFromThirdPartiesIsBlocked"
)

# Isolate Camoufox's own cache from ~/.cache/camoufox: pkgman's
# remove_incompatible_data() rmtree()s INSTALL_DIR when the compat flag is
# missing, and the pre-existing flat install there carries no flag.
_MCP_HOME = Path(
    os.environ.get("CAMOUFOX_HOME")
    or os.environ.get("CAMOUFOX_MCP_HOME")
    or Path(__file__).resolve().parent
)
os.environ["XDG_CACHE_HOME"] = str(_MCP_HOME / "cache")

import camoufox.utils as cu
from camoufox.fingerprints import Screen

# On a matching host OS, launch_options calls host_gpu(), which launches Firefox
# through Playwright. This script must not launch a browser; a None probe takes
# the synthetic WebGL path and does not spawn a process.
cu.host_gpu = lambda *_args, **_kwargs: None

# CAMOUFOX_BIN is the browser *binary*, the same value the daemon uses.
BIN = os.environ.get("CAMOUFOX_BIN") or str(_MCP_HOME / "browser" / "camoufox")
_LOCALE = os.environ.get("CAMOUFOX_LOCALE", "en-US")
_LOCALE_TAG = _LOCALE.split("-")[0].split("_")[0] if _LOCALE else "en"


# Applied on top of the generated fingerprint. CAMOU_CONFIG keys are the flat
# property names from the install's properties.json. canvas:seed, audio:seed and
# fonts:spacing_seed are declared there as removed (156.0.1-beta.32 /
# 158.0-beta.41) and have no effect, so they are not set.
EXTRA = {
    "timezone": os.environ.get("CAMOUFOX_TIMEZONE", "UTC"),
    "navigator.hardwareConcurrency": 8,
}
_captured = io.StringIO()
with contextlib.redirect_stdout(_captured), warnings.catch_warnings():
    warnings.simplefilter("ignore")
    options = cu.launch_options(
        executable_path=BIN,
        # check_valid_os() accepts only "windows", "macos", "linux" — not "lin".
        os="linux",
        locale=[_LOCALE, _LOCALE_TAG],
        screen=Screen(
            min_width=1920,
            max_width=1920,
            min_height=1080,
            max_height=1080,
        ),
        headless=True,
        humanize=False,
    )
if _captured.getvalue():
    sys.stderr.write(_captured.getvalue())
    if not _captured.getvalue().endswith("\n"):
        sys.stderr.write("\n")

_EMIT = re.compile(
    r"^(?:CAMOU_CONFIG_[0-9]+|CAMOU_PREFS_[0-9]+|FONTCONFIG_FILE|CAMOUFOX_BIN)\Z"
)
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")

_env = dict(options["env"])
_chunks = sorted(
    (k for k in _env if k.startswith("CAMOU_CONFIG_")),
    key=lambda k: int(k.rsplit("_", 1)[1]),
)
try:
    _config = json.loads("".join(_env[k] for k in _chunks))
except json.JSONDecodeError as exc:
    sys.stderr.write(f"cf-env.py: invalid CAMOU_CONFIG blob: {exc}\n")
    raise SystemExit(1) from exc
_config.update(EXTRA)
for _k in _chunks:
    del _env[_k]
_blob = json.dumps(_config, separators=(",", ":"))
for _i in range(0, len(_blob), 32767):
    _env[f"CAMOU_CONFIG_{_i // 32767 + 1}"] = _blob[_i : _i + 32767]
_env["CAMOUFOX_BIN"] = BIN
if _CANVAS == "cover":
    # Merge into the blob launch_options produced. Drop the old chunks first so
    # a shorter rewrite cannot leave a stale CAMOU_PREFS_<n> behind.
    _pref_names = sorted(
        (k for k in _env if re.fullmatch(r"CAMOU_PREFS_[0-9]+", k)),
        key=lambda k: int(k.rsplit("_", 1)[1]),
    )
    try:
        _prefs = json.loads("".join(_env[k] for k in _pref_names)) if _pref_names else {}
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"cf-env.py: invalid CAMOU_PREFS blob: {exc}\n")
        raise SystemExit(1) from exc
    _prefs[_CANVAS_PREF] = _CANVAS_COVER
    for _k in _pref_names:
        del _env[_k]
    _env.update(cu.get_pref_env_vars(_prefs))


def _quote(value: object) -> str:
    text = value if isinstance(value, str) else str(value)
    return "'" + text.replace("'", "'\\''") + "'"


for name in sorted(_env):
    if not _EMIT.fullmatch(name):
        continue
    if not _NAME.fullmatch(name):
        sys.stderr.write(f"cf-env.py: skipping non-shell name {name!r}\n")
        continue
    sys.stdout.write(f"export {name}={_quote(_env[name])}\n")

# The wrapper needs the browser root; it is not part of the Camoufox env itself.
