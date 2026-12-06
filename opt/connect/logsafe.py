"""Control-sequence stripping for values that leave the daemon.

Page titles, page text, URLs, console messages, error details, monitor events
and log lines can all carry terminal control sequences. A page can set its
title to ``\\x1b]0;pwned\\x07`` or emit ANSI colour codes through ``console.log``;
if such a value is written to a terminal or a log file verbatim it can rewrite
the window title, spoof log lines or hide text.

:func:`strip_control_sequences` removes those sequences and raw control
characters:

* CSI (``ESC [ … final``), also the 8-bit ``0x9b`` form via the C1 sweep
* OSC (``ESC ] … BEL`` / ``ESC \\``), including an unterminated OSC
* DCS, SOS, PM and APC (``ESC P|X|^|_ … ST``)
* other two/three-character ESC sequences (``ESC c``, ``ESC ( B``)
* C0 controls except tab and newline, DEL, and C1 controls (``0x80-0x9f``)
* Unicode line/paragraph separators (``U+2028``/``U+2029``), converted to
  ``\\n`` so a single-line log entry cannot silently become two lines with a
  different timestamp

Tabs and newlines are preserved: page text stays readable and log lines still
have their line breaks. The function is pure stdlib, idempotent and safe to
call on values that are not strings (they are converted with ``str``).

Nothing here replaces redaction. Run :func:`strip_control_sequences` first and
``redaction.redact_text`` second when a value may also contain a secret.

Nutzung::

    from logsafe import strip_control_sequences

    log(strip_control_sequences(message))
    result["title"] = strip_control_sequences(page.title())
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["strip_control_sequences", "strip_control_sequences_obj"]

# OSC: ESC ] ... BEL or ST (ESC \). The unterminated form runs to the end.
_OSC_RE = re.compile(r"\x1b\][^\x1b\x07]*(?:\x07|\x1b\\|\Z)")

# DCS (ESC P), SOS (ESC X), PM (ESC ^), APC (ESC _): all terminated by ST.
_STRING_RE = re.compile(r"\x1b[P^_X][^\x1b]*(?:\x1b\\|\Z)")

# CSI: ESC [ parameter bytes, intermediate bytes, one final byte.
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

# Remaining escape sequences: ESC with intermediates (space.."/") and a final
# byte (0x30..0x7e). Covers ESC c, ESC 7, ESC ( B and friends. A lone ESC is
# removed by the control-character sweep below.
_ESC_RE = re.compile(r"\x1b[ -/]*[0-~]")

# C0 except \t (0x09) and \n (0x0a), DEL, and the whole C1 range.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

# Unicode line/paragraph separators are invisible line breaks in most editors.
_LINE_SEP_RE = re.compile("[\u2028\u2029]")

#: Depth limit for :func:`strip_control_sequences_obj`.
_MAX_DEPTH = 64


def strip_control_sequences(text: object) -> str:
    """Return ``text`` without ANSI/OSC/DCS/C0/C1 control sequences.

    Newlines and tabs are preserved. Non-string input is converted with
    ``str`` so log call sites cannot fail on an unexpected object. The
    function is idempotent: stripping twice yields the same text.
    """
    if isinstance(text, str):
        out = text
    elif text is None:
        return ""
    else:
        out = str(text)
    if not out:
        return out
    # Order matters: long OSC/DCS strings may contain CSI-like bytes and must
    # be consumed before the generic CSI/ESC patterns.
    out = _OSC_RE.sub("", out)
    out = _STRING_RE.sub("", out)
    out = _CSI_RE.sub("", out)
    out = _ESC_RE.sub("", out)
    out = _LINE_SEP_RE.sub("\n", out)
    return _CONTROL_RE.sub("", out)


def strip_control_sequences_obj(value: Any, _depth: int = 0) -> Any:
    """Recursively strip strings in a JSON-shaped ``dict``/``list`` value.

    Used for ``eval`` results, where page-controlled strings can be nested.
    Dict keys are stripped as well: a page can put an OSC sequence into a JSON
    key, not only into a value. Non-string leaves are returned unchanged;
    containers are rebuilt, never mutated. Trees deeper than 64 levels are not
    returned raw: a container at the limit becomes the literal
    ``"<max-depth>"`` and a string at the limit is still stripped, so the depth
    bound cannot be used to bypass the filter.
    """
    if isinstance(value, str):
        return strip_control_sequences(value)
    if _depth >= _MAX_DEPTH:
        if isinstance(value, (dict, list)):
            return "<max-depth>"
        return value
    if isinstance(value, dict):
        return {
            strip_control_sequences(key) if isinstance(key, str) else key:
            strip_control_sequences_obj(item, _depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [strip_control_sequences_obj(item, _depth + 1) for item in value]
    return value
