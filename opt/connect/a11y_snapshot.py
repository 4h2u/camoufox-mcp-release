"""Compact accessibility outline built from daemon snapshot nodes.

The daemon's ``snapshot`` command already returns a safe, structural node list:
``ref``, ``tag``, ``role``, ``name``, ``bbox``, ``disabled`` and, for form
fields, ``value_present``/``value_len`` (never the value; a password field is
reduced to ``sensitive``).  This module turns that list into one line per node::

    [e1] button "Save"
    [e2] textbox "Email" value_present value_len=12
    [e3] textbox "Password" sensitive

The outline is built in the MCP server, so the daemon protocol is unchanged and
``format="dom"`` stays exactly what it was.  No value, no raw field content and
no unknown node member is copied into the outline.  Frames and shadow roots are
reported only when a node actually carries a corresponding field; the current
daemon does not add one, and this module does not invent a marker for it.
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["A11Y_FORMATS", "NAME_CAP", "build_outline", "clean_name", "clean_role"]

A11Y_FORMATS = ("dom", "a11y")

#: A name is reduced to one line and capped; snapshot names are already
#: normalised to 80 characters in the daemon, this is the second bound.
NAME_CAP = 120

_REF_RE = re.compile(r"e[0-9]{1,5}")

#: Boolean states copied verbatim.  Only these keys are read; a page cannot
#: introduce a new one through the node dictionary.
_BOOL_STATES = (
    "disabled",
    "checked",
    "expanded",
    "selected",
    "pressed",
    "required",
    "readonly",
    "invalid",
    "busy",
    "sensitive",
)


def clean_name(value: object) -> str:
    """Return *value* as one printable line, escaped for a quoted field."""
    text = str(value) if value is not None else ""
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    if len(text) > NAME_CAP:
        text = text[:NAME_CAP] + "\u2026"
    return text.replace("\\", "\\\\").replace('"', '\\"')


def clean_role(value: object) -> str:
    """Return a lowercase role token or ``generic``."""
    role = re.sub(r"[^a-z0-9_-]+", "-", str(value or "").lower()).strip("-")
    return role or "generic"


def _state_parts(node: dict[str, Any]) -> list[str]:
    parts: list[str] = []
    sensitive = node.get("sensitive") is True
    for key in _BOOL_STATES:
        if node.get(key) is True:
            parts.append(key)
    # A password/secret field never reports presence or a length.
    if not sensitive and node.get("value_present") is True:
        parts.append("value_present")
        length = node.get("value_len")
        if isinstance(length, int) and not isinstance(length, bool) and length >= 0:
            parts.append(f"value_len={length}")
    level = node.get("level")
    if isinstance(level, int) and not isinstance(level, bool) and 1 <= level <= 9:
        parts.append(f"level={level}")
    # Frames/shadow roots: only when the daemon supplies the field.
    frame = node.get("frame_index")
    if not isinstance(frame, int) or isinstance(frame, bool):
        frame = node.get("frame")
    if isinstance(frame, int) and not isinstance(frame, bool) and frame >= 0:
        parts.append(f"frame={frame}")
    elif isinstance(frame, str) and frame.strip():
        token = re.sub(r"[^A-Za-z0-9_.-]+", "-", frame).strip("-")
        if token:
            parts.append(f"frame={token}")
    if node.get("shadow") is True or node.get("shadow_root") is True:
        parts.append("shadow-root")
    return parts


def build_outline(reply: object) -> str:
    """Return a compact a11y outline for one daemon ``snapshot`` reply.

    A non-dict reply, a reply without nodes, and an empty node list all yield a
    valid outline with a ``0 elements`` header.  Nodes without a valid ``eN``
    ref are skipped, matching the daemon's own ref validation.
    """
    if not isinstance(reply, dict):
        reply = {}
    title = clean_name(reply.get("title"))
    url = clean_name(reply.get("url"))
    raw_nodes = reply.get("nodes")
    nodes = raw_nodes if isinstance(raw_nodes, list) else []
    lines: list[str] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        ref = node.get("ref")
        if not isinstance(ref, str) or _REF_RE.fullmatch(ref) is None:
            continue
        role = clean_role(node.get("role"))
        name = clean_name(node.get("name"))
        parts = [f"[{ref}] {role}", f'"{name}"']
        parts.extend(_state_parts(node))
        lines.append(" ".join(parts))
    header = [f"a11y snapshot: {len(lines)} elements"]
    if title:
        header.append(f"title: {title}")
    if url:
        header.append(f"url: {url}")
    if reply.get("truncated") is True:
        header.append("note: node limit reached")
    if not lines:
        header.append("(no accessible elements)")
    return "\n".join(header + lines)
