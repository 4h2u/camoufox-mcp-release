"""Bandbreiten-Presets fuer net-policy.

Blockiert nur Ressourcentypen, die fuer Datenextraktion selten noetig sind.
Bewusst opt-in: Bild-/Font-Loads koennen Teil der Bot-Bewertung sein.
"""
from __future__ import annotations

from typing import Any

RESOURCE_TYPES = ("document", "stylesheet", "image", "media", "font", "script",
                  "texttrack", "xhr", "fetch", "eventsource", "websocket", "manifest", "other")
PRESETS: dict[str, tuple[str, ...]] = {
    "data-only": ("font", "media", "image"),
    "media-off": ("font", "media"),
    "images-off": ("image",),
    "no-fonts": ("font",),
}


def policy(preset: str, current: dict[str, Any] | None = None) -> dict[str, Any]:
    """Erzeugt eine vollstaendige Policy; bestehende Listen bleiben erhalten."""
    if preset not in PRESETS:
        raise ValueError(f"unknown preset {preset!r}; choose from {sorted(PRESETS)}")
    current = current or {}
    allowed = list(current.get("allowed_origins") or [])
    blocked = list(current.get("blocked_origins") or [])
    resources = list(current.get("block_resources") or [])
    for item in PRESETS[preset]:
        if item not in RESOURCE_TYPES:
            raise ValueError(f"invalid resource type {item!r}")
        if item not in resources:
            resources.append(item)
    return {"allowed_origins": allowed, "blocked_origins": blocked, "block_resources": resources}


def explain(preset: str) -> dict[str, Any]:
    if preset not in PRESETS:
        raise ValueError(f"unknown preset {preset!r}")
    return {"preset": preset, "blocks": list(PRESETS[preset]),
            "note": "Bild-/Font-Loads koennen Bot-Scoring beeinflussen; pro Site messen."}
