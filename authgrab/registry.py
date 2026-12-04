"""Adapter-Registry und sites.json."""

from __future__ import annotations

import json
from pathlib import Path

from authgrab.adapters.base import SiteAdapter

DEFAULT_CONFIG = Path(__file__).resolve().parent / "sites.json"


def builtin() -> list[SiteAdapter]:
    """Adapters compiled into the package.

    Empty on purpose: sites are data (``sites.json``), not code. A site-specific
    Python adapter is only worth it when the token needs special extraction.
    """
    return []


def load_sites(path: str | Path | None = None) -> list[SiteAdapter]:
    sites = list(builtin())
    config = Path(path) if path else DEFAULT_CONFIG
    if not config.is_file():
        return sites
    try:
        payload = json.loads(config.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"sites.json unlesbar: {exc}") from exc
    entries = payload.get("sites") if isinstance(payload, dict) else payload
    if not isinstance(entries, list):
        raise ValueError("sites.json braucht eine Liste oder {sites:[...]}")
    known = {item.name for item in sites}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        adapter = SiteAdapter.from_config(entry)
        if adapter.name in known:
            sites = [item for item in sites if item.name != adapter.name]
        sites.append(adapter)
        known.add(adapter.name)
    return sites


def find(name: str, sites: list[SiteAdapter] | None = None) -> SiteAdapter:
    for adapter in sites or load_sites():
        if adapter.name == name:
            return adapter
    raise KeyError(f"unbekannte Seite {name!r}")
