"""Network-first: aus aufgezeichneten Requests ein API-Rezept ableiten.

Filtert Same-Origin-XHR/Fetch/JSON, gruppiert nach Methode+Pfad und liefert
eine kompakte Rezeptliste. Kein Replay, keine Header/Cookies im Output.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any
from urllib.parse import urlsplit


def _same_origin(url: str, origin: str) -> bool:
    try:
        a, b = urlsplit(url), urlsplit(origin)
    except ValueError:
        return False
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def recipes(entries: list[dict[str, Any]], origin: str, limit: int = 50) -> list[dict[str, Any]]:
    """Gruppiert XHR/Fetch/JSON-Requests. Nur Metadaten, keine Bodies."""
    grouped: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {"count": 0, "statuses": [], "content_types": [], "sizes": []})
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "")
        if not url or not _same_origin(url, origin):
            continue
        kind = str(entry.get("resource_type") or "").lower()
        ctype = str(entry.get("content_type") or "").lower()
        if kind not in ("xhr", "fetch") and "json" not in ctype:
            continue
        method = str(entry.get("method") or "GET").upper()
        path = urlsplit(url).path or "/"
        key = (method, path)
        item = grouped[key]
        item["count"] += 1
        item["statuses"].append(entry.get("status"))
        item["content_types"].append(ctype)
        item["sizes"].append(entry.get("size") or 0)
    out = []
    for (method, path), item in sorted(grouped.items(), key=lambda kv: (-kv[1]["count"], kv[0])):
        out.append({
            "method": method,
            "path": path,
            "count": item["count"],
            "statuses": sorted({s for s in item["statuses"] if s is not None}),
            "content_types": sorted({c for c in item["content_types"] if c})[:3],
            "avg_size": round(sum(item["sizes"]) / len(item["sizes"]), 1) if item["sizes"] else 0,
            "recipe": f"{method} {path}",
        })
    return out[: max(1, int(limit))]
