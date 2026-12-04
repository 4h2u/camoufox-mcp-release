"""Proxy-Reputation: Parsing + Risikobewertung, optional Netzwerkabfrage."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit


def parse_proxy(raw: str) -> dict[str, Any]:
    if not raw or not isinstance(raw, str):
        raise ValueError("proxy must be a non-empty string")
    text = raw.strip()
    if "://" not in text:
        text = "http://" + text
    parts = urlsplit(text)
    if not parts.hostname or not parts.port:
        raise ValueError("proxy needs host:port")
    return {"scheme": parts.scheme or "http", "host": parts.hostname,
            "port": int(parts.port), "username": parts.username or "",
            "password": parts.password or ""}


def assess(info: dict[str, Any]) -> dict[str, Any]:
    """Bewertet ip-api.com-Felder (proxy, hosting, as, country, city)."""
    if not isinstance(info, dict):
        raise TypeError("info must be an object")
    issues = []
    if info.get("proxy"):
        issues.append({"code": "proxy_flag", "severity": "high", "detail": "IP ist als Proxy markiert"})
    if info.get("hosting"):
        issues.append({"code": "hosting", "severity": "high", "detail": "Datacenter/Hosting-IP"})
    if info.get("mobile"):
        issues.append({"code": "mobile", "severity": "low", "detail": "Mobile Carrier IP"})
    asn = str(info.get("as") or "")
    if any(x in asn.lower() for x in ("vpn", "proxy", "hosting", "cloud", "digitalocean", "ovh")):
        issues.append({"code": "asn", "severity": "medium", "detail": f"ASN wirkt untypisch: {asn}"})
    score = max(0, 100 - sum({"high": 35, "medium": 15, "low": 5}.get(i["severity"], 5) for i in issues))
    return {"ip": info.get("query") or info.get("ip") or "", "country": info.get("country"),
            "city": info.get("city"), "asn": asn, "score": score,
            "verdict": "clean" if score >= 80 else ("warn" if score >= 50 else "dirty"),
            "issues": issues}
