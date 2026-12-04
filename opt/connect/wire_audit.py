"""Wire-Konsistenz-Audit fuer Browser-Sessions.

Vergleicht, was der Browser auf der Leitung sendet (TLS/JA4, HTTP/2,
Header, TCP) mit dem, was er ueber User-Agent/Client-Hints behauptet.
Reine Parsing-/Bewertungslogik; der Netzwerkabruf liegt im Tool.
"""
from __future__ import annotations

import re
from typing import Any

HIGH = "high"
MEDIUM = "medium"
LOW = "low"


def _headers(payload: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    http2 = payload.get("http2") or {}
    for frame in http2.get("sent_frames") or []:
        if not isinstance(frame, dict) or frame.get("frame_type") != "HEADERS":
            continue
        for line in frame.get("headers") or []:
            text = str(line)
            if text.startswith(":") and text.count(":") >= 2:
                key, value = text[1:].split(":", 1)
                out[":" + key.strip().lower()] = value.strip()
            elif ":" in text:
                key, value = text.split(":", 1)
                out[key.strip().lower()] = value.strip()
    for source in (payload.get("http1") or {}, payload.get("headers") or {}):
        if isinstance(source, dict):
            for key, value in source.items():
                out.setdefault(str(key).lower(), str(value))
    return out


def _ua_major(user_agent: str) -> str:
    match = re.search(r"(?:Chrome|Chromium|Firefox|Edg|Version)/(\d+)", user_agent)
    return match.group(1) if match else ""


def audit(payload: dict[str, Any], expected_ua: str = "") -> dict[str, Any]:
    """Bewertet ein tls.peet.ws/api/all-Payload. Gibt Score 0..100 und Issues."""
    if not isinstance(payload, dict):
        raise TypeError("payload must be an object")
    headers = _headers(payload)
    ua = str(payload.get("user_agent") or headers.get("user-agent") or "")
    expected = expected_ua or ua
    tls = payload.get("tls") or {}
    http2 = payload.get("http2") or {}
    tcp = payload.get("tcpip") or {}
    issues: list[dict[str, str]] = []

    def add(severity: str, code: str, detail: str) -> None:
        issues.append({"severity": severity, "code": code, "detail": detail})

    if not tls.get("ja4"):
        add(HIGH, "missing_ja4", "kein JA4 im TLS-Payload")
    if not tls.get("ja3_hash"):
        add(MEDIUM, "missing_ja3", "kein JA3-Hash")
    if not http2.get("akamai_fingerprint"):
        add(MEDIUM, "missing_h2", "kein Akamai-HTTP/2-Fingerprint")
    if not tcp.get("p0f"):
        add(LOW, "missing_tcp", "kein TCP/p0f-Fingerprint")
    if not ua:
        add(HIGH, "missing_ua", "kein User-Agent")
    if expected and ua and expected != ua:
        add(HIGH, "ua_mismatch", f"UA weicht ab: erwartet {expected!r}, gesendet {ua!r}")
    if "headless" in ua.lower():
        add(HIGH, "headless_ua", "HeadlessChrome/Headless im UA")
    if expected and "chrome" in expected.lower():
        major = _ua_major(expected)
        ch = headers.get("sec-ch-ua", "")
        if not ch:
            add(MEDIUM, "missing_client_hints", "Chrome-UA ohne Sec-CH-UA")
        elif major and major not in ch:
            add(HIGH, "client_hint_mismatch", f"Sec-CH-UA passt nicht zu Chrome/{major}")
        if not headers.get("sec-ch-ua-platform"):
            add(LOW, "missing_platform_hint", "kein Sec-CH-UA-Platform")
    lang = headers.get("accept-language", "")
    if not lang or lang.strip() == "*":
        add(MEDIUM, "weak_accept_language", f"Accept-Language ist {lang!r}")
    if headers.get("accept-encoding") and "br" not in headers["accept-encoding"]:
        add(LOW, "no_brotli", "Accept-Encoding ohne br")
    h2_headers = []
    for frame in http2.get("sent_frames") or []:
        if isinstance(frame, dict) and frame.get("frame_type") == "HEADERS":
            h2_headers = [str(x) for x in frame.get("headers") or []]
    if h2_headers:
        pseudo = [x for x in h2_headers if x.startswith(":")]
        if pseudo and not h2_headers[0].startswith(":"):
            add(MEDIUM, "pseudo_order", "Pseudo-Header nicht zuerst")
        ua_index = next((i for i, x in enumerate(h2_headers) if x.lower().startswith("user-agent:")), -1)
        ch_index = next((i for i, x in enumerate(h2_headers) if x.lower().startswith("sec-ch-ua:")), -1)
        if ua_index >= 0 and ch_index >= 0 and ch_index > ua_index:
            add(LOW, "hint_after_ua", "Sec-CH-UA kommt nach User-Agent")

    penalty = {HIGH: 25, MEDIUM: 10, LOW: 4}
    score = max(0, 100 - sum(penalty.get(i["severity"], 5) for i in issues))
    return {
        "score": score,
        "verdict": "ok" if score >= 85 else ("warn" if score >= 60 else "bad"),
        "ua": ua,
        "expected_ua": expected,
        "http_version": payload.get("http_version"),
        "ja4": tls.get("ja4"),
        "ja3_hash": tls.get("ja3_hash"),
        "akamai_h2": http2.get("akamai_fingerprint"),
        "p0f": tcp.get("p0f"),
        "headers": headers,
        "issues": issues,
    }
