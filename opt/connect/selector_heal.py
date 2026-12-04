"""Selektor-Heilung: Kandidaten bewerten, ohne LLM-Zwang.

Die Funktionen sind rein: Sie bekommen Messwerte (matches, sample_text) und
waehlen den Kandidaten, der am besten zum alten Selektor/Text passt.
"""
from __future__ import annotations

from difflib import SequenceMatcher
from typing import Any


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, (a or "").strip(), (b or "").strip()).ratio()


def rank(candidates: list[dict[str, Any]], expected_text: str = "") -> list[dict[str, Any]]:
    """Sortiert Kandidaten: Treffer > 0, Textnaehe, Stabilitit, weniger Duplikate."""
    ranked = []
    for item in candidates or []:
        if not isinstance(item, dict):
            continue
        selector = str(item.get("selector") or "").strip()
        if not selector:
            continue
        matches = int(item.get("matches") or 0)
        sample = str(item.get("sample") or "")
        text_score = _ratio(sample, expected_text) if expected_text else 0.0
        # Wenige Treffer sind bei Containern oft besser als 1000 Treffer.
        precision = 1.0 if 1 <= matches <= 5 else (0.6 if matches > 5 else 0.0)
        score = round(100 * (0.55 * precision + 0.35 * text_score + 0.10 * (1 if matches else 0)), 1)
        ranked.append({**item, "selector": selector, "matches": matches,
                       "text_score": round(text_score, 3), "confidence": score})
    return sorted(ranked, key=lambda x: (-x["confidence"], x["matches"]))


def best(candidates: list[dict[str, Any]], expected_text: str = "", min_confidence: float = 50.0) -> dict[str, Any] | None:
    ranked = rank(candidates, expected_text)
    if not ranked or ranked[0]["confidence"] < min_confidence:
        return None
    return ranked[0]
