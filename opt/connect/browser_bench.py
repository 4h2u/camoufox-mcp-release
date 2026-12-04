"""Browser-Detection-Benchmark: Signale erfassen und Regressionen vergleichen.

Kein Bypass, keine externe Suite: ein kleiner, deterministischer Signalkatalog
(WebDriver, Plugins, WebGL, Canvas, Sprachen, Hardware, Chrome-Objekte), der
sich als Baseline speichern und nach Camoufox-/OS-Updates vergleichen laesst.
"""
from __future__ import annotations

import json
from typing import Any

SIGNALS_JS = r"""(() => {
  const out = {};
  try {
    out.webdriver = navigator.webdriver;
    out.ua = navigator.userAgent;
    out.languages = Array.from(navigator.languages || []);
    out.platform = navigator.platform;
    out.plugins = navigator.plugins ? navigator.plugins.length : 0;
    out.hardwareConcurrency = navigator.hardwareConcurrency || 0;
    out.deviceMemory = navigator.deviceMemory || 0;
    out.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    out.touchPoints = navigator.maxTouchPoints || 0;
    out.chrome = typeof window.chrome === "object" && window.chrome !== null;
    out.screen = [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.colorDepth];
    out.outer = [window.outerWidth, window.outerHeight];
    out.inner = [window.innerWidth, window.innerHeight];
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (gl) {
      const ext = gl.getExtension("WEBGL_debug_renderer_info");
      out.webglVendor = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : "";
      out.webglRenderer = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : "";
    } else {
      out.webglVendor = ""; out.webglRenderer = "";
    }
    const c2 = document.createElement("canvas");
    c2.width = 240; c2.height = 60;
    const ctx = c2.getContext("2d");
    if (ctx) {
      ctx.textBaseline = "top"; ctx.font = "14px Arial";
      ctx.fillStyle = "#f60"; ctx.fillRect(10, 10, 100, 20);
      ctx.fillStyle = "#069"; ctx.fillText("camoufox-bench", 12, 12);
      out.canvas = c2.toDataURL().slice(-80);
    } else { out.canvas = ""; }
  } catch (e) { out.error = String(e); }
  return out;
})()"""

SUSPICIOUS_RENDERERS = ("swiftshader", "llvmpipe", "software", "mesa offscreen", "google inc.")
HEADLESS_MARKERS = ("headless", "phantom", "electron")


def _issue(code: str, severity: str, detail: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "detail": detail}


def score(signals: dict[str, Any]) -> dict[str, Any]:
    """Bewertet die Signale. 100 = unauffaellig, 0 = stark auffaellig."""
    if not isinstance(signals, dict):
        raise TypeError("signals must be an object")
    issues: list[dict[str, str]] = []
    if signals.get("error"):
        issues.append(_issue("eval_error", "high", str(signals["error"])))
    if signals.get("webdriver") is True:
        issues.append(_issue("webdriver", "high", "navigator.webdriver ist true"))
    ua = str(signals.get("ua") or "")
    if not ua:
        issues.append(_issue("missing_ua", "high", "kein User-Agent"))
    if any(m in ua.lower() for m in HEADLESS_MARKERS):
        issues.append(_issue("headless_ua", "high", f"UA enthaelt Headless-Marker: {ua}"))
    if not signals.get("languages"):
        issues.append(_issue("no_languages", "medium", "navigator.languages ist leer"))
    if not signals.get("platform"):
        issues.append(_issue("no_platform", "low", "navigator.platform ist leer"))
    plugins = signals.get("plugins")
    if plugins == 0:
        issues.append(_issue("no_plugins", "medium", "navigator.plugins.length ist 0"))
    hw = signals.get("hardwareConcurrency")
    if not isinstance(hw, int) or hw <= 0:
        issues.append(_issue("no_cores", "low", "hardwareConcurrency fehlt/0"))
    tz = str(signals.get("timezone") or "")
    if not tz:
        issues.append(_issue("no_timezone", "medium", "keine IANA-Zeitzone"))
    renderer = str(signals.get("webglRenderer") or "").lower()
    vendor = str(signals.get("webglVendor") or "").lower()
    if not renderer:
        issues.append(_issue("no_webgl", "medium", "kein WebGL-Renderer"))
    elif any(s in renderer for s in SUSPICIOUS_RENDERERS) or "google inc." in vendor:
        issues.append(_issue("software_webgl", "high", f"WebGL wirkt softwarebasiert: {vendor}/{renderer}"))
    if not signals.get("canvas"):
        issues.append(_issue("no_canvas", "medium", "Canvas-Hash fehlt"))
    if "chrome" in ua.lower() and not signals.get("chrome"):
        issues.append(_issue("no_chrome_object", "medium", "Chrome-UA ohne window.chrome"))
    if signals.get("touchPoints") == 0 and "mobile" in ua.lower():
        issues.append(_issue("mobile_no_touch", "medium", "Mobile-UA ohne Touch-Punkte"))
    penalty = {"high": 25, "medium": 10, "low": 4}
    value = max(0, 100 - sum(penalty.get(i["severity"], 5) for i in issues))
    return {"score": value, "verdict": "ok" if value >= 85 else ("warn" if value >= 60 else "bad"),
            "issues": issues, "signals": signals}


def compare(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Vergleicht zwei Benchmarks; meldet Score-Delta und geaenderte Signale."""
    b = baseline.get("signals") or {}
    c = current.get("signals") or {}
    keys = sorted(set(b) | set(c))
    changed = {k: {"before": b.get(k), "after": c.get(k)} for k in keys if b.get(k) != c.get(k)}
    delta = int(current.get("score", 0)) - int(baseline.get("score", 0))
    return {"score_before": baseline.get("score"), "score_after": current.get("score"),
            "delta": delta, "changed": changed, "regression": delta < -5}


def load(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("benchmark file must contain an object")
    return data
