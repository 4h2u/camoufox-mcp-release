import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "opt" / "connect"))
import wire_audit as W

def payload(**over):
    base = {
        "http_version": "h2", "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/154.0.0.0",
        "tls": {"ja4": "t13d1516h2_abc", "ja3_hash": "abc"},
        "http2": {"akamai_fingerprint": "2:0;4:262144|...",
                  "sent_frames": [{"frame_type": "HEADERS", "headers": [
                      ":authority: x", ":method: GET", ":path: /", ":scheme: https",
                      "sec-ch-ua: \"Chromium\";v=\"154\"", "sec-ch-ua-platform: \"Linux\"",
                      "user-agent: Mozilla/5.0 Chrome/154.0.0.0", "accept-language: de-AT",
                      "accept-encoding: br, gzip"]}]},
        "tcpip": {"p0f": "4:64+?:0:1400:64240,10:mss"},
    }
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict): base[k] = {**base[k], **v}
        else: base[k] = v
    return base

class WireAuditTests(unittest.TestCase):
    def test_good_payload(self):
        r = W.audit(payload())
        self.assertGreaterEqual(r["score"], 85)
        self.assertEqual(r["verdict"], "ok")
        self.assertEqual(r["issues"], [])

    def test_ua_mismatch_and_headless(self):
        r = W.audit(payload(user_agent="HeadlessChrome/154"), "Mozilla/5.0 Chrome/154")
        codes = {i["code"] for i in r["issues"]}
        self.assertIn("ua_mismatch", codes); self.assertIn("headless_ua", codes)
        self.assertLess(r["score"], 60)

    def test_missing_client_hints(self):
        p = payload()
        p["http2"]["sent_frames"][0]["headers"] = [x for x in p["http2"]["sent_frames"][0]["headers"] if not x.startswith("sec-ch-ua")]
        r = W.audit(p)
        self.assertIn("missing_client_hints", {i["code"] for i in r["issues"]})

    def test_missing_tls(self):
        r = W.audit({"user_agent": "Firefox/140", "tls": {}, "http2": {}, "tcpip": {}}, "Firefox/140")
        codes = {i["code"] for i in r["issues"]}
        self.assertTrue({"missing_ja4", "missing_h2", "missing_tcp"} <= codes)

if __name__ == "__main__": unittest.main()
