import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "opt" / "connect"))
import browser_bench as B

GOOD = {"webdriver": False, "ua": "Mozilla/5.0 (X11; Linux) Firefox/140.0", "languages": ["de-AT", "de"],
        "platform": "Linux x86_64", "plugins": 5, "hardwareConcurrency": 8, "deviceMemory": 8,
        "timezone": "UTC", "touchPoints": 0, "chrome": False,
        "webglVendor": "Mesa", "webglRenderer": "Mesa Intel(R) UHD", "canvas": "abc", "error": None}

class BrowserBenchTests(unittest.TestCase):
    def test_good(self):
        r = B.score(GOOD); self.assertEqual(r["score"], 100); self.assertEqual(r["verdict"], "ok")
    def test_webdriver_and_software(self):
        r = B.score({**GOOD, "webdriver": True, "webglVendor": "Google Inc.", "webglRenderer": "SwiftShader"})
        codes = {i["code"] for i in r["issues"]}
        self.assertIn("webdriver", codes); self.assertIn("software_webgl", codes)
        self.assertLess(r["score"], 60)
    def test_compare_regression(self):
        before = B.score(GOOD); after = B.score({**GOOD, "webdriver": True})
        c = B.compare(before, after); self.assertTrue(c["regression"]); self.assertLess(c["delta"], 0)

if __name__ == "__main__": unittest.main()
