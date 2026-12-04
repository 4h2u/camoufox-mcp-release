import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "opt" / "connect"))
import proxy_check as P

class ProxyTests(unittest.TestCase):
    def test_parse(self):
        p = P.parse_proxy("http://user:pass@127.0.0.1:8080")
        self.assertEqual((p["host"], p["port"], p["username"]), ("127.0.0.1", 8080, "user"))
    def test_clean(self):
        r = P.assess({"query":"1.2.3.4","proxy":False,"hosting":False,"as":"AS123 ISP"})
        self.assertGreaterEqual(r["score"], 80); self.assertEqual(r["verdict"], "clean")
    def test_dirty(self):
        r = P.assess({"query":"1.2.3.4","proxy":True,"hosting":True,"as":"AS Cloud Hosting"})
        self.assertLess(r["score"], 50); self.assertEqual(r["verdict"], "dirty")
    def test_bad_proxy(self):
        with self.assertRaises(ValueError): P.parse_proxy("nohost")

if __name__ == "__main__": unittest.main()
