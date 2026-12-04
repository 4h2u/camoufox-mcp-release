import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "opt" / "connect"))
import api_recipe as A

ENTRIES = [
 {"url":"https://x.test/api/items?page=1","resource_type":"xhr","content_type":"application/json","method":"GET","status":200,"size":100},
 {"url":"https://x.test/api/items?page=2","resource_type":"fetch","content_type":"application/json; charset=utf-8","method":"GET","status":200,"size":120},
 {"url":"https://x.test/static/app.js","resource_type":"script","content_type":"application/javascript","method":"GET","status":200,"size":9},
 {"url":"https://other.test/api/items","resource_type":"xhr","content_type":"application/json","method":"GET","status":200,"size":1},
 {"url":"https://x.test/api/items","resource_type":"fetch","content_type":"application/json","method":"POST","status":201,"size":50},
]
class ApiRecipeTests(unittest.TestCase):
    def test_groups_same_origin(self):
        r = A.recipes(ENTRIES, "https://x.test")
        self.assertEqual([x["recipe"] for x in r], ["GET /api/items", "POST /api/items"])
        self.assertEqual(r[0]["count"], 2); self.assertEqual(r[0]["statuses"], [200])
        self.assertTrue(all("other.test" not in x["recipe"] for x in r))
    def test_limit(self):
        self.assertEqual(len(A.recipes(ENTRIES, "https://x.test", limit=1)), 1)

if __name__ == "__main__": unittest.main()
