import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "opt" / "connect"))
import resource_preset as R

class PresetTests(unittest.TestCase):
    def test_data_only(self):
        p = R.policy("data-only", {"allowed_origins": ["https://x"], "block_resources": ["media"]})
        self.assertEqual(p["allowed_origins"], ["https://x"])
        self.assertEqual(p["block_resources"], ["media", "font", "image"])
    def test_unknown(self):
        with self.assertRaises(ValueError): R.policy("nope")
    def test_explain(self):
        self.assertEqual(R.explain("no-fonts")["blocks"], ["font"])

if __name__ == "__main__": unittest.main()
