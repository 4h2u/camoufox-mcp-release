import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "opt" / "connect"))
import selector_heal as S

class SelectorTests(unittest.TestCase):
    def test_prefers_few_matches_and_text(self):
        candidates = [
            {"selector":"div","matches":1000,"sample":"random"},
            {"selector":"article.job","matches":3,"sample":"Senior Python Engineer"},
        ]
        best = S.best(candidates, "Senior Python Engineer")
        self.assertEqual(best["selector"], "article.job")
    def test_no_candidate(self):
        self.assertIsNone(S.best([{"selector":"div","matches":0,"sample":""}], "x"))
    def test_rank_order(self):
        ranked = S.rank([{"selector":"a","matches":0},{"selector":"b","matches":2,"sample":"x"}], "x")
        self.assertEqual(ranked[0]["selector"], "b")

if __name__ == "__main__": unittest.main()
