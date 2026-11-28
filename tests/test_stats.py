import json
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from socagent_lab.agent_cli import cmd_compare
from socagent_lab.evaluate import wilson


class WilsonTests(unittest.TestCase):
    def test_empty_sample_has_no_interval(self):
        self.assertIsNone(wilson(0, 0))

    def test_known_values(self):
        lo, hi = wilson(8, 12)            # the 8/12 case quoted in the README: about 39-86%
        self.assertAlmostEqual(lo, 0.391, places=2)
        self.assertAlmostEqual(hi, 0.863, places=2)
        lo, hi = wilson(5, 10)
        self.assertAlmostEqual(lo, 0.237, places=2)
        self.assertAlmostEqual(hi, 0.763, places=2)

    def test_bounds_stay_inside_0_1_and_shrink_with_n(self):
        lo, hi = wilson(10, 10)
        self.assertLessEqual(hi, 1.0)
        self.assertGreater(lo, 0.65)
        w = lambda k, n: wilson(k, n)[1] - wilson(k, n)[0]
        self.assertGreater(w(5, 10), w(50, 100))


class CompareOutputTests(unittest.TestCase):
    def test_compare_prints_intervals_with_n(self):
        d = Path(tempfile.mkdtemp())
        base = {"scenario": "s", "cited": 0, "cited_gold": 0, "cited_decoy": 0, "findings": 0, "findings_supported": 0,
                "steps": 1, "steps_covered": 0, "ioc_gold": 0, "ioc_hit": 0, "ioc_reported": 0, "ioc_reported_ok": 0,
                "tech_gold": 0, "tech_hit": 0, "tech_gold_parent": 0, "tech_hit_parent": 0}
        runs = [{**base, "run_id": f"x-s{i}", "expected": "malicious", "verdict": "malicious" if i < 3 else "benign"}
                for i in range(6)] + [{**base, "run_id": f"b-s{i}", "expected": "benign", "verdict": "benign"}
                                      for i in range(4)]
        for name in ("a", "b"):
            (d / f"{name}.json").write_text(json.dumps({"runs": runs, "overall": {}}), encoding="utf-8")
        out = StringIO()
        with redirect_stdout(out):
            cmd_compare(Namespace(a=str(d / "a.json"), b=str(d / "b.json"), common=False))
        text = out.getvalue()
        self.assertIn("95% Wilson", text)
        self.assertIn("(n=6)", text)      # 6 attack runs
        self.assertIn("(n=4)", text)      # 4 benign runs


if __name__ == "__main__":
    unittest.main()
