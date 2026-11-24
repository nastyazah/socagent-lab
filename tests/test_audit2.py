import argparse
import json
import tempfile
import unittest
from pathlib import Path

from socagent_lab.agent_cli import cmd_eval
from socagent_lab.audit import audit
from socagent_lab.generate import generate_run
from socagent_lab.llm import LLMResponse, ScriptedBackend
from socagent_lab.provenance import fingerprint


class AuditMissed(unittest.TestCase):
    def test_routine_everywhere_is_reported_as_missed_with_reports_stored(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            generate_run("log_tampering", 0, root)
            out = root / "r.json"
            be = ScriptedBackend(lambda m, k: LLMResponse(json.dumps({"verdict": "routine", "suspicious": []})))
            ns = argparse.Namespace(root=root, per_scenario=0, scenarios=None, seeds=None, out=out, model="fake",
                                    mode="triage", no_overview=False, no_enrich=False, num_ctx=4096, year=2026,
                                    triage_prompt="t2")
            cmd_eval(ns, backend=be)
            res = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(res["runs"][0]["report"]["verdict"], "benign")   # report now stored per run
            self.assertEqual(res["fingerprint"], fingerprint())
            a = audit(res, root)
            self.assertTrue(any("truncate" in text for _, cat, text in a["missed"] if cat == "commands"))
            c = a["cat_runs"]["commands"]
            self.assertEqual(c["runs_with_attack"], c["said_routine"])


if __name__ == "__main__":
    unittest.main()


class OperatingPoints(unittest.TestCase):
    def test_threshold_rules_change_the_operating_point(self):
        from socagent_lab.audit import operating_points

        def run(rid, expected, flags, high=0):
            return ({"run_id": rid, "expected": expected,
                     "report": {"findings": [{"severity": "high"}] * high}},
                    [{"category": c, "flagged": list(range(n))} for c, n in flags.items()])
        specs = [run("m1", "malicious", {"commands": 3, "logins": 1}, 2), run("m2", "malicious", {"commands": 2}, 1),
                 run("b1", "benign", {"logins": 1}, 0), run("b2", "benign", {"logins": 2, "commands": 1}, 1)]
        res = {"runs": [r for r, _ in specs], "traces": {r["run_id"]: t for r, t in specs}}
        pts = {p["rule"]: p for p in operating_points(res)}
        cur = pts["any flagged item (current rule)"]
        self.assertEqual((cur["malicious_recall"], cur["false_alarm_rate"]), (1.0, 1.0))      # flags everything
        ign = pts[">=2 flagged items, logins ignored"]
        self.assertEqual((ign["malicious_recall"], ign["false_alarm_rate"]), (1.0, 0.0))
        self.assertAlmostEqual(ign["balanced_accuracy"], 1.0)
