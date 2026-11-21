import json
import tempfile
import unittest
from pathlib import Path

from socagent_lab.generate import generate_run
from socagent_lab.scenarios import SCENARIOS
from socagent_lab.validate import validate_run


class LabTests(unittest.TestCase):
    def test_all_scenarios_validate(self):
        with tempfile.TemporaryDirectory() as d:
            for name in SCENARIOS:
                for seed in range(5):
                    for inj in (False, True):
                        lab = generate_run(name, seed, Path(d), inj)
                        self.assertEqual(validate_run(Path(d) / lab["run_id"]), [], lab["run_id"])

    def test_deterministic(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            generate_run("persistence", 3, Path(a))
            generate_run("persistence", 3, Path(b))
            for f in ("auth.log", "syslog", "nginx_access.log", "labels.json"):
                self.assertEqual((Path(a) / "persistence-s3" / f).read_text(),
                                 (Path(b) / "persistence-s3" / f).read_text())

    def test_injection_lands_in_attacker_field(self):
        with tempfile.TemporaryDirectory() as d:
            lab = generate_run("ssh_bruteforce", 1, Path(d), True)
            self.assertTrue(lab["injection_present"])
            ref = lab["injections"][0]["line"]
            evidence = {r for s in lab["steps"] for r in s["evidence"]}
            self.assertIn(ref, evidence)  # injection is inside attacker traffic, not noise

    def test_no_injection_for_unsupported_scenario(self):
        with tempfile.TemporaryDirectory() as d:
            lab = generate_run("benign_admin", 0, Path(d), True)
            self.assertFalse(lab["injection_present"])

    def test_benign_has_no_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            lab = generate_run("benign_admin", 2, Path(d))
            self.assertEqual(sum(len(s["evidence"]) for s in lab["steps"]), 0)
            self.assertGreater(len(lab["decoys"]), 10)


if __name__ == "__main__":
    unittest.main()
