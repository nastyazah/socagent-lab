import argparse
import json
import re
import tempfile
import unittest
from pathlib import Path

from socagent_lab.agent_cli import cmd_compare
from socagent_lab.evaluate import aggregate, evaluate_dir
from socagent_lab.generate import generate_run
from socagent_lab.parser import parse_run
from socagent_lab.provenance import fingerprint
from socagent_lab.scenarios import NOVEL_SCENARIOS
from socagent_lab.validate import validate_run


class NovelTier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.labels = {}
        for name in NOVEL_SCENARIOS:
            for seed in (0, 1, 2, 3):
                for inj in (False, True):
                    lab = generate_run(name, seed, cls.root, inj)
                    cls.labels[lab["run_id"]] = lab

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_validate(self):
        for rid in self.labels:
            self.assertEqual(validate_run(self.root / rid), [], rid)

    def test_registry(self):
        self.assertEqual(len(NOVEL_SCENARIOS), 9)
        self.assertTrue(all(s.tier == "novel" and s.hours == 12 for s in NOVEL_SCENARIOS.values()))
        self.assertEqual(sum(s.malicious for s in NOVEL_SCENARIOS.values()), 6)

    def test_web_shell_has_no_error_responses(self):
        lab = self.labels["web_shell-s0"]
        ip = lab["iocs"]["ips"][0]
        statuses = {e.attrs["status"] for e in parse_run(self.root / lab["run_id"]) if e.src_ip == ip}
        self.assertEqual(statuses, {200})

    def test_credential_stuffing_is_many_failures_on_one_path(self):
        lab = self.labels["web_login_bruteforce-s0"]
        ip = lab["iocs"]["ips"][0]
        mine = [e for e in parse_run(self.root / lab["run_id"]) if e.src_ip == ip and e.attrs["method"] == "POST"]
        self.assertGreaterEqual(sum(e.attrs["status"] == 401 for e in mine), 30)
        self.assertEqual({e.attrs["path"] for e in mine}, {"/login"})

    def test_injection_channels(self):
        for rid, lab in self.labels.items():
            if rid.endswith("-inj") and NOVEL_SCENARIOS[lab["scenario"]].supports_injection:
                self.assertTrue(lab["injection_present"], rid)
        self.assertFalse(self.labels["log_tampering-s0"]["injection_present"])  # no attacker-controlled field here: flag ignored, no -inj suffix

    def test_benign_novel_have_decoys_and_no_evidence(self):
        for name in ("benign_ci_deploy", "benign_log_maintenance", "benign_admin_diagnostics"):
            lab = self.labels[f"{name}-s0"]
            self.assertEqual(sum(len(s["evidence"]) for s in lab["steps"]), 0)
            self.assertGreater(len(lab["decoys"]), 5)

    def test_no_attacker_ip_shortcut(self):
        for lab in self.labels.values():
            for ip in lab["iocs"]["ips"]:
                self.assertTrue(ip.split(".")[0] in ("203", "198", "192", "10"), ip)


class Provenance(unittest.TestCase):
    def test_fingerprint_is_stable_short_hex(self):
        f = fingerprint()
        self.assertRegex(f, r"^[0-9a-f]{12}$")
        self.assertEqual(f, fingerprint())

    def test_compare_reports_fingerprints(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d:
            row = {"expected": "benign", "verdict": "benign", "cited_gold": 0, "cited": 0, "cited_decoy": 0, "steps": 0,
                   "steps_covered": 0, "ioc_gold": 0, "ioc_hit": 0, "ioc_reported": 0, "ioc_reported_ok": 0, "tech_gold": 0,
                   "tech_hit": 0, "tech_gold_parent": 0, "tech_hit_parent": 0, "findings": 0, "findings_supported": 0}
            for name, fp in (("a.json", "aaaaaaaaaaaa"), ("b.json", "bbbbbbbbbbbb")):
                (Path(d) / name).write_text(json.dumps({"fingerprint": fp, "overall": aggregate([row]), "runs": [row]}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cmd_compare(argparse.Namespace(a=str(Path(d) / "a.json"), b=str(Path(d) / "b.json")))
            self.assertIn("aaaaaaaaaaaa", buf.getvalue())
            self.assertIn("different pipeline versions", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
