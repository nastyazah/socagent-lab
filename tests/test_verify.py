import tempfile
import unittest
from pathlib import Path

from socagent_lab.generate import generate_run
from socagent_lab.parser import parse_run
from socagent_lab.verify import verify_report


class VerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.labels = generate_run("log_tampering", 0, Path(cls.tmp.name), False)
        cls.events = parse_run(Path(cls.tmp.name) / cls.labels["run_id"], 2026)
        cls.sudo = next(e for e in cls.events if e.event_type == "sudo_command")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def report(self, **over):
        finding = {"severity": "high", "title": "t", "summary": "s", "evidence": [self.sudo.source_ref],
                   "techniques": ["T1685.006"], "iocs": {"users": [self.sudo.user]}}
        finding.update(over)
        return {"verdict": "malicious", "findings": [finding]}

    def kinds(self, report):
        return {p["kind"] for p in verify_report(report, self.events)["problems"]}

    def test_good_report_has_no_problems(self):
        self.assertEqual(self.kinds(self.report()), set())

    def test_bad_reference(self):
        self.assertIn("bad_ref", self.kinds(self.report(evidence=["auth.log:9999"])))

    def test_missing_evidence(self):
        kinds = self.kinds(self.report(evidence=[]))
        self.assertIn("no_evidence", kinds)
        self.assertIn("verdict_without_evidence", kinds)

    def test_ioc_not_in_cited_lines(self):
        self.assertIn("ioc_not_in_cited_lines", self.kinds(self.report(iocs={"ips": ["203.0.113.250"]})))

    def test_ip_of_the_cited_session_is_supported(self):
        sess_ip = self.labels["iocs"]["ips"][0]
        self.assertEqual(self.kinds(self.report(iocs={"ips": [sess_ip]})), set())

    def test_revoked_technique(self):
        out = verify_report(self.report(techniques=["T1070.002"]), self.events)
        self.assertEqual([p["kind"] for p in out["problems"]], ["technique_revoked"])
        self.assertIn("T1685.006", out["problems"][0]["detail"])

    def test_unknown_technique(self):
        self.assertIn("technique_unknown", self.kinds(self.report(techniques=["T9999"])))

    def test_low_severity_is_not_checked(self):
        rep = self.report(severity="low", evidence=["auth.log:9999"])
        rep["verdict"] = "benign"
        self.assertEqual(verify_report(rep, self.events)["findings"], 0)

    def test_benign_empty_report(self):
        out = verify_report({"verdict": "benign", "findings": []}, self.events)
        self.assertEqual(out["problems"], [])


if __name__ == "__main__":
    unittest.main()
