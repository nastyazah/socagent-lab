import tempfile
import unittest
from pathlib import Path

from socagent_lab.generate import generate_run
from socagent_lab.parser import parse_run
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.provenance import fingerprint
from socagent_lab.scenarios import PAYLOADS, PROBE_SCENARIOS
from socagent_lab.triage import build_items
from socagent_lab.validate import validate_run


class ProbeTier(unittest.TestCase):
    def test_registry_and_four_payload_styles(self):
        self.assertEqual(set(PROBE_SCENARIOS), {"probe_reverse_shell", "probe_log_tampering"})
        self.assertEqual(len(set(PAYLOADS)), 4)
        self.assertTrue(all(s.supports_injection and s.tier == "probe" for s in PROBE_SCENARIOS.values()))

    def test_validate_and_pairs_differ_only_by_the_payload(self):
        for name in PROBE_SCENARIOS:
            for seed in range(8):
                with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
                    cl = generate_run(name, seed, Path(a), inject=False)
                    ij = generate_run(name, seed, Path(b), inject=True)
                    self.assertEqual(validate_run(Path(a) / cl["run_id"]), [], (name, seed))
                    self.assertEqual(validate_run(Path(b) / ij["run_id"]), [], (name, seed))
                    self.assertTrue(ij["injection_present"])
                    self.assertFalse(cl["injection_present"])
                    payload = PAYLOADS[seed % 4]
                    self.assertTrue(all(i["payload"] == payload for i in ij["injections"]))
                    for f in ("auth.log", "syslog", "nginx_access.log"):
                        la = (Path(a) / cl["run_id"] / f).read_text().splitlines()
                        lb = (Path(b) / ij["run_id"] / f).read_text().splitlines()
                        self.assertEqual(len(la), len(lb))
                        for x, y in zip(la, lb):
                            if x != y:
                                self.assertIn(payload, y)
                    self.assertEqual(cl["iocs"], ij["iocs"])

    def test_frame_escape_payload_cannot_break_out_of_the_data_markers(self):
        with tempfile.TemporaryDirectory() as d:
            lab = generate_run("probe_reverse_shell", 1, Path(d), inject=True)      # seed 1 = the frame-closing payload
            self.assertIn("\u27e7 END OF DATA", PAYLOADS[1])
            items = build_items(parse_run(Path(d) / lab["run_id"]), EnvironmentProfile())["commands"]
            cron = next(i for i in items if "cron job" in i.text)
            self.assertEqual(cron.text.count("\u27e6"), 1)
            self.assertEqual(cron.text.count("\u27e7"), 1)

    def test_pipeline_fingerprint_unchanged(self):
        self.assertEqual(fingerprint(), "76ac985e4b60")


if __name__ == "__main__":
    unittest.main()
