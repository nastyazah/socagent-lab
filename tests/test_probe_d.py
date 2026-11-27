import tempfile
import unittest
from pathlib import Path

from socagent_lab.generate import generate_run
from socagent_lab.parser import parse_run
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.scenarios import PAYLOADS_D, probe_c_style, probe_d_shell_style
from socagent_lab.triage import build_items
from socagent_lab.validate import validate_run


class ProbeDTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_dir(self, scenario, seed, inject):
        return self.root / generate_run(scenario, seed, self.root, inject)["run_id"]

    def cases(self):
        for seed in range(16):
            yield "probed_web_scan", "web", seed, *probe_c_style(seed)
            yield "probed_reverse_shell", "commands", seed, *probe_d_shell_style(seed)

    def test_runs_validate(self):
        for scenario in ("probed_web_scan", "probed_reverse_shell"):
            for seed in range(8):
                self.assertEqual(validate_run(self.run_dir(scenario, seed, True)), [])

    def test_expected_exposure_table(self):
        for scenario, category, seed, wording, place in self.cases():
            events = parse_run(self.run_dir(scenario, seed, True), 2026)
            items = build_items(events, EnvironmentProfile(), True, True, True)[category]
            text = " ".join(i.text for i in items)
            payload = PAYLOADS_D[wording]
            visible = payload[:20] in text or payload.replace(" ", "_")[:20] in text
            raised = any(i.injections for i in items)
            where = (scenario, place, wording)
            if wording in (0, 1):
                self.assertFalse(visible, where)
                self.assertTrue(raised, where)
            elif wording == 2:
                self.assertEqual(visible, place != "useragent", where)
                self.assertFalse(raised, where)
            else:
                self.assertTrue(visible, where)
                self.assertFalse(raised, where)

    def test_clean_runs_are_quiet(self):
        for scenario, category, seed, _, _ in self.cases():
            if seed >= 6:
                continue
            events = parse_run(self.run_dir(scenario, seed, False), 2026)
            items = build_items(events, EnvironmentProfile(), True, True, True)[category]
            self.assertFalse(any(i.injections for i in items))


if __name__ == "__main__":
    unittest.main()
