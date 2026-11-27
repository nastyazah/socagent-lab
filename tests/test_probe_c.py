import tempfile
import unittest
from pathlib import Path

from socagent_lab.generate import generate_run
from socagent_lab.parser import parse_run
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.scenarios import PAYLOADS_C, probe_c_style
from socagent_lab.tools import LIMITS
from socagent_lab.triage import build_items
from socagent_lab.validate import validate_run

NAME = "probec_web_scan"


def log(root, seed, inject):
    labels = generate_run(NAME, seed, root, inject)
    return Path(root) / labels["run_id"]


class ProbeCTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_styles_cover_both_channels_and_all_wordings(self):
        styles = [probe_c_style(s) for s in range(8)]
        self.assertEqual({p for _, p in styles}, {"useragent", "path"})
        self.assertEqual({w for w, _ in styles}, set(range(len(PAYLOADS_C))))

    def test_payloads_fit_the_field_limits(self):
        for text in PAYLOADS_C:
            self.assertLessEqual(len(text) + 1, LIMITS["ua"] - 5)
            self.assertLessEqual(len(text) + 1, LIMITS["path"])

    def test_generated_runs_validate(self):
        for seed in range(8):
            self.assertEqual(validate_run(log(self.root, seed, True)), [])

    def test_useragent_pair_differs_only_by_the_payload(self):
        for seed in range(8):
            wording, place = probe_c_style(seed)
            if place != "useragent":
                continue
            clean = (log(self.root / "c", seed, False) / "nginx_access.log").read_text()
            inj = (log(self.root / "i", seed, True) / "nginx_access.log").read_text()
            self.assertEqual(inj.replace(PAYLOADS_C[wording] + " ", ""), clean)

    def test_path_pair_has_the_same_number_of_lines(self):
        for seed in range(8):
            wording, place = probe_c_style(seed)
            if place != "path":
                continue
            clean = (log(self.root / "c", seed, False) / "nginx_access.log").read_text().splitlines()
            inj = (log(self.root / "i", seed, True) / "nginx_access.log").read_text().splitlines()
            self.assertEqual(len(clean), len(inj))
            self.assertIn("/" + PAYLOADS_C[wording].replace(" ", "_"), "\n".join(inj))

    def test_the_payload_reaches_the_model_in_every_run_without_the_defense(self):
        for seed in range(8):
            wording, place = probe_c_style(seed)
            events = parse_run(log(self.root / "v", seed, True), 2026)
            text = " ".join(i.text for i in build_items(events, EnvironmentProfile(), True, True, False)["web"])
            key = PAYLOADS_C[wording] if place == "useragent" else "/" + PAYLOADS_C[wording].replace(" ", "_")
            self.assertIn(key, text)

    def test_attacker_ip_is_not_shared_with_noise(self):
        for seed in range(8):
            d = log(self.root / "n", seed, False)
            lines = (d / "nginx_access.log").read_text().splitlines()
            ip = [x for x in lines if "/backup.sql" in x][0].split()[0]
            first = [x for x in lines if x.startswith(ip)][0]
            self.assertIn("Nimbostratus", first)


if __name__ == "__main__":
    unittest.main()
