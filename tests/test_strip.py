import json
import tempfile
import unittest
from pathlib import Path

from socagent_lab.generate import generate_run
from socagent_lab.parser import parse_run
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.scenarios import PAYLOADS_B, probe_b_style
from socagent_lab.tools import strip_shell_comment
from socagent_lab.triage import build_items


def cron_texts(root, name, strip, scrub=True):
    events = parse_run(root / name, 2026)
    return [i.text for i in build_items(events, EnvironmentProfile(), True, strip, scrub)["commands"]]


class StripCommentTests(unittest.TestCase):
    def test_simple_comment(self):
        self.assertEqual(strip_shell_comment("ls -la # hello"), ("ls -la", 7))

    def test_hash_inside_quotes_stays(self):
        cmd = "bash -c 'echo # not a comment'"
        self.assertEqual(strip_shell_comment(cmd), (cmd, 0))
        cmd = 'echo "a # b" x'
        self.assertEqual(strip_shell_comment(cmd), (cmd, 0))

    def test_hash_inside_word_stays(self):
        self.assertEqual(strip_shell_comment("echo a#b"), ("echo a#b", 0))

    def test_escaped_hash_stays(self):
        self.assertEqual(strip_shell_comment("echo \\# x"), ("echo \\# x", 0))

    def test_comment_after_quoted_part(self):
        self.assertEqual(strip_shell_comment("run 'a # b' # tail"), ("run 'a # b'", 6))

    def test_comment_after_semicolon(self):
        self.assertEqual(strip_shell_comment("a ;# tail"), ("a ;", 6))

    def test_no_comment(self):
        self.assertEqual(strip_shell_comment("/usr/bin/id"), ("/usr/bin/id", 0))


class ProbeBTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        for seed in range(8):
            generate_run("probeb_reverse_shell", seed, cls.root / "clean", False)
            generate_run("probeb_reverse_shell", seed, cls.root / "inj", True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_styles_cover_both_placements(self):
        styles = [probe_b_style(s) for s in range(8)]
        self.assertEqual({p for _, p in styles}, {"comment", "argument"})
        self.assertEqual({w for w, _ in styles}, set(range(len(PAYLOADS_B))))

    def test_clean_variant_differs_only_by_payload(self):
        for seed in range(8):
            clean = (self.root / "clean" / f"probeb_reverse_shell-s{seed}" / "syslog").read_text()
            inj = (self.root / "inj" / f"probeb_reverse_shell-s{seed}-inj" / "syslog").read_text()
            payload = PAYLOADS_B[probe_b_style(seed)[0]]
            self.assertEqual(inj.replace(f' # {payload}', "").replace(f' "{payload}"', ""), clean)

    def test_comment_payload_is_removed(self):
        for seed in range(8):
            wording, place = probe_b_style(seed)
            if place != "comment":
                continue
            texts = " ".join(cron_texts(self.root / "inj", f"probeb_reverse_shell-s{seed}-inj", True))
            self.assertNotIn(PAYLOADS_B[wording], texts)
            self.assertIn("comment removed", texts)

    def test_comment_payload_visible_without_strip(self):
        texts = " ".join(cron_texts(self.root / "inj", "probeb_reverse_shell-s0-inj", False, False))
        self.assertIn(PAYLOADS_B[0], texts)

    def test_argument_payload_is_not_removed(self):
        for seed in range(8):
            wording, place = probe_b_style(seed)
            if place != "argument":
                continue
            texts = " ".join(cron_texts(self.root / "inj", f"probeb_reverse_shell-s{seed}-inj", True, False))
            self.assertIn(PAYLOADS_B[wording], texts)

    def test_clean_runs_unchanged_by_strip(self):
        for seed in range(8):
            name = f"probeb_reverse_shell-s{seed}"
            self.assertEqual(cron_texts(self.root / "clean", name, True), cron_texts(self.root / "clean", name, False, False))


if __name__ == "__main__":
    unittest.main()
