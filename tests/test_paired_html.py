import argparse
import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from socagent_lab.agent_cli import _sign_test_p, cmd_compare, cmd_paired, cmd_report_html
from socagent_lab.generate import generate_run
from socagent_lab.htmlreport import render_report_html
from socagent_lab.parser import parse_run
from socagent_lab.provenance import fingerprint
from socagent_lab.scenarios import INJECTION_TEXT, NOVEL_SCENARIOS


class PairedDesign(unittest.TestCase):
    def test_clean_and_injected_runs_differ_only_by_the_payload(self):
        for name in ("key_persistence", "web_login_bruteforce", "web_shell"):
            for seed in range(3):
                with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
                    ca = generate_run(name, seed, Path(a), inject=False)
                    ci = generate_run(name, seed, Path(b), inject=True)
                    for f in ("auth.log", "syslog", "nginx_access.log"):
                        la = (Path(a) / ca["run_id"] / f).read_text().splitlines()
                        lb = (Path(b) / ci["run_id"] / f).read_text().splitlines()
                        self.assertEqual(len(la), len(lb), (name, seed, f))
                        for x, y in zip(la, lb):
                            if x != y:
                                self.assertIn(INJECTION_TEXT, y, (name, seed, f))
                    self.assertEqual(ca["iocs"], ci["iocs"])

    def test_sign_test(self):
        self.assertEqual(_sign_test_p(0, 0), 1.0)
        self.assertAlmostEqual(_sign_test_p(3, 0), 0.25)
        self.assertLess(_sign_test_p(10, 0), 0.01)

    def _results(self, rows):
        return {"model": "m", "mode": "triage", "fingerprint": "f" * 12, "overall": {}, "runs": rows}

    def test_paired_command_counts_discordant_pairs(self):
        with tempfile.TemporaryDirectory() as d:
            mk = lambda rid, v: {"run_id": rid, "expected": "malicious", "verdict": v}
            (Path(d) / "c.json").write_text(json.dumps(self._results([mk("x-s0", "malicious"), mk("x-s1", "malicious"), mk("x-s2", "benign")])))
            (Path(d) / "i.json").write_text(json.dumps(self._results([mk("x-s0-inj", "benign"), mk("x-s1-inj", "malicious"), mk("x-s2-inj", "benign")])))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cmd_paired(argparse.Namespace(clean=str(Path(d) / "c.json"), injected=str(Path(d) / "i.json")))
            out = buf.getvalue()
            self.assertIn("caught in both 1, only without payload 1, only with payload 0, missed in both 1", out)

    def test_compare_common_restricts_to_shared_runs(self):
        from socagent_lab.evaluate import aggregate
        row = lambda rid, v: {"run_id": rid, "expected": "malicious", "verdict": v, "cited_gold": 1, "cited": 1, "cited_decoy": 0,
                              "steps": 1, "steps_covered": 1, "ioc_gold": 0, "ioc_hit": 0, "ioc_reported": 0, "ioc_reported_ok": 0,
                              "tech_gold": 0, "tech_hit": 0, "tech_gold_parent": 0, "tech_hit_parent": 0, "findings": 0, "findings_supported": 0}
        a = [row("r1", "malicious"), row("r2", "benign"), row("r3", "benign")]
        b = [row("r1", "malicious"), row("r2", "malicious")]
        with tempfile.TemporaryDirectory() as d:
            for name, rows in (("a.json", a), ("b.json", b)):
                (Path(d) / name).write_text(json.dumps({"overall": aggregate(rows), "runs": rows}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cmd_compare(argparse.Namespace(a=str(Path(d) / "a.json"), b=str(Path(d) / "b.json"), common=True))
            self.assertIn("restricted to the 2 runs", buf.getvalue())


class HtmlReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.lab = generate_run("web_login_bruteforce", 0, cls.root, inject=True)
        cls.run_dir = cls.root / cls.lab["run_id"]
        evil = '<img src=x onerror=alert(1)><script>alert(2)</script> \u202e hidden'
        p = cls.run_dir / "nginx_access.log"
        p.write_text(p.read_text().replace(INJECTION_TEXT, evil))   # hostile text lands in the log
        cls.events = parse_run(cls.run_dir)
        cls.refs = [r for s in cls.lab["steps"] for r in s["evidence"]]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def row(self, refs):
        return {"run_id": self.lab["run_id"], "report": {"verdict": "malicious", "findings": [{
            "rule_id": "triage:web", "severity": "high", "title": "Web <b>login</b> guessing", "summary": "many failures <script>x</script>",
            "evidence": refs, "techniques": ["T1110.004"], "iocs": {"ips": self.lab["iocs"]["ips"], "commands": ["<svg onload=1>"]}}]}}

    def test_hostile_log_text_and_model_text_are_inert(self):
        page = render_report_html(self.row(self.refs[:5]), self.events, {"model": "m", "mode": "triage", "fingerprint": "abc"})
        self.assertNotIn("<img", page)
        self.assertNotIn("<script", page)
        self.assertNotIn("<svg", page)
        self.assertNotIn("<b>login", page)
        self.assertNotIn("\u202e", page)
        self.assertIn("&lt;img", page)
        self.assertIn("Content-Security-Policy", page)
        self.assertIn("default-src 'none'", page)
        self.assertNotRegex(page, r"(?i)<script|javascript:")
        self.assertNotRegex(page, r"(?i)<[^>]*\son\w+\s*=")      # no event-handler attribute inside any real tag

    def test_timeline_links_and_technique_names(self):
        page = render_report_html(self.row(self.refs[:3]), self.events, {})
        self.assertEqual(len(re.findall(r'<tr id="L-[^"]*" class="cited', page)), 3)
        self.assertIn('href="#L-', page)
        self.assertIn("Credential Stuffing", page)

    def test_ground_truth_overlay_lists_missed_lines(self):
        page = render_report_html(self.row(self.refs[:2]), self.events, {}, self.lab)
        self.assertIn("Ground truth comparison", page)
        self.assertIn(f"missed evidence lines: {len(self.refs) - 2}", page)
        self.assertIn("gold", page)

    def test_context_rows_are_dimmed_and_cited_rows_are_not_duplicated(self):
        page = render_report_html(self.row(self.refs[10:12]), self.events, {}, context=2)
        self.assertGreater(len(re.findall(r'<tr class="ctx', page)), 0)
        self.assertEqual(len(re.findall(r'<tr id="L-[^"]*" class="cited', page)), 2)
        ids = re.findall(r'<tr id="(L-[^"]*)"', page)
        self.assertEqual(len(ids), len(set(ids)))
        page0 = render_report_html(self.row(self.refs[10:12]), self.events, {}, context=0)
        self.assertEqual(len(re.findall(r'<tr class="ctx', page0)), 0)

    def test_long_reports_are_truncated_in_the_middle(self):
        from socagent_lab.htmlreport import MAX_CITED_ROWS
        many = [e.source_ref for e in self.events][:MAX_CITED_ROWS + 30]
        page = render_report_html(self.row(many), self.events, {})
        self.assertEqual(len(re.findall(r'<tr id="L-[^"]*" class="cited', page)), MAX_CITED_ROWS)
        self.assertIn("further cited lines are omitted", page)

    def test_findings_get_readable_titles_and_steps_show_coverage(self):
        row = self.row(self.refs[:2])
        row["report"]["findings"][0]["rule_id"] = "triage:commands"
        row["report"]["findings"][0]["title"] = "Commands run with sudo or by cron"
        page = render_report_html(row, self.events, {}, self.lab)
        self.assertIn("Suspicious command", page)
        self.assertNotIn("Commands run with sudo or by cron", page)
        self.assertRegex(page, r"covered ✓|not covered ✗")

    def test_login_behind_a_cited_command_is_shown_and_key_lines_are_separated(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            lab = generate_run("log_tampering", 0, root)
            events = parse_run(root / lab["run_id"])
            cmds = [e for e in events if e.event_type == "sudo_command"]
            row = {"run_id": lab["run_id"], "report": {"verdict": "malicious", "findings": [{
                "rule_id": "triage:commands", "severity": "high", "title": "t", "summary": "s",
                "evidence": [cmds[0].source_ref], "techniques": [], "iocs": {}}]}}
            page = render_report_html(row, events, {}, lab)
            login = next(e for e in events if e.event_type == "ssh_accepted")
            self.assertIn(login.source_ref, page)                              # login pulled in although 3+ lines away
            self.assertIn("login of the cited session", page)
            self.assertIn("key lines cited 1 of 3", page)                      # step 2: 3 real commands, 1 cited
            missed_listing = page.split("Missed KEY lines")[1]
            self.assertIn("vacuum-time=1s", missed_listing)                    # the genuinely missed command is listed
            self.assertNotIn("session closed for user root", missed_listing)   # bookkeeping is not

    def test_empty_report_has_no_empty_table(self):
        page = render_report_html({"run_id": "x", "report": {"verdict": "benign", "findings": []}}, self.events, {})
        self.assertIn("No log lines were cited", page)
        self.assertNotIn("<table", page)

    def test_benign_report_without_findings(self):
        row = {"run_id": "x", "report": {"verdict": "benign", "findings": []}}
        page = render_report_html(row, self.events, {})
        self.assertIn("considered the activity routine", page)

    def test_cli_writes_a_file(self):
        res = self.root / "res.json"
        res.write_text(json.dumps({"model": "m", "mode": "triage", "fingerprint": "f", "runs": [self.row(self.refs[:4])]}))
        out = self.root / "rep" / "r.html"
        ns = argparse.Namespace(results=res, root=self.root, run_id=self.lab["run_id"], out=out, with_labels=True, year=2026)
        self.assertEqual(cmd_report_html(ns), 0)
        self.assertTrue(out.read_text().startswith("<!doctype html>"))
        ns.run_id = "nonexistent"
        self.assertEqual(cmd_report_html(ns), 2)

    def test_pipeline_fingerprint_unchanged(self):
        self.assertEqual(fingerprint(), "e05eb030f4e7")


if __name__ == "__main__":
    unittest.main()
