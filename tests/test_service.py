import json
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from socagent_lab.generate import generate_run
from socagent_lab.llm import LLMResponse, ScriptedBackend
from socagent_lab.parser import parse_run
from socagent_lab.product_cli import cmd_analyze, combine_results
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.service import analyze_events, exit_status, load_profile, split_windows
from socagent_lab.agent import AgentConfig


def silent():
    return ScriptedBackend(lambda m, kw: LLMResponse('{"verdict": "routine", "suspicious": []}'))


def flag_all():
    def fn(messages, kw):
        head = messages[-1]["content"].split("\n")[0]
        return LLMResponse(json.dumps({"verdict": "suspicious", "suspicious": [
            {"item": 1, "severity": "high", "reason": "r", "techniques": []}]}))
    return ScriptedBackend(fn)


def events_of(text, name="auth.log"):
    d = Path(tempfile.mkdtemp())
    (d / name).write_text(text, encoding="utf-8")
    return parse_run(d, 2026)


BRUTE = "".join(f"Nov 12 10:00:{i % 60:02d} h sshd[1]: Failed password for root from 203.0.113.9 port {4000 + i} ssh2\n"
                for i in range(60))
SUDO30 = "".join(f"Nov 12 11:{i // 60:02d}:{i % 60:02d} web01 sudo: opsadmin : TTY=pts/0 ; PWD=/home/opsadmin ; USER=root ; "
                 f"COMMAND=/usr/bin/cat /etc/file{i}\n" for i in range(30))


class RulesOnly(unittest.TestCase):
    def test_brute_force_is_found_without_a_model(self):
        out = analyze_events(events_of(BRUTE), EnvironmentProfile())
        self.assertEqual((out["mode"], out["verdict"], out["agreement"]), ("rules-only", "malicious", "rules_only"))
        self.assertEqual(out["verify"]["problems"], [])
        self.assertEqual(out["combined"]["findings"][0]["source"], "rules")
        self.assertIsNone(out["report"])
        self.assertEqual(exit_status(out), 1)

    def test_benign_in_rules_only_mode_is_never_a_clearance(self):
        out = analyze_events(events_of("Nov 12 10:00:00 h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n" * 3),
                             EnvironmentProfile())
        self.assertEqual(out["verdict"], "benign")
        self.assertFalse(out["reliable"])
        self.assertEqual(exit_status(out), 2)
        self.assertTrue(any("not a clearance" in w for w in out["warnings"]))

    def test_rules_findings_are_verifiable_on_every_generated_scenario(self):
        from socagent_lab.scenarios import ALL_SCENARIOS
        for scenario in sorted(ALL_SCENARIOS):
            with tempfile.TemporaryDirectory() as tmp:
                labels = generate_run(scenario, 0, Path(tmp), False)
                out = analyze_events(parse_run(Path(tmp) / labels["run_id"], 2026), EnvironmentProfile())
                self.assertEqual(out["verify"]["problems"], [], scenario)


class Merging(unittest.TestCase):
    TWO_BURSTS = "".join(
        f"Nov 12 {h}:00:{i % 60:02d} h sshd[1]: Failed password for root from 203.0.113.9 port {4000 + i} ssh2\n"
        for h in (10, 14) for i in range(40))

    def test_two_bursts_from_one_ip_are_one_finding_with_all_the_evidence(self):
        out = analyze_events(events_of(self.TWO_BURSTS), EnvironmentProfile())
        raw = [f for f in out["rules"]["findings"] if f["rule_id"] == "ssh_bruteforce"]
        merged = [f for f in out["combined"]["findings"] if f["rule_id"] == "ssh_bruteforce"]
        self.assertEqual(len(raw), 2)                          # the rule layer on its own keeps both bursts
        self.assertEqual(len(merged), 1)                       # the combined report tells it as one story
        self.assertEqual(set(merged[0]["evidence"]), set(raw[0]["evidence"]) | set(raw[1]["evidence"]))
        self.assertEqual(out["verify"]["problems"], [])

    def test_different_sources_are_not_merged(self):
        text = "".join(f"Nov 12 10:00:{i % 60:02d} h sshd[1]: Failed password for root from 203.0.113.{1 + i // 40} port {i} ssh2\n"
                       for i in range(80))
        out = analyze_events(events_of(text), EnvironmentProfile())
        self.assertEqual(len([f for f in out["combined"]["findings"] if f["rule_id"] == "ssh_bruteforce"]), 2)


class ModelAndRules(unittest.TestCase):
    def test_rules_alone_decide_when_the_model_misses_and_the_report_says_so(self):
        out = analyze_events(events_of(BRUTE), EnvironmentProfile(), silent(), model="m")
        self.assertEqual(out["report"]["verdict"], "benign")          # the model's own report is untouched
        self.assertEqual(out["verdict"], "malicious")                 # the combined verdict uses the rules
        self.assertFalse(out["reliable"])
        self.assertTrue(any("rule layer" in w for w in out["warnings"]))
        self.assertEqual(exit_status(out), 1)

    def test_both_layers_agreeing_is_reliable(self):
        out = analyze_events(events_of(BRUTE), EnvironmentProfile(), flag_all(), model="m")
        self.assertEqual(out["agreement"], "both")
        sources = {f["source"] for f in out["combined"]["findings"]}
        self.assertEqual(sources, {"model", "rules"})
        self.assertEqual(out["verify"]["problems"], [])

    def test_a_long_log_is_judged_in_windows_so_nothing_is_left_unjudged(self):
        ev = events_of(SUDO30, "auth.log")
        cfg = AgentConfig()
        self.assertGreater(len(split_windows(ev, EnvironmentProfile(), cfg)), 1)
        out = analyze_events(ev, EnvironmentProfile(), silent(), model="m")
        self.assertGreater(out["windows"], 1)
        self.assertEqual(out["items_judged"], out["items_total"])
        quick = analyze_events(ev, EnvironmentProfile(), silent(), model="m", complete=False)
        self.assertLess(quick["items_judged"], quick["items_total"])
        self.assertFalse(quick["reliable"])


class Progress(unittest.TestCase):
    def test_every_attempt_is_reported_and_failures_are_visible(self):
        calls = {"n": 0}

        def flaky(messages, kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("timeout")
            return LLMResponse('{"verdict": "routine", "suspicious": []}')
        seen = []
        out = analyze_events(events_of(BRUTE), EnvironmentProfile(), ScriptedBackend(flaky), model="m",
                             on_call=lambda n, secs, ok: seen.append((n, ok)))
        self.assertEqual(seen[0], (1, False))                 # the failed attempt is reported
        self.assertTrue(all(ok for _, ok in seen[1:]))
        self.assertEqual(out["failed_attempts"], 1)
        self.assertEqual(len(out["call_seconds"]), out["model_calls"])


class CombinePolicy(unittest.TestCase):
    def files(self, model, rules):
        d = Path(tempfile.mkdtemp())
        for name, rows in (("m.json", model), ("r.json", rules)):
            (d / name).write_text(json.dumps({"runs": [{"run_id": i, "expected": e, "verdict": v} for i, e, v in rows]}),
                                  encoding="utf-8")
        return str(d / "m.json"), str(d / "r.json")

    def test_union_policy_counts(self):
        m, r = self.files([("a", "malicious", "benign"), ("b", "malicious", "malicious"), ("c", "benign", "benign"),
                           ("d", "benign", "benign")],
                          [("a", "malicious", "malicious"), ("b", "malicious", "benign"), ("c", "benign", "malicious"),
                           ("d", "benign", "benign")])
        res = combine_results(m, r)
        self.assertEqual((res["rules only"]["tp"], res["model only"]["tp"], res["rules OR model"]["tp"]), (1, 1, 2))
        self.assertEqual((res["rules only"]["fp"], res["model only"]["fp"], res["rules OR model"]["fp"]), (1, 0, 1))
        self.assertEqual(res["rules OR model"]["balanced"], (1.0 + 0.5) / 2)

    def test_disjoint_or_contradicting_files_are_rejected(self):
        m, r = self.files([("a", "malicious", "malicious")], [("z", "malicious", "malicious")])
        with self.assertRaises(ValueError):
            combine_results(m, r)
        m, r = self.files([("a", "malicious", "malicious")], [("a", "benign", "benign")])
        with self.assertRaises(ValueError):
            combine_results(m, r)


class Cli(unittest.TestCase):
    def args(self, **kw):
        base = dict(auth=None, syslog=None, nginx=None, year=2026, profile=None, internal_nets=None, known_users=None,
                    sudo_users=None, no_llm=True, quick=False, model="m", host_ollama=None, num_ctx=8192, timeout=60.0,
                    html=None, json=None)
        base.update(kw)
        return Namespace(**base)

    def run_cli(self, **kw):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cmd_analyze(self.args(**kw))
        return code, out.getvalue(), err.getvalue()

    def test_end_to_end_writes_reports_and_exits_1_on_malicious(self):
        d = Path(tempfile.mkdtemp())
        (d / "auth.log").write_text(BRUTE, encoding="utf-8")
        code, out, _ = self.run_cli(auth=str(d / "auth.log"), html=str(d / "r.html"), json=str(d / "r.json"))
        self.assertEqual(code, 1)
        self.assertIn("MALICIOUS", out)
        page = (d / "r.html").read_text(encoding="utf-8")
        self.assertIn("SSH password guessing", page)
        self.assertNotIn("<script", page)
        data = json.loads((d / "r.json").read_text(encoding="utf-8"))
        self.assertEqual(data["verdict"], "malicious")

    def test_gzip_input(self):
        import gzip
        d = Path(tempfile.mkdtemp())
        with gzip.open(d / "auth.log.gz", "wb") as f:
            f.write(BRUTE.encode())
        code, out, _ = self.run_cli(auth=str(d / "auth.log.gz"))
        self.assertEqual(code, 1)

    def test_no_input_and_unreadable_input_exit_3(self):
        self.assertEqual(self.run_cli()[0], 3)
        self.assertEqual(self.run_cli(auth="/nonexistent/auth.log")[0], 3)
        d = Path(tempfile.mkdtemp())
        (d / "x.log").write_text("this is not a log\n" * 5, encoding="utf-8")
        self.assertEqual(self.run_cli(auth=str(d / "x.log"))[0], 3)

    def test_profile_file(self):
        d = Path(tempfile.mkdtemp())
        (d / "p.json").write_text(json.dumps({"internal_nets": ["203.0.113.0/24"], "known_users": ["root"]}), encoding="utf-8")
        p = load_profile(d / "p.json")
        self.assertEqual(p.internal_nets, ("203.0.113.0/24",))
        (d / "bad.json").write_text(json.dumps({"internal_nets": ["not-a-network"]}), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_profile(d / "bad.json")
        (d / "bad2.json").write_text(json.dumps({"known_users": ["Robert'); DROP"]}), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_profile(d / "bad2.json")


if __name__ == "__main__":
    unittest.main()
