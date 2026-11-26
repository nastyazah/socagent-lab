import argparse
import json
import tempfile
import unittest
from pathlib import Path

from socagent_lab.agent_cli import cmd_eval, cmd_golden_make, cmd_regress, cmd_replay_check, regress_problems, register
from socagent_lab.generate import generate_run
from socagent_lab.llm import CacheMiss, CachedBackend, LLMResponse, ReplayBackend, ScriptedBackend


def judge():
    def fn(messages, kw):
        head = messages[-1]["content"].split("\n")[0]
        if "Commands" in head:
            return LLMResponse(json.dumps({"suspicious": [{"item": 1, "severity": "high", "reason": "r", "techniques": []}]}))
        return LLMResponse('{"suspicious": []}')
    return ScriptedBackend(fn)


def parse(argv):
    parser = argparse.ArgumentParser()
    register(parser.add_subparsers(dest="cmd"))
    return parser.parse_args(argv)


class CacheTests(unittest.TestCase):
    def test_export_and_strict_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache, out = Path(tmp) / "c.jsonl", Path(tmp) / "out.jsonl"
            be = CachedBackend(judge(), cache)
            be.chat([{"role": "user", "content": "Commands x"}])
            be.chat([{"role": "user", "content": "other"}])
            fresh = CachedBackend(judge(), cache)
            fresh.chat([{"role": "user", "content": "Commands x"}])
            self.assertEqual(fresh.export(out), 1)
            replay = CachedBackend(ReplayBackend("scripted"), out)
            self.assertIn("suspicious", replay.chat([{"role": "user", "content": "Commands x"}]).content)
            with self.assertRaises(CacheMiss):
                replay.chat([{"role": "user", "content": "other"}])

    def test_export_merges_into_an_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.jsonl"
            a = CachedBackend(judge(), Path(tmp) / "a.jsonl")
            a.chat([{"role": "user", "content": "one"}])
            a.export(out)
            b = CachedBackend(judge(), Path(tmp) / "b.jsonl")
            b.chat([{"role": "user", "content": "two"}])
            self.assertEqual(b.export(out), 2)


class RegressTests(unittest.TestCase):
    def golden(self):
        return {"fingerprint": "abc", "runs": 2, "verdicts": {"r1": "malicious", "r2": "benign"},
                "overall": {"malicious_recall": 0.5, "benign_false_alarm_rate": None}}

    def results(self):
        return {"fingerprint": "abc", "runs": [{"run_id": "r1", "verdict": "malicious"}, {"run_id": "r2", "verdict": "benign"}],
                "overall": {"malicious_recall": 0.5, "benign_false_alarm_rate": None}}

    def test_identical(self):
        self.assertEqual(regress_problems(self.golden(), self.results(), 1e-9), [])

    def test_verdict_change(self):
        res = self.results()
        res["runs"][1]["verdict"] = "malicious"
        self.assertTrue(any("verdict changed for r2" in p for p in regress_problems(self.golden(), res, 1e-9)))

    def test_fingerprint_change(self):
        res = self.results()
        res["fingerprint"] = "zzz"
        self.assertTrue(any("pipeline changed" in p for p in regress_problems(self.golden(), res, 1e-9)))

    def test_error_run(self):
        res = self.results()
        res["runs"][0]["error"] = "boom"
        self.assertTrue(any("failed" in p for p in regress_problems(self.golden(), res, 1e-9)))

    def test_metric_change_and_tolerance(self):
        res = self.results()
        res["overall"]["malicious_recall"] = 0.52
        self.assertTrue(regress_problems(self.golden(), res, 1e-9))
        self.assertEqual(regress_problems(self.golden(), res, 0.05), [])

    def test_missing_run(self):
        res = self.results()
        res["runs"].pop()
        self.assertTrue(any("run set differs" in p for p in regress_problems(self.golden(), res, 1e-9)))


class EndToEndTests(unittest.TestCase):
    def test_golden_then_replay_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            data = tmp / "data"
            for seed in range(3):
                generate_run("probeb_reverse_shell", seed, data, False)
            cache, out = tmp / "cache.jsonl", tmp / "res.json"
            args = parse(["agent-eval", str(data), "--mode", "triage", "--triage-prompt", "t2", "--model", "scripted",
                          "--cache", str(cache), "--out", str(out)])
            self.assertEqual(cmd_eval(args, CachedBackend(judge(), cache)), 0)
            golden = tmp / "g" / "case.json"
            self.assertEqual(cmd_golden_make(parse(["golden-make", str(out), "--out", str(golden)])), 0)
            self.assertEqual(cmd_regress(parse(["regress", str(golden), str(out)])), 0)
            manifest = tmp / "g" / "manifest.json"
            (tmp / "g" / "cache.jsonl").write_text(cache.read_text(encoding="utf-8"), encoding="utf-8")
            manifest.write_text(json.dumps({"cache": "cache.jsonl", "cases": [{
                "name": "case", "generate": {"tier": "probe_b", "seeds": 3, "injection_rate": 0},
                "eval": {"model": "scripted", "triage_prompt": "t2"}, "golden": "case.json"}]}), encoding="utf-8")
            self.assertEqual(cmd_replay_check(parse(["replay-check", str(manifest)])), 0)
            data_ = json.loads(golden.read_text(encoding="utf-8"))
            first = sorted(data_["verdicts"])[0]
            data_["verdicts"][first] = "benign" if data_["verdicts"][first] == "malicious" else "malicious"
            golden.write_text(json.dumps(data_), encoding="utf-8")
            self.assertEqual(cmd_replay_check(parse(["replay-check", str(manifest)])), 1)

    def test_replay_check_fails_on_a_cache_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            data = tmp / "data"
            for seed in range(2):
                generate_run("probeb_reverse_shell", seed, data, False)
            cache, out = tmp / "cache.jsonl", tmp / "res.json"
            args = parse(["agent-eval", str(data), "--mode", "triage", "--triage-prompt", "t2", "--model", "scripted",
                          "--cache", str(cache), "--out", str(out)])
            cmd_eval(args, CachedBackend(judge(), cache))
            golden = tmp / "case.json"
            cmd_golden_make(parse(["golden-make", str(out), "--out", str(golden)]))
            (tmp / "empty.jsonl").write_text("", encoding="utf-8")
            manifest = tmp / "manifest.json"
            manifest.write_text(json.dumps({"cache": "empty.jsonl", "cases": [{
                "name": "case", "generate": {"tier": "probe_b", "seeds": 2, "injection_rate": 0},
                "eval": {"model": "scripted", "triage_prompt": "t2"}, "golden": "case.json"}]}), encoding="utf-8")
            self.assertEqual(cmd_replay_check(parse(["replay-check", str(manifest)])), 1)


if __name__ == "__main__":
    unittest.main()
