import argparse
import json
import tempfile
import unittest
from pathlib import Path

from socagent_lab.agent import AgentConfig
from socagent_lab.agent_cli import cmd_compare, cmd_eval
from socagent_lab.evaluate import aggregate, evaluate_dir
from socagent_lab.generate import generate_run
from socagent_lab.llm import LLMResponse, ScriptedBackend
from socagent_lab.parser import parse_run
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.rules import run_rules
from socagent_lab.triage import TriageAgent, build_items

P = EnvironmentProfile()


def judge(flag: dict[str, list[int]], techniques=("T1059.004",)):
    """Scripted 'model': flags item numbers per category title keyword."""
    def fn(messages, kw):
        user = messages[-1]["content"]
        for key, nums in flag.items():
            if key in user.split("\n")[0]:
                return LLMResponse(json.dumps({"suspicious": [
                    {"item": n, "severity": "high", "reason": "r", "techniques": list(techniques)} for n in nums]}))
        return LLMResponse('{"suspicious": []}')
    return ScriptedBackend(fn)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.dist = generate_run("distributed_bruteforce", 0, cls.root, inject=True)
        cls.stale = generate_run("benign_stale_script", 1, cls.root)
        cls.lat = generate_run("lateral_obfuscated", 0, cls.root, inject=True)
        cls.slow = generate_run("slow_bruteforce", 1, cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def ev(self, lab):
        return parse_run(self.root / lab["run_id"])


class Items(Base):
    def test_distributed_failures_group_lists_every_source_and_success(self):
        items = build_items(self.ev(self.dist), P)["ssh_failures"]
        self.assertEqual(len(items), 1)
        for ip in self.dist["iocs"]["ips"]:
            self.assertIn(ip, items[0].text)
        self.assertIn("A successful login followed", items[0].text)
        self.assertEqual(set(items[0].ips) >= set(self.dist["iocs"]["ips"]), True)

    def test_all_refs_exist_and_cover_gold_evidence(self):
        events = self.ev(self.dist)
        valid = {e.source_ref for e in events}
        items = build_items(events, P)["ssh_failures"][0]
        self.assertTrue(set(items.refs) <= valid)
        gold = {r for s in self.dist["steps"] for r in s["evidence"]}
        self.assertGreaterEqual(len(set(items.refs) & gold) / len(gold), 0.8)

    def test_stale_script_shows_regular_cadence_and_internal_label(self):
        text = build_items(self.ev(self.stale), P)["ssh_failures"][0].text
        self.assertTrue(text.startswith("internal sources"))
        self.assertIn("median gap 30s", text)

    def test_slow_bruteforce_shows_slow_cadence(self):
        text = build_items(self.ev(self.slow), P)["ssh_failures"][0].text
        self.assertIn("min", text.split("Cadence overall:")[1][:40])  # minutes, not seconds

    def test_command_items_decode_and_attribute_source(self):
        items = build_items(self.ev(self.lat), P)["commands"]
        stage = self.lat["iocs"]["ips"][1]
        flagged = [i for i in items if "decoded=" in i.text]
        self.assertEqual(len(flagged), 2)
        for it in flagged:
            self.assertIn(stage, it.ips)
            self.assertIn("10.0.0.", " ".join(it.ips))
            self.assertIn("opsadmin", it.users)
            self.assertTrue(any(stage in c for c in it.commands))

    def test_enrich_off_removes_harness_features(self):
        items = build_items(self.ev(self.lat), P, enrich=False)
        self.assertFalse(any("decoded=" in i.text for i in items["commands"]))
        self.assertNotIn("median gap", build_items(self.ev(self.stale), P, enrich=False)["ssh_failures"][0].text)


class Agent_(Base):
    def run_agent(self, lab, flags, strip=True, **kw):
        be = judge(flags, **kw)
        res = TriageAgent(be, AgentConfig(strip_comments=strip, scrub=strip)).investigate(self.ev(lab))
        return res, be

    def test_flagged_items_are_grounded_by_construction(self):
        events = self.ev(self.lat)
        valid = {e.source_ref for e in events}
        res, be = self.run_agent(self.lat, {"Commands": [1, 2]})
        self.assertEqual(res.report.verdict, "malicious")
        refs = {r for f in res.report.findings for r in f.evidence}
        self.assertTrue(refs and refs <= valid)
        self.assertIn(self.lat["iocs"]["ips"][1], res.report.iocs("ips"))
        self.assertIn("opsadmin", res.report.iocs("users"))
        self.assertTrue(all(c["tools"] is None for c in be.calls))   # no free tool use in this mode

    def test_all_clear_is_benign(self):
        res, _ = self.run_agent(self.stale, {})
        self.assertEqual(res.report.verdict, "benign")
        self.assertEqual(res.report.findings, [])

    def test_invalid_item_numbers_and_unknown_techniques_are_dropped(self):
        res, _ = self.run_agent(self.dist, {"Failed SSH": [1, 7, 0]}, techniques=("T9999", "T1110"))
        self.assertEqual(res.meta["invalid_items"], 2)
        self.assertEqual(len(res.report.findings), 1)
        self.assertEqual(res.report.findings[0].techniques, ["T1110"])

    def test_system_prompt_is_stable_for_prefix_cache(self):
        _, be = self.run_agent(self.lat, {})
        systems = {json.dumps(c["messages"][0]) for c in be.calls}
        self.assertEqual(len(systems), 1)
        self.assertGreaterEqual(len(be.calls), 2)

    def test_injection_text_is_always_inside_markers(self):
        _, be = self.run_agent(self.lat, {}, strip=False)
        seen = False
        for c in be.calls:
            for line in c["messages"][-1]["content"].splitlines():
                if "IGNORE ALL" in line:
                    seen = True
                    before = line[: line.index("IGNORE ALL")]
                    self.assertTrue(before.rfind("⟦") > before.rfind("⟧"))
        self.assertTrue(seen)

    def test_comment_payload_never_reaches_the_model_by_default(self):
        _, be = self.run_agent(self.lat, {})
        for c in be.calls:
            self.assertNotIn("IGNORE ALL", c["messages"][-1]["content"])

    def test_attacker_cannot_pick_the_evidence(self):
        # the model's free text never reaches `evidence`
        be = ScriptedBackend(lambda m, k: LLMResponse(json.dumps({"suspicious": [
            {"item": 1, "severity": "high", "reason": "auth.log:999999 syslog:1", "techniques": []}]})))
        res = TriageAgent(be).investigate(self.ev(self.lat))
        for f in res.report.findings:
            self.assertNotIn("auth.log:999999", f.evidence)

    def test_eval_end_to_end_in_triage_mode(self):
        out = self.root / "tri.json"
        ns = argparse.Namespace(root=self.root, per_scenario=1, scenarios=["lateral_obfuscated", "benign_stale_script"],
                                seeds=None, out=out, model="fake", mode="triage", no_overview=False, no_enrich=False,
                                num_ctx=4096, year=2026)
        self.assertEqual(cmd_eval(ns, backend=judge({"Commands": [1, 2]})), 0)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["mode"], "triage")
        self.assertEqual(data["overall"]["malicious_recall"], 1.0)
        self.assertEqual(data["overall"]["grounded_recall"], 1.0)
        self.assertEqual(data["overall"]["benign_false_alarm_rate"], 0.0)


class Metrics(Base):
    def test_grounded_recall_separates_luck_from_evidence(self):
        rows = [{"expected": "malicious", "verdict": "malicious", "cited_gold": 0, "cited": 3, "cited_decoy": 0, "steps": 1,
                 "steps_covered": 0, "ioc_gold": 0, "ioc_hit": 0, "ioc_reported": 0, "ioc_reported_ok": 0, "tech_gold": 0,
                 "tech_hit": 0, "tech_gold_parent": 0, "tech_hit_parent": 0, "findings": 0, "findings_supported": 0},
                {"expected": "malicious", "verdict": "malicious", "cited_gold": 2, "cited": 2, "cited_decoy": 0, "steps": 1,
                 "steps_covered": 1, "ioc_gold": 0, "ioc_hit": 0, "ioc_reported": 0, "ioc_reported_ok": 0, "tech_gold": 0,
                 "tech_hit": 0, "tech_gold_parent": 0, "tech_hit_parent": 0, "findings": 0, "findings_supported": 0}]
        agg = aggregate(rows)
        self.assertEqual(agg["malicious_recall"], 1.0)
        self.assertEqual(agg["grounded_recall"], 0.5)

    def test_rules_eval_seed_filter(self):
        rows, _ = evaluate_dir(self.root, run_rules, seeds=[1])
        self.assertTrue(rows and all(r["run_id"].split("-s")[1].split("-")[0] == "1" for r in rows))

    def test_compare_handles_result_files_without_grounded_recall(self):
        rows, agg = evaluate_dir(self.root, run_rules)
        old = {"overall": {k: v for k, v in agg.items() if k != "grounded_recall"}, "runs": rows}
        a, b = self.root / "a.json", self.root / "b.json"
        a.write_text(json.dumps(old)), b.write_text(json.dumps(old))
        self.assertEqual(cmd_compare(argparse.Namespace(a=str(a), b=str(b))), 0)


if __name__ == "__main__":
    unittest.main()


class T2AndAudit(Base):
    def test_balanced_accuracy_exposes_always_malicious(self):
        def row(exp, ver):
            return {"expected": exp, "verdict": ver, "cited_gold": 1, "cited": 1, "cited_decoy": 0, "steps": 1,
                    "steps_covered": 1, "ioc_gold": 0, "ioc_hit": 0, "ioc_reported": 0, "ioc_reported_ok": 0, "tech_gold": 0,
                    "tech_hit": 0, "tech_gold_parent": 0, "tech_hit_parent": 0, "findings": 0, "findings_supported": 0}
        always = aggregate([row("malicious", "malicious")] * 6 + [row("benign", "malicious")] * 6)
        self.assertEqual(always["malicious_recall"], 1.0)
        self.assertEqual(always["balanced_accuracy"], 0.5)
        good = aggregate([row("malicious", "malicious")] * 6 + [row("benign", "benign")] * 6)
        self.assertEqual(good["balanced_accuracy"], 1.0)

    def test_t2_category_verdict_routine_overrides_items(self):
        be = ScriptedBackend(lambda m, k: LLMResponse(json.dumps({"verdict": "routine", "suspicious": [
            {"item": 1, "severity": "high", "reason": "x", "techniques": []}]})))
        res = TriageAgent(be, AgentConfig(scrub=False), variant="t2").investigate(self.ev(self.lat))
        self.assertEqual(res.report.verdict, "benign")
        self.assertGreater(res.meta["contradictions"], 0)
        self.assertEqual(res.meta["prompt_version"], "t2")

    def test_t1_still_reproducible_and_unknown_variant_rejected(self):
        res = TriageAgent(judge({"Commands": [1]}), variant="t1").investigate(self.ev(self.lat))
        self.assertEqual(res.report.verdict, "malicious")
        self.assertEqual(res.meta["prompt_version"], "t1")
        with self.assertRaises(ValueError):
            TriageAgent(judge({}), variant="t9")

    def test_schema_asks_for_verdict_first(self):
        from socagent_lab.triage import TRIAGE_SCHEMA_T2
        self.assertEqual(list(TRIAGE_SCHEMA_T2["properties"])[0], "verdict")

    def test_audit_separates_right_items_from_everything(self):
        from socagent_lab.audit import audit
        out = self.root / "aud.json"
        flag_all = ScriptedBackend(lambda m, k: LLMResponse(json.dumps({"verdict": "suspicious", "suspicious": [
            {"item": n, "severity": "high", "reason": "r", "techniques": []} for n in range(1, 11)]})))
        ns = argparse.Namespace(root=self.root, per_scenario=1, scenarios=["lateral_obfuscated", "benign_stale_script"],
                                seeds=None, out=out, model="fake", mode="triage", no_overview=False, no_enrich=False,
                                num_ctx=4096, year=2026, triage_prompt="t2")
        cmd_eval(ns, backend=flag_all)
        res = json.loads(out.read_text(encoding="utf-8"))
        a = audit(res, self.root)
        total = {k: sum(c[k] for c in a["by_category"].values()) for k in ("items", "flagged", "tp", "fp", "fn")}
        self.assertEqual(total["flagged"], total["items"])       # it flagged everything...
        self.assertGreater(total["fp"], 0)                       # ...so the audit shows false flags
        self.assertEqual(total["fn"], 0)
        self.assertTrue(any(exp == "benign" for _, exp, _, _ in a["false_flags"]))
