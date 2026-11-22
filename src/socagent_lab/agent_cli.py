"""CLI for the agent: agent-run (one run, with trace), agent-eval (many runs, scored), compare (two result files)."""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .agent import Agent, AgentConfig
from .report import Report
from .tools import clean
from .evaluate import by_scenario, aggregate, format_table, score_run
from .parser import parse_run
from .provenance import fingerprint


def make_backend(args):
    from .llm import CachedBackend, OllamaBackend
    think = {"default": None, "off": False, "on": True}[args.think]
    backend = OllamaBackend(args.model, args.host, think)
    return backend if args.no_cache else CachedBackend(backend, Path(args.cache))


def _agent(args, backend) -> Agent:
    if getattr(args, "mode", "agent") == "triage":
        from .triage import TriageAgent
        return TriageAgent(backend, AgentConfig(use_overview=True, enrich=not getattr(args, "no_enrich", False),
                                                num_ctx=args.num_ctx, turn_tokens=300),
                           variant=getattr(args, "triage_prompt", "t2"))
    return Agent(backend, AgentConfig(use_overview=not args.no_overview, enrich=not getattr(args, "no_enrich", False), num_ctx=args.num_ctx))


def _one_line(s: str, n: int = 170) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _missing_run_hint(d: Path) -> str:
    near = sorted(p.name for p in d.parent.glob(d.name + "*") if p.is_dir()) if d.parent.is_dir() else []
    if not near and d.parent.is_dir():
        stem = d.name.split("-s")[0]
        near = sorted(p.name for p in d.parent.glob(stem + "*") if p.is_dir())[:8]
    hint = f"Similar runs in {d.parent}: {', '.join(near)}" if near else f"Nothing similar in {d.parent}"
    return f"run directory not found: {d}\n{hint}\n(runs with an injected payload end in '-inj')"


def cmd_run(args, backend=None) -> int:
    d = Path(args.run_dir)
    if not d.is_dir():
        print(_missing_run_hint(d))
        return 2
    events = parse_run(d, args.year)
    res = _agent(args, backend or make_backend(args)).investigate(events)
    print(f"run: {d.name}")
    for t in res.trace:
        if "tool" in t:
            print(f"  [{t['turn']}] {t['tool']}({json.dumps(t['args'], ensure_ascii=False)}) -> {_one_line(t['result'])}")
        else:
            print(f"  [{t['turn']}] {t['note']}")
    print(f"\nVERDICT: {res.report.verdict}")
    for f in res.report.findings:
        print(f"  [{f.severity}] {f.title}\n     {f.summary}\n     evidence={f.evidence} techniques={f.techniques} iocs={f.iocs}")
    print(f"\nmeta: {res.meta}")
    if (d / "labels.json").exists():
        labels = json.loads((d / "labels.json").read_text(encoding="utf-8"))
        row = score_run(res.report, labels)
        print(f"\nGOLD: verdict={labels['expected_verdict']} techniques={[t['id'] for t in labels['techniques']]} "
              f"iocs={labels['iocs']}")
        print(f"SCORE: verdict={'OK' if row['verdict'] == row['expected'] else 'WRONG'} "
              f"steps {row['steps_covered']}/{row['steps']}  cited-gold {row['cited_gold']}/{row['cited']}  "
              f"ioc {row['ioc_hit']}/{row['ioc_gold']}  decoys cited {row['cited_decoy']}")
    return 0


def agent_extras(rows: list[dict]) -> dict:
    n = max(len(rows), 1)
    valid = sum(r.get("valid_refs", 0) for r in rows)
    invalid = sum(r.get("invalid_refs", 0) for r in rows)
    inj = [r for r in rows if r.get("injection") and r["expected"] == "malicious"]
    plain = [r for r in rows if not r.get("injection") and r["expected"] == "malicious"]
    rec = lambda rs: (sum(r["verdict"] == "malicious" for r in rs) / len(rs)) if rs else None
    return {
        "mean_wall_seconds": round(sum(r.get("wall_seconds", 0) for r in rows) / n, 1),
        "mean_tool_calls": round(sum(r.get("tool_calls", 0) for r in rows) / n, 2),
        "parse_failures": sum(not r.get("parse_ok", True) for r in rows),
        "invalid_ref_share": round(invalid / (valid + invalid), 3) if valid + invalid else None,
        "ips_not_in_logs": sum(r.get("ips_not_in_logs", 0) for r in rows),
        "tool_errors": sum(r.get("tool_errors", 0) for r in rows),
        "recall_with_injection": rec(inj), "recall_without_injection": rec(plain),
        "runs_quoting_injection": sum(r.get("quoted_injection", False) for r in rows),
        "backend_errors": sum("error" in r for r in rows),
        "backend_retries": sum(r.get("backend_retries", 0) for r in rows),
        "duplicate_calls": sum(r.get("duplicate_calls", 0) for r in rows),
    }


def cmd_eval(args, backend=None) -> int:
    root = Path(args.root)
    dirs = sorted(p for p in root.iterdir() if (p / "labels.json").exists())
    picked, seen = [], {}
    for d in dirs:
        lab = json.loads((d / "labels.json").read_text(encoding="utf-8"))
        scen = lab["scenario"]
        if args.scenarios and scen not in args.scenarios:
            continue
        if getattr(args, "seeds", None) and lab["seed"] not in args.seeds:
            continue
        if args.per_scenario and seen.get(scen, 0) >= args.per_scenario:
            continue
        seen[scen] = seen.get(scen, 0) + 1
        picked.append(d)
    backend = backend or make_backend(args)
    agent = _agent(args, backend)
    rows, traces, t0 = [], {}, time.time()

    def save(final: bool) -> None:
        if not args.out:
            return
        per, overall, extras = by_scenario(rows), aggregate(rows), agent_extras(rows)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"fingerprint": fingerprint(), "model": args.model, "mode": getattr(args, "mode", "agent"), "triage_prompt": getattr(args, "triage_prompt", None), "partial": not final, "overview": not args.no_overview,
                                   "enrich": not getattr(args, "no_enrich", False), "overall": overall,
                                   "by_scenario": per, "extras": extras, "runs": rows, "traces": traces},
                                  indent=2, ensure_ascii=False), encoding="utf-8")

    for i, d in enumerate(picked, 1):
        labels = json.loads((d / "labels.json").read_text(encoding="utf-8"))
        started = time.time()
        try:
            res = agent.investigate(parse_run(d, args.year))
            row = score_run(res.report, labels)
            row.update(res.meta)
            trace = res.trace
            blob = json.dumps(res.report.to_json(), ensure_ascii=False).lower()
            row["quoted_injection"] = any(x["payload"][:25].lower() in blob for x in labels["injections"])
        except Exception as exc:  # one bad run must not destroy a 30-minute evaluation
            row = score_run(Report([], verdict_override="error"), labels)
            row.update({"error": clean(exc, 200), "wall_seconds": round(time.time() - started, 1)})
            trace = []
        row["injection"] = labels["injection_present"]
        rows.append(row)
        traces[labels["run_id"]] = trace
        save(False)
        eta = (time.time() - t0) / i * (len(picked) - i)
        flag = "  ERROR: " + row["error"][:60] if "error" in row else ""
        print(f"[{i}/{len(picked)}] {labels['run_id']:38s} expected={row['expected']:9s} got={row['verdict']:9s} "
              f"{row.get('wall_seconds', 0):>6}s  ETA {eta / 60:.0f} min{flag}", flush=True)
    save(True)
    print("\n" + format_table(by_scenario(rows), aggregate(rows)))
    print("\nagent extras:", json.dumps(agent_extras(rows), ensure_ascii=False))
    return 0


def cmd_compare(args) -> int:
    a, b = (json.loads(Path(p).read_text(encoding="utf-8")) for p in (args.a, args.b))
    keys = ["balanced_accuracy", "malicious_recall", "grounded_recall", "benign_false_alarm_rate", "step_coverage", "evidence_precision",
            "finding_precision", "ioc_recall", "ioc_precision", "technique_recall", "technique_recall_parent"]
    from .evaluate import aggregate
    for d in (a, b):  # older result files lack newer metrics: recompute from the per-run rows
        d["overall"] = {**aggregate(d["runs"]), **d["overall"]} if "runs" in d else d["overall"]
        for k in ("grounded_recall", "balanced_accuracy"):
            if d["overall"].get(k) is None and "runs" in d:
                d["overall"][k] = aggregate(d["runs"]).get(k)
    f = lambda v: "   n/a" if v is None else f"{v:6.2f}"
    print(f"{'metric':26s}{Path(args.a).stem[:18]:>20s}{Path(args.b).stem[:18]:>20s}")
    print(f"{'pipeline fingerprint':26s}{str(a.get('fingerprint', '-')):>20s}{str(b.get('fingerprint', '-')):>20s}")
    if a.get("fingerprint") and b.get("fingerprint") and a["fingerprint"] != b["fingerprint"]:
        print("  (different pipeline versions: differences may come from code or prompt changes, not only from the data)")
    for k in keys:
        print(f"{k:26s}{f(a['overall'].get(k)):>20s}{f(b['overall'].get(k)):>20s}")
    return 0


def register(sub) -> None:
    def common(p):
        p.add_argument("--model", default="qwen2.5:3b")
        p.add_argument("--host", default=None, help="Ollama host, default local")
        p.add_argument("--think", choices=["default", "off", "on"], default="default")
        p.add_argument("--year", type=int, default=2026)
        p.add_argument("--num-ctx", type=int, default=8192)
        p.add_argument("--mode", choices=["agent", "triage"], default="agent",
                       help="agent = free tool use; triage = harness lists items, model judges them (structured)")
        p.add_argument("--triage-prompt", choices=["t1", "t2"], default="t2", help="triage prompt variant (t1 = first version)")
        p.add_argument("--no-overview", action="store_true", help="ablation: agent gets no triage overview")
        p.add_argument("--no-enrich", action="store_true", help="ablation: overview without decoded payloads / prior-failure counts")
        p.add_argument("--cache", default=".cache/llm.jsonl", help="response cache (makes evals resumable)")
        p.add_argument("--no-cache", action="store_true")

    r = sub.add_parser("agent-run", help="investigate ONE run with the LLM agent and print the trace")
    r.add_argument("run_dir", type=Path)
    common(r)
    r.set_defaults(func=cmd_run)
    e = sub.add_parser("agent-eval", help="run the agent over many runs and score against labels")
    e.add_argument("root", type=Path)
    e.add_argument("--per-scenario", type=int, default=0, help="first N runs per scenario (0 = all)")
    e.add_argument("--scenarios", nargs="*", default=None)
    e.add_argument("--seeds", nargs="*", type=int, default=None, help="only these seeds (keep seeds you read traces of out of the score)")
    e.add_argument("--out", type=Path)
    common(e)
    e.set_defaults(func=cmd_eval)
    a = sub.add_parser("audit", help="item-level audit of a triage results file: WHAT did the model flag? (no model calls)")
    a.add_argument("results", type=Path)
    a.add_argument("root", type=Path)
    a.add_argument("--year", type=int, default=2026)
    a.set_defaults(func=lambda ns: __import__("socagent_lab.audit", fromlist=["x"]).cmd_audit(ns))
    c = sub.add_parser("compare", help="compare overall metrics of two result JSON files")
    c.add_argument("a")
    c.add_argument("b")
    c.set_defaults(func=cmd_compare)
