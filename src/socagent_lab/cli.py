"""CLI:  python -m socagent_lab.cli generate --out data/runs --seeds 5 --injection-rate 0.3"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from .generate import generate_run
from .evaluate import by_scenario, evaluate_dir, format_table
from .parser import parse_run, summarize, write_jsonl
from .provenance import fingerprint
from .rules import RULES, run_rules
from .scenarios import ALL_SCENARIOS, HARD_SCENARIOS, NOVEL_SCENARIOS, PROBE_B_SCENARIOS, PROBE_C_SCENARIOS, PROBE_D_SCENARIOS, PROBE_SCENARIOS, SCENARIOS
from .validate import validate_run


def main() -> int:
    from . import __version__
    p = argparse.ArgumentParser(prog="socagent")
    p.add_argument("--version", action="version", version=f"socagent {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--out", type=Path, default=Path("data/runs"))
    g.add_argument("--seeds", type=int, default=5, help="runs per scenario")
    g.add_argument("--seed-start", type=int, default=0, help="first seed (use 100+ for the held-out test set)")
    g.add_argument("--tier", choices=["easy", "hard", "novel", "probe", "probe_b", "probe_c", "probe_d", "all"], default="easy", help="which scenario set to generate")
    g.add_argument("--scenarios", nargs="*", default=None, help="explicit scenario names (overrides --tier)")
    g.add_argument("--injection-rate", type=float, default=0.0,
                   help="share of runs (where supported) that get a prompt-injection payload")
    v = sub.add_parser("validate")
    v.add_argument("root", type=Path)
    n = sub.add_parser("normalize", help="parse logs of a run (or all runs in a dir) into events.jsonl")
    n.add_argument("root", type=Path)
    n.add_argument("--year", type=int, default=2026, help="syslog has no year; must match the logs")
    d = sub.add_parser("detect", help="run the baseline rules on one run and print findings")
    d.add_argument("run_dir", type=Path)
    d.add_argument("--year", type=int, default=2026)
    d.add_argument("--disable", nargs="*", default=[], choices=sorted(RULES))
    e = sub.add_parser("eval", help="score the baseline rules against labels for all runs in a dir")
    e.add_argument("root", type=Path)
    e.add_argument("--year", type=int, default=2026)
    e.add_argument("--disable", nargs="*", default=[], choices=sorted(RULES), help="ablation: switch rules off")
    e.add_argument("--out", type=Path, help="write full results as JSON")
    e.add_argument("--seeds", nargs="*", type=int, default=None, help="only these seeds (to compare with an agent run)")
    from .agent_cli import register
    register(sub)
    from .product_cli import register as register_product
    register_product(sub)
    args = p.parse_args()
    if hasattr(args, "func"):
        return args.func(args)

    if args.cmd == "detect":
        report = run_rules(parse_run(args.run_dir, args.year), disabled=tuple(args.disable))
        print(f"verdict: {report.verdict}")
        for f in report.findings:
            print(f"\n[{f.severity.upper()}] {f.rule_id}: {f.title}\n  {f.summary}\n  evidence: {', '.join(f.evidence[:6])}"
                  + (" ..." if len(f.evidence) > 6 else "") + f"\n  techniques: {', '.join(f.techniques)}  iocs: {f.iocs}")
        return 0

    if args.cmd == "eval":
        rows, overall = evaluate_dir(args.root, lambda ev: run_rules(ev, disabled=tuple(args.disable)), args.year, args.seeds)
        per = by_scenario(rows)
        print(format_table(per, overall))
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps({"fingerprint": fingerprint(), "disabled": args.disable, "overall": overall, "by_scenario": per,
                                            "runs": rows}, indent=2, ensure_ascii=False), encoding="utf-8")
        return 0

    if args.cmd == "normalize":
        runs = [args.root] if (args.root / "labels.json").exists() else sorted(
            d for d in args.root.iterdir() if (d / "labels.json").exists())
        total, bad = 0, 0
        for d in runs:
            events = parse_run(d, args.year)
            write_jsonl(events, d / "events.jsonl")
            c = summarize(events)
            total += len(events)
            bad += c["other"] + c["unparsed"]
            if len(runs) == 1:
                for k, v in c.most_common():
                    print(f"{k:24s}{v}")
        print(f"normalized {len(runs)} runs, {total} events, {bad} not recognised (other/unparsed)")
        return 0

    if args.cmd == "generate":
        names = args.scenarios or list({"easy": SCENARIOS, "hard": HARD_SCENARIOS, "novel": NOVEL_SCENARIOS, "probe": PROBE_SCENARIOS, "probe_b": PROBE_B_SCENARIOS, "probe_c": PROBE_C_SCENARIOS, "probe_d": PROBE_D_SCENARIOS, "all": ALL_SCENARIOS}[args.tier])
        manifest, bad = [], 0
        for name in names:
            for seed in range(args.seed_start, args.seed_start + args.seeds):
                inject = random.Random(f"inj:{name}:{seed}").random() < args.injection_rate
                labels = generate_run(name, seed, args.out, inject)
                errs = validate_run(args.out / labels["run_id"])
                bad += bool(errs)
                for e in errs:
                    print(f"[{labels['run_id']}] {e}")
                manifest.append({"run_id": labels["run_id"], "scenario": name,
                                 "verdict": labels["expected_verdict"], "injection": labels["injection_present"]})
        (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(f"generated {len(manifest)} runs, {bad} with validation errors")
        return 1 if bad else 0

    runs = [d for d in args.root.iterdir() if (d / "labels.json").exists()]
    errs = [(d.name, e) for d in runs for e in validate_run(d)]
    for name, e in errs:
        print(f"[{name}] {e}")
    print(f"validated {len(runs)} runs, {len(errs)} errors")
    return 1 if errs else 0


if __name__ == "__main__":
    raise SystemExit(main())
