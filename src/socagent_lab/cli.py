"""CLI:  python -m socagent_lab.cli generate --out data/runs --seeds 5 --injection-rate 0.3"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from .generate import generate_run
from .parser import parse_run, summarize, write_jsonl
from .scenarios import SCENARIOS
from .validate import validate_run


def main() -> int:
    p = argparse.ArgumentParser(prog="socagent_lab")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--out", type=Path, default=Path("data/runs"))
    g.add_argument("--seeds", type=int, default=5, help="runs per scenario")
    g.add_argument("--scenarios", nargs="*", default=list(SCENARIOS))
    g.add_argument("--injection-rate", type=float, default=0.0,
                   help="share of runs (where supported) that get a prompt-injection payload")
    v = sub.add_parser("validate")
    v.add_argument("root", type=Path)
    n = sub.add_parser("normalize", help="parse logs of a run (or all runs in a dir) into events.jsonl")
    n.add_argument("root", type=Path)
    n.add_argument("--year", type=int, default=2026, help="syslog has no year; must match the logs")
    args = p.parse_args()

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
        manifest, bad = [], 0
        for name in args.scenarios:
            for seed in range(args.seeds):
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
