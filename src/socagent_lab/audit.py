"""Item-level audit of a triage results file. Re-derives the items the model saw (deterministic) and joins the
model's flags with the ground truth. Answers: did it flag the RIGHT items, or just everything? No model calls."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from .parser import parse_run
from .profile import EnvironmentProfile
from .triage import MAX_ITEMS_PER_CALL, build_items


def audit(results: dict, root: Path, year: int = 2026) -> dict:
    enrich = results.get("enrich", True)
    stats: dict[str, Counter] = defaultdict(Counter)
    false_flags: list[tuple[str, str, str, str]] = []   # run, expected, category, item text
    per_run = []
    for row in results["runs"]:
        rid = row["run_id"]
        if "error" in row or rid not in results.get("traces", {}):
            continue
        labels = json.loads((root / rid / "labels.json").read_text(encoding="utf-8"))
        gold = {r for s in labels["steps"] for r in s["evidence"]}
        items = build_items(parse_run(root / rid, year), EnvironmentProfile(), enrich)
        flagged: dict[str, set[int]] = defaultdict(set)
        chunk_no: Counter = Counter()
        for t in results["traces"][rid]:
            cat = t["category"]
            for n in t.get("flagged", []):
                flagged[cat].add(chunk_no[cat] * MAX_ITEMS_PER_CALL + n - 1)
            chunk_no[cat] += 1
        n_flag = n_items = 0
        for cat, lst in items.items():
            for idx, it in enumerate(lst):
                is_gold, is_flag = bool(set(it.refs) & gold), idx in flagged[cat]
                n_items += 1
                n_flag += is_flag
                c = stats[cat]
                c["items"] += 1
                c["gold_items"] += is_gold
                c["flagged"] += is_flag
                c["tp"] += is_flag and is_gold
                c["fp"] += is_flag and not is_gold
                c["fn"] += is_gold and not is_flag
                if is_flag and not is_gold:
                    false_flags.append((rid, labels["expected_verdict"], cat, it.text))
        per_run.append({"run_id": rid, "items": n_items, "flagged": n_flag})
    return {"by_category": {k: dict(v) for k, v in stats.items()}, "false_flags": false_flags, "per_run": per_run}


def cmd_audit(args) -> int:
    results = json.loads(Path(args.results).read_text(encoding="utf-8"))
    a = audit(results, Path(args.root), args.year)
    print(f"{'category':14s}{'items':>7s}{'flagged':>9s}{'attack-items':>14s}{'caught(TP)':>12s}{'false(FP)':>11s}{'missed(FN)':>12s}")
    tot = Counter()
    for cat, c in a["by_category"].items():
        print(f"{cat:14s}{c['items']:>7d}{c['flagged']:>9d}{c['gold_items']:>14d}{c['tp']:>12d}{c['fp']:>11d}{c['fn']:>12d}")
        tot.update(c)
    non_gold = tot["items"] - tot["gold_items"]
    print(f"\nflagged {tot['flagged']} of {tot['items']} items overall; "
          f"{tot['fp']} of {non_gold} routine items flagged = false-flag rate {tot['fp'] / non_gold:.2f}" if non_gold else "")
    print(f"attack items caught: {tot['tp']} of {tot['gold_items']}")
    print("\nWHAT WAS FLAGGED WRONGLY (examples per category, benign runs first):")
    seen = Counter()
    for rid, expected, cat, text in sorted(a["false_flags"], key=lambda x: (x[1] != "benign", x[0])):
        if seen[cat] < 3:
            seen[cat] += 1
            print(f"  [{cat}] {rid} ({expected}): {' '.join(text.split())[:230]}")
    return 0
