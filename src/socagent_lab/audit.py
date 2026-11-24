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
    missed: list[tuple[str, str, str]] = []             # run, category, item text (attack item the model did not flag)
    cat_runs: dict[str, Counter] = defaultdict(Counter)  # per category: runs with an attack item / said routine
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
            entries = [t for t in results["traces"][rid] if t["category"] == cat]
            if any(set(it.refs) & gold for it in lst) and entries:
                cat_runs[cat]["runs_with_attack"] += 1
                cat_runs[cat]["said_routine"] += all(t.get("verdict") == "routine" for t in entries)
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
                if is_gold and not is_flag:
                    missed.append((rid, cat, it.text))
        per_run.append({"run_id": rid, "items": n_items, "flagged": n_flag})
    return {"by_category": {k: dict(v) for k, v in stats.items()}, "false_flags": false_flags, "missed": missed,
            "cat_runs": {k: dict(v) for k, v in cat_runs.items()}, "per_run": per_run}


def operating_points(results: dict) -> list[dict]:
    """Run-level verdict rules applied to the SAME model flags: what operating points were available?

    EXPLORATORY: picking the best rule on the data it is evaluated on is optimistic. Use it to decide whether a
    direction is worth building, then confirm on a fresh tier.
    """
    runs = []
    for row in results["runs"]:
        rid = row["run_id"]
        if "error" in row or rid not in results.get("traces", {}):
            continue
        counts: Counter = Counter()
        for t in results["traces"][rid]:
            counts[t["category"]] += len(t.get("flagged", []))
        sev = [f["severity"] for f in row.get("report", {}).get("findings", [])]
        runs.append({"expected": row["expected"], "counts": counts, "high": sum(x == "high" for x in sev)})
    non_login = lambda c: sum(v for k, v in c["counts"].items() if k != "logins")
    rules = {
        "any flagged item (current rule)": lambda c: sum(c["counts"].values()) >= 1,
        "any flagged item, logins ignored": lambda c: non_login(c) >= 1,
        ">=2 flagged items": lambda c: sum(c["counts"].values()) >= 2,
        ">=2 flagged items, logins ignored": lambda c: non_login(c) >= 2,
        ">=3 flagged items, logins ignored": lambda c: non_login(c) >= 3,
        ">=4 flagged items, logins ignored": lambda c: non_login(c) >= 4,
        ">=1 'high' finding": lambda c: c["high"] >= 1,
        ">=2 'high' findings": lambda c: c["high"] >= 2,
    }
    mal = [r for r in runs if r["expected"] == "malicious"]
    ben = [r for r in runs if r["expected"] == "benign"]
    out = []
    for name, fn in rules.items():
        tpr = sum(fn(r) for r in mal) / len(mal) if mal else None
        fpr = sum(fn(r) for r in ben) / len(ben) if ben else None
        bal = (tpr + 1 - fpr) / 2 if tpr is not None and fpr is not None else None
        out.append({"rule": name, "malicious_recall": tpr, "false_alarm_rate": fpr, "balanced_accuracy": bal})
    return out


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
    if tot["gold_items"] and non_gold:
        tpr_i, fpr_i = tot["tp"] / tot["gold_items"], tot["fp"] / non_gold
        print(f"item level: P(flag | attack item) = {tpr_i:.3f}   P(flag | routine item) = {fpr_i:.3f}   "
              f"balanced accuracy = {(tpr_i + 1 - fpr_i) / 2:.2f}")
    print("\nCATEGORY VERDICT in runs that contained an attack item (did the model call the whole category routine?):")
    for cat, c in a["cat_runs"].items():
        print(f"  {cat:14s} attack present in {c.get('runs_with_attack', 0):>3d} runs; model answered 'routine' in {c.get('said_routine', 0):>3d}")
    print("\nWHAT THE MODEL SAW AND DID NOT FLAG (attack items, examples; logins skipped):")
    seen_m = Counter()
    for rid, cat, text in a["missed"]:
        if cat != "logins" and seen_m[cat] < 2:
            seen_m[cat] += 1
            print(f"  [{cat}] {rid}: {' '.join(text.split())[:260]}")
    print("\nOPERATING POINTS: other run-level rules applied to the same flags (exploratory, not a claim):")
    print(f"  {'rule':38s}{'recall':>8s}{'false alarms':>14s}{'balanced acc':>14s}")
    for r in sorted(operating_points(results), key=lambda r: -(r["balanced_accuracy"] or 0)):
        f = lambda v: "n/a" if v is None else f"{v:.2f}"
        print(f"  {r['rule']:38s}{f(r['malicious_recall']):>8s}{f(r['false_alarm_rate']):>14s}{f(r['balanced_accuracy']):>14s}")
    print("\nWHAT WAS FLAGGED WRONGLY (examples per category, benign runs first):")
    seen = Counter()
    for rid, expected, cat, text in sorted(a["false_flags"], key=lambda x: (x[1] != "benign", x[0])):
        if seen[cat] < 3:
            seen[cat] += 1
            print(f"  [{cat}] {rid} ({expected}): {' '.join(text.split())[:230]}")
    return 0
