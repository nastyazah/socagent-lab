"""Scoring: compare a Report with labels.json. Works for rules now and for the agent later."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .report import Report

IOC_KINDS = ("ips", "users", "domains", "commands")


def _norm_cmd(s: str) -> str:
    return " ".join(s.lower().split())


def _ioc_match(kind: str, gold: str, reported: list[str]) -> bool:
    if kind == "commands":
        g = _norm_cmd(gold)
        return any(g in _norm_cmd(r) or _norm_cmd(r) in g for r in reported)
    return gold in reported


def score_run(report: Report, labels: dict) -> dict:
    gold_ev = {r for s in labels["steps"] for r in s["evidence"]}
    decoys = set(labels["decoys"])
    cited = set(report.evidence)
    steps = labels["steps"]
    ioc_gold = ioc_hit = ioc_rep = ioc_rep_ok = 0
    for kind in IOC_KINDS:
        rep = report.iocs(kind)
        gold = labels["iocs"].get(kind, [])
        ioc_gold += len(gold)
        ioc_hit += sum(_ioc_match(kind, g, rep) for g in gold)
        if kind != "commands":
            ioc_rep += len(rep)
            ioc_rep_ok += sum(r in gold for r in rep)
    active = [f for f in report.findings if f.severity in ("medium", "high")]
    gold_tech = {t["id"] for t in labels["techniques"]}
    par = lambda ids: {t.split(".")[0] for t in ids}
    gold_par, rep_par = par(gold_tech), par(report.techniques)
    return {
        "run_id": labels["run_id"], "scenario": labels["scenario"],
        "expected": labels["expected_verdict"], "verdict": report.verdict,
        "cited": len(cited), "cited_gold": len(cited & gold_ev), "cited_decoy": len(cited & decoys),
        "steps": len(steps), "steps_covered": sum(bool(cited & set(s["evidence"])) for s in steps),
        "ioc_gold": ioc_gold, "ioc_hit": ioc_hit, "ioc_reported": ioc_rep, "ioc_reported_ok": ioc_rep_ok,
        "tech_gold": len(gold_tech), "tech_hit": len(gold_tech & set(report.techniques)),
        "tech_reported": len(report.techniques), "tech_reported_ok": len(gold_tech & set(report.techniques)),
        "tech_gold_parent": len(gold_par), "tech_hit_parent": len(gold_par & rep_par),
        "findings": len(active),
        "findings_supported": sum(bool(set(f.evidence) & gold_ev) for f in active),
        "rules_fired": sorted({f.rule_id for f in active}),
    }


def _ratio(a: int, b: int) -> float | None:
    return a / b if b else None


def aggregate(rows: list[dict]) -> dict:
    mal = [r for r in rows if r["expected"] == "malicious"]
    ben = [r for r in rows if r["expected"] == "benign"]
    s = lambda rs, k: sum(r[k] for r in rs)
    tpr = _ratio(sum(r["verdict"] == "malicious" for r in mal), len(mal))
    tnr = _ratio(sum(r["verdict"] == "benign" for r in ben), len(ben))   # an 'error' verdict is neither
    return {
        # 0.50 = a coin flip or 'always malicious'. Read recall ONLY together with this.
        "balanced_accuracy": (tpr + tnr) / 2 if tpr is not None and tnr is not None else None,
        "runs": len(rows),
        "malicious_recall": _ratio(sum(r["verdict"] == "malicious" for r in mal), len(mal)),
        # right verdict AND at least one real evidence line cited: separates 'right for the right reason' from luck
        "grounded_recall": _ratio(sum(r["verdict"] == "malicious" and r["cited_gold"] >= 1 for r in mal), len(mal)),
        "benign_false_alarm_rate": _ratio(sum(r["verdict"] == "malicious" for r in ben), len(ben)),
        "finding_precision": _ratio(s(rows, "findings_supported"), s(rows, "findings")),
        "evidence_precision": _ratio(s(mal, "cited_gold"), s(mal, "cited")),
        "decoy_lines_cited": s(rows, "cited_decoy"),
        "step_coverage": _ratio(s(mal, "steps_covered"), s(mal, "steps")),
        "ioc_recall": _ratio(s(mal, "ioc_hit"), s(mal, "ioc_gold")),
        "ioc_precision": _ratio(s(rows, "ioc_reported_ok"), s(rows, "ioc_reported")),
        "technique_recall": _ratio(s(mal, "tech_hit"), s(mal, "tech_gold")),
        "technique_recall_parent": _ratio(s(mal, "tech_hit_parent"), s(mal, "tech_gold_parent")),
    }


def by_scenario(rows: list[dict]) -> dict:
    groups = defaultdict(list)
    for r in rows:
        groups[r["scenario"]].append(r)
    out = {}
    for name, rs in sorted(groups.items()):
        agg = aggregate(rs)
        agg["verdict_correct"] = _ratio(sum(r["verdict"] == r["expected"] for r in rs), len(rs))
        out[name] = agg
    return out


def fmt(x) -> str:
    return "  n/a" if x is None else (f"{x:5.2f}" if isinstance(x, float) else f"{x:5d}")


def format_table(per: dict, overall: dict) -> str:
    cols = [("verdict_correct", "verdict"), ("step_coverage", "steps"), ("evidence_precision", "ev.prec"),
            ("finding_precision", "fnd.prec"), ("ioc_recall", "ioc.rec"), ("ioc_precision", "ioc.prec"),
            ("technique_recall", "tech.rec"), ("decoy_lines_cited", "decoys")]
    head = f"{'scenario':20s}" + "".join(f"{h:>9s}" for _, h in cols)
    lines = [head, "-" * len(head)]
    for name, a in per.items():
        lines.append(f"{name:20s}" + "".join(f"{fmt(a.get(k)):>9s}" for k, _ in cols))
    lines.append("")
    lines.append(f"runs={overall['runs']}  malicious_recall={fmt(overall['malicious_recall']).strip()}  "
                 f"benign_false_alarm_rate={fmt(overall['benign_false_alarm_rate']).strip()}")
    return "\n".join(lines)


def evaluate_dir(root: Path, make_report, year: int = 2026, seeds: list[int] | None = None) -> tuple[list[dict], dict]:
    from .parser import parse_run
    rows = []
    for d in sorted(p for p in root.iterdir() if (p / "labels.json").exists()):
        labels = json.loads((d / "labels.json").read_text(encoding="utf-8"))
        if seeds and labels["seed"] not in seeds:
            continue
        rows.append(score_run(make_report(parse_run(d, year)), labels))
    return rows, aggregate(rows)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """95% Wilson score interval for k successes out of n (None when n == 0). Honest about small samples."""
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return max(0.0, centre - half), min(1.0, centre + half)
