"""Request-level evaluation on a LABELLED web dataset (OJS-IDS style CSV: one request per row, `label` column).

Why request level: in this dataset every request comes from one client address, so per-address findings cannot tell
attack from normal; what matters is which individual requests the rules cite as evidence.

Two views of the same rows:
  url   : what a standard nginx access log contains (request line only)
  body  : the POST body appended to the request target, as if log_format carried $request_body
Usage: python scripts/eval_labeled_csv.py nginx_access_train_v1_full.csv [--show-fp 15]
"""
import argparse, collections, csv, re, sys, tempfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from socagent_lab.parser import parse_run          # noqa: E402
from socagent_lab.rules import run_rules           # noqa: E402
from socagent_lab.report import SEVERITY           # noqa: E402

csv.field_size_limit(10 ** 9)
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def line(r, view):
    ts = datetime.fromisoformat(r["time_iso8601"]).strftime("%d/%b/%Y:%H:%M:%S %z")
    target = r["uri"]
    if view == "body" and r["request_body"]:
        target += ("&" if "?" in target else "?") + r["request_body"]
    target = _CTRL.sub(" ", target).replace('"', "%22")
    ua = _CTRL.sub(" ", r["user_agent"]).replace('"', "'")
    ref = _CTRL.sub(" ", r["referer"]).replace('"', "%22") or "-"
    return f'{r["client_ip"]} - - [{ts}] "{r["method"]} {target} {r["protocol"]}" {r["status"]} 0 "{ref}" "{ua}"'


def evaluate(rows, view, show_fp=0):
    with tempfile.TemporaryDirectory() as t:
        Path(t, "nginx_access.log").write_text("\n".join(line(r, view) for r in rows) + "\n", encoding="utf-8")
        events = parse_run(Path(t), 2026)
    parsed = sum(1 for e in events if e.event_type == "http_request")
    rep = run_rules(events)
    flagged = collections.defaultdict(set)         # row index -> rules
    for f in rep.findings:
        if SEVERITY[f.severity] >= SEVERITY["medium"]:
            for ref in f.evidence:
                flagged[int(ref.rsplit(":", 1)[1]) - 1].add(f.rule_id)
    by = collections.defaultdict(lambda: [0, 0])
    for i, r in enumerate(rows):
        by[r["label"]][0] += 1
        by[r["label"]][1] += i in flagged
    print(f"\n== view: {view}  (parsed {parsed}/{len(rows)} lines)")
    for lab in ("normal", "rce", "poi", "xss", "csrf"):
        n, k = by[lab]
        what = "false alarms" if lab == "normal" else "detected"
        print(f"  {lab:7s} {k:5d}/{n:<5d} {what} ({100 * k / n:.1f}%)")
    atk = [v for l, v in by.items() if l != "normal"]
    tp, tot = sum(v[1] for v in atk), sum(v[0] for v in atk)
    fp = by["normal"][1]
    print(f"  attacks overall: recall {tp}/{tot} = {100 * tp / tot:.1f}%   precision {tp}/{tp + fp} = {100 * tp / max(1, tp + fp):.1f}%")
    rules = collections.Counter(r for s in flagged.values() for r in s)
    print("  rules that fired on requests:", dict(rules))
    if show_fp:
        fps = [(i, flagged[i]) for i, r in enumerate(rows) if r["label"] == "normal" and i in flagged][:show_fp]
        for i, s in fps:
            print("   FP", sorted(s), rows[i]["method"], rows[i]["uri"][:110])
    return by, flagged


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--show-fp", type=int, default=0)
    a = ap.parse_args()
    rows = list(csv.DictReader(open(a.csv, newline="", encoding="utf-8", errors="replace")))
    rows.sort(key=lambda r: r["time_iso8601"])
    for view in ("url", "body"):
        evaluate(rows, view, a.show_fp)
