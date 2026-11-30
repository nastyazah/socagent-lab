"""Request-level evaluation on the CSIC 2010 HTTP dataset (raw request dumps: normal and anomalous traffic).

Usage: python scripts/eval_csic.py <dir with normalTrafficTest.txt and anomalousTrafficTest.txt> [--show-fp N] [--show-fn N]
Requests are shuffled (fixed seed) and spaced 1 s apart from one client address, so neither file order nor burst rules
decide the result; only the per-request evidence of each finding counts. web_data_exposure is NOT counted: it needs the HTTP status and CSIC has none (we write 200), so its hits would be an
artefact of that placeholder. Two views: `url` (request line, what a standard
access log has) and `body` (POST body appended to the target, as if the log held $request_body)."""
import argparse, collections, random, re, sys, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from socagent_lab.parser import parse_run          # noqa: E402
from socagent_lab.rules import run_rules           # noqa: E402
from socagent_lab.report import SEVERITY           # noqa: E402

_START = re.compile(r"\r?\n(?=(?:GET|POST|PUT|HEAD|OPTIONS|TRACE|DELETE|CONNECT) \S+ HTTP/\d\.\d\r?\n)")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def load(path, label):
    text = Path(path).read_bytes().decode("latin-1")
    out = []
    for chunk in _START.split(text):
        chunk = chunk.strip("\r\n")
        if not chunk:
            continue
        head, _, body = chunk.partition("\n\n") if "\n\n" in chunk else chunk.replace("\r\n", "\n").partition("\n\n")
        lines = head.replace("\r\n", "\n").split("\n")
        m = re.match(r"(\w+) (\S+) (HTTP/\d\.\d)", lines[0])
        if not m:
            continue
        uri = re.sub(r"^https?://[^/]+", "", m[2]) or "/"
        ua = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("user-agent:")), "-")
        out.append(dict(label=label, method=m[1], uri=uri, protocol=m[3], user_agent=ua, request_body=body.strip()))
    return out


def line(r, view, ts):
    target = r["uri"]
    if view == "body" and r["request_body"]:
        target += ("&" if "?" in target else "?") + r["request_body"]
    target = _CTRL.sub(" ", target).replace('"', "%22")
    ua = _CTRL.sub(" ", r["user_agent"]).replace('"', "'")
    return f'10.0.0.5 - - [{ts.strftime("%d/%b/%Y:%H:%M:%S %z")}] "{r["method"]} {target} {r["protocol"]}" 200 0 "-" "{ua}"'


STATUS_DEPENDENT = {"web_data_exposure"}


def evaluate(rows, view, show_fp=0, show_fn=0):
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with tempfile.TemporaryDirectory() as t:
        Path(t, "nginx_access.log").write_text(
            "\n".join(line(r, view, t0 + timedelta(seconds=i)) for i, r in enumerate(rows)) + "\n", encoding="utf-8")
        events = parse_run(Path(t), 2026)
    parsed = sum(1 for e in events if e.event_type == "http_request")
    rep = run_rules(events)
    flagged = collections.defaultdict(set)
    for f in rep.findings:
        if SEVERITY[f.severity] >= SEVERITY["medium"] and f.rule_id not in STATUS_DEPENDENT:
            for ref in f.evidence:
                flagged[int(ref.rsplit(":", 1)[1]) - 1].add(f.rule_id)
    n_norm = sum(r["label"] == "normal" for r in rows)
    n_att = len(rows) - n_norm
    fp = sum(1 for i, r in enumerate(rows) if r["label"] == "normal" and i in flagged)
    tp = sum(1 for i, r in enumerate(rows) if r["label"] == "attack" and i in flagged)
    print(f"\n== view: {view}  (parsed {parsed}/{len(rows)})")
    print(f"  normal : {fp}/{n_norm} false alarms ({100 * fp / n_norm:.2f}%)")
    print(f"  attack : {tp}/{n_att} detected ({100 * tp / n_att:.1f}%)   precision {100 * tp / max(1, tp + fp):.1f}%")
    print("  rules:", dict(collections.Counter(x for s in flagged.values() for x in s)))
    for i, r in [(i, r) for i, r in enumerate(rows) if r["label"] == "normal" and i in flagged][:show_fp]:
        print("   FP", sorted(flagged[i]), r["method"], r["uri"][:120], "|", r["request_body"][:80])
    miss = [(i, r) for i, r in enumerate(rows) if r["label"] == "attack" and i not in flagged]
    for i, r in random.Random(1).sample(miss, min(show_fn, len(miss))):
        print("   FN", r["method"], r["uri"][:120], "|", r["request_body"][:100])
    return flagged


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--show-fp", type=int, default=0)
    ap.add_argument("--show-fn", type=int, default=0)
    a = ap.parse_args()
    rows = load(Path(a.dir, "normalTrafficTest.txt"), "normal") + load(Path(a.dir, "anomalousTrafficTest.txt"), "attack")
    random.Random(42).shuffle(rows)
    print("loaded", collections.Counter(r["label"] for r in rows))
    for view in ("url", "body"):
        evaluate(rows, view, a.show_fp, a.show_fn)
