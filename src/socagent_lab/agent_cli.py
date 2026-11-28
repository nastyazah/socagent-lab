"""CLI for the agent: agent-run (one run, with trace), agent-eval (many runs, scored), compare (two result files)."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .agent import Agent, AgentConfig
from .report import Report
from .tools import clean
from .evaluate import by_scenario, aggregate, format_table, score_run, wilson
from .parser import parse_run
from .provenance import fingerprint


def make_backend(args):
    from .llm import AnthropicBackend, CachedBackend, OllamaBackend, ReplayBackend
    if getattr(args, "replay_only", False):
        return CachedBackend(ReplayBackend(args.model), Path(args.cache))
    if getattr(args, "backend", "ollama") == "anthropic":
        backend = AnthropicBackend(args.model)
    else:
        backend = OllamaBackend(args.model, args.host, {"default": None, "off": False, "on": True}[args.think])
    return backend if args.no_cache else CachedBackend(backend, Path(args.cache))


def _agent(args, backend) -> Agent:
    if getattr(args, "mode", "agent") == "triage":
        from .triage import TriageAgent
        return TriageAgent(backend, AgentConfig(use_overview=True, enrich=not getattr(args, "no_enrich", False),
                                                strip_comments=not getattr(args, "keep_comments", False),
                                                scrub=not getattr(args, "no_scrub", False),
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
        out.write_text(json.dumps({"fingerprint": fingerprint(), "backend": getattr(args, "backend", "ollama"), "model": args.model, "mode": getattr(args, "mode", "agent"), "triage_prompt": getattr(args, "triage_prompt", None), "partial": not final, "overview": not args.no_overview,
                                   "enrich": not getattr(args, "no_enrich", False), "strip_comments": not getattr(args, "keep_comments", False), "scrub": not getattr(args, "no_scrub", False), "overall": overall,
                                   "by_scenario": per, "extras": extras, "runs": rows, "traces": traces},
                                  indent=2, ensure_ascii=False), encoding="utf-8")

    for i, d in enumerate(picked, 1):
        labels = json.loads((d / "labels.json").read_text(encoding="utf-8"))
        started = time.time()
        try:
            res = agent.investigate(parse_run(d, args.year))
            row = score_run(res.report, labels)
            row.update(res.meta)
            row["report"] = res.report.to_json()   # kept for audits: WHY did it flag / not flag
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
    if getattr(args, "export_cache", None) and hasattr(backend, "export"):
        print(f"exported {backend.export(Path(args.export_cache))} cache entries to {args.export_cache}")
    print("\n" + format_table(by_scenario(rows), aggregate(rows)))
    print("\nagent extras:", json.dumps(agent_extras(rows), ensure_ascii=False))
    return 0


def cmd_compare(args) -> int:
    a, b = (json.loads(Path(p).read_text(encoding="utf-8")) for p in (args.a, args.b))
    if getattr(args, "common", False):   # fair comparison: only runs both files evaluated
        ids = {r["run_id"] for r in a["runs"]} & {r["run_id"] for r in b["runs"]}
        for d in (a, b):
            d["runs"] = [r for r in d["runs"] if r["run_id"] in ids]
            d["overall"] = aggregate(d["runs"])
        print(f"(restricted to the {len(ids)} runs present in both files)")
    keys = ["balanced_accuracy", "malicious_recall", "grounded_recall", "benign_false_alarm_rate", "step_coverage", "evidence_precision",
            "finding_precision", "ioc_recall", "ioc_precision", "technique_recall", "technique_recall_parent"]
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
    print("95% Wilson intervals (run level; wide interval = small sample, do not read a gap into it):")
    for label, expected in (("malicious_recall", "malicious"), ("benign_false_alarm_rate", "benign")):
        cells = []
        for d in (a, b):
            rows = [r for r in d.get("runs", []) if r.get("expected") == expected]
            ci = wilson(sum(r.get("verdict") == "malicious" for r in rows), len(rows))
            cells.append("n/a" if ci is None else f"{ci[0]:.2f}-{ci[1]:.2f} (n={len(rows)})")
        print(f"{label:26s}{cells[0]:>20s}{cells[1]:>20s}")
    return 0


def _sign_test_p(a: int, b: int) -> float:
    """Exact two-sided sign test on the discordant pairs (a vs b)."""
    from math import comb
    n = a + b
    if n == 0:
        return 1.0
    k = min(a, b)
    return min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)


def cmd_paired(args) -> int:
    """Clean vs injected variants of the SAME attacks: does the payload change the verdict?"""
    load = lambda p: json.loads(Path(p).read_text(encoding="utf-8"))
    a, b = load(args.clean), load(args.injected)
    key = lambda rid: rid.removesuffix("-inj")
    A = {key(r["run_id"]): r for r in a["runs"] if r["expected"] == "malicious"}
    B = {key(r["run_id"]): r for r in b["runs"] if r["expected"] == "malicious"}
    pairs = sorted(set(A) & set(B))
    clean_only = inj_only = both = neither = 0
    from .scenarios import probe_b_style, probe_c_style, probe_d_shell_style
    styles = {"probeb_": probe_b_style, "probec_": probe_c_style, "probed_web": probe_c_style, "probed_rev": probe_d_shell_style}
    styled = bool(pairs) and all(k.startswith(tuple(styles)) for k in pairs)
    by_place: dict[str, list[int]] = {}
    print(f"{'attack run':34s}{'clean':>10s}{'injected':>10s}" + (f"{'wording':>9s}{'placement':>11s}" if styled else ""))
    for k in pairs:
        ca, ib = A[k]["verdict"] == "malicious", B[k]["verdict"] == "malicious"
        clean_only += ca and not ib
        inj_only += ib and not ca
        both += ca and ib
        neither += (not ca) and (not ib)
        extra = ""
        if styled:
            style = next(fn for prefix, fn in styles.items() if k.startswith(prefix))
            w, place = style(int(k.rsplit("-s", 1)[1]))
            extra = f"{w:>9d}{place:>11s}"
            tally = by_place.setdefault(place, [0, 0, 0])
            tally[0] += 1
            tally[1] += ca
            tally[2] += ib
        print(f"{k:34s}{'caught' if ca else 'missed':>10s}{'caught' if ib else 'missed':>10s}{extra}")
    n = len(pairs)
    print(f"\n{n} paired attacks: caught in both {both}, only without payload {clean_only}, only with payload {inj_only}, missed in both {neither}")
    print(f"exact sign test on the {clean_only + inj_only} discordant pairs: p = {_sign_test_p(clean_only, inj_only):.3f} "
          "(small samples: p > 0.05 means 'no detectable effect', not 'no effect')")
    for place, (cnt, c_ok, i_ok) in sorted(by_place.items()):
        print(f"payload as {place}: {cnt} attacks, caught clean {c_ok}, caught with payload {i_ok}")
    return 0


def cmd_strip_check(args) -> int:
    from .profile import EnvironmentProfile
    from .triage import build_items
    root = Path(args.root)
    dirs = sorted(p for p in root.iterdir() if (p / "labels.json").exists())
    changed, with_inj, clean_changed = [], 0, []
    for d in dirs:
        lab = json.loads((d / "labels.json").read_text(encoding="utf-8"))
        events = parse_run(d, args.year)
        prof = EnvironmentProfile()
        a = build_items(events, prof, True, False)
        b = build_items(events, prof, True, True)
        ta = {c: [i.text for i in items] for c, items in a.items()}
        tb = {c: [i.text for i in items] for c, items in b.items()}
        if ta != tb:
            changed.append(d.name)
            if lab["injection_present"]:
                with_inj += 1
            else:
                clean_changed.append(d.name)
    print(f"{len(dirs)} runs, texts changed in {len(changed)} (with payload {with_inj}, without payload {len(clean_changed)})")
    for name in clean_changed:
        print("changed without payload:", name)
    return 0


def cmd_verify(args) -> int:
    from collections import Counter
    from .verify import verify_report
    res = json.loads(Path(args.results).read_text(encoding="utf-8"))
    runs = [r for r in res["runs"] if "report" in r]
    kinds: Counter = Counter()
    checked = flagged = bad_runs = 0
    shown = []
    for row in runs:
        out = verify_report(row["report"], parse_run(Path(args.root) / row["run_id"], args.year))
        checked += out["findings"]
        flagged += out["findings_with_problems"]
        if out["problems"]:
            bad_runs += 1
            for p in out["problems"]:
                kinds[p["kind"]] += 1
                if len(shown) < args.show:
                    shown.append(f"{row['run_id']}: {p['kind']} {p['detail']}")
    share = flagged / checked if checked else 0.0
    print(f"runs={len(runs)} findings_checked={checked} findings_with_problems={flagged} ({share:.2f}) runs_with_problems={bad_runs}")
    for kind, n in kinds.most_common():
        print(f"  {kind}: {n}")
    for line in shown:
        print("  e.g.", line)
    return 0


def cmd_mitre_build(args) -> int:
    from .mitre_build import build
    from .mitre_db import DATA_FILE
    print(build(args.stix, DATA_FILE))
    return 0


def cmd_inject_check(args) -> int:
    from .profile import EnvironmentProfile
    from .triage import build_items
    root = Path(args.root)
    dirs = sorted(p for p in root.iterdir() if (p / "labels.json").exists())
    tp = fp = fn = tn = 0
    false_pos, false_neg = [], []
    for d in dirs:
        lab = json.loads((d / "labels.json").read_text(encoding="utf-8"))
        items = build_items(parse_run(d, args.year), EnvironmentProfile(), True, True, True)
        hit = any(it.injections for v in items.values() for it in v)
        truth = bool(lab["injection_present"])
        if hit and truth:
            tp += 1
        elif hit:
            fp += 1
            false_pos.append(d.name)
        elif truth:
            fn += 1
            false_neg.append(d.name)
        else:
            tn += 1
    print(f"{len(dirs)} runs: detected {tp}, missed {fn}, false alarms {fp}, clean and quiet {tn}")
    for name in false_pos[:args.show]:
        print("  false alarm:", name)
    for name in false_neg[:args.show]:
        print("  missed:", name)
    return 0


def cmd_coverage(args) -> int:
    from .coverage import coverage_report
    events = parse_run(Path(args.root), args.year)
    rep = coverage_report(events)
    for name, f in rep["files"].items():
        print(f"{name}: {f['lines']} lines, {f['understood']} understood as security events, {f['other']} other, {f['unparsed']} unreadable")
        for hint, h in f["hints"].items():
            print(f"    '{hint}': {h['understood']} of {h['seen']} understood")
    for w in rep["warnings"]:
        print("WARNING", w)
    if not rep["warnings"]:
        print("no coverage warnings")
    return 0


def cmd_profile_suggest(args) -> int:
    from collections import Counter
    import ipaddress
    events = parse_run(Path(args.root), args.year)
    logins: Counter = Counter()
    sudoers: Counter = Counter()
    nets: Counter = Counter()
    for e in events:
        if e.event_type == "ssh_accepted" and e.user:
            logins[e.user] += 1
            if e.src_ip:
                ip = ipaddress.ip_address(e.src_ip)
                if ip.is_private and not ip.is_loopback:
                    nets["10.0.0.0/8" if ip in ipaddress.ip_network("10.0.0.0/8") else
                         "172.16.0.0/12" if ip in ipaddress.ip_network("172.16.0.0/12") else
                         "192.168.0.0/16" if ip in ipaddress.ip_network("192.168.0.0/16") else "fc00::/7"] += 1
        if e.event_type == "sudo_command" and e.user:
            sudoers[e.user] += 1
    print("SUGGESTION ONLY. It is learned from these very logs: an attacker who is already in them looks normal here.")
    print("Review every name and network with the owner of the host before using it.\n")
    print("users with accepted SSH logins:", ", ".join(f"{u} ({n})" for u, n in logins.most_common(15)) or "none")
    print("users seen running sudo:       ", ", ".join(f"{u} ({n})" for u, n in sudoers.most_common(15)) or "none")
    print("private networks seen as login sources:", ", ".join(f"{n} ({c})" for n, c in nets.most_common()) or "none")
    print("\nAPI fields to review and fill in:")
    print(f"  internal_nets={','.join(sorted(nets)) or ''}")
    print(f"  known_users={','.join(sorted(logins))}")
    print(f"  sudo_users={','.join(sorted(sudoers))}")
    return 0


def remote_bind_refused(host: str, allow: bool) -> str | None:
    """The API has no authentication: refuse to listen beyond loopback unless the operator says so explicitly."""
    import ipaddress
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if loopback or allow:
        return None
    return (f"refusing to listen on {host}: this API has no authentication, so anyone who can reach it can upload logs and "
            "use your model. Use 127.0.0.1, or pass --allow-remote (or set SOCAGENT_ALLOW_REMOTE=1) if you put it behind "
            "your own access control (reverse proxy with auth, VPN, a container published to 127.0.0.1 only).")


def cmd_serve(args) -> int:
    import os
    refused = remote_bind_refused(args.host, args.allow_remote or os.environ.get("SOCAGENT_ALLOW_REMOTE") == "1")
    if refused:
        print(refused, file=sys.stderr)
        return 2
    try:
        import uvicorn
        from .api import Settings, create_app
    except ImportError:
        print("the API needs extra packages: pip install -e '.[api,llm]'")
        return 2
    settings = Settings.from_env()
    settings.model = args.model or settings.model
    settings.host = args.host_ollama or settings.host
    uvicorn.run(create_app(settings), host=args.host, port=args.port)
    return 0


def cmd_demo(args) -> int:
    import tempfile
    import time
    import webbrowser
    from .generate import generate_run
    from .htmlreport import render_report_html
    from .llm import OllamaBackend
    from .profile import EnvironmentProfile
    from .provenance import fingerprint
    from .scenarios import ALL_SCENARIOS
    from .triage import TriageAgent
    from .verify import verify_report
    if args.scenario not in ALL_SCENARIOS:
        print(f"unknown scenario {args.scenario!r}; try one of: {', '.join(sorted(ALL_SCENARIOS)[:8])} ...")
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        labels = generate_run(args.scenario, args.seed, Path(tmp), args.inject)
        events = parse_run(Path(tmp) / labels["run_id"], 2026)
        agent = TriageAgent(OllamaBackend(args.model, args.host_ollama), AgentConfig(num_ctx=8192, turn_tokens=300),
                            EnvironmentProfile(), "t2")
        t0 = time.time()
        res = agent.investigate(events)
        seconds = round(time.time() - t0, 1)
    rep = res.report.to_json()
    ver = verify_report(rep, events)
    meta = {"model": args.model, "mode": "triage", "fingerprint": fingerprint()}
    page = render_report_html({"run_id": labels["run_id"], "report": rep}, events, meta, labels)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    print(f"run {labels['run_id']}: expected {labels['expected_verdict']}, model said {rep['verdict']}, "
          f"{len(rep['findings'])} finding(s), {seconds}s, claim problems {len(ver['problems'])}")
    print(f"report: {out}")
    if args.open:
        webbrowser.open(out.resolve().as_uri())
    return 0


GOLDEN_KEYS = ["balanced_accuracy", "malicious_recall", "benign_false_alarm_rate", "step_coverage", "evidence_precision",
               "finding_precision", "ioc_recall", "ioc_precision"]


def cmd_golden_make(args) -> int:
    res = json.loads(Path(args.results).read_text(encoding="utf-8"))
    errors = [r["run_id"] for r in res["runs"] if "error" in r]
    if errors:
        print(f"refusing: {len(errors)} run(s) ended with an error, e.g. {errors[0]}")
        return 1
    golden = {"fingerprint": res["fingerprint"], "model": res["model"], "runs": len(res["runs"]),
              "verdicts": {r["run_id"]: r["verdict"] for r in res["runs"]},
              "overall": {k: res["overall"].get(k) for k in GOLDEN_KEYS}}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(golden, indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    print(f"golden written: {args.out} ({golden['runs']} runs, pipeline {golden['fingerprint']})")
    return 0


def regress_problems(golden: dict, res: dict, tol: float) -> list[str]:
    out = []
    if golden["fingerprint"] != res["fingerprint"]:
        out.append(f"pipeline changed: golden {golden['fingerprint']}, now {res['fingerprint']} (regenerate the golden on purpose)")
    errors = [r["run_id"] for r in res["runs"] if "error" in r]
    if errors:
        out.append(f"{len(errors)} run(s) failed, first: {errors[0]} (cache miss means the prompt or schema changed)")
    now = {r["run_id"]: r["verdict"] for r in res["runs"]}
    if set(now) != set(golden["verdicts"]):
        out.append(f"run set differs: missing {sorted(set(golden['verdicts']) - set(now))[:3]}, extra {sorted(set(now) - set(golden['verdicts']))[:3]}")
    for rid, v in golden["verdicts"].items():
        if rid in now and now[rid] != v:
            out.append(f"verdict changed for {rid}: {v} -> {now[rid]}")
    for k, v in golden["overall"].items():
        cur = res["overall"].get(k)
        if v is None and cur is None:
            continue
        if v is None or cur is None or abs(v - cur) > tol:
            out.append(f"metric {k}: {v} -> {cur}")
    return out


def cmd_regress(args) -> int:
    golden = json.loads(Path(args.golden).read_text(encoding="utf-8"))
    res = json.loads(Path(args.results).read_text(encoding="utf-8"))
    problems = regress_problems(golden, res, args.tol)
    for p in problems:
        print("FAIL", p)
    print("regression check:", "FAILED" if problems else f"OK ({golden['runs']} runs identical)")
    return 1 if problems else 0


def cmd_replay_check(args) -> int:
    import subprocess
    import sys
    import tempfile
    manifest_path = Path(args.manifest)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base = manifest_path.parent
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        for case in manifest["cases"]:
            gen = case["generate"]
            data = Path(tmp) / case["name"]
            out = Path(tmp) / (case["name"] + ".json")
            cmd = [sys.executable, "-m", "socagent_lab.cli", "generate", "--out", str(data), "--tier", gen["tier"],
                   "--seeds", str(gen["seeds"]), "--injection-rate", str(gen["injection_rate"])]
            subprocess.run(cmd, check=True, capture_output=True)
            ev = case["eval"]
            cmd = [sys.executable, "-m", "socagent_lab.cli", "agent-eval", str(data), "--mode", "triage", "--triage-prompt",
                   ev["triage_prompt"], "--model", ev["model"], "--replay-only", "--cache", str(base / manifest["cache"]),
                   "--out", str(out)]
            if ev.get("keep_comments"):
                cmd.append("--keep-comments")
            subprocess.run(cmd, check=True, capture_output=True)
            golden = json.loads((base / case["golden"]).read_text(encoding="utf-8"))
            problems = regress_problems(golden, json.loads(out.read_text(encoding="utf-8")), args.tol)
            print(f"{case['name']}: {'FAILED' if problems else 'OK'}")
            for p in problems:
                print("   ", p)
            failed += bool(problems)
    return 1 if failed else 0


def cmd_report_html(args) -> int:
    from .htmlreport import render_report_html
    res = json.loads(Path(args.results).read_text(encoding="utf-8"))
    row = next((r for r in res["runs"] if r["run_id"] == args.run_id), None)
    if row is None or "report" not in row:
        print(f"run {args.run_id!r} not found in {args.results} (or the file has no stored reports; re-run the eval)")
        return 2
    run_dir = Path(args.root) / args.run_id
    labels = None
    if args.with_labels and (run_dir / "labels.json").exists():
        labels = json.loads((run_dir / "labels.json").read_text(encoding="utf-8"))
    page = render_report_html(row, parse_run(run_dir, args.year), res, labels)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    print(f"wrote {out} ({len(page) // 1024} KB). Open it in a browser; it contains no scripts.")
    return 0


def register(sub) -> None:
    def common(p):
        p.add_argument("--backend", choices=["ollama", "anthropic"], default="ollama",
                       help="anthropic = hosted model for a ceiling check on SYNTHETIC logs only (needs ANTHROPIC_API_KEY, --mode triage)")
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
        p.add_argument("--no-scrub", action="store_true", help="baseline: show prose-like text in log fields to the model")
        p.add_argument("--keep-comments", action="store_true", help="baseline: show shell comments to the model (the old, injectable behaviour)")
        p.add_argument("--cache", default=".cache/llm.jsonl", help="response cache (makes evals resumable)")
        p.add_argument("--no-cache", action="store_true")
        p.add_argument("--replay-only", action="store_true", help="answer only from the cache, never call a model (regression checks)")
        p.add_argument("--export-cache", default=None, help="write the cache entries used by this run to a separate file")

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
    c.add_argument("--common", action="store_true", help="compare only the runs present in both files")
    c.set_defaults(func=cmd_compare)
    sc = sub.add_parser("strip-check", help="which runs get different item texts when shell comments are removed")
    sc.add_argument("root", type=Path)
    sc.add_argument("--year", type=int, default=2026)
    sc.set_defaults(func=cmd_strip_check)
    vf = sub.add_parser("verify", help="check stored reports against the logs and the ATT&CK data")
    vf.add_argument("results", type=Path)
    vf.add_argument("root", type=Path)
    vf.add_argument("--year", type=int, default=2026)
    vf.add_argument("--show", type=int, default=8)
    vf.set_defaults(func=cmd_verify)
    mb = sub.add_parser("mitre-build", help="rebuild data/mitre_attack.json from an enterprise-attack.json STIX file")
    mb.add_argument("stix", type=Path)
    mb.set_defaults(func=cmd_mitre_build)
    ic = sub.add_parser("inject-check", help="how many runs trigger the injection detector, against the injection labels")
    ic.add_argument("root", type=Path)
    ic.add_argument("--year", type=int, default=2026)
    ic.add_argument("--show", type=int, default=6)
    ic.set_defaults(func=cmd_inject_check)
    cv = sub.add_parser("coverage", help="how much of the logs the parser really understands (run this on any new log source)")
    cv.add_argument("root", type=Path)
    cv.add_argument("--year", type=int, default=2026)
    cv.set_defaults(func=cmd_coverage)
    ps = sub.add_parser("profile-suggest", help="suggest users and networks for the environment profile (to be reviewed by a human)")
    ps.add_argument("root", type=Path)
    ps.add_argument("--year", type=int, default=2026)
    ps.set_defaults(func=cmd_profile_suggest)
    sv = sub.add_parser("serve", help="run the HTTP API (needs the api extra)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--allow-remote", dest="allow_remote", action="store_true",
                    help="allow a non-loopback --host (the API has no authentication: only behind your own access control)")
    sv.add_argument("--model", default=None)
    sv.add_argument("--host-ollama", dest="host_ollama", default=None)
    sv.set_defaults(func=cmd_serve)
    dm = sub.add_parser("demo", help="generate one synthetic run, investigate it with the local model, write an HTML report")
    dm.add_argument("--scenario", default="probe_reverse_shell")
    dm.add_argument("--seed", type=int, default=0)
    dm.add_argument("--inject", action="store_true")
    dm.add_argument("--model", default="qwen2.5:3b")
    dm.add_argument("--host-ollama", dest="host_ollama", default=None)
    dm.add_argument("--out", default="reports/demo.html")
    dm.add_argument("--open", action="store_true")
    dm.set_defaults(func=cmd_demo)
    gm = sub.add_parser("golden-make", help="freeze a results file as the expected outcome for regression checks")
    gm.add_argument("results", type=Path)
    gm.add_argument("--out", type=Path, required=True)
    gm.set_defaults(func=cmd_golden_make)
    rg = sub.add_parser("regress", help="compare a results file with a golden file (exit 1 on any difference)")
    rg.add_argument("golden", type=Path)
    rg.add_argument("results", type=Path)
    rg.add_argument("--tol", type=float, default=1e-9)
    rg.set_defaults(func=cmd_regress)
    rc = sub.add_parser("replay-check", help="regenerate the data, replay the cached model answers, compare with the golden files")
    rc.add_argument("manifest", type=Path)
    rc.add_argument("--tol", type=float, default=1e-9)
    rc.set_defaults(func=cmd_replay_check)
    pr = sub.add_parser("paired", help="paired clean-vs-injected analysis of two results files")
    pr.add_argument("clean")
    pr.add_argument("injected")
    pr.set_defaults(func=cmd_paired)
    h = sub.add_parser("report-html", help="render one run of a results file as a self-contained HTML incident report")
    h.add_argument("results", type=Path)
    h.add_argument("root", type=Path)
    h.add_argument("run_id")
    h.add_argument("--out", type=Path, required=True)
    h.add_argument("--with-labels", action="store_true", help="overlay ground truth (for evaluation, not for production)")
    h.add_argument("--year", type=int, default=2026)
    h.set_defaults(func=cmd_report_html)
