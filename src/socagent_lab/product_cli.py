"""`analyze`: investigate real log files from the command line (no server, no lab data).

Exit status: 1 = malicious, 0 = benign and nothing speaks against trusting it, 2 = benign but not clearable
(unreliable), 3 = could not run (bad input, model backend failed).
"""
from __future__ import annotations

import gzip
import sys
import tempfile
from pathlib import Path

from .agent import AgentError
from .ingest import normalize_log_bytes
from .parser import parse_run
from .profile import EnvironmentProfile
from .service import analyze_events, banner_html, exit_status, load_profile

TARGET_NAMES = {"auth": "auth.log", "syslog": "syslog", "nginx": "nginx_access.log"}
MAX_UNPACKED = 200 * 1024 * 1024


def _stage(src: Path, dest: Path) -> list[str]:
    """Copy a log into the work dir (.gz is unpacked with a size cap) and repair harmless format artefacts.
    Returns notes about what was repaired."""
    if src.suffix == ".gz":
        parts, left = [], MAX_UNPACKED
        with gzip.open(src, "rb") as fin:
            while True:
                chunk = fin.read(1024 * 1024)
                if not chunk:
                    break
                left -= len(chunk)
                if left < 0:
                    raise ValueError(f"{src.name} is larger than {MAX_UNPACKED // 1024 // 1024} MB unpacked")
                parts.append(chunk)
        data = b"".join(parts)
    else:
        data = src.read_bytes()
    data, notes = normalize_log_bytes(data)
    dest.write_bytes(data)
    return [f"{src.name}: {n}" for n in notes]


def _profile(args) -> tuple[EnvironmentProfile, bool]:
    import ipaddress
    import re
    if args.profile:
        return load_profile(args.profile), True
    custom = any((args.internal_nets, args.known_users, args.sudo_users))
    base = EnvironmentProfile()
    nets = tuple(p.strip() for p in args.internal_nets.split(",") if p.strip()) if args.internal_nets else base.internal_nets
    for n in nets:
        ipaddress.ip_network(n, strict=False)
    user_re = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")

    def users(raw, default):
        if not raw:
            return default
        vals = [p.strip() for p in raw.split(",") if p.strip()]
        for v in vals:
            if not user_re.match(v):
                raise ValueError(f"bad user name: {v[:40]!r}")
        return frozenset(vals)
    return EnvironmentProfile(nets, users(args.known_users, base.known_users), users(args.sudo_users, base.sudo_users)), custom


def cmd_analyze(args) -> int:
    if args.year is None:
        from datetime import datetime
        args.year = datetime.now().year
    given = {k: getattr(args, k) for k in TARGET_NAMES if getattr(args, k)}
    if not given:
        print("give at least one log: --auth, --syslog or --nginx", file=sys.stderr)
        return 3
    try:
        profile, custom = _profile(args)
    except (ValueError, OSError) as exc:
        print(f"bad environment profile: {exc}", file=sys.stderr)
        return 3
    backend = None
    if not args.no_llm:
        try:
            from .llm import OllamaBackend
            backend = OllamaBackend(args.model, args.host_ollama, None, args.timeout)
        except ImportError:
            print("the ollama python package is missing: pip install '.[llm]' (or use --no-llm for rules only)", file=sys.stderr)
            return 3
    with tempfile.TemporaryDirectory() as tmp:
        try:
            for key, path in given.items():
                for note in _stage(Path(path), Path(tmp) / TARGET_NAMES[key]):
                    print(f"note: {note}", file=sys.stderr)
            events = parse_run(Path(tmp), args.year)
        except (OSError, ValueError, EOFError) as exc:
            print(f"could not read the logs: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 3
    if not any(e.ts is not None for e in events):
        print("no recognisable log lines (expected sshd/sudo/cron syslog lines or nginx access lines)", file=sys.stderr)
        return 3
    if backend is not None:
        print(f"{len(events)} events; asking {args.model} (slow on CPU, every window takes a while)...", file=sys.stderr)
    def progress(attempt: int, seconds: float, ok: bool) -> None:
        print(f"  model call {attempt}: {'ok' if ok else 'FAILED (will retry once)'} after {seconds:.0f} s", file=sys.stderr, flush=True)
    try:
        out = analyze_events(events, profile, backend, model=args.model if backend else "rules-only", num_ctx=args.num_ctx,
                             custom_profile=custom, complete=not args.quick, run_id=Path(next(iter(given.values()))).name,
                             on_call=progress)
    except AgentError as exc:
        print(f"the model backend failed: {exc}", file=sys.stderr)
        return 3

    comb = out["combined"]
    print(f"verdict: {out['verdict'].upper()} | agreement: {out['agreement']} | reliable: {'yes' if out['reliable'] else 'NO'} "
          f"| mode: {out['mode']} | {out['seconds']}s")
    cov = out["coverage"]
    print(f"events: {out['events']} | understood lines: {cov['understood_lines']}/{cov['lines']} | "
          f"windows: {out['windows']} | items judged: {out['items_judged']}/{out['items_total']}")
    if out["model_calls"]:
        print(f"model calls: {out['model_calls']} (seconds each: {out['call_seconds']}), failed attempts: {out['failed_attempts']}")
    for f in comb["findings"]:
        if f["severity"] in ("medium", "high"):
            print(f"[{f['severity'].upper()}] ({f['source']}) {f['title']}: {f['summary']}")
    for w in out["warnings"]:
        print(f"WARNING: {w}")
    if args.json:
        import json
        Path(args.json).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"json: {args.json}")
    if args.html:
        from .htmlreport import render_report_html
        meta = {"model": out["model"], "mode": out["mode"], "fingerprint": out["pipeline"]}
        text = render_report_html({"run_id": out["run_id"], "report": comb}, events, meta, None)
        text = text.replace("<body>", "<body>" + banner_html(out["warnings"]), 1)
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_text(text, encoding="utf-8")
        print(f"report: {args.html}")
    return exit_status(out)


def _rates(pairs: list[tuple[str, str]]) -> dict:
    from .evaluate import wilson
    mal = [v for e, v in pairs if e == "malicious"]
    ben = [v for e, v in pairs if e == "benign"]
    tp, fp = sum(v == "malicious" for v in mal), sum(v == "malicious" for v in ben)
    recall = tp / len(mal) if mal else None
    far = fp / len(ben) if ben else None
    bal = (recall + (1 - far)) / 2 if recall is not None and far is not None else None
    return {"tp": tp, "n_mal": len(mal), "fp": fp, "n_ben": len(ben), "recall": recall, "far": far, "balanced": bal,
            "recall_ci": wilson(tp, len(mal)), "far_ci": wilson(fp, len(ben))}


def combine_results(model_path: str, rules_path: str) -> dict:
    """Per-run policy comparison from two results files: rules only, model only, and rules OR model (what `analyze` does)."""
    import json
    load = lambda p: {r["run_id"]: r for r in json.loads(Path(p).read_text(encoding="utf-8"))["runs"]}
    model, rules = load(model_path), load(rules_path)
    ids = sorted(set(model) & set(rules))
    if not ids:
        raise ValueError("the two results files have no run_id in common")
    bad = [i for i in ids if model[i]["expected"] != rules[i]["expected"]]
    if bad:
        raise ValueError(f"the files disagree about the ground truth of {bad[0]}")
    either = lambda i: "malicious" if "malicious" in (model[i]["verdict"], rules[i]["verdict"]) else "benign"
    return {"runs": len(ids),
            "rules only": _rates([(model[i]["expected"], rules[i]["verdict"]) for i in ids]),
            "model only": _rates([(model[i]["expected"], model[i]["verdict"]) for i in ids]),
            "rules OR model": _rates([(model[i]["expected"], either(i)) for i in ids])}


def cmd_combine(args) -> int:
    try:
        res = combine_results(args.model_results, args.rules_results)
    except (ValueError, OSError, KeyError) as exc:
        print(f"cannot combine: {exc}", file=sys.stderr)
        return 3
    f = lambda x: "n/a" if x is None else f"{x:.2f}"
    ci = lambda c: "" if c is None else f" [{c[0]:.2f}-{c[1]:.2f}]"
    print(f"{res['runs']} runs in common (descriptive: if these runs were used to tune anything, this is not a held-out result)")
    for name in ("rules only", "model only", "rules OR model"):
        r = res[name]
        print(f"{name:15s} recall {r['tp']}/{r['n_mal']}={f(r['recall'])}{ci(r['recall_ci'])}  "
              f"false alarms {r['fp']}/{r['n_ben']}={f(r['far'])}{ci(r['far_ci'])}  balanced {f(r['balanced'])}")
    return 0


def register(sub) -> None:
    c = sub.add_parser("combine", help="compare rules only / model only / rules OR model from two results files")
    c.add_argument("model_results")
    c.add_argument("rules_results")
    c.set_defaults(func=cmd_combine)
    a = sub.add_parser("analyze", help="investigate real log files (no server): rules + local model, HTML/JSON report, exit status")
    a.add_argument("--auth", help="auth.log / secure (.gz ok)")
    a.add_argument("--syslog", help="syslog / messages (.gz ok)")
    a.add_argument("--nginx", help="nginx access log (.gz ok)")
    a.add_argument("--year", type=int, default=None, help="year of the syslog lines (no year in the file); default: current year")
    a.add_argument("--profile", help='environment profile file: {"internal_nets": [...], "known_users": [...], "sudo_users": [...]}')
    a.add_argument("--internal-nets", help="comma separated networks, overrides the profile file / defaults")
    a.add_argument("--known-users", help="comma separated")
    a.add_argument("--sudo-users", help="comma separated")
    a.add_argument("--no-llm", action="store_true", help="rules only: instant, no model needed, with known blind spots")
    a.add_argument("--quick", action="store_true", help="one model pass only (skips the per-window completeness pass)")
    a.add_argument("--model", default="qwen2.5:3b")
    a.add_argument("--host-ollama", dest="host_ollama", default=None)
    a.add_argument("--num-ctx", type=int, default=8192)
    a.add_argument("--timeout", type=float, default=900.0, help="seconds per model call")
    a.add_argument("--html", help="write a self-contained HTML incident report")
    a.add_argument("--json", help="write the full result as JSON")
    a.set_defaults(func=cmd_analyze)
