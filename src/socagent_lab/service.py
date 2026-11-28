"""Product layer: turns parsed events into ONE honest result. Used by the CLI (`analyze`) and by the HTTP API.

It does not change the evaluated pipeline (triage.py, rules.py, ... and their fingerprint): it calls them.
What it adds for real use:
  * the deterministic rule layer runs next to the model, and findings of both are listed with their source;
  * the verdict is "malicious" if either layer has a verified finding; the model's own report stays separate;
  * logs with more items than one model pass can show are split into time windows and judged window by window
    (slow, but nothing is silently left unjudged);
  * a rules-only mode that needs no model at all (instant, but with known blind spots: it says so);
  * `reliable` and `warnings` say when a benign verdict must not be read as a clearance.
"""
from __future__ import annotations

import html
import json
import time
from pathlib import Path

from . import mitre_db
from .agent import AgentConfig
from .coverage import coverage_report
from .profile import EnvironmentProfile
from .provenance import fingerprint
from .report import SEVERITY, Finding, Report
from .rules import run_rules
from .triage import MAX_CALLS_PER_CATEGORY, MAX_ITEMS_PER_CALL, TriageAgent, build_items
from .verify import verify_report

ITEM_CAP = MAX_ITEMS_PER_CALL * MAX_CALLS_PER_CATEGORY   # items per category one model pass can show
MAX_SPLIT_DEPTH = 5                                      # at most 2**5 = 32 windows
ACTIVE = ("medium", "high")
DETECTOR_ONLY = "triage:injection_attempt"               # found by code, not by the model


def is_json_object(text: str) -> bool:
    start, end = text.find("{"), text.rfind("}")
    for cand in (text, text[start:end + 1] if start != -1 and end > start else ""):
        try:
            if isinstance(json.loads(cand), dict):
                return True
        except Exception:
            continue
    return False


class WatchedBackend:
    """Counts model calls and replies that were not valid JSON (they are treated as routine downstream).
    on_call(attempt_no, seconds, ok) is called after every attempt, failed ones included, so a slow or retrying
    backend is visible while it happens."""

    def __init__(self, inner, on_call=None):
        self.inner = inner
        self.name = getattr(inner, "name", "model")
        self.calls = 0
        self.attempts = 0
        self.failed_attempts = 0
        self.unparsable = 0
        self.call_seconds: list[float] = []
        self.on_call = on_call

    def chat(self, messages, tools=None, response_format=None, options=None):
        self.attempts += 1
        t0 = time.time()
        try:
            resp = self.inner.chat(messages, tools=tools, response_format=response_format, options=options)
        except Exception:
            self.failed_attempts += 1
            if self.on_call:
                self.on_call(self.attempts, time.time() - t0, False)
            raise
        dt = time.time() - t0
        self.calls += 1
        self.call_seconds.append(round(dt, 1))
        if self.on_call:
            self.on_call(self.attempts, dt, True)
        if not is_json_object(resp.content):
            self.unparsable += 1
        return resp


def load_profile(path: str | Path) -> EnvironmentProfile:
    """Profile file: {"internal_nets": [...], "known_users": [...], "sudo_users": [...]} (missing keys = lab defaults)."""
    import ipaddress
    import re
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("the profile file must contain a JSON object")
    base = EnvironmentProfile()
    nets = data.get("internal_nets", list(base.internal_nets))
    for n in nets:
        ipaddress.ip_network(n, strict=False)           # raises ValueError on garbage
    user_re = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
    sets = {}
    for key, default in (("known_users", base.known_users), ("sudo_users", base.sudo_users)):
        vals = data.get(key, sorted(default))
        for v in vals:
            if not user_re.match(v):
                raise ValueError(f"bad user name in {key}: {v[:40]!r}")
        sets[key] = frozenset(vals)
    return EnvironmentProfile(tuple(nets), sets["known_users"], sets["sudo_users"])


def _needs_split(events, profile, cfg) -> bool:
    items = build_items(events, profile, cfg.enrich, cfg.strip_comments, cfg.scrub)
    return any(len(v) > ITEM_CAP for v in items.values())


def split_windows(events: list, profile: EnvironmentProfile, cfg: AgentConfig, depth: int = 0) -> list[list]:
    """Halve the log by time until every window fits one model pass (or the depth limit is reached)."""
    stamps = sorted(e.ts for e in events if e.ts is not None)
    if depth >= MAX_SPLIT_DEPTH or len(stamps) < 2 or not _needs_split(events, profile, cfg):
        return [events]
    mid = stamps[len(stamps) // 2]
    left = [e for e in events if e.ts is None or e.ts < mid]
    right = [e for e in events if e.ts is not None and e.ts >= mid]
    if not left or not right:
        return [events]
    return split_windows(left, profile, cfg, depth + 1) + split_windows(right, profile, cfg, depth + 1)


def merge_rule_findings(findings: list[Finding]) -> list[Finding]:
    """One finding per rule and indicator set: two bursts of password guessing from the same IP are one story for the
    reader. Evidence is the union, so nothing is lost and `verify` still sees every cited line. Model findings stay as they are."""
    merged: dict = {}
    for n, f in enumerate(findings):
        ips, users = tuple(sorted(f.iocs.get("ips", []))), tuple(sorted(f.iocs.get("users", [])))
        key = (f.rule_id, ips, users) if (ips or users) and not f.rule_id.startswith("triage:") else ("single", n)
        if key not in merged:
            merged[key] = Finding(f.rule_id, f.severity, f.title, f.summary, list(f.evidence), list(f.techniques),
                                  {k: list(v) for k, v in f.iocs.items()})
            continue
        m = merged[key]
        if f.summary not in m.summary:
            m.summary = f"{m.summary} Again: {f.summary}"
        m.evidence = list(dict.fromkeys(m.evidence + f.evidence))
        m.techniques = list(dict.fromkeys(m.techniques + f.techniques))
        if SEVERITY[f.severity] > SEVERITY[m.severity]:
            m.severity = f.severity
    return list(merged.values())


def _tag(report_json: dict) -> dict:
    for f in report_json["findings"]:
        f["source"] = "model" if f["rule_id"].startswith("triage:") else "rules"
    return report_json


def _active(findings, skip_detector: bool = False) -> list:
    return [f for f in findings if f.severity in ACTIVE and not (skip_detector and f.rule_id == DETECTOR_ONLY)]


def analyze_events(events: list, profile: EnvironmentProfile, backend=None, *, model: str = "rules-only",
                   num_ctx: int = 8192, custom_profile: bool = True, complete: bool = True,
                   run_id: str = "analysis", on_call=None) -> dict:
    """Combined analysis. backend=None means rules-only. AgentError from a failing backend propagates."""
    t0 = time.time()
    cov = coverage_report(events)
    warnings = list(cov["warnings"])
    if cov["lines"] >= 50 and cov["understood_lines"] / cov["lines"] < 0.01:
        warnings.append("almost no line was understood as a security event: the log format is probably not supported, "
                        "so a benign verdict means nothing")

    rules_rep = run_rules(events, profile)
    model_findings: list = []
    items_total = items_judged = windows = 0
    watched = None
    if backend is not None:
        watched = WatchedBackend(backend, on_call)
        cfg = AgentConfig(use_overview=True, enrich=True, strip_comments=True, num_ctx=num_ctx, turn_tokens=300)
        parts = split_windows(events, profile, cfg) if complete else [events]
        for part in parts:
            res = TriageAgent(watched, cfg, profile, "t2").investigate(part)
            model_findings += res.report.findings
            items_total += res.meta["items_total"]
            items_judged += res.meta["items_judged"]
        windows = len(parts)
    model_json = (_tag(Report(model_findings, verdict_override="malicious" if model_findings else "benign").to_json())
                  if backend is not None else None)
    rules_json = _tag(rules_rep.to_json())
    combined = _tag(Report(list(model_findings) + merge_rule_findings(list(rules_rep.findings)), "medium").to_json())
    ver = verify_report(combined, events)

    rules_flagged = _active(rules_rep.findings)
    model_flagged = _active(model_findings, skip_detector=True)
    agreement = ("both" if rules_flagged and model_flagged else "rules_only" if rules_flagged
                 else "model_only" if model_flagged else "none")
    disagree = backend is not None and agreement == "rules_only"

    if backend is None:
        warnings.append("rules-only mode (no model): the rules do not see slow or distributed password guessing, obfuscated "
                        "commands or attacks inside web requests, so a benign verdict is not a clearance")
    if disagree:
        names = ", ".join(sorted({f.title for f in rules_flagged})[:3])
        warnings.append(f"the rule layer flagged {len(rules_flagged)} finding(s) ({names}) but the model flagged nothing: "
                        "the verdict rests on the rules alone, a small model misses attacks (see docs/RESULTS.md)")
    if items_judged < items_total:
        warnings.append(f"{items_total - items_judged} of {items_total} items were not judged by the model "
                        "(per-window limit): use a narrower time range")
    if windows > 1:
        warnings.append(f"the log was judged in {windows} time windows: a pattern that spans a window boundary is "
                        "seen by the model only in parts (the rule layer always sees the whole log)")
    if watched and watched.unparsable:
        warnings.append(f"{watched.unparsable} of {watched.calls} model replies were not valid JSON and were treated as "
                        "routine, so the verdict may be too optimistic")
    if ver["problems"]:
        warnings.append(f"{len(ver['problems'])} claim(s) failed the check against the logs, see verify.problems")
    if not custom_profile:
        warnings.append("the default environment profile was used (internal 10.0.0.0/8, lab user names): set your own "
                        "networks and users for real logs")

    verdict = combined["verdict"]
    reliable = (not cov["warnings"] and not ver["problems"] and not disagree and items_judged >= items_total
                and not (watched and watched.unparsable) and not (backend is None and verdict == "benign"))
    return {"run_id": run_id, "mode": "model+rules" if backend is not None else "rules-only", "model": model,
            "pipeline": fingerprint(), "attack_version": mitre_db.META.get("attack_version"),
            "events": len(events), "items_total": items_total, "items_judged": items_judged, "windows": windows,
            "coverage": {"lines": cov["lines"], "understood_lines": cov["understood_lines"], "files": cov["files"]},
            "model_calls": watched.calls if watched else 0,
            "call_seconds": watched.call_seconds if watched else [], "failed_attempts": watched.failed_attempts if watched else 0, "seconds": round(time.time() - t0, 1),
            "verdict": verdict, "agreement": agreement, "reliable": reliable, "warnings": warnings,
            "profile": profile.to_json(), "report": model_json, "rules": rules_json, "combined": combined, "verify": ver}


def exit_status(out: dict) -> int:
    """For scripts and cron: 1 = malicious, 0 = benign and nothing speaks against trusting it, 2 = benign but not clearable."""
    if out["verdict"] == "malicious":
        return 1
    return 0 if out["reliable"] else 2


def banner_html(warnings: list[str]) -> str:
    if not warnings:
        return ""
    items = "".join(f"<li>{html.escape(w)}</li>" for w in warnings)
    return ('<div style="background:#fff3cd;color:#664d03;border:1px solid #ffecb5;padding:8px 14px;margin:10px;'
            f'border-radius:6px;font:14px sans-serif"><b>Read before trusting this report</b><ul>{items}</ul></div>')
