"""Self-contained HTML incident report for one run.

Log text is attacker-controlled, so the page is built defensively: every dynamic string is HTML-escaped after
control/bidi characters are stripped, the page contains NO script, and a strict Content-Security-Policy forbids
everything except inline CSS. Opening a report of a hostile log therefore cannot execute anything.
"""
from __future__ import annotations

import html
import re
from datetime import timezone

from . import mitre_db
from . import schema as S
from .schema import NormalizedEvent
from .sessions import build_sessions, session_for
from .tools import _CTRL

_TECH_NAME = {t[0]: t[1] for t in mitre_db.TECHNIQUES}
_CAT_TITLE = {"triage:ssh_failures": "Suspicious SSH failure pattern", "triage:logins": "Suspicious login",
              "triage:commands": "Suspicious command", "triage:accounts": "Suspicious account or scheduled-job change",
              "triage:web": "Suspicious web client"}
_BOOKKEEPING = {S.SESSION_OPENED, S.SESSION_CLOSED, S.LOGIND_SESSION}   # lines nobody is expected to cite
CONTEXT_LINES = 2       # neighbouring log lines shown (dimmed) around every cited line
MAX_CITED_ROWS = 80     # long reports (e.g. 90 cited failures) show the first and last half
_CSS = """
:root{--bg:#fff;--fg:#1b1f23;--mut:#5b6570;--card:#f5f6f8;--line:#dde1e6;--ok:#1a7f37;--bad:#cf222e;--warn:#9a6700;--hi:#fff3cd;--gold:#ddf4e4;}
@media (prefers-color-scheme:dark){:root{--bg:#14171a;--fg:#e6e8ea;--mut:#98a1ab;--card:#1d2226;--line:#2f363d;--ok:#3fb950;--bad:#ff7b72;--warn:#d29922;--hi:#3b3417;--gold:#173a24;}}
body{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px;max-width:1100px;margin-inline:auto}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px}.mut{color:var(--mut)}
.badge{display:inline-block;padding:2px 10px;border-radius:12px;font-weight:600;font-size:13px;color:#fff}
.malicious{background:var(--bad)}.benign{background:var(--ok)}.error{background:var(--warn)}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:10px 0}
.sev{font-size:12px;font-weight:700;text-transform:uppercase;margin-right:8px}.high{color:var(--bad)}.medium,.low{color:var(--warn)}
code,.mono{font-family:ui-monospace,monospace;font-size:12.5px}.chip{background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:0 6px;margin:2px 4px 2px 0;display:inline-block}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top}
tr.cited{background:var(--hi)}tr.ctx{opacity:.6}tr.rel{opacity:1;box-shadow:inset 3px 0 0 var(--warn)}tr.gold{background:var(--gold)}td.t{white-space:nowrap}td.x{word-break:break-all}
.wrap{overflow-x:auto}a{color:inherit}
"""


def _safe(value, limit: int = 400) -> str:
    s = " ".join(_CTRL.sub(" ", str(value)).split())
    s = s if len(s) <= limit else s[: limit - 1] + "…"
    return html.escape(s, quote=True)


def _anchor(ref: str) -> str:
    return "L-" + re.sub(r"[^A-Za-z0-9_-]", "-", ref)


def _chips(values) -> str:
    return "".join(f'<span class="chip mono">{_safe(v, 160)}</span>' for v in values)


def render_report_html(row: dict, events: list[NormalizedEvent], results_meta: dict, labels: dict | None = None,
                       context: int = CONTEXT_LINES) -> str:
    rep = row["report"]
    by_ref = {e.source_ref: e for e in events}
    cited = []
    for f in rep["findings"]:
        if f["severity"] in ("medium", "high"):
            cited += [r for r in f["evidence"] if r not in cited]
    gold = {r for s in labels["steps"] for r in s["evidence"]} if labels else set()
    decoys = set(labels["decoys"]) if labels else set()
    ordered = sorted((r for r in cited if r in by_ref), key=lambda r: (by_ref[r].ts is None, by_ref[r].ts, r))
    omitted = 0
    if len(ordered) > MAX_CITED_ROWS:
        omitted = len(ordered) - MAX_CITED_ROWS
        ordered = ordered[: MAX_CITED_ROWS // 2] + ordered[-(MAX_CITED_ROWS // 2):]
    cited_shown = set(ordered)
    by_file: dict[str, list[NormalizedEvent]] = {}
    for e in events:
        by_file.setdefault(e.file, []).append(e)
    for lst in by_file.values():
        lst.sort(key=lambda e: e.line_no)
    show = set(cited_shown)
    sessions = build_sessions([e for e in events if e.ts is not None])
    related: set[str] = set()
    for r in cited_shown:       # the SSH login behind a cited sudo command explains WHY it matters
        e = by_ref[r]
        if e.event_type == S.SUDO_COMMAND:
            sess = session_for(sessions, e.user, e.ts)
            if sess and sess.refs and sess.refs[0] in by_ref:
                related.add(sess.refs[0])
    show |= related
    for r in cited_shown:
        lst = by_file[by_ref[r].file]
        i = next(k for k, e in enumerate(lst) if e.source_ref == r)
        show.update(e.source_ref for e in lst[max(0, i - context): i + context + 1])
    rows = sorted(show, key=lambda r: (by_ref[r].ts is None, by_ref[r].ts, by_ref[r].file, by_ref[r].line_no))

    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f"<title>Incident report: {_safe(row['run_id'], 80)}</title><style>{_CSS}</style></head><body>"]
    verdict = rep["verdict"]
    out.append(f'<h1>Incident report <span class="badge {_safe(verdict, 12)}">{_safe(verdict, 12)}</span></h1>')
    out.append(f'<div class="mut">run <code>{_safe(row["run_id"], 80)}</code> · model <code>{_safe(results_meta.get("model", "?"), 60)}</code>'
               f' · mode <code>{_safe(results_meta.get("mode", "?"), 20)}</code> · pipeline <code>{_safe(results_meta.get("fingerprint", "?"), 20)}</code>'
               f' · {len(ordered)} cited log lines</div>')
    out.append('<div class="card mut">Log text below is untrusted data from the monitored host. It is shown escaped and is never executed.</div>')

    out.append("<h2>Findings</h2>")
    if not rep["findings"]:
        out.append('<div class="card mut">No findings: the analysis considered the activity routine.</div>')
    for f in rep["findings"]:
        techs = "".join(f'<span class="chip mono">{_safe(t, 12)} {_safe(_TECH_NAME.get(t, ""), 60)}</span>' for t in f["techniques"])
        iocs = "".join(f'<div class="mut">{_safe(k, 12)}: {_chips(v)}</div>' for k, v in f["iocs"].items() if v)
        refs = ", ".join(f'<a href="#{_anchor(r)}" class="mono">{_safe(r, 40)}</a>' for r in f["evidence"][:12])
        more = f" +{len(f['evidence']) - 12} more" if len(f["evidence"]) > 12 else ""
        title = _CAT_TITLE.get(f["rule_id"], f["title"])
        out.append(f'<div class="card"><span class="sev {_safe(f["severity"], 8)}">{_safe(f["severity"], 8)}</span><b>{_safe(title, 120)}</b>'
                   f'<div>{_safe(f["summary"], 500)}</div><div>{techs}</div>{iocs}<div class="mut">evidence: {refs}{more}</div></div>')

    out.append("<h2>Evidence timeline</h2>")
    out.append('<div class="mut">Highlighted rows are cited by the analysis; dimmed rows are neighbouring lines shown for context.'
               + (f" {omitted} further cited lines are omitted from the middle of this table." if omitted else "") + "</div>")
    if not rows:
        out.append('<div class="card mut">No log lines were cited.</div>')
    else:
        out.append('<div class="wrap"><table><tr><th>time (UTC)</th><th>line</th><th>type</th><th>log text</th>' + ("<th>truth</th>" if labels else "") + "</tr>")
    for r in rows:
        e = by_ref[r]
        is_cited = r in cited_shown
        truth = ("gold" if r in gold else "decoy" if r in decoys else "noise") if labels else ""
        cls = ("cited " if is_cited else "ctx ") + ("rel " if r in related and not is_cited else "") + ("gold" if truth == "gold" else "")
        when = e.ts.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if e.ts else "?"
        ident = f' id="{_anchor(r)}"' if is_cited else ""
        out.append(f'<tr{ident} class="{cls.strip()}"><td class="t mono">{when}</td><td class="mono">{_safe(r, 40)}</td>'
                   f'<td class="mono">{_safe(e.event_type, 30)}{" (login of the cited session)" if r in related and not is_cited else ""}</td><td class="x mono">{_safe(e.raw, 500)}</td>'
                   + (f'<td>{truth}</td>' if labels else "") + "</tr>")
    if rows:
        out.append("</table></div>")

    if labels:
        out.append("<h2>Ground truth comparison (evaluation only)</h2>")
        out.append(f'<div class="card">expected verdict <b>{_safe(labels["expected_verdict"], 12)}</b> · model said <b>{_safe(verdict, 12)}</b>')
        is_core = lambda r: r in by_ref and by_ref[r].event_type not in _BOOKKEEPING
        for s in labels["steps"]:
            hit = [r for r in s["evidence"] if r in cited]
            core = [r for r in s["evidence"] if is_core(r)]
            hit_core = [r for r in core if r in cited]
            mark = "covered ✓" if hit else "not covered ✗"
            out.append(f'<div class="mut">step {s["step"]}: {_safe(s["description"], 200)} · {mark} · '
                       f'key lines cited {len(hit_core)} of {len(core)} (all lines {len(hit)} of {len(s["evidence"])})</div>')
        missed = [r for s in labels["steps"] for r in s["evidence"] if r not in cited and r in by_ref]
        missed_core = [r for r in missed if is_core(r)]
        wrongly = [r for r in cited if r in decoys]
        out.append(f'<div>missed evidence lines: {len(missed)} (key {len(missed_core)}, session bookkeeping {len(missed) - len(missed_core)})'
                   f' · decoy lines cited (false alarm): {len(wrongly)}</div></div>')
        if missed_core:
            out.append('<div class="mut">Missed KEY lines (session bookkeeping lines are not listed):</div>')
            out.append('<div class="wrap"><table><tr><th>missed line</th><th>log text</th></tr>')
            for r in missed_core[:15]:
                out.append(f'<tr><td class="mono">{_safe(r, 40)}</td><td class="x mono">{_safe(by_ref[r].raw, 400)}</td></tr>')
            out.append("</table></div>")
    out.append("</body></html>")
    return "".join(out)
