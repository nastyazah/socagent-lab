from __future__ import annotations

import re

from . import mitre_db
from .iocs import decode_payloads
from .sessions import build_sessions, session_for


MARKER = re.compile(r"\[prose removed: \d+ words\]")


def _norm(text: str) -> str:
    return " ".join(text.split())


def _supported(value: str, pool: str) -> bool:
    parts = [p.strip(" \"'") for p in MARKER.split(_norm(str(value)))]
    return all(p in pool for p in parts if p)


def _line_text(event) -> str:
    decoded = " ".join(p["decoded"] for p in decode_payloads(event.raw))
    return _norm(event.raw + " " + decoded)


def verify_report(report: dict, events: list) -> dict:
    by_ref = {e.source_ref: e for e in events}
    sessions = build_sessions([e for e in events if e.ts is not None])
    active = [f for f in report["findings"] if f.get("severity") in ("medium", "high")]
    problems = []
    flagged = set()
    for idx, f in enumerate(active):
        refs = f.get("evidence", [])
        if not refs:
            problems.append({"finding": idx, "kind": "no_evidence", "detail": f.get("title", "")})
        pool = []
        for r in refs:
            event = by_ref.get(r)
            if event is None:
                problems.append({"finding": idx, "kind": "bad_ref", "detail": r})
                continue
            pool.append(_line_text(event))
            session = session_for(sessions, event.user, event.ts)
            if session and session.refs and session.refs[0] in by_ref:
                pool.append(_line_text(by_ref[session.refs[0]]))
        pool_text = " ".join(pool)
        for kind, values in (f.get("iocs") or {}).items():
            for value in values:
                if not _supported(value, pool_text):
                    problems.append({"finding": idx, "kind": "ioc_not_in_cited_lines", "detail": f"{kind}:{value}"})
        for tid in f.get("techniques", []):
            st = mitre_db.status(tid)
            if st != "active":
                detail = tid
                if mitre_db.replacement(tid):
                    detail += f" (replaced by {mitre_db.replacement(tid)})"
                problems.append({"finding": idx, "kind": f"technique_{st}", "detail": detail})
    if report["verdict"] == "malicious" and not any(f.get("evidence") for f in active):
        problems.append({"finding": None, "kind": "verdict_without_evidence", "detail": ""})
    for p in problems:
        if p["finding"] is not None:
            flagged.add(p["finding"])
    return {"findings": len(active), "findings_with_problems": len(flagged), "problems": problems}
