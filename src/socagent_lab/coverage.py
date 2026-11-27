from __future__ import annotations

import re
from collections import Counter

from . import schema as S
from .tools import clean

HINTS = [
    ("failed password", re.compile(r"\bFailed password\b"), {S.SSH_FAILED}),
    ("accepted login", re.compile(r"\bAccepted (?:password|publickey|keyboard-interactive)"), {S.SSH_ACCEPTED}),
    ("invalid user", re.compile(r"\bInvalid user\b"), {S.SSH_INVALID_USER}),
    ("sudo command", re.compile(r"\bCOMMAND="), {S.SUDO_COMMAND}),
    ("cron command", re.compile(r"\) CMD \("), {S.CRON_CMD}),
]
MIN_HINT_LINES = 3
MAX_MISSED_SHARE = 0.2
MIN_FILE_LINES = 5
MAX_UNPARSED_SHARE = 0.5
MAX_UNPARSED_SHARE_NGINX = 0.1
SCAN_CHARS = 2000


def coverage_report(events: list) -> dict:
    files: dict[str, dict] = {}
    for e in events:
        f = files.setdefault(e.file, {"lines": 0, "types": Counter(), "hints": {}, "samples": {}})
        f["lines"] += 1
        f["types"][e.event_type] += 1
        raw = e.raw[:SCAN_CHARS]
        for name, rx, expected in HINTS:
            if rx.search(raw):
                h = f["hints"].setdefault(name, [0, 0])
                h[0] += 1
                if e.event_type in expected:
                    h[1] += 1
                else:
                    samples = f["samples"].setdefault(name, [])
                    if len(samples) < 2:
                        samples.append(clean(raw, 160))
    warnings = []
    out_files = {}
    for name, f in sorted(files.items()):
        unparsed = f["types"].get(S.UNPARSED, 0)
        share = unparsed / f["lines"] if f["lines"] else 0.0
        limit = MAX_UNPARSED_SHARE_NGINX if name == "nginx_access.log" else MAX_UNPARSED_SHARE
        if f["lines"] >= MIN_FILE_LINES and share > limit:
            what = "a custom log format" if name == "nginx_access.log" else "an unsupported timestamp or line format"
            warnings.append(f"{name}: {unparsed} of {f['lines']} lines could not be read at all; this looks like {what}")
        for hint, (seen, understood) in f["hints"].items():
            missed = seen - understood
            if seen >= MIN_HINT_LINES and missed / seen > MAX_MISSED_SHARE:
                sample = f["samples"].get(hint, [""])[0]
                warnings.append(f"{name}: {missed} of {seen} lines mentioning '{hint}' were not understood, so attacks of this kind may be missed. Example: {sample}")
        out_files[name] = {"lines": f["lines"], "unparsed": unparsed, "other": f["types"].get(S.OTHER, 0),
                           "understood": f["lines"] - unparsed - f["types"].get(S.OTHER, 0),
                           "hints": {k: {"seen": v[0], "understood": v[1]} for k, v in f["hints"].items()}}
    total = sum(v["lines"] for v in out_files.values())
    understood = sum(v["understood"] for v in out_files.values())
    return {"files": out_files, "lines": total, "understood_lines": understood, "warnings": warnings}
