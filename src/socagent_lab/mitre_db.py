from __future__ import annotations

import json
import re
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "mitre_attack.json"

_data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
META = _data["meta"]
ENTRIES = _data["techniques"]

CURATED = [
    ("T1110", "password guessing spraying failed logins repeated attempts brute force ssh"),
    ("T1110.001", "guess passwords one account many passwords"),
    ("T1110.003", "few passwords many accounts spraying distributed sources"),
    ("T1078", "legitimate credentials stolen account login valid user successful login"),
    ("T1021.004", "ssh login from internal host pivot lateral movement"),
    ("T1059.004", "bash sh shell command execution pipe to sh"),
    ("T1027", "base64 hex encoded obfuscated printf decode payload"),
    ("T1053.003", "cron crontab scheduled job persistence"),
    ("T1136.001", "useradd new user local account created"),
    ("T1548.003", "sudo root shell elevated privileges command"),
    ("T1595", "scan scanning probing many paths 404 reconnaissance"),
    ("T1595.002", "vulnerability scanner probing admin paths"),
    ("T1190", "web exploit sql injection path traversal http attack"),
    ("T1003.008", "read etc shadow passwd credential dump"),
    ("T1105", "download curl wget fetch remote script tool transfer"),
    ("T1098.004", "authorized_keys ssh key added backdoor"),
    ("T1685.006", "clear logs delete log files truncate"),
    ("T1110.004", "credential stuffing web login many failed attempts"),
    ("T1505.003", "web shell upload php command execution through web"),
    ("T1083", "find enumerate files directories suid reconnaissance"),
    ("T1552.003", "bash history credentials shell history file"),
]


def status(tid: str) -> str:
    entry = ENTRIES.get(tid)
    return entry["status"] if entry else "unknown"


def is_active(tid: str) -> bool:
    return status(tid) == "active"


def replacement(tid: str) -> str | None:
    entry = ENTRIES.get(tid)
    return entry.get("replaced_by") if entry else None


def full_name(tid: str) -> str:
    entry = ENTRIES.get(tid)
    if entry is None:
        return ""
    if "." in tid:
        parent = ENTRIES.get(tid.split(".")[0])
        if parent:
            return f"{parent['name']}: {entry['name']}"
    return entry["name"]


def tactic_label(tid: str) -> str:
    entry = ENTRIES.get(tid)
    if entry is None:
        return ""
    return " / ".join(t.replace("-", " ").title() for t in entry["tactics"])


def _curated() -> list[tuple[str, str, str, str]]:
    out = []
    for tid, kw in CURATED:
        if not is_active(tid):
            raise ValueError(f"curated technique {tid} is not active in ATT&CK {META['attack_version']}")
        out.append((tid, full_name(tid), tactic_label(tid), kw))
    return out


TECHNIQUES = _curated()


def search(query: str, k: int = 3) -> list[tuple[str, str, str]]:
    words = set(re.findall(r"[a-z0-9_/.]+", query.lower()))
    scored = []
    for tid, name, tactic, kw in TECHNIQUES:
        hay = set(re.findall(r"[a-z0-9_/.]+", f"{tid} {name} {tactic} {kw}".lower()))
        score = len(words & hay)
        if score:
            scored.append((score, tid, name, tactic))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [(t, n, c) for _, t, n, c in scored[:k]]
