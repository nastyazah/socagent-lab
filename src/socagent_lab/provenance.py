"""Pipeline fingerprint: a short hash of every file that influences a verdict (prompts, tools, rules, parser...).

Stored in every results file. If you edit any of these files AFTER evaluating on a held-out set, the fingerprint
changes and that held-out result is no longer evidence for the new pipeline: you can see it at a glance.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

PIPELINE_FILES = ("agent.py", "triage.py", "overview.py", "tools.py", "rules.py", "profile.py", "sessions.py",
                  "parser.py", "iocs.py", "mitre_db.py", "schema.py", "data/mitre_attack.json")


def fingerprint() -> str:
    h = hashlib.sha256()
    base = Path(__file__).parent
    for name in PIPELINE_FILES:
        h.update(name.encode())
        h.update((base / name).read_bytes())
    return h.hexdigest()[:12]
