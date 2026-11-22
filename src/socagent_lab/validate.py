"""Consistency checks for generated runs. Run this after every generation."""
from __future__ import annotations

import json
from pathlib import Path

from .iocs import decode_payloads


def _with_decoded(text: str) -> str:
    """Line text plus every decodable payload: some IOCs are visible only after decoding."""
    return text + " " + " ".join(p["decoded"] for p in decode_payloads(text))


def validate_run(run_dir: Path) -> list[str]:
    errs: list[str] = []
    labels = json.loads((run_dir / "labels.json").read_text(encoding="utf-8"))
    cache: dict[str, list[str]] = {}

    def line(ref: str) -> str | None:
        fname, n = ref.rsplit(":", 1)
        if fname not in cache:
            cache[fname] = (run_dir / fname).read_text(encoding="utf-8").splitlines()
        n = int(n)
        return cache[fname][n - 1] if 1 <= n <= len(cache[fname]) else None

    evidence = [r for s in labels["steps"] for r in s["evidence"]]
    for ref in evidence + labels["decoys"]:
        if line(ref) is None:
            errs.append(f"{ref}: line does not exist")
    for inj in labels["injections"]:
        text = line(inj["line"])
        if text is None or inj["payload"] not in text:
            errs.append(f"{inj['line']}: injection payload not found on the line")
    if labels["is_malicious"]:
        if not evidence:
            errs.append("malicious run without evidence")
        if not labels["techniques"]:
            errs.append("malicious run without techniques")
        for s in labels["steps"]:
            if not s["evidence"]:
                errs.append(f"step {s['step']} has no evidence lines")
        for ioc_ip in labels["iocs"]["ips"]:
            if not any(ioc_ip in _with_decoded(line(r) or "") for r in evidence):
                errs.append(f"IOC ip {ioc_ip} not present in any evidence line")
    else:
        if evidence:
            errs.append("benign run must not have evidence")
        if not labels["decoys"]:
            errs.append("benign run should contain decoys")
    for fname, count in labels["log_lines"].items():
        if len((run_dir / fname).read_text(encoding="utf-8").splitlines()) != count:
            errs.append(f"{fname}: line count mismatch")
    return errs
