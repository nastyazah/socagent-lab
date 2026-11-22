"""Report contract. The rules produce it now; the LLM agent must produce the same structure later."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY = {"low": 1, "medium": 2, "high": 3}


def _ref_key(ref: str) -> tuple[str, int]:
    f, n = ref.rsplit(":", 1)
    return f, int(n)


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    summary: str
    evidence: list[str]                      # source_refs, e.g. "auth.log:86"
    techniques: list[str] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)

    def to_json(self) -> dict:
        return {"rule_id": self.rule_id, "severity": self.severity, "title": self.title,
                "summary": self.summary, "evidence": self.evidence,
                "techniques": self.techniques, "iocs": self.iocs}


@dataclass
class Report:
    findings: list[Finding]
    threshold: str = "medium"
    verdict_override: str | None = None  # the agent states its verdict; rules derive it from severities

    @property
    def verdict(self) -> str:
        if self.verdict_override is not None:
            return self.verdict_override
        top = max((SEVERITY[f.severity] for f in self.findings), default=0)
        return "malicious" if top >= SEVERITY[self.threshold] else "benign"

    @property
    def evidence(self) -> list[str]:
        refs = {r for f in self.findings if SEVERITY[f.severity] >= SEVERITY[self.threshold] for r in f.evidence}
        return sorted(refs, key=_ref_key)

    @property
    def techniques(self) -> list[str]:
        return sorted({t for f in self.findings if SEVERITY[f.severity] >= SEVERITY[self.threshold] for t in f.techniques})

    def iocs(self, kind: str) -> list[str]:
        out: list[str] = []
        for f in self.findings:
            if SEVERITY[f.severity] >= SEVERITY[self.threshold]:
                out.extend(v for v in f.iocs.get(kind, []) if v not in out)
        return out

    def to_json(self) -> dict:
        return {"verdict": self.verdict, "threshold": self.threshold,
                "findings": [f.to_json() for f in self.findings]}
