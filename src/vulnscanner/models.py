from dataclasses import dataclass


@dataclass(slots=True)
class Finding:
    title: str
    url: str
    severity: str
    confidence: str
    evidence: str
    remediation: str
    cwe: str | None = None
