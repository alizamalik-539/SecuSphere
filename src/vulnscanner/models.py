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
    cve: str | None = None
    description: str | None = None
    owasp_top10: str | None = None
    category: str | None = None
    parameter: str | None = None
    risk_score: float | None = None
    risk_label: str | None = None
    ai_explanation: str | None = None
    ai_potential_impact: str | None = None
    ai_recommended_remediation: str | None = None


@dataclass(slots=True)
class FormInfo:
    action: str
    method: str
    inputs: list[str]


@dataclass(slots=True)
class ReconResult:
    final_url: str
    status_code: int
    scheme: str
    hostname: str
    port: int
    path: str
    query_params: dict[str, list[str]]
    page_title: str | None
    links: list[str]
    forms: list[FormInfo]
