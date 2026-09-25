import json
from dataclasses import dataclass

from vulnscanner.models import Finding


@dataclass(slots=True)
class NucleiResult:
    template_id: str
    name: str
    severity: str
    url: str
    matched_at: str
    extracted_results: list[str]
    cwe_ids: list[str]


def parse_nuclei_line(line: str) -> NucleiResult:
    data = json.loads(line)

    info = data.get("info", {})
    classification = info.get("classification", {})

    cwe_ids = classification.get("cwe-id") or []

    if isinstance(cwe_ids, str):
        cwe_ids = [cwe_ids]

    return NucleiResult(
        template_id=data.get("template-id", ""),
        name=info.get("name", ""),
        severity=info.get("severity", "info"),
        url=data.get("url", ""),
        matched_at=data.get("matched-at", ""),
        extracted_results=data.get("extracted-results") or [],
        cwe_ids=cwe_ids,
    )

def parse_nuclei_output(output: str) -> list[NucleiResult]:
    results: list[NucleiResult] = []

    for line in output.splitlines():
        line = line.strip()

        if not line:
            continue

        results.append(parse_nuclei_line(line))

    return results


NUCLEI_SEVERITY_MAP = {
    "info": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}


def nuclei_result_to_finding(result: NucleiResult) -> Finding:
    severity = NUCLEI_SEVERITY_MAP.get(
        result.severity.lower(),
        "Informational",
    )

    evidence_parts = [
        f"Nuclei template {result.template_id} matched",
    ]

    if result.matched_at:
        evidence_parts.append(f"at {result.matched_at}")

    if result.extracted_results:
        evidence_parts.append(
            "extracted: " + ", ".join(result.extracted_results)
        )

    return Finding(
        title=result.name or result.template_id,
        url=result.url or result.matched_at,
        severity=severity,
        confidence="Medium",
        evidence="; ".join(evidence_parts),
        remediation=(
            "Review the condition identified by the Nuclei template "
            "and apply the appropriate security remediation."
        ),
        cwe=", ".join(result.cwe_ids) if result.cwe_ids else None,
        category="Nuclei",
    )
