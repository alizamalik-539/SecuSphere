import json
from datetime import datetime, timezone
from pathlib import Path

from vulnscanner.models import Finding


def _serialize_finding(
    finding: Finding,
) -> dict:
    return {
        "title": finding.title,
        "category": finding.category,
        "url": finding.url,
        "parameter": finding.parameter,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "cwe": finding.cwe,
        "cve": finding.cve,
        "description": finding.description,
        "owasp_top10": finding.owasp_top10,
        "risk_score": finding.risk_score,
        "risk_label": finding.risk_label,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "ai_explanation": finding.ai_explanation,
        "ai_potential_impact": (
            finding.ai_potential_impact
        ),
        "ai_recommended_remediation": (
            finding.ai_recommended_remediation
        ),
    }


def generate_json_report(
    target: str,
    findings: list[Finding],
    output_path: str,
) -> Path:
    output = Path(output_path)

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    ordered_findings = sorted(
        findings,
        key=lambda finding: (
            finding.risk_score
            if finding.risk_score is not None
            else -1
        ),
        reverse=True,
    )

    risk_summary = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }

    for finding in ordered_findings:
        if finding.risk_label in risk_summary:
            risk_summary[finding.risk_label] += 1

    payload = {
        "schema_version": "1.1",
        "scanner": "AI Web Vulnerability Scanner",
        "target": target,
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_findings": len(
            ordered_findings
        ),
        "risk_summary": risk_summary,
        "findings": [
            _serialize_finding(finding)
            for finding in ordered_findings
        ],
    }

    output.write_text(
        json.dumps(
            payload,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    return output
