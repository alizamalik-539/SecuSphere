from vulnscanner.models import Finding


SEVERITY_BASE_SCORES = {
    "Informational": 1.0,
    "Low": 3.0,
    "Medium": 6.0,
    "High": 8.0,
    "Critical": 10.0,
}


CONFIDENCE_MULTIPLIERS = {
    "Low": 0.70,
    "Medium": 0.85,
    "High": 1.00,
}


def calculate_risk_score(
    severity: str,
    confidence: str,
) -> float:
    if severity not in SEVERITY_BASE_SCORES:
        raise ValueError(
            f"Unsupported severity: {severity}"
        )

    if confidence not in CONFIDENCE_MULTIPLIERS:
        raise ValueError(
            f"Unsupported confidence: {confidence}"
        )

    score = (
        SEVERITY_BASE_SCORES[severity]
        * CONFIDENCE_MULTIPLIERS[confidence]
    )

    return round(
        min(max(score, 0.0), 10.0),
        1,
    )


def classify_risk_score(score: float) -> str:
    if score >= 9.0:
        return "Critical"

    if score >= 7.0:
        return "High"

    if score >= 4.0:
        return "Medium"

    if score >= 2.0:
        return "Low"

    return "Informational"


def apply_risk_score(
    finding: Finding,
) -> Finding:
    score = calculate_risk_score(
        finding.severity,
        finding.confidence,
    )

    finding.risk_score = score
    finding.risk_label = classify_risk_score(
        score
    )

    return finding


def apply_risk_scores(
    findings: list[Finding],
) -> list[Finding]:
    for finding in findings:
        apply_risk_score(finding)

    return findings
