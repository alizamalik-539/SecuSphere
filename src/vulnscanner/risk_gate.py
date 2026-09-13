from vulnscanner.models import Finding


RISK_ORDER = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}


def count_risks(
    findings: list[Finding],
) -> dict[str, int]:
    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }

    for finding in findings:
        if finding.risk_label in counts:
            counts[finding.risk_label] += 1

    return counts


def meets_risk_threshold(
    findings: list[Finding],
    threshold: str,
) -> bool:
    normalized = threshold.capitalize()

    if normalized not in RISK_ORDER:
        raise ValueError(
            f"Unsupported risk threshold: {threshold}"
        )

    threshold_rank = RISK_ORDER[normalized]

    return any(
        finding.risk_label in RISK_ORDER
        and RISK_ORDER[finding.risk_label]
        >= threshold_rank
        for finding in findings
    )
