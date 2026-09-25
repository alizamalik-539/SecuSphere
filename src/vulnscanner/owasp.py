from vulnscanner.models import Finding


OWASP_A02 = "A02:2025 - Security Misconfiguration"
OWASP_A05 = "A05:2025 - Injection"


CWE_TO_OWASP = {
    "CWE-79": OWASP_A05,
    "CWE-89": OWASP_A05,
    "CWE-614": OWASP_A02,
    "CWE-1004": OWASP_A02,
}


CATEGORY_TO_OWASP = {
    "Security Headers": OWASP_A02,
    "HTTP Configuration": OWASP_A02,
    "Cookie Security": OWASP_A02,
}


def map_finding_to_owasp(
    finding: Finding,
) -> str | None:
    if finding.cwe:
        cwes = [
            item.strip()
            for item in finding.cwe.split(",")
        ]

        for cwe in cwes:
            mapped = CWE_TO_OWASP.get(cwe)

            if mapped:
                return mapped

    return CATEGORY_TO_OWASP.get(
        finding.category or ""
    )


def apply_owasp_mappings(
    findings: list[Finding],
) -> None:
    for finding in findings:
        finding.owasp_top10 = (
            map_finding_to_owasp(finding)
        )
