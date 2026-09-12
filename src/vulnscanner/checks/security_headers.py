from requests import Response

from vulnscanner.models import Finding


SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "severity": "Medium",
        "remediation": "Define an appropriate Content-Security-Policy header.",
    },
    "X-Frame-Options": {
        "severity": "Low",
        "remediation": "Set X-Frame-Options to DENY or SAMEORIGIN where appropriate.",
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "remediation": "Set X-Content-Type-Options to nosniff.",
    },
    "Referrer-Policy": {
        "severity": "Low",
        "remediation": "Define an appropriate Referrer-Policy.",
    },
    "Permissions-Policy": {
        "severity": "Low",
        "remediation": "Define a Permissions-Policy restricting unnecessary browser features.",
    },
}


def check_security_headers(
    response: Response,
) -> list[Finding]:
    findings = []

    for header, metadata in SECURITY_HEADERS.items():
        if header not in response.headers:
            findings.append(
                Finding(
                    title=f"Missing Security Header: {header}",
                    url=response.url,
                    severity=metadata["severity"],
                    confidence="High",
                    evidence=(
                        f"{header} header was not present "
                        "in the HTTP response."
                    ),
                    remediation=metadata["remediation"],
                    category="Security Headers",
                )
            )

    if response.url.lower().startswith("https://"):
        if "Strict-Transport-Security" not in response.headers:
            findings.append(
                Finding(
                    title=(
                        "Missing Security Header: "
                        "Strict-Transport-Security"
                    ),
                    url=response.url,
                    severity="Medium",
                    confidence="High",
                    evidence=(
                        "Strict-Transport-Security header was not present "
                        "in the HTTPS response."
                    ),
                    remediation=(
                        "Set an appropriate Strict-Transport-Security header "
                        "for HTTPS responses."
                    ),
                    category="Security Headers",
                )
            )

    return findings
