import re

from requests import Response

from vulnscanner.models import Finding


def collect_http_metadata(response: Response) -> dict:
    return {
        "status_code": response.status_code,
        "server": response.headers.get("Server"),
        "content_type": response.headers.get("Content-Type"),
        "content_length": response.headers.get("Content-Length"),
        "redirects": len(response.history),
    }


def check_http_metadata(
    response: Response,
) -> list[Finding]:
    findings = []

    server = response.headers.get("Server")
    powered_by = response.headers.get("X-Powered-By")
    content_type = response.headers.get("Content-Type")

    if server and re.search(r"\d", server):
        findings.append(
            Finding(
                title="Detailed Server Banner Exposed",
                url=response.url,
                severity="Informational",
                confidence="High",
                evidence=(
                    f"Server header disclosed: {server}"
                ),
                remediation=(
                    "Minimize unnecessary server version and "
                    "operating system details in HTTP response "
                    "headers where feasible."
                ),
                category="Information Disclosure",
            )
        )

    if powered_by:
        findings.append(
            Finding(
                title="Technology Disclosure via X-Powered-By",
                url=response.url,
                severity="Informational",
                confidence="High",
                evidence=(
                    f"X-Powered-By header disclosed: "
                    f"{powered_by}"
                ),
                remediation=(
                    "Remove unnecessary X-Powered-By headers "
                    "to reduce technology disclosure."
                ),
                category="Information Disclosure",
            )
        )

    if not content_type:
        findings.append(
            Finding(
                title="Missing Content-Type Header",
                url=response.url,
                severity="Low",
                confidence="High",
                evidence=(
                    "The HTTP response did not include "
                    "a Content-Type header."
                ),
                remediation=(
                    "Return an appropriate Content-Type "
                    "header for HTTP responses."
                ),
                category="HTTP Configuration",
            )
        )

    return findings
