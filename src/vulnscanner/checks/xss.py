from urllib.parse import urlparse

from vulnscanner.http_client import HttpClient
from vulnscanner.models import Finding


class LocalLabOnlyError(RuntimeError):
    pass


def _require_local_lab(base_url: str) -> None:
    hostname = urlparse(base_url).hostname

    if hostname not in {"127.0.0.1", "localhost", "host.docker.internal"}:
        raise LocalLabOnlyError(
            "Active XSS checks are restricted to the local lab"
        )


def check_dvwa_reflected_xss(
    client: HttpClient,
    base_url: str,
) -> list[Finding]:
    _require_local_lab(base_url)

    target_url = (
        f"{base_url.rstrip('/')}"
        "/vulnerabilities/xss_r/"
    )

    marker = "VULNSCAN_XSS_7419"
    payload = (
        f"<script>{marker}</script>"
    )

    baseline = client.get(
        target_url,
        params={
            "name": marker,
        },
    )

    test_response = client.get(
        target_url,
        params={
            "name": payload,
        },
    )

    raw_payload_reflected = (
        payload in test_response.text
        and payload not in baseline.text
    )

    if not raw_payload_reflected:
        return []

    return [
        Finding(
            title="Potential Reflected XSS",
            url=target_url,
            severity="Medium",
            confidence="Medium",
            evidence=(
                "Controlled input supplied through parameter 'name' "
                "was reflected in the HTTP response without HTML "
                "encoding. Browser script execution was not tested."
            ),
            remediation=(
                "Apply context-aware output encoding and validate "
                "untrusted input before rendering it in HTML."
            ),
            cwe="CWE-79",
            category="Cross-Site Scripting",
            parameter="name",
        )
    ]
