from urllib.parse import urlparse

from vulnscanner.http_client import HttpClient
from vulnscanner.models import Finding


SQL_ERROR_MARKERS = (
    "you have an error in your sql syntax",
    "sql syntax",
    "mysqli_sql_exception",
    "warning: mysqli",
    "mysql server version",
    "mariadb server version",
)


class LocalLabOnlyError(RuntimeError):
    pass


def _require_local_lab(base_url: str) -> None:
    hostname = urlparse(base_url).hostname

    if hostname not in {"127.0.0.1", "localhost", "host.docker.internal"}:
        raise LocalLabOnlyError(
            "Active SQL injection checks are restricted to the local lab"
        )


def check_dvwa_sqli(
    client: HttpClient,
    base_url: str,
) -> list[Finding]:
    _require_local_lab(base_url)

    target_url = (
        f"{base_url.rstrip('/')}"
        "/vulnerabilities/sqli/"
    )

    baseline = client.get(
        target_url,
        params={
            "id": "1",
            "Submit": "Submit",
        },
    )

    test_response = client.get(
        target_url,
        params={
            "id": "1'",
            "Submit": "Submit",
        },
    )

    baseline_text = baseline.text.lower()
    test_text = test_response.text.lower()

    matched_marker = None

    for marker in SQL_ERROR_MARKERS:
        if (
            marker in test_text
            and marker not in baseline_text
        ):
            matched_marker = marker
            break

    if not matched_marker:
        return []

    return [
        Finding(
            title="Potential SQL Injection",
            url=target_url,
            severity="High",
            confidence="High",
            evidence=(
                "Parameter 'id' produced a database error indicator "
                f"after controlled test input. "
                f"Matched response marker: '{matched_marker}'."
            ),
            remediation=(
                "Use parameterized queries or prepared statements "
                "and avoid concatenating untrusted input into SQL."
            ),
            cwe="CWE-89",
            category="Injection",
            parameter="id",
        )
    ]
