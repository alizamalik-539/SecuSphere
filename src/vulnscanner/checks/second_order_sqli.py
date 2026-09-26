from urllib.parse import urlparse

from vulnscanner.http_client import HttpClient
from vulnscanner.models import Finding


class LocalLabOnlyError(RuntimeError):
    pass


def _require_local_lab(base_url: str) -> None:
    hostname = urlparse(base_url).hostname

    if hostname not in {"127.0.0.1", "localhost", "host.docker.internal"}:
        raise LocalLabOnlyError(
            "Second-order SQL injection checks are restricted to the local lab"
        )


def check_second_order_sqli(
    client: HttpClient,
    base_url: str,
) -> list[Finding]:
    _require_local_lab(base_url)

    base_url = base_url.rstrip("/")

    baseline_store = client.post(
        f"{base_url}/store",
        json={"value": "normal-value"},
    ).json()

    baseline_id = baseline_store.get("record_id")

    if baseline_id is None:
        return []

    baseline_trigger = client.get(
        f"{base_url}/trigger/{baseline_id}"
    ).json()

    test_store = client.post(
        f"{base_url}/store",
        json={"value": "VULNSCAN_SECOND_ORDER'"},
    ).json()

    test_id = test_store.get("record_id")

    if test_id is None:
        return []

    test_trigger = client.get(
        f"{base_url}/trigger/{test_id}"
    ).json()

    baseline_error = (
        baseline_trigger.get("status")
        == "database_error"
    )

    test_error = (
        test_trigger.get("status")
        == "database_error"
    )

    if baseline_error or not test_error:
        return []

    error_text = test_trigger.get(
        "error",
        "database error",
    )

    return [
        Finding(
            title="Potential Second-Order SQL Injection",
            url=f"{base_url}/trigger/{test_id}",
            severity="High",
            confidence="High",
            evidence=(
                "Controlled input was stored successfully and only "
                "caused a database error when the stored value was "
                "later reused in a SQL query. "
                f"Database response: {error_text}"
            ),
            remediation=(
                "Use parameterized queries or prepared statements "
                "when stored data is later reused in SQL queries. "
                "Previously stored input must still be treated as "
                "untrusted data."
            ),
            cwe="CWE-89",
            category="Injection",
            parameter="value",
        )
    ]
