from dataclasses import dataclass
from urllib.parse import urlparse

import requests


DEFAULT_PATHS = [
    "/admin/",
    "/config/",
    "/docs/",
    "/login.php",
    "/phpinfo.php",
    "/robots.txt",
    "/setup.php",
    "/vulnerabilities/",
]


@dataclass(slots=True)
class DirectoryResult:
    path: str
    url: str
    status_code: int
    classification: str
    location: str | None


def classify_status(status_code: int) -> str:
    if 200 <= status_code < 300:
        return "Accessible"

    if 300 <= status_code < 400:
        return "Redirect"

    if status_code in {401, 403}:
        return "Restricted"

    if status_code == 404:
        return "Not Found"

    return "Other"


def enumerate_directories(
    target_url: str,
    paths: list[str] | None = None,
    timeout: int = 5,
) -> list[DirectoryResult]:
    parsed = urlparse(target_url)

    base_url = (
        f"{parsed.scheme}://{parsed.netloc}"
    )

    results = []

    for path in paths or DEFAULT_PATHS:
        url = f"{base_url}{path}"

        try:
            response = requests.get(
                url,
                timeout=timeout,
                allow_redirects=False,
            )
        except requests.RequestException:
            continue

        results.append(
            DirectoryResult(
                path=path,
                url=url,
                status_code=response.status_code,
                classification=classify_status(
                    response.status_code
                ),
                location=response.headers.get("Location"),
            )
        )

    return results
