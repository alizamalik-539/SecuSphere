from urllib.parse import urljoin

import requests
from requests import Response

from vulnscanner.http_client import HttpClientError
from vulnscanner.web_target import validate_web_target


MAX_REDIRECTS = 5
REDIRECT_CODES = {301, 302, 303, 307, 308}


def fetch_public_url(
    url: str,
    timeout: int = 10,
    max_redirects: int = MAX_REDIRECTS,
) -> Response:
    current_url = validate_web_target(url)

    for redirect_count in range(max_redirects + 1):
        try:
            response = requests.get(
                current_url,
                timeout=timeout,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise HttpClientError(
                f"Unable to reach target: {current_url}"
            ) from exc

        if response.status_code not in REDIRECT_CODES:
            return response

        location = response.headers.get("Location")

        if not location:
            return response

        if redirect_count >= max_redirects:
            raise HttpClientError("Too many redirects")

        next_url = urljoin(current_url, location)

        current_url = validate_web_target(next_url)

    raise HttpClientError("Too many redirects")
