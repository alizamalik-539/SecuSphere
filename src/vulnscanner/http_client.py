import requests
from requests import Response


class HttpClientError(RuntimeError):
    pass


def fetch_url(url: str, timeout: int = 10) -> Response:
    """Send an HTTP GET request and return the response."""
    try:
        return requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
        )
    except requests.RequestException as exc:
        raise HttpClientError(
            f"Unable to reach target: {url}"
        ) from exc
