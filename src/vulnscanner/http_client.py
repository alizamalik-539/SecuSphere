import requests
from requests import Response


def fetch_url(url: str, timeout: int = 10) -> Response:
    """Send an HTTP GET request and return the response."""
    return requests.get(
        url,
        timeout=timeout,
        allow_redirects=True,
    )
