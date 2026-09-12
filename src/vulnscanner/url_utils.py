from urllib.parse import urlparse


def validate_url(url: str) -> str:
    url = url.strip()

    parsed = urlparse(url)

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("URL must use http:// or https://")

    if not parsed.netloc:
        raise ValueError("URL must contain a valid hostname")

    return url
