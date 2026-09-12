from urllib.parse import parse_qs, urljoin, urlparse

from bs4 import BeautifulSoup
from requests import Response

from vulnscanner.models import FormInfo, ReconResult


def collect_basic_recon(response: Response) -> ReconResult:
    parsed = urlparse(response.url)
    soup = BeautifulSoup(response.text, "html.parser")

    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    page_title = None
    if soup.title:
        page_title = soup.title.get_text(strip=True)

    links = set()

    for tag in soup.find_all("a", href=True):
        absolute_url = urljoin(response.url, tag["href"])
        link = urlparse(absolute_url)

        if link.scheme in {"http", "https"}:
            links.add(absolute_url)

    forms = []

    for form in soup.find_all("form"):
        action = urljoin(
            response.url,
            form.get("action") or response.url,
        )

        method = form.get("method", "get").upper()

        inputs = [
            field.get("name")
            for field in form.find_all(
                ["input", "textarea", "select"]
            )
            if field.get("name")
        ]

        forms.append(
            FormInfo(
                action=action,
                method=method,
                inputs=inputs,
            )
        )

    return ReconResult(
        final_url=response.url,
        status_code=response.status_code,
        scheme=parsed.scheme,
        hostname=parsed.hostname or "",
        port=port,
        path=parsed.path or "/",
        query_params=parse_qs(
            parsed.query,
            keep_blank_values=True,
        ),
        page_title=page_title,
        links=sorted(links),
        forms=forms,
    )
