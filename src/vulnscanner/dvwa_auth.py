from urllib.parse import urlparse, urlunparse

from bs4 import BeautifulSoup

from vulnscanner.http_client import HttpClient


class DVWAAuthError(RuntimeError):
    pass


def normalize_dvwa_base_url(base_url: str) -> str:
    parsed = urlparse(base_url.rstrip("/"))

    hostname = parsed.hostname

    if hostname == "localhost":
        netloc = "127.0.0.1"

        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"

        parsed = parsed._replace(netloc=netloc)

    return urlunparse(parsed).rstrip("/")


def _remove_cookie_by_name(
    client: HttpClient,
    name: str,
) -> None:
    for cookie in list(client.session.cookies):
        if cookie.name == name:
            client.session.cookies.clear(
                domain=cookie.domain,
                path=cookie.path,
                name=cookie.name,
            )


def login_dvwa(
    client: HttpClient,
    base_url: str,
    username: str = "admin",
    password: str = "password",
) -> str:
    base_url = normalize_dvwa_base_url(base_url)

    login_url = f"{base_url}/login.php"

    login_page = client.get(login_url)

    soup = BeautifulSoup(
        login_page.text,
        "html.parser",
    )

    token_input = soup.find(
        "input",
        {"name": "user_token"},
    )

    if not token_input or not token_input.get("value"):
        raise DVWAAuthError(
            "Unable to obtain DVWA login CSRF token"
        )

    response = client.post(
        login_url,
        data={
            "username": username,
            "password": password,
            "Login": "Login",
            "user_token": token_input["value"],
        },
    )

    if response.url.endswith("/login.php"):
        raise DVWAAuthError(
            "DVWA authentication failed"
        )

    _remove_cookie_by_name(
        client,
        "security",
    )

    cookie_domain = urlparse(base_url).hostname

    client.session.cookies.set(
        "security",
        "low",
        domain=cookie_domain,
        path="/",
    )

    return base_url
