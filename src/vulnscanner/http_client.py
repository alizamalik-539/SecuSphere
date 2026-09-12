import requests
from requests import Response


class HttpClientError(RuntimeError):
    pass


class HttpClient:
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.session = requests.Session()

    def get(self, url: str, **kwargs) -> Response:
        try:
            return self.session.get(
                url,
                timeout=self.timeout,
                allow_redirects=True,
                **kwargs,
            )
        except requests.RequestException as exc:
            raise HttpClientError(
                f"Unable to reach target: {url}"
            ) from exc

    def post(self, url: str, **kwargs) -> Response:
        try:
            return self.session.post(
                url,
                timeout=self.timeout,
                allow_redirects=True,
                **kwargs,
            )
        except requests.RequestException as exc:
            raise HttpClientError(
                f"Unable to reach target: {url}"
            ) from exc

    def close(self) -> None:
        self.session.close()


def fetch_url(url: str, timeout: int = 10) -> Response:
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
