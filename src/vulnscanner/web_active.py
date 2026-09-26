from urllib.parse import urlparse

from vulnscanner.checks.second_order_sqli import check_second_order_sqli
from vulnscanner.checks.sqli import check_dvwa_sqli
from vulnscanner.checks.xss import check_dvwa_reflected_xss
from vulnscanner.dvwa_auth import DVWAAuthError, login_dvwa
from vulnscanner.http_client import (
    HttpClient,
    HttpClientError,
    fetch_url,
)
from vulnscanner.models import Finding
from vulnscanner.nuclei import (
    NucleiExecutionError,
    get_docker_container_ip,
    run_nuclei_docker,
)
from vulnscanner.wpscan import (
    WPScanExecutionError,
    run_wpscan_docker,
    validate_wpscan_lab_target,
)


class AuthorizedActiveScanError(RuntimeError):
    pass


PROFILE_PORTS = {
    "dvwa": 4280,
    "nuclei": 4280,
    "second_order": 9001,
    "wpscan": 8081,
}

WEB_ACTIVE_PROFILES = {
    "dvwa",
    "second_order",
}


def validate_authorized_active_target(
    target_url: str,
    profile: str,
) -> None:
    if profile not in WEB_ACTIVE_PROFILES:
        raise ValueError(
            f"Active profile '{profile}' is CLI-only and is not exposed through the Web UI"
        )

    parsed = urlparse(target_url)

    if parsed.hostname not in {"localhost", "127.0.0.1"}:
        raise ValueError(
            "Authorized active Web scans are restricted to local labs"
        )

    expected_port = PROFILE_PORTS.get(profile)

    if expected_port is None:
        raise ValueError("Unsupported active scan profile")

    if parsed.port != expected_port:
        raise ValueError(
            f"Active profile '{profile}' requires local port "
            f"{expected_port}"
        )




def _transport_url(target_url: str) -> str:
    parsed = urlparse(target_url)

    if parsed.hostname not in {"localhost", "127.0.0.1"}:
        return target_url

    netloc = "host.docker.internal"

    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"

    return parsed._replace(netloc=netloc).geturl()


def fetch_local_lab_url(target_url: str):
    transport_url = _transport_url(target_url)
    response = fetch_url(transport_url)

    transport_origin = _origin(transport_url)
    public_origin = _origin(target_url)

    response.url = response.url.replace(
        transport_origin,
        public_origin,
        1,
    )

    return response

def _origin(target_url: str) -> str:
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.hostname}"

    if parsed.port:
        origin += f":{parsed.port}"

    return origin


def _normalize_findings(
    findings: list[Finding],
    internal_base: str,
    public_base: str,
) -> None:
    for finding in findings:
        finding.url = finding.url.replace(
            internal_base,
            public_base,
        )
        finding.evidence = finding.evidence.replace(
            internal_base,
            public_base,
        )


def run_authorized_active_profile(
    target_url: str,
    profile: str,
) -> list[Finding]:
    validate_authorized_active_target(
        target_url,
        profile,
    )

    parsed = urlparse(target_url)
    public_base = (
        f"{parsed.scheme}://{parsed.netloc}"
    )

    if profile == "dvwa":
        client = HttpClient()

        try:
            transport_base = _origin(
                _transport_url(target_url)
            )

            base = login_dvwa(
                client,
                transport_base,
            )

            findings = []
            findings.extend(
                check_dvwa_sqli(client, base)
            )
            findings.extend(
                check_dvwa_reflected_xss(client, base)
            )
            _normalize_findings(
                findings,
                transport_base,
                public_base,
            )
            return findings

        except (
            HttpClientError,
            DVWAAuthError,
        ) as exc:
            raise AuthorizedActiveScanError(
                str(exc)
            ) from exc

        finally:
            client.close()

    if profile == "second_order":
        client = HttpClient()

        try:
            transport_base = _origin(
                _transport_url(target_url)
            )

            findings = check_second_order_sqli(
                client,
                transport_base,
            )

            _normalize_findings(
                findings,
                transport_base,
                public_base,
            )
            return findings

        except HttpClientError as exc:
            raise AuthorizedActiveScanError(
                str(exc)
            ) from exc

        finally:
            client.close()

    if profile == "nuclei":
        try:
            dvwa_ip = get_docker_container_ip()
            internal_base = f"http://{dvwa_ip}"

            findings = run_nuclei_docker(
                target_url=f"{internal_base}/",
                template_path=[
                    "http/technologies/php-detect.yaml",
                    "http/technologies/apache/apache-detect.yaml",
                    "http/miscellaneous/robots-txt-endpoint.yaml",
                    "http/exposures/configs/phpinfo-files.yaml",
                ],
                docker_network="dvwa_dvwa",
            )

            _normalize_findings(
                findings,
                internal_base,
                public_base,
            )
            return findings

        except NucleiExecutionError as exc:
            raise AuthorizedActiveScanError(
                str(exc)
            ) from exc

    if profile == "wpscan":
        try:
            validate_wpscan_lab_target(target_url)

            findings = run_wpscan_docker(
                target_url="http://wordpress",
                docker_network="wordpress_default",
            )

            _normalize_findings(
                findings,
                "http://wordpress",
                public_base,
            )
            return findings

        except WPScanExecutionError as exc:
            raise AuthorizedActiveScanError(
                str(exc)
            ) from exc

    raise AuthorizedActiveScanError(
        "Unsupported active scan profile"
    )
