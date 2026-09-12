import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

from vulnscanner.models import Finding


@dataclass(slots=True)
class TLSInfo:
    hostname: str
    port: int
    protocol: str
    cipher: str
    certificate_subject: str
    certificate_issuer: str
    valid_from: str
    valid_until: str
    days_remaining: int


class TLSError(RuntimeError):
    pass


def _format_name(name) -> str:
    parts = []

    for item in name:
        for key, value in item:
            parts.append(f"{key}={value}")

    return ", ".join(parts)


def inspect_tls(
    url: str,
    timeout: int = 10,
) -> TLSInfo:
    parsed = urlparse(url)

    if parsed.scheme != "https":
        raise TLSError(
            "TLS analysis requires an https:// target"
        )

    hostname = parsed.hostname

    if not hostname:
        raise TLSError(
            "Unable to determine TLS hostname"
        )

    port = parsed.port or 443

    context = ssl.create_default_context()

    try:
        with socket.create_connection(
            (hostname, port),
            timeout=timeout,
        ) as tcp_socket:
            with context.wrap_socket(
                tcp_socket,
                server_hostname=hostname,
            ) as tls_socket:
                certificate = tls_socket.getpeercert()

                cipher_info = tls_socket.cipher()
                cipher = (
                    cipher_info[0]
                    if cipher_info
                    else "Unknown"
                )

                protocol = (
                    tls_socket.version()
                    or "Unknown"
                )

    except (OSError, ssl.SSLError) as exc:
        raise TLSError(
            f"Unable to establish TLS connection "
            f"to {hostname}:{port}"
        ) from exc

    not_before = certificate.get("notBefore")
    not_after = certificate.get("notAfter")

    if not not_before or not not_after:
        raise TLSError(
            "Certificate validity dates are unavailable"
        )

    valid_from_dt = datetime.strptime(
        not_before,
        "%b %d %H:%M:%S %Y %Z",
    ).replace(tzinfo=timezone.utc)

    valid_until_dt = datetime.strptime(
        not_after,
        "%b %d %H:%M:%S %Y %Z",
    ).replace(tzinfo=timezone.utc)

    days_remaining = (
        valid_until_dt - datetime.now(timezone.utc)
    ).days

    return TLSInfo(
        hostname=hostname,
        port=port,
        protocol=protocol,
        cipher=cipher,
        certificate_subject=_format_name(
            certificate.get("subject", ())
        ),
        certificate_issuer=_format_name(
            certificate.get("issuer", ())
        ),
        valid_from=valid_from_dt.isoformat(),
        valid_until=valid_until_dt.isoformat(),
        days_remaining=days_remaining,
    )


def check_tls_security(
    url: str,
    tls_info: TLSInfo,
) -> list[Finding]:
    findings = []

    if tls_info.days_remaining < 0:
        findings.append(
            Finding(
                title="Expired TLS Certificate",
                url=url,
                severity="High",
                confidence="High",
                evidence=(
                    f"The TLS certificate expired "
                    f"{abs(tls_info.days_remaining)} "
                    "days ago."
                ),
                remediation=(
                    "Renew and deploy a valid TLS "
                    "certificate."
                ),
                category="TLS Security",
            )
        )

    elif tls_info.days_remaining <= 30:
        findings.append(
            Finding(
                title="TLS Certificate Expiring Soon",
                url=url,
                severity="Low",
                confidence="High",
                evidence=(
                    f"The TLS certificate expires in "
                    f"{tls_info.days_remaining} days."
                ),
                remediation=(
                    "Renew the TLS certificate before "
                    "expiration."
                ),
                category="TLS Security",
            )
        )

    if tls_info.protocol in {
        "TLSv1",
        "TLSv1.1",
    }:
        findings.append(
            Finding(
                title="Deprecated TLS Protocol",
                url=url,
                severity="Medium",
                confidence="High",
                evidence=(
                    f"The connection negotiated "
                    f"{tls_info.protocol}."
                ),
                remediation=(
                    "Disable deprecated TLS versions "
                    "and support TLS 1.2 or TLS 1.3."
                ),
                category="TLS Security",
            )
        )

    return findings
