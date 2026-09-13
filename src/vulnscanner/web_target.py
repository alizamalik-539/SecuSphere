import ipaddress
import socket
from urllib.parse import urlparse

from vulnscanner.url_utils import validate_url


def _is_public_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address)

    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_web_target(url: str) -> str:
    target = validate_url(url)
    parsed = urlparse(target)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("URL must contain a valid hostname")

    try:
        addresses = {
            info[4][0]
            for info in socket.getaddrinfo(
                hostname,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        }
    except socket.gaierror as exc:
        raise ValueError("Hostname could not be resolved") from exc

    if not addresses:
        raise ValueError("Hostname could not be resolved")

    if any(not _is_public_ip(address) for address in addresses):
        raise ValueError(
            "Web scans cannot target private, loopback, link-local, or reserved addresses"
        )

    return target
