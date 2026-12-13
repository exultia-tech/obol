from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class SsrfBlockedError(ValueError):
    """Raised when a URL resolves to or targets a forbidden scheme/address."""


def is_forbidden_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_forbidden_ip(str(ip.ipv4_mapped))
    return False


def validate_public_http_url(raw_url: str, resolver=socket.getaddrinfo) -> tuple[str, list[str]]:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SsrfBlockedError(f"forbidden URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise SsrfBlockedError("missing host")

    host = parsed.hostname.lower()
    if host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        raise SsrfBlockedError(f"forbidden host: {host}")

    # Direct IP literal check first
    try:
        ipaddress.ip_address(host)
        if is_forbidden_ip(host):
            raise SsrfBlockedError(f"forbidden IP literal: {host}")
        return raw_url.strip(), [host]
    except ValueError:
        pass

    try:
        infos = resolver(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SsrfBlockedError(f"DNS resolution failed for {host}: {exc}") from exc

    resolved_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0].split("%")[0]
        if is_forbidden_ip(ip_str):
            raise SsrfBlockedError(f"host {host} resolved to forbidden IP {ip_str}")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SsrfBlockedError(f"no usable IP addresses for {host}")

    return raw_url.strip(), resolved_ips
