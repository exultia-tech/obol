from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlparse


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
    if parsed.username is not None or parsed.password is not None:
        raise SsrfBlockedError("URL credentials forbidden")
    if not parsed.hostname:
        raise SsrfBlockedError("missing host")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise SsrfBlockedError("invalid port") from exc

    host = parsed.hostname.lower()
    if host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        raise SsrfBlockedError(f"forbidden host: {host}")

    # Direct IP literal check first
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if is_forbidden_ip(host):
            raise SsrfBlockedError(f"forbidden IP literal: {host}")
        return raw_url.strip(), [host]

    try:
        infos = resolver(host, explicit_port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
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


def fetch_public_http_bytes(
    raw_url: str,
    *,
    max_bytes: int,
    timeout: int = 10,
    max_redirects: int = 3,
    resolver=socket.getaddrinfo,
    connector=socket.create_connection,
) -> bytes:
    """Fetch HTTP(S) bytes pinned to a validated public IP with per-hop redirect checks."""
    current_url = raw_url
    for hop in range(max_redirects + 1):
        validated_url, ips = validate_public_http_url(current_url, resolver=resolver)
        parsed = urlparse(validated_url)
        host = parsed.hostname
        if not host:
            raise SsrfBlockedError("missing host")
        explicit_port = parsed.port
        port = explicit_port or (443 if parsed.scheme == "https" else 80)
        target_ip = ips[0]
        request_target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        host_header = f"[{host}]" if ":" in host else host
        if explicit_port is not None:
            host_header = f"{host_header}:{port}"

        sock = connector((target_ip, port), timeout=timeout)
        conn: http.client.HTTPConnection | None = None
        try:
            if parsed.scheme == "https":
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                sock = ctx.wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.sock = sock
            conn.request(
                "GET",
                request_target,
                headers={
                    "Host": host_header,
                    "User-Agent": "ObolImageProxy/1.0",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                if not location:
                    raise SsrfBlockedError("redirect missing Location")
                if hop >= max_redirects:
                    raise SsrfBlockedError("too many redirects")
                current_url = urljoin(validated_url, location)
                continue
            if resp.status < 200 or resp.status >= 300:
                raise RuntimeError(f"upstream HTTP {resp.status}")
            return resp.read(max_bytes + 1)
        finally:
            if conn is not None:
                conn.close()
            else:
                sock.close()

    raise SsrfBlockedError("too many redirects")
