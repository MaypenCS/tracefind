"""Domain input validation and SSRF guard."""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Callable, Optional
from urllib.parse import urlsplit

import httpx

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".test", ".invalid")


class DomainError(ValueError):
    pass


def normalize_domain(value: str) -> str:
    """Accepts 'example.ca', 'https://www.example.ca/path', 'EXAMPLE.CA.' -> 'example.ca' / 'www.example.ca'."""
    v = (value or "").strip().lower()
    if "://" in v:
        v = urlsplit(v).hostname or ""
    v = v.split("/")[0].split(":")[0].rstrip(".")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError:
        raise DomainError("That doesn't look like a valid domain.")
    try:
        ipaddress.ip_address(v)
        raise DomainError("Enter a domain name, not an IP address.")
    except ValueError:
        pass
    labels = v.split(".")
    if len(v) > 253 or len(labels) < 2 or not all(_LABEL.match(l) for l in labels) or labels[-1].isdigit():
        raise DomainError("That doesn't look like a valid domain.")
    if v == "localhost" or v.endswith(BLOCKED_SUFFIXES):
        raise DomainError("Internal or reserved domains can't be scanned.")
    return v


def is_public_ip(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return a.is_global and not (a.is_private or a.is_loopback or a.is_link_local
                                or a.is_reserved or a.is_multicast)


def resolve_public(host: str) -> list[str]:
    """Resolve host and refuse if ANY address is non-public (prevents scanning your LAN)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise DomainError(f"{host} does not resolve.") from e
    ips = sorted({i[4][0] for i in infos})
    bad = [ip for ip in ips if not is_public_ip(ip)]
    if bad:
        raise DomainError(f"{host} points to a private or reserved address ({bad[0]}); refusing to scan.")
    return ips


def pick_ip(ips: list[str]) -> str:
    """Prefer IPv4 (not every server has working IPv6 egress)."""
    return next((ip for ip in ips if ":" not in ip), ips[0])


def pinned_address(host: str, public_check: Callable[[str], list[str]] = resolve_public) -> str:
    """Resolve host once, refuse non-public answers, and return the single IP to connect to.

    Connecting to this exact IP (instead of letting the socket/HTTP library resolve the name
    again) closes the DNS-rebinding gap: a hostile domain can't answer the safety check with a
    public IP and the real connection with 127.0.0.1.
    """
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        return pick_ip(public_check(host))
    if not is_public_ip(str(literal)):
        raise DomainError(f"{host} is a private or reserved address; refusing to connect.")
    return str(literal)


class PinnedTransport(httpx.BaseTransport):
    """httpx transport that connects only to vetted public IPs.

    Each request's hostname is resolved and checked once; the connection then goes to that IP,
    with the original name kept in the Host header and as the TLS SNI / certificate hostname,
    so HTTPS verification still works normally. Keep-alive is off so a pooled connection made
    for one hostname is never reused for another name on the same IP.
    """

    def __init__(self, inner: Optional[httpx.BaseTransport] = None,
                 public_check: Callable[[str], list[str]] = resolve_public):
        self._inner = inner or httpx.HTTPTransport(
            verify=True, limits=httpx.Limits(max_keepalive_connections=0))
        self._check = public_check

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        try:
            ip = pinned_address(host, self._check)
        except DomainError as e:
            raise httpx.ConnectError(str(e), request=request) from e
        if ip != host:
            request.url = request.url.copy_with(host=ip)
            request.extensions = {**request.extensions, "sni_hostname": host}
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()
