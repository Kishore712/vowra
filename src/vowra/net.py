"""Outbound-request guard against server-side request forgery."""

from __future__ import annotations

import ipaddress
import socket


def is_public_host(hostname: str, port: int = 443) -> bool:
    """True when every address the name resolves to is publicly routable."""
    try:
        infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return False
    if not infos:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global or ip.is_multicast:
            return False
    return True
