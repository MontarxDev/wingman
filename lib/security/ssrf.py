"""Refuse fetches that point at the machine itself or at cloud metadata.

On-premises addresses in private ranges stay allowed. A knowledge source on
the office Nextcloud server is a normal Wingman setup. Loopback, link-local,
and metadata addresses are not.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit


def unsafe_url(url: str, *, resolve: bool = False) -> str:
    """Empty when the URL may be stored. A short reason when it must be refused."""
    parsed = urlsplit((url or "").strip())
    if parsed.scheme != "https":
        return "Only an https address is accepted."
    if parsed.username or parsed.password:
        return "An address that embeds a username or password is refused."
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return "That address has no host."
    return unsafe_host(host, resolve=resolve)


def unsafe_host(host: str, *, resolve: bool = False) -> str:
    name = (host or "").strip().lower().rstrip(".")
    if name in {"localhost", "metadata", "metadata.google.internal"} or name.endswith(".localhost"):
        return "That host is not a public or office address."
    literal = _address(name)
    if literal is not None:
        return _unsafe_ip(literal)
    if not resolve:
        return ""
    try:
        infos = socket.getaddrinfo(name, None)
    except socket.gaierror:
        return "That host did not resolve."
    checked = False
    for info in infos:
        address = _address(info[4][0])
        if address is None:
            continue
        checked = True
        reason = _unsafe_ip(address)
        if reason:
            return reason
    if not checked:
        return "That host did not resolve."
    return ""


def _address(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        pass
    # inet_aton accepts decimal, hex, octal, and short forms such as 127.1
    # that ipaddress refuses. Those still name a loopback or metadata host.
    try:
        packed = socket.inet_aton(text)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)


def _unsafe_ip(address) -> str:
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
        return "Loopback, link-local, and metadata addresses are refused."
    if isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network("169.254.0.0/16"):
        return "Cloud metadata addresses are refused."
    return ""
