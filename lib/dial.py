"""TCP connect that tries IPv4 before IPv6 and does not give one address the whole timeout."""

from __future__ import annotations

import socket
import time


def ordered_addresses(host: str, port: int) -> list[tuple]:
    """IPv4 first. A blackholed IPv6 answer must not hide a working IPv4 service."""
    found: list[tuple] = []
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            found.extend(socket.getaddrinfo(host, port, family, socket.SOCK_STREAM))
        except OSError:
            continue
    return found


def connect_first_reachable(host: str, port: int, timeout: float) -> socket.socket:
    """Return a connected socket. Each address gets at most five seconds."""
    deadline = time.monotonic() + max(float(timeout), 0.1)
    errors: list[BaseException] = []
    infos = ordered_addresses(host, port)
    if not infos:
        raise OSError(f"could not resolve {host}")
    for info in infos:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = socket.socket(info[0], info[1], info[2])
        try:
            sock.settimeout(min(5.0, remaining))
            sock.connect(info[4])
            return sock
        except OSError as exc:
            errors.append(exc)
            sock.close()
    if errors:
        raise errors[-1]
    raise TimeoutError("timed out")
