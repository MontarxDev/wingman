#!/usr/bin/env python3
"""Refuse any request that did not come through the chat gate.

Open WebUI is on a network the other containers do not share. This process is
the only listener those containers could reach, and it still checks the shared
secret. A missing or wrong secret closes the connection before any byte is
forwarded.
"""

from __future__ import annotations

import os
import socket
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.security.gate_secret import HEADER, load_secret, request_allowed

UPSTREAM = os.environ.get("WINGMAN_UPSTREAM", "http://127.0.0.1:8090")
LISTEN = os.environ.get("WINGMAN_GUARD_LISTEN", "0.0.0.0:8080")
SECRET = load_secret(os.environ.get("WINGMAN_GATE_SECRET_FILE", ""))
_REFUSED_BODY = b'{"detail":"Direct access to the chat service is closed. Use the chat gate."}'
REFUSED = (
    b"HTTP/1.1 403 Forbidden\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(_REFUSED_BODY)).encode() + b"\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    + _REFUSED_BODY
)
_UPSTREAM_BODY = b'{"detail":"open-webui did not answer"}'
UPSTREAM_TIMEOUT = (
    b"HTTP/1.1 504 Gateway Timeout\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(_UPSTREAM_BODY)).encode() + b"\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    + _UPSTREAM_BODY
)


def _upstream_wait() -> float:
    """How long Open WebUI may sit before this guard answers 504.

    Chat-gate's own budget is longer than this, and ingest's client stops at
    120 seconds. A hang has to surface before that client gives up.
    """
    raw = os.environ.get("WINGMAN_GUARD_UPSTREAM_TIMEOUT", "45")
    try:
        value = float(raw)
    except ValueError:
        return 45.0
    if value <= 0:
        return 45.0
    return value


def _content_length(head: bytes) -> int:
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                return max(0, int(line.split(b":", 1)[1].strip()))
            except ValueError:
                return 0
    return 0


def _send_request(client: socket.socket, upstream: socket.socket, raw: bytes) -> None:
    """Forward the whole request, including a body that arrives after the headers.

    Waiting for Open WebUI first deadlocks: it will not answer until the body
    arrives, and this process will not read the body until Open WebUI answers.
    """
    head, sep, pending = raw.partition(b"\r\n\r\n")
    if not sep:
        upstream.sendall(raw)
        return
    upstream.sendall(_without_secret(head + sep))
    length = _content_length(head)
    if length <= 0:
        return
    if len(pending) >= length:
        upstream.sendall(pending[:length])
        return
    if pending:
        upstream.sendall(pending)
    left = length - len(pending)
    while left > 0:
        chunk = client.recv(min(65536, left))
        if not chunk:
            return
        upstream.sendall(chunk)
        left -= len(chunk)


def _read_until_headers(sock: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def _split_upstream(url: str) -> tuple[str, int]:
    bare = url.split("://", 1)[-1]
    host, _, port = bare.partition(":")
    return host or "127.0.0.1", int(port or "80")


def _header_value(head: str, name: str) -> str:
    prefix = name.lower() + ":"
    for line in head.split("\r\n")[1:]:
        if line.lower().startswith(prefix):
            return line.split(":", 1)[1].strip()
    return ""


def _path(head: str) -> str:
    parts = head.split("\r\n", 1)[0].split(" ")
    return parts[1] if len(parts) > 1 else "/"


def _without_secret(raw: bytes) -> bytes:
    head, sep, rest = raw.partition(b"\r\n\r\n")
    if not sep:
        return raw
    kept = []
    for line in head.split(b"\r\n"):
        if line.lower().startswith(HEADER.lower().encode() + b":"):
            continue
        kept.append(line)
    return b"\r\n".join(kept) + sep + rest


def admit(peer: str, raw: bytes, secret: str) -> bool:
    if b"\r\n\r\n" not in raw:
        return False
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
    return request_allowed(peer, _path(head), _header_value(head, HEADER), secret)


def serve(listen: str, upstream: str, secret: str) -> None:
    host, port_text = listen.rsplit(":", 1)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, int(port_text)))
    server.listen(64)
    upstream_host, upstream_port = _split_upstream(upstream)
    while True:
        client, address = server.accept()
        peer = address[0] if isinstance(address, tuple) else ""
        threading.Thread(
            target=_handle,
            args=(client, peer, upstream_host, upstream_port, secret),
            daemon=True,
        ).start()


def _relay(left: socket.socket, right: socket.socket) -> None:
    for sock in (left, right):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    pair = [left, right]
    while True:
        readable, _, _ = __import__("select").select(pair, [], [], 60)
        if not readable:
            return
        for sock in readable:
            other = right if sock is left else left
            try:
                chunk = sock.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            try:
                other.sendall(chunk)
            except OSError:
                return


def _handle(client: socket.socket, peer: str, upstream_host: str, upstream_port: int, secret: str) -> None:
    client.settimeout(15)
    try:
        raw = b""
        while b"\r\n\r\n" not in raw and len(raw) < 65536:
            chunk = client.recv(4096)
            if not chunk:
                break
            raw += chunk
        if not admit(peer, raw, secret):
            try:
                client.sendall(REFUSED)
            except OSError:
                pass
            return
        wait = _upstream_wait()
        try:
            upstream = socket.create_connection((upstream_host, upstream_port), timeout=wait)
        except OSError:
            try:
                client.sendall(UPSTREAM_TIMEOUT)
            except OSError:
                pass
            return
        try:
            client.settimeout(wait)
            _send_request(client, upstream, raw)
            upstream.settimeout(wait)
            try:
                forwarded = _read_until_headers(upstream)
            except TimeoutError:
                try:
                    client.sendall(UPSTREAM_TIMEOUT)
                except OSError:
                    pass
                return
            if b"\r\n\r\n" not in forwarded:
                try:
                    client.sendall(UPSTREAM_TIMEOUT)
                except OSError:
                    pass
                return
            client.sendall(forwarded)
            # Headers are in. The rest of a stream may pause between tokens.
            # select in _relay still stops a silent socket; this caps a stuck write.
            client.settimeout(60)
            upstream.settimeout(60)
            _relay(client, upstream)
        finally:
            upstream.close()
    except OSError:
        return
    finally:
        try:
            client.close()
        except OSError:
            pass


def main() -> None:
    if not SECRET:
        print("webui-guard: no gate secret, refusing to listen", file=sys.stderr)
        raise SystemExit(1)
    serve(LISTEN, UPSTREAM, SECRET)


if __name__ == "__main__":
    main()
