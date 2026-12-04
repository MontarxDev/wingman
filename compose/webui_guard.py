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
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.gate_http import BUSY_DETAIL, accepted_target, routed_target, transcribe_limit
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
_BAD_ADDRESS = b'{"detail":"That address is not accepted."}'
BAD_ADDRESS = (
    b"HTTP/1.1 400 Bad Request\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(_BAD_ADDRESS)).encode() + b"\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    + _BAD_ADDRESS
)
_TOO_LARGE_BODY = b'{"detail":"Request headers did not end."}'
TOO_LARGE = (
    b"HTTP/1.1 431 Request Header Fields Too Large\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(_TOO_LARGE_BODY)).encode() + b"\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    + _TOO_LARGE_BODY
)


def _bounded(raw: str | None, default: float) -> float:
    try:
        value = float(raw) if raw not in (None, "") else default
    except ValueError:
        return default
    if value <= 0:
        return default
    return value


def _upstream_wait(path: str = "", method: str = "") -> float:
    """How long Open WebUI may sit before this guard answers 504.

    A knowledge create waits on the embedding call before it sends headers.
    That one route gets its own budget. It stays under chat-gate's budget for
    the same route, and under ingest's 120 second client. A transcription
    waits for the first faster-whisper load, the same 180s as the speech
    self-test. Every other call keeps the short budget.
    """
    target = routed_target(path).rstrip("/")
    if target == "/api/v1/knowledge/create":
        # 100s here, 110s at chat-gate, 120s at ingest.
        return min(_bounded(os.environ.get("WINGMAN_GUARD_KNOWLEDGE_TIMEOUT"), 100.0), 100.0)
    if method.upper() == "POST" and target == "/api/v1/audio/transcriptions":
        return 180.0
    return _bounded(os.environ.get("WINGMAN_GUARD_UPSTREAM_TIMEOUT"), 45.0)


def _transcribe_limit() -> int:
    """Slot count. The rule lives in lib.gate_http so chat-gate uses the same one."""
    return transcribe_limit()


_TRANSCRIBE_SLOTS = threading.BoundedSemaphore(_transcribe_limit())
_BUSY_BODY = ('{"detail":"' + BUSY_DETAIL + '"}').encode()
BUSY = (
    b"HTTP/1.1 503 Service Unavailable\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(_BUSY_BODY)).encode() + b"\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    + _BUSY_BODY
)


def _content_length(head: bytes) -> int:
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                return max(0, int(line.split(b":", 1)[1].strip()))
            except ValueError:
                return 0
    return 0


def _send_request(client: socket.socket, upstream: socket.socket, raw: bytes) -> bool:
    """Forward the whole request, including a body that arrives after the headers.

    Waiting for Open WebUI first deadlocks: it will not answer until the body
    arrives, and this process will not read the body until Open WebUI answers.
    Headers that never end are not forwarded. The gate secret is in that block.
    """
    head, sep, pending = raw.partition(b"\r\n\r\n")
    if not sep:
        return False
    upstream.sendall(_without_secret(head + sep))
    length = _content_length(head)
    if length <= 0:
        return True
    if len(pending) >= length:
        upstream.sendall(pending[:length])
        return True
    if pending:
        upstream.sendall(pending)
    left = length - len(pending)
    while left > 0:
        chunk = client.recv(min(65536, left))
        if not chunk:
            return True
        upstream.sendall(chunk)
        left -= len(chunk)
    return True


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


def _guard_note(method: str, path: str, elapsed: float, outcome: str) -> None:
    """One line for a knowledge create, and for any call that does not answer."""
    target = path.split("?", 1)[0].rstrip("/")
    if target != "/api/v1/knowledge/create" and outcome == "answered":
        return
    print(f"guard: {method} {path} open-webui {elapsed:.1f}s {outcome}", flush=True)


def _handle(client: socket.socket, peer: str, upstream_host: str, upstream_port: int, secret: str) -> None:
    client.settimeout(15)
    slot = False
    try:
        raw = b""
        while b"\r\n\r\n" not in raw and len(raw) < 65536:
            chunk = client.recv(4096)
            if not chunk:
                break
            raw += chunk
        if b"\r\n\r\n" not in raw:
            try:
                client.sendall(TOO_LARGE)
            except OSError:
                pass
            return
        if not admit(peer, raw, secret):
            try:
                client.sendall(REFUSED)
            except OSError:
                pass
            return
        head = raw.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
        request_line = head.split("\r\n", 1)[0].split(" ")
        method = request_line[0] if request_line else ""
        path = _path(head)
        raw_target = path.split("?", 1)[0]
        if not accepted_target(raw_target):
            try:
                client.sendall(BAD_ADDRESS)
            except OSError:
                pass
            return
        target = routed_target(raw_target).rstrip("/")
        if method.upper() == "POST" and target == "/api/v1/audio/transcriptions":
            if not _TRANSCRIBE_SLOTS.acquire(blocking=False):
                try:
                    client.sendall(BUSY)
                except OSError:
                    pass
                return
            slot = True
        wait = _upstream_wait(path, method)
        started = time.monotonic()
        try:
            upstream = socket.create_connection((upstream_host, upstream_port), timeout=wait)
        except OSError:
            _guard_note(method, path, time.monotonic() - started, "connect failed")
            try:
                client.sendall(UPSTREAM_TIMEOUT)
            except OSError:
                pass
            return
        try:
            client.settimeout(wait)
            if not _send_request(client, upstream, raw):
                _guard_note(method, path, time.monotonic() - started, "headers did not end")
                try:
                    client.sendall(TOO_LARGE)
                except OSError:
                    pass
                return
            upstream.settimeout(wait)
            try:
                forwarded = _read_until_headers(upstream)
            except TimeoutError:
                _guard_note(method, path, time.monotonic() - started, "no response headers")
                try:
                    client.sendall(UPSTREAM_TIMEOUT)
                except OSError:
                    pass
                return
            if b"\r\n\r\n" not in forwarded:
                _guard_note(method, path, time.monotonic() - started, "no response headers")
                try:
                    client.sendall(UPSTREAM_TIMEOUT)
                except OSError:
                    pass
                return
            _guard_note(method, path, time.monotonic() - started, "answered")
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
        if slot:
            _TRANSCRIBE_SLOTS.release()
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
