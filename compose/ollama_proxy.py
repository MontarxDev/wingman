#!/usr/bin/env python3
"""Forward Open WebUI's Ollama calls and keep model install endpoints closed.

Qwen3 leaves thinking on unless the request says otherwise. With tools in the
body, that thinking channel swallows the reply and both content and tool_calls
come back empty. A request that carries tools therefore has thinking turned off
before it reaches Ollama. Create, push, delete, and blob uploads stay closed.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
import http.client

# This process mounts only this file. It cannot import the product package.
_warned: set[str] = set()


def _setting(name: str, default: str) -> str:
    """Prefer WINGMAN_<suffix>, else LOCALDESK_<suffix> with one warning."""
    suffix = name[len("WINGMAN_") :] if name.startswith("WINGMAN_") else name
    current = "WINGMAN_" + suffix
    previous = "LOCALDESK_" + suffix
    if current in os.environ:
        return os.environ[current]
    if previous in os.environ:
        if previous not in _warned:
            _warned.add(previous)
            print(
                f"warning: {previous} is deprecated; set {current} instead",
                file=sys.stderr,
            )
        return os.environ[previous]
    return default


UPSTREAM = _setting("WINGMAN_OLLAMA_UPSTREAM", "http://ollama:11434")
LISTEN = _setting("WINGMAN_OLLAMA_PROXY_LISTEN", "0.0.0.0:11434")
BLOCK_MESSAGE = (
    "Model pull, copy, create, push, and delete are closed. "
    "The installer is the only way to download a model."
)
BLOCKED = ("/api/pull", "/api/push", "/api/create", "/api/copy", "/api/delete", "/api/blobs")
HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "host",
}


def blocked(path: str) -> bool:
    base = path.split("?", 1)[0].rstrip("/") or "/"
    return any(base == prefix or base.startswith(prefix + "/") for prefix in BLOCKED)


def alias_map() -> dict:
    """Stable role names from the environment. This file cannot import the product package."""
    table = {}
    for role in ("MAIN", "FAST", "TASK", "EMBED", "RERANK", "VISION", "GUARD", "CODE", "SPEECH", "HELP"):
        alias = os.environ.get(f"WINGMAN_ALIAS_{role}", "").strip()
        base = os.environ.get(f"WINGMAN_ROLE_{role}", "").strip()
        if alias and base:
            table[alias] = base
    return table


def adjust_body(path: str, body: bytes) -> bytes:
    """Turn thinking off when the caller sent tools, and rewrite a role alias to its base model."""
    if not body:
        return body
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return body
    if not isinstance(payload, dict):
        return body
    aliased = False
    table = alias_map()
    name = payload.get("model")
    if isinstance(name, str) and name in table and table[name] != name:
        payload["model"] = table[name]
        aliased = True
    if not payload.get("tools"):
        if aliased:
            return json.dumps(payload).encode()
        return body
    changed = False
    native = "/v1/" not in path
    if native:
        if payload.get("think") is not False:
            payload["think"] = False
            changed = True
    else:
        if payload.get("reasoning_effort") != "none":
            payload["reasoning_effort"] = "none"
            changed = True
        kwargs = payload.get("chat_template_kwargs")
        if not isinstance(kwargs, dict):
            payload["chat_template_kwargs"] = {"enable_thinking": False}
            changed = True
        elif kwargs.get("enable_thinking") is not False:
            kwargs["enable_thinking"] = False
            changed = True
    if not changed and not aliased:
        return body
    return json.dumps(payload).encode()


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        del fmt, args

    def _reject(self) -> None:
        payload = BLOCK_MESSAGE.encode()
        self.send_response(403)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def _forward(self) -> None:
        if blocked(self.path):
            self._reject()
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        body = adjust_body(self.path, body)
        upstream = urlsplit(self.server.upstream)  # type: ignore[attr-defined]
        port = upstream.port or (443 if upstream.scheme == "https" else 80)
        connection = http.client.HTTPConnection(upstream.hostname, port, timeout=600)
        headers = {key: value for key, value in self.headers.items() if key.lower() not in HOP}
        if body:
            headers["Content-Length"] = str(len(body))
        try:
            connection.request(self.command, self.path, body=body or None, headers=headers)
            response = connection.getresponse()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() in HOP:
                    continue
                self.send_header(key, value)
            # Ollama's JSON replies are HTTP/1.1 chunked and the upstream socket
            # stays open. Reading the raw socket forwards the chunk-size line and
            # then blocks until the upstream closes, so aiohttp never finishes
            # the body. response.read() stops at the chunk terminator and the
            # bytes below are a normal content-length or chunked message.
            mode = "length" if isinstance(response.length, int) else "chunked"
            if mode == "length":
                self.send_header("Content-Length", str(response.length))
            elif self.command != "HEAD":
                self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            try:
                import socket

                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            if self.command != "HEAD":
                remaining = response.length if mode == "length" else None
                while True:
                    if remaining == 0:
                        break
                    amount = 65536 if remaining is None else min(65536, remaining)
                    chunk = response.read(amount)
                    if not chunk:
                        break
                    if remaining is None:
                        self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                    else:
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
                    self.wfile.flush()
                if mode == "chunked":
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
        except Exception:
            if not self.wfile.closed:
                message = b"Ollama proxy could not reach the model runtime."
                try:
                    self.send_response(502)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(message)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(message)
                except Exception:
                    pass
        finally:
            connection.close()
            self.close_connection = True

    def do_GET(self) -> None:  # noqa: N802
        self._forward()

    def do_POST(self) -> None:  # noqa: N802
        self._forward()

    def do_PUT(self) -> None:  # noqa: N802
        self._forward()

    def do_DELETE(self) -> None:  # noqa: N802
        self._forward()

    def do_HEAD(self) -> None:  # noqa: N802
        self._forward()


def serve(upstream: str, address: tuple[str, int]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(address, ProxyHandler)
    server.upstream = upstream  # type: ignore[attr-defined]
    return server


def main() -> None:
    host, _, port = LISTEN.rpartition(":")
    server = serve(UPSTREAM, (host or "0.0.0.0", int(port or "11434")))
    server.serve_forever()


if __name__ == "__main__":
    main()
