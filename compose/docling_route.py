"""Front door for document reading.

Text PDFs fall back to the basic reader when Docling is down. Other files
are refused at once instead of waiting. Scanned PDFs use Granite Docling V2
only when that switch is on.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from lib.docling_v2 import NOT_READY, document_bytes, fallback_response, is_scanned_pdf, prepare_request

_CONVERT = {"/v1/convert/file", "/v1/convert/file/async"}
_HOP = {"host", "content-length", "transfer-encoding", "connection"}


def _probe(url: str) -> bool:
    try:
        response = urlopen(url.rstrip("/") + "/health", timeout=3)
    except HTTPError as exc:
        return exc.code < 500
    except (URLError, TimeoutError, OSError):
        return False
    try:
        return response.status < 500
    finally:
        response.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        self._forward()

    def do_POST(self) -> None:  # noqa: N802
        self._forward()

    def do_PUT(self) -> None:  # noqa: N802
        self._forward()

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send(self, status: int, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _forward(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b""
        content_type = self.headers.get("Content-Type", "")
        upstream = os.environ.get("DOCLING_UPSTREAM", "http://docling:5001")
        path = self.path.split("?", 1)[0]
        body = raw
        if self.command == "POST" and path in _CONVERT:
            healthy = _probe(upstream)
            finished = fallback_response(raw, healthy=healthy)
            if finished is not None:
                self._send(*finished)
                return
            if os.environ.get("WINGMAN_DOCLING_VLM") == "1":
                kind, content_type, body = prepare_request(content_type, raw)
                if kind == "vlm":
                    upstream = os.environ.get("DOCLING_VLM_UPSTREAM", "http://docling-vlm:5001")
        headers = {key: value for key, value in self.headers.items() if key.lower() not in _HOP}
        if content_type:
            headers["Content-Type"] = content_type
        pdf = document_bytes(raw) if raw else b""
        timeout = 25 if pdf.startswith(b"%PDF") and not is_scanned_pdf(pdf) else 620
        request = Request(upstream.rstrip("/") + self.path, data=body or None, headers=headers, method=self.command)
        try:
            response = urlopen(request, timeout=timeout)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, OSError):
            if pdf.startswith(b"%PDF") and b"/Font" in pdf[:200_000]:
                finished = fallback_response(raw, healthy=False)
                if finished is not None:
                    self._send(*finished)
                    return
            self._send(503, json.dumps({"detail": NOT_READY}).encode())
            return
        try:
            payload = response.read()
            self.send_response(response.status)
            for key, value in response.headers.items():
                if key.lower() in _HOP:
                    continue
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        finally:
            response.close()


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 5001), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
