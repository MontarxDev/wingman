"""Send scanned PDFs to Granite Docling V2. Everything else stays on Docling.

Started only with the docling-vlm compose profile.
"""

from __future__ import annotations

import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from lib.docling_v2 import prepare_request

_CONVERT = {"/v1/convert/file", "/v1/convert/file/async"}
_HOP = {"host", "content-length", "transfer-encoding", "connection"}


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

    def _forward(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        content_type = self.headers.get("Content-Type", "")
        upstream = os.environ.get("DOCLING_UPSTREAM", "http://docling:5001")
        path = self.path.split("?", 1)[0]
        if self.command == "POST" and path in _CONVERT:
            kind, content_type, body = prepare_request(content_type, body)
            if kind == "vlm":
                upstream = os.environ.get("DOCLING_VLM_UPSTREAM", "http://docling-vlm:5001")
        headers = {key: value for key, value in self.headers.items() if key.lower() not in _HOP}
        if content_type:
            headers["Content-Type"] = content_type
        request = Request(upstream.rstrip("/") + self.path, data=body or None, headers=headers, method=self.command)
        try:
            response = urlopen(request, timeout=620)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, OSError):
            self.send_response(502)
            payload = b'{"detail":"Document reading is not available."}'
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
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
