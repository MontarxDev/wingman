"""The chat readiness wait against a local stub, with no Docker."""

import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tests.chat_ready import StackNotReady, wait_for_chat_ready


class _Stub(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        delay = self.server.delay
        self.server.hits[self.path] = self.server.hits.get(self.path, 0) + 1
        ready = self.server.hits[self.path] > delay
        status = 200 if ready else 503
        body = b"ok" if ready else b'{"detail":"open-webui did not answer"}'
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


def _server(delay: int) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    server.delay = delay
    server.hits = {}
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}"


def _probe(base: str):
    def probe() -> dict[str, tuple[int, str]]:
        found = {}
        for name, path in (("guard", "/guard"), ("webui", "/webui")):
            try:
                with urllib.request.urlopen(base + path, timeout=2) as response:
                    found[name] = (response.status, response.read().decode())
            except urllib.error.HTTPError as exc:
                found[name] = (exc.code, exc.read().decode())
        return found

    return probe


class ChatReadyTests(unittest.TestCase):
    def test_ready_immediately(self) -> None:
        server, base = _server(0)
        notes: list[str] = []
        try:
            elapsed = wait_for_chat_ready(_probe(base), budget=5, interval=0.05, log=notes.append)
        finally:
            server.shutdown()
            server.server_close()
        self.assertLess(elapsed, 2)
        self.assertIn("Chat stack ready after", notes[0])

    def test_becomes_ready_after_a_delay(self) -> None:
        server, base = _server(2)
        notes: list[str] = []
        try:
            elapsed = wait_for_chat_ready(_probe(base), budget=5, interval=0.05, log=notes.append)
        finally:
            server.shutdown()
            server.server_close()
        self.assertGreater(server.hits["/guard"], 2)
        self.assertGreater(server.hits["/webui"], 2)
        self.assertIn("Chat stack ready after", notes[0])
        self.assertGreater(elapsed, 0)

    def test_never_ready_raises_with_diagnostics(self) -> None:
        server, base = _server(100)
        try:
            with self.assertRaises(StackNotReady) as caught:
                wait_for_chat_ready(
                    _probe(base),
                    budget=0.35,
                    interval=0.05,
                    diagnose=lambda: "docker ps:\nstub\nguard logs:\nstub-guard\nopen-webui logs (last 50):\nstub-webui",
                    log=lambda _line: None,
                )
        finally:
            server.shutdown()
            server.server_close()
        text = str(caught.exception)
        self.assertIn("was not ready", text)
        self.assertIn("guard /health: status 503", text)
        self.assertIn("open-webui /health: status 503", text)
        self.assertIn("open-webui did not answer", text)
        self.assertIn("docker ps:", text)
        self.assertIn("stub-guard", text)
        self.assertIn("stub-webui", text)
        self.assertNotIn("/api/chat/completions", text)
