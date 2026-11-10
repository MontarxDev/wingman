"""E2E diagnostics stay out of production and do not decide the install."""

import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class E2EDiagTests(unittest.TestCase):
    def test_debug_logging_is_only_on_for_e2e(self):
        from lib.env_scope import scoped_env
        from lib.render_env import build_env, load_versions
        from lib.setup import normalize

        versions = load_versions(ROOT / "VERSIONS")
        plain = build_env(
            normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "later"}),
            versions,
        )
        e2e = build_env(
            normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "later", "e2e": True}),
            versions,
        )
        self.assertNotIn("GLOBAL_LOG_LEVEL", plain)
        self.assertEqual(e2e["GLOBAL_LOG_LEVEL"], "DEBUG")
        self.assertEqual(scoped_env(plain, "open-webui").get("GLOBAL_LOG_LEVEL"), None)
        self.assertEqual(scoped_env(e2e, "open-webui")["GLOBAL_LOG_LEVEL"], "DEBUG")

    def test_direct_create_and_embed_print_times_and_remove_the_probe(self):
        from lib.e2e_diag import PROBE_NAME, PROBE_TIMEOUT, direct_create, embed_probe

        self.assertEqual(PROBE_NAME, "diag-probe")
        self.assertLess(PROBE_TIMEOUT, 150)
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args) -> None:
                del fmt, args

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                payload = json.loads(self.rfile.read(length).decode() or "{}")
                seen.append((self.path, payload.get("name") or payload.get("model")))
                if self.path.endswith("/api/embed"):
                    body = b'{"embeddings":[[0.1]]}'
                else:
                    body = b'{"id":"probe-id","name":"diag-probe"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_DELETE(self) -> None:  # noqa: N802
                seen.append((self.path, "delete"))
                body = b"true"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            direct_create("token", base=f"http://127.0.0.1:{port}", timeout=2)
            embed_probe("all-minilm:22m", url=f"http://127.0.0.1:{port}/api/embed", timeout=2)
        finally:
            server.shutdown()
        self.assertIn(("/api/v1/knowledge/create", "diag-probe"), seen)
        self.assertIn(("/api/v1/knowledge/probe-id/delete", "delete"), seen)
        self.assertIn(("/api/embed", "all-minilm:22m"), seen)

    def test_a_silent_peer_is_a_timeout_line(self):
        from lib.e2e_diag import timed_post

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args) -> None:
                del fmt, args

            def do_POST(self) -> None:  # noqa: N802
                time.sleep(2)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, _body, elapsed = timed_post(
                f"http://127.0.0.1:{port}/api/embed",
                {"model": "all-minilm:22m", "input": "warm"},
                {},
                timeout=0.3,
            )
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(status, "timeout")
        self.assertLess(elapsed, 2)

    def test_the_runner_and_failure_dump_name_every_hop(self):
        script = (ROOT / "tests" / "e2e_deb.sh").read_text()
        runner = (ROOT / "tests" / "e2e_diag.py").read_text()
        handoff = (ROOT / "tests" / "permissions.py").read_text()
        self.assertIn("HARD_TIMEOUT = 150", runner)
        self.assertIn("sys.exit(0)", runner)
        self.assertIn("python3 \"${ROOT}/tests/e2e_diag.py\" || true", script)
        self.assertIn("journalctl -u wingman-setup --no-pager", script)
        for service in ("webui-guard", "ollama-proxy", "ollama"):
            self.assertIn(service, script)
            self.assertIn(service, handoff)
        self.assertIn("journalctl", handoff)
        self.assertIn("127.0.0.1:8090", (ROOT / "lib" / "e2e_diag.py").read_text())


if __name__ == "__main__":
    unittest.main()
