"""The installer loads the embedding model before the first knowledge base."""

import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class EmbedWarmTests(unittest.TestCase):
    def test_two_calls_are_timed_and_a_floating_tag_is_refused(self):
        from lib.embed_warm import TIMEOUT, main, warm

        self.assertEqual(TIMEOUT, 100)
        self.assertLess(TIMEOUT, 120)
        delays = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args) -> None:
                del fmt, args

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                payload = json.loads(self.rfile.read(length).decode() or "{}")
                delays.append(payload.get("model"))
                if len(delays) == 1:
                    time.sleep(0.3)
                body = b'{"embeddings":[[0.1]]}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            started = time.monotonic()
            warm("all-minilm:22m", url=f"http://127.0.0.1:{port}/api/embed")
            elapsed = time.monotonic() - started
        finally:
            server.shutdown()
        self.assertEqual(delays, ["all-minilm:22m", "all-minilm:22m"])
        self.assertGreaterEqual(elapsed, 0.3)
        self.assertLess(elapsed, 2)
        with self.assertRaises(SystemExit):
            main(["embed_warm", "all-minilm:latest"])

    def test_install_warms_after_the_pull_and_before_ingest(self):
        text = (ROOT / "lib" / "setup.py").read_text()
        pull = text.find("_pull_or_keep_model(env, log, embed_pull)")
        warm = text.find('"python3", "-m", "lib.embed_warm", embed_pull')
        self.assertGreater(pull, 0)
        self.assertGreater(warm, pull)
        apply = (ROOT / "scripts" / "apply_access.py").read_text()
        self.assertLess(apply.find("def restart_webui"), apply.find("def restart_ingest"))

    def test_knowledge_create_budgets_stay_inside_the_ingest_client(self):
        import os

        from compose.webui_guard import _upstream_wait
        from lib.chatgate import _call_budget

        previous = {
            "WINGMAN_GUARD_KNOWLEDGE_TIMEOUT": os.environ.get("WINGMAN_GUARD_KNOWLEDGE_TIMEOUT"),
            "WINGMAN_KNOWLEDGE_TIMEOUT": os.environ.get("WINGMAN_KNOWLEDGE_TIMEOUT"),
            "WINGMAN_GUARD_UPSTREAM_TIMEOUT": os.environ.get("WINGMAN_GUARD_UPSTREAM_TIMEOUT"),
            "WINGMAN_UPSTREAM_TIMEOUT": os.environ.get("WINGMAN_UPSTREAM_TIMEOUT"),
        }
        try:
            os.environ["WINGMAN_GUARD_KNOWLEDGE_TIMEOUT"] = "500"
            os.environ["WINGMAN_KNOWLEDGE_TIMEOUT"] = "500"
            os.environ["WINGMAN_GUARD_UPSTREAM_TIMEOUT"] = "45"
            os.environ["WINGMAN_UPSTREAM_TIMEOUT"] = "60"
            create_guard = _upstream_wait("/api/v1/knowledge/create")
            create_gate = _call_budget("POST", "/api/v1/knowledge/create")
            other_guard = _upstream_wait("/api/v1/groups/")
            other_gate = _call_budget("GET", "/api/v1/groups/")
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.assertEqual(create_guard, 100)
        self.assertEqual(create_gate, 110)
        self.assertLess(create_guard, create_gate)
        self.assertLess(create_gate, 120)
        self.assertEqual(other_guard, 45)
        self.assertEqual(other_gate, 60)

    def test_transcription_waits_180s_and_other_calls_keep_45s(self) -> None:
        import os

        from compose.webui_guard import _upstream_wait
        from lib.chatgate import _call_budget
        from lib.cli import SPEECH_TEST_SECONDS
        from lib.speech import TRANSCRIBE_SECONDS

        previous = os.environ.get("WINGMAN_GUARD_UPSTREAM_TIMEOUT")
        os.environ["WINGMAN_GUARD_UPSTREAM_TIMEOUT"] = "45"
        try:
            posted = _upstream_wait("/api/v1/audio/transcriptions", "POST")
            fetched = _upstream_wait("/api/v1/audio/transcriptions", "GET")
            other = _upstream_wait("/api/v1/groups/", "POST")
            gate = _call_budget("POST", "/api/v1/audio/transcriptions")
            encoded = _upstream_wait("/api/v1/audio/%74ranscriptions", "POST")
            encoded_gate = _call_budget("POST", "/api/v1/audio/%74ranscriptions")
        finally:
            if previous is None:
                os.environ.pop("WINGMAN_GUARD_UPSTREAM_TIMEOUT", None)
            else:
                os.environ["WINGMAN_GUARD_UPSTREAM_TIMEOUT"] = previous
        self.assertEqual(posted, 180)
        self.assertEqual(posted, SPEECH_TEST_SECONDS)
        self.assertGreaterEqual(gate, posted)
        self.assertEqual(gate, 190)
        self.assertEqual(encoded, 180)
        self.assertEqual(encoded_gate, 190)
        self.assertGreaterEqual(TRANSCRIBE_SECONDS, gate)
        self.assertGreater(TRANSCRIBE_SECONDS, posted)
        self.assertEqual(fetched, 45)
        self.assertEqual(other, 45)


if __name__ == "__main__":
    unittest.main()
