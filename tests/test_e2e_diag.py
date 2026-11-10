"""E2E diagnostics stay out of production and do not decide the install."""

import asyncio
import io
import json
import os
import signal
import threading
import time
import unittest
from contextlib import redirect_stderr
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
        self.assertNotIn("WINGMAN_E2E_TASK_DUMP", plain)
        self.assertEqual(e2e["GLOBAL_LOG_LEVEL"], "DEBUG")
        self.assertEqual(e2e["WINGMAN_E2E_TASK_DUMP"], "1")
        self.assertEqual(scoped_env(plain, "open-webui").get("GLOBAL_LOG_LEVEL"), None)
        self.assertEqual(scoped_env(plain, "open-webui").get("WINGMAN_E2E_TASK_DUMP"), None)
        self.assertEqual(scoped_env(e2e, "open-webui")["GLOBAL_LOG_LEVEL"], "DEBUG")
        self.assertEqual(scoped_env(e2e, "open-webui")["WINGMAN_E2E_TASK_DUMP"], "1")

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

    def test_redaction_keeps_the_log_and_model_settings(self):
        from lib.e2e_diag import EMBED_WARM_NOTE, descendants, embed_warm_lines, redact_env

        raw = "\n".join(
            [
                "GLOBAL_LOG_LEVEL=DEBUG",
                "RAG_EMBEDDING_MODEL=all-minilm:22m",
                "RAG_OLLAMA_BASE_URL=http://ollama-proxy:11434",
                "OLLAMA_BASE_URL=http://ollama-proxy:11434",
                "VECTOR_DB=pgvector",
                "WEBUI_SECRET_KEY=super-secret",
                "DATABASE_URL=postgresql://localdesk:pw@db/localdesk",
                "PGVECTOR_DB_URL=postgresql://localdesk:pw@db/localdesk",
                "JWT_EXPIRES_IN=8h",
                "POSTGRES_PASSWORD=pw",
            ]
        )
        redacted = redact_env(raw)
        self.assertIn("GLOBAL_LOG_LEVEL=DEBUG", redacted)
        self.assertIn("RAG_EMBEDDING_MODEL=all-minilm:22m", redacted)
        self.assertIn("OLLAMA_BASE_URL=http://ollama-proxy:11434", redacted)
        self.assertIn("VECTOR_DB=pgvector", redacted)
        self.assertIn("WEBUI_SECRET_KEY=<redacted>", redacted)
        self.assertIn("DATABASE_URL=<redacted>", redacted)
        self.assertIn("PGVECTOR_DB_URL=<redacted>", redacted)
        self.assertIn("JWT_EXPIRES_IN=<redacted>", redacted)
        self.assertIn("POSTGRES_PASSWORD=<redacted>", redacted)
        self.assertNotIn("super-secret", redacted)
        self.assertEqual(descendants(1, {1: [2], 2: [3]}), [2, 3])
        sample = "Step 1\nLoading the embedding model (all-minilm:22m).\nembed warm attempt 1 200 in 0.2s\n"
        self.assertEqual(
            embed_warm_lines(sample),
            ["Loading the embedding model (all-minilm:22m).", "embed warm attempt 1 200 in 0.2s"],
        )
        self.assertIn("install.log", EMBED_WARM_NOTE)
        self.assertIn("pull_only", EMBED_WARM_NOTE)

    def test_task_dump_is_off_without_the_e2e_flag(self):
        from lib import e2e_tasks

        previous = signal.getsignal(signal.SIGUSR1)
        os.environ.pop("WINGMAN_E2E_TASK_DUMP", None)
        e2e_tasks._INSTALLED = False
        try:
            e2e_tasks.install()
            self.assertIs(signal.getsignal(signal.SIGUSR1), previous)
        finally:
            e2e_tasks._INSTALLED = False

    def test_task_dump_names_the_open_webui_await(self):
        from lib.e2e_tasks import dump_tasks

        class Code:
            co_filename = "/app/backend/open_webui/retrieval/utils.py"
            co_name = "agenerate_ollama_batch_embeddings"

        class Frame:
            f_lineno = 1064

        class Coro:
            cr_code = Code()
            cr_frame = Frame()
            cr_await = None

        class Task:
            def get_name(self):
                return "knowledge-create"

            def get_coro(self):
                return Coro()

            def print_stack(self, file, limit=None):
                del limit
                file.write(
                    '  File "/usr/lib/python3.11/site-packages/aiohttp/client.py", line 100, in _request\n'
                )

        buf = io.StringIO()
        with redirect_stderr(buf):
            dump_tasks(tasks=[Task()])
        text = buf.getvalue()
        self.assertIn("diag: tasks count 1", text)
        self.assertIn("diag: tasks await /app/backend/open_webui/retrieval/utils.py:1064:agenerate_ollama_batch_embeddings", text)
        self.assertIn("diag: tasks stack", text)
        self.assertIn("aiohttp/client.py", text)

    def test_sigusr1_prints_pending_tasks(self):
        from lib import e2e_tasks

        previous = signal.getsignal(signal.SIGUSR1)
        os.environ["WINGMAN_E2E_TASK_DUMP"] = "1"
        e2e_tasks._INSTALLED = False

        async def waiter():
            await asyncio.sleep(30)

        async def main():
            asyncio.create_task(waiter())
            await asyncio.sleep(0.05)
            os.kill(os.getpid(), signal.SIGUSR1)
            await asyncio.sleep(0.3)

        buf = io.StringIO()
        try:
            with redirect_stderr(buf):
                e2e_tasks.install()
                asyncio.run(main())
            text = buf.getvalue()
        finally:
            signal.signal(signal.SIGUSR1, previous)
            os.environ.pop("WINGMAN_E2E_TASK_DUMP", None)
            e2e_tasks._INSTALLED = False
        self.assertIn("diag: tasks handler installed", text)
        self.assertIn("diag: tasks count", text)
        self.assertIn("waiter", text)

    def test_the_runner_and_failure_dump_name_every_hop(self):
        script = (ROOT / "tests" / "e2e_deb.sh").read_text()
        runner = (ROOT / "tests" / "e2e_diag.py").read_text()
        handoff = (ROOT / "tests" / "permissions.py").read_text()
        setup = (ROOT / "lib" / "setup.py").read_text()
        self.assertIn("HARD_TIMEOUT = 150", runner)
        self.assertIn("HANG_AT = 60", runner)
        self.assertIn("DUMP_GAP = 10", runner)
        self.assertIn("sys.exit(0)", runner)
        self.assertIn("diag: pyspy", runner)
        self.assertIn("diag: pg", runner)
        self.assertIn("diag: owui-env", runner)
        self.assertIn("--native", runner)
        self.assertIn("python3 \"${ROOT}/tests/e2e_diag.py\" || true", script)
        self.assertIn("python3 \"${ROOT}/tests/e2e_diag.py\" --dump", script)
        self.assertIn("pip install py-spy", script)
        self.assertIn("journalctl -u wingman-setup --no-pager", script)
        self.assertIn("--dump", handoff)
        self.assertIn("journalctl", handoff)
        for service in ("webui-guard", "ollama-proxy", "ollama", "open-webui"):
            self.assertIn(service, script)
            self.assertIn(service, handoff)
        self.assertIn('"-m", "lib.embed_warm"', setup)
        self.assertIn("if not pull_only:", setup)
        self.assertIn("127.0.0.1:8090", (ROOT / "lib" / "e2e_diag.py").read_text())
        self.assertIn("diag: tasks", runner)
        self.assertIn("diag: aio-embed", runner)
        self.assertIn("diag: chroma-create skipped", runner)
        self.assertIn("SIGUSR1", runner)
        self.assertIn("file=sys.stderr", setup)
        webui = (ROOT / "compose" / "docker-compose.yml").read_text().split("\n  open-webui:\n", 1)[1].split("\n  chat-gate:\n", 1)[0]
        self.assertIn("e2e_sitecustomize.py:/opt/wingman/sitecustomize.py:ro", webui)


if __name__ == "__main__":
    unittest.main()
