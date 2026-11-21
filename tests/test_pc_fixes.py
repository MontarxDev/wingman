"""Fixes from the Linux Mint / RTX 3080 install report."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import setup
from lib.admin.agent import AdminAgent
from lib.render_env import load_versions
from lib.setup import download_plan_lines, hide_progress_line
from lib.webui import WebUI, citation_filename, encode_upload, knowledge_counts_from_files, knowledge_status_lines

ROOT = Path(__file__).resolve().parents[1]


def _bash(script: str, env: dict) -> subprocess.CompletedProcess:
    merged = os.environ.copy()
    merged.update(env)
    merged["BASH_ENV"] = ""
    return subprocess.run(
        ["bash", "-c", script],
        text=True,
        capture_output=True,
        env=merged,
        check=False,
    )


class HostOsTests(unittest.TestCase):
    def test_ubuntu_2404_and_mint_noble_are_accepted(self):
        script = """
        set -euo pipefail
        source scripts/host_setup.sh
        wingman_os_supported
        wingman_repo_codename
        wingman_docker_repo_line amd64
        printf '%s\n' 'deb https://nvidia.github.io/libnvidia-container/stable/deb/$(ARCH) /' \
          'deb https://example.invalid/ubuntu $VERSION_CODENAME main' \
          'deb https://example.invalid/ubuntu ${VERSION_CODENAME} main' \
          "deb https://example.invalid/ubuntu ${VERSION_CODENAME:-unset} main" \
          | wingman_nvidia_list
        """
        ubuntu = _bash(
            script,
            {"VERSION_ID": "24.04", "VERSION_CODENAME": "noble", "ID_LIKE": "debian", "UBUNTU_CODENAME": ""},
        )
        self.assertEqual(ubuntu.returncode, 0, ubuntu.stderr)
        self.assertIn("ubuntu noble stable", ubuntu.stdout)
        mint = _bash(
            script,
            {
                "VERSION_ID": "22.3",
                "VERSION_CODENAME": "zena",
                "ID_LIKE": "ubuntu debian",
                "UBUNTU_CODENAME": "noble",
                "PRETTY_NAME": "Linux Mint 22.3",
            },
        )
        self.assertEqual(mint.returncode, 0, mint.stderr)
        self.assertIn("ubuntu noble stable", mint.stdout)
        self.assertNotIn("zena", mint.stdout)
        self.assertIn("$(ARCH)", mint.stdout)
        self.assertIn("ubuntu noble main", mint.stdout)

    def test_debian_bookworm_and_ubuntu_jammy_are_accepted(self):
        script = """
        set -euo pipefail
        source scripts/host_setup.sh
        wingman_os_supported
        wingman_docker_repo_line amd64
        """
        debian = _bash(
            script,
            {"ID": "debian", "VERSION_ID": "12", "VERSION_CODENAME": "bookworm", "ID_LIKE": "", "UBUNTU_CODENAME": ""},
        )
        self.assertEqual(debian.returncode, 0, debian.stderr)
        self.assertIn("debian bookworm stable", debian.stdout)
        jammy = _bash(
            script,
            {"ID": "ubuntu", "VERSION_ID": "22.04", "VERSION_CODENAME": "jammy", "ID_LIKE": "debian", "UBUNTU_CODENAME": "jammy"},
        )
        self.assertEqual(jammy.returncode, 0, jammy.stderr)
        self.assertIn("ubuntu jammy stable", jammy.stdout)
        unknown = _bash(script, {"ID": "fedora", "VERSION_ID": "40", "ID_LIKE": "", "UBUNTU_CODENAME": "", "VERSION_CODENAME": ""})
        self.assertNotEqual(unknown.returncode, 0)
        bypass = _bash(script, {"ID": "fedora", "VERSION_ID": "40", "WINGMAN_ALLOW_OTHER_OS": "1", "VERSION_CODENAME": ""})
        self.assertEqual(bypass.returncode, 0, bypass.stderr)


class GpuDoclingTests(unittest.TestCase):
    def test_gpu_override_selects_the_cuda_image(self):
        versions = load_versions(ROOT / "VERSIONS")
        self.assertIn("docling-serve-cu128", versions["DOCLING_GPU_IMAGE"])
        self.assertIn("@sha256:", versions["DOCLING_GPU_IMAGE"])
        with tempfile.TemporaryDirectory() as tmp:
            original = setup.STATE
            setup.STATE = Path(tmp)
            try:
                with mock.patch("lib.setup.shutil.which", return_value="/usr/bin/nvidia-smi"):
                    setup._write_gpu_override({"gpu_vram_gb": 10}, versions)
                text = (Path(tmp) / "gpu.yml").read_text()
                self.assertIn(versions["DOCLING_GPU_IMAGE"], text)
                self.assertIn("gpus: all", text)
                self.assertIn("docling:", text)
                with mock.patch("lib.setup.shutil.which", return_value=None):
                    setup._write_gpu_override({"gpu_vram_gb": 10}, versions)
                self.assertFalse((Path(tmp) / "gpu.yml").exists())
            finally:
                setup.STATE = original


class DownloadPlanTests(unittest.TestCase):
    def test_plan_is_approximate_and_larger_with_a_gpu(self):
        env = {
            "CONTENT_EXTRACTION_ENGINE": "docling",
            "WINGMAN_ENGINE": "ollama",
            "WINGMAN_MODEL": "qwen2.5:7b",
            "WINGMAN_EMBED_MODEL": "nomic-embed-text:v1.5",
            "WINGMAN_ADDONS": "",
        }
        cpu = "\n".join(download_plan_lines(env, gpu=False))
        gpu = "\n".join(download_plan_lines(env, gpu=True))
        self.assertIn("approximate", cpu)
        self.assertIn("50 megabits", cpu)
        self.assertIn("4.7 GB", cpu)
        self.assertIn("--pull-only", cpu)
        self.assertIn("GPU Docling", gpu)
        self.assertGreater(gpu.index("roughly"), 0)
        unknown = "\n".join(download_plan_lines({**env, "WINGMAN_MODEL": "missing:9b"}, gpu=True))
        self.assertIn("not in the catalog", unknown)
        self.assertNotIn("4.7 GB", unknown)

    def test_progress_bars_are_hidden_and_errors_stay(self):
        self.assertTrue(hide_progress_line("\x1b[2Kpulling 1abc 45% ▕████▏ 12 MB/s"))
        self.assertTrue(hide_progress_line("downloading  80% | 200 MB/s"))
        self.assertFalse(hide_progress_line("Error: pull failed at 80%"))
        self.assertFalse(hide_progress_line("Downloading the Ollama chat model (qwen2.5:7b)."))


class IngestNameTests(unittest.TestCase):
    def test_upload_keeps_the_group_in_the_citation_name(self):
        self.assertEqual(citation_filename("staff/parking.docx"), "parking.docx")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "parking.docx"
            path.write_bytes(b"hello")
            body, content_type = encode_upload(path, "parking.docx")
            self.assertIn("multipart/form-data", content_type)
            self.assertIn(b'filename="parking.docx"', body)
            self.assertIn(b'"name":"parking.docx"', body)
            client = WebUI("http://example.invalid", "admin@example.edu", "secret")
            client.token = "token"
            sent = {}

            class Response:
                status = 200

                def read(self):
                    return b'{"id":"file-1","filename":"parking.docx"}'

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            def fake_urlopen(request, timeout=0):
                sent["url"] = request.full_url
                sent["body"] = request.data
                return Response()

            renamed = {}

            def fake_request(method, path, payload=None, **kwargs):
                renamed["method"] = method
                renamed["path"] = path
                renamed["payload"] = payload
                return {"id": "file-1"}

            client.request = fake_request
            with mock.patch("lib.webui.urllib.request.urlopen", fake_urlopen):
                client.upload_file(path, "staff/parking.docx")
            self.assertIn("process_in_background=false", sent["url"])
            self.assertIn(b'filename="parking.docx"', sent["body"])
            self.assertEqual(renamed["path"], "/api/v1/files/file-1/rename")
            self.assertEqual(renamed["payload"]["filename"], "parking.docx")


class PlainTextRetryTests(unittest.TestCase):
    def test_a_failed_note_is_indexed_from_its_own_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "note.txt"
            path.write_text("The staff office code is STAFF-CANARY-9421.\n")
            calls = []

            class Client:
                def upload_file(self, file_path, display_name):
                    calls.append(("upload", display_name, file_path))
                    return {"id": "file-1"}

                def request(self, method, url, payload=None, **kwargs):
                    calls.append((method, url, payload))
                    if str(url).endswith("/process/status"):
                        polls = [item for item in calls if str(item[1]).endswith("/process/status")]
                        if len(polls) == 1:
                            return {"status": "failed"}
                        return {"status": "completed"}
                    if url == "/api/v1/files/file-1":
                        return {"id": "file-1", "data": {"error": "The content provided is empty."}}
                    return {"ok": True}

            with mock.patch("ingest.ingest.gate", return_value="ok"):
                from ingest.ingest import ingest_file

                ingest_file(Client(), "kb-1", path, "staff / note.txt", "staff", ["staff"])
            posted = [item for item in calls if item[1] == "/api/v1/retrieval/process/file"]
            self.assertEqual(len(posted), 1)
            self.assertEqual(posted[0][2]["file_id"], "file-1")
            self.assertIn("STAFF-CANARY-9421", posted[0][2]["content"])
            self.assertTrue(any(str(item[1]).endswith("/file/add") for item in calls))

    def test_a_failed_office_file_keeps_the_extractor_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "note.docx"
            path.write_bytes(b"not-a-docx")
            calls = []

            class Client:
                def upload_file(self, file_path, display_name):
                    return {"id": "file-2"}

                def request(self, method, url, payload=None, **kwargs):
                    calls.append((method, url, payload))
                    if str(url).endswith("/process/status"):
                        return {"status": "failed"}
                    if url == "/api/v1/files/file-2":
                        return {"data": {"error": "This file type requires an external document extractor in slim."}}
                    return {}

            with mock.patch("ingest.ingest.gate", return_value="ok"):
                from ingest.ingest import ingest_file

                with self.assertRaises(RuntimeError) as caught:
                    ingest_file(Client(), "kb-1", path, "staff / note.docx")
            self.assertIn("external document extractor", str(caught.exception))
            self.assertFalse(any(item[1] == "/api/v1/retrieval/process/file" for item in calls))


class KnowledgeCountTests(unittest.TestCase):
    def test_status_groups_the_drop_folder_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            ingest = state / "ingest"
            ingest.mkdir()
            (ingest / "ingested.json").write_text(
                json.dumps({"files": {"staff/parking.docx": "a", "staff/hours.pdf": "b", "finance/travel.pdf": "c"}})
            )
            lines = knowledge_status_lines({}, state)
            self.assertIn("staff: 2 indexed", "\n".join(lines))
            self.assertIn("finance: 1 indexed", "\n".join(lines))
            self.assertEqual(knowledge_counts_from_files({}) , [])

    def test_admin_documents_include_indexed_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            shared = root / "shared" / "staff"
            shared.mkdir(parents=True)
            (shared / "parking.docx").write_text("x")
            ingest = state / "ingest"
            ingest.mkdir(parents=True)
            (ingest / "ingested.json").write_text(json.dumps({"files": {"staff/parking.docx": "abc"}}))
            agent = AdminAgent(state, root / "data", root / "install", runner=lambda *args, **kwargs: "ok", execute=False)
            agent.shared = root / "shared"
            result = agent.docs_list({}, "admin@example.edu")
            self.assertEqual(result["knowledge"][0], {"name": "staff", "indexed": 1})
            self.assertEqual(result["folders"][0]["indexed"], 1)


def _proxy_module():
    spec = importlib.util.spec_from_file_location("ollama_proxy", ROOT / "compose" / "ollama_proxy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ToolProxyTests(unittest.TestCase):
    def test_proxy_loads_from_the_single_file_mount(self):
        script = ROOT / "compose" / "ollama_proxy.py"
        self.assertNotIn("lib.compat", script.read_text())
        self.assertNotIn("import lib", script.read_text())
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env.pop("WINGMAN_OLLAMA_UPSTREAM", None)
        env["LOCALDESK_OLLAMA_UPSTREAM"] = "http://legacy-ollama:11434"
        completed = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                "import runpy; "
                f"mod = runpy.run_path({str(script)!r}, run_name='loaded'); "
                "print(mod['UPSTREAM'])",
            ],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), "http://legacy-ollama:11434")
        self.assertIn("LOCALDESK_OLLAMA_UPSTREAM is deprecated", completed.stderr)

    def test_proxy_prefers_the_wingman_upstream_name(self):
        proxy = _proxy_module()
        with mock.patch.dict(
            os.environ,
            {"WINGMAN_OLLAMA_UPSTREAM": "http://new:1", "LOCALDESK_OLLAMA_UPSTREAM": "http://old:1"},
        ):
            self.assertEqual(proxy._setting("WINGMAN_OLLAMA_UPSTREAM", "http://ollama:11434"), "http://new:1")

    def test_proxy_forces_think_false_and_blocks_create(self):
        proxy = _proxy_module()
        self.assertTrue(proxy.blocked("/api/create"))
        self.assertTrue(proxy.blocked("/api/pull"))
        self.assertTrue(proxy.blocked("/api/copy"))
        self.assertTrue(proxy.blocked("/api/push"))
        self.assertTrue(proxy.blocked("/api/delete"))
        self.assertTrue(proxy.blocked("/api/blobs/sha256:abc"))
        self.assertFalse(proxy.blocked("/api/chat"))
        native = json.loads(proxy.adjust_body("/api/chat", json.dumps({"model": "qwen3:8b", "tools": [{"type": "function"}]}).encode()))
        self.assertFalse(native["think"])
        untouched = json.loads(proxy.adjust_body("/api/chat", json.dumps({"model": "qwen3:8b"}).encode()))
        self.assertNotIn("think", untouched)
        openai = json.loads(
            proxy.adjust_body("/v1/chat/completions", json.dumps({"model": "qwen3:8b", "tools": [{"type": "function"}], "think": True}).encode())
        )
        self.assertEqual(openai["reasoning_effort"], "none")
        self.assertFalse(openai["chat_template_kwargs"]["enable_thinking"])

        class Upstream(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                size = int(self.headers.get("Content-Length", "0") or 0)
                self.server.seen = json.loads(self.rfile.read(size) or b"{}")
                if self.path.startswith("/api/create"):
                    data = b"should-not-arrive"
                    status = 200
                else:
                    data = b'{"message":{"content":"","tool_calls":[{"function":{"name":"get_weather"}}]}}'
                    status = 200
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, fmt, *args):
                del fmt, args

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        upstream.seen = None
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        host, port = upstream.server_address
        server = proxy.serve(f"http://{host}:{port}", ("127.0.0.1", 0))
        proxy_thread = threading.Thread(target=server.serve_forever, daemon=True)
        proxy_thread.start()
        try:
            proxy_host, proxy_port = server.server_address
            body = json.dumps({"model": "qwen3:8b", "tools": [{"type": "function", "function": {"name": "get_weather"}}]}).encode()
            request = urllib.request.Request(f"http://{proxy_host}:{proxy_port}/api/chat", data=body, method="POST")
            with urllib.request.urlopen(request, timeout=5) as response:
                payload = json.loads(response.read().decode())
                response.close()
            self.assertFalse(upstream.seen["think"])
            self.assertEqual(payload["message"]["tool_calls"][0]["function"]["name"], "get_weather")
            blocked = urllib.request.Request(
                f"http://{proxy_host}:{proxy_port}/api/create",
                data=b"{}",
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(blocked, timeout=5)
            self.assertEqual(caught.exception.code, 403)
            self.assertIn(b"closed", caught.exception.read())
        finally:
            server.shutdown()
            server.server_close()
            upstream.shutdown()
            upstream.server_close()

    def test_chunked_keepalive_embed_is_a_complete_json_body(self):
        """A chunked upstream that stays open must still finish the JSON body.

        fp.read1 copies the chunk-size line and then waits for TCP close.
        urllib and aiohttp both time out on that. response.read() ends at the
        chunk terminator, so this returns well under the 1s client timeout.
        """
        proxy = _proxy_module()
        body = b'{"embeddings":[[0.25,0.5]]}'

        class Upstream(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                del fmt, args

            def do_POST(self):  # noqa: N802
                size = int(self.headers.get("Content-Length", "0") or 0)
                if size:
                    self.rfile.read(size)
                self.close_connection = False
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
                self.wfile.flush()
                # Stay open after the chunk terminator. The old raw-socket copy
                # blocks here until this returns. The decoded copy must not.
                time.sleep(1.5)

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        host, port = upstream.server_address
        server = proxy.serve(f"http://{host}:{port}", ("127.0.0.1", 0))
        proxy_thread = threading.Thread(target=server.serve_forever, daemon=True)
        proxy_thread.start()
        try:
            proxy_host, proxy_port = server.server_address
            url = f"http://{proxy_host}:{proxy_port}/api/embed"
            for _ in range(2):
                started = time.monotonic()
                request = urllib.request.Request(
                    url,
                    data=b'{"model":"m","input":["warm"]}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(request, timeout=1) as response:
                    raw = response.read()
                    self.assertEqual(response.status, 200)
                elapsed = time.monotonic() - started
                self.assertLess(elapsed, 1.0)
                self.assertEqual(json.loads(raw.decode())["embeddings"], [[0.25, 0.5]])
        finally:
            server.shutdown()
            server.server_close()
            upstream.shutdown()
            upstream.server_close()


if __name__ == "__main__":
    unittest.main()
