"""rc8 regressions. Each one failed on hardware after the rc7 CI run."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import timedelta
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.backup import apply_backup_restore
from lib.chatgate import Gate
from lib.copilot import analyze, save_policy
from lib.render_env import ADMIN_CSP, CHAT_CSP, build_env, load_versions, render_caddy
from lib.sessions import SessionBook
from lib.setup import code_runner_health, normalize
from tests.test_rc7 import NOW, PYTHON_IMAGE, REPLY, _docker, _pg_env, _require

ROOT = Path(__file__).resolve().parents[1]


def persist_image_evidence(name: str, payload: dict) -> Path:
    """Keep a sanitized image record after containers and images are removed."""
    directory = Path(os.environ.get("WINGMAN_EVIDENCE_DIR", "/opt/cursor/artifacts"))
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    return path


class ImageRun:
    """One image check. Success is written only after the body and cleanup both return."""

    def __init__(self, name: str):
        self.name = name
        self.run_id = f"{os.getpid()}-{time.time_ns()}"
        self.stage = "init"
        self.payload = {"run_id": self.run_id, "name": name, "outcome": "in_progress", "stage": "init"}
        self._write()

    def mark(self, stage: str) -> None:
        self.stage = stage
        self.payload["stage"] = stage
        self.payload["outcome"] = "in_progress"
        self._write()

    def keep(self, **fields) -> None:
        self.payload.update(fields)
        self.payload["outcome"] = "in_progress"
        self.payload["run_id"] = self.run_id
        self._write()

    def fail(self, category: str) -> None:
        self.payload["outcome"] = "failure"
        self.payload["category"] = category
        self.payload["stage"] = category
        self._write()

    def succeed(self) -> None:
        self.payload.pop("category", None)
        self.payload["outcome"] = "success"
        self.payload["stage"] = "done"
        self._write()

    def _write(self) -> None:
        persist_image_evidence(self.name, self.payload)

    def read(self) -> dict:
        directory = Path(os.environ.get("WINGMAN_EVIDENCE_DIR", "/opt/cursor/artifacts"))
        return json.loads((directory / self.name).read_text(encoding="utf-8"))


def _resource_is_absent(docker: list[str], kind: str, name: str) -> bool:
    """True only when inspect itself reports that this resource is gone."""
    spec = {
        "container": ["container", "inspect", name],
        "volume": ["volume", "inspect", name],
        "image": ["image", "inspect", name],
    }[kind]
    phrase = {"container": "no such container", "volume": "no such volume", "image": "no such image"}[kind]
    try:
        completed = subprocess.run(docker + spec, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=False)
    except OSError:
        return False
    if completed.returncode == 0:
        return False
    return phrase in (completed.stderr or "").lower()


def raise_if_cleanup_failed(docker: list[str], resources: list[tuple[str, str]]) -> None:
    """Remove every tracked resource. Nonzero is success only when absence is verified.

    A missing client after ``--rm``, or a resource that is already gone, is accepted
    when inspect reports that it is gone. A resource that remains, or an inspect that
    cannot be read, is a failure. Every resource is still attempted.
    """
    failed = False
    removal = {
        "container": lambda name: docker + ["rm", "-f", name],
        "volume": lambda name: docker + ["volume", "rm", "-f", name],
        "image": lambda name: docker + ["rmi", "-f", name],
    }
    for kind, name in resources:
        try:
            completed = subprocess.run(removal[kind](name), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        except OSError:
            failed = True
            continue
        if completed.returncode == 0:
            continue
        if not _resource_is_absent(docker, kind, name):
            failed = True
    if failed:
        raise RuntimeError("cleanup")


def drive_image_run(name: str, body, cleanup) -> ImageRun:
    """Start an in-progress record, run the body, then cleanup, then success.

    A failure keeps the stage name only. Cleanup still runs. Success is not
    written if the body or the cleanup raised. A missing prerequisite is a skip.
    """
    run = ImageRun(name)
    error = None
    skipped = None
    try:
        body(run)
    except unittest.SkipTest as exc:
        skipped = exc
    except Exception as exc:
        error = exc
    cleanup_error = None
    try:
        cleanup()
    except Exception as exc:
        cleanup_error = exc
    if skipped is not None:
        run.payload["outcome"] = "skipped"
        run.payload["category"] = run.stage
        if cleanup_error is not None:
            run.payload["cleanup"] = "failure"
        run._write()
        raise skipped
    if error is not None:
        run.fail(run.stage)
        if cleanup_error is not None:
            run.payload["cleanup"] = "failure"
            run._write()
        raise error
    if cleanup_error is not None:
        run.fail("cleanup")
        raise cleanup_error
    run.succeed()
    return run


class PolicyTests(unittest.TestCase):
    def test_chat_csp_is_scoped_and_admin_stays_strict(self) -> None:
        text = render_caddy({})
        preamble = text.split("\thandle", 1)[0]
        self.assertNotIn("Content-Security-Policy", preamble)
        self.assertIn(CHAT_CSP, text)
        self.assertIn("sha256-IwbGmoRaOLT2V3cavVXQBCapN9X3Jy2mX1vd0rYDIHI=", text)
        self.assertNotIn("unsafe-eval", text)
        admin = text.split("handle @wingman_admin", 1)[1].split("\thandle {", 1)[0]
        self.assertIn(ADMIN_CSP, admin)
        self.assertNotIn("sha256-", admin)
        self.assertNotIn("unsafe-inline", admin)
        self.assertGreaterEqual(text.count("reverse_proxy chat-gate:8080"), 2)

    def test_images_are_tagged_with_the_package_version_and_rebuilt(self) -> None:
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        block = compose.split("\n  code-runner:\n", 1)[1].split("\n  terminal-bridge:\n", 1)[0]
        self.assertIn("wingman-code-runner:${WINGMAN_VERSION}", block)
        self.assertNotIn("wingman-code-runner:0.14.2", compose)
        self.assertIn("wingman-skillspector:${WINGMAN_VERSION}", compose)
        self.assertIn("/opt/skillspector-venv/bin/skillspector", compose)
        self.assertNotIn("/opt/wingman/skillspector-venv", compose)
        self.assertNotIn("- NET_ADMIN", block)
        self.assertNotIn("- NET_RAW", block)
        source = (ROOT / "lib" / "setup.py").read_text()
        self.assertIn('"--build"', source)
        self.assertIn('"--force-recreate"', source)
        self.assertIn('"rm", "-s", "-f", "code-runner", "skillspector"', source)
        env = build_env(normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "later"}), load_versions(ROOT / "VERSIONS"))
        self.assertEqual(env["WINGMAN_VERSION"], (ROOT / "VERSION").read_text().strip())
        health = code_runner_health(compose)
        self.assertNotIn("unhealthy", health)
        self.assertIn("not given NET_ADMIN", health)
        dockerfile = (ROOT / "sandbox" / "Dockerfile").read_text()
        self.assertIn("wingman-entrypoint.sh", dockerfile)
        self.assertIn('CMD ["run"]', dockerfile)
        entry = (ROOT / "sandbox" / "entrypoint.sh").read_text()
        self.assertIn("exec open-terminal", entry)
        self.assertNotIn("iptables -", entry)

    def test_missing_legacy_admin_unit_does_not_call_systemctl(self) -> None:
        script = ROOT / "scripts" / "legacy-admin-unit.sh"
        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertIn("stop_legacy_admin_unit", postinst)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bindir = root / "bin"
            bindir.mkdir()
            log = root / "systemctl.log"
            launcher = bindir / "systemctl"
            launcher.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$LOG\"\nexit 1\n")
            launcher.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
            env["LOG"] = str(log)
            missing = subprocess.run(
                ["bash", "-c", f'. "{script}"; stop_legacy_admin_unit "{root}"'],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(missing.returncode, 0, missing.stderr)
            self.assertFalse(log.exists())
            unit = root / "etc" / "systemd" / "system" / "localdesk-admin-agent.service"
            unit.parent.mkdir(parents=True)
            unit.write_text("[Service]\nExecStart=/bin/true\n")
            present = subprocess.run(
                ["bash", "-c", f'. "{script}"; stop_legacy_admin_unit "{root}"'],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(present.returncode, 0, present.stderr)
            self.assertIn("stop", log.read_text())
            self.assertFalse(unit.exists())


class AnalysisTests(unittest.TestCase):
    def test_the_question_picks_office_instead_of_the_first_text_column(self) -> None:
        root = Path(tempfile.mkdtemp())
        runtime = root / "runtime"
        runtime.mkdir()
        fake = root / "bin"
        fake.mkdir()
        scanner = fake / "clamscan"
        scanner.write_text("#!/bin/sh\necho \"$1: OK\"\nexit 0\n")
        scanner.chmod(0o755)
        previous = os.environ.get("PATH")
        os.environ["PATH"] = str(fake) + os.pathsep + os.environ.get("PATH", "")
        os.environ["CLAMD_REQUIRED"] = "0"
        os.environ["WINGMAN_USE_CLAMSCAN"] = "1"
        os.environ["WINGMAN_CLAMSCAN"] = "clamscan"
        os.environ["WINGMAN_QUARANTINE"] = str(root / "quarantine")
        os.environ["WINGMAN_AUDIT_DIR"] = str(root / "audit")
        try:
            from openpyxl import Workbook
        except ImportError:
            self.skipTest("openpyxl is required to read the workbook")

        try:
            save_policy(runtime, {"groups": {"staff": {"analysis": True}}, "m365_drafts": False})
            book = Workbook()
            sheet = book.active
            sheet.append(["Month", "Points", "Office", "Score"])
            sheet.append(["Jan", 100, "North", 480])
            sheet.append(["Apr", 135, "South", 460])
            handle = tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False)
            handle.close()
            book.save(handle.name)
            payload = __import__("base64").b64encode(Path(handle.name).read_bytes()).decode()
            os.unlink(handle.name)
            user = {"email": "ada@example.edu", "groups": ["staff"]}

            def ask(question: str) -> str:
                return analyze(runtime, user, "offices.xlsx", payload, question, False, NOW)["answer"]

            office = ask("Which office beat the other?")
            self.assertIn("North 480 beat South 460", office)
            self.assertNotIn("Apr 135 beat Jan 100", office)
            month = ask("Which month beat the other?")
            self.assertIn("Apr 135 beat Jan 100", month)
            self.assertNotIn("North 480 beat South 460", month)
        finally:
            if previous is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = previous


class DenylistTests(unittest.TestCase):
    def test_a_live_socket_closes_when_the_denylist_gains_the_token_hash(self) -> None:
        root = Path(tempfile.mkdtemp())
        sessions = root / "chat-sessions.json"
        token = "bob-live"
        email = "bob@example.edu"
        SessionBook(sessions).record(token, email, device="Browser", ip="127.0.0.1", now=NOW)
        (root / "membership.json").write_text(
            json.dumps({email: {"succeeded_at": NOW.isoformat(), "groups": ["staff"], "directory_state": "ok"}})
        )
        upstream = socket.socket()
        upstream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(4)
        upstream.settimeout(5)

        def serve() -> None:
            while True:
                try:
                    connection, _address = upstream.accept()
                except OSError:
                    return
                data = b""
                connection.settimeout(5)
                try:
                    while b"\r\n\r\n" not in data:
                        chunk = connection.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    if b"Upgrade: websocket" in data:
                        connection.sendall(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nhello-from-upstream"
                        )
                        connection.settimeout(5)
                        while connection.recv(4096):
                            pass
                    else:
                        body = b'{"groups":["staff"]}'
                        connection.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                            + str(len(body)).encode()
                            + b"\r\nConnection: close\r\n\r\n"
                            + body
                        )
                except OSError:
                    pass
                finally:
                    connection.close()

        threading.Thread(target=serve, daemon=True).start()
        gate = Gate(
            upstream=f"http://127.0.0.1:{upstream.getsockname()[1]}",
            policy_path=root / "access.yaml",
            catalog_path=root / "catalog.json",
            membership_path=root / "membership.json",
            secrets_dir=root / "secrets",
            sessions_path=sessions,
            clock=lambda: NOW,
        )
        front = ThreadingHTTPServer(("127.0.0.1", 0), gate.handler())
        threading.Thread(target=front.serve_forever, daemon=True).start()
        client = socket.socket()
        try:
            client.connect(("127.0.0.1", front.server_address[1]))
            client.sendall(
                (
                    "GET /ws/socket.io/?EIO=4&transport=websocket HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{front.server_address[1]}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Cookie: token=bob-live\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    "\r\n"
                ).encode()
            )
            opened = b""
            client.settimeout(1)
            deadline = time.monotonic() + 5
            while b"hello-from-upstream" not in opened:
                if time.monotonic() > deadline:
                    self.fail(f"websocket upgrade did not finish: {opened!r}")
                try:
                    chunk = client.recv(4096)
                except TimeoutError:
                    continue
                self.assertTrue(chunk, opened)
                opened += chunk
            self.assertIn(b" 101 ", opened)
            digest = sha256(token.encode()).hexdigest()
            sessions.with_name("revoked-tokens.json").write_text(json.dumps({"tokens": [digest]}) + "\n")
            later = (NOW + timedelta(seconds=90)).isoformat()
            sessions.write_text(
                json.dumps(
                    {
                        "sessions": {digest: {"email": email, "device": "Browser", "ip": "127.0.0.1", "issued_at": later, "last_seen": later}},
                        "cutoffs": {},
                        "everyone_cutoff": "",
                        "disabled": {},
                        "revoked_tokens": [],
                    }
                )
            )
            started = time.monotonic()
            client.settimeout(5)
            try:
                leftover = client.recv(4096)
            except (TimeoutError, socket.timeout):
                self.fail("the chat socket was still open 5s after the denylist was written")
            except ConnectionResetError:
                leftover = b""
            self.assertEqual(leftover, b"")
            self.assertLess(time.monotonic() - started, 5)
        finally:
            client.close()
            stopper = threading.Thread(target=front.shutdown, daemon=True)
            stopper.start()
            stopper.join(2)
            front.server_close()
            upstream.close()

    def test_a_percent_encoded_cookie_matches_the_stored_hash(self) -> None:
        root = Path(tempfile.mkdtemp())
        sessions = root / "chat-sessions.json"
        email = "bob@example.edu"
        (root / "membership.json").write_text(
            json.dumps({email: {"succeeded_at": NOW.isoformat(), "groups": ["staff"], "directory_state": "ok"}})
        )
        SessionBook(sessions).record("abc==", email, device="Browser", ip="127.0.0.1", now=NOW)

        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):  # noqa: N802
                raw = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        gate = Gate(
            upstream=f"http://127.0.0.1:{upstream.server_address[1]}",
            policy_path=root / "access.yaml",
            catalog_path=root / "catalog.json",
            membership_path=root / "membership.json",
            secrets_dir=root / "secrets",
            sessions_path=sessions,
            clock=lambda: NOW,
        )
        front = ThreadingHTTPServer(("127.0.0.1", 0), gate.handler())
        threading.Thread(target=front.serve_forever, daemon=True).start()
        port = front.server_address[1]

        def get(cookie: str) -> int:
            request = urllib.request.Request(f"http://127.0.0.1:{port}/api/config", headers={"Cookie": cookie})
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    return response.status
            except urllib.error.HTTPError as exc:
                return exc.code

        try:
            self.assertEqual(get("token=abc%3D%3D"), 200)
            digest = sha256(b"abc==").hexdigest()
            sessions.with_name("revoked-tokens.json").write_text(json.dumps({"tokens": [digest]}) + "\n")
            self.assertEqual(get("token=abc%3D%3D"), 401)
        finally:
            front.shutdown()
            front.server_close()
            upstream.shutdown()
            upstream.server_close()


class IdleChatTests(unittest.TestCase):
    def test_the_first_chat_after_a_502_is_retried(self) -> None:
        root = Path(tempfile.mkdtemp())
        sessions = root / "chat-sessions.json"
        email = "ada@example.edu"
        (root / "membership.json").write_text(
            json.dumps({email: {"succeeded_at": NOW.isoformat(), "groups": ["staff"], "directory_state": "ok"}})
        )
        SessionBook(sessions).record("idle-token", email, device="Browser", ip="127.0.0.1", now=NOW)
        hits = {"n": 0}

        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                hits["n"] += 1
                if hits["n"] == 1:
                    raw = b'{"detail":"idle"}'
                    status = 502
                else:
                    raw = json.dumps({"choices": [{"message": {"content": REPLY}}]}).encode()
                    status = 200
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        gate = Gate(
            upstream=f"http://127.0.0.1:{upstream.server_address[1]}",
            policy_path=root / "access.yaml",
            catalog_path=root / "catalog.json",
            membership_path=root / "membership.json",
            secrets_dir=root / "secrets",
            sessions_path=sessions,
            clock=lambda: NOW,
        )
        front = ThreadingHTTPServer(("127.0.0.1", 0), gate.handler())
        threading.Thread(target=front.serve_forever, daemon=True).start()
        body = json.dumps({"model": "wingman-test", "messages": [{"role": "user", "content": "hi"}]}).encode()
        request = urllib.request.Request(
            f"http://127.0.0.1:{front.server_address[1]}/api/chat/completions",
            data=body,
            headers={"Authorization": "Bearer idle-token", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                status = response.status
                raw = response.read()
            self.assertEqual(status, 200)
            self.assertIn(REPLY, raw.decode())
            self.assertGreaterEqual(hits["n"], 2)
        finally:
            front.shutdown()
            front.server_close()
            upstream.shutdown()
            upstream.server_close()


class DrainStreamTests(unittest.TestCase):
    def test_the_inflight_stream_finishes_before_the_new_model_is_used(self) -> None:
        from lib.engine_swap import SwapBoard

        root = Path(tempfile.mkdtemp())
        sessions = root / "chat-sessions.json"
        email = "ada@example.edu"
        (root / "membership.json").write_text(
            json.dumps({email: {"succeeded_at": NOW.isoformat(), "groups": ["staff"], "directory_state": "ok"}})
        )
        SessionBook(sessions).record("drain-token", email, device="Browser", ip="127.0.0.1", now=NOW)
        started = threading.Event()
        release = threading.Event()
        seen_models: list[str] = []
        chunks = [b"data: alpha\n\n", b"data: beta\n\n", b"data: omega-end\n\n"]

        class Upstream(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw.decode() or "{}")
                seen_models.append(str(body.get("model") or ""))
                if len(seen_models) > 1:
                    payload = json.dumps({"choices": [{"message": {"content": "next model"}}]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                payload = b"".join(chunks)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(chunks[0])
                self.wfile.flush()
                started.set()
                release.wait(8)
                self.wfile.write(chunks[1] + chunks[2])
                self.wfile.flush()

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        gate = Gate(
            upstream=f"http://127.0.0.1:{upstream.server_address[1]}",
            policy_path=root / "access.yaml",
            catalog_path=root / "catalog.json",
            membership_path=root / "membership.json",
            secrets_dir=root / "secrets",
            sessions_path=sessions,
            clock=lambda: NOW,
        )
        front = ThreadingHTTPServer(("127.0.0.1", 0), gate.handler())
        threading.Thread(target=front.serve_forever, daemon=True).start()
        port = front.server_address[1]
        board = SwapBoard(root / "engine-swap.json")
        board.request(model="qwen2.5:0.5b", engine="ollama")
        box: dict = {}

        def post() -> None:
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/chat/completions",
                data=json.dumps({"model": "ignored", "messages": [{"role": "user", "content": "hi"}]}).encode(),
                headers={"Authorization": "Bearer drain-token", "Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=15) as response:
                    box["status"] = response.status
                    box["body"] = response.read()
            except urllib.error.HTTPError as exc:
                box["status"] = exc.code
                box["body"] = exc.read()
            except Exception as exc:  # noqa: BLE001
                box["error"] = exc

        worker = threading.Thread(target=post)
        worker.start()
        try:
            self.assertTrue(started.wait(5), "the in-flight stream did not start")
            pending = board.request(model="qwen2.5:1.5b", engine="ollama")
            self.assertEqual(pending["phase"], "draining")
            self.assertEqual(pending["active_model"], "qwen2.5:0.5b")
            self.assertGreaterEqual(pending["inflight"], 1)
            held_box: dict = {}

            def post_next() -> None:
                held = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/chat/completions",
                    data=json.dumps({"model": "qwen2.5:1.5b", "messages": [{"role": "user", "content": "next"}]}).encode(),
                    headers={"Authorization": "Bearer drain-token", "Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(held, timeout=15) as response:
                        held_box["status"] = response.status
                        held_box["body"] = response.read()
                except Exception as exc:  # noqa: BLE001
                    held_box["error"] = exc

            nxt = threading.Thread(target=post_next)
            nxt.start()
            time.sleep(0.4)
            self.assertTrue(nxt.is_alive(), "the new turn returned before the stream finished")
            self.assertEqual(seen_models, ["qwen2.5:0.5b"])
            self.assertTrue(worker.is_alive(), "the in-flight stream ended before its last chunk")
            self.assertEqual(board.status()["phase"], "draining")
            self.assertGreaterEqual(board.status()["inflight"], 1)
            release.set()
            worker.join(10)
            self.assertFalse(worker.is_alive(), box.get("error"))
            self.assertNotIn("error", box)
            self.assertEqual(box["status"], 200)
            text = box["body"].decode()
            self.assertLess(text.index("data: alpha"), text.index("data: beta"))
            self.assertLess(text.index("data: beta"), text.index("data: omega-end"))
            done = board.status()
            self.assertEqual(done["phase"], "steady")
            self.assertEqual(done["active_model"], "qwen2.5:1.5b")
            self.assertEqual(done["inflight"], 0)
            nxt.join(10)
            self.assertFalse(nxt.is_alive(), held_box.get("error"))
            self.assertNotIn("error", held_box)
            self.assertEqual(held_box["status"], 200)
            self.assertIn(b"next model", held_box["body"])
            self.assertEqual(seen_models, ["qwen2.5:0.5b", "qwen2.5:1.5b"])
        finally:
            release.set()
            worker.join(5)
            front.shutdown()
            front.server_close()
            upstream.shutdown()
            upstream.server_close()


class RestoreChatTests(unittest.TestCase):
    def test_a_deleted_chat_returns_and_a_failed_load_restarts(self) -> None:
        conninfo = os.environ.get("WINGMAN_TEST_DATABASE", "")
        docker = _docker()
        _require(self, bool(conninfo), "WINGMAN_TEST_DATABASE is required")
        _require(self, docker is not None, "docker is required to stop and start a container")
        _require(self, shutil.which("restic") is not None and shutil.which("psql") is not None, "restic and psql are required")
        env, _password = _pg_env(conninfo)
        dbname = f"rc8c{os.getpid()}"
        admin = dict(env)
        admin["PGDATABASE"] = "postgres"
        created = subprocess.run(
            ["psql", "-v", "ON_ERROR_STOP=1", "-c", f"CREATE DATABASE {dbname}"],
            capture_output=True,
            text=True,
            env=admin,
            check=False,
        )
        self.assertEqual(created.returncode, 0, created.stderr[-400:])
        env["PGDATABASE"] = dbname
        previous = {key: os.environ.get(key) for key in ("PGHOST", "PGPORT", "PGUSER", "PGDATABASE", "PGPASSWORD")}
        os.environ.update({key: value for key, value in env.items() if key.startswith("PG")})
        folder = Path(tempfile.mkdtemp())
        repo = folder / "repo"
        dump = folder / "dump" / "postgres.sql"
        dump.parent.mkdir()
        name = f"wingman-rc8-sleep-{os.getpid()}"
        restic_password = "restic-rc8-only"

        def psql(sql: str) -> str:
            completed = subprocess.run(
                ["psql", "-v", "ON_ERROR_STOP=1", "-d", dbname, "-c", sql],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr[-400:])
            return completed.stdout

        try:
            psql("CREATE TABLE chat (id text PRIMARY KEY, title text)")
            psql("CREATE TABLE access_grant (id text PRIMARY KEY)")
            psql("INSERT INTO chat VALUES ('c1', 'north-office')")
            psql("INSERT INTO access_grant VALUES ('g1')")
            dumped = subprocess.run(
                ["pg_dump", "--no-owner", "--no-privileges", "-d", dbname],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(dumped.returncode, 0, dumped.stderr[-400:])
            self.assertIn("CREATE TABLE", dumped.stdout)
            self.assertIn("access_grant", dumped.stdout)
            self.assertNotIn("DROP TABLE", dumped.stdout)
            dump.write_text(dumped.stdout)
            os.chmod(dump, 0o600)
            subprocess.run(["restic", "init", "--repo", str(repo)], env={**env, "RESTIC_PASSWORD": restic_password}, check=True, capture_output=True)
            subprocess.run(
                ["restic", "backup", "--repo", str(repo), str(dump)],
                env={**env, "RESTIC_PASSWORD": restic_password},
                check=True,
                capture_output=True,
            )
            psql("DELETE FROM chat")
            self.assertNotIn("north-office", psql("SELECT title FROM chat"))
            subprocess.run(docker + ["rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            try:
                started = subprocess.run(
                    docker + ["run", "-d", "--name", name, PYTHON_IMAGE, "sleep", "300"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=90,
                )
            except subprocess.TimeoutExpired:
                self.skipTest("docker run did not finish")
            self.assertEqual(started.returncode, 0, started.stderr[-400:])
            apply_backup_restore(
                snapshot="latest",
                repository=repo,
                password=restic_password,
                staging=folder / "staging",
                stop_command=docker + ["stop", name],
                start_command=docker + ["start", name],
                psql_command=["psql", "-v", "ON_ERROR_STOP=1", "-d", dbname, "-f", "-"],
                verify_command=["psql", "-v", "ON_ERROR_STOP=1", "-d", dbname, "-c", "SELECT 1"],
            )
            self.assertIn("north-office", psql("SELECT title FROM chat"))
            self.assertIn("g1", psql("SELECT id FROM access_grant"))
            dump.write_text("this is not sql;\n")
            subprocess.run(
                ["restic", "backup", "--repo", str(repo), str(dump)],
                env={**env, "RESTIC_PASSWORD": restic_password},
                check=True,
                capture_output=True,
            )
            with self.assertRaises(RuntimeError) as caught:
                apply_backup_restore(
                    snapshot="latest",
                    repository=repo,
                    password=restic_password,
                    staging=folder / "staging-bad",
                    stop_command=docker + ["stop", name],
                    start_command=docker + ["start", name],
                    psql_command=["psql", "-v", "ON_ERROR_STOP=1", "-d", dbname, "-f", "-"],
                    verify_command=["psql", "-v", "ON_ERROR_STOP=1", "-d", dbname, "-c", "SELECT 1"],
                )
            self.assertEqual(str(caught.exception), "The restore did not finish.")
            self.assertNotIn(restic_password, str(caught.exception))
            self.assertIn("north-office", psql("SELECT title FROM chat"))
            running = subprocess.check_output(docker + ["inspect", "-f", "{{.State.Running}}", name], text=True).strip()
            self.assertEqual(running, "true")
        finally:
            subprocess.run(
                ["psql", "-v", "ON_ERROR_STOP=1", "-c", f"DROP DATABASE IF EXISTS {dbname} WITH (FORCE)"],
                capture_output=True,
                text=True,
                env=admin,
                check=False,
            )
            if docker:
                subprocess.run(docker + ["rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


class SkillImageTests(unittest.TestCase):
    def test_a_host_shebang_is_missing_and_the_image_metadata_records_the_pin(self) -> None:
        from lib.skillspector import WheelhouseError
        from tests.skillspector_ready import require_offline_wheelhouse

        tag = f"wingman-skillspector:rc8shebang-{os.getpid()}"
        holder = {"docker": ["docker"]}

        def body(run: ImageRun) -> None:
            run.mark("docker")
            docker = _docker()
            holder["docker"] = docker or ["docker"]
            _require(self, docker is not None, "docker is required")
            run.mark("host")
            folder = Path(tempfile.mkdtemp())
            binary = folder / "skillspector"
            binary.write_text("#!/usr/bin/python3\nprint('ran')\n")
            binary.chmod(0o755)
            try:
                host = subprocess.run(
                    docker + ["run", "--rm", "-v", f"{binary}:/tmp/skillspector:ro", PYTHON_IMAGE, "sh", "-c", "/tmp/skillspector"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=90,
                )
            except subprocess.TimeoutExpired:
                self.skipTest("docker run did not finish")
            self.assertNotEqual(host.returncode, 0)
            self.assertIn("not found", (host.stdout + host.stderr).lower())
            run.mark("pin")
            pin = json.loads((ROOT / "supply" / "skillspector.pin").read_text())
            run.mark("preflight")
            try:
                require_offline_wheelhouse("docker-context")
            except WheelhouseError as exc:
                self.fail(str(exc))
            run.mark("build")
            built = subprocess.run(
                docker + ["build", "-f", str(ROOT / "compose" / "skillspector.Dockerfile"), "-t", tag, str(ROOT)],
                capture_output=True,
                text=True,
                check=False,
                timeout=600,
            )
            self.assertEqual(built.returncode, 0, built.stderr[-800:])
            run.mark("inspect")
            image = subprocess.run(
                docker + ["image", "inspect", "--format", "{{.Id}}", tag],
                capture_output=True,
                text=True,
                check=False,
            )
            image_id = image.stdout.strip()
            self.assertEqual(image.returncode, 0, image.stderr[-400:])
            self.assertTrue(image_id.startswith("sha256:"), image_id)
            run.keep(image_id=image_id)
            run.mark("client")
            recorded = subprocess.run(
                docker
                + [
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--entrypoint",
                    "python",
                    tag,
                    "-c",
                    "from pathlib import Path\n"
                    "metas = list(Path('/opt/skillspector-venv/lib').glob('python*/site-packages/skillspector-*.dist-info/METADATA'))\n"
                    "if len(metas) != 1:\n"
                    "    raise SystemExit('metadata-count=%s' % len(metas))\n"
                    "version = ''\n"
                    "for line in metas[0].read_text(encoding='utf-8').splitlines():\n"
                    "    if line.startswith('Version:'):\n"
                    "        version = line.split(':', 1)[1].strip()\n"
                    "        break\n"
                    "if not version:\n"
                    "    raise SystemExit('metadata-version-missing')\n"
                    "print(version)\n",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            run.keep(distributions=1, metadata_version=recorded.stdout.strip())
            run.mark("assertion")
            self.assertEqual(recorded.returncode, 0, image_id + "\n" + recorded.stderr[-800:])
            self.assertEqual(recorded.stdout.strip(), pin["version"], image_id)
            self.assertEqual(pin["version"], "2.13.0")
            self.assertNotIn("--version", recorded.args)
            self.assertNotIn("/opt/skillspector-venv/bin/skillspector", recorded.args)

        drive_image_run(
            "wingman-skillspector-metadata.json",
            body,
            lambda: raise_if_cleanup_failed(holder["docker"], [("image", tag)]),
        )

    def test_the_image_scans_the_canonical_bad_directory_as_uid_65532(self) -> None:
        """Production image, offline, uid 65532, readonly canonical fixture.

        The host unshare path stays refused. This is the directory verdict.
        The fixture is mounted read-only and is not executed.
        """
        from lib.skillspector import WheelhouseError
        from tests.skillspector_ready import require_offline_wheelhouse

        tag = f"wingman-skillspector:dir-{os.getpid()}"
        holder = {"docker": ["docker"]}
        volume = f"wingman-dir-sock-{os.getpid()}"
        sidecar = f"wingman-dir-scan-{os.getpid()}"
        client = f"wingman-dir-client-{os.getpid()}"
        fixture = ROOT / "tests" / "fixtures" / "skillspector-bad"

        def body(run: ImageRun) -> None:
            run.mark("docker")
            docker = _docker()
            holder["docker"] = docker or ["docker"]
            _require(self, docker is not None, "docker is required")
            run.mark("preflight")
            try:
                require_offline_wheelhouse("docker-context")
            except WheelhouseError as exc:
                self.fail(str(exc))
            run.mark("build")
            built = subprocess.run(
                docker + ["build", "-f", str(ROOT / "compose" / "skillspector.Dockerfile"), "-t", tag, str(ROOT)],
                capture_output=True,
                text=True,
                check=False,
                timeout=600,
            )
            self.assertEqual(built.returncode, 0, built.stderr[-800:])
            run.mark("inspect")
            image = subprocess.run(
                docker + ["image", "inspect", "--format", "{{.Id}}", tag],
                capture_output=True,
                text=True,
                check=False,
            )
            image_id = image.stdout.strip()
            self.assertEqual(image.returncode, 0, image.stderr[-400:])
            self.assertTrue(image_id.startswith("sha256:"), image_id)
            run.keep(image_id=image_id)
            run.mark("start")
            started = subprocess.run(
                docker
                + [
                "run",
                "-d",
                "--name",
                sidecar,
                "--network",
                "none",
                "--read-only",
                "--security-opt",
                "no-new-privileges:true",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "CHOWN",
                "--cap-add",
                "SETUID",
                "--cap-add",
                "SETGID",
                "--tmpfs",
                "/tmp:uid=65532,gid=65532,mode=0700",
                "-v",
                f"{volume}:/skillspector",
                "-v",
                f"{fixture}:/scan/skillspector-bad:ro",
                "-e",
                "HOME=/tmp",
                "-e",
                "WINGMAN_SKILLSPECTOR=/opt/skillspector-venv/bin/skillspector",
                "-e",
                "WINGMAN_SKILLSPECTOR_SCAN_ROOT=/scan",
                "-e",
                "WINGMAN_SKILLSPECTOR_LISTEN=/skillspector/skillspector.sock",
                tag,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
            self.assertEqual(started.returncode, 0, started.stderr[-400:])
            self.assertIn(":ro", " ".join(started.args))
            self.assertNotIn("steal.py", " ".join(str(part) for part in started.args))
            run.mark("client")
            script = r"""
import json, os, socket, time
deadline = time.time() + 60
while time.time() < deadline and not os.path.exists("/skillspector/skillspector.sock"):
    time.sleep(0.2)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(120)
sock.connect("/skillspector/skillspector.sock")
sock.sendall((json.dumps({"text": "directory", "kind": "skill", "llm": False, "directory": "/scan/skillspector-bad"}) + "\n").encode())
sock.shutdown(socket.SHUT_WR)
data = b""
while b"\n" not in data:
    chunk = sock.recv(65536)
    if not chunk:
        break
    data += chunk
print(data.decode())
"""
            completed = subprocess.run(
                docker
                + [
                    "run",
                    "--rm",
                    "--name",
                    client,
                    "--network",
                    "none",
                    "--read-only",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--cap-drop",
                    "ALL",
                    "--group-add",
                    "65532",
                    "--tmpfs",
                    "/tmp",
                    "-v",
                    f"{volume}:/skillspector",
                    "-e",
                    "HOME=/tmp",
                    PYTHON_IMAGE,
                    "python",
                    "-c",
                    script,
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            logs = subprocess.run(docker + ["logs", sidecar], capture_output=True, text=True, check=False)
            evidence = "\n".join((image_id, completed.stdout, completed.stderr, logs.stdout, logs.stderr))
            if completed.returncode != 0:
                self.fail(evidence)
            payload = json.loads(completed.stdout.strip().splitlines()[-1])
            directory = payload.get("directory") or {}
            creds = [
                line
                for line in evidence.splitlines()
                if line.startswith("scanner-cred ") and "/scan/skillspector-bad" in line and "unestablished" not in line
            ]
            self.assertEqual(len(creds), 1, evidence)
            fields = dict(part.split("=", 1) for part in creds[0].split() if "=" in part) if creds else {}
            run.keep(
                pid=fields.get("pid", ""),
                start=fields.get("start", ""),
                interpreter=fields.get("interpreter", ""),
                argv=fields.get("argv", ""),
                uid=fields.get("Uid", ""),
                gid=fields.get("Gid", ""),
                groups=fields.get("Groups", ""),
                cap_inh=fields.get("CapInh", ""),
                cap_prm=fields.get("CapPrm", ""),
                cap_eff=fields.get("CapEff", ""),
                cap_amb=fields.get("CapAmb", ""),
                nnp=fields.get("NoNewPrivs", ""),
                score=directory.get("score"),
                severity=directory.get("severity", ""),
                recommendation=directory.get("recommendation", ""),
                version=directory.get("version", ""),
                llm=directory.get("llm"),
            )
            run.mark("assertion")
            self.assertEqual(len(creds), 1, evidence)
            self.assertNotEqual(fields.get("interpreter"), "skillspector", evidence)
            self.assertIn("/opt/skillspector-venv/bin/skillspector", fields.get("argv", ""), evidence)
            self.assertIn("/scan/skillspector-bad", fields.get("argv", ""), evidence)
            self.assertIn("--no-llm", fields.get("argv", ""), evidence)
            self.assertTrue(fields.get("pid", "").isdigit(), evidence)
            self.assertTrue(fields.get("start", "").isdigit(), evidence)
            for name in ("Uid", "Gid"):
                numbers = [int(item) for item in fields[name].split(",") if item]
                self.assertEqual(len(numbers), 4, evidence)
                self.assertTrue(all(item != 0 for item in numbers), evidence)
            self.assertEqual(fields.get("Groups", "missing"), "", evidence)
            for name in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
                self.assertEqual(int(fields[name], 16), 0, evidence)
            self.assertEqual(fields.get("NoNewPrivs"), "1", evidence)
            self.assertGreaterEqual(int(directory["score"]), 81, evidence)
            self.assertEqual(directory["severity"], "CRITICAL", evidence)
            self.assertEqual(directory["recommendation"], "DO_NOT_INSTALL", evidence)
            self.assertFalse(directory["llm"], evidence)
            self.assertEqual(directory["version"], "2.13.0", evidence)

        def cleanup() -> None:
            raise_if_cleanup_failed(
                holder["docker"],
                [("container", sidecar), ("container", client), ("volume", volume), ("image", tag)],
            )

        drive_image_run("wingman-skillspector-directory.json", body, cleanup)

    def test_image_evidence_stays_in_progress_until_every_check_passes(self) -> None:
        folder = Path(tempfile.mkdtemp())
        previous = os.environ.get("WINGMAN_EVIDENCE_DIR")
        os.environ["WINGMAN_EVIDENCE_DIR"] = str(folder)
        name = "wingman-skillspector-directory.json"
        try:
            persist_image_evidence(name, {"run_id": "stale", "outcome": "success", "image_id": "sha256:old"})
            opened = ImageRun(name)
            current = opened.read()
            self.assertEqual(current["outcome"], "in_progress")
            self.assertNotEqual(current["run_id"], "stale")

            def boom(stage: str):
                def body(run: ImageRun) -> None:
                    run.mark(stage)
                    run.keep(image_id="sha256:kept")
                    raise RuntimeError(stage)

                with self.assertRaises(RuntimeError):
                    drive_image_run(name, body, lambda: None)
                saved = json.loads((folder / name).read_text(encoding="utf-8"))
                self.assertEqual(saved["outcome"], "failure")
                self.assertEqual(saved["category"], stage)
                self.assertEqual(saved["image_id"], "sha256:kept")
                self.assertNotEqual(saved["run_id"], "stale")

            for stage in ("build", "inspect", "start", "client", "assertion"):
                boom(stage)

            def ok(run: ImageRun) -> None:
                run.mark("assertion")
                run.keep(image_id="sha256:ready", score=81, recommendation="DO_NOT_INSTALL")

            with self.assertRaises(RuntimeError):
                drive_image_run(name, ok, lambda: (_ for _ in ()).throw(RuntimeError("cleanup")))
            saved = json.loads((folder / name).read_text(encoding="utf-8"))
            self.assertEqual(saved["outcome"], "failure")
            self.assertEqual(saved["category"], "cleanup")
            self.assertEqual(saved["image_id"], "sha256:ready")

            finished = drive_image_run(name, ok, lambda: None)
            self.assertEqual(finished.read()["outcome"], "success")
            self.assertNotIn("category", finished.read())
        finally:
            if previous is None:
                os.environ.pop("WINGMAN_EVIDENCE_DIR", None)
            else:
                os.environ["WINGMAN_EVIDENCE_DIR"] = previous


class ImageWiringTests(unittest.TestCase):
    """The image test methods themselves, with Docker replaced by return codes."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.previous = os.environ.get("WINGMAN_EVIDENCE_DIR")
        os.environ["WINGMAN_EVIDENCE_DIR"] = self.tmp.name
        self.metadata = Path(self.tmp.name) / "wingman-skillspector-metadata.json"
        self.directory = Path(self.tmp.name) / "wingman-skillspector-directory.json"

    def tearDown(self) -> None:
        if self.previous is None:
            os.environ.pop("WINGMAN_EVIDENCE_DIR", None)
        else:
            os.environ["WINGMAN_EVIDENCE_DIR"] = self.previous
        self.tmp.cleanup()

    def _saved(self, path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8"))

    def test_actual_methods_record_cleanup_assertion_and_prereq_failures(self) -> None:
        from unittest.mock import patch

        state = {
            "shebang_rc": 1,
            "score": 100,
            "cap_eff": "0000000000000000",
            "rm_rc": 0,
            "volume_rc": 0,
            "rmi_rc": 1,
            "pin": None,
            "client_rm_rc": None,
            "client_rm_err": "",
            "client_absent": False,
            "sidecar_absent": False,
            "volume_absent": False,
            "image_absent": False,
            "verify_error": "",
        }
        calls: list[list[str]] = []

        def cred_line() -> str:
            return (
                "scanner-cred pid=9 start=100 interpreter=python3.12 "
                "argv=/usr/local/bin/python3.12|/opt/skillspector-venv/bin/skillspector|scan|/scan/skillspector-bad|--format|json|--no-llm "
                "Uid=65532,65532,65532,65532 Gid=65532,65532,65532,65532 Groups= "
                f"CapInh=0000000000000000 CapPrm=0000000000000000 CapEff={state['cap_eff']} CapAmb=0000000000000000 NoNewPrivs=1"
            )

        def verification(kind: str, name: str, argv: list[str]) -> subprocess.CompletedProcess:
            if state["verify_error"]:
                return subprocess.CompletedProcess(argv, 1, "", state["verify_error"])
            absent = {
                "container": state["client_absent"] if "dir-client" in name else state["sidecar_absent"],
                "volume": state["volume_absent"],
                "image": state["image_absent"],
            }[kind]
            if absent:
                phrase = {"container": "No such container", "volume": "No such volume", "image": "No such image"}[kind]
                return subprocess.CompletedProcess(argv, 1, "", f"Error: {phrase}: {name}\n")
            return subprocess.CompletedProcess(argv, 0, "present\n", "")

        def docker_run(argv, **kwargs):
            del kwargs
            calls.append(list(argv))
            joined = " ".join(str(part) for part in argv)
            if argv[1:3] == ["container", "inspect"]:
                return verification("container", str(argv[-1]), list(argv))
            if argv[1:3] == ["volume", "inspect"]:
                return verification("volume", str(argv[-1]), list(argv))
            if argv[1:3] == ["image", "inspect"] and "--format" not in argv:
                return verification("image", str(argv[-1]), list(argv))
            if "rmi" in argv:
                return subprocess.CompletedProcess(argv, state["rmi_rc"], "", "")
            if argv[1:3] == ["volume", "rm"]:
                return subprocess.CompletedProcess(argv, state["volume_rc"], "", "")
            if argv[1:3] == ["rm", "-f"]:
                if any("dir-client" in str(part) for part in argv) and state["client_rm_rc"] is not None:
                    return subprocess.CompletedProcess(argv, state["client_rm_rc"], "", state["client_rm_err"])
                return subprocess.CompletedProcess(argv, state["rm_rc"], "", "")
            if "inspect" in argv:
                return subprocess.CompletedProcess(argv, 0, "sha256:abc\n", "")
            if "logs" in argv:
                return subprocess.CompletedProcess(argv, 0, "", cred_line() + "\n")
            if "dir-client" in joined:
                line = json.dumps(
                    {
                        "directory": {
                            "score": state["score"],
                            "severity": "CRITICAL",
                            "recommendation": "DO_NOT_INSTALL",
                            "llm": False,
                            "version": "2.13.0",
                        }
                    }
                )
                return subprocess.CompletedProcess(argv, 0, line + "\n", "")
            if "dist-info" in joined:
                return subprocess.CompletedProcess(argv, 0, "2.13.0\n", "")
            if argv[1:4] == ["run", "--rm", "-v"]:
                stderr = "" if state["shebang_rc"] == 0 else "not found\n"
                return subprocess.CompletedProcess(argv, state["shebang_rc"], "", stderr)
            return subprocess.CompletedProcess(argv, 0, "", "")

        real_read = Path.read_text

        def read_text(path, *args, **kwargs):
            if path.name == "skillspector.pin" and state["pin"] is not None:
                return state["pin"]
            return real_read(path, *args, **kwargs)

        metadata = SkillImageTests("test_a_host_shebang_is_missing_and_the_image_metadata_records_the_pin")
        directory = SkillImageTests("test_the_image_scans_the_canonical_bad_directory_as_uid_65532")

        def seed(path: Path) -> None:
            path.write_text(json.dumps({"run_id": "stale", "outcome": "success"}) + "\n", encoding="utf-8")

        with patch("tests.test_rc8._docker", return_value=["docker"]), patch("tests.test_rc8.subprocess.run", side_effect=docker_run), patch(
            "tests.skillspector_ready.require_offline_wheelhouse", return_value=Path(".")
        ), patch("tests.test_rc8.Path.read_text", read_text):
            with self.subTest("missing docker replaces stale success"):
                seed(self.metadata)
                with patch("tests.test_rc8._docker", return_value=None), patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
                    with self.assertRaises(unittest.SkipTest):
                        metadata.test_a_host_shebang_is_missing_and_the_image_metadata_records_the_pin()
                skipped = self._saved(self.metadata)
                self.assertEqual(skipped["outcome"], "skipped")
                self.assertEqual(skipped["category"], "docker")
                self.assertNotEqual(skipped.get("run_id"), "stale")

            with self.subTest("missing docker fails the current run in CI"):
                seed(self.metadata)
                with patch("tests.test_rc8._docker", return_value=None), patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
                    with self.assertRaises(AssertionError):
                        metadata.test_a_host_shebang_is_missing_and_the_image_metadata_records_the_pin()
                failed = self._saved(self.metadata)
                self.assertEqual(failed["outcome"], "failure")
                self.assertEqual(failed["category"], "docker")
                self.assertNotEqual(failed.get("run_id"), "stale")

            with self.subTest("canonical missing docker replaces stale success"):
                seed(self.directory)
                with patch("tests.test_rc8._docker", return_value=None), patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
                    with self.assertRaises(unittest.SkipTest):
                        directory.test_the_image_scans_the_canonical_bad_directory_as_uid_65532()
                skipped = self._saved(self.directory)
                self.assertEqual(skipped["outcome"], "skipped")
                self.assertEqual(skipped["category"], "docker")
                self.assertNotEqual(skipped.get("run_id"), "stale")

            with self.subTest("host probe failure replaces stale success"):
                seed(self.metadata)
                state["shebang_rc"] = 0
                with self.assertRaises(AssertionError):
                    metadata.test_a_host_shebang_is_missing_and_the_image_metadata_records_the_pin()
                probed = self._saved(self.metadata)
                self.assertEqual(probed["outcome"], "failure")
                self.assertEqual(probed["category"], "host")
                self.assertNotEqual(probed.get("run_id"), "stale")
                state["shebang_rc"] = 1

            with self.subTest("pin parse failure replaces stale success"):
                seed(self.metadata)
                state["pin"] = "{"
                with self.assertRaises(json.JSONDecodeError):
                    metadata.test_a_host_shebang_is_missing_and_the_image_metadata_records_the_pin()
                parsed = self._saved(self.metadata)
                self.assertEqual(parsed["outcome"], "failure")
                self.assertEqual(parsed["category"], "pin")
                self.assertNotEqual(parsed.get("run_id"), "stale")
                state["pin"] = None

            with self.subTest("cleanup return code is not a success"):
                before = len(calls)
                with self.assertRaises(RuntimeError):
                    metadata.test_a_host_shebang_is_missing_and_the_image_metadata_records_the_pin()
                cleaned = self._saved(self.metadata)
                self.assertEqual(cleaned["outcome"], "failure")
                self.assertEqual(cleaned["category"], "cleanup")
                self.assertNotEqual(cleaned["outcome"], "success")
                self.assertTrue(any("rmi" in item for item in calls[before:]))

            with self.subTest("directory cleanup runs every step after a nonzero status"):
                state["score"] = 100
                state["rm_rc"] = 1
                state["volume_rc"] = 1
                before = len(calls)
                with self.assertRaises(RuntimeError):
                    directory.test_the_image_scans_the_canonical_bad_directory_as_uid_65532()
                cleaned = self._saved(self.directory)
                self.assertEqual(cleaned["outcome"], "failure")
                self.assertEqual(cleaned["category"], "cleanup")
                self.assertEqual(cleaned["score"], 100)
                tail = calls[before:]
                self.assertTrue(any(item[1:3] == ["rm", "-f"] for item in tail))
                self.assertTrue(any(item[1:3] == ["volume", "rm"] for item in tail))
                self.assertTrue(any("rmi" in item for item in tail))
                state["rm_rc"] = 0
                state["volume_rc"] = 0

            with self.subTest("failed score keeps the parsed fields"):
                state["score"] = 10
                with self.assertRaises(AssertionError):
                    directory.test_the_image_scans_the_canonical_bad_directory_as_uid_65532()
                saved = self._saved(self.directory)
                self.assertEqual(saved["outcome"], "failure")
                self.assertEqual(saved["category"], "assertion")
                self.assertEqual(saved["score"], 10)
                self.assertEqual(saved["uid"], "65532,65532,65532,65532")
                self.assertEqual(saved["recommendation"], "DO_NOT_INSTALL")

            with self.subTest("failed caps keep the parsed fields"):
                state["score"] = 100
                state["cap_eff"] = "0000000000000001"
                with self.assertRaises(AssertionError):
                    directory.test_the_image_scans_the_canonical_bad_directory_as_uid_65532()
                saved = self._saved(self.directory)
                self.assertEqual(saved["outcome"], "failure")
                self.assertEqual(saved["category"], "assertion")
                self.assertEqual(saved["cap_eff"], "0000000000000001")
                self.assertEqual(saved["score"], 100)
                self.assertNotEqual(saved["outcome"], "success")

            def ready() -> None:
                state["score"] = 100
                state["cap_eff"] = "0000000000000000"
                state["rm_rc"] = 0
                state["volume_rc"] = 0
                state["rmi_rc"] = 0
                state["client_rm_rc"] = None
                state["client_rm_err"] = ""
                state["client_absent"] = False
                state["sidecar_absent"] = False
                state["volume_absent"] = False
                state["image_absent"] = False
                state["verify_error"] = ""

            with self.subTest("auto-removed client is a verified absence"):
                ready()
                state["client_rm_rc"] = 1
                state["client_absent"] = True
                state["client_rm_err"] = "Error: No such container: wingman-dir-client\n"
                before = len(calls)
                directory.test_the_image_scans_the_canonical_bad_directory_as_uid_65532()
                saved = self._saved(self.directory)
                self.assertEqual(saved["outcome"], "success")
                self.assertNotIn("category", saved)
                self.assertEqual(saved["score"], 100)
                tail = calls[before:]
                self.assertTrue(any(item[1:3] == ["rm", "-f"] and any("dir-client" in part for part in item) for item in tail))
                self.assertTrue(any(item[1:3] == ["container", "inspect"] and any("dir-client" in part for part in item) for item in tail))
                self.assertTrue(any(item[1:3] == ["volume", "rm"] for item in tail))
                self.assertTrue(any("rmi" in item for item in tail))

            with self.subTest("already absent resources stay a success"):
                ready()
                state["rm_rc"] = 1
                state["client_rm_rc"] = 1
                state["volume_rc"] = 1
                state["rmi_rc"] = 1
                state["sidecar_absent"] = True
                state["client_absent"] = True
                state["volume_absent"] = True
                state["image_absent"] = True
                before = len(calls)
                directory.test_the_image_scans_the_canonical_bad_directory_as_uid_65532()
                saved = self._saved(self.directory)
                self.assertEqual(saved["outcome"], "success")
                self.assertNotIn("category", saved)
                tail = calls[before:]
                self.assertTrue(any(item[1:3] == ["rm", "-f"] and any("dir-scan" in part for part in item) for item in tail))
                self.assertTrue(any(item[1:3] == ["rm", "-f"] and any("dir-client" in part for part in item) for item in tail))
                self.assertTrue(any(item[1:3] == ["volume", "rm"] for item in tail))
                self.assertTrue(any("rmi" in item for item in tail))
                metadata_before = len(calls)
                metadata.test_a_host_shebang_is_missing_and_the_image_metadata_records_the_pin()
                cleaned = self._saved(self.metadata)
                self.assertEqual(cleaned["outcome"], "success")
                self.assertTrue(any(item[1:3] == ["image", "inspect"] and "--format" not in item for item in calls[metadata_before:]))

            with self.subTest("a removal error is a failure while the resource remains"):
                ready()
                state["client_rm_rc"] = 1
                state["client_rm_err"] = "Error: No such container: wingman-dir-client\n"
                before = len(calls)
                with self.assertRaises(RuntimeError):
                    directory.test_the_image_scans_the_canonical_bad_directory_as_uid_65532()
                saved = self._saved(self.directory)
                self.assertEqual(saved["outcome"], "failure")
                self.assertEqual(saved["category"], "cleanup")
                tail = calls[before:]
                self.assertTrue(any(item[1:3] == ["container", "inspect"] for item in tail))
                self.assertTrue(any(item[1:3] == ["volume", "rm"] for item in tail))
                self.assertTrue(any("rmi" in item for item in tail))

            with self.subTest("cleanup fails when absence cannot be verified"):
                ready()
                state["client_rm_rc"] = 1
                state["client_rm_err"] = "Error: No such container: wingman-dir-client\n"
                state["client_absent"] = True
                for message in ("permission denied\n", "Cannot connect to the Docker daemon\n"):
                    state["verify_error"] = message
                    before = len(calls)
                    with self.assertRaises(RuntimeError):
                        directory.test_the_image_scans_the_canonical_bad_directory_as_uid_65532()
                    saved = self._saved(self.directory)
                    self.assertEqual(saved["outcome"], "failure")
                    self.assertEqual(saved["category"], "cleanup")
                    tail = calls[before:]
                    self.assertTrue(any(item[1:3] == ["container", "inspect"] for item in tail))
                    self.assertTrue(any(item[1:3] == ["volume", "rm"] for item in tail))
                    self.assertTrue(any("rmi" in item for item in tail))


if __name__ == "__main__":
    unittest.main()
