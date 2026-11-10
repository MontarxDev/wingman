"""Regressions from the field-test install of 0.2.4 (Mint 22.3, RTX 3080 10GB)."""

import inspect
import io
import json
import os
import stat
import tempfile
import time
import unittest
import urllib.error
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ROOT = Path(__file__).resolve().parents[1]


class FieldTests(unittest.TestCase):
    def test_a_postgres_can_drop_privileges_and_serve_tls(self):
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        db = compose.split("\n  db:\n", 1)[1].split("\n  ollama:\n", 1)[0]
        self.assertIn('user: "0:0"', db)
        self.assertIn("no-new-privileges:false", db)
        self.assertIn("CHOWN", db)
        self.assertIn("SETUID", db)
        self.assertIn("wingman-postgres.sh", db)
        entry = (ROOT / "compose" / "postgres-entrypoint.sh").read_text()
        self.assertIn("ssl=on", entry)
        self.assertIn("ssl_cert_file", entry)
        self.assertTrue(os.access(ROOT / "compose" / "postgres-entrypoint.sh", os.X_OK))

    def test_b_gvisor_merges_into_docker_and_restarts_when_changed(self):
        from scripts.install_supply import gvisor_daemon, register_gvisor

        source = (ROOT / "scripts" / "install_supply.py").read_text()
        self.assertNotIn("runsc install", source)
        self.assertIn("systemctl", source)
        merged = gvisor_daemon(
            {"runtimes": {"nvidia": {"path": "nvidia-container-runtime"}}, "log-driver": "json-file"},
            "/usr/local/bin/runsc",
        )
        self.assertEqual(merged["runtimes"]["nvidia"]["path"], "nvidia-container-runtime")
        self.assertEqual(merged["runtimes"]["runsc"]["runtimeArgs"], ["--platform=systrap"])
        self.assertEqual(merged["log-driver"], "json-file")
        with tempfile.TemporaryDirectory() as tmp:
            daemon = Path(tmp) / "docker" / "daemon.json"
            restarted = []
            self.assertTrue(register_gvisor(Path("/usr/local/bin/runsc"), daemon, restart=lambda: restarted.append("yes")))
            self.assertEqual(restarted, ["yes"])
            again = []
            self.assertFalse(register_gvisor(Path("/usr/local/bin/runsc"), daemon, restart=lambda: again.append("yes")))
            self.assertEqual(again, [])
            os.environ["WINGMAN_SKIP_DOCKER_RESTART"] = "1"
            daemon.write_text("{}\n")
            try:
                skipped = []
                self.assertTrue(register_gvisor(Path("/usr/local/bin/runsc"), daemon, restart=lambda: skipped.append("yes")))
                self.assertEqual(skipped, [])
            finally:
                os.environ.pop("WINGMAN_SKIP_DOCKER_RESTART", None)

    def test_c_and_d_rerun_removes_code_runner_and_does_not_pull_it(self):
        from lib.setup import pull_services

        source = (ROOT / "lib" / "setup.py").read_text()
        self.assertIn('"rm", "-s", "-f", "code-runner"', source)
        names = pull_services({"WINGMAN_E2E": "0", "WINGMAN_ENGINE": "ollama", "CONTENT_EXTRACTION_ENGINE": "docling"})
        self.assertNotIn("code-runner", names)
        self.assertIn("db", names)
        self.assertIn("open-webui", names)

    def test_e_code_runner_has_a_writable_home_under_gvisor(self):
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        block = compose.split("\n  code-runner:\n", 1)[1].split("\n  terminal-bridge:\n", 1)[0]
        self.assertIn("runtime: runsc", block)
        self.assertNotIn("- NET_RAW", block)
        self.assertNotIn("- NET_ADMIN", block)
        self.assertIn("HOME: /tmp", block)
        self.assertIn("shm_size: 256mb", block)
        self.assertIn("- /root", block)
        self.assertIn("wingman-code-runner:${WINGMAN_VERSION}", block)

    def test_f_kuma_cookie_secret_is_a_length_oauth2_proxy_accepts(self):
        from lib.render_env import build_env, cookie_secret, load_versions
        from lib.setup import normalize

        self.assertEqual(cookie_secret("b" * 16), "b" * 16)
        self.assertEqual(cookie_secret("a" * 64), "a" * 32)
        env = build_env(
            normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "later"}),
            load_versions(ROOT / "VERSIONS"),
            {"OAUTH2_PROXY_COOKIE_SECRET": "c" * 64},
        )
        self.assertIn(len(env["OAUTH2_PROXY_COOKIE_SECRET"]), {16, 24, 32})
        self.assertIn(len(env["OAUTH2_PROXY_COOKIE_SECRET_KUMA"]), {16, 24, 32})
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        kuma = compose.split("\n  oauth2-kuma:\n", 1)[1][:1500]
        self.assertIn("OAUTH2_PROXY_COOKIE_SECRET_KUMA", kuma)

    def test_g_ollama_blob_host_is_on_the_install_allowlist(self):
        standing = (ROOT / "supply" / "egress-allowlist.txt").read_text()
        updates = (ROOT / "supply" / "egress-updates.txt").read_text()
        host = "dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com"
        self.assertIn("registry.ollama.ai", updates)
        self.assertIn(host, updates)
        self.assertNotIn(host, standing)
        self.assertNotIn("huggingface.co", standing)

    def test_h_gate_and_indexer_do_not_import_pyyaml_or_bind_a_single_catalog_file(self):
        from lib.security.controls import dump_policy, load_policy

        for relative in ("lib/security/controls.py", "lib/admin/agent.py", "ingest/ingest.py", "lib/chatgate.py"):
            self.assertNotIn("import yaml", (ROOT / relative).read_text())
        policy = dump_policy(
            {
                "users_group": "Wingman-Users",
                "admins_group": "Wingman-Admins",
                "knowledge": {"Admissions": {"allow_groups": ["Admissions Staff"], "deny_groups": ["Guests"]}},
            }
        )
        loaded = load_policy(policy)
        self.assertEqual(loaded["knowledge"]["Admissions"]["allow_groups"], ["Admissions Staff"])
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertIn("${WINGMAN_STATE_DIR}/runtime:/etc/wingman/runtime:ro", compose)
        self.assertIn("${WINGMAN_STATE_DIR}/runtime:/catalog", compose)
        self.assertNotIn("retrieval-catalog.json:/", compose)

    def test_token_appears_after_ingest_starts(self):
        """A host token written after startup is used on the next pass.

        The old watcher loaded the file only while its memory was empty, and a
        401 unlinked the path it owned. That left the later file gone.
        """
        from ingest.ingest import refresh_host_token
        from lib.webui import WebUI

        with tempfile.TemporaryDirectory() as tmp:
            late = Path(tmp) / "webui-token"
            waiting = WebUI("http://example.invalid", "ada@example.edu", "")
            seen = refresh_host_token(waiting, late, "")
            self.assertEqual(seen, "")
            self.assertEqual(waiting.token, "")
            late.write_text("fresh-token\n")
            late.chmod(0o600)
            self.assertEqual(late.stat().st_mode & 0o777, 0o600)
            seen = refresh_host_token(waiting, late, seen)
            self.assertEqual(waiting.token, "fresh-token")
            waiting.token = ""
            waiting._forget_token()
            self.assertTrue(late.is_file())
            self.assertEqual(late.read_text().strip(), "fresh-token")
            seen = refresh_host_token(waiting, late, seen)
            self.assertEqual(waiting.token, "fresh-token")
            late.write_text("replaced\n")
            seen = refresh_host_token(waiting, late, seen)
            self.assertEqual(waiting.token, "replaced")
            owned = WebUI("http://example.invalid", "ada@example.edu", "", token_path=late)
            owned.token = "replaced"
            owned._forget_token()
            self.assertFalse(late.exists())
        ingest = (ROOT / "ingest" / "ingest.py").read_text()
        self.assertIn("WINGMAN_WEBUI_TOKEN", ingest)
        self.assertIn("exc.status == 401", ingest)
        self.assertNotIn("token_path=token_path", ingest)
        self.assertNotIn("WEBUI_ADMIN_PASSWORD", ingest)
        apply_access = (ROOT / "scripts" / "apply_access.py").read_text()
        self.assertIn('"--force-recreate", "--no-deps", "ingest"', apply_access)
        self.assertLess(apply_access.find("webui-token"), apply_access.rfind("restart_ingest("))

    def test_token_minted_before_webui_restart_is_replaced(self):
        from scripts.apply_access import main, service_token_after_restart

        self.assertEqual(service_token_after_restart("old-jwt", "new-jwt", restarted=True), "new-jwt")
        self.assertEqual(service_token_after_restart("still-good", "still-good", restarted=False), "still-good")
        with self.assertRaises(RuntimeError) as caught:
            service_token_after_restart("old-jwt", "old-jwt", restarted=True)
        self.assertIn("before WebUI restarted", str(caught.exception))
        with self.assertRaises(RuntimeError):
            service_token_after_restart("old-jwt", "", restarted=True)
        source = inspect.getsource(main)
        self.assertLess(source.find("restart_webui("), source.rfind("sign_in(client)"))
        self.assertLess(source.rfind("sign_in(client)"), source.find("write_token_file("))
        self.assertLess(source.find("write_token_file("), source.find("verify_service_token("))
        self.assertLess(source.find("verify_service_token("), source.find("restart_ingest("))
        self.assertLess(source.find("give_token_to_ingest("), source.find("restart_ingest("))

    def test_token_path_follows_the_env_file_and_the_container_root(self):
        from scripts.apply_access import host_ids_from_maps, state_directory

        with patch.dict(os.environ, {"WINGMAN_STATE_DIR": "/tmp/process-state"}):
            self.assertEqual(state_directory({"WINGMAN_STATE_DIR": "/etc/wingman"}), Path("/etc/wingman"))
            self.assertEqual(state_directory({}), Path("/tmp/process-state"))
        self.assertEqual(host_ids_from_maps("0 100000 65536\n", "0 100000 65536\n"), (100000, 100000))
        self.assertEqual(host_ids_from_maps("0 0 4294967295\n", "0 0 4294967295\n"), (0, 0))

    def test_token_file_is_never_wider_than_0600(self):
        from scripts.apply_access import write_token_file

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "webui-token"
            password = "admin-password-not-stored"
            previous = os.umask(0)
            try:
                write_token_file(path, "service-token")
            finally:
                os.umask(previous)
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(mode, 0o600)
            self.assertEqual(mode & ~0o600, 0)
            self.assertEqual(path.read_text(), "service-token\n")
            self.assertNotIn(password, path.read_text())
            self.assertFalse(list(Path(tmp).glob(".webui-token.tmp")))
        writer = inspect.getsource(write_token_file)
        self.assertIn("O_EXCL", writer)
        self.assertIn("0o600", writer)
        self.assertNotIn("write_text", writer)

    def test_ingest_sends_the_file_token_as_bearer(self):
        from ingest.ingest import adopt_host_token
        from lib.webui import WebUI

        class Body(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "webui-token"
            path.write_text("fresh-token\n")
            path.chmod(0o600)
            sent = []

            def opener(url, timeout=5, data=None, headers=None, method=None):
                del url, timeout, data, method
                sent.append((headers or {}).get("Authorization"))
                if len(sent) == 1:
                    raise urllib.error.HTTPError(
                        "http://example.invalid/api/v1/groups/",
                        401,
                        "denied",
                        None,
                        io.BytesIO(b'{"detail":"Sign in again."}'),
                    )
                response = Body(b"{}")
                response.status = 200
                return response

            client = WebUI("http://example.invalid", "ada@example.edu", "")

            def reauth(totp=None, *, force=False):
                return adopt_host_token(client, path, totp, force=force)

            client.reauth = reauth
            with patch("lib.setup.open_without_redirect", opener):
                client.request("GET", "/api/v1/groups/")
            self.assertEqual(sent, ["Bearer fresh-token", "Bearer fresh-token"])
            self.assertTrue(path.is_file())
            self.assertEqual(path.read_text().strip(), "fresh-token")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_i_indexer_reuses_a_cached_token_and_cools_down(self):
        from lib.webui import WebUI, WebUIError

        with tempfile.TemporaryDirectory() as tmp:
            token_path = Path(tmp) / "webui-token"
            token_path.write_text("cached-token\n")
            client = WebUI("http://example.invalid", "ada@example.edu", "secret", token_path=token_path)
            client.request = lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("cached token was not reused"))
            self.assertEqual(client.signin()["token"], "cached-token")
            client._forget_token()
            self.assertFalse(token_path.exists())
            client._signed_in_at = time.time()
            with self.assertRaises(WebUIError) as caught:
                client.signin()
            self.assertEqual(caught.exception.status, 429)

    def test_j_ten_gigabyte_card_fits_qwen3_and_install_does_not_rerun_setup(self):
        from lib.cli import cmd_models_install
        from lib.models import find_candidate, rank
        from lib.guide import find_option
        from tests.test_models import PROFILE_10

        self.assertIsNotNone(find_candidate("qwen3:8b"))
        self.assertIsNotNone(find_option("qwen3:8b"))
        report = rank(PROFILE_10, users=4)
        recommended = report["recommended"]
        self.assertEqual(recommended["id"], "qwen3:8b")
        self.assertEqual(recommended["engine"], "ollama")
        self.assertLess(recommended["total_gb"], 9)
        rejected = [row for row in report["rejected"] if row["id"] == "qwen3:8b" and row["engine"] == "ollama"]
        self.assertFalse(rejected)
        source = inspect.getsource(cmd_models_install)
        self.assertNotIn("setup.apply", source)
        self.assertIn('"pull"', source)

    def test_k_admin_health_uses_the_compose_file_and_postinst_restarts_the_agent(self):
        from lib.admin.agent import AdminAgent

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agent = AdminAgent(root / "state", root / "data", root / "install")
            argv = agent._compose_argv("ps", "--format", "json")
        self.assertEqual(argv[:2], ["docker", "compose"])
        self.assertIn("--project-directory", argv)
        self.assertIn("-f", argv)
        self.assertNotIn("--project-name", argv)
        self.assertIn(str(root / "install" / "compose" / "docker-compose.yml"), argv)
        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertIn("try-restart wingman-admin-agent.service", postinst)

    def test_l_markdown_and_text_files_match_the_default_types(self):
        from lib.sources import _types, matches

        types = _types("")
        self.assertIn("md", types)
        self.assertIn("txt", types)
        self.assertNotIn(".md", types)
        self.assertTrue(matches("notes.md", [], [], types))
        self.assertTrue(matches("notes.md", [], [], ["md"]))
        self.assertTrue(matches("notes.md", [], [], [".md"]))
        self.assertTrue(matches("plain.txt", [], [], types))
        self.assertFalse(matches("notes.bin", [], [], types))

    def test_m_backup_deletes_the_plaintext_dump_and_restore_does_not_apply_it(self):
        from lib.backup import assess_restore, take_encrypted_backup, write_dump
        import lib.supply as supply

        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "postgres.sql"

            class Done:
                returncode = 0

            def run(command, stdout, check=False, cwd=None):
                del command, check, cwd
                stdout.write("PostgreSQL database dump\nCREATE TABLE chats ();\n")
                return Done()

            write_dump(dump, ["pg_dump"], run=run)
            self.assertTrue(dump.is_file())
            seen = {}

            def fake_restic(paths, repository, password):
                seen["exists"] = Path(paths[0]).is_file()
                seen["password"] = password

            original = supply.restic_backup
            supply.restic_backup = fake_restic
            try:
                result = take_encrypted_backup(dump, [], Path(tmp) / "restic", "secret")
            finally:
                supply.restic_backup = original
            self.assertTrue(seen["exists"])
            self.assertFalse(dump.exists())
            self.assertFalse(result["plaintext_dump"])
        checked = assess_restore("PostgreSQL database dump\n")
        self.assertTrue(checked["ok"])
        self.assertFalse(checked["applied"])
        jobs = (ROOT / "scripts" / "jobs.py").read_text()
        self.assertIn("write_dump", jobs)
        self.assertIn("assess_restore", jobs)
        self.assertIn("The live database was not replaced.", jobs)

    def test_n_security_scan_skips_unused_images_and_limits_trivy(self):
        from scripts.security_scan import images_for_scan, scan_image, trivy_command

        lock = json.loads((ROOT / "supply" / "images.lock.json").read_text())
        ollama = images_for_scan(lock, {"WINGMAN_ENGINE": "ollama"})
        self.assertTrue(ollama)
        self.assertFalse(any(row.get("id") == "VLLM_IMAGE" for row in ollama))
        self.assertTrue(any(row.get("enabled") is False for row in lock.get("images") or []))
        self.assertFalse(any(row.get("enabled") is False for row in ollama))
        selected = images_for_scan(lock, {"WINGMAN_ENGINE": "vllm"})
        self.assertTrue(any(row.get("id") == "VLLM_IMAGE" for row in selected))
        command = trivy_command("trivy", "example.invalid/app@sha256:" + ("ab" * 32))
        self.assertIn("--skip-db-update", command)
        self.assertIn("--timeout", command)
        self.assertIn("@sha256:", command[-1])
        self.assertEqual(scan_image("example.invalid/not-pulled:unused"), "not pulled")
        self.assertIn("scan timed out", (ROOT / "scripts" / "security_scan.py").read_text())

    def test_o_page_polls_do_not_extend_the_idle_timeout(self):
        from lib.chatgate import counts_as_activity
        from lib.sessions import SessionBook

        self.assertFalse(counts_as_activity("GET", "/api/v1/chats"))
        self.assertTrue(counts_as_activity("POST", "/api/chat/completions"))
        with tempfile.TemporaryDirectory() as tmp:
            book = SessionBook(Path(tmp) / "chat-sessions.json")
            start = datetime(2026, 10, 22, 12, 0, tzinfo=timezone.utc)
            book.record("token", "ada@example.edu", device="Browser", ip="127.0.0.1", now=start)
            settings = {"session_hours": 8, "idle_minutes": 30}
            status, row = book.accept("token", start + timedelta(minutes=20), settings, touch=False)
            self.assertEqual(status, "ok")
            self.assertEqual(row["last_seen"], start.isoformat())
            status, _row = book.accept("token", start + timedelta(minutes=31), settings, touch=False)
            self.assertEqual(status, "idle")

    def test_p_postgres_urls_require_ssl_and_a_certificate_is_written(self):
        import shutil

        from lib.render_env import build_env, load_versions
        from lib.setup import ensure_postgres_tls, normalize

        env = build_env(
            normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "later"}),
            load_versions(ROOT / "VERSIONS"),
            {},
        )
        self.assertIn("sslmode=require", env["DATABASE_URL"])
        self.assertIn("sslmode=require", env["PGVECTOR_DB_URL"])
        if shutil.which("openssl") is None:
            self.skipTest("openssl is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "postgres"
            ensure_postgres_tls(folder)
            self.assertGreater(folder.joinpath("server.crt").stat().st_size, 0)
            self.assertGreater(folder.joinpath("server.key").stat().st_size, 0)

    def test_q_empty_citation_names_are_filled_from_the_catalog(self):
        from lib.retrieval import Catalog, annotate_citations

        catalog = Catalog([{"id": "file-1", "name": "handbook.pdf"}])
        payload = {"source": {"id": "file-1", "name": None}, "text": "see the handbook"}
        filled = annotate_citations(payload, catalog)
        self.assertEqual(filled["source"]["name"], "handbook.pdf")
        skipped = annotate_citations({"source": {"id": "file-1", "name": "/tmp/handbook.pdf"}}, catalog)
        self.assertEqual(skipped["source"]["name"], "/tmp/handbook.pdf")

    def test_r_package_install_does_not_open_a_desktop_browser(self):
        import lib.wizard as wizard

        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertNotIn("xdg-open", postinst)
        original_which = wizard.shutil.which
        original_popen = wizard.subprocess.Popen
        calls = []
        wizard.shutil.which = lambda name: "/usr/bin/xdg-open" if name == "xdg-open" else None
        wizard.subprocess.Popen = lambda *args, **kwargs: calls.append(args)
        previous = os.environ.pop("WINGMAN_OPEN_BROWSER", None)
        previous_display = os.environ.get("DISPLAY")
        os.environ["DISPLAY"] = ":0"
        try:
            wizard._open_desktop("http://127.0.0.1:8790/")
            self.assertEqual(calls, [])
            os.environ["WINGMAN_OPEN_BROWSER"] = "1"
            wizard._open_desktop("http://127.0.0.1:8790/")
            self.assertTrue(calls)
            self.assertEqual(calls[0][0][0], "xdg-open")
        finally:
            wizard.shutil.which = original_which
            wizard.subprocess.Popen = original_popen
            if previous is None:
                os.environ.pop("WINGMAN_OPEN_BROWSER", None)
            else:
                os.environ["WINGMAN_OPEN_BROWSER"] = previous
            if previous_display is None:
                os.environ.pop("DISPLAY", None)
            else:
                os.environ["DISPLAY"] = previous_display

    def test_s_log_lines_clear_the_progress_line(self):
        from lib.progress import InstallLog

        buffer = io.StringIO()
        log = InstallLog(tty=buffer, interval=60)
        try:
            log("Downloaded the database image.")
        finally:
            log.close()
        self.assertIn("\r\x1b[KDownloaded the database image.\n", buffer.getvalue())

    def test_t_ci_runs_unit_tests_and_the_installer_end_to_end(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        script = (ROOT / "tests" / "e2e_deb.sh").read_text()
        self.assertIn("--system-site-packages", workflow)
        self.assertIn("kernel.apparmor_restrict_unprivileged_userns=0", workflow)
        self.assertIn("sha256sum -c SHA256SUMS", workflow)
        self.assertIn("python-docx==1.2.0", workflow)
        self.assertIn("unittest discover -s tests -t . -p 'test_*.py'", workflow)
        self.assertIn("tests/e2e_deb.sh", workflow)
        self.assertIn("WINGMAN_E2E=1", script)
        self.assertNotIn("self.fail(", (ROOT / "tests" / "test_security_p0.py").read_text())


class ScannerHealthTests(unittest.TestCase):
    def test_a_running_scanner_with_a_stable_restart_count_passes(self):
        from tests.permissions import ingest_log_problems, parse_container_state, skillspector_problem

        running = parse_container_state("running||false|0|1|none")
        self.assertEqual(skillspector_problem(running, running), "")
        crashed = parse_container_state("restarting|cannot open|false|2|4|none")
        self.assertIn("exit 2", skillspector_problem(crashed, crashed))
        moved = parse_container_state("running||false|0|5|none")
        self.assertIn("restart count", skillspector_problem(running, moved))
        self.assertEqual(parse_container_state("not-a-state")["Status"], "")
        self.assertEqual(
            ingest_log_problems("ingest: skipping finance: http://chat-gate:8080 timed out"),
            ["Ingest logged that a call timed out."],
        )
        self.assertEqual(
            ingest_log_problems("Ingest does not keep the admin password. Refresh the token on the host."),
            ["Ingest logged that it does not keep the admin password."],
        )
        self.assertEqual(ingest_log_problems("webui-guard did not answer"), [])

    def test_a_silent_chat_gate_upstream_returns_504_with_its_name(self):
        import socket
        import threading

        from lib.chatgate import Gate

        held = []
        stop = threading.Event()
        ready = threading.Event()
        port_box: list[int] = []

        def hang() -> None:
            server = socket.socket()
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen(4)
            port_box.append(server.getsockname()[1])
            ready.set()
            while not stop.is_set():
                server.settimeout(0.2)
                try:
                    client, _addr = server.accept()
                except socket.timeout:
                    continue
                held.append(client)
            for client in held:
                client.close()
            server.close()

        thread = threading.Thread(target=hang, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(2))
        root = Path(tempfile.mkdtemp())
        previous = os.environ.get("WINGMAN_UPSTREAM_TIMEOUT")
        os.environ["WINGMAN_UPSTREAM_TIMEOUT"] = "0.4"
        try:
            gate = Gate(
                upstream=f"http://127.0.0.1:{port_box[0]}",
                policy_path=root / "access.yaml",
                catalog_path=root / "catalog.json",
                membership_path=root / "membership.json",
                secrets_dir=root / "secrets",
                sessions_path=root / "chat-sessions.json",
            )
            started = time.time()
            status, _headers, raw = gate._proxy("GET", "/api/v1/groups/", {}, b"")
            self.assertLess(time.time() - started, 2)
            self.assertEqual(status, 504)
            self.assertIn(b"127.0.0.1 did not answer", raw)
            self.assertNotIn(b"timed out", raw)
        finally:
            stop.set()
            if previous is None:
                os.environ.pop("WINGMAN_UPSTREAM_TIMEOUT", None)
            else:
                os.environ["WINGMAN_UPSTREAM_TIMEOUT"] = previous


if __name__ == "__main__":
    unittest.main()
