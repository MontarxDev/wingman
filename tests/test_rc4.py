"""rc4 regressions: upgrade rewrite, purge reinstall, listener, package modes."""

import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.compat import _rewrite_file, migrate
from lib.render_env import build_env, load_versions
from lib.setup import normalize
from lib.units import PURGE_UNIT_FILES, remove_purge_files
from lib.volumes import VolumeChoice, kept_volume_message, reconcile_database
from lib.wizard import stop_setup_listener

ROOT = Path(__file__).resolve().parents[1]


class UpgradeFrom024Tests(unittest.TestCase):
    def test_upgrade_from_0_2_4_rewrites_config_and_leaves_program_files(self):
        source = (ROOT / "lib" / "compat.py").read_text()
        self.assertEqual(source.count("LOCALDESK_"), 16)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            installed = base / "opt" / "wingman" / "lib" / "compat.py"
            installed.parent.mkdir(parents=True)
            installed.write_text(source)
            program = base / "opt" / "localdesk" / "lib" / "apply_access.py"
            program.parent.mkdir(parents=True)
            program.write_text('GROUPS = "LOCALDESK_MODEL_GROUPS"\n')
            script = base / "opt" / "localdesk" / "bin" / "localdesk"
            script.parent.mkdir(parents=True)
            script.write_text("#!/bin/sh\nLOCALDESK_ROOT=/opt/localdesk\n")
            share = base / "opt" / "localdesk" / "share"
            share.mkdir(parents=True)
            (share / "app.js").write_text("const key = 'LOCALDESK_TOKEN';\n")
            (share / "index.html").write_text("<p>LOCALDESK_ORG</p>\n")
            env = base / "etc" / "localdesk" / "env"
            env.parent.mkdir(parents=True)
            env.write_text(
                "LOCALDESK_MODEL_GROUPS=staff,finance\n"
                "POSTGRES_USER=localdesk\n"
                "name: localdesk\n"
            )
            unit = base / "etc" / "systemd" / "system" / "localdesk-setup.service"
            unit.parent.mkdir(parents=True)
            unit.write_text(
                "Environment=LOCALDESK_ROOT=/opt/localdesk\n"
                "ExecStart=/usr/bin/localdesk setup\n"
            )
            lone = base / "opt" / "wingman" / "lib" / "note.py"
            lone.write_text("LOCALDESK_X = 1\n")
            _rewrite_file(lone)

            migrate(base)

            migrated = (base / "opt" / "wingman" / "lib" / "compat.py").read_text()
            self.assertEqual(migrated.count("LOCALDESK_"), 16)
            self.assertIn('startswith("LOCALDESK_")', migrated)
            self.assertEqual(lone.read_text(), "LOCALDESK_X = 1\n")
            self.assertIn(
                "LOCALDESK_MODEL_GROUPS",
                (base / "opt" / "wingman" / "lib" / "apply_access.py").read_text(),
            )
            self.assertIn("LOCALDESK_ROOT", (base / "opt" / "wingman" / "bin" / "localdesk").read_text())
            self.assertIn("LOCALDESK_TOKEN", (base / "opt" / "wingman" / "share" / "app.js").read_text())
            self.assertIn("LOCALDESK_ORG", (base / "opt" / "wingman" / "share" / "index.html").read_text())
            live = (base / "etc" / "wingman" / "env").read_text()
            self.assertIn("WINGMAN_MODEL_GROUPS=staff,finance\n", live)
            self.assertNotIn("LOCALDESK_", live)
            self.assertIn("POSTGRES_USER=localdesk\n", live)
            self.assertIn("name: localdesk\n", live)
            service = (base / "etc" / "systemd" / "system" / "wingman-setup.service").read_text()
            self.assertIn("Environment=WINGMAN_ROOT=/opt/wingman\n", service)
            self.assertIn("ExecStart=/usr/bin/wingman setup\n", service)


class PurgeReinstallTests(unittest.TestCase):
    def test_purge_then_reinstall_reuses_credentials_or_requires_reset(self):
        self.assertEqual(len(PURGE_UNIT_FILES), 25)
        postrm = (ROOT / "packaging" / "postrm").read_text()
        cli = (ROOT / "lib" / "cli.py").read_text()
        setup_source = (ROOT / "lib" / "setup.py").read_text()
        for name in PURGE_UNIT_FILES:
            self.assertIn(name, postrm)
        for path in ("/opt/localdesk", "/opt/wingman", "/srv/wingman"):
            self.assertIn(path, postrm)
        self.assertIn("remove_purge_files", cli)
        self.assertIn("kept_volume_message", cli)
        self.assertIn("--reset-volumes", cli)
        self.assertIn("reconcile_database", setup_source)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            unit_dir = base / "etc" / "systemd" / "system"
            unit_dir.mkdir(parents=True)
            for name in PURGE_UNIT_FILES:
                (unit_dir / name).write_text("[Unit]\n")
            (base / "opt" / "localdesk").mkdir(parents=True)
            admin = base / "opt" / "wingman" / "lib" / "admin"
            admin.mkdir(parents=True)
            (admin / "agent.py").write_text("keep")
            (base / "srv" / "wingman" / "shared").mkdir(parents=True)
            removed = remove_purge_files(base, run=lambda *args, **kwargs: None)
            self.assertEqual(list(unit_dir.iterdir()), [])
            self.assertFalse((base / "opt" / "localdesk").exists())
            self.assertFalse((base / "opt" / "wingman" / "lib" / "admin").exists())
            self.assertFalse((base / "opt" / "wingman").exists())
            self.assertFalse((base / "srv" / "wingman").exists())
            self.assertGreaterEqual(len(removed), 16)

        volumes = ["localdesk_pgdata", "wingman_ollama", "other_data"]
        message = kept_volume_message(volumes)
        self.assertIn("localdesk_pgdata", message)
        self.assertIn("wingman_ollama", message)
        self.assertIn("localdesk_*", message)
        self.assertIn("wingman_*", message)
        self.assertNotIn("other_data", message)

        def refuse(names):
            raise AssertionError(names)

        with self.assertRaises(VolumeChoice) as caught:
            reconcile_database({}, volumes, False, remove=refuse)
        text = str(caught.exception)
        self.assertIn("localdesk_pgdata", text)
        self.assertIn("wingman_ollama", text)
        self.assertIn("reset", text.lower())
        self.assertNotIn("POSTGRES_PASSWORD", text)

        saved = reconcile_database(
            {"POSTGRES_PASSWORD": "kept-secret"},
            volumes,
            False,
            remove=refuse,
        )
        self.assertEqual(saved["POSTGRES_PASSWORD"], "kept-secret")
        unchanged = reconcile_database(
            {"POSTGRES_PASSWORD": "kept-secret"},
            volumes,
            "false",
            remove=refuse,
        )
        self.assertEqual(unchanged["POSTGRES_PASSWORD"], "kept-secret")

        deleted = []
        cleared = reconcile_database(
            {"POSTGRES_PASSWORD": "kept-secret"},
            volumes,
            True,
            remove=deleted.append,
            confirm_volumes=["localdesk_pgdata", "wingman_ollama"],
        )
        self.assertEqual(deleted, [["localdesk_pgdata", "wingman_ollama"]])
        self.assertNotIn("POSTGRES_PASSWORD", cleared)
        answers = normalize(
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "local",
                "groups": ["staff"],
            }
        )
        versions = load_versions(ROOT / "VERSIONS")
        fresh = build_env(answers, versions, cleared)
        self.assertTrue(fresh["POSTGRES_PASSWORD"])
        self.assertNotEqual(fresh["POSTGRES_PASSWORD"], "kept-secret")
        reused = build_env(answers, versions, saved)
        self.assertEqual(reused["POSTGRES_PASSWORD"], "kept-secret")


class ListenerTests(unittest.TestCase):
    def test_setup_closes_the_port_without_disable_now(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        probe = socket.create_connection(("127.0.0.1", port), timeout=2)
        probe.close()
        calls = []

        def run(argv, **kwargs):
            del kwargs
            if "--now" in argv:
                raise AssertionError("disable --now deadlocks the setup service")
            calls.append(list(argv))

        left = []
        stop_setup_listener(server=server, run=run, leave=lambda code: left.append(code))
        self.assertEqual(left, [0])
        self.assertEqual(calls[0][:2], ["systemctl", "disable"])
        self.assertNotIn("--now", calls[0])
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1)


class RunnerAndProxyTests(unittest.TestCase):
    def test_code_runner_skips_nft_and_htpasswd_is_readable(self):
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        block = compose.split("\n  code-runner:\n", 1)[1].split("\n  terminal-bridge:\n", 1)[0]
        self.assertIn('OPEN_TERMINAL_ALLOWED_DOMAINS: ""', block)
        self.assertIn("runtime: runsc", block)
        self.assertNotIn("sandbox/iptables-legacy:/usr/sbin/iptables:ro", block)
        self.assertNotIn("- NET_ADMIN", block)
        self.assertNotIn("- NET_RAW", block)
        self.assertNotIn("docker.sock", block)
        wrapper = ROOT / "sandbox" / "iptables-legacy"
        text = wrapper.read_text()
        self.assertIn("iptables-nft", text)
        self.assertIn("iptables-legacy", text)
        self.assertIn('exec "$bin"', text)
        self.assertIn("would exec itself", text)
        self.assertTrue(os.access(wrapper, os.X_OK))
        proxy = compose.split("  oauth2-kuma:", 1)[1].split("  ms365:", 1)[0]
        self.assertIn("oauth2.htpasswd:/etc/oauth2/htpasswd:ro", proxy)
        self.assertIn("chmod 750 /etc/wingman", (ROOT / "scripts" / "host_setup.sh").read_text())

        from lib import setup

        previous = setup.STATE
        original = setup.subprocess.run

        def fake_run(argv, input=None, capture_output=None, check=None):
            del argv, input, capture_output, check

            class Done:
                returncode = 0
                stdout = b"$apr1$example$hash\n"

            return Done()

        with tempfile.TemporaryDirectory() as tmp:
            setup.STATE = Path(tmp)
            setup.subprocess.run = fake_run
            try:
                setup._write_htpasswd(
                    {
                        "WEBUI_ADMIN_EMAIL": "admin@example.edu",
                        "WEBUI_ADMIN_PASSWORD": "not-printed",
                    }
                )
                path = Path(tmp) / "oauth2.htpasswd"
                self.assertEqual(path.stat().st_mode & 0o777, 0o644)
                body = path.read_text()
                self.assertIn("admin@example.edu:", body)
                self.assertTrue(body.split(":", 1)[1].startswith("$2"))
                self.assertNotIn("$apr1$", body)
                self.assertNotIn("not-printed", body)
            finally:
                setup.subprocess.run = original
                setup.STATE = previous


class PackageModeTests(unittest.TestCase):
    def test_umask_does_not_change_the_package_hash(self):
        if shutil.which("dpkg-deb") is None:
            self.skipTest("dpkg-deb is not installed")
        env = os.environ.copy()
        env["SOURCE_DATE_EPOCH"] = "1700000000"
        env.pop("WINGMAN_GPG_FINGERPRINT", None)
        env.pop("LOCALDESK_GPG_FINGERPRINT", None)
        version = (ROOT / "VERSION").read_text().strip()
        deb = ROOT / "dist" / f"wingman_{version}_amd64.deb"
        hashes = []
        for umask in ("022", "0002"):
            proc = subprocess.run(
                ["bash", "-c", f"umask {umask}; bash packaging/build-deb.sh"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            hashes.append(hashlib.sha256(deb.read_bytes()).hexdigest())
        self.assertEqual(hashes[0], hashes[1])


if __name__ == "__main__":
    unittest.main()
