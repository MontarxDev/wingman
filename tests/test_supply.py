"""Lockfile, virus-scan verdicts, LDAPS, and the update gate."""

import json
import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ingest.ingest import clam_scan, interpret_clam
from lib.models import Gpu, Hardware, plan_install, vllm_revision
from lib.render_env import load_versions, render_caddy
from lib.setup import normalize, profiles_for
from lib.supply import (
    assert_minimums,
    assert_registry_digest,
    assert_versions_match_lock,
    confirm_update,
    load_lock,
    update_briefing,
    verify_live_digests,
)
from scripts.security_scan import trivy_command
from scripts.install_supply import parse_lock

ROOT = Path(__file__).resolve().parents[1]


class SupplyTests(unittest.TestCase):
    def test_lockfile_matches_versions_and_minimums(self):
        versions = load_versions(ROOT / "VERSIONS")
        lock = load_lock()
        assert_versions_match_lock(versions, lock)
        assert_minimums(lock)
        for row in lock["images"]:
            tag = row["reference"].split("@", 1)[0].split(":")[-1]
            self.assertNotIn("latest", tag)
        briefing = update_briefing(lock)
        self.assertIn("Type yes", briefing)
        self.assertIn("backup", briefing.lower())
        self.assertIn("Watchtower", briefing)
        self.assertTrue(confirm_update("yes"))
        self.assertFalse(confirm_update("no"))
        rows = parse_lock((ROOT / "supply" / "binaries.lock").read_text())
        self.assertEqual({row["name"] for row in rows}, {"trivy", "cosign", "syft", "restic", "gvisor"})
        reference = lock["images"][0]["reference"]
        digest = reference.split("@", 1)[1]
        assert_registry_digest(reference, json.dumps({"digest": digest}))
        with self.assertRaises(ValueError):
            assert_registry_digest(reference, "sha256:" + "ab" * 32)
        calls = []

        def inspect(_tag: str) -> str:
            return digest

        def cosign(command):
            calls.append(command)

        verify_live_digests(lock={"images": [lock["images"][0]]}, inspect=inspect)
        signed = dict(lock["images"][0])
        signed["signature"] = "cosign"
        verify_live_digests(lock={"images": [signed]}, inspect=inspect, cosign_run=cosign)
        self.assertEqual(calls[0][0], "cosign")
        self.assertIn(reference, calls[0])
        calls.clear()
        with self.assertRaises(ValueError):
            verify_live_digests(lock={"images": [signed]}, inspect=lambda _tag: "sha256:" + "cd" * 32, cosign_run=cosign)
        self.assertEqual(calls, [])
        scanned = trivy_command("trivy", reference)
        self.assertIn("@sha256:", scanned[-1])

    def test_vllm_revision_is_pinned_and_publishers_are_limited(self):
        hardware = Hardware(64, 16, 200, (Gpu("NVIDIA", 24, 8.9),))
        plan = plan_install(hardware, {"concurrent_users": 4, "engine": "vllm", "model": "qwen2.5:7b"})
        self.assertEqual(plan["engine"], "vllm")
        self.assertEqual(len(plan["vllm_revision"]), 40)
        self.assertEqual(vllm_revision("Qwen/Qwen2.5-7B-Instruct-AWQ"), plan["vllm_revision"])
        with self.assertRaises(ValueError):
            vllm_revision("evil/model")

    def test_ldap_is_ldaps_only(self):
        answers = normalize(
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "ldap",
                "groups": ["staff"],
                "ldap_use_tls": False,
                "ldap_port": "389",
            }
        )
        self.assertTrue(answers["ldap_use_tls"])
        self.assertEqual(answers["ldap_port"], "636")

    def test_caddy_closes_the_admin_api(self):
        text = render_caddy({"WINGMAN_DOMAIN": "assistant.example.edu", "WEBUI_ADMIN_EMAIL": "a@b.co"})
        self.assertIn("admin off", text)
        self.assertIn("Strict-Transport-Security", text)
        plain = render_caddy({})
        self.assertIn("admin off", plain)
        self.assertNotIn("Strict-Transport-Security", plain)

    def test_default_profiles_add_the_scanners(self):
        profiles = profiles_for({"CONTENT_EXTRACTION_ENGINE": "docling", "WINGMAN_E2E": "0", "WINGMAN_ENGINE": "ollama"})
        self.assertNotIn("clamav", profiles)
        self.assertIn("docling", profiles)
        self.assertIn("kuma", profiles)
        skipped = profiles_for({"CONTENT_EXTRACTION_ENGINE": "docling", "WINGMAN_E2E": "1", "WINGMAN_ENGINE": "ollama"})
        self.assertNotIn("clamav", skipped)
        self.assertNotIn("kuma", skipped)
        self.assertNotIn("code", skipped)

    def test_clam_reply_and_a_local_scanner(self):
        import os

        self.assertEqual(interpret_clam("stream: OK"), "ok")
        self.assertEqual(interpret_clam("stream: Eicar-Test-Signature FOUND"), "infected")
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def serve():
            conn, _ = server.accept()
            with conn:
                data = b""
                while not data.endswith(b"\x00\x00\x00\x00") and len(data) < 100000:
                    block = conn.recv(4096)
                    if not block:
                        break
                    data += block
                conn.sendall(b"stream: OK\0")

        thread = threading.Thread(target=serve)
        thread.start()
        path = Path("/tmp/wingman-clean.txt")
        path.write_text("hello")
        os.environ["CLAMD_HOST"] = "127.0.0.1"
        os.environ["CLAMD_PORT"] = str(port)
        os.environ["CLAMD_REQUIRED"] = "1"
        os.environ["WINGMAN_CLAMSCAN"] = "socket"
        os.environ.pop("WINGMAN_MAX_UPLOAD_BYTES", None)
        try:
            self.assertEqual(clam_scan(path), "ok")
        finally:
            os.environ.pop("CLAMD_HOST", None)
            os.environ.pop("CLAMD_PORT", None)
            os.environ.pop("CLAMD_REQUIRED", None)
            os.environ.pop("WINGMAN_CLAMSCAN", None)
            thread.join(timeout=2)
            server.close()
            path.unlink(missing_ok=True)

    def test_clam_scan_uses_the_environment(self):
        import os

        os.environ["CLAMD_HOST"] = "127.0.0.1"
        os.environ["CLAMD_PORT"] = "9"
        os.environ["CLAMD_REQUIRED"] = "1"
        path = Path("/tmp/wingman-too-big.bin")
        path.write_bytes(b"x" * 32)
        os.environ["WINGMAN_MAX_UPLOAD_BYTES"] = "8"
        try:
            with self.assertRaises(RuntimeError):
                clam_scan(path)
        finally:
            os.environ.pop("WINGMAN_MAX_UPLOAD_BYTES", None)
            os.environ.pop("CLAMD_HOST", None)
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
