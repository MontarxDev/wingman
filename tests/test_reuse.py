"""Glue around adopted projects: private MCP URLs, local Whisper settings, DLP labels, roles."""

import json
import os
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.admin.agent import ADMIN_GROUP, AUDITOR_GROUP, HELPDESK_GROUP, AgentError, AdminAgent, sign_assertion
from lib.render_env import build_env, load_versions
from lib.reuse import accept_mcp_url, analysis_imports, dlp_labels, fence_untrusted, meeting_notes_env
from lib.security.controls import alerts_for, cert_days_left, client_allowed, queue_alerts, totp_code
from lib.security.lockout import locked, note_failure, note_success
from lib.security.ratelimit import RateWindow
from lib.setup import normalize

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 10, 22, 15, 0, tzinfo=timezone.utc)


class ReuseGlueTests(unittest.TestCase):
    def test_mcp_urls_stay_on_the_private_network(self) -> None:
        self.assertEqual(accept_mcp_url("http://ms365:3000/mcp"), "http://ms365:3000/mcp")
        self.assertTrue(accept_mcp_url("http://127.0.0.1:3000/mcp"))
        self.assertTrue(accept_mcp_url("http://10.1.2.3/mcp"))
        self.assertTrue(accept_mcp_url("http://host.docker.internal:3000/mcp"))
        for refused in (
            "https://outlook.office.com/mcp",
            "stdio://local",
            "http://user:secret@127.0.0.1/mcp",
            "http://example.com/mcp",
        ):
            with self.assertRaises(ValueError):
                accept_mcp_url(refused)

    def test_meeting_notes_use_the_bundled_whisper_and_not_a_cloud_engine(self) -> None:
        env = meeting_notes_env()
        self.assertEqual(env["WHISPER_MODEL"], "")
        self.assertEqual(env["WHISPER_MODEL_DIR"], "/var/lib/wingman/hf")
        self.assertEqual(env["WHISPER_MODEL_AUTO_UPDATE"], "false")
        self.assertEqual(env["AUDIO_STT_ENGINE"], "")
        self.assertEqual(env["AUDIO_TTS_ENGINE"], "")
        answers = normalize({"org_name": "Library", "admin_email": "admin@example.edu", "auth": "later", "groups": ["staff"]})
        rendered = build_env(answers, load_versions(ROOT / "VERSIONS"), {})
        self.assertEqual(rendered["AUDIO_STT_ENGINE"], "")
        self.assertEqual(rendered["WHISPER_MODEL_AUTO_UPDATE"], "false")
        self.assertEqual(rendered["HF_HUB_OFFLINE"], "1")
        self.assertEqual(rendered["ENABLE_COMMUNITY_SHARING"], "false")
        self.assertEqual(rendered["USER_PERMISSIONS_WORKSPACE_SKILLS_ACCESS"], "false")
        self.assertEqual(rendered["ENABLE_PERSISTENT_CONFIG"], "false")

    def test_dlp_labels_reuse_the_audit_patterns(self) -> None:
        self.assertEqual(dlp_labels("student 123-45-6789"), ["ssn"])
        self.assertIn("card", dlp_labels("pay 4111 1111 1111 1111"))
        self.assertEqual(dlp_labels("ticket 1234567890123"), [])
        fenced = fence_untrusted("STAFF-CANARY-9421-office-code")
        self.assertIn("STAFF-CANARY-9421-office-code", fenced)
        self.assertTrue(fenced.startswith("[untrusted document]"))
        self.assertEqual(fence_untrusted(fenced), fenced)

    def test_analysis_imports_allow_only_the_pinned_set(self) -> None:
        self.assertEqual(analysis_imports("import pandas, matplotlib\nfrom docx import Document\n"), [])
        self.assertEqual(analysis_imports("import os\nfrom subprocess import run\n"), ["os", "subprocess"])

    def test_lockout_counts_five_then_clears_on_success(self) -> None:
        folder = Path(tempfile.mkdtemp())
        path = folder / "lockouts.json"
        for _ in range(4):
            note_failure(path, "Ada@Example.edu", NOW)
            self.assertFalse(locked(path, "ada@example.edu", NOW))
        note_failure(path, "ada@example.edu", NOW)
        self.assertTrue(locked(path, "ada@example.edu", NOW))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        note_success(path, "ada@example.edu")
        self.assertFalse(locked(path, "ada@example.edu", NOW))

    def test_rate_window_and_admin_allowlist(self) -> None:
        window = RateWindow(limit=2, window_seconds=60)
        self.assertTrue(window.allow("10.1.2.3", NOW))
        self.assertTrue(window.allow("10.1.2.3", NOW))
        self.assertFalse(window.allow("10.1.2.3", NOW))
        self.assertTrue(window.allow("10.9.9.9", NOW))
        rules = "10.0.0.0/8\n"
        trusted = "172.16.0.0/12"
        self.assertFalse(client_allowed("203.0.113.8", "10.1.2.3", _rules(rules), trusted))
        self.assertTrue(client_allowed("172.18.0.2", "10.1.2.3, 172.18.0.2", _rules(rules), trusted))
        self.assertFalse(client_allowed("172.18.0.2", "8.8.8.8", _rules(rules), trusted))
        self.assertFalse(client_allowed("172.18.0.2", "10.1.2.3", _rules(rules)))
        self.assertFalse(client_allowed("8.8.8.8", "", _rules("")))
        self.assertFalse(client_allowed("8.8.8.8", "", ""))
        self.assertFalse(client_allowed("8.8.8.8", "", str(Path(tempfile.mkdtemp()) / "missing")))
        from lib.sessions import client_ip

        allow = Path(tempfile.mkdtemp()) / "admin-allowlist.txt"
        allow.write_text("127.0.0.1\n::1\n10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n")
        with patch.dict(os.environ, {"WINGMAN_TRUSTED_PROXY": "172.18.0.5"}):
            self.assertEqual(client_ip({"X-Forwarded-For": "8.8.8.8"}, "172.18.0.5"), "8.8.8.8")
            self.assertFalse(client_allowed(client_ip({"X-Forwarded-For": "8.8.8.8"}, "172.18.0.5"), "", str(allow), ""))
            first = client_ip({"X-Forwarded-For": "8.8.8.8"}, "172.18.0.5")
            second = client_ip({"X-Forwarded-For": "10.1.2.3"}, "172.18.0.5")
        limited = RateWindow(limit=1, window_seconds=60)
        self.assertTrue(limited.allow(first, NOW))
        self.assertFalse(limited.allow(first, NOW))
        self.assertTrue(limited.allow(second, NOW))

    def test_cert_expiry_is_an_alert_label_and_the_outbox_does_not_send_mail(self) -> None:
        self.assertLess(cert_days_left("notAfter=Oct  1 00:00:00 2026 GMT", NOW), 30)
        self.assertIn("cert-expiry", alerts_for({"cert_days": 10}))
        self.assertNotIn("cert-expiry", alerts_for({"cert_days": 40}))
        folder = Path(tempfile.mkdtemp())
        outbox = folder / "alert-outbox.jsonl"
        self.assertEqual(queue_alerts(outbox, ["av-detection", "cert-expiry"]), 2)
        text = outbox.read_text()
        self.assertIn("av-detection", text)
        self.assertNotIn("smtp", text.lower())

    def test_sandbox_pins_the_analysis_packages(self) -> None:
        text = (ROOT / "sandbox" / "Dockerfile").read_text()
        for pin in ("pandas==3.0.6", "matplotlib==3.11.2", "openpyxl==3.1.5", "python-docx==1.2.0", "python-pptx==1.0.2", "defusedxml==0.7.1"):
            self.assertIn(pin, text)
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        block = compose.split("\n  admin:\n", 1)[1].split("\n  db:\n", 1)[0]
        self.assertIn("WINGMAN_ADMIN_ALLOWLIST", block)

    def test_auditor_is_read_only_and_helpdesk_can_sign_someone_out(self) -> None:
        root = Path(tempfile.mkdtemp())
        state = root / "state"
        agent = AdminAgent(state, root / "data", root / "install", execute=False)
        (root / "install" / "policy").mkdir(parents=True)
        (root / "install" / "policy" / "retention.md").write_text("keep\n")
        secret = "JBSWY3DPEHPK3PXP"
        (state / "secrets" / "breakglass.totp").write_text(secret + "\n")
        (state / "admin-credentials").write_text("email=admin@example.edu\npassword=correct-horse\n")
        key = b"k" * 32
        (state / "secrets" / "admin-oidc.key").write_bytes(key)
        auditor = sign_assertion(
            {"upn": "audit@example.edu", "groups": [AUDITOR_GROUP], "amr": ["pwd", "mfa"], "exp": time.time() + 60},
            key,
        )
        session = agent.dispatch("auth.login", {"assertion": auditor}, None)["session"]
        with self.assertRaises(AgentError) as refused:
            agent.dispatch("chat.revoke", {"email": "ada@example.edu", "reason": "Lost laptop"}, session)
        self.assertIn("not available", str(refused.exception).lower())
        exported = agent.dispatch("privacy.export", {"email": "ada@example.edu"}, session)
        self.assertIn("Postgres", exported["note"])
        (state / "secrets" / "totp").mkdir(parents=True, exist_ok=True)
        (state / "secrets" / "totp" / "help@example.edu.totp").write_text(secret + "\n")
        helpdesk = sign_assertion(
            {"upn": "help@example.edu", "groups": [HELPDESK_GROUP], "amr": ["mfa"], "exp": time.time() + 60},
            key,
        )
        desk = agent.dispatch("auth.login", {"assertion": helpdesk}, None)["session"]
        code = totp_code(secret, int(time.time()))
        agent.dispatch("chat.revoke", {"email": "ada@example.edu", "reason": "Lost laptop", "totp": code}, desk)
        with self.assertRaises(AgentError):
            agent.dispatch("engine.set", {"engine": "ollama", "confirm": "ollama", "totp": code}, desk)
        admin = agent.dispatch(
            "auth.login",
            {"upn": "admin@example.edu", "password": "correct-horse", "totp": totp_code(secret, int(time.time()))},
            None,
        )["session"]
        self.assertIn(ADMIN_GROUP, agent._sessions()[admin]["groups"])
        (state / "holds.json").write_text(json.dumps({"holds": {"ada@example.edu": {"reason": "litigation"}}}) + "\n")
        with self.assertRaises(AgentError) as held:
            agent.dispatch(
                "privacy.erase",
                {
                    "email": "ada@example.edu",
                    "confirm": "ada@example.edu",
                    "reason": "Left the department",
                    "totp": totp_code(secret, int(time.time())),
                },
                admin,
            )
        self.assertIn("legal hold", str(held.exception).lower())
        (state / "holds.json").write_text('{"holds": {}}\n')
        (state / "chat-index.json").write_text(json.dumps([{"id": "chat-1", "user": "ada@example.edu"}, {"id": "chat-2", "user": "bea@example.edu"}]) + "\n")
        erased = agent.dispatch(
            "privacy.erase",
            {
                "email": "ada@example.edu",
                "confirm": "ada@example.edu",
                "reason": "Left the department",
                "totp": totp_code(secret, int(time.time()) - 30),
            },
            admin,
        )
        self.assertIn("Postgres", erased["note"])
        self.assertEqual(erased["removed"], ["chat-1"])
        self.assertIn("chat-2", (state / "chat-index.json").read_text())
        os.chmod(state / "holds.json", 0o600)


def _rules(text: str) -> str:
    folder = Path(tempfile.mkdtemp())
    path = folder / "allow.txt"
    path.write_text(text)
    return str(path)


if __name__ == "__main__":
    unittest.main()
