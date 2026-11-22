"""Institution branding, the Open WebUI license gate, and scanned logos."""

import base64
import io
import json
import os
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.admin.agent import ADMIN_GROUP, AUDITOR_GROUP, HELPDESK_GROUP, AgentError, AdminAgent
from lib.branding import (
    ATTESTATION,
    BrandingError,
    accept_answers,
    alert_text,
    chat_rebrand_allowed,
    check_png,
    contrast_ratio,
    defaults,
    document_notes,
    prepare_asset,
    sanitize_svg,
    tiny_png,
    webui_env,
)
from lib.chatgate import Gate
from lib.copilot import create_office, save_policy
from lib.render_env import build_env, load_versions, parse_env
from lib.retrieval import Catalog
from lib.security.controls import totp_code
from lib.setup import normalize

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 10, 22, 15, 0, tzinfo=timezone.utc)
SECRET = "JBSWY3DPEHPK3PXP"
SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#1e3a8a"/></svg>'
EVIL_SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="1" height="1" fill="#1e3a8a"/></svg>'
URL_SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><image href="https://evil.example/a.png"/></svg>'


def _versions():
    return load_versions(ROOT / "VERSIONS")


def _env():
    previous = {
        key: os.environ.get(key)
        for key in ("CLAMD_HOST", "CLAMD_REQUIRED", "WINGMAN_QUARANTINE", "WINGMAN_AUDIT_DIR", "WINGMAN_CLAMSCAN", "WINGMAN_USE_CLAMSCAN", "PATH", "CLAMD_SOCKET")
    }
    return previous


class BrandingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        self.fake = self.root / "bin"
        self.fake.mkdir()
        scanner = self.fake / "clamscan"
        scanner.write_text("#!/bin/sh\necho \"$1: OK\"\nexit 0\n")
        scanner.chmod(0o755)
        self.previous = _env()
        os.environ.pop("CLAMD_HOST", None)
        os.environ["CLAMD_SOCKET"] = str(self.root / "missing.sock")
        os.environ["CLAMD_REQUIRED"] = "0"
        os.environ["WINGMAN_QUARANTINE"] = str(self.root / "quarantine")
        os.environ["WINGMAN_AUDIT_DIR"] = str(self.root / "audit")
        os.environ["WINGMAN_CLAMSCAN"] = "clamscan"
        os.environ["WINGMAN_USE_CLAMSCAN"] = "1"
        os.environ["PATH"] = str(self.fake)

    def tearDown(self):
        for key, value in self.previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        for child in self.root.rglob("*"):
            if child.is_file():
                child.chmod(0o600)
        import shutil

        shutil.rmtree(self.root)

    def test_defaults_keep_open_webui_and_pass_contrast(self):
        record, files = accept_answers(None, "Library")
        self.assertEqual(files, {})
        self.assertEqual(record["organization_name"], "Library")
        self.assertEqual(record["assistant_name"], "Wingman")
        self.assertGreaterEqual(contrast_ratio(record["accent"], "#ffffff"), 4.5)
        self.assertGreaterEqual(contrast_ratio(record["primary"], "#ffffff"), 4.5)
        self.assertFalse(chat_rebrand_allowed(record))
        env = webui_env(record)
        self.assertEqual(env["WEBUI_NAME"], "Open WebUI")
        self.assertIsNone(env["EXTERNAL_PWA_MANIFEST_URL"])
        banner = json.loads(env["WEBUI_BANNERS"])[0]
        self.assertEqual(set(banner), {"id", "type", "content", "dismissible", "timestamp"})
        self.assertIn("Managed by Library", banner["content"])
        self.assertNotIn("logo", banner["content"].lower())
        self.assertNotIn("http", banner["content"].lower())
        answers = normalize({"org_name": "Library", "admin_email": "admin@example.edu", "auth": "later", "groups": ["staff"]})
        rendered = build_env(answers, _versions(), {})
        self.assertEqual(rendered["WEBUI_NAME"], "Open WebUI")
        self.assertEqual(rendered["WINGMAN_ORG_NAME"], "Library")
        self.assertNotIn("EXTERNAL_PWA_MANIFEST_URL", rendered)
        self.assertNotIn("WEBUI_FAVICON_URL", rendered)

    def test_exception_sets_the_name_and_still_documents_the_suffix(self):
        record, _files = accept_answers(
            {
                "organization_name": "Example University",
                "assistant_name": "Campus Guide",
                "license_exception": "under_50",
                "exception_reference": ATTESTATION,
                "footer": "Internal use only.",
                "support_contact": "help@example.edu",
            },
            "Library",
        )
        env = webui_env(record)
        self.assertEqual(env["WEBUI_NAME"], "Campus Guide")
        self.assertEqual(env["EXTERNAL_PWA_MANIFEST_URL"], "/wingman/manifest.webmanifest")
        banner = json.loads(env["WEBUI_BANNERS"])[0]
        self.assertNotIn("logo", banner["content"].lower())
        self.assertIn("Internal use only.", document_notes(record)[1] if False else "\n".join(document_notes(record)))
        self.assertIn("help@example.edu", alert_text(record, "disk-full"))
        self.assertTrue(alert_text(record, "disk-full").startswith("Example University:"))
        with self.assertRaises(BrandingError):
            accept_answers({"license_exception": "under_50", "exception_reference": "yes"}, "Library")
        with self.assertRaises(BrandingError):
            accept_answers({"accent": "#ffffff", "primary": "#1e3a8a"}, "Library")
        with self.assertRaises(BrandingError):
            accept_answers({"license_exception": "written_permission", "exception_reference": "short"}, "Library")

    def test_svg_is_cleaned_png_is_limited_and_clamav_can_refuse(self):
        cleaned, suffix = prepare_asset(EVIL_SVG)[1], prepare_asset(EVIL_SVG)[0]
        self.assertEqual(suffix, ".svg")
        self.assertNotIn(b"<script", cleaned.lower())
        self.assertNotIn(b"alert", cleaned.lower())
        with self.assertRaises(BrandingError):
            prepare_asset(URL_SVG)
        png = tiny_png()
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        check_png(png)
        with self.assertRaises(BrandingError):
            check_png(b"GIF89a" + b"x" * 32)
        with self.assertRaises(BrandingError):
            prepare_asset(b"\x89PNG\r\n\x1a\n" + b"IHDR" + b"x" * 200_000)
        record, files = accept_answers({"logo_light_b64": base64.b64encode(SVG).decode(), "favicon_b64": base64.b64encode(png).decode()}, "Library")
        self.assertEqual(record["logo_light"], "logo_light.svg")
        self.assertIn("favicon", files)
        self.fake.joinpath("clamscan").write_text("#!/bin/sh\necho \"$1: EICAR FOUND\"\nexit 1\n")
        with self.assertRaises(BrandingError):
            accept_answers({"logo_light_b64": base64.b64encode(png).decode()}, "Library")
        os.environ["PATH"] = str(self.root / "empty-bin")
        os.environ["WINGMAN_CLAMSCAN"] = "socket"
        os.environ["CLAMD_REQUIRED"] = "1"
        os.environ.pop("CLAMD_HOST", None)
        with self.assertRaises(BrandingError):
            accept_answers({"favicon_b64": base64.b64encode(png).decode()}, "Library")

    def test_roles_alerts_documents_and_pages(self):
        state = self.root / "state"
        agent = AdminAgent(state, self.root / "data", self.root / "install", execute=False)
        (state / "secrets").mkdir(parents=True, exist_ok=True)
        (state / "secrets" / "breakglass.totp").write_text(SECRET + "\n")
        (state / "admin-credentials").write_text("email=admin@example.edu\npassword=correct-horse\n")
        (state / "env").write_text("WEBUI_NAME=Open WebUI\n")

        def login(upn, groups):
            key = b"k" * 32
            (state / "secrets" / "admin-oidc.key").write_bytes(key)
            from lib.admin.agent import sign_assertion

            token = sign_assertion(
                {"upn": upn, "groups": groups, "amr": ["pwd", "mfa"], "exp": time.time() + 60},
                key,
            )
            return agent.dispatch("auth.login", {"assertion": token}, None)["session"]

        auditor = login("audit@example.edu", [AUDITOR_GROUP])
        viewed = agent.dispatch("branding.get", {}, auditor)["branding"]
        self.assertEqual(viewed["chat"]["webui_name"], "Open WebUI")
        self.assertNotIn("exception_reference", viewed)
        with self.assertRaises(AgentError):
            agent.dispatch(
                "branding.save",
                {"organization_name": "Nope", "confirm": "SAVE", "totp": totp_code(SECRET, int(time.time()))},
                auditor,
            )
        helpdesk = login("desk@example.edu", [HELPDESK_GROUP])
        with self.assertRaises(AgentError):
            agent.dispatch("branding.save", {"confirm": "SAVE", "totp": totp_code(SECRET, int(time.time()))}, helpdesk)
        admin = login("admin@example.edu", [ADMIN_GROUP])
        code = totp_code(SECRET, int(time.time()))
        with self.assertRaises(AgentError):
            agent.dispatch("branding.save", {"organization_name": "Example", "confirm": "NO", "totp": code, "logo_light_b64": "AAAA"}, admin)
        saved = agent.dispatch(
            "branding.save",
            {
                "organization_name": "Example University",
                "assistant_name": "Campus Guide",
                "accent": "#1d4ed8",
                "primary": "#1e3a8a",
                "sign_in_message": "Welcome back to the office.",
                "footer": "Internal use only.",
                "support_contact": "help@example.edu",
                "license_exception": "enterprise",
                "exception_reference": "enterprise agreement 42",
                "logo_light_b64": base64.b64encode(SVG).decode(),
                "favicon_b64": base64.b64encode(tiny_png()).decode(),
                "confirm": "SAVE",
                "totp": totp_code(SECRET, int(time.time()) - 30),
            },
            admin,
        )["branding"]
        self.assertEqual(saved["chat"]["webui_name"], "Campus Guide")
        self.assertFalse(saved["chat"]["favicon_replaced"])
        self.assertFalse(saved["chat"]["logo_in_chat"])
        env = parse_env((state / "env").read_text())
        self.assertEqual(env["WEBUI_NAME"], "Campus Guide")
        self.assertEqual(env["EXTERNAL_PWA_MANIFEST_URL"], "/wingman/manifest.webmanifest")
        self.assertNotIn("logo", json.loads(env["WEBUI_BANNERS"])[0]["content"].lower())
        audit = "".join(path.read_text() for path in (self.root / "data" / "audit").glob("*.jsonl"))
        self.assertNotIn("logo_light_b64", audit)
        self.assertNotIn("enterprise agreement 42", audit)
        agent.dispatch("alerts.test", {}, admin)
        outbox = (state / "alert-outbox.jsonl").read_text()
        self.assertIn("Example University: test", outbox)
        self.assertIn("Internal use only.", outbox)
        self.assertNotIn("smtp", outbox.lower())
        save_policy(state / "runtime", {"groups": {"staff": {"office": True}}})
        catalog = Catalog([{"id": "staff-doc", "knowledge": "staff-docs", "text": "STAFF-CANARY-9421-office-code"}])
        created = create_office(
            state / "runtime",
            catalog,
            {"knowledge": {"staff-docs": {"allow_groups": ["staff"], "deny_groups": []}}},
            {"email": "ada@example.edu", "groups": ["staff"], "checked_at": NOW.isoformat()},
            "docx",
            "Notes",
            "Body line",
            ["staff-doc"],
            NOW,
            engine="fallback",
        )
        raw = (state / "runtime" / "copilot" / "files" / f"{created['id']}.docx").read_bytes()
        archive = zipfile.ZipFile(io.BytesIO(raw))
        text = archive.read("word/document.xml").decode()
        self.assertIn("STAFF-CANARY-9421-office-code", text)
        self.assertIn("Internal use only.", text)
        self.assertNotIn("FINANCE-CANARY-7713-office-code", text)
        wizard = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn('data-guide="branding"', wizard)
        self.assertNotIn("innerHTML", wizard)
        self.assertIn('"branding"', wizard)
        gate = Gate(
            "http://127.0.0.1:1",
            self.root / "access.yaml",
            self.root / "catalog.json",
            self.root / "membership.json",
            self.root / "secrets",
            sessions_path=state / "runtime" / "chat-sessions.json",
        )
        status, _headers, body = gate.serve("GET", "/wingman/branding.json", {}, b"", "127.0.0.1")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["assistant_name"], "Campus Guide")
        self.assertNotIn("exception_reference", payload)
        status, headers, icon = gate.serve("GET", "/wingman/favicon", {}, b"", "127.0.0.1")
        self.assertEqual(status, 200)
        self.assertTrue(icon.startswith(b"\x89PNG") or b"<svg" in icon[:200])
        self.assertTrue(any(value.startswith("image/") for key, value in headers if key == "Content-Type"))
        css_status, _css_headers, css = gate.serve("GET", "/wingman/brand.css", {}, b"", "127.0.0.1")
        self.assertEqual(css_status, 200)
        self.assertIn(b"#1e3a8a", css)
        manifest_status, _manifest_headers, manifest = gate.serve("GET", "/wingman/manifest.webmanifest", {}, b"", "127.0.0.1")
        self.assertEqual(manifest_status, 200)
        self.assertEqual(json.loads(manifest)["name"], "Campus Guide")
        plain = defaults("")
        self.assertEqual(plain["assistant_name"], "Wingman")
        self.assertEqual(webui_env(plain)["WEBUI_NAME"], "Open WebUI")
