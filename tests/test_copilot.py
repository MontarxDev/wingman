"""Office files, meeting notes, mailbox drafts, and spreadsheet answers. No network."""

import base64
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.admin.agent import ADMIN_GROUP, AUDITOR_GROUP, HELPDESK_GROUP, AgentError, AdminAgent, sign_assertion
from lib.chatgate import Gate
from lib.copilot import (
    ANALYSIS_SCRIPT,
    CopilotError,
    analyze,
    create_meeting,
    create_office,
    feature_enabled,
    mail_help,
    purge_expired,
    save_policy,
    save_template,
    speed_estimate,
)
from lib.render_env import MS365_DRAFT_SCOPES, MS365_DRAFT_TOOLS, MS365_SCOPES, build_env
from lib.retrieval import Catalog
from lib.reuse import PINS, analysis_imports
from lib.security.controls import totp_code
from lib.sessions import SessionBook
from lib.setup import normalize

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 10, 22, 15, 0, tzinfo=timezone.utc)
CANARY = "STAFF-CANARY-9421-office-code"
FINANCE = "FINANCE-CANARY-7713-office-code"
SECRET = "JBSWY3DPEHPK3PXP"


def _file_text(raw: bytes) -> str:
    if raw.startswith(b"PK"):
        archive = zipfile.ZipFile(__import__("io").BytesIO(raw))
        parts = []
        for name in archive.namelist():
            if name.endswith("/"):
                continue
            parts.append(archive.read(name).decode("utf-8", "replace"))
        return "\n".join(parts)
    return raw.decode("latin-1", "replace")


class CopilotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        self.fake = self.root / "bin"
        self.fake.mkdir()
        scanner = self.fake / "clamscan"
        scanner.write_text("#!/bin/sh\necho \"$1: OK\"\nexit 0\n")
        scanner.chmod(0o755)
        self.previous = {
            key: os.environ.get(key)
            for key in ("CLAMD_HOST", "CLAMD_REQUIRED", "WINGMAN_QUARANTINE", "WINGMAN_AUDIT_DIR", "WINGMAN_CLAMSCAN", "WINGMAN_USE_CLAMSCAN", "PATH", "CLAMD_SOCKET")
        }
        os.environ.pop("CLAMD_HOST", None)
        os.environ["CLAMD_SOCKET"] = str(self.root / "missing.sock")
        os.environ["CLAMD_REQUIRED"] = "0"
        os.environ["WINGMAN_QUARANTINE"] = str(self.root / "quarantine")
        os.environ["WINGMAN_AUDIT_DIR"] = str(self.root / "audit")
        os.environ["WINGMAN_CLAMSCAN"] = "clamscan"
        os.environ["WINGMAN_USE_CLAMSCAN"] = "1"
        os.environ["PATH"] = str(self.fake)
        save_policy(
            self.runtime,
            {"groups": {"staff": {"office": True, "meetings": True, "mail": True, "analysis": True}}, "m365_drafts": False},
        )
        self.user = {"email": "ada@example.edu", "groups": ["staff"], "checked_at": NOW.isoformat()}
        self.catalog = Catalog(
            [
                {"id": "staff-doc", "knowledge": "staff-docs", "text": CANARY},
                {"id": "finance-doc", "knowledge": "finance-docs", "text": FINANCE},
            ]
        )
        self.access = {
            "knowledge": {
                "staff-docs": {"allow_groups": ["staff"], "deny_groups": []},
                "finance-docs": {"allow_groups": ["finance"], "deny_groups": []},
            }
        }

    def tearDown(self) -> None:
        for key, value in self.previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(self.root, ignore_errors=True)

    def test_office_files_keep_allowed_text_and_leave_the_other_canary_out(self) -> None:
        for kind in ("docx", "xlsx", "pptx", "pdf"):
            made = create_office(
                self.runtime,
                self.catalog,
                self.access,
                self.user,
                kind,
                "Weekly note",
                "Please include the library.",
                ["staff-doc", "finance-doc"],
                NOW,
            )
            self.assertEqual(made["skipped"], ["finance-doc"])
            self.assertEqual(made["scanned"], "ok")
            self.assertTrue(made["local"])
            raw = (self.runtime / "copilot" / "files" / f"{made['id']}.{kind}").read_bytes()
            self.assertIn(CANARY, _file_text(raw))
            self.assertNotIn(FINANCE, _file_text(raw))
            if kind == "pdf":
                self.assertNotIn(b"/JavaScript", raw)
                self.assertNotIn(b"/URI", raw)
                self.assertTrue(raw.startswith(b"%PDF-1.4"))
        other = {"email": "bea@example.edu", "groups": ["finance"], "checked_at": NOW.isoformat()}
        with self.assertRaises(CopilotError):
            create_office(self.runtime, self.catalog, self.access, other, "pdf", "Nope", "Hidden", [], NOW)
        fallback = create_office(
            self.runtime,
            self.catalog,
            self.access,
            self.user,
            "docx",
            "Fallback",
            CANARY,
            [],
            NOW,
            engine="fallback",
        )
        self.assertEqual(fallback["generator"], "wingman-ooxml")
        packed = zipfile.ZipFile(self.runtime / "copilot" / "files" / f"{fallback['id']}.docx")
        self.assertIn(CANARY, packed.read("word/document.xml").decode())
        self.assertFalse(feature_enabled(save_policy(self.runtime, {"groups": {"Staff": {"office": True}}}), ["staff"], "office"))

    def test_a_template_is_scanned_and_meeting_notes_stay_local(self) -> None:
        try:
            from docx import Document
        except ImportError:
            self.skipTest("python-docx is required to build the template")

        template = self.root / "template.docx"
        document = Document()
        document.add_paragraph("Company header")
        document.save(template)
        saved = save_template(self.runtime, "staff", "docx", base64.b64encode(template.read_bytes()).decode(), "admin@example.edu")
        self.assertEqual(saved["scanned"], "ok")
        made = create_office(self.runtime, self.catalog, self.access, self.user, "docx", "From template", "Body", ["staff-doc"], NOW)
        self.assertEqual(made["generator"], "python-docx")
        raw = (self.runtime / "copilot" / "files" / f"{made['id']}.docx").read_bytes()
        text = _file_text(raw)
        self.assertIn("Company header", text)
        self.assertIn(CANARY, text)
        notes = create_meeting(
            self.runtime,
            self.user,
            "standup.webm",
            base64.b64encode(b"not-a-real-video").decode(),
            "Decision: Ship the notes.\nAction: Ada — write the summary",
            NOW,
            gpu=False,
        )
        self.assertEqual(notes["diarization"], "not available")
        self.assertIn("WhisperX", notes["diarization_reason"])
        self.assertEqual(notes["decisions"], ["Ship the notes."])
        self.assertEqual(notes["actions"], [{"owner": "Ada", "task": "write the summary"}])
        self.assertIn("Planning estimate", notes["speed_estimate"])
        self.assertIn("several times slower", notes["speed_estimate"])
        self.assertIn("faster than the length", speed_estimate(True))
        self.assertIn("not downloaded", notes["weights"])
        self.assertEqual(notes["speakers"], [])
        self.assertNotIn("huggingface.co", json.dumps(notes))
        source = (ROOT / "lib" / "copilot.py").read_text()
        self.assertNotIn("urlopen", source)
        self.assertNotIn("import socket", source)
        self.assertNotIn("snapshot_download", source)

    def test_mail_never_sends_and_uses_only_the_signed_in_mailbox(self) -> None:
        with self.assertRaises(CopilotError):
            mail_help(self.runtime, self.user, "send", "ada@example.edu", [], {"body": "go"}, [], NOW)
        with self.assertRaises(CopilotError):
            mail_help(self.runtime, self.user, "forward", "ada@example.edu", [], {"body": "go"}, [], NOW)
        with self.assertRaises(CopilotError):
            mail_help(self.runtime, self.user, "draft", "other@example.edu", [], {"body": "secret draft"}, [], NOW)
        local = mail_help(
            self.runtime,
            self.user,
            "draft",
            "Ada@Example.edu",
            [],
            {"subject": "Reply", "body": "secret draft body"},
            [],
            NOW,
        )
        self.assertFalse(local["sent"])
        self.assertFalse(local["calls_graph"])
        self.assertFalse(local["outlook_draft"])
        self.assertNotIn("Mail.ReadWrite", local["scopes"])
        self.assertNotIn("Mail.Send", local["scopes"])
        summary = mail_help(self.runtime, self.user, "summarize", "ada@example.edu", [{"subject": "Budget"}], None, [], NOW)
        self.assertIn("Budget", summary["summary"])
        self.assertFalse(summary["calls_graph"])
        slots = mail_help(
            self.runtime,
            self.user,
            "times",
            "ada@example.edu",
            [],
            None,
            [{"start": "2026-10-22T09:00:00+00:00", "end": "2026-10-22T12:00:00+00:00"}],
            NOW,
        )
        self.assertFalse(slots["sent"])
        self.assertTrue(slots["slots"])
        self.assertGreaterEqual(slots["slots"][0]["start"], "2026-10-22T12:00:00")
        save_policy(self.runtime, {"groups": {"staff": {"mail": True}}, "m365_drafts": True})
        drafted = mail_help(self.runtime, self.user, "draft", "ada@example.edu", [], {"body": "please save"}, [], NOW)
        self.assertTrue(drafted["outlook_draft"])
        self.assertEqual(drafted["graph_tool"], "create-draft-email")
        self.assertIn("Mail.ReadWrite", drafted["scopes"])
        self.assertNotIn("Mail.Send", drafted["scopes"].split())
        self.assertFalse(drafted["sent"])
        self.assertFalse(drafted["calls_graph"])
        stored = (self.runtime / "copilot" / "drafts" / f"{drafted['id']}.json").read_text()
        self.assertNotIn("token", stored.lower())

    def test_analysis_shows_the_fixed_script_and_does_not_use_the_network(self) -> None:
        self.assertEqual(analysis_imports(ANALYSIS_SCRIPT), [])
        self.assertNotIn("socket", ANALYSIS_SCRIPT)
        self.assertNotIn("urllib", ANALYSIS_SCRIPT)
        self.assertNotIn("requests", ANALYSIS_SCRIPT)
        table = "item,amount\napples,2\npears,3\n"
        result = analyze(
            self.runtime,
            self.user,
            "books.csv",
            base64.b64encode(table.encode()).decode(),
            "What is the total?",
            True,
            NOW,
        )
        self.assertIn("2 data rows", result["answer"])
        self.assertIn("sums to 5", result["answer"])
        self.assertIn("The total of amount is 5", result["answer"])
        self.assertNotIn("Question:", result["answer"])
        self.assertEqual(result["code"], ANALYSIS_SCRIPT)
        self.assertIn("did not start the container", result["runner"])
        self.assertFalse(result["network"])
        downloaded = (self.runtime / "copilot" / "analysis" / result["id"] / "result.csv").read_text()
        self.assertIn("apples", downloaded)
        chart = (self.runtime / "copilot" / "analysis" / result["id"] / "chart.svg").read_text()
        self.assertIn("<svg", chart)
        hidden = analyze(self.runtime, self.user, "books.csv", base64.b64encode(table.encode()).decode(), "", False, NOW)
        self.assertEqual(hidden["code"], "")

    def test_retention_follows_chat_and_a_hold_keeps_the_file(self) -> None:
        made = create_office(self.runtime, self.catalog, self.access, self.user, "pdf", "Old", "keep", [], NOW)
        meta = self.runtime / "copilot" / "files" / f"{made['id']}.json"
        payload = json.loads(meta.read_text())
        payload["created"] = (NOW - timedelta(days=40)).isoformat()
        meta.write_text(json.dumps(payload))
        self.assertEqual(purge_expired(self.runtime, NOW, "30", {"ada@example.edu"}), 0)
        self.assertTrue(meta.is_file())
        self.assertEqual(purge_expired(self.runtime, NOW, "30", set()), 1)
        self.assertFalse(meta.is_file())

    def test_roles_and_the_chat_page_keep_files_with_the_owner(self) -> None:
        state = self.root / "state"
        agent = AdminAgent(state, self.root / "data", self.root / "install", execute=False)
        (state / "secrets" / "breakglass.totp").write_text(SECRET + "\n")
        (state / "admin-credentials").write_text("email=admin@example.edu\npassword=correct-horse\n")
        key = b"k" * 32
        (state / "secrets" / "admin-oidc.key").write_bytes(key)
        auditor = agent.dispatch(
            "auth.login",
            {"assertion": sign_assertion({"upn": "audit@example.edu", "groups": [AUDITOR_GROUP], "amr": ["mfa"], "exp": time.time() + 60}, key)},
            None,
        )["session"]
        self.assertEqual(agent.dispatch("copilot.policy", {}, auditor)["policy"]["groups"], {})
        with self.assertRaises(AgentError):
            agent.dispatch("copilot.save", {"groups": {"staff": {"office": True}}, "confirm": "SAVE", "totp": "000000"}, auditor)
        helpdesk = agent.dispatch(
            "auth.login",
            {"assertion": sign_assertion({"upn": "help@example.edu", "groups": [HELPDESK_GROUP], "amr": ["mfa"], "exp": time.time() + 60}, key)},
            None,
        )["session"]
        with self.assertRaises(AgentError):
            agent.dispatch(
                "copilot.save",
                {"groups": {"staff": {"office": True}}, "confirm": "SAVE", "totp": totp_code(SECRET, int(time.time()))},
                helpdesk,
            )
        admin = agent.dispatch(
            "auth.login",
            {"upn": "admin@example.edu", "password": "correct-horse", "totp": totp_code(SECRET, int(time.time()))},
            None,
        )["session"]
        with self.assertRaises(AgentError):
            agent.dispatch("copilot.save", {"groups": {"staff": {"mail": True}}, "m365_drafts": True, "confirm": "NO"}, admin)
        saved = agent.dispatch(
            "copilot.save",
            {
                "groups": {"staff": {"office": True, "meetings": True, "mail": True, "analysis": True}},
                "m365_drafts": True,
                "confirm": "SAVE",
                "totp": totp_code(SECRET, int(time.time())),
            },
            admin,
        )
        self.assertTrue(saved["policy"]["m365_drafts"])
        self.assertFalse(saved["sent"])
        env = (state / "env").read_text()
        self.assertIn("MS365_DRAFTS=true", env)
        self.assertIn(MS365_DRAFT_SCOPES, env)
        self.assertNotIn("Mail.Send", env)
        self.assertNotIn("send-mail", MS365_DRAFT_TOOLS)
        self.assertNotIn("send-draft-message", MS365_DRAFT_TOOLS)
        audit = "".join(path.read_text() for path in agent.audit.glob("*.jsonl"))
        self.assertNotIn("content_b64", audit)
        argv = agent._compose_argv("ps")
        self.assertIn("ms365-drafts.yml", " ".join(argv))
        sessions = self.runtime / "chat-sessions.json"
        book = SessionBook(sessions)
        book.record("ada-token", "ada@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=NOW)
        book.record("bea-token", "bea@example.edu", device="Firefox on Linux", ip="10.4.4.4", now=NOW)
        membership = self.root / "membership.json"
        membership.write_text(
            json.dumps(
                {
                    "ada@example.edu": {"checked_at": NOW.isoformat(), "succeeded_at": NOW.isoformat(), "groups": ["staff"], "directory_state": "ok"},
                    "bea@example.edu": {"checked_at": NOW.isoformat(), "succeeded_at": NOW.isoformat(), "groups": ["finance"], "directory_state": "ok"},
                }
            )
        )
        (self.root / "access.yaml").write_text("knowledge:\n  staff-docs:\n    allow_groups: [staff]\n    deny_groups: []\n  finance-docs:\n    allow_groups: [finance]\n    deny_groups: []\n")
        self.catalog.save(self.root / "retrieval-catalog.json")
        save_policy(self.runtime, {"groups": {"staff": {"office": True, "mail": True, "analysis": True, "meetings": True}}, "m365_drafts": False})
        gate = Gate(
            upstream="http://127.0.0.1:1",
            policy_path=self.root / "access.yaml",
            catalog_path=self.root / "retrieval-catalog.json",
            membership_path=membership,
            secrets_dir=self.root / "secrets",
            admin_email="admin@example.edu",
            clock=lambda: NOW,
            audit_dir=self.root / "audit",
            sessions_path=sessions,
        )
        (self.root / "secrets").mkdir(exist_ok=True)
        status, _headers, raw = gate.serve("GET", "/wingman/copilot", {}, b"", "")
        self.assertEqual(status, 200)
        self.assertIn(b"Office tools", raw)
        self.assertNotIn(b"innerHTML", (ROOT / "share" / "copilot" / "app.js").read_bytes())
        status, _headers, raw = gate.serve(
            "POST",
            "/api/wingman/copilot",
            {"Authorization": "Bearer ada-token"},
            json.dumps({"action": "office", "kind": "pdf", "title": "Note", "body": "Hello", "source_ids": ["staff-doc", "finance-doc"]}).encode(),
            "10.1.2.3",
        )
        self.assertEqual(status, 200, raw)
        made = json.loads(raw)
        self.assertEqual(made["skipped"], ["finance-doc"])
        status, headers, raw = gate.serve("GET", made["download"], {"Authorization": "Bearer ada-token"}, b"", "10.1.2.3")
        self.assertEqual(status, 200, raw)
        self.assertIn(CANARY.encode(), raw)
        self.assertTrue(any(key.lower() == "content-disposition" and "attachment" in value for key, value in headers))
        status, _headers, raw = gate.serve("GET", made["download"], {"Authorization": "Bearer bea-token"}, b"", "10.4.4.4")
        self.assertEqual(status, 403, raw)
        status, _headers, raw = gate.serve(
            "POST",
            "/api/wingman/copilot",
            {"Authorization": "Bearer ada-token"},
            json.dumps({"action": "mail", "mail_action": "send", "draft": {"body": "send this secret"}}).encode(),
            "10.1.2.3",
        )
        self.assertEqual(status, 400, raw)
        self.assertIn(b"never sent", raw.lower())
        log = "".join(path.read_text() for path in (self.root / "audit").glob("*.jsonl"))
        self.assertIn("copilot.office", log)
        self.assertNotIn(CANARY, log)
        self.assertNotIn("send this secret", log)

    def test_default_scopes_stay_read_only_until_the_draft_opt_in(self) -> None:
        answers = normalize(
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "entra",
                "groups": ["staff"],
                "m365": True,
                "ms365_client_id": "22222222-2222-2222-2222-222222222222",
                "ms365_tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47",
                "ms365_client_secret": "ms-secret",
                "webui_url": "https://assistant.example.edu",
            }
        )
        from lib.render_env import load_versions

        env = build_env(answers, load_versions(ROOT / "VERSIONS"), {})
        self.assertEqual(env["MS365_SCOPES"], MS365_SCOPES)
        self.assertNotIn("Mail.ReadWrite", env["MS365_SCOPES"])
        self.assertEqual(env["MS365_DRAFTS"], "false")
        self.assertIn("work or school", json.loads(env["TOOL_SERVER_CONNECTIONS"])[0]["info"]["description"])
        answers["m365_drafts"] = True
        drafted = build_env(normalize(answers), load_versions(ROOT / "VERSIONS"), {})
        self.assertEqual(set(drafted["MS365_SCOPES"].split()), set(MS365_DRAFT_SCOPES.split()))
        self.assertNotIn("Mail.Send", drafted["MS365_SCOPES"].split())
        self.assertIn("create-draft-email", drafted["MS365_ENABLED_TOOLS"])
        self.assertNotIn("send-mail", drafted["MS365_ENABLED_TOOLS"])
        description = json.loads(drafted["TOOL_SERVER_CONNECTIONS"])[0]["info"]["description"]
        self.assertIn("never sends", description)
        self.assertIn("Personal Outlook.com is not supported", description)
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        override = (ROOT / "compose" / "ms365-drafts.yml").read_text()
        self.assertIn("--read-only", compose)
        self.assertNotIn("--read-only", override)
        self.assertNotIn("ports:", override)
        self.assertNotIn("docker.sock", override)
        self.assertEqual(PINS["python-pptx"], "1.0.2")


if __name__ == "__main__":
    unittest.main()
