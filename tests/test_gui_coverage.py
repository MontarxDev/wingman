"""Admin and installer paths that used to be command-line only."""

import json
import time
import unittest
from pathlib import Path

from lib.admin.agent import AdminAgent
from lib.cli import build_parser
from lib.models import Hardware
from lib.security.controls import totp_code
from lib.tui import build_installer


ROOT = Path(__file__).resolve().parents[1]


class FakeChat:
    def __init__(self):
        self.calls = []

    def signin(self):
        return None

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path.endswith("/auths/add"):
            return {"id": "user-1", "role": "user", "email": body["email"], "name": body["name"]}
        if path.endswith("/users/all") or path.endswith("/users/"):
            return [{"id": "user-1", "email": "ada@example.edu"}]
        if path.endswith("/groups/"):
            return []
        return {}


class CoverageTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.state = root / "state"
        self.data = root / "data"
        self.install = root / "install"
        (self.install / "policy").mkdir(parents=True)
        (self.install / "docs").mkdir()
        self.agent = AdminAgent(self.state, self.data, self.install, execute=False)
        self.secret = "JBSWY3DPEHPK3PXP"
        (self.state / "secrets" / "breakglass.totp").write_text(self.secret + "\n")
        (self.state / "admin-credentials").write_text("email=admin@example.edu\npassword=correct-horse\n")

    def tearDown(self):
        self.tmp.cleanup()

    def login(self):
        code = totp_code(self.secret, int(time.time()))
        return self.agent.dispatch("auth.login", {"upn": "admin@example.edu", "password": "correct-horse", "totp": code}, None)["session"]

    def totp(self, step=0):
        return totp_code(self.secret, int(time.time()) - (step * 30))

    def test_features_ocr_starts_on_and_docling_stays_off(self):
        session = self.login()
        status = self.agent.dispatch("features.status", {}, session)
        rows = {row["id"]: row for row in status["features"]}
        self.assertTrue(rows["ocr"]["on"])
        self.assertIn("Tesseract", rows["ocr"]["sentence"])
        self.assertFalse(rows["docling-v2"]["on"])
        self.assertEqual(rows["docling-v2"]["status"], "off")
        turned = self.agent.dispatch(
            "features.set",
            {"id": "docling-v2", "on": True, "confirm": "ON", "totp": self.totp(0)},
            session,
        )
        self.assertTrue(turned["on"])
        self.assertIn("phase", turned)
        saved = json.loads((self.state / "answers.json").read_text())
        self.assertEqual(saved["docling_vlm"], "on")
        env = (self.state / "env").read_text()
        self.assertIn("WINGMAN_DOCLING_VLM=1", env)
        off = self.agent.dispatch(
            "features.set",
            {"id": "ocr", "on": False, "confirm": "OFF", "totp": self.totp(1)},
            session,
        )
        self.assertFalse(off["on"])

    def test_a_refused_enable_does_not_leave_v2_on(self):
        session = self.login()
        from lib.admin.agent import AgentError

        def refused(module, on):
            del module, on
            raise AgentError(
                "That image is not on this computer, so the current image stays. "
                "Open Admin, then Updates, and use Import update file to load the image tar."
            )

        self.agent._office_server = lambda: True
        self.agent._apply_reader = refused
        with self.assertRaises(AgentError) as caught:
            self.agent.dispatch(
                "features.set",
                {"id": "docling-v2", "on": True, "confirm": "ON", "totp": self.totp(0)},
                session,
            )
        self.assertIn("Import update file", str(caught.exception))
        text = (self.state / "answers.json").read_text() if (self.state / "answers.json").is_file() else ""
        self.assertNotIn('"docling_vlm": "on"', text)
        status = self.agent.dispatch("features.status", {}, session)
        rows = {row["id"]: row for row in status["features"]}
        self.assertFalse(rows["docling-v2"]["on"])

    def test_admin_url_is_readable_without_the_secret_file(self):
        from lib.cli import admin_url
        from lib.render_env import publish_admin_url

        publish_admin_url(self.state, {"WEBUI_URL": "https://assistant.example.edu"})
        url_file = self.state / "admin.url"
        self.assertEqual(url_file.read_text().strip(), "https://assistant.example.edu/admin")
        self.assertEqual(url_file.stat().st_mode & 0o777, 0o644)
        self.assertEqual(admin_url(self.state), "https://assistant.example.edu/admin")
        env = self.state / "env"
        env.write_text("WEBUI_URL=https://assistant.example.edu\nWEBUI_ADMIN_PASSWORD=hidden\n")
        env.chmod(0o600)
        url_file.unlink()
        self.assertEqual(admin_url(self.state), "https://assistant.example.edu/admin")
        self.assertNotIn("hidden", (self.state / "admin.url").read_text())

    def test_invite_group_grant_and_snapshot_do_not_log_the_secret(self):
        session = self.login()
        self.agent.webui = FakeChat()
        invited = self.agent.dispatch("access.invite", {"email": "ada@example.edu", "name": "Ada"}, session)
        self.assertTrue(invited["password"])
        self.assertTrue(invited["totp_secret"])
        audit = "\n".join(path.read_text() for path in self.agent.audit.glob("*.jsonl"))
        self.assertNotIn(invited["password"], audit)
        self.assertNotIn(invited["totp_secret"], audit)
        folder = self.agent.dispatch("access.group", {"name": "Financial Aid"}, session)
        self.assertTrue(Path(folder["path"]).is_dir())
        granted = self.agent.dispatch("access.grant", {"group": "Financial Aid", "resource": "search"}, session)
        self.assertIn("search", granted["note"])
        answers = json.loads((self.state / "answers.json").read_text())
        self.assertIn("searxng", answers["addons"])
        preview = self.agent.dispatch("access.snapshot", {"map": {"ada@example.edu": ["staff"]}}, session)
        self.assertEqual(preview["people"], 1)
        self.assertFalse(preview["applied"])

    def test_network_hosts_and_security_actions_need_the_word(self):
        session = self.login()
        from lib.admin.agent import AgentError

        with self.assertRaises(AgentError):
            self.agent.dispatch("network.hosts", {"hosts": "not a host", "confirm": "HOSTS", "totp": self.totp(0)}, session)
        saved = self.agent.dispatch(
            "network.hosts",
            {"hosts": "updates.example.edu\n", "confirm": "HOSTS", "totp": self.totp(1)},
            session,
        )
        self.assertIn("updates.example.edu", saved["hosts"])
        with self.assertRaises(AgentError):
            self.agent.dispatch("security.lockdown", {"confirm": "NO"}, session)
        locked = self.agent.dispatch("security.lockdown", {"confirm": "LOCKDOWN", "totp": self.totp(2)}, session)
        self.assertIn("break-glass", locked["note"])
        self.assertTrue((self.state / "lockdown").is_file())

    def test_breakglass_domain_and_uninstall_are_buttons(self):
        session = self.login()
        domain = self.agent.dispatch(
            "security.domain",
            {"name": "assistant.example.edu", "confirm": "DOMAIN", "totp": self.totp(0)},
            session,
        )
        self.assertIn("443", domain["note"])
        plan = self.agent.dispatch("security.uninstall", {"confirm": "UNINSTALL", "totp": self.totp(1)}, session)
        self.assertFalse(plan["ran"])
        self.assertIn("volumes", plan)
        rotated = self.agent.dispatch("security.breakglass", {"confirm": "ROTATE", "totp": self.totp(2)}, session)
        self.assertTrue(rotated["password"])
        audit = "\n".join(path.read_text() for path in self.agent.audit.glob("*.jsonl"))
        self.assertNotIn(rotated["password"], audit)

    def test_logs_name_a_missing_service_and_follow_from_an_offset(self):
        session = self.login()
        from lib.admin.agent import AgentError

        with self.assertRaises(AgentError) as caught:
            self.agent.dispatch("logs.tail", {"service": "bash"}, session)
        self.assertIn("log list", str(caught.exception))
        folder = self.data / "logs"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "docling-vlm.log").write_text("one\ntwo\n")
        first = self.agent.dispatch("logs.tail", {"service": "docling-vlm"}, session)
        self.assertIn("one", first["text"])
        second = self.agent.dispatch("logs.tail", {"service": "docling-vlm", "offset": first["offset"]}, session)
        self.assertTrue(second["waiting"])
        self.assertEqual(second["text"], "")
        missing = self.agent.dispatch("logs.tail", {"service": "n8n"}, session)
        self.assertIn("No lines yet", missing["text"])
        many = "\n".join(f"line {index}" for index in range(90)) + "\n"
        (folder / "docling.log").write_text(many)
        first_page = self.agent.dispatch("logs.tail", {"service": "docling"}, session)
        self.assertIn("line 89", first_page["text"])
        self.assertNotIn("line 0\n", first_page["text"] + "\n")
        self.assertTrue(str(first_page["cursor"]).startswith("lines:"))
        (folder / "docling.log").write_text(many + "line 90\n")
        followed = self.agent.dispatch(
            "logs.tail",
            {"service": "docling", "cursor": first_page["cursor"]},
            session,
        )
        self.assertIn("line 90", followed["text"])
        self.assertNotIn("line 89", followed["text"])

    def test_the_installer_asks_the_new_questions_one_at_a_time(self):
        installer = build_installer(Hardware(ram_gb=16, cpu_cores=8, disk_free_gb=80, gpus=()), chassis="3")
        ids = [section.id for section in installer.questions()]
        for needed in ("users", "vision", "docling", "groups", "m365", "n8n", "alerts"):
            self.assertIn(needed, ids)
        self.assertEqual(ids[0], "preset")
        self.assertEqual(ids[1], "engine")
        answers = installer.answers()
        self.assertFalse(answers["docling_vlm"])
        self.assertEqual(answers["ocr"], "on")
        self.assertNotIn("n8n", answers["addons"])
        installer.values["docling"] = "on"
        installer.values["n8n"] = "on"
        installer.values["groups"] = "Financial Aid, Staff"
        packed = installer.answers()
        self.assertTrue(packed["docling_vlm"])
        self.assertIn("n8n", packed["addons"])
        self.assertEqual(packed["groups"], ["Financial Aid", "Staff"])
        self.assertIn("admin", build_parser().format_help())
        self.assertIn("chats", ids)
        self.assertIn("session_hours", ids)
        self.assertIn("us_only", ids)
        self.assertIn("tls", ids)
        self.assertNotIn("entra_tenant", ids)
        self.assertNotIn("smtp_host", ids)
        installer.values["auth"] = "entra"
        installer.values["alerts"] = "smtp"
        installer.values["m365"] = "on"
        shown = [section.id for section in installer.questions()]
        for needed in ("entra_tenant", "entra_client", "entra_secret", "smtp_host", "smtp_password", "m365_secret", "ldap_host"):
            if needed.startswith("ldap"):
                self.assertNotIn(needed, shown)
            else:
                self.assertIn(needed, shown)
        installer.values["auth"] = "ldap"
        ldap = [section.id for section in installer.questions()]
        self.assertIn("ldap_host", ldap)
        self.assertIn("ldap_password", ldap)
        installer.values["chats"] = "30"
        installer.values["session_hours"] = "10"
        installer.values["idle_minutes"] = "30"
        installer.values["grace_minutes"] = "5"
        installer.values["us_only"] = "on"
        installer.values["tls"] = "internal"
        installer.values["entra_secret"] = "secret-value"
        installer.values["smtp_host"] = "mail.example.edu"
        installer.values["m365_secret"] = "m365-secret"
        packed = installer.answers()
        self.assertEqual(packed["chat_retention_days"], "30")
        self.assertEqual(packed["session_hours"], "10")
        self.assertEqual(packed["idle_minutes"], "30")
        self.assertEqual(packed["grace_minutes"], "5")
        self.assertTrue(packed["us_only"])
        self.assertEqual(packed["tls_source"], "internal")
        self.assertEqual(packed["smtp_host"], "mail.example.edu")
        self.assertEqual(packed["entra_client_secret"], "secret-value")
        self.assertEqual(packed["ms365_client_secret"], "m365-secret")
        installer.step = installer.step_count() - 1
        review = installer.render()
        self.assertIn("Review", review)
        self.assertNotIn("secret-value", review)
        self.assertNotIn("m365-secret", review)

    def test_the_pages_and_launcher_are_in_the_package_files(self):
        admin = (ROOT / "share" / "admin" / "index.html").read_text()
        css = (ROOT / "share" / "admin" / "app.css").read_text()
        wizard = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn('data-page="features"', admin)
        self.assertIn('data-page="network"', admin)
        self.assertIn("Invite", admin)
        self.assertIn("Lock down", admin)
        self.assertIn("docling-vlm", admin)
        self.assertIn('data-contrast="high"', css)
        self.assertIn("font-size: 18px", css)
        self.assertIn("Open the admin console", wizard)
        self.assertIn("docling-v2", wizard)
        desktop = (ROOT / "share" / "wingman-admin.desktop").read_text()
        self.assertIn("Open Wingman Admin", desktop)
        self.assertIn("wingman admin", desktop)
