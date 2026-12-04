"""Admin and installer paths that used to be command-line only."""

import json
import os
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

from lib.admin.agent import IMPORT_DIR, AdminAgent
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
        self.assertTrue(str(first_page["cursor"]).startswith("byte:"))
        self.assertEqual(int(str(first_page["cursor"]).split(":", 1)[1]), (folder / "docling.log").stat().st_size)
        (folder / "docling.log").write_text(many + "line 90\n")
        followed = self.agent.dispatch(
            "logs.tail",
            {"service": "docling", "cursor": first_page["cursor"]},
            session,
        )
        self.assertIn("line 90", followed["text"])
        self.assertNotIn("line 89", followed["text"])
        rows = "".join(f"row {index}\n" for index in range(15))
        (folder / "caddy.log").write_text(rows)
        opened = self.agent.dispatch("logs.tail", {"service": "caddy"}, session)
        self.assertTrue(opened["cursor"])
        self.assertTrue(str(opened["cursor"]).startswith("byte:"))
        self.assertEqual(int(str(opened["cursor"]).split(":", 1)[1]), (folder / "caddy.log").stat().st_size)
        repeated = self.agent.dispatch(
            "logs.tail",
            {"service": "caddy", "cursor": opened["cursor"], "offset": opened["offset"]},
            session,
        )
        self.assertEqual(repeated["text"], "")
        self.assertNotIn("row 14", repeated["text"])
        (folder / "caddy.log").write_text(rows + "row 15\n")
        grown = self.agent.dispatch("logs.tail", {"service": "caddy", "cursor": opened["cursor"]}, session)
        self.assertEqual(grown["text"], "row 15")
        self.assertNotIn("row 14", grown["text"])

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

    def test_admin_prints_the_url_before_the_root_gate(self):
        folder = Path(self.tmp.name) / "desktop"
        folder.mkdir()
        locked = folder / "opt"
        locked.mkdir()
        # Mode 000 is unreadable even by the owner. That is the same refusal
        # /opt/wingman mode 0750 causes for a user who is not in group wingman.
        locked.chmod(0)
        url_file = folder / "admin.url"
        url_file.write_text("https://assistant.example.edu/admin\n")
        url_file.chmod(0o644)
        script = ROOT / "bin" / "wingman"
        env = os.environ.copy()
        env["WINGMAN_ROOT"] = str(locked)
        env["WINGMAN_ADMIN_URL_FILE"] = str(url_file)
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        try:
            opened = subprocess.run(
                ["bash", str(script), "admin"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(opened.returncode, 0, opened.stderr)
            self.assertIn("https://assistant.example.edu/admin", opened.stdout)
            self.assertNotIn("needs root", opened.stderr)
            refused = subprocess.run(
                ["bash", str(script), "status"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(refused.returncode, 1)
            self.assertIn("wingman needs root for this command", refused.stderr)
        finally:
            locked.chmod(0o755)

    def test_admin_prints_the_url_when_etc_wingman_cannot_be_traversed(self):
        self.assertNotEqual(os.geteuid(), 0)
        layout = Path(self.tmp.name) / "layout"
        etc = layout / "etc" / "wingman"
        etc.mkdir(parents=True)
        hidden = etc / "admin.url"
        hidden.write_text("https://hidden.example/admin\n")
        public = layout / "usr" / "lib" / "wingman" / "admin.url"
        public.parent.mkdir(parents=True)
        public.write_text("https://assistant.example.edu/admin\n")
        public.chmod(0o644)
        etc.chmod(0)
        locked = layout / "opt" / "wingman"
        locked.mkdir(parents=True)
        locked.chmod(0)
        script = ROOT / "bin" / "wingman"
        env = os.environ.copy()
        env["WINGMAN_ROOT"] = str(locked)
        env["WINGMAN_LAYOUT_ROOT"] = str(layout)
        env.pop("WINGMAN_ADMIN_URL_FILE", None)
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertIn("/usr/lib/wingman/admin.url", postinst)
        self.assertNotIn("xdg-open", postinst)
        try:
            opened = subprocess.run(
                ["bash", str(script), "admin"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(opened.returncode, 0, opened.stderr)
            self.assertIn("https://assistant.example.edu/admin", opened.stdout)
            self.assertNotIn("needs root", opened.stderr)
            public.unlink()
            refused = subprocess.run(
                ["bash", str(script), "admin"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(refused.returncode, 1)
            self.assertIn("wingman needs root for this command", refused.stderr)
            self.assertNotIn("https://", refused.stdout)
        finally:
            etc.chmod(0o755)
            locked.chmod(0o755)

    def test_import_names_the_folder_the_admin_service_can_see(self):
        session = self.login()
        from lib.admin.agent import AgentError

        folder = Path(self.tmp.name) / "imports"
        folder.mkdir()
        self.agent.import_dir = folder
        outside = Path(self.tmp.name) / "var-tmp"
        outside.mkdir()
        tar = outside / "docling.tar"
        tar.write_bytes(b"tar")
        self.assertTrue(tar.is_file())
        with self.assertRaises(AgentError) as caught:
            self.agent.dispatch(
                "updates.import",
                {"path": str(tar), "confirm": "IMPORT", "totp": self.totp(0)},
                session,
            )
        self.assertIn(IMPORT_DIR, str(caught.exception))
        self.assertIn("/var/tmp", str(caught.exception))
        self.assertNotIn("not on this server", str(caught.exception))
        notes = folder / "notes.txt"
        notes.write_text("nope")
        with self.assertRaises(AgentError) as extension:
            self.agent.dispatch(
                "updates.import",
                {"path": str(notes), "confirm": "IMPORT", "totp": self.totp(1)},
                session,
            )
        self.assertIn(".tar", str(extension.exception))
        ready = folder / "docling.tar"
        ready.write_bytes(b"tar")
        result = self.agent.dispatch(
            "updates.import",
            {"path": str(ready), "confirm": "IMPORT", "totp": self.totp(2)},
            session,
        )
        self.assertIn("ready", result["note"])

    def test_import_tags_an_untagged_image_and_reports_a_digest_mismatch(self):
        pin = "quay.io/docling-project/docling-serve-cpu:v1.41.0@sha256:01150ae3"
        folder = Path(self.tmp.name) / "imports"
        folder.mkdir()
        tar = folder / "docling.tar"
        tar.write_bytes(b"tar")
        self.agent.import_dir = folder
        self.agent.execute = True
        (self.state / "env").write_text(f"DOCLING_IMAGE={pin}\n")
        tagged: list[list[str]] = []

        def runner(argv, **_kwargs):
            if argv[:3] == ["docker", "load", "-i"]:
                return subprocess.CompletedProcess(argv, 0, "Loaded image ID: sha256:deadbeef\n", "")
            if argv[:2] == ["docker", "tag"]:
                tagged.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[:3] == ["docker", "image", "inspect"]:
                ref = argv[-1]
                if ref == "sha256:deadbeef" and not tagged:
                    body = 'sha256:deadbeef ["quay.io/docling-project/docling-serve-cpu@sha256:01150ae3"]\n'
                    return subprocess.CompletedProcess(argv, 0, body, "")
                if tagged:
                    return subprocess.CompletedProcess(argv, 0, "sha256:deadbeef\n", "")
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such image")
            return subprocess.CompletedProcess(argv, 0, "", "")

        self.agent.runner = runner
        with mock.patch("shutil.which", return_value="/usr/bin/docker"):
            loaded = self.agent.updates_import({"path": str(tar), "confirm": "IMPORT"}, "admin")
        self.assertEqual(tagged, [["docker", "tag", "sha256:deadbeef", "quay.io/docling-project/docling-serve-cpu:v1.41.0"]])
        self.assertTrue(loaded["imported"])
        self.assertIn("The pin resolves", loaded["note"])

        tagged.clear()

        def mismatch(argv, **_kwargs):
            if argv[:2] == ["docker", "tag"]:
                tagged.append(list(argv))
            if argv[:3] == ["docker", "load", "-i"]:
                return subprocess.CompletedProcess(argv, 0, "Loaded image ID: sha256:deadbeef\n", "")
            if argv[:3] == ["docker", "image", "inspect"]:
                return subprocess.CompletedProcess(argv, 0, 'sha256:deadbeef ["repo@sha256:ffff"]\n', "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        self.agent.runner = mismatch
        with mock.patch("shutil.which", return_value="/usr/bin/docker"):
            refused = self.agent.updates_import({"path": str(tar), "confirm": "IMPORT"}, "admin")
        self.assertEqual(tagged, [])
        self.assertFalse(refused["imported"])
        self.assertFalse(refused["pin_resolves"])
        self.assertIn("does not match a pinned image", refused["note"])

    def test_import_tags_the_manifest_pin_for_the_loaded_image_id(self):
        loaded = "sha256:01150ae379e663bfd8667a499d056f0ec6464fc2952c5ca01f7af58216239453"
        pin = "quay.io/docling-project/docling-serve-cpu:v1.41.0@" + loaded
        mismatch = "sha256:d9b8459d4e8f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293"
        old = "quay.io/docling-project/docling-serve-cpu:v1.37.0@" + mismatch
        (self.install / "VERSIONS").write_text(f"DOCLING_IMAGE={pin}\n")
        (self.state / "env").write_text(f"DOCLING_IMAGE={old}\n")
        folder = Path(self.tmp.name) / "imports-pin"
        folder.mkdir()
        tar = folder / "docling.tar"
        tar.write_bytes(b"tar")
        self.agent.import_dir = folder
        self.agent.execute = True
        tagged: list[list[str]] = []

        def runner(argv, **_kwargs):
            if argv[:3] == ["docker", "load", "-i"]:
                return subprocess.CompletedProcess(argv, 0, f"Loaded image ID: {loaded}\n", "")
            if argv[:2] == ["docker", "tag"]:
                tagged.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[:3] == ["docker", "image", "inspect"]:
                if tagged:
                    return subprocess.CompletedProcess(argv, 0, loaded + "\n", "")
                return subprocess.CompletedProcess(argv, 0, "null\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        self.agent.runner = runner
        with mock.patch("shutil.which", return_value="/usr/bin/docker"):
            result = self.agent.updates_import({"path": str(tar), "confirm": "IMPORT"}, "admin")
        self.assertEqual(
            tagged,
            [["docker", "tag", loaded, "quay.io/docling-project/docling-serve-cpu:v1.41.0"]],
        )
        self.assertTrue(result["imported"])
        self.assertTrue(result["pin_resolves"])
        self.assertEqual(result["tagged"], "quay.io/docling-project/docling-serve-cpu:v1.41.0")

    def test_invite_uses_the_compose_service_not_the_container_name(self):
        session = self.login()
        from lib.admin.agent import AgentError

        healthy = {
            "Service": "open-webui",
            "Name": "localdesk-open-webui-1",
            "State": "running",
            "Health": "healthy",
            "Labels": "com.docker.compose.service=open-webui,com.docker.compose.project=localdesk",
        }
        created = {}

        class Factory:
            def __init__(self, base, email, password):
                created["base"] = base
                created["email"] = email
                created["password"] = password
                self.inner = FakeChat()

            def signin(self):
                return self.inner.signin()

            def request(self, method, path, body=None):
                return self.inner.request(method, path, body)

        def runner(argv, **_kwargs):
            if "ps" in argv and "open-webui" in argv:
                return subprocess.CompletedProcess(argv, 0, json.dumps(healthy) + "\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        self.agent.runner = runner
        (self.state / "env").write_text(
            "WEBUI_URL=https://assistant.example.edu\nWEBUI_ADMIN_EMAIL=admin@example.edu\nWEBUI_ADMIN_PASSWORD=secret\n"
        )
        with mock.patch("lib.webui.WebUI", Factory):
            invited = self.agent.dispatch("access.invite", {"email": "ada@example.edu", "name": "Ada"}, session)
        self.assertTrue(invited["password"])
        self.assertEqual(created["base"], "http://127.0.0.1")
        self.assertEqual(created["email"], "admin@example.edu")

        bare = {"Name": "open-webui", "State": "running", "Health": "healthy"}

        def named(argv, **_kwargs):
            if "ps" in argv:
                return subprocess.CompletedProcess(argv, 0, json.dumps(bare) + "\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        self.agent.runner = named
        with self.assertRaises(AgentError) as caught:
            self.agent.dispatch("access.invite", {"email": "bea@example.edu", "name": "Bea"}, session)
        self.assertIn("Chat is not answering yet", str(caught.exception))

    def test_docker_and_journal_follow_do_not_repeat_the_last_line(self):
        session = self.login()
        lines = [
            f"localdesk-docling-1  | 2026-12-04T15:00:{index:02d}.000000000Z line {index}" for index in range(15)
        ]

        def docker(argv, **_kwargs):
            if "--since" in argv:
                body = lines[-1] + "\nlocaldesk-docling-1  | 2026-12-04T15:01:00.000000000Z line new\n"
            else:
                body = "\n".join(lines) + "\n"
            return subprocess.CompletedProcess(argv, 0, body, "")

        self.agent.runner = docker
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/docker" if name == "docker" else None):
            first = self.agent.dispatch("logs.tail", {"service": "speech"}, session)
            self.assertTrue(first["cursor"])
            self.assertTrue(str(first["cursor"]).startswith("since:"))
            self.assertIn("line 14", first["text"])
            second = self.agent.dispatch(
                "logs.tail",
                {"service": "speech", "cursor": first["cursor"], "offset": first["offset"]},
                session,
            )
        self.assertIn("line new", second["text"])
        self.assertNotIn("line 14", second["text"])

        journal = "\n".join(f"2026-12-04T15:00:{index:02d}Z line {index}" for index in range(15))
        journal += "\n-- cursor: s=abc123\n"
        seen = []

        def journal_runner(argv, **_kwargs):
            seen.append(list(argv))
            if "--after-cursor" in argv:
                body = "2026-12-04T15:01:00Z line new\n-- cursor: s=def456\n"
            else:
                body = journal
            return subprocess.CompletedProcess(argv, 0, body, "")

        self.agent.runner = journal_runner
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/journalctl" if name == "journalctl" else None):
            opened = self.agent.dispatch("logs.tail", {"service": "whisper"}, session)
            self.assertEqual(opened["cursor"], "journal:s=abc123")
            followed = self.agent.dispatch(
                "logs.tail",
                {"service": "whisper", "cursor": opened["cursor"], "offset": opened["offset"]},
                session,
            )
        self.assertIn("--after-cursor", seen[-1])
        self.assertIn("s=abc123", seen[-1])
        self.assertIn("line new", followed["text"])
        self.assertNotIn("line 14", followed["text"])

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
        self.assertIn("/var/lib/wingman/imports", admin)
        self.assertNotIn("/var/lib/wingman/import/", admin)
