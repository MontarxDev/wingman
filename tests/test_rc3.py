"""Release-candidate 3 regressions from the field-test rc1/rc2 run."""

import hashlib
import json
import os
import shutil
import smtplib
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.admin.agent import AgentError, AdminAgent
from lib.chatgate import Gate
from lib.compat import rewrite_config
from lib.copilot import create_meeting, save_policy
from lib.render_env import parse_env
from lib.security.controls import totp_code
from lib.security.mail import SmtpError, deliver
from lib.sessions import SessionBook, _token_hash
from lib.setup import install_skillspector
from lib.retrieval import Catalog, annotate_citations
from lib.sources import Store
from lib.supply import restic_environment
from lib.units import stop_command
from lib.webui import WebUIError, citation_filename, push_user_password
from lib.wizard import stop_setup_listener

ROOT = Path(__file__).resolve().parents[1]
SECRET = "JBSWY3DPEHPK3PXP"
NOW = datetime(2026, 10, 22, 15, 0, tzinfo=timezone.utc)


class Result:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def _agent(root: Path, runner=None, execute: bool = False):
    state = root / "state"
    agent = AdminAgent(state, root / "data", root / "install", runner=runner, execute=execute)
    (state / "secrets" / "breakglass.totp").write_text(SECRET + "\n")
    (state / "admin-credentials").write_text("email=admin@example.edu\npassword=correct-horse\n")
    session = agent.dispatch(
        "auth.login",
        {"upn": "admin@example.edu", "password": "correct-horse", "totp": totp_code(SECRET, int(time.time()))},
        None,
    )["session"]
    return agent, session


class UpgradeTests(unittest.TestCase):
    def test_empty_legacy_key_does_not_clear_wingman_groups(self):
        text = rewrite_config(
            "WINGMAN_MODEL_GROUPS=staff,finance\nLOCALDESK_MODEL_GROUPS=\nWINGMAN_AUTH=local\n"
        )
        parsed = parse_env(text)
        self.assertEqual(parsed["WINGMAN_MODEL_GROUPS"], "staff,finance")
        self.assertEqual(parsed["WINGMAN_AUTH"], "local")
        self.assertNotIn("LOCALDESK_MODEL_GROUPS=", text)
        self.assertNotIn("\nWINGMAN_MODEL_GROUPS=\n", "\n" + text)


class SignOutTests(unittest.TestCase):
    def test_mixed_case_session_is_gone_immediately(self):
        folder = Path(tempfile.mkdtemp())
        path = folder / "chat-sessions.json"
        book = SessionBook(path)
        token = "browser-token"
        book.record(token, "ada@example.edu", device="Browser", ip="127.0.0.1", now=NOW)
        data = json.loads(path.read_text())
        data["sessions"][_token_hash(token)]["email"] = "Ada@example.edu"
        path.write_text(json.dumps(data))
        book.revoke_user("ada@example.edu", actor="admin@example.edu", reason="Signed out from the console", now=NOW)
        later = NOW + timedelta(seconds=90)
        settings = {"session_hours": 8, "idle_minutes": 60}
        status, _row = book.accept(token, later, settings, touch=False)
        self.assertNotEqual(status, "ok")
        other = SessionBook(path)
        status, _row = other.accept(token, later, settings, touch=False)
        self.assertNotEqual(status, "ok")
        self.assertNotIn(_token_hash(token), json.loads(path.read_text())["sessions"])


class GatePageTests(unittest.TestCase):
    def test_sign_in_page_loads_without_a_session(self):
        root = Path(tempfile.mkdtemp())
        (root / "access.yaml").write_text("knowledge: {}\n")
        (root / "membership.json").write_text("{}\n")
        gate = Gate(
            upstream="http://127.0.0.1:1",
            policy_path=root / "access.yaml",
            catalog_path=root / "catalog.json",
            membership_path=root / "membership.json",
            secrets_dir=root / "secrets",
            mode="totp",
            sessions_path=root / "runtime" / "chat-sessions.json",
        )
        status, _headers, body = gate.serve("GET", "/", {}, b"", "127.0.0.1")
        self.assertEqual(status, 200)
        self.assertIn(b'id="email"', body)
        self.assertIn(b'id="password"', body)
        self.assertIn(b'id="totp"', body)
        self.assertNotIn(b"Sign-in needs a second factor", body)
        for path in ("/auth", "/auth/app.js", "/auth/app.css"):
            code, _headers, raw = gate.serve("GET", path, {}, b"", "127.0.0.1")
            self.assertEqual(code, 200, path)
            self.assertGreater(len(raw), 10)
        blocked, _headers, raw = gate.serve("POST", "/api/chat/completions", {}, b"{}", "127.0.0.1")
        self.assertEqual(blocked, 401)
        self.assertIn(b"second factor", raw)


class PasswordTests(unittest.TestCase):
    def test_existing_chat_user_is_updated_not_added(self):
        class Client:
            def __init__(self):
                self.calls = []

            def request(self, method, path, payload=None, **kwargs):
                del kwargs
                self.calls.append((method, path, payload))
                if path == "/api/v1/users/all":
                    return [{"id": "u1", "email": "Ada@example.edu", "name": "Ada", "role": "user"}]
                return {}

        client = Client()
        push_user_password(client, "ada@example.edu", "new-secret")
        paths = [path for _method, path, _payload in client.calls]
        self.assertIn("/api/v1/users/u1/update", paths)
        self.assertNotIn("/api/v1/auths/add", paths)
        update = next(payload for _method, path, payload in client.calls if path.endswith("/update"))
        self.assertEqual(update["password"], "new-secret")

    def test_a_failed_chat_update_does_not_save_the_new_secret(self):
        root = Path(tempfile.mkdtemp())
        agent, session = _agent(root, execute=True)
        (root / "state" / "env").write_text('WEBUI_ADMIN_EMAIL="admin@example.edu"\nWEBUI_ADMIN_PASSWORD="correct-horse"\n')

        def hook(email, password):
            del email
            text = (root / "state" / "admin-credentials").read_text()
            self.assertIn("correct-horse", text)
            self.assertNotIn(password, text)
            self.assertIn("correct-horse", (root / "state" / "env").read_text())
            raise AgentError("The chat service was not updated.")

        agent.chat_password = hook
        with self.assertRaises(AgentError) as caught:
            agent.dispatch(
                "account.reset",
                {"email": "admin@example.edu", "confirm": "admin@example.edu", "totp": totp_code(SECRET, int(time.time()))},
                session,
            )
        self.assertNotIn("correct-horse", str(caught.exception))
        self.assertIn("correct-horse", (root / "state" / "admin-credentials").read_text())

    def test_users_all_falls_back_when_it_is_missing(self):
        class Client:
            def request(self, method, path, payload=None, **kwargs):
                del method, payload, kwargs
                if path == "/api/v1/users/all":
                    raise WebUIError(404, "missing", path)
                if path == "/api/v1/users/":
                    return [{"id": "u2", "email": "ada@example.edu", "role": "user"}]
                return {}

        note = push_user_password(Client(), "ada@example.edu", "pw")
        self.assertIn("accepted", note)


class RetentionTests(unittest.TestCase):
    def test_nightly_retention_deletes_postgres_rows(self):
        import scripts.jobs as jobs

        folder = Path(tempfile.mkdtemp())
        previous_state, previous_audit = jobs.STATE, jobs.AUDIT
        jobs.STATE = folder
        jobs.AUDIT = folder / "missing-audit"
        (folder / "env").write_text("WINGMAN_CHAT_RETENTION_DAYS=30\n")
        calls = []

        def run(argv, **kwargs):
            calls.append((list(argv), kwargs.get("input") or ""))
            return Result(returncode=0)

        try:
            self.assertEqual(jobs.retention(run=run), 0)
        finally:
            jobs.STATE, jobs.AUDIT = previous_state, previous_audit
        argv, stdin = calls[0]
        blob = " ".join(argv) + "\n" + stdin
        self.assertIn("DELETE FROM chat", blob)
        self.assertIn("wingman_cutoff", blob)
        self.assertIn("-f", argv)
        self.assertNotIn("-c", argv)
        self.assertNotIn("postgres", blob.lower())

    def test_never_does_not_call_psql(self):
        import scripts.jobs as jobs

        folder = Path(tempfile.mkdtemp())
        previous_state, previous_audit = jobs.STATE, jobs.AUDIT
        jobs.STATE = folder
        jobs.AUDIT = folder / "missing-audit"
        (folder / "env").write_text("WINGMAN_CHAT_RETENTION_DAYS=never\n")
        calls = []

        def run(argv, **kwargs):
            del argv, kwargs
            calls.append(True)
            return Result()

        try:
            self.assertEqual(jobs.retention(run=run), 0)
        finally:
            jobs.STATE, jobs.AUDIT = previous_state, previous_audit
        self.assertEqual(calls, [])


class BackupTests(unittest.TestCase):
    def test_restic_gets_a_home_and_a_failed_restore_is_not_success(self):
        folder = Path(tempfile.mkdtemp())
        env = restic_environment(folder / "restic", "not-printed")
        self.assertTrue(env["HOME"])
        self.assertTrue(Path(env["HOME"]).is_dir())
        self.assertIn("XDG_CACHE_HOME", env)
        self.assertIn("RESTIC_CACHE_DIR", env)
        unit = (ROOT / "supply" / "host" / "wingman-job@.service").read_text()
        self.assertIn("HOME=", unit)
        root = Path(tempfile.mkdtemp())
        bindir = root / "bin"
        bindir.mkdir()
        restic = bindir / "restic"
        restic.write_text("#!/bin/sh\nexit 1\n")
        restic.chmod(0o755)

        def runner(argv, **kwargs):
            del kwargs
            return Result(returncode=1, stdout="Encrypted backup stored in /tmp. The password was not printed.")

        previous = os.environ.get("PATH", "")
        os.environ["PATH"] = str(bindir) + os.pathsep + previous
        try:
            agent, session = _agent(root, runner, execute=True)
            started = agent.dispatch("backups.run", {}, session)
            self.assertEqual(started["state"], "running")
            deadline = time.time() + 5
            payload = {}
            while time.time() < deadline:
                payload = agent.dispatch("jobs.get", {"id": started["job_id"]}, session)
                if payload.get("state") in {"done", "error"}:
                    break
                time.sleep(0.02)
            self.assertEqual(payload.get("state"), "error")
            with self.assertRaises(AgentError):
                agent.backups_restore({"snapshot": "latest", "confirm": "RESTORE"}, "admin@example.edu")
        finally:
            os.environ["PATH"] = previous


class ComposeTests(unittest.TestCase):
    def test_code_runner_kuma_and_clamav_can_start(self):
        text = (ROOT / "compose" / "docker-compose.yml").read_text()
        gate = text.split("  chat-gate:", 1)[1].split("  ingest:", 1)[0]
        self.assertIn("/run/clamav", gate)
        self.assertIn("host.docker.internal", gate)
        runner = text.split("  code-runner:", 1)[1].split("  searxng:", 1)[0]
        self.assertIn("no-new-privileges:false", runner)
        self.assertIn("PYTHONDONTWRITEBYTECODE", runner)
        kuma = text.split("  kuma:", 1)[1].split("  oauth2-kuma:", 1)[0]
        self.assertIn("no-new-privileges:false", kuma)
        proxy = text.split("  oauth2-kuma:", 1)[1].split("  ms365:", 1)[0]
        self.assertIn("OAUTH2_PROXY_SKIP_OIDC_DISCOVERY", proxy)


class SkillTests(unittest.TestCase):
    def test_setup_installs_skillspector_except_on_a_skipped_run(self):
        source = (ROOT / "lib" / "setup.py").read_text()
        self.assertIn("install_skillspector.sh", source)

        def refuse(argv, log):
            del log
            raise AssertionError(argv)

        self.assertFalse(install_skillspector({"e2e": True}, lambda *_args: None, run=refuse))
        self.assertFalse(install_skillspector({"skip_supply": True}, lambda *_args: None, run=refuse))
        calls = []
        self.assertTrue(install_skillspector({}, lambda *_args: None, run=lambda argv, log: calls.append(argv)))
        self.assertIn("install_skillspector.sh", calls[0][1])


class MeetingTests(unittest.TestCase):
    def test_a_typed_transcript_does_not_need_a_recording(self):
        root = Path(tempfile.mkdtemp())
        runtime = root / "runtime"
        save_policy(runtime, {"groups": {"staff": {"meetings": True}}})
        notes = create_meeting(
            runtime,
            {"email": "ada@example.edu", "groups": ["staff"]},
            "notes.txt",
            "",
            "Decision: Keep the lab open",
            NOW,
            gpu=False,
        )
        self.assertEqual(notes["decisions"], ["Keep the lab open"])
        self.assertIn("WhisperX", notes["diarization_reason"])


class ShareTests(unittest.TestCase):
    def test_citation_is_the_file_name_and_smb_creates_the_mount(self):
        self.assertEqual(citation_filename("staff/parking.docx"), "parking.docx")
        catalog = Catalog([{"id": "file-1", "name": "staff / parking.docx"}])
        renamed = annotate_citations({"source": {"id": "file-1", "name": "staff / parking.docx"}}, catalog)
        self.assertEqual(renamed["source"]["name"], "parking.docx")
        folder_only = annotate_citations({"source": {"id": "file-1", "name": "staff"}}, catalog)
        self.assertEqual(folder_only["source"]["name"], "parking.docx")
        state = Path(tempfile.mkdtemp())
        calls = []

        def runner(argv):
            calls.append(list(argv))
            if argv[0] == "mount":
                mountpoint = Path(argv[4])
                if not mountpoint.is_dir():
                    return Result(returncode=32, stderr="mount point does not exist")
                return Result(returncode=0, stdout="mounted")
            return Result(returncode=1, stderr="umount failed")

        store = Store(state, runner=runner, execute=True)
        saved = store.save(
            {
                "name": "Finance share",
                "type": "smb",
                "host": "files.example.edu",
                "share": "Finance",
                "username": "svc-wingman",
                "password": "s3cret-value",
                "groups": "Finance",
            }
        )
        result = store.test(saved["id"])
        self.assertTrue(result["ok"])
        self.assertTrue((state / "sources" / saved["id"] / "remote").is_dir())
        self.assertNotIn("s3cret-value", " ".join(calls[0]))


class MailModeTests(unittest.TestCase):
    def test_security_modes_and_errors_hide_the_password(self):
        secret = "relay-secret-value"

        class Client:
            def __init__(self):
                self.calls = []

            def ehlo(self):
                self.calls.append("ehlo")

            def starttls(self):
                self.calls.append("starttls")

            def login(self, user, password):
                del user, password
                self.calls.append("login")

            def send_message(self, message):
                self.calls.append(message.get_content())

            def quit(self):
                return None

        plain = Client()
        deliver(
            {
                "smtp_host": "mail.example.edu",
                "smtp_port": 587,
                "smtp_security": "none",
                "smtp_from": "wingman@example.edu",
                "smtp_to": "ops@example.edu",
                "smtp_user": "wingman",
            },
            secret,
            "Subject",
            "Body",
            connect=lambda host, port, timeout=15: plain,
        )
        self.assertNotIn("starttls", plain.calls)

        encrypted = Client()
        deliver(
            {
                "smtp_host": "mail.example.edu",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_from": "wingman@example.edu",
                "smtp_to": "ops@example.edu",
            },
            secret,
            "Subject",
            "Body",
            connect=lambda host, port, timeout=15: encrypted,
        )
        self.assertIn("starttls", encrypted.calls)

        def boom(host, port, timeout=15):
            del host, port, timeout
            raise OSError("down " + secret)

        with self.assertRaises(SmtpError) as caught:
            deliver(
                {
                    "smtp_host": "mail.example.edu",
                    "smtp_port": 2525,
                    "smtp_from": "wingman@example.edu",
                    "smtp_to": "ops@example.edu",
                },
                secret,
                "Subject",
                "Body",
                connect=boom,
            )
        self.assertIn("Could not connect", str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))

        class Reject(Client):
            def login(self, user, password):
                del user, password
                raise smtplib.SMTPException("535 authentication failed")

        with self.assertRaises(SmtpError) as caught:
            deliver(
                {
                    "smtp_host": "mail.example.edu",
                    "smtp_port": 587,
                    "smtp_security": "starttls",
                    "smtp_from": "wingman@example.edu",
                    "smtp_to": "ops@example.edu",
                    "smtp_user": "wingman",
                },
                secret,
                "Subject",
                "Body",
                connect=lambda host, port, timeout=15: Reject(),
            )
        self.assertIn("username or password", str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))


class CommandTests(unittest.TestCase):
    def test_status_without_root_has_no_traceback(self):
        proc = subprocess.run(
            [sys.executable, "-m", "lib.cli", "status"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if os.geteuid() == 0:
            self.assertIn("sudo wingman", (ROOT / "lib" / "cli.py").read_text())
        else:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("sudo", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr + proc.stdout)
        help_proc = subprocess.run(
            [sys.executable, "-m", "lib.cli", "help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0)
        self.assertNotIn("Traceback", help_proc.stderr)

    def test_purge_stops_the_admin_agent(self):
        self.assertIn("wingman-admin-agent.service", stop_command())
        prerm = (ROOT / "packaging" / "prerm").read_text()
        postrm = (ROOT / "packaging" / "postrm").read_text()
        self.assertIn("wingman-admin-agent.service", prerm)
        self.assertIn("wingman-admin-agent.service", postrm)
        self.assertIn('[[ "${1:-}" == "remove" ]]', prerm)
        self.assertIn("stop_units", (ROOT / "lib" / "cli.py").read_text())

    def test_deb_flag_is_parsed_before_root(self):
        script = ROOT / "install.sh"
        missing = subprocess.run(["bash", str(script), "--deb"], capture_output=True, text=True, check=False)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("package file", missing.stderr.lower())
        self.assertIn("That package file was not found.", script.read_text())


class WizardStopTests(unittest.TestCase):
    def test_setup_disables_the_listener_and_exits(self):
        calls = []

        def run(argv, **kwargs):
            del kwargs
            calls.append(list(argv))

        left = {}
        stop_setup_listener(server=None, run=run, leave=lambda code: left.setdefault("code", code))
        self.assertEqual(calls[0][:2], ["systemctl", "disable"])
        self.assertNotIn("--now", calls[0])
        self.assertIn("wingman-setup.service", calls[0])
        self.assertEqual(left["code"], 0)


class PackageTests(unittest.TestCase):
    def test_two_builds_with_the_same_epoch_match(self):
        if shutil.which("dpkg-deb") is None:
            self.skipTest("dpkg-deb is not installed")
        env = os.environ.copy()
        env["SOURCE_DATE_EPOCH"] = "1700000000"
        env.pop("WINGMAN_GPG_FINGERPRINT", None)
        env.pop("LOCALDESK_GPG_FINGERPRINT", None)
        first = subprocess.run(["bash", "packaging/build-deb.sh"], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(first.returncode, 0, first.stderr)
        version = (ROOT / "VERSION").read_text().strip()
        deb = ROOT / "dist" / f"wingman_{version}_amd64.deb"
        one = hashlib.sha256(deb.read_bytes()).hexdigest()
        second = subprocess.run(["bash", "packaging/build-deb.sh"], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(second.returncode, 0, second.stderr)
        two = hashlib.sha256(deb.read_bytes()).hexdigest()
        self.assertEqual(one, two)


if __name__ == "__main__":
    unittest.main()
