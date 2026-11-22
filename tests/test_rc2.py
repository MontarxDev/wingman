"""Release-candidate 2: password reset, chat deletion, mail, and the versioned installer."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.admin.agent import AUDITOR_GROUP, HELPDESK_GROUP, AgentError, AdminAgent, sign_assertion
from lib.security.accounts import ENTRA_NOTE, classify, first_dn, interpret_ldap_reset, ldap_password_plan
from lib.security.chats import DELETE_OLD, psql_argv
from lib.security.controls import alerts_for, totp_code
from lib.security.mail import SmtpError, deliver, write_alert_config

ROOT = Path(__file__).resolve().parents[1]
SECRET = "JBSWY3DPEHPK3PXP"


class Result:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def _agent(root: Path, runner=None, execute: bool = False) -> tuple[AdminAgent, str]:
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


_CODE_OFFSETS = (0, -30, 30, -60, 60)
_CODE_STEP = {"n": 0}


def _code() -> str:
    offset = _CODE_OFFSETS[_CODE_STEP["n"] % len(_CODE_OFFSETS)]
    _CODE_STEP["n"] += 1
    return totp_code(SECRET, int(time.time()) + offset)


class AccountTests(unittest.TestCase):
    def test_classification_keeps_break_glass_local(self):
        self.assertEqual(classify("admin@example.edu", "entra", {"admin@example.edu"}), "local")
        self.assertEqual(classify("ada@example.edu", "entra", {"admin@example.edu"}), "entra")
        self.assertEqual(classify("ada@example.edu", "ldap", set()), "ldap")
        self.assertEqual(classify("ada@example.edu", "local", set()), "local")

    def test_ldap_refusal_is_not_success_and_the_password_stays_off_the_command(self):
        root = Path(tempfile.mkdtemp())
        calls = []

        def runner(argv, **kwargs):
            del kwargs
            calls.append(list(argv))
            if argv[0] == "ldapsearch":
                return Result("dn: CN=Ada,OU=People,DC=example,DC=edu\nmail: ada@example.edu\n")
            return Result(stderr="Insufficient access", returncode=50)

        agent, session = _agent(root, runner, execute=True)
        (root / "state" / "env").write_text(
            "\n".join(
                [
                    'ENABLE_LDAP="true"',
                    'LDAP_SERVER_HOST="dc.example.edu"',
                    'LDAP_APP_DN="CN=svc,DC=example,DC=edu"',
                    'LDAP_APP_PASSWORD="SecretBind"',
                    'LDAP_SEARCH_BASE="DC=example,DC=edu"',
                    "",
                ]
            )
        )
        reset = agent.dispatch(
            "account.reset",
            {"email": "ada@example.edu", "confirm": "ada@example.edu", "totp": _code()},
            session,
        )
        self.assertFalse(reset["changed"])
        self.assertNotIn("password", reset)
        self.assertIn("did not permit", reset["note"])
        self.assertEqual((root / "state" / "secrets" / "totp" / "ada@example.edu").read_text().strip(), reset["totp_secret"])
        blob = json.dumps(calls)
        self.assertNotIn("SecretBind", blob)
        self.assertNotIn(reset["totp_secret"], blob)
        self.assertTrue(any(part == "ldappasswd" for argv in calls for part in argv))
        audit = "".join(path.read_text() for path in (root / "data" / "audit").glob("*.jsonl"))
        self.assertNotIn("SecretBind", audit)
        self.assertNotIn(reset["totp_secret"], audit)

    def test_ldap_success_returns_the_password_only_in_the_result(self):
        root = Path(tempfile.mkdtemp())
        calls = []

        def runner(argv, **kwargs):
            del kwargs
            calls.append(list(argv))
            if argv[0] == "ldapsearch":
                return Result("dn: CN=Ada,OU=People,DC=example,DC=edu\n")
            return Result(returncode=0)

        agent, session = _agent(root, runner, execute=True)
        (root / "state" / "env").write_text(
            'ENABLE_LDAP="true"\nLDAP_SERVER_HOST="dc.example.edu"\nLDAP_APP_DN="CN=svc,DC=example,DC=edu"\nLDAP_APP_PASSWORD="SecretBind"\nLDAP_SEARCH_BASE="DC=example,DC=edu"\n'
        )
        reset = agent.dispatch(
            "account.reset",
            {"email": "ada@example.edu", "confirm": "ada@example.edu", "totp": _code()},
            session,
        )
        self.assertTrue(reset["changed"])
        self.assertTrue(reset["password"])
        blob = json.dumps(calls)
        self.assertNotIn(reset["password"], blob)
        self.assertNotIn("SecretBind", blob)
        self.assertIn("{bind_file}", json.dumps(ldap_password_plan({"LDAP_SERVER_HOST": "dc.example.edu", "LDAP_APP_DN": "CN=svc"}, "CN=Ada")))
        self.assertEqual(interpret_ldap_reset(0, ""), "changed")
        self.assertEqual(interpret_ldap_reset(50, "unwilling to perform"), "refused")
        self.assertEqual(first_dn("dn: CN=Ada,DC=example,DC=edu\n"), "CN=Ada,DC=example,DC=edu")

    def test_local_reset_updates_the_console_secret_and_entra_does_not(self):
        root = Path(tempfile.mkdtemp())
        agent, session = _agent(root, execute=False)
        reset = agent.dispatch(
            "account.reset",
            {"email": "admin@example.edu", "confirm": "admin@example.edu", "totp": _code()},
            session,
        )
        self.assertEqual(reset["kind"], "local")
        self.assertIn("password=" + reset["password"], (root / "state" / "admin-credentials").read_text())
        self.assertEqual((root / "state" / "secrets" / "breakglass.totp").read_text().strip(), reset["totp_secret"])
        self.assertEqual(stat.S_IMODE((root / "state" / "secrets" / "breakglass.totp").stat().st_mode), 0o600)
        audit = "".join(path.read_text() for path in (root / "data" / "audit").glob("*.jsonl"))
        self.assertNotIn(reset["password"], audit)
        self.assertNotIn(reset["totp_secret"], audit)

    def test_entra_reset_does_not_invent_a_password(self):
        root = Path(tempfile.mkdtemp())
        agent, session = _agent(root, execute=False)
        (root / "state" / "env").write_text('ENABLE_OAUTH_SIGNUP="true"\n')
        directed = agent.dispatch(
            "account.reset",
            {"email": "ada@example.edu", "confirm": "ada@example.edu", "totp": _code()},
            session,
        )
        self.assertEqual(directed["kind"], "entra")
        self.assertNotIn("password", directed)
        self.assertIn("Entra", directed["note"])
        self.assertEqual(directed["note"], ENTRA_NOTE)
        audit = "".join(path.read_text() for path in (root / "data" / "audit").glob("*.jsonl"))
        self.assertNotIn("password=", audit)

    def test_auditor_and_helpdesk_cannot_reset_or_purge(self):
        root = Path(tempfile.mkdtemp())
        agent, _session = _agent(root)
        key = b"k" * 32
        (root / "state" / "secrets" / "admin-oidc.key").write_bytes(key)
        (root / "state" / "secrets" / "totp").mkdir(parents=True, exist_ok=True)
        (root / "state" / "secrets" / "totp" / "help@example.edu.totp").write_text(SECRET + "\n")
        for upn, group in (("audit@example.edu", AUDITOR_GROUP), ("help@example.edu", HELPDESK_GROUP)):
            assertion = sign_assertion(
                {"upn": upn, "groups": [group], "amr": ["mfa"], "exp": time.time() + 60},
                key,
            )
            session = agent.dispatch("auth.login", {"assertion": assertion}, None)["session"]
            with self.assertRaises(AgentError) as refused:
                agent.dispatch(
                    "account.reset",
                    {"email": "ada@example.edu", "confirm": "ada@example.edu", "totp": _code()},
                    session,
                )
            self.assertIn("not available", str(refused.exception).lower())
            with self.assertRaises(AgentError):
                agent.dispatch("privacy.purge", {"confirm": "PURGE", "totp": _code()}, session)


class ChatDeletionTests(unittest.TestCase):
    def test_erase_prepares_sql_without_running_it_until_allowed(self):
        root = Path(tempfile.mkdtemp())
        calls = []

        def runner(argv, **kwargs):
            del kwargs
            calls.append(list(argv))
            if any(part == "ERROR" or "SECRET-CHAT-TEXT" in part for part in argv):
                return Result(stderr="ERROR: SECRET-CHAT-TEXT", returncode=1)
            return Result(stdout="DELETE 1")

        agent, session = _agent(root, runner, execute=False)
        (root / "state" / "chat-index.json").write_text(
            json.dumps(
                [
                    {"id": "chat-1", "user": "ada@example.edu", "text": "SECRET-CHAT-TEXT"},
                    {"id": "chat-2", "user": "bea@example.edu"},
                ]
            )
        )
        erased = agent.dispatch(
            "privacy.erase",
            {"email": "ada@example.edu", "confirm": "ada@example.edu", "reason": "Left the department", "totp": _code()},
            session,
        )
        self.assertIn("Postgres", erased["note"])
        self.assertNotIn("statement", erased)
        self.assertFalse(erased["deleted"])
        self.assertEqual(erased["removed"], ["chat-1"])
        self.assertEqual(calls, [])
        agent.execute = True
        (root / "state" / "chat-index.json").write_text(json.dumps([{"id": "chat-1", "user": "ada@example.edu"}]))
        ran = agent.dispatch(
            "privacy.erase",
            {"email": "ada@example.edu", "confirm": "ada@example.edu", "reason": "Left the department", "totp": _code()},
            session,
        )
        self.assertTrue(ran["deleted"])
        blob = json.dumps(calls)
        self.assertIn("psql", blob)
        self.assertIn("wingman_email=ada@example.edu", blob)
        self.assertIn("localdesk", blob)
        self.assertNotIn("SECRET-CHAT-TEXT", blob)
        self.assertNotIn("POSTGRES_PASSWORD", blob)

    def test_purge_never_deletes_nothing_and_holds_are_variables(self):
        root = Path(tempfile.mkdtemp())
        calls = []

        def runner(argv, **kwargs):
            calls.append(list(argv) + [kwargs.get("input") or ""])
            return Result(stdout="DELETE 2")

        agent, session = _agent(root, runner, execute=True)
        (root / "state" / "env").write_text('WINGMAN_CHAT_RETENTION_DAYS="never"\n')
        (root / "state" / "holds.json").write_text(json.dumps({"holds": {"ada@example.edu": {"reason": "matter"}}}) + "\n")
        skipped = agent.dispatch("privacy.purge", {"confirm": "PURGE", "totp": _code()}, session)
        self.assertFalse(skipped["deleted"])
        self.assertIn("ada@example.edu", skipped["holds"])
        self.assertEqual(calls, [])
        (root / "state" / "env").write_text('WINGMAN_CHAT_RETENTION_DAYS="30"\n')
        purged = agent.dispatch("privacy.purge", {"confirm": "PURGE", "totp": _code()}, session)
        self.assertTrue(purged["deleted"])
        blob = json.dumps(calls)
        self.assertIn("wingman_holds=ada@example.edu", blob)
        self.assertIn(":'wingman_cutoff'", DELETE_OLD)
        self.assertIn(":'wingman_holds'", blob)
        with self.assertRaises(ValueError):
            psql_argv("select 1", {"bad-name": "x"})

    def test_a_database_error_does_not_echo_chat_text(self):
        root = Path(tempfile.mkdtemp())

        def runner(argv, **kwargs):
            del argv, kwargs
            return Result(stderr="ERROR: SECRET-CHAT-TEXT", returncode=1)

        agent, session = _agent(root, runner, execute=True)
        with self.assertRaises(AgentError) as refused:
            agent.dispatch(
                "privacy.erase",
                {"email": "ada@example.edu", "confirm": "ada@example.edu", "reason": "Left the department", "totp": _code()},
                session,
            )
        self.assertNotIn("SECRET-CHAT-TEXT", str(refused.exception))


class MailTests(unittest.TestCase):
    def test_deliver_hands_the_message_to_the_relay_without_the_password(self):
        sent = []

        class Client:
            def __init__(self, host, port, timeout=15):
                self.host = host
                self.port = port

            def ehlo(self):
                return None

            def starttls(self):
                return None

            def login(self, user, password):
                self.password = password

            def send_message(self, message: EmailMessage):
                sent.append(message)

            def quit(self):
                return None

        deliver(
            {"smtp_host": "mail.example.edu", "smtp_port": 587, "smtp_from": "wingman@example.edu", "smtp_to": "ops@example.edu", "smtp_user": "wingman"},
            "relay-secret-value",
            "Example University: av-detection",
            "Example University: av-detection",
            connect=Client,
        )
        self.assertEqual(sent[0]["Subject"], "Example University: av-detection")
        self.assertNotIn("relay-secret-value", sent[0].get_content())

        def boom(host, port, timeout=15):
            del host, port, timeout
            raise OSError("auth failed for relay-secret-value")

        with self.assertRaises(SmtpError) as refused:
            deliver(
                {"smtp_host": "mail.example.edu", "smtp_port": 587, "smtp_from": "a@example.edu", "smtp_to": "b@example.edu", "smtp_user": "wingman"},
                "relay-secret-value",
                "subject",
                "body",
                connect=boom,
            )
        self.assertNotIn("relay-secret-value", str(refused.exception))

    def test_a_test_alert_does_not_open_mail_until_the_agent_is_allowed(self):
        root = Path(tempfile.mkdtemp())
        opened = []

        def connect(host, port, timeout=15):
            del host, port, timeout
            opened.append("opened")
            raise AssertionError("socket")

        agent, session = _agent(root, execute=False)
        agent.mail_connect = connect
        (root / "state" / "alerts.json").write_text(
            json.dumps(
                {
                    "channel": "smtp",
                    "smtp_host": "mail.example.edu",
                    "smtp_port": 587,
                    "smtp_from": "wingman@example.edu",
                    "smtp_to": "ops@example.edu",
                    "smtp_user": "wingman",
                }
            )
        )
        (root / "state" / "secrets" / "smtp.password").write_text("relay-secret-value\n")
        tested = agent.dispatch("alerts.test", {}, session)
        self.assertEqual(opened, [])
        self.assertIn("outbox", tested["note"])
        outbox = (root / "state" / "alert-outbox.jsonl").read_text()
        self.assertNotIn("relay-secret-value", outbox)
        self.assertNotIn("smtp", outbox.lower())
        agent.execute = True

        class Client:
            def __init__(self, host, port, timeout=15):
                opened.append(host)

            def ehlo(self):
                return None

            def starttls(self):
                return None

            def login(self, user, password):
                self.password = password

            def send_message(self, message):
                opened.append(message.get_content())

            def quit(self):
                return None

        agent.mail_connect = Client
        agent.dispatch("alerts.test", {}, session)
        self.assertIn("mail.example.edu", opened)
        self.assertTrue(any("relay-secret-value" not in item for item in opened))
        self.assertFalse(any("relay-secret-value" in item for item in opened if item != "mail.example.edu"))

    def test_operational_alerts_are_sent_once_and_a_relay_failure_does_not_fail_health(self):
        root = Path(tempfile.mkdtemp())
        sent = []

        class Client:
            def __init__(self, host, port, timeout=15):
                del host, port, timeout

            def ehlo(self):
                return None

            def starttls(self):
                return None

            def login(self, user, password):
                del user, password

            def send_message(self, message):
                sent.append(message.get_content())

            def quit(self):
                return None

        agent, session = _agent(root, execute=True)
        agent.mail_connect = Client
        write_alert_config(
            root / "state",
            {
                "alert_channel": "smtp",
                "smtp_host": "mail.example.edu",
                "smtp_port": "587",
                "smtp_from": "wingman@example.edu",
                "smtp_to": "ops@example.edu",
                "smtp_user": "wingman",
                "smtp_password": "relay-secret-value",
            },
        )
        self.assertNotIn("relay-secret-value", (root / "state" / "alerts.json").read_text())
        self.assertEqual((root / "state" / "secrets" / "smtp.password").read_text().strip(), "relay-secret-value")
        labels = ["av-detection", "failed-logins", "disk", "service-down", "cert-expiry", "backup-failed"]
        self.assertTrue(set(labels).issubset(set(alerts_for({
            "av_detection": True,
            "failed_logins": 10,
            "disk_percent": 90,
            "service_down": True,
            "cert_days": 5,
            "backup_failed": True,
        }))))
        agent._deliver_labels(labels)
        self.assertEqual(len(sent), 1)
        self.assertNotIn("relay-secret-value", sent[0])
        for label in labels:
            self.assertIn(label, sent[0])
        agent._deliver_labels(labels)
        self.assertEqual(len(sent), 1)
        saved = agent.dispatch(
            "alerts.save",
            {
                "channel": "smtp",
                "smtp_host": "mail.example.edu",
                "smtp_port": "587",
                "smtp_from": "wingman@example.edu",
                "smtp_to": "ops@example.edu",
                "smtp_user": "wingman",
                "smtp_password": "",
                "confirm": "SAVE",
                "totp": _code(),
            },
            session,
        )
        self.assertNotIn("relay-secret-value", json.dumps(saved))
        self.assertTrue(saved["smtp_password_set"])

        def boom(host, port, timeout=15):
            del host, port, timeout
            raise OSError("down relay-secret-value")

        agent.mail_connect = boom
        sent_path = root / "state" / "alert-sent.json"
        if sent_path.exists():
            sent_path.unlink()
        (root / "data" / "quarantine" / "hit.bin").write_bytes(b"x")
        health = agent.dispatch("health", {}, session)
        self.assertIn("av-detection", health["alerts"])

    def test_a_failed_backup_is_an_alert(self):
        root = Path(tempfile.mkdtemp())
        bindir = root / "bin"
        bindir.mkdir()
        restic = bindir / "restic"
        restic.write_text("#!/bin/sh\nexit 0\n")
        restic.chmod(0o755)
        sent = []

        def runner(argv, **kwargs):
            del argv, kwargs
            return Result(stdout="not stored")

        class Client:
            def __init__(self, host, port, timeout=15):
                del host, port, timeout

            def ehlo(self):
                return None

            def starttls(self):
                return None

            def login(self, user, password):
                del user, password

            def send_message(self, message):
                sent.append(message.get_content())

            def quit(self):
                return None

        agent, session = _agent(root, runner, execute=True)
        agent.mail_connect = Client
        write_alert_config(
            root / "state",
            {
                "alert_channel": "smtp",
                "smtp_host": "mail.example.edu",
                "smtp_from": "wingman@example.edu",
                "smtp_to": "ops@example.edu",
                "smtp_password": "relay-secret-value",
            },
        )
        previous = os.environ.get("PATH", "")
        os.environ["PATH"] = str(bindir) + os.pathsep + previous
        try:
            started = agent.dispatch("backups.run", {}, session)
            self.assertEqual(started["state"], "running")
            deadline = time.time() + 5
            payload = {}
            while time.time() < deadline:
                payload = agent.dispatch("jobs.get", {"id": started["job_id"]}, session)
                if payload.get("state") in {"done", "error"}:
                    break
                time.sleep(0.02)
        finally:
            os.environ["PATH"] = previous
        self.assertEqual(payload.get("state"), "error")
        self.assertIn("did not finish", payload.get("error", "").lower())
        self.assertTrue(any("backup-failed" in item for item in sent))
        self.assertFalse(any("relay-secret-value" in item for item in sent))


class InstallerFlagTests(unittest.TestCase):
    def test_version_flag_rejects_a_bad_ref_before_root_and_documents_the_branch(self):
        script = ROOT / "install.sh"
        bad = subprocess.run(["bash", str(script), "--version", "../x"], capture_output=True, text=True, check=False)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("tag", bad.stderr.lower())
        self.assertIn("branch", bad.stderr.lower())
        empty = subprocess.run(["bash", str(script), "--version"], capture_output=True, text=True, check=False)
        self.assertNotEqual(empty.returncode, 0)
        self.assertIn("tag or branch", empty.stderr.lower())
        folder = Path(tempfile.mkdtemp())
        bindir = folder / "bin"
        bindir.mkdir()
        git = bindir / "git"
        git.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOME/git-args\"\nexit 99\n")
        git.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        env["HOME"] = str(folder)
        good = subprocess.run(
            ["bash", str(script), "--version", "1.0.0-rc2"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        recorded = folder / "git-args"
        if os.geteuid() != 0:
            self.assertIn("run as root", good.stderr.lower())
            self.assertFalse(recorded.exists())
        else:
            self.assertIn("--branch", recorded.read_text())
            self.assertIn("1.0.0-rc2", recorded.read_text())
        docs = (ROOT / "docs" / "QUICKSTART.md").read_text()
        self.assertNotIn("--version cursor/localdesk-installer-4185", docs)
        self.assertNotIn("404", docs)
        matrix = (ROOT / "docs" / "requirements-matrix.md").read_text()
        self.assertIn("# Requirements matrix for 1.0.2", matrix)
        self.assertIn("account.reset", matrix)
        self.assertIn("Speaker labels", matrix.split("## Not done", 1)[1])
        self.assertNotIn("Send alert email", matrix.split("## Not done", 1)[1])


if __name__ == "__main__":
    unittest.main()
