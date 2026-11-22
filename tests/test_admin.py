"""Admin console: allowlisted agent, confirmations, and the page behind Caddy."""

import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.admin.agent import ADMIN_GROUP, AgentError, AdminAgent, sign_assertion
from lib.admin.helptext import help_catalog
from lib.admin.web import AdminHandler
from lib.render_env import render_caddy
from lib.security.controls import totp_code

ROOT = Path(__file__).resolve().parents[1]


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, capture_output=True, text=True, check=False, **kwargs):
        del kwargs
        self.calls.append(list(argv))
        if any(not isinstance(part, str) for part in argv):
            raise AssertionError(argv)
        return "ok"


class AdminTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.data = self.root / "data"
        self.install = self.root / "install"
        (self.install / "supply").mkdir(parents=True)
        (self.install / "policy").mkdir()
        (self.install / "docs").mkdir()
        (self.install / "policy" / "retention.md").write_text("keep the audit log\n")
        self.runner = Recorder()
        self.agent = AdminAgent(self.state, self.data, self.install, runner=self.runner, execute=False)
        secret = "JBSWY3DPEHPK3PXP"
        (self.state / "secrets" / "breakglass.totp").write_text(secret + "\n")
        (self.state / "admin-credentials").write_text("email=admin@example.edu\npassword=correct-horse\n")
        self.secret = secret

    def tearDown(self):
        self.tmp.cleanup()

    def login(self, upn="admin@example.edu", password="correct-horse"):
        code = totp_code(self.secret, int(time.time()))
        return self.agent.dispatch("auth.login", {"upn": upn, "password": password, "totp": code}, None)

    def test_unknown_command_and_bad_token_are_audited(self):
        with self.assertRaises(AgentError):
            self.agent.dispatch("bash -c echo", {}, None)
        refused = self.agent.handle({"token": "nope", "command": "health"})
        self.assertFalse(refused["ok"])
        events = [row["event"] for row in self.agent._events()]
        self.assertIn("admin.denied", events)

    def test_break_glass_requires_admin_group_and_mfa(self):
        opened = self.login()
        self.assertIn(ADMIN_GROUP, opened["groups"])
        key = b"k" * 32
        (self.state / "secrets" / "admin-oidc.key").write_bytes(key)
        user = sign_assertion(
            {"upn": "person@example.edu", "groups": ["Wingman-Users"], "amr": ["mfa"], "exp": time.time() + 60},
            key,
        )
        with self.assertRaises(AgentError):
            self.agent.dispatch("auth.login", {"assertion": user}, None)
        plain = sign_assertion(
            {"upn": "boss@example.edu", "groups": [ADMIN_GROUP], "amr": ["pwd"], "exp": time.time() + 60},
            key,
        )
        with self.assertRaises(AgentError):
            self.agent.dispatch("auth.login", {"assertion": plain}, None)
        good = sign_assertion(
            {"upn": "boss@example.edu", "groups": [ADMIN_GROUP], "amr": ["pwd", "mfa"], "exp": time.time() + 60},
            key,
        )
        issued = self.agent.dispatch("auth.login", {"assertion": good}, None)
        self.assertEqual(issued["upn"], "boss@example.edu")

    def test_destructive_actions_need_the_typed_phrase_and_are_audited(self):
        session = self.login()["session"]
        sample = self.agent.quarantine / "sample.txt"
        sample.write_text("blocked")
        (self.agent.quarantine / "sample.txt.json").write_text('{"reason":"malware"}\n')
        with self.assertRaises(AgentError):
            self.agent.dispatch("av.delete", {"name": "sample.txt", "password": "secret"}, session)
        self.assertTrue(sample.exists())
        self.agent.dispatch("av.delete", {"name": "sample.txt", "confirm": "sample.txt", "totp": totp_code(self.secret, int(time.time()))}, session)
        self.assertFalse(sample.exists())
        self.assertFalse((self.agent.quarantine / "sample.txt.json").exists())
        other = self.agent.quarantine / "other.txt"
        other.write_text("blocked")
        (self.agent.quarantine / "other.txt.json").write_text("{}\n")
        restored = self.agent.dispatch("av.restore", {"name": "other.txt", "confirm": "other.txt", "totp": totp_code(self.secret, int(time.time()) - 30)}, session)
        self.assertTrue(Path(restored["restored"]).is_file())
        self.assertFalse((self.agent.quarantine / "other.txt.json").exists())
        text = "".join(path.read_text() for path in self.agent.audit.glob("*.jsonl"))
        self.assertNotIn("secret", text)
        self.assertIn("admin.av.delete", text)
        self.assertIn("[redacted]", text)
        self.agent.dispatch("health", {}, session)
        self.assertIn("admin.health", text + "".join(path.read_text() for path in self.agent.audit.glob("*.jsonl")))

    def test_logout_and_revoke_drop_the_session(self):
        first = self.login()["session"]
        later = int(time.time()) + 60
        with patch("lib.admin.agent.time.time", return_value=later), patch("tests.test_admin.time.time", return_value=later):
            second = self.login()["session"]
        rows = self.agent.dispatch("sessions.list", {}, first)["sessions"]
        self.assertEqual(len(rows), 2)
        book = json.loads((self.agent.state / "admin-sessions.json").read_text())
        handle = book[second]["handle"]
        self.assertNotEqual(handle, second)
        self.assertIn(handle, [row["id"] for row in rows])
        self.assertNotIn(second, [row["id"] for row in rows])
        with self.assertRaises(AgentError):
            self.agent.dispatch("sessions.revoke", {"id": handle}, first)
        self.agent.dispatch("sessions.revoke", {"id": handle, "confirm": handle, "totp": totp_code(self.secret, int(time.time()))}, first)
        self.agent.dispatch("auth.logout", {}, first)
        with self.assertRaises(AgentError):
            self.agent.dispatch("health", {}, first)
        with self.assertRaises(AgentError):
            self.agent.dispatch("health", {}, second)

    def test_access_is_deny_by_default_and_settings_reject_a_short_audit(self):
        session = self.login()["session"]
        self.agent.dispatch(
            "access.save",
            {
                "confirm": "SAVE",
                "totp": totp_code(self.secret, int(time.time())),
                "knowledge": {"Admissions": {"allow_groups": ["Admissions Staff"], "deny_groups": ["Guests"]}},
            },
            session,
        )
        nobody = self.agent.dispatch("access.check", {"upn": "guest@example.edu"}, session)
        self.assertEqual(nobody["visible"], [])
        self.assertIn("Admissions", nobody["hidden"])
        (self.state / "identity-snapshot.json").write_text(
            json.dumps([{"upn": "ada@example.edu", "groups": ["Admissions Staff"]}])
        )
        ada = self.agent.dispatch("access.check", {"upn": "ada@example.edu"}, session)
        self.assertEqual(ada["visible"], ["Admissions"])
        with self.assertRaises(AgentError):
            self.agent.dispatch(
                "settings.save",
                {"confirm": "SAVE", "audit_retention_years": "0", "chat_retention_days": "365"},
                session,
            )
        with self.assertRaises(AgentError):
            self.agent.dispatch("holds.place", {"target": "ada@example.edu", "reason": ""}, session)
        self.agent.dispatch("holds.place", {"target": "ada@example.edu", "reason": "litigation", "totp": totp_code(self.secret, int(time.time()) - 30)}, session)
        with self.assertRaises(AgentError):
            self.agent.dispatch("holds.release", {"target": "ada@example.edu", "reason": "closed"}, session)

    def test_evidence_pack_and_log_names_and_allowlisted_argv(self):
        session = self.login()["session"]
        pack = self.agent.dispatch("evidence.build", {}, session)
        self.assertTrue(Path(pack["path"]).is_file())
        self.assertEqual(len(pack["sha256"]), 64)
        with self.assertRaises(AgentError):
            self.agent.dispatch("logs.tail", {"service": "bash"}, session)
        from lib.models import find_candidate

        pins = dict(find_candidate("qwen2.5:0.5b").files)
        pin = pins["ollama-model"]
        manifest = json.dumps(
            {
                "layers": [
                    {"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + pins["ollama-model"]},
                    {"mediaType": "application/vnd.ollama.image.template", "digest": "sha256:" + pins["ollama-template"]},
                    {"mediaType": "application/vnd.ollama.image.system", "digest": "sha256:" + pins["ollama-system"]},
                ]
            }
        )

        class Honest(Recorder):
            def __call__(self, argv, capture_output=True, text=True, check=False, **kwargs):
                del capture_output, text, check, kwargs
                self.calls.append(list(argv))
                if "cat" in argv:
                    return manifest
                if "sha256sum" in argv:
                    return pin + "  blob\n"
                return "ok"

        honest = Honest()
        live = AdminAgent(self.state, self.data, self.install, runner=honest, execute=True)
        started = live.dispatch(
            "models.install",
            {"name": "qwen2.5:0.5b", "confirm": "qwen2.5:0.5b", "totp": totp_code(self.secret, int(time.time()))},
            session,
        )
        deadline = time.time() + 5
        job = {}
        while time.time() < deadline:
            record = self.state / "runtime" / "jobs" / f"{started['job_id']}.json"
            if record.is_file():
                job = json.loads(record.read_text())
                if job.get("state") in {"done", "error"}:
                    break
            time.sleep(0.02)
        self.assertEqual(job.get("state"), "done", job.get("error"))
        pull = live._compose_argv("exec", "-T", "ollama", "ollama", "pull", "qwen2.5:0.5b")
        self.assertEqual(honest.calls[0], pull)
        self.assertIsInstance(honest.calls[0], list)
        for call in honest.calls:
            self.assertEqual(call[0], "docker")
            self.assertNotIn("bash", call)
            self.assertNotIn("sh", call)
            self.assertIn("ollama", call)

    def test_eicar_is_quarantined_when_clamscan_exists(self):
        if shutil.which("clamscan") is None:
            self.skipTest("clamscan is not installed")
        session = self.login()["session"]
        result = self.agent.dispatch("av.eicar", {}, session)
        self.assertTrue(result["blocked"])
        names = [path.name for path in self.agent.quarantine.iterdir()]
        self.assertTrue(any(name.startswith(tuple("0123456789")) and "eicar" in name for name in names))

    def test_audit_search_who_and_chain(self):
        session = self.login()["session"]
        from lib.security.auditlog import append_event

        append_event(self.agent.audit, "doc.read", {"actor": "ada@example.edu", "object": "handbook.pdf", "outcome": "ok"})
        found = self.agent.dispatch("audit.search", {"user": "ada@example.edu", "document": "handbook.pdf"}, session)
        self.assertEqual(found["count"], 1)
        who = self.agent.dispatch("audit.who", {"document": "handbook.pdf"}, session)
        self.assertTrue(any(row.get("actor") == "ada@example.edu" for row in who["events"]))
        csv_text = self.agent.dispatch("audit.csv", {"document": "handbook.pdf"}, session)["csv"]
        self.assertIn("handbook.pdf", csv_text)
        self.assertIn("ada@example.edu", csv_text)
        verified = self.agent.dispatch("audit.verify", {}, session)
        self.assertTrue(verified["ok"])

    def test_pages_name_help_and_caddy_routes_only_the_console(self):
        html = (ROOT / "share" / "admin" / "index.html").read_text()
        script = (ROOT / "share" / "admin" / "app.js").read_text()
        style = (ROOT / "share" / "admin" / "app.css").read_text()
        self.assertNotIn("innerHTML", html + script)
        self.assertNotIn("<style", html)
        self.assertNotIn("<script>", html)
        ids = set(re.findall(r'data-help="([^"]+)"', html + script))
        catalog = {row["id"]: row for row in help_catalog()}
        missing = sorted(ids - set(catalog))
        self.assertEqual(missing, [])
        for item_id in ids:
            row = catalog[item_id]
            self.assertGreaterEqual(len(row["pros"]), 2)
            self.assertGreaterEqual(len(row["cons"]), 2)
            for line in row["pros"] + row["cons"]:
                self.assertGreaterEqual(len(line.split()), 4)
        web = (ROOT / "lib" / "admin" / "web.py").read_text()
        self.assertNotIn("subprocess", web)
        self.assertNotIn("docker.sock", web)
        self.assertNotIn("shell=True", (ROOT / "lib" / "admin" / "agent.py").read_text())
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertNotIn("docker.sock", compose)
        block = compose.split("\n  admin:\n", 1)[1].split("\n  db:\n", 1)[0]
        self.assertNotIn("ports:", block)
        self.assertIn("admin-agent.token", block)
        self.assertNotIn("<style", style)
        for env in ({}, {"WINGMAN_DOMAIN": "assistant.example.edu", "WEBUI_ADMIN_EMAIL": "a@b.co"}):
            caddy = render_caddy(env)
            self.assertIn("@wingman_admin path /admin /admin/", caddy)
            self.assertIn("reverse_proxy admin:8080", caddy)
            self.assertIn("reverse_proxy chat-gate:8080", caddy)
            self.assertIn("admin off", caddy)

    def test_web_forwards_only_with_the_session_cookie(self):
        sock = self.root / "admin.sock"
        self.agent.token()
        stop = threading.Event()
        thread = threading.Thread(target=self.agent.serve, args=(sock, stop), daemon=True)
        thread.start()
        deadline = time.time() + 3
        while not sock.exists() and time.time() < deadline:
            time.sleep(0.02)
        os.environ["WINGMAN_ADMIN_SOCKET"] = str(sock)
        os.environ["WINGMAN_ADMIN_TOKEN_FILE"] = str(self.state / "secrets" / "admin-agent.token")
        allow = self.state / "admin-allowlist.txt"
        allow.write_text("127.0.0.1\n::1\n")
        os.environ["WINGMAN_ADMIN_ALLOWLIST"] = str(allow)
        server = ThreadingHTTPServer(("127.0.0.1", 0), AdminHandler)
        port = server.server_address[1]
        web = threading.Thread(target=server.serve_forever, daemon=True)
        web.start()
        try:
            page = urllib.request.urlopen(f"http://127.0.0.1:{port}/admin", timeout=5)
            self.assertEqual(page.status, 200)
            self.assertIn(b"Wingman admin", page.read())
            denied = self._post(port, "/admin/api/call", {"command": "health", "args": {}})
            self.assertEqual(denied.status, 401)
            code = totp_code(self.secret, int(time.time()))
            signed = self._post(
                port,
                "/admin/api/login",
                {"upn": "admin@example.edu", "password": "correct-horse", "totp": code},
            )
            self.assertEqual(signed.status, 200)
            cookie = signed.headers.get("Set-Cookie", "")
            self.assertIn("HttpOnly", cookie)
            issued = json.loads(signed.read().decode())
            self.assertNotIn("session", issued["result"])
            health = self._post(port, "/admin/api/call", {"command": "health", "args": {}}, cookie=cookie)
            self.assertEqual(health.status, 200)
            payload = json.loads(health.read().decode())
            self.assertTrue(payload["ok"])
            self.assertIn("services", payload["result"])
        finally:
            server.shutdown()
            server.server_close()
            stop.set()
            thread.join(timeout=2)

    def test_login_without_origin_is_refused_and_the_request_is_documented(self):
        from lib.admin.web import _same_origin

        self.assertFalse(_same_origin("", "127.0.0.1", ""))
        self.assertTrue(_same_origin("https://127.0.0.1", "127.0.0.1", ""))
        self.assertTrue(_same_origin("", "127.0.0.1", "https://127.0.0.1/admin"))
        text = (ROOT / "docs" / "ADMIN.md").read_text()
        self.assertIn("/admin/api/login", text)
        self.assertIn("Origin: https://127.0.0.1", text)
        self.assertIn('"upn"', text)
        self.assertIn("3310", text)
        self.assertIn("ClamAV", text)

    def _post(self, port, path, payload, cookie=""):
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                "Cookie": cookie.split(";", 1)[0],
                "Origin": f"http://127.0.0.1:{port}",
            },
            method="POST",
        )
        try:
            return urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as exc:
            return exc


if __name__ == "__main__":
    unittest.main()
