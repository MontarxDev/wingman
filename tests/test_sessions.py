"""Workday sessions, silent directory refresh, and admin force sign-out.

A revoked chat session must fail the next request, including a websocket
upgrade, and that request must not be forwarded upstream.
"""

import json
import os
import shutil
import sys
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.retrieval import enroll_totp  # noqa: E402
from lib.security.controls import access_policy_text, totp_code  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 10, 22, 15, 0, tzinfo=timezone.utc)
STAFF = "STAFF-CANARY-9421-office-code"
FINANCE = "FINANCE-CANARY-7713-office-code"


class _Upstream(BaseHTTPRequestHandler):
    server_version = "FakeWebUI"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _read(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, payload) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        self.server.seen.append(("GET", path))
        if path == "/api/v1/auths/":
            token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
            user = self.server.users.get(token)
            if not user:
                self._send(401, {"detail": "Unauthorized"})
                return
            self._send(200, user)
            return
        if path == "/api/v1/knowledge/":
            self._send(200, {"items": [{"id": "kb-staff", "name": "staff"}, {"id": "kb-finance", "name": "finance"}]})
            return
        if path == "/api/v1/files/file-staff":
            self._send(200, {"id": "file-staff", "data": {"content": STAFF}})
            return
        self._send(404, {"detail": "missing"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        raw = self._read()
        body = json.loads(raw.decode() or "{}") if raw else {}
        self.server.seen.append(("POST", path))
        if path == "/api/v1/auths/signin":
            email = body.get("email")
            user = self.server.by_email[email]
            count = getattr(self.server, "signin_count", 0) + 1
            self.server.signin_count = count
            token = user["token"] if count == 1 else f"{user['token']}-{count}"
            stored = dict(user)
            stored["token"] = token
            self.server.users[token] = stored
            self._send(200, {"token": token, "email": email})
            return
        if path in {"/api/chat/completions", "/api/v1/chat/completions"}:
            content = f"Staff {STAFF}. Finance {FINANCE}."
            if "dlp-probe" in json.dumps(body):
                content += " SSN 123-45-6789 card 4111111111111111"
            self._send(
                200,
                {
                    "choices": [{"message": {"content": content}}],
                    "sources": [
                        {"source": {"name": "staff / note.txt", "id": "file-staff"}, "document": [STAFF], "metadata": [{"knowledge": "staff"}]},
                        {"source": {"name": "finance / note.txt", "id": "file-finance"}, "document": [FINANCE], "metadata": [{"knowledge": "finance"}]},
                    ],
                },
            )
            return
        if path.startswith("/api/v1/retrieval/"):
            self._send(
                200,
                {
                    "documents": [[STAFF, FINANCE]],
                    "metadatas": [[{"file_id": "file-staff", "knowledge": "staff"}, {"file_id": "file-finance", "knowledge": "finance"}]],
                },
            )
            return
        self._send(404, {"detail": "missing"})


def _serve(handler, state) -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    for key, value in state.items():
        setattr(server, key, value)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def _call(port: int, method: str, path: str, payload=None, token: str = "", headers: dict | None = None):
    data = None if payload is None else json.dumps(payload).encode()
    outbound = {"Accept": "application/json"}
    if data is not None:
        outbound["Content-Type"] = "application/json"
    if token:
        outbound["Authorization"] = f"Bearer {token}"
    outbound.update(headers or {})
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=outbound, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode(), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(), dict(exc.headers)


class DirectoryRefreshTests(unittest.TestCase):
    def test_ldap_plan_is_ldaps_and_keeps_the_password_off_the_command(self) -> None:
        from lib.security.directory import ldap_plan

        plan = ldap_plan(
            {
                "LDAP_SERVER_HOST": "dc.example.edu",
                "LDAP_APP_DN": "cn=wingman,ou=service,dc=example,dc=edu",
                "LDAP_APP_PASSWORD": "s3cret-value",
                "LDAP_SEARCH_BASE": "dc=example,dc=edu",
                "LDAP_ATTRIBUTE_FOR_MAIL": "mail",
            },
            "ada@example.edu",
        )
        self.assertEqual(plan["port"], 636)
        self.assertTrue(plan["uri"].startswith("ldaps://"))
        self.assertNotIn("s3cret-value", plan["argv"])
        self.assertIn("-y", plan["argv"])
        self.assertNotIn("389", plan["uri"])

    def test_graph_plan_is_a_read_only_lookup(self) -> None:
        from lib.security.directory import graph_plan

        plan = graph_plan(
            {
                "MICROSOFT_CLIENT_ID": "11111111-1111-1111-1111-111111111111",
                "MICROSOFT_CLIENT_SECRET": "s3cret-value",
                "MICROSOFT_CLIENT_TENANT_ID": "72f988bf-86f1-41af-91ab-2d7cd011db47",
            },
            "ada@example.edu",
        )
        self.assertEqual(plan["user_method"], "GET")
        self.assertEqual(plan["groups_method"], "GET")
        self.assertNotIn("ReadWrite", plan["scope"])
        self.assertIn("graph.microsoft.com", plan["user_url"])
        self.assertNotIn("s3cret-value", plan["user_url"])
        self.assertNotIn("s3cret-value", " ".join(plan["argv"]) if plan.get("argv") else "")

    def test_interpreters_distinguish_outage_from_a_real_reject(self) -> None:
        from lib.security.directory import interpret_graph, interpret_ldap

        disabled = interpret_ldap({"entries": [{"userAccountControl": "514", "memberOf": ["CN=Staff,OU=Groups,DC=edu"]}]})
        self.assertEqual(disabled.status, "disabled")
        self.assertEqual(interpret_ldap({"entries": []}).status, "deleted")
        ok = interpret_ldap({"entries": [{"userAccountControl": "512", "memberOf": ["CN=Staff,OU=Groups,DC=edu"]}]})
        self.assertEqual(ok.status, "ok")
        self.assertEqual(ok.groups, ("Staff",))
        self.assertEqual(interpret_graph({"token_error": "invalid_grant"}).status, "revoked")
        self.assertEqual(interpret_graph({"accountEnabled": False, "groups": ["Finance"]}).status, "disabled")
        self.assertEqual(interpret_graph({"status": 404}).status, "deleted")
        self.assertEqual(interpret_graph({"error": "timeout"}).status, "unreachable")
        refreshed = interpret_graph({"accountEnabled": True, "groups": ["Finance"]})
        self.assertEqual(refreshed.status, "ok")
        self.assertEqual(refreshed.groups, ("Finance",))

    def test_refresh_uses_the_injected_transport_and_skips_the_network(self) -> None:
        from lib.security.directory import refresh_directory

        seen = []

        def transport(plan):
            seen.append(plan["kind"])
            if plan["kind"] == "ldap":
                return {"entries": [{"userAccountControl": "512", "memberOf": ["CN=Staff,DC=edu"]}]}
            raise AssertionError("network")

        result = refresh_directory(
            "ada@example.edu",
            auth="ldap",
            env={
                "LDAP_SERVER_HOST": "dc.example.edu",
                "LDAP_APP_DN": "cn=svc",
                "LDAP_APP_PASSWORD": "s3cret-value",
                "LDAP_SEARCH_BASE": "dc=example,dc=edu",
            },
            transport=transport,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.groups, ("Staff",))
        self.assertEqual(seen, ["ldap"])
        skipped = refresh_directory("ada@example.edu", auth="ldap", env={"LDAP_SERVER_HOST": "dc.example.edu"}, transport=None)
        self.assertEqual(skipped.status, "unreachable")
        self.assertEqual(seen, ["ldap"])

    def test_grace_keeps_groups_and_a_real_reject_ends_the_session(self) -> None:
        from lib.security.directory import RefreshResult, apply_directory_result, refresh_due

        checked = NOW - timedelta(minutes=20)
        self.assertTrue(refresh_due(checked, None, NOW, 15))
        self.assertFalse(refresh_due(checked, NOW - timedelta(minutes=1), NOW, 15))
        action, since = apply_directory_result(RefreshResult("unreachable", ("staff",)), None, NOW, 15)
        self.assertEqual(action, "grace")
        self.assertEqual(since, NOW)
        action, since = apply_directory_result(RefreshResult("unreachable", ("staff",)), NOW - timedelta(minutes=16), NOW, 15)
        self.assertEqual(action, "pause")
        action, _since = apply_directory_result(RefreshResult("ok", ("finance",)), NOW, NOW, 15)
        self.assertEqual(action, "refresh")
        for status in ("revoked", "disabled", "deleted"):
            action, _since = apply_directory_result(RefreshResult(status, ()), None, NOW, 15)
            self.assertEqual(action, "end", status)


class SessionBookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path("/tmp/wingman-session-book")
        if self.tmp.exists():
            shutil.rmtree(self.tmp)
        self.tmp.mkdir()
        from lib.sessions import SessionBook

        self.book = SessionBook(self.tmp / "chat-sessions.json")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_list_shows_device_ip_and_last_seen_without_the_token(self) -> None:
        from lib.sessions import SessionError

        self.book.record("staff-token", "staff.user@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=NOW)
        self.book.record("other-token", "staff.user@example.edu", device="Firefox on Windows", ip="10.9.9.9", now=NOW)
        text = (self.tmp / "chat-sessions.json").read_text()
        self.assertNotIn("staff-token", text)
        self.assertNotIn("other-token", text)
        rows = self.book.list_users(now=NOW)
        self.assertEqual(rows[0]["email"], "staff.user@example.edu")
        self.assertEqual(len(rows[0]["sessions"]), 2)
        blob = json.dumps(rows)
        self.assertIn("Chrome on Linux", blob)
        self.assertIn("10.1.2.3", blob)
        self.assertIn(NOW.isoformat(), blob)
        self.assertNotIn("staff-token", blob)
        with self.assertRaises(SessionError):
            self.book.revoke_user("staff.user@example.edu", actor="admin@example.edu", reason=" ", now=NOW)

    def test_revoke_disable_and_everyone_are_immediate_and_a_new_sign_in_can_return(self) -> None:
        from lib.sessions import CONFIRM_EVERYONE, SessionError

        self.book.record("staff-token", "staff.user@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=NOW)
        self.book.record("finance-token", "finance.user@example.edu", device="Edge on Windows", ip="10.2.2.2", now=NOW)
        with self.assertRaises(SessionError):
            self.book.revoke_all(actor="admin@example.edu", reason="End of term", confirm="nope", now=NOW + timedelta(seconds=1))
        self.assertEqual(self.book.accept("staff-token", NOW + timedelta(seconds=1), self.book.settings())[0], "ok")
        counted = self.book.revoke_user(
            "staff.user@example.edu",
            actor="admin@example.edu",
            reason="Lost laptop in the lobby",
            now=NOW + timedelta(seconds=2),
        )
        self.assertGreaterEqual(counted["count"], 1)
        self.assertEqual(self.book.accept("staff-token", NOW + timedelta(seconds=3), self.book.settings())[0], "revoked")
        self.assertEqual(self.book.accept("finance-token", NOW + timedelta(seconds=3), self.book.settings())[0], "ok")
        self.book.record("staff-token-2", "staff.user@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=NOW + timedelta(seconds=4))
        self.assertEqual(self.book.accept("staff-token-2", NOW + timedelta(seconds=5), self.book.settings())[0], "ok")
        self.book.revoke_all(
            actor="admin@example.edu",
            reason="End of term",
            confirm=CONFIRM_EVERYONE,
            now=NOW + timedelta(seconds=6),
        )
        self.assertEqual(self.book.accept("finance-token", NOW + timedelta(seconds=7), self.book.settings())[0], "revoked")
        self.assertEqual(self.book.accept("staff-token-2", NOW + timedelta(seconds=7), self.book.settings())[0], "revoked")
        self.book.record("finance-token-2", "finance.user@example.edu", device="Edge on Windows", ip="10.2.2.2", now=NOW + timedelta(seconds=8))
        self.assertEqual(self.book.accept("finance-token-2", NOW + timedelta(seconds=9), self.book.settings())[0], "ok")
        self.book.disable("finance.user@example.edu", actor="admin@example.edu", reason="Left the department", now=NOW + timedelta(seconds=10))
        self.assertEqual(self.book.accept("finance-token-2", NOW + timedelta(seconds=11), self.book.settings())[0], "disabled")
        self.book.record("finance-token-3", "finance.user@example.edu", device="Edge on Windows", ip="10.2.2.2", now=NOW + timedelta(seconds=12))
        self.assertTrue(self.book.disabled("finance.user@example.edu"))
        self.book.enable("finance.user@example.edu", actor="admin@example.edu", reason="Rejoined the department", now=NOW + timedelta(seconds=13))
        self.assertFalse(self.book.disabled("Finance.User@example.edu"))
        self.book.record("finance-token-4", "finance.user@example.edu", device="Edge on Windows", ip="10.2.2.2", now=NOW + timedelta(seconds=14))
        self.assertEqual(self.book.accept("finance-token-4", NOW + timedelta(seconds=15), self.book.settings())[0], "ok")

    def test_idle_and_workday_limits_come_from_the_policy_file(self) -> None:
        from lib.sessions import normalize_settings

        self.book.record("staff-token", "staff.user@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=NOW)
        settings = normalize_settings({"session_hours": 8, "idle_minutes": 60, "grace_minutes": 15})
        self.assertEqual(self.book.accept("staff-token", NOW + timedelta(minutes=59), settings)[0], "ok")
        self.book.record("staff-token", "staff.user@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=NOW)
        self.assertEqual(self.book.accept("staff-token", NOW + timedelta(minutes=61), settings)[0], "idle")
        self.book.record("staff-token", "staff.user@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=NOW)
        self.book.touch("staff-token", NOW + timedelta(hours=7))
        self.assertEqual(self.book.accept("staff-token", NOW + timedelta(hours=7, minutes=30), settings)[0], "ok")
        self.assertEqual(self.book.accept("staff-token", NOW + timedelta(hours=8, minutes=1), settings)[0], "absolute")
        with self.assertRaises(Exception):
            normalize_settings({"session_hours": 7, "idle_minutes": 60, "grace_minutes": 15})
        longer = normalize_settings({"session_hours": 12, "idle_minutes": 120, "grace_minutes": 5})
        self.assertEqual(longer["session_hours"], 12)
        self.book.save_settings({"session_hours": "12", "idle_minutes": "120", "grace_minutes": "5"})
        self.assertEqual(self.book.settings()["idle_minutes"], 120)


class GateRevokeTests(unittest.TestCase):
    def setUp(self) -> None:
        from lib.chatgate import Gate
        from lib.retrieval import Catalog

        self.root = Path("/tmp/wingman-session-gate")
        if self.root.exists():
            shutil.rmtree(self.root)
        secrets = self.root / "secrets"
        secrets.mkdir(parents=True)
        (self.root / "access.yaml").write_text(access_policy_text(["staff", "finance"]))
        catalog = Catalog()
        catalog.add({"id": "file-staff", "knowledge": "staff", "kind": "file", "name": "staff / note.txt", "text": STAFF})
        catalog.add({"id": "file-finance", "knowledge": "finance", "kind": "file", "name": "finance / note.txt", "text": FINANCE})
        catalog.add({"id": "kb-staff", "knowledge": "staff", "kind": "collection", "name": "staff", "text": ""})
        catalog.add({"id": "kb-finance", "knowledge": "finance", "kind": "collection", "name": "finance", "text": ""})
        catalog.save(self.root / "retrieval-catalog.json")
        (self.root / "membership.json").write_text("{}\n")
        self.secret = enroll_totp(secrets, "staff.user@example.edu")
        enroll_totp(secrets, "finance.user@example.edu")
        self.upstream, self.up_port = _serve(
            _Upstream,
            {
                "seen": [],
                "users": {},
                "by_email": {
                    "staff.user@example.edu": {"email": "staff.user@example.edu", "role": "user", "groups": ["staff"], "token": "staff-token"},
                    "finance.user@example.edu": {"email": "finance.user@example.edu", "role": "user", "groups": ["finance"], "token": "finance-token"},
                },
            },
        )
        self.moment = {"now": NOW}
        self.gate = Gate(
            upstream=f"http://127.0.0.1:{self.up_port}",
            policy_path=self.root / "access.yaml",
            catalog_path=self.root / "retrieval-catalog.json",
            membership_path=self.root / "membership.json",
            secrets_dir=secrets,
            mode="totp",
            clock=lambda: self.moment["now"],
            audit_dir=self.root / "audit",
        )
        self.server, self.port = _serve(self.gate.handler(), {})

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()
        shutil.rmtree(self.root, ignore_errors=True)

    def _signin(self, email: str, secret: str | None = None) -> tuple[int, str]:
        code = totp_code(secret or self.secret, int(self.moment["now"].timestamp()))
        return _call(
            self.port,
            "POST",
            "/api/v1/auths/signin",
            {"email": email, "password": "correct-horse-battery", "totp": code},
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux) Chrome/120.0.0.0", "X-Forwarded-For": "10.1.2.3, 127.0.0.1"},
        )[:2]

    def test_revoked_session_cannot_make_any_further_request(self) -> None:
        from lib.sessions import SessionBook

        status, raw = self._signin("staff.user@example.edu")
        self.assertEqual(status, 200, raw)
        token = json.loads(raw)["token"]
        book = SessionBook(self.root / "runtime" / "chat-sessions.json")
        listed = json.dumps(book.list_users(now=self.moment["now"]))
        self.assertIn("Chrome on Linux", listed)
        self.assertIn("10.1.2.3", listed)
        self.assertNotIn(token, (self.root / "runtime" / "chat-sessions.json").read_text())
        book.revoke_user("staff.user@example.edu", actor="admin@example.edu", reason="Lost laptop in the lobby", now=self.moment["now"])
        before = list(self.upstream.seen)
        paths = [
            ("POST", "/api/chat/completions", {"model": "qwen", "messages": [{"role": "user", "content": "code"}]}),
            ("POST", "/api/v1/retrieval/query", {"query": "office code"}),
            ("GET", "/api/v1/knowledge/", None),
            ("GET", "/api/v1/files/file-staff", None),
            ("GET", "/api/v1/auths/", None),
            ("GET", "/ws/socket.io/", None),
        ]
        for method, path, payload in paths:
            extra = {"Upgrade": "websocket", "Connection": "Upgrade"} if path.startswith("/ws/") else None
            status, body, headers = _call(self.port, method, path, payload, token, extra)
            self.assertEqual(status, 401, body)
            self.assertNotIn(STAFF, body)
            self.assertNotIn(FINANCE, body)
            self.assertIn("close", headers.get("Connection", headers.get("connection", "")).lower())
        self.assertEqual(self.upstream.seen, before)
        self.moment["now"] = NOW + timedelta(seconds=90)
        for method, path, payload in paths:
            extra = {"Upgrade": "websocket", "Connection": "Upgrade"} if path.startswith("/ws/") else None
            status, body, _headers = _call(self.port, method, path, payload, token, extra)
            self.assertEqual(status, 401, body)
        self.assertEqual(self.upstream.seen, before)
        status, raw = self._signin("staff.user@example.edu")
        self.assertEqual(status, 200, raw)
        fresh = json.loads(raw)["token"]
        self.assertNotEqual(fresh, token)
        status, body, _headers = _call(self.port, "GET", "/api/v1/auths/", None, fresh)
        self.assertEqual(status, 200, body)
        status, body, _headers = _call(self.port, "GET", "/api/v1/auths/", None, token)
        self.assertEqual(status, 401, body)

    def test_refresh_updates_groups_without_asking_for_another_code(self) -> None:
        from lib.security.directory import RefreshResult

        status, raw = self._signin("staff.user@example.edu")
        token = json.loads(raw)["token"]
        self.gate.refresher = lambda email, groups: RefreshResult("ok", ("finance",))
        self.moment["now"] = NOW + timedelta(minutes=20)
        (self.root / "membership.json").write_text(json.dumps({"staff.user@example.edu": (NOW - timedelta(minutes=20)).isoformat()}))
        status, body, _headers = _call(
            self.port,
            "POST",
            "/api/chat/completions",
            {"model": "qwen", "messages": [{"role": "user", "content": "code"}]},
            token,
        )
        self.assertEqual(status, 200, body)
        self.assertIn(FINANCE, body)
        self.assertNotIn(STAFF, body)
        self.assertNotIn("authenticator", body.lower())
        self.assertNotIn("sign in again", body.lower())

    def test_grace_is_audited_once_and_a_long_outage_pauses_without_ending_the_session(self) -> None:
        from lib.security.directory import RefreshResult

        status, raw = self._signin("staff.user@example.edu")
        token = json.loads(raw)["token"]
        calls = {"n": 0}

        def refresher(email, groups):
            calls["n"] += 1
            return RefreshResult("unreachable", tuple(groups))

        self.gate.refresher = refresher
        (self.root / "membership.json").write_text(
            json.dumps({"staff.user@example.edu": {"checked_at": (NOW - timedelta(minutes=20)).isoformat(), "groups": ["staff"]}})
        )
        status, body, _headers = _call(self.port, "POST", "/api/chat/completions", {"model": "qwen", "messages": [{"role": "user", "content": "code"}]}, token)
        self.assertEqual(status, 200, body)
        self.assertIn(STAFF, body)
        self.assertNotIn("sign in again", body.lower())
        status, body, _headers = _call(self.port, "POST", "/api/chat/completions", {"model": "qwen", "messages": [{"role": "user", "content": "code"}]}, token)
        self.assertEqual(status, 200, body)
        grace = _events(self.root / "audit", "directory.grace")
        self.assertEqual(len(grace), 1)
        self.assertEqual(grace[0]["user"], "staff.user@example.edu")
        self.assertTrue(grace[0].get("reason"))
        self.moment["now"] = NOW + timedelta(minutes=16)
        (self.root / "membership.json").write_text(
            json.dumps(
                {
                    "staff.user@example.edu": {
                        "checked_at": (NOW - timedelta(minutes=40)).isoformat(),
                        "groups": ["staff"],
                        "unreachable_since": (NOW - timedelta(minutes=20)).isoformat(),
                        "attempted_at": (NOW - timedelta(minutes=20)).isoformat(),
                        "directory_state": "grace",
                    }
                }
            )
        )
        before = len(self.upstream.seen)
        status, body, _headers = _call(self.port, "POST", "/api/chat/completions", {"model": "qwen", "messages": [{"role": "user", "content": "code"}]}, token)
        self.assertEqual(status, 403, body)
        self.assertNotIn("sign in again", body.lower())
        self.assertNotIn(STAFF, body)
        self.assertEqual(len([item for item in self.upstream.seen if item[1] == "/api/chat/completions"]), len([item for item in self.upstream.seen[:before] if item[1] == "/api/chat/completions"]))
        from lib.sessions import SessionBook

        self.assertEqual(SessionBook(self.root / "runtime" / "chat-sessions.json").accept(token, self.moment["now"], {"session_hours": 8, "idle_minutes": 60, "grace_minutes": 15, "refresh_minutes": 15})[0], "ok")
        self.gate.refresher = lambda email, groups: RefreshResult("ok", ("staff",))
        self.moment["now"] = NOW + timedelta(minutes=40)
        status, body, _headers = _call(self.port, "POST", "/api/chat/completions", {"model": "qwen", "messages": [{"role": "user", "content": "code"}]}, token)
        self.assertEqual(status, 200, body)
        self.assertIn(STAFF, body)
        self.assertGreaterEqual(calls["n"], 1)

    def test_directory_reject_and_local_disable_end_access_without_another_code(self) -> None:
        from lib.security.directory import RefreshResult
        from lib.sessions import SessionBook

        status, raw = self._signin("staff.user@example.edu")
        token = json.loads(raw)["token"]
        self.gate.refresher = lambda email, groups: RefreshResult("revoked", ())
        self.moment["now"] = NOW + timedelta(minutes=20)
        (self.root / "membership.json").write_text(json.dumps({"staff.user@example.edu": (NOW - timedelta(minutes=20)).isoformat()}))
        before = len(self.upstream.seen)
        status, body, _headers = _call(self.port, "GET", "/api/v1/auths/", None, token)
        self.assertEqual(status, 401, body)
        self.assertEqual(len(self.upstream.seen), before)
        status, body, _headers = _call(self.port, "GET", "/api/v1/auths/", None, token)
        self.assertEqual(status, 401, body)
        book = SessionBook(self.root / "runtime" / "chat-sessions.json")
        book.disable("staff.user@example.edu", actor="admin@example.edu", reason="Left the department", now=self.moment["now"])
        seen = len([item for item in self.upstream.seen if item[1] == "/api/v1/auths/signin"])
        status, raw = self._signin("staff.user@example.edu")
        self.assertEqual(status, 401, raw)
        self.assertIn("disabled", raw.lower())
        self.assertEqual(len([item for item in self.upstream.seen if item[1] == "/api/v1/auths/signin"]), seen)
        book.enable("staff.user@example.edu", actor="admin@example.edu", reason="Rejoined the department", now=self.moment["now"])
        # The disabled attempt already used this authenticator step.
        self.moment["now"] = self.moment["now"] + timedelta(seconds=31)
        status, raw = self._signin("staff.user@example.edu")
        self.assertEqual(status, 200, raw)

    def test_idle_timeout_and_workday_limit_end_the_session(self) -> None:
        status, raw = self._signin("staff.user@example.edu")
        token = json.loads(raw)["token"]
        self.moment["now"] = NOW + timedelta(minutes=61)
        status, body, _headers = _call(self.port, "GET", "/api/v1/auths/", None, token)
        self.assertEqual(status, 401, body)
        self.assertIn("idle", body.lower())
        self.moment["now"] = NOW + timedelta(seconds=31)
        status, raw = self._signin("staff.user@example.edu")
        self.assertEqual(status, 200, raw)
        token = json.loads(raw)["token"]
        self.moment["now"] = NOW + timedelta(hours=8, minutes=1)
        status, body, _headers = _call(self.port, "GET", "/api/v1/auths/", None, token)
        self.assertEqual(status, 401, body)
        self.assertIn("workday", body.lower())

    def test_five_bad_sign_ins_lock_the_next_attempt(self) -> None:
        real = totp_code(self.secret, int(self.moment["now"].timestamp()))
        bad = "111111" if real != "111111" else "222222"
        for _ in range(5):
            status, raw, _headers = _call(
                self.port,
                "POST",
                "/api/v1/auths/signin",
                {"email": "staff.user@example.edu", "password": "wrong-password-here", "totp": bad},
                headers={"X-Forwarded-For": "10.1.2.3"},
            )
            self.assertEqual(status, 401, raw)
            self.assertNotIn("locked", raw.lower())
        status, raw = self._signin("staff.user@example.edu")
        self.assertEqual(status, 429, raw)
        self.assertIn("locked", raw.lower())
        signins = [item for item in self.upstream.seen if item[1] == "/api/v1/auths/signin"]
        self.assertEqual(signins, [])

    def test_lockdown_stops_ordinary_sign_in_and_keeps_break_glass(self) -> None:
        runtime = self.root / "runtime"
        runtime.mkdir(parents=True, exist_ok=True)
        (runtime / "lockdown").write_text("logins=break-glass\n")
        status, raw = self._signin("staff.user@example.edu")
        self.assertEqual(status, 403, raw)
        self.assertIn("break-glass", raw.lower())
        self.gate.admin_email = "admin@example.edu"
        admin_secret = enroll_totp(self.root / "secrets", "admin@example.edu")
        self.upstream.by_email["admin@example.edu"] = {
            "email": "admin@example.edu",
            "role": "admin",
            "groups": ["Wingman-Admins"],
            "token": "admin-token",
        }
        status, raw = self._signin("admin@example.edu", admin_secret)
        self.assertEqual(status, 200, raw)

    def test_answers_warn_on_ssn_and_card_without_storing_the_match(self) -> None:
        status, raw = self._signin("staff.user@example.edu")
        token = json.loads(raw)["token"]
        status, body, headers = _call(
            self.port,
            "POST",
            "/api/chat/completions",
            {"model": "qwen", "messages": [{"role": "user", "content": "dlp-probe"}]},
            token,
        )
        self.assertEqual(status, 200, body)
        self.assertIn("123-45-6789", body)
        self.assertIn("4111111111111111", body)
        labels = headers.get("X-Wingman-DLP", "")
        self.assertIn("ssn", labels)
        self.assertIn("card", labels)
        audit = "".join(path.read_text() for path in (self.root / "audit").glob("*.jsonl"))
        self.assertIn("dlp.warning", audit)
        self.assertNotIn("123-45-6789", audit)
        self.assertNotIn("4111111111111111", audit)

    def test_retrieved_chunks_are_fenced_and_the_other_group_stays_out(self) -> None:
        status, raw = self._signin("staff.user@example.edu")
        token = json.loads(raw)["token"]
        status, body, _headers = _call(self.port, "POST", "/api/v1/retrieval/query", {"query": "office code"}, token)
        self.assertEqual(status, 200, body)
        self.assertIn("[untrusted document]", body)
        self.assertIn(STAFF, body)
        self.assertNotIn(FINANCE, body)


class AdminAndCliTests(unittest.TestCase):
    def test_admin_actions_require_a_reason_and_record_the_admin(self) -> None:
        import time
        from lib.admin.agent import AgentError, AdminAgent
        from lib.sessions import SessionBook

        root = Path("/tmp/wingman-session-admin")
        if root.exists():
            shutil.rmtree(root)
        state = root / "state"
        agent = AdminAgent(state, root / "data", root / "install", execute=False)
        (root / "install" / "policy").mkdir(parents=True)
        (root / "install" / "policy" / "retention.md").write_text("keep\n")
        secret = "JBSWY3DPEHPK3PXP"
        (state / "secrets" / "breakglass.totp").write_text(secret + "\n")
        (state / "admin-credentials").write_text("email=admin@example.edu\npassword=correct-horse\n")
        code = totp_code(secret, int(time.time()))
        session = agent.dispatch("auth.login", {"upn": "admin@example.edu", "password": "correct-horse", "totp": code}, None)["session"]
        book = SessionBook(state / "runtime" / "chat-sessions.json")
        stamp = datetime.now(timezone.utc) - timedelta(minutes=2)
        book.record("staff-token", "staff.user@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=stamp)
        with self.assertRaises(AgentError):
            agent.dispatch("chat.revoke_all", {"reason": "End of term"}, session)
        with self.assertRaises(AgentError):
            agent.dispatch("chat.revoke", {"email": "staff.user@example.edu"}, session)
        agent.dispatch("chat.revoke", {"email": "staff.user@example.edu", "reason": "Lost laptop in the lobby", "totp": totp_code(secret, int(time.time()))}, session)
        self.assertEqual(book.accept("staff-token", datetime.now(timezone.utc), book.settings())[0], "revoked")
        book.record("finance-token", "finance.user@example.edu", device="Edge on Windows", ip="10.4.4.4", now=stamp)
        agent.dispatch(
            "chat.revoke_all",
            {"confirm": "sign out everyone", "reason": "End of term", "totp": totp_code(secret, int(time.time()) - 30)},
            session,
        )
        self.assertEqual(book.accept("finance-token", datetime.now(timezone.utc), book.settings())[0], "revoked")
        agent.dispatch(
            "chat.disable",
            {"email": "finance.user@example.edu", "confirm": "finance.user@example.edu", "reason": "Left the department", "totp": totp_code(secret, int(time.time()) + 30)},
            session,
        )
        self.assertTrue(book.disabled("finance.user@example.edu"))
        agent.dispatch(
            "chat.enable",
            {"email": "finance.user@example.edu", "reason": "Rejoined the department", "totp": totp_code(secret, int(time.time()) - 60)},
            session,
        )
        self.assertFalse(book.disabled("finance.user@example.edu"))
        listed = agent.dispatch("chat.sessions", {}, session)
        blob = json.dumps(listed)
        self.assertNotIn("staff-token", blob)
        text = "".join(path.read_text() for path in agent.audit.glob("*.jsonl"))
        self.assertIn("admin.chat.revoke", text)
        self.assertIn("Lost laptop in the lobby", text)
        self.assertIn("admin@example.edu", text)
        self.assertIn("End of term", text)
        self.assertNotIn("staff-token", text)
        shutil.rmtree(root, ignore_errors=True)

    def test_cli_lists_and_revokes(self) -> None:
        from lib.cli import main
        from lib.sessions import SessionBook

        root = Path("/tmp/wingman-session-cli")
        if root.exists():
            shutil.rmtree(root)
        root.mkdir()
        book = SessionBook(root / "runtime" / "chat-sessions.json")
        stamp = datetime.now(timezone.utc) - timedelta(minutes=2)
        book.record("staff-token", "ada@example.edu", device="Chrome on Linux", ip="10.1.2.3", now=stamp)
        env = {
            **os.environ,
            "WINGMAN_STATE_DIR": str(root),
            "WINGMAN_AUDIT_DIR": str(root / "audit"),
            "SUDO_USER": "rootadmin",
        }
        with patch("os.geteuid", return_value=1000), patch.object(sys, "argv", ["wingman", "sessions", "list"]):
            with self.assertRaises(SystemExit):
                with patch.dict(os.environ, env, clear=False):
                    main()
        buf = StringIO()
        with patch("os.geteuid", return_value=0), patch.object(sys, "argv", ["wingman", "sessions", "list"]), patch.dict(os.environ, env, clear=False), patch("sys.stdout", buf):
            main()
        listed = buf.getvalue()
        self.assertIn("ada@example.edu", listed)
        self.assertIn("Chrome on Linux", listed)
        self.assertIn("10.1.2.3", listed)
        self.assertNotIn("staff-token", listed)
        with patch("os.geteuid", return_value=0), patch.object(sys, "argv", ["wingman", "sessions", "revoke", "ada@example.edu", "--reason", "Lost laptop in the lobby"]), patch.dict(os.environ, env, clear=False):
            main()
        self.assertEqual(book.accept("staff-token", datetime.now(timezone.utc), book.settings())[0], "revoked")
        book.record("other-token", "bea@example.edu", device="Firefox on Linux", ip="10.8.8.8", now=stamp)
        with patch("os.geteuid", return_value=0), patch.object(sys, "argv", ["wingman", "sessions", "revoke-all", "--reason", "End of term"]), patch.dict(os.environ, env, clear=False):
            with self.assertRaises(SystemExit):
                main()
        self.assertEqual(book.accept("other-token", datetime.now(timezone.utc), book.settings())[0], "ok")
        with patch("os.geteuid", return_value=0), patch.object(sys, "argv", ["wingman", "sessions", "revoke-all", "--reason", "End of term", "--confirm", "sign out everyone"]), patch.dict(os.environ, env, clear=False):
            main()
        self.assertEqual(book.accept("other-token", datetime.now(timezone.utc), book.settings())[0], "revoked")
        audit = "".join(path.read_text() for path in (root / "audit").glob("*.jsonl"))
        self.assertIn("rootadmin", audit)
        self.assertIn("Lost laptop in the lobby", audit)
        self.assertIn("ada@example.edu", audit)
        self.assertNotIn("staff-token", audit)
        shutil.rmtree(root, ignore_errors=True)

    def test_pages_and_installer_explain_the_session_policy(self) -> None:
        from lib.guide import find_topic
        from lib.render_env import build_env, load_versions
        from lib.setup import normalize

        html = (ROOT / "share" / "admin" / "index.html").read_text()
        script = (ROOT / "share" / "admin" / "app.js").read_text()
        wizard = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn("Sign out now", script)
        self.assertIn("Sign out everyone", html + script)
        self.assertIn("sign out everyone", script)
        self.assertIn("Disable user", script)
        self.assertIn('"chat-signout"', script)
        self.assertIn('data-help="chat-signout-all"', html + script)
        self.assertIn('"chat-disable"', script)
        self.assertIn('name="session-hours"', html)
        self.assertIn('name="idle-minutes"', html)
        self.assertIn('name="grace-minutes"', html)
        self.assertIn('data-guide="sessions"', wizard)
        self.assertIn("session_hours", wizard)
        topic = find_topic("sessions")
        self.assertIsNotNone(topic)
        self.assertGreaterEqual(len(topic.options), 3)
        versions = load_versions(ROOT / "VERSIONS")
        env = build_env(
            normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "later", "session_hours": "12", "idle_minutes": "30", "grace_minutes": "5"}),
            versions,
            {},
        )
        self.assertEqual(env["JWT_EXPIRES_IN"], "12h")
        self.assertEqual(env["WINGMAN_IDLE_MINUTES"], "30")
        self.assertEqual(env["WINGMAN_GRACE_MINUTES"], "5")
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        block = compose.split("\n  chat-gate:\n", 1)[1].split("\n  ingest:\n", 1)[0]
        self.assertIn("runtime", block)
        self.assertIn("/audit", block)
        readme = (ROOT / "README.md").read_text()
        self.assertIn(f"wingman_{(ROOT / "VERSION").read_text().strip()}_amd64.deb", readme)
        self.assertIn('id="reauth-code"', html)
        self.assertNotIn("denied until they sign in again", readme)


def _events(root: Path, name: str) -> list[dict]:
    rows = []
    for path in root.glob("*.jsonl"):
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("event") == name:
                rows.append(row)
    return rows


class FreshTotpDelayTests(unittest.TestCase):
    def test_the_wait_lands_in_the_next_authenticator_step(self):
        from tests.permissions import seconds_until_fresh_totp

        for now in (0.0, 1.0, 29.2, 30.0, 59.9):
            delay = seconds_until_fresh_totp(now)
            landed = now + delay
            self.assertGreaterEqual(landed, ((int(now) // 30 + 1) * 30) + 1)
            self.assertLessEqual(delay, 31)


if __name__ == "__main__":
    unittest.main()
