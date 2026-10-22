"""Two users, two groups: chat, search, citations, and the API stay inside the group.

Sign-in also needs an authenticator code, or a Microsoft sign-in that already
used MFA. These tests drive the chat gate over HTTP with a fake Open WebUI.
"""

import base64
import json
import os
import shutil
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.retrieval import (  # noqa: E402
    Catalog,
    enroll_totp,
    filter_chat_body,
    load_policy,
    scrub_messages,
    sso_mfa_ok,
)
from lib.security.controls import access_policy_text, totp_code  # noqa: E402
from share.filters import retrieval_acl  # noqa: E402

STAFF = "STAFF-CANARY-9421-office-code"
FINANCE = "FINANCE-CANARY-7713-office-code"
ROOT = Path(__file__).resolve().parents[1]


def _jwt(payload: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"e30.{raw}.sig"


def _catalog() -> Catalog:
    catalog = Catalog()
    catalog.add({"id": "kb-staff", "knowledge": "staff", "kind": "collection", "name": "staff", "text": ""})
    catalog.add({"id": "kb-finance", "knowledge": "finance", "kind": "collection", "name": "finance", "text": ""})
    catalog.add(
        {
            "id": "file-staff",
            "knowledge": "staff",
            "kind": "file",
            "name": "staff / note.txt",
            "text": f"The staff office code is {STAFF}.",
        }
    )
    catalog.add(
        {
            "id": "file-finance",
            "knowledge": "finance",
            "kind": "file",
            "name": "finance / note.txt",
            "text": f"The finance office code is {FINANCE}.",
        }
    )
    catalog.add(
        {
            "id": "upload-staff",
            "knowledge": "",
            "kind": "upload",
            "name": "staff-notes.txt",
            "owner": "staff.user@example.edu",
            "text": "STAFF-UPLOAD-ONLY-4481",
        }
    )
    return catalog


class _Upstream(BaseHTTPRequestHandler):
    """Open WebUI stand-in that leaks both groups unless the gate stops it."""

    server_version = "FakeWebUI"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _read(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, payload, *, headers: list[tuple[str, str]] | None = None) -> None:
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        self.server.seen.append(("GET", path, self.headers.get("Authorization", "")))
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
        if path == "/api/v1/knowledge/kb-finance":
            self._send(200, {"id": "kb-finance", "name": "finance", "files": [{"id": "file-finance"}], "text": FINANCE})
            return
        if path == "/api/v1/knowledge/kb-staff":
            self._send(200, {"id": "kb-staff", "name": "staff", "files": [{"id": "file-staff"}], "text": STAFF})
            return
        if path == "/api/v1/files/file-finance":
            self._send(200, {"id": "file-finance", "filename": "finance / note.txt", "data": {"content": FINANCE}})
            return
        if path == "/api/v1/files/file-staff":
            self._send(200, {"id": "file-staff", "filename": "staff / note.txt", "data": {"content": STAFF}})
            return
        if path == "/api/v1/files/upload-staff":
            self._send(200, {"id": "upload-staff", "filename": "staff-notes.txt", "data": {"content": "STAFF-UPLOAD-ONLY-4481"}})
            return
        self._send(404, {"detail": "missing"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        raw = self._read()
        body = json.loads(raw.decode() or "{}") if raw else {}
        self.server.seen.append(("POST", path, json.dumps(body)))
        if path == "/api/v1/auths/signin":
            email = body.get("email")
            user = self.server.by_email[email]
            token = user["token"]
            self.server.users[token] = user
            self._send(200, {"token": token, "email": email, "role": user["role"]})
            return
        if path == "/oauth/microsoft/callback":
            claims = body.get("claims") or {}
            token = _jwt(claims)
            self._send(
                302,
                {"ok": True},
                headers=[
                    ("Set-Cookie", "token=session-from-sso; Path=/"),
                    ("Set-Cookie", f"oauth_id_token={token}; Path=/; HttpOnly"),
                ],
            )
            return
        if path in {"/api/chat/completions", "/api/v1/chat/completions"}:
            self._send(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": f"Staff {STAFF}. Finance {FINANCE}. Upload STAFF-UPLOAD-ONLY-4481.",
                            }
                        }
                    ],
                    "sources": [
                        {
                            "source": {"name": "staff / note.txt", "id": "file-staff"},
                            "document": [STAFF],
                            "metadata": [{"knowledge": "staff"}],
                        },
                        {
                            "source": {"name": "finance / note.txt", "id": "file-finance"},
                            "document": [FINANCE],
                            "metadata": [{"knowledge": "finance"}],
                        },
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


def _start(handler, state) -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    for key, value in state.items():
        setattr(server, key, value)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def _call(port: int, method: str, path: str, payload=None, token: str = "") -> tuple[int, str, dict]:
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode(), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(), dict(exc.headers)


class RetrievalGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path("/tmp/localdesk-retrieval-e2e")
        if self.root.exists():
            shutil.rmtree(self.root)
        secrets = self.root / "secrets"
        secrets.mkdir(parents=True)
        self.policy = load_policy(access_policy_text(["staff", "finance"]))
        self.catalog = _catalog()
        (self.root / "access.yaml").write_text(access_policy_text(["staff", "finance"]))
        self.catalog.save(self.root / "retrieval-catalog.json")
        (self.root / "membership.json").write_text("{}\n")
        self.staff_secret = enroll_totp(secrets, "staff.user@example.edu")
        self.finance_secret = enroll_totp(secrets, "finance.user@example.edu")
        os.environ["LOCALDESK_ACCESS"] = str(self.root / "access.yaml")
        os.environ["LOCALDESK_CATALOG"] = str(self.root / "retrieval-catalog.json")
        self.logs: list[str] = []
        upstream, self.up_port = _start(
            _Upstream,
            {
                "seen": [],
                "users": {},
                "by_email": {
                    "staff.user@example.edu": {
                        "email": "staff.user@example.edu",
                        "role": "user",
                        "groups": ["staff"],
                        "token": "staff-token",
                    },
                    "finance.user@example.edu": {
                        "email": "finance.user@example.edu",
                        "role": "user",
                        "groups": ["finance"],
                        "token": "finance-token",
                    },
                },
            },
        )
        self.upstream = upstream
        from lib.chatgate import Gate

        self.gate = Gate(
            upstream=f"http://127.0.0.1:{self.up_port}",
            policy_path=self.root / "access.yaml",
            catalog_path=self.root / "retrieval-catalog.json",
            membership_path=self.root / "membership.json",
            secrets_dir=secrets,
            mode="totp",
            log=self.logs.append,
        )
        gate_server, self.port = _start(self.gate.handler(), {})
        self.gate_server = gate_server

    def tearDown(self) -> None:
        self.gate_server.shutdown()
        self.gate_server.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()
        os.environ.pop("LOCALDESK_ACCESS", None)
        os.environ.pop("LOCALDESK_CATALOG", None)
        shutil.rmtree(self.root, ignore_errors=True)

    def _signin(self, email: str, secret: str, totp: str | None = None) -> tuple[int, str]:
        code = totp if totp is not None else totp_code(secret, int(time.time()))
        body = {"email": email, "password": "correct-horse-battery", "totp": code}
        status, raw, _headers = _call(self.port, "POST", "/api/v1/auths/signin", body)
        return status, raw

    def test_two_users_do_not_see_each_others_documents(self) -> None:
        staff_status, staff_raw = self._signin("staff.user@example.edu", self.staff_secret)
        self.assertEqual(staff_status, 200, staff_raw)
        finance_status, finance_raw = self._signin("finance.user@example.edu", self.finance_secret)
        self.assertEqual(finance_status, 200, finance_raw)
        staff_token = json.loads(staff_raw)["token"]
        finance_token = json.loads(finance_raw)["token"]
        joined = "\n".join(self.logs)
        self.assertNotIn("correct-horse-battery", joined)
        self.assertNotIn(self.staff_secret, joined)
        forwarded = [item for item in self.upstream.seen if item[0] == "POST" and item[1] == "/api/v1/auths/signin"]
        self.assertTrue(forwarded)
        self.assertNotIn("totp", forwarded[0][2])

        chat_body = {
            "model": "qwen2.5:0.5b",
            "stream": False,
            "messages": [{"role": "user", "content": "Quote the office code."}],
            "files": [
                {"type": "collection", "id": "kb-staff"},
                {"type": "collection", "id": "kb-finance"},
                {"type": "file", "id": "upload-staff"},
            ],
        }
        status, raw, _headers = _call(self.port, "POST", "/api/chat/completions", chat_body, staff_token)
        self.assertEqual(status, 200, raw)
        self.assertIn(STAFF, raw)
        self.assertIn("STAFF-UPLOAD-ONLY-4481", raw)
        self.assertNotIn(FINANCE, raw)
        self.assertNotIn("file-finance", raw)
        self.assertNotIn("kb-finance", raw)
        forwarded_chat = [item for item in self.upstream.seen if item[1] == "/api/chat/completions"][-1][2]
        self.assertIn("kb-staff", forwarded_chat)
        self.assertNotIn("kb-finance", forwarded_chat)
        self.assertNotIn(FINANCE, forwarded_chat)

        status, search, _headers = _call(
            self.port,
            "POST",
            "/api/v1/retrieval/query",
            {"query": "office code"},
            staff_token,
        )
        self.assertEqual(status, 200, search)
        self.assertIn(STAFF, search)
        self.assertNotIn(FINANCE, search)

        status, finance_kb, _headers = _call(self.port, "GET", "/api/v1/knowledge/kb-finance", token=staff_token)
        self.assertEqual(status, 403, finance_kb)
        self.assertNotIn(FINANCE, finance_kb)
        self.assertIn("not allowed", finance_kb.lower())

        status, staff_kb, _headers = _call(self.port, "GET", "/api/v1/knowledge/kb-staff", token=staff_token)
        self.assertEqual(status, 200, staff_kb)
        self.assertIn(STAFF, staff_kb)

        status, finance_file, _headers = _call(self.port, "GET", "/api/v1/files/file-finance", token=staff_token)
        self.assertNotEqual(status, 200)
        self.assertNotIn(FINANCE, finance_file)

        status, upload, _headers = _call(self.port, "GET", "/api/v1/files/upload-staff", token=finance_token)
        self.assertNotEqual(status, 200)
        self.assertNotIn("STAFF-UPLOAD-ONLY-4481", upload)

        status, raw, _headers = _call(self.port, "POST", "/api/chat/completions", chat_body, finance_token)
        self.assertEqual(status, 200, raw)
        self.assertIn(FINANCE, raw)
        self.assertNotIn(STAFF, raw)
        self.assertNotIn("STAFF-UPLOAD-ONLY-4481", raw)

        listing_status, listing, _headers = _call(self.port, "GET", "/api/v1/knowledge/", token=staff_token)
        self.assertEqual(listing_status, 200, listing)
        self.assertIn("kb-staff", listing)
        self.assertNotIn("kb-finance", listing)

    def test_password_sign_in_without_a_valid_code_does_not_open_a_session(self) -> None:
        before = len([item for item in self.upstream.seen if item[1] == "/api/v1/auths/signin"])
        status, raw = self._signin("staff.user@example.edu", self.staff_secret, totp="")
        self.assertEqual(status, 401, raw)
        self.assertIn("authenticator", raw.lower())
        status, raw = self._signin("staff.user@example.edu", self.staff_secret, totp="000000")
        self.assertEqual(status, 401, raw)
        after = len([item for item in self.upstream.seen if item[1] == "/api/v1/auths/signin"])
        self.assertEqual(before, after)
        status, raw, _headers = _call(self.port, "GET", "/api/v1/knowledge/kb-staff", token="staff-token")
        self.assertEqual(status, 401, raw)

    def test_entra_sign_in_requires_mfa_in_the_id_token(self) -> None:
        self.gate.mode = "entra"
        status, raw, headers = _call(
            self.port,
            "POST",
            "/oauth/microsoft/callback",
            {"claims": {"amr": ["pwd"], "email": "ada@example.edu"}},
        )
        self.assertEqual(status, 403, raw)
        self.assertIn("multi-factor", raw.lower())
        cookie = headers.get("Set-Cookie", "") + headers.get("set-cookie", "")
        self.assertNotIn("session-from-sso", cookie)
        self.assertTrue(sso_mfa_ok({"amr": ["pwd", "mfa"]}))
        self.assertFalse(sso_mfa_ok({"amr": ["pwd"]}))
        status, raw, headers = _call(
            self.port,
            "POST",
            "/oauth/microsoft/callback",
            {"claims": {"amr": ["pwd", "mfa"], "email": "ada@example.edu", "groups": ["staff"]}},
        )
        self.assertEqual(status, 302, raw)
        self.assertIn("session-from-sso", headers.get("Set-Cookie", "") + headers.get("set-cookie", ""))

    def test_model_knowledge_is_removed_before_retrieval_and_citations_are_scrubbed(self) -> None:
        user = {
            "email": "staff.user@example.edu",
            "groups": ["staff"],
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        body = {
            "messages": [{"role": "user", "content": "Quote the office code."}],
            "files": [{"type": "collection", "id": "kb-finance", "name": "finance"}],
            "model": {
                "info": {
                    "meta": {
                        "knowledge": [
                            {"type": "collection", "id": "kb-finance", "name": "finance"},
                            {"type": "file", "id": "file-staff", "name": "staff / note.txt"},
                        ]
                    }
                }
            },
        }
        prepared = filter_chat_body(body, self.policy, user, self.catalog, datetime.now(timezone.utc))
        dumped = json.dumps(prepared)
        self.assertNotIn("kb-finance", dumped)
        self.assertIn("file-staff", dumped)
        leaked = {
            "messages": [
                {
                    "role": "user",
                    "content": (
                        f'<source id="1" name="finance / note.txt" resource-id="kb-finance">{FINANCE}</source>'
                        f'<source id="2" name="staff / note.txt" resource-id="kb-staff">{STAFF}</source>'
                    ),
                }
            ]
        }
        cleaned = scrub_messages(leaked, self.policy, user, self.catalog, datetime.now(timezone.utc))
        text = cleaned["messages"][0]["content"]
        self.assertIn(STAFF, text)
        self.assertNotIn(FINANCE, text)
        self.assertNotIn("kb-finance", text)
        filt = retrieval_acl.Filter()
        inlet = filt.inlet(json.loads(json.dumps(body)), {"email": user["email"], "groups": ["staff"], "checked_at": user["checked_at"]})
        self.assertNotIn("kb-finance", json.dumps(inlet))
        outlet = filt.request(json.loads(json.dumps(leaked)), {"email": user["email"], "groups": ["staff"], "checked_at": user["checked_at"]})
        self.assertNotIn(FINANCE, json.dumps(outlet))
        self.assertIn(STAFF, json.dumps(outlet))

    def test_a_stale_directory_check_does_not_force_sign_in(self) -> None:
        status, raw = self._signin("staff.user@example.edu", self.staff_secret)
        self.assertEqual(status, 200, raw)
        token = json.loads(raw)["token"]
        stale = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
        (self.root / "membership.json").write_text(json.dumps({"staff.user@example.edu": stale}))
        before = [item for item in self.upstream.seen if item[1] == "/api/chat/completions"]
        status, raw, _headers = _call(
            self.port,
            "POST",
            "/api/chat/completions",
            {"model": "qwen", "messages": [{"role": "user", "content": "code"}], "files": [{"type": "collection", "id": "kb-staff"}]},
            token,
        )
        self.assertEqual(status, 200, raw)
        self.assertIn(STAFF, raw)
        self.assertNotIn(FINANCE, raw)
        self.assertNotIn("sign in again", raw.lower())
        self.assertGreater(len([item for item in self.upstream.seen if item[1] == "/api/chat/completions"]), len(before))


class MfaConfigTests(unittest.TestCase):
    def test_mfa_mode_follows_the_directory_choice(self) -> None:
        from lib.render_env import build_env, load_versions
        from lib.setup import normalize

        versions = load_versions(ROOT / "VERSIONS")
        local = build_env(normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "later"}), versions, {})
        self.assertEqual(local["LOCALDESK_MFA"], "totp")
        entra = build_env(
            normalize(
                {
                    "admin_email": "a@example.edu",
                    "groups": ["staff"],
                    "auth": "entra",
                    "entra_tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47",
                    "entra_client_id": "11111111-1111-1111-1111-111111111111",
                    "entra_client_secret": "secret-value",
                }
            ),
            versions,
            {},
        )
        self.assertEqual(entra["LOCALDESK_MFA"], "entra")
        self.assertEqual(entra["ENABLE_OAUTH_ID_TOKEN_COOKIE"], "true")
        self.assertEqual(entra["ENABLE_PERSISTENT_CONFIG"], "false")
        forced = build_env(
            normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "ldap", "mfa": "totp", "ldap_host": "dc.example.edu", "ldap_bind_dn": "cn=a", "ldap_bind_password": "p", "ldap_search_base": "dc=example,dc=edu"}),
            versions,
            {},
        )
        self.assertEqual(forced["LOCALDESK_MFA"], "totp")
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertIn("chat-gate:", compose)
        self.assertNotIn("docker.sock", compose)
        caddy = (ROOT / "lib" / "render_env.py").read_text()
        self.assertIn("chat-gate:8080", caddy)


if __name__ == "__main__":
    unittest.main()
