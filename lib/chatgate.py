"""HTTP gate in front of Open WebUI.

Every browser and API call lands here. Password sign-in needs an authenticator
code. Microsoft sign-in needs an MFA claim. Retrieval answers are filtered
again before they leave, including chunks Open WebUI already assembled.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit

from lib.retrieval import (
    Catalog,
    filter_chat_body,
    group_names,
    jwt_payload,
    load_policy,
    scrub_payload,
    sso_mfa_ok,
    totp_secret,
)
from lib.security.controls import membership_stale, totp_code

STALE = "Your directory groups are out of date. Sign in again."
DENIED_KNOWLEDGE = "You are not allowed to open this knowledge base."
DENIED_FILE = "You are not allowed to open this file."
NEED_CODE = "Sign-in needs an authenticator code."
BAD_CODE = "That authenticator code is not valid."
NEED_MFA = "Microsoft sign-in needs multi-factor authentication."
NEED_SESSION = "Sign-in needs a second factor."


def _read_json(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text() or "{}")
    except json.JSONDecodeError:
        return {}
    return payload if isinstance(payload, dict) else {}


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n")
    temporary.replace(path)


class Gate:
    def __init__(
        self,
        upstream: str,
        policy_path: Path,
        catalog_path: Path,
        membership_path: Path,
        secrets_dir: Path,
        mode: str = "totp",
        admin_email: str = "",
        log=None,
        clock=None,
    ):
        self.upstream = upstream.rstrip("/")
        self.policy_path = policy_path
        self.catalog_path = catalog_path
        self.membership_path = membership_path
        self.secrets_dir = secrets_dir
        self.mode = mode
        self.admin_email = admin_email
        self.log = log or (lambda _message: None)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.sessions: dict[str, str] = {}

    def handler(self):
        gate = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "LocalDeskChat"

            def log_message(self, fmt: str, *args) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                self._go("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._go("POST")

            def do_PUT(self) -> None:  # noqa: N802
                self._go("PUT")

            def do_DELETE(self) -> None:  # noqa: N802
                self._go("DELETE")

            def _go(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                status, headers, raw = gate.serve(method, self.path, {key: value for key, value in self.headers.items()}, body)
                self.send_response(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

        return Handler

    def _note(self, message: str) -> None:
        self.log(message)

    def _policy(self) -> dict:
        text = self.policy_path.read_text() if self.policy_path.is_file() else "knowledge: {}\n"
        return load_policy(text)

    def _catalog(self) -> Catalog:
        return Catalog.load(self.catalog_path)

    def _checked(self, email: str) -> str:
        return str(_read_json(self.membership_path).get(email.strip().lower()) or "")

    def _touch(self, email: str) -> None:
        payload = _read_json(self.membership_path)
        payload[email.strip().lower()] = self.clock().isoformat()
        _write_json(self.membership_path, payload)

    def _user(self, email: str, groups: list[str]) -> dict:
        return {"email": email, "groups": groups, "checked_at": self._checked(email)}

    def _stale(self, user: dict) -> bool:
        checked = user.get("checked_at") or ""
        try:
            parsed = datetime.fromisoformat(str(checked).replace("Z", "+00:00"))
        except ValueError:
            return True
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return membership_stale(parsed, self.clock())

    def serve(self, method: str, path: str, headers: dict, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        target = path.split("?", 1)[0]
        if method == "POST" and target == "/api/v1/auths/signin":
            return self._signin(body)
        if target.startswith("/oauth/") and target.endswith("/callback"):
            return self._oauth(method, path, headers, body)
        if target in {"/health", "/healthz"}:
            return self._proxy(method, path, headers, body)
        email = self._session_email(headers)
        if not email:
            self._note(f"refused {method} {target}: no second factor")
            return self._json(401, {"detail": NEED_SESSION})
        groups = self._groups(headers, email)
        user = self._user(email, groups)
        if self._content_path(target) and self._stale(user):
            self._note(f"refused {method} {target}: directory check is stale")
            return self._json(403, {"detail": STALE})
        if method == "GET" and self._knowledge_id(target):
            return self._knowledge_get(target, user, method, path, headers, body)
        if method == "GET" and self._file_id(target):
            return self._file_get(target, user, method, path, headers, body)
        if method == "GET" and target.rstrip("/") == "/api/v1/knowledge":
            return self._knowledge_list(user, method, path, headers, body)
        outbound = body
        if method == "POST" and target in {"/api/chat/completions", "/api/v1/chat/completions"}:
            outbound = self._chat_request(body, user)
        status, response_headers, raw = self._proxy(method, path, headers, outbound)
        if status >= 400 or not raw:
            return status, response_headers, raw
        if not self._content_path(target):
            return status, response_headers, raw
        try:
            payload = json.loads(raw.decode())
        except json.JSONDecodeError:
            return status, response_headers, raw
        cleaned = scrub_payload(payload, self._policy(), user, self._catalog(), self.clock())
        return status, [("Content-Type", "application/json")], json.dumps(cleaned).encode()

    def _content_path(self, target: str) -> bool:
        return (
            target in {"/api/chat/completions", "/api/v1/chat/completions"}
            or target.startswith("/api/v1/retrieval/")
            or target.startswith("/api/v1/knowledge")
            or target.startswith("/api/v1/files")
        )

    def _knowledge_id(self, target: str) -> str:
        prefix = "/api/v1/knowledge/"
        if not target.startswith(prefix):
            return ""
        ident = target[len(prefix) :].split("/", 1)[0]
        return ident if ident and ident != "search" else ""

    def _file_id(self, target: str) -> str:
        prefix = "/api/v1/files/"
        if not target.startswith(prefix):
            return ""
        ident = target[len(prefix) :].split("/", 1)[0]
        return ident

    def _knowledge_list(self, user, method, path, headers, body):
        status, response_headers, raw = self._proxy(method, path, headers, body)
        try:
            payload = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            return status, response_headers, raw
        items = payload.get("items", payload if isinstance(payload, list) else [])
        visible = []
        policy = self._policy()
        catalog = self._catalog()
        for item in items:
            if not isinstance(item, dict):
                continue
            probe = {"id": item.get("id"), "name": item.get("name"), "type": "collection"}
            from lib.retrieval import keep_item

            if keep_item(probe, policy, user, catalog, self.clock()):
                visible.append(item)
        if isinstance(payload, dict) and "items" in payload:
            payload["items"] = visible
            encoded = payload
        else:
            encoded = visible
        return 200, [("Content-Type", "application/json")], json.dumps(encoded).encode()

    def _knowledge_get(self, target, user, method, path, headers, body):
        ident = self._knowledge_id(target)
        from lib.retrieval import keep_item

        probe = {"id": ident, "type": "collection"}
        if not keep_item(probe, self._policy(), user, self._catalog(), self.clock()):
            self._note(f"refused knowledge {ident}")
            return self._json(403, {"detail": DENIED_KNOWLEDGE})
        status, response_headers, raw = self._proxy(method, path, headers, body)
        return self._scrubbed(status, response_headers, raw, user)

    def _file_get(self, target, user, method, path, headers, body):
        ident = self._file_id(target)
        if not ident or "/" in ident:
            return self._proxy(method, path, headers, body)
        from lib.retrieval import keep_item

        probe = {"id": ident, "type": "file"}
        if not keep_item(probe, self._policy(), user, self._catalog(), self.clock()):
            self._note(f"refused file {ident}")
            return self._json(403, {"detail": DENIED_FILE})
        status, response_headers, raw = self._proxy(method, path, headers, body)
        return self._scrubbed(status, response_headers, raw, user)

    def _scrubbed(self, status, response_headers, raw, user):
        if status >= 400 or not raw:
            return status, response_headers, raw
        try:
            payload = json.loads(raw.decode())
        except json.JSONDecodeError:
            return status, response_headers, raw
        cleaned = scrub_payload(payload, self._policy(), user, self._catalog(), self.clock())
        return status, [("Content-Type", "application/json")], json.dumps(cleaned).encode()

    def _chat_request(self, body: bytes, user: dict) -> bytes:
        try:
            payload = json.loads(body.decode() or "{}")
        except json.JSONDecodeError:
            return body
        if not isinstance(payload, dict):
            return body
        filtered = filter_chat_body(payload, self._policy(), user, self._catalog(), self.clock())
        return json.dumps(filtered).encode()

    def _signin(self, body: bytes):
        try:
            payload = json.loads(body.decode() or "{}")
        except json.JSONDecodeError:
            return self._json(400, {"detail": "Sign-in needs an email and a password."})
        if not isinstance(payload, dict):
            return self._json(400, {"detail": "Sign-in needs an email and a password."})
        email = str(payload.get("email") or "").strip()
        code = str(payload.get("totp") or "").strip()
        if not email or not code:
            self._note("refused sign-in: authenticator code missing")
            return self._json(401, {"detail": NEED_CODE})
        secret = totp_secret(self.secrets_dir, email, self.admin_email or os.environ.get("WEBUI_ADMIN_EMAIL", ""))
        if not secret or not self._code_ok(secret, code):
            self._note("refused sign-in: authenticator code rejected")
            return self._json(401, {"detail": BAD_CODE if secret else NEED_CODE})
        forward = {key: value for key, value in payload.items() if key != "totp"}
        status, _headers, raw = self._proxy("POST", "/api/v1/auths/signin", {}, json.dumps(forward).encode())
        if status != 200:
            self._note("refused sign-in: directory rejected the password")
            return status, [("Content-Type", "application/json")], raw
        try:
            parsed = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            return self._json(502, {"detail": "Sign-in did not finish."})
        token = str(parsed.get("token") or "")
        if not token:
            return self._json(502, {"detail": "Sign-in did not finish."})
        self.sessions[token] = email
        self._touch(email)
        self._note("accepted sign-in")
        return 200, [("Content-Type", "application/json")], raw

    def _code_ok(self, secret: str, code: str) -> bool:
        import hmac
        import time

        moment = int(time.time())
        for offset in (0, -30, 30):
            if hmac.compare_digest(code, totp_code(secret, moment + offset)):
                return True
        return False

    def _oauth(self, method, path, headers, body):
        status, response_headers, raw = self._proxy(method, path, headers, body)
        claims = {}
        token_cookie = ""
        for key, value in response_headers:
            if key.lower() != "set-cookie":
                continue
            name, _, rest = value.partition("=")
            cookie_value = rest.split(";", 1)[0]
            if name.strip() == "oauth_id_token":
                claims = jwt_payload(cookie_value)
            if name.strip() == "token":
                token_cookie = cookie_value
        if self.mode == "entra" and not sso_mfa_ok(claims):
            self._note("refused Microsoft sign-in: MFA claim missing")
            return self._json(403, {"detail": NEED_MFA})
        if token_cookie:
            email = str(claims.get("email") or claims.get("preferred_username") or "")
            self.sessions[token_cookie] = email
            if email:
                self._touch(email)
        kept = [("Content-Type", "application/json")]
        if token_cookie and sso_mfa_ok(claims):
            kept.append(("Set-Cookie", f"token={token_cookie}; Path=/; HttpOnly"))
        return status, kept, raw

    def _session_email(self, headers: dict) -> str:
        header = ""
        for key, value in headers.items():
            if key.lower() == "authorization":
                header = value
                break
        token = header.removeprefix("Bearer ").strip()
        if not token:
            return ""
        return self.sessions.get(token, "")

    def _groups(self, headers: dict, email: str) -> list[str]:
        status, _headers, raw = self._proxy("GET", "/api/v1/auths/", headers, b"")
        groups: list[str] = []
        if status == 200:
            try:
                payload = json.loads(raw.decode() or "{}")
            except json.JSONDecodeError:
                payload = {}
            groups = group_names(payload.get("groups"))
        status, _headers, raw = self._proxy("GET", "/api/v1/users/groups", headers, b"")
        if status == 200:
            try:
                payload = json.loads(raw.decode() or "{}")
            except json.JSONDecodeError:
                payload = []
            parsed = group_names(payload if isinstance(payload, list) else payload.get("groups") if isinstance(payload, dict) else [])
            if parsed:
                groups = parsed
        return groups

    def _proxy(self, method: str, path: str, headers: dict, body: bytes):
        parts = urlsplit(self.upstream)
        connection = HTTPConnection(parts.hostname, parts.port or 80, timeout=60)
        outbound = {}
        for key, value in headers.items():
            if key.lower() in {"authorization", "content-type", "accept"}:
                outbound[key] = value
        if body and "Content-Type" not in outbound and "content-type" not in {key.lower() for key in outbound}:
            outbound["Content-Type"] = "application/json"
        try:
            connection.request(method, path, body=body or None, headers=outbound)
            response = connection.getresponse()
            raw = response.read()
            response_headers = [(key, value) for key, value in response.getheaders()]
            return response.status, response_headers, raw
        except OSError:
            return 502, [("Content-Type", "application/json")], json.dumps({"detail": "The chat service did not answer."}).encode()
        finally:
            connection.close()

    def _json(self, status: int, payload: dict):
        return status, [("Content-Type", "application/json")], json.dumps(payload).encode()


def main() -> None:
    from http.server import ThreadingHTTPServer

    state = Path(os.environ.get("LOCALDESK_STATE_DIR", "/etc/localdesk"))
    gate = Gate(
        upstream=os.environ.get("LOCALDESK_UPSTREAM", "http://open-webui:8080"),
        policy_path=Path(os.environ.get("LOCALDESK_ACCESS", str(state / "access.yaml"))),
        catalog_path=Path(os.environ.get("LOCALDESK_CATALOG", str(state / "retrieval-catalog.json"))),
        membership_path=Path(os.environ.get("LOCALDESK_MEMBERSHIP", str(state / "membership.json"))),
        secrets_dir=Path(os.environ.get("LOCALDESK_SECRETS", str(state / "secrets"))),
        mode=os.environ.get("LOCALDESK_MFA", "totp"),
        admin_email=os.environ.get("WEBUI_ADMIN_EMAIL", ""),
        log=lambda message: print(message, flush=True),
    )
    server = ThreadingHTTPServer(("0.0.0.0", 8080), gate.handler())
    server.serve_forever()


if __name__ == "__main__":
    main()
