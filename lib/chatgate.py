"""HTTP gate in front of Open WebUI.

Every browser and API call lands here. Password sign-in needs an authenticator
code. Microsoft sign-in needs an MFA claim. Retrieval answers are filtered
again before they leave, including chunks Open WebUI already assembled.
"""

from __future__ import annotations

from lib.compat import env_get

import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit

from lib.security.malware import DEFAULT_LIMIT

from lib.retrieval import (
    Catalog,
    annotate_citations,
    filter_chat_body,
    group_names,
    jwt_payload,
    load_policy,
    scrub_payload,
    sso_mfa_ok,
    totp_secret,
)
from lib.security.controls import totp_code
from lib.reuse import dlp_labels
from lib.copilot import CopilotError
from lib.copilot import analyze as analyze_sheet
from lib.copilot import create_meeting, create_office, mail_help, open_download, status_for
from lib.skills import SkillError, create as create_skill
from lib.skills import list_visible, submit as submit_skill, update as update_skill, use as use_skill, write_notice
from lib.skillspector import audit_fields
from lib.security.directory import RefreshResult, apply_directory_result, refresh_directory, refresh_due
from lib.security.lockout import locked, note_failure, note_success
from lib.gate_http import BUSY_DETAIL, accepted_target, routed_target, static_asset, transcribe_limit
from lib.security.gate_secret import load_secret, stamp
from lib.security.ratelimit import RateWindow
from lib.sessions import SessionBook, SessionError, client_ip, device_label

DENIED_KNOWLEDGE = "You are not allowed to open this knowledge base."
DENIED_FILE = "You are not allowed to open this file."
NEED_CODE = "That sign-in was not accepted. An authenticator code is required."
BAD_CODE = "That sign-in was not accepted. The authenticator code was rejected."
PASSWORD_REJECTED = "That sign-in was not accepted. The email or password was rejected."
NEED_MFA = "Microsoft sign-in needs multi-factor authentication."
NEED_SESSION = "Sign-in needs a second factor."
PAUSED = "The directory could not be reached. Chat is paused until it answers. You stay signed in."
DIRECTORY_END = "The directory rejected this account. Sign in again if it is still active."
DISABLED_ACCOUNT = "An administrator has disabled this account. Sign-in stays off until they enable it."
REVOKED_SESSION = "An administrator signed this session out."
IDLE_SESSION = "This session was idle too long. Sign in again."


def _model_catalog_path(target: str) -> bool:
    bare = target.split("?", 1)[0].rstrip("/")
    return bare in {"/api/models", "/api/v1/models"}


def counts_as_activity(method: str, target: str) -> bool:
    """Background polls must not keep a session alive. Sending or changing something does."""
    del target
    return method in {"POST", "PUT", "PATCH", "DELETE"}
WORKDAY_SESSION = "This session reached the workday limit. Sign in again."
LOCKED_ACCOUNT = "This account is locked after several refused sign-ins. Try again in 15 minutes."
_SKILL_PAGES = {
    "/wingman/skills": ("index.html", "text/html; charset=utf-8"),
    "/wingman/skills/": ("index.html", "text/html; charset=utf-8"),
    "/wingman/skills/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/wingman/skills/app.css": ("app.css", "text/css; charset=utf-8"),
}
_COPILOT_PAGES = {
    "/wingman/copilot": ("index.html", "text/html; charset=utf-8"),
    "/wingman/copilot/": ("index.html", "text/html; charset=utf-8"),
    "/wingman/copilot/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/wingman/copilot/app.css": ("app.css", "text/css; charset=utf-8"),
}
_AUTH_PAGES = {
    "/auth": ("index.html", "text/html; charset=utf-8"),
    "/auth/": ("index.html", "text/html; charset=utf-8"),
    "/auth/index.html": ("index.html", "text/html; charset=utf-8"),
    "/auth/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/auth/app.css": ("app.css", "text/css; charset=utf-8"),
}
_SIGNIN_PAGE = ("index.html", "text/html; charset=utf-8")
LOCKDOWN = "Ordinary sign-in is stopped. The break-glass account on this server is still accepted."
def _skill_flags(payload: dict) -> dict:
    return {
        "tools": bool(payload.get("tools")),
        "code": bool(payload.get("code")),
        "web": bool(payload.get("web")),
        "connectors": bool(payload.get("connectors")),
    }


def _scan_audit(email: str, result: dict) -> dict:
    fields = audit_fields(result.get("skillspector") if isinstance(result, dict) else {})
    fields["user"] = email
    fields["skill_id"] = result.get("id") or ""
    fields["kind"] = "skill"
    fields["outcome"] = "blocked" if result.get("status") == "blocked" else "scanned"
    return fields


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
    text = json.dumps(payload, indent=2) + "\n"
    temporary = path.with_suffix(path.suffix + ".tmp")
    try:
        temporary.write_text(text)
        temporary.replace(path)
    except OSError:
        path.write_text(text)


def _when(value) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _oauth_callback(target: str) -> bool:
    """Only /oauth/<provider>/callback. A longer path must not match."""
    parts = (target or "").split("/")
    return len(parts) == 4 and parts[0] == "" and parts[1] == "oauth" and parts[2] and parts[3] == "callback"


def _websocket_path(path: str) -> bool:
    """Only the chat socket. Dot segments, encoded or not, are refused."""
    from urllib.parse import unquote

    raw = (path or "").split("?", 1)[0]
    decoded = raw
    for _ in range(3):
        if ".." in decoded or "%2e" in decoded.lower():
            return False
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if ".." in decoded:
        return False
    return decoded.startswith("/ws/socket.io")


def _totp_mark_step(mark: str) -> int | None:
    _email, sep, raw = mark.rpartition(":")
    if not sep:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _lock_key(email: str, client: str) -> str:
    return f"{email.strip().lower()}|{client.strip() or 'unknown'}"


def _gate_file_env() -> dict | None:
    """Role lines for the chat gate. None when the file cannot be read."""
    path = os.environ.get("WINGMAN_GATE_ENV", "/run/wingman/chat-gate.env")
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        found = {}
        for line in text.splitlines():
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            found[key.strip()] = value.strip().strip('"').strip("'")
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    return found


def _gate_role_env() -> dict:
    """Role and alias keys come from the env file when it can be read.

    A cleared role is absent from that file. It must not come back from the
    environment this process was started with. A missing file still uses that
    environment.
    """
    file_env = _gate_file_env()
    if file_env is None:
        return dict(os.environ)
    merged = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("WINGMAN_ROLE_") and not key.startswith("WINGMAN_ALIAS_")
    }
    for key, value in file_env.items():
        if key.startswith("WINGMAN_ROLE_") or key.startswith("WINGMAN_ALIAS_"):
            merged[key] = value
    return merged


class _LiveStream:
    """Upstream event stream. The caller writes each chunk as it arrives."""

    def __init__(self, status: int, headers: list, response, connection) -> None:
        self.status = status
        self.headers = headers
        self._response = response
        self._connection = connection
        self.on_close = None
        self._closed = False

    def read(self, size: int = 512) -> bytes:
        # read() fills until the declared length or the socket closes, so the
        # first token waits for the last. read1 returns bytes already here.
        response = self._response
        remaining = getattr(response, "length", None)
        if remaining == 0:
            return b""
        fp = getattr(response, "fp", None)
        if fp is None:
            return b""
        amount = size if remaining is None else min(size, remaining)
        reader = getattr(fp, "read1", None) or fp.read
        chunk = reader(amount)
        if remaining is not None:
            response.length = max(0, remaining - len(chunk))
        return chunk

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._connection.close()
        finally:
            done = self.on_close
            self.on_close = None
            if done:
                done()


def _upstream_timeout() -> float:
    """How long one call to webui-guard may sit before a 504.

    The guard gives up a little sooner and names open-webui. Ingest's own
    client stops at 120 seconds, so this one try stays inside that.
    """
    raw = os.environ.get("WINGMAN_UPSTREAM_TIMEOUT", "60")
    try:
        value = float(raw)
    except ValueError:
        return 60.0
    if value <= 0:
        return 60.0
    return value


def _upload_limit() -> int:
    raw = env_get("WINGMAN_MAX_UPLOAD_BYTES", str(DEFAULT_LIMIT))
    try:
        value = int(str(raw).strip() or str(DEFAULT_LIMIT))
    except ValueError:
        return DEFAULT_LIMIT
    if value <= 0:
        return DEFAULT_LIMIT
    return value


def _max_body() -> int:
    """Largest body this process will read. Over that, the reply is 413 and the socket is not read.

    The default sits one mebibyte above WINGMAN_MAX_UPLOAD_BYTES, so a file
    the upload check allows is not refused here.
    """
    raw = os.environ.get("WINGMAN_GATE_MAX_BODY", "")
    if str(raw).strip():
        try:
            value = int(str(raw).strip())
        except ValueError:
            value = 0
        if value > 0:
            return value
    return _upload_limit() + 1024 * 1024


# Same count as webui-guard (lib.gate_http.transcribe_limit). Each process has its own semaphore.
_TRANSCRIBE_SLOTS = threading.BoundedSemaphore(transcribe_limit())
_TRANSCRIBE_BUSY = ('{"detail":"' + BUSY_DETAIL + '"}').encode()


def _call_budget(method: str, path: str) -> float:
    """Knowledge create waits on an embedding call. Other calls keep the short budget.

    The guard allows that route 100 seconds and then names open-webui. This
    side waits 110, still inside ingest's 120 second client. A transcription
    waits 190 seconds, above the guard's 180 second header budget, so the
    guard's 504 is the one the client sees.
    """
    target = routed_target(path).rstrip("/")
    if method.upper() == "POST" and target == "/api/v1/audio/transcriptions":
        return 190.0
    if method.upper() != "POST" or target != "/api/v1/knowledge/create":
        return _upstream_timeout()
    raw = os.environ.get("WINGMAN_KNOWLEDGE_TIMEOUT", "110")
    try:
        value = float(raw)
    except ValueError:
        value = 110.0
    if value <= 0:
        value = 110.0
    return min(value, 110.0)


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
        audit_dir: Path | None = None,
        sessions_path: Path | None = None,
        transport=None,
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
        self.audit_dir = audit_dir
        self.transport = transport
        self.gate_secret = load_secret(env_get("WINGMAN_GATE_SECRET_FILE", ""))
        self.refresher = None
        self.sessions_path = sessions_path or (membership_path.parent / "runtime" / "chat-sessions.json")
        self.lockouts = self.sessions_path.parent / "lockouts.json"
        self.lockdown_path = self.sessions_path.parent / "lockdown"
        self.rates = RateWindow()
        self.upstream_attempts = 0
        self.signin_rates = RateWindow(limit=10, window_seconds=900)
        self._used_totp: set[str] = set()
        self._totp_lock = threading.Lock()
        self._chat_roles: dict[str, tuple[str, float]] = {}
        self.book = SessionBook(self.sessions_path)
        self.sessions: dict[str, str] = {}

    def handler(self):
        gate = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "WingmanChat"
            timeout = 30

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
                upgrade = (self.headers.get("Upgrade") or "").strip()
                target = self.path.split("?", 1)[0]
                if upgrade:
                    # Exact token only. "websocketx" and a knowledge URL must not
                    # skip the access checks by looking a bit like a socket.
                    if upgrade.lower() != "websocket" or not _websocket_path(target):
                        message = b'{"detail":"This upgrade is not accepted."}'
                        self.send_response(400)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(message)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(message)
                        return
                    gate._relay_websocket(self)
                    return
                raw_length = self.headers.get("Content-Length")
                try:
                    length = int(raw_length) if raw_length not in (None, "") else 0
                except ValueError:
                    length = -1
                if length < 0:
                    message = b'{"detail":"That content length is not accepted."}'
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(message)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(message)
                    return
                if length > _max_body():
                    message = json.dumps({"detail": f"Files can be up to {_upload_limit() // (1024 * 1024)} MB."}).encode()
                    self.send_response(413)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(message)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(message)
                    return
                body = self.rfile.read(length) if length else b""
                client = self.client_address[0] if isinstance(self.client_address, tuple) else ""
                started = time.monotonic()
                status, headers, raw = gate.serve(
                    method,
                    self.path,
                    {key: value for key, value in self.headers.items()},
                    body,
                    client,
                )
                if target.rstrip("/") == "/api/v1/knowledge/create":
                    gate._note(f"{method} {target} -> {status} in {time.monotonic() - started:.1f}s")
                elif target not in {"/health", "/healthz"}:
                    gate._note(f"{method} {target} -> {status}")
                self.send_response(status)
                # Upstream responses are already decoded. Forwarding
                # Transfer-Encoding: chunked makes the browser read the
                # event stream as chunk sizes, so the model reply never appears.
                # A live event stream is written as the bytes arrive, with no
                # Content-Length, so the first token is not held for the last.
                streaming = isinstance(raw, _LiveStream)
                for key, value in headers:
                    if key.lower() in {"transfer-encoding", "content-length"}:
                        continue
                    self.send_header(key, value)
                if streaming:
                    self.send_header("Cache-Control", "no-cache, no-transform")
                    self.send_header("X-Accel-Buffering", "no")
                    self.close_connection = True
                    try:
                        import socket

                        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                    self.end_headers()
                    self.wfile.flush()
                    try:
                        while True:
                            chunk = raw.read(512)
                            if not chunk:
                                break
                            # wfile is buffered. sendall puts this token on
                            # the socket before the next one is read.
                            self.connection.sendall(chunk)
                    except (BrokenPipeError, ConnectionResetError, TimeoutError):
                        self.close_connection = True
                    finally:
                        raw.close()
                    return
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True

        return Handler

    def _note(self, message: str) -> None:
        self.log(message)

    def _policy(self) -> dict:
        text = self.policy_path.read_text() if self.policy_path.is_file() else "knowledge: {}\n"
        return load_policy(text)

    def _catalog(self) -> Catalog:
        return Catalog.load(self.catalog_path)

    def _member(self, email: str) -> dict:
        raw = _read_json(self.membership_path).get(email.strip().lower())
        if isinstance(raw, str):
            checked = raw
            groups: list[str] = []
            extra: dict = {}
        elif isinstance(raw, dict):
            checked = str(raw.get("succeeded_at") or raw.get("checked_at") or "")
            groups = [str(item) for item in raw.get("groups") or [] if str(item).strip()]
            extra = raw
        else:
            checked = ""
            groups = []
            extra = {}
        return {
            "succeeded_at": checked,
            "groups": groups,
            "unreachable_since": str(extra.get("unreachable_since") or ""),
            "attempted_at": str(extra.get("attempted_at") or ""),
            "directory_state": str(extra.get("directory_state") or ""),
            "grace_logged": bool(extra.get("grace_logged")),
            "pause_logged": bool(extra.get("pause_logged")),
        }

    def _save_member(self, email: str, member: dict) -> None:
        payload = _read_json(self.membership_path)
        payload[email.strip().lower()] = {
            "checked_at": self.clock().isoformat() if member.get("directory_state") != "paused" else str(member.get("succeeded_at") or ""),
            "succeeded_at": str(member.get("succeeded_at") or ""),
            "groups": list(member.get("groups") or []),
            "unreachable_since": str(member.get("unreachable_since") or ""),
            "attempted_at": str(member.get("attempted_at") or ""),
            "directory_state": str(member.get("directory_state") or ""),
            "grace_logged": bool(member.get("grace_logged")),
            "pause_logged": bool(member.get("pause_logged")),
        }
        _write_json(self.membership_path, payload)

    def _touch(self, email: str, groups: list[str] | None = None) -> None:
        member = self._member(email)
        now = self.clock().isoformat()
        member["succeeded_at"] = now
        member["directory_state"] = "ok"
        member["unreachable_since"] = ""
        member["attempted_at"] = ""
        member["grace_logged"] = False
        member["pause_logged"] = False
        if groups is not None:
            member["groups"] = groups
        self._save_member(email, member)

    def serve(self, method: str, path: str, headers: dict, body: bytes, client: str = "") -> tuple[int, list[tuple[str, str]], bytes]:
        client = client_ip(headers, client)
        target = path.split("?", 1)[0]
        if not accepted_target(target):
            self._note(f"refused {method} {target}: address is not accepted")
            return self._json(400, {"detail": "That address is not accepted."})
        target = routed_target(target)
        if method == "GET" and target in _SKILL_PAGES:
            return self._skill_file(target)
        if method == "GET" and target in _COPILOT_PAGES:
            return self._static_page("copilot", _COPILOT_PAGES[target])
        if method == "GET" and (
            target.startswith("/wingman/brand") or target in {"/wingman/manifest.webmanifest", "/wingman/favicon"}
        ):
            branded = self._brand_asset(target)
            if branded is not None:
                return branded
        if method == "GET" and target in _AUTH_PAGES:
            return self._static_page("auth", _AUTH_PAGES[target])
        if (
            target not in {"/health", "/healthz"}
            and not (static_asset(target) and not target.startswith("/api"))
            and client
            and not self.rates.allow(client, self.clock())
        ):
            self._note("refused: rate limit")
            return self._json(429, {"detail": "Too many requests from this address. Wait a minute and try again."})
        if method == "POST" and target == "/api/v1/auths/signin":
            return self._signin(body, headers, client)
        if _oauth_callback(target):
            return self._oauth(method, path, headers, body, client)
        if target in {"/health", "/healthz"}:
            return self._proxy(method, path, headers, body)
        email, failure = self._authenticate(headers, touch=counts_as_activity(method, target))
        if failure:
            if method == "GET" and target == "/":
                return self._static_page("auth", _SIGNIN_PAGE)
            self._note(f"refused {method} {target}: session closed")
            return failure
        action, groups = self._directory(email, headers)
        if action == "end":
            self._note(f"refused {method} {target}: directory rejected the account")
            return self._end(DIRECTORY_END)
        user = {"email": email, "groups": groups, "checked_at": self._retrieval_clock(email, action)}
        if self._locked_down() and not self._break_glass(email):
            self._note(f"refused {method} {target}: lockdown")
            return self._json(403, {"detail": LOCKDOWN})
        if target.startswith("/api/wingman/skills"):
            return self._skill_api(method, user, body)
        if target.startswith("/api/wingman/copilot"):
            return self._copilot_api(method, path, user, body, self._bearer(headers))
        if action == "pause" and (self._content_path(target) or self._upgrade(headers)):
            self._note(f"paused {method} {target}: directory unreachable")
            return self._pause()
        if target.startswith("/api/wingman/memory") or target.startswith("/api/wingman/history"):
            return self._memory_api(method, target, user, body)
        if method in {"POST", "PUT", "PATCH", "DELETE"} and (
            target.startswith("/api/v1/knowledge") or target.startswith("/api/v1/files")
        ):
            refused = self._refuse_mutation(method, target, user)
            if refused:
                return refused
        if method == "GET" and self._knowledge_id(target):
            return self._knowledge_get(target, user, method, path, headers, body)
        if method == "GET" and self._file_id(target):
            return self._file_get(target, user, method, path, headers, body)
        if method == "GET" and target.rstrip("/") == "/api/v1/knowledge":
            return self._knowledge_list(user, method, path, headers, body)
        outbound = body
        ticket = {"id": ""}
        if method == "POST" and target in {"/api/chat/completions", "/api/v1/chat/completions"}:
            ticket = self._begin_model_turn()
            if ticket.get("action") == "hold":
                ticket = self._swap_board().await_turn(ticket)
            if ticket.get("action") == "hold":
                self._note("held chat: model drain")
                return self._json(503, {"detail": ticket.get("message") or "The model is changing. Try again in a few seconds."})
            outbound = self._chat_request(body, user, model=str(ticket.get("model") or ""))
        try:
            status, response_headers, raw = self._proxy(method, path, headers, outbound, token=self._bearer(headers))
        except Exception:
            self._end_model_turn(ticket)
            raise
        if isinstance(raw, _LiveStream):
            raw.on_close = lambda: self._end_model_turn(ticket)
            return status, response_headers, raw
        self._end_model_turn(ticket)
        if status >= 400 or not raw:
            return status, response_headers, raw
        if method == "GET" and _model_catalog_path(target):
            return status, response_headers, self._filter_model_list(raw, email, headers)
        if not self._content_path(target):
            return status, response_headers, raw
        try:
            payload = json.loads(raw.decode())
        except json.JSONDecodeError:
            return status, response_headers, raw
        cleaned = scrub_payload(payload, self._policy(), user, self._catalog(), self.clock())
        cleaned = annotate_citations(cleaned, self._catalog())
        encoded = json.dumps(cleaned).encode()
        return self._with_dlp(email, status, [("Content-Type", "application/json")], encoded)

    def _chat_admin(self, email: str, headers: dict) -> bool:
        if self._break_glass(email):
            return True
        now = float(self.clock().timestamp())
        cached = self._chat_roles.get(email)
        if cached is not None:
            role, seen = cached
            if role and now - seen < 300:
                return role == "admin"
        status, _headers, raw = self._proxy("GET", "/api/v1/auths/", headers, b"")
        role = ""
        if status == 200 and raw:
            try:
                payload = json.loads(raw.decode() or "{}")
            except json.JSONDecodeError:
                payload = {}
            if isinstance(payload, dict):
                role = str(payload.get("role") or "").strip()
        if role:
            self._chat_roles[email] = (role, now)
        else:
            self._chat_roles.pop(email, None)
        return role == "admin"

    def _filter_model_list(self, raw: bytes, email: str, headers: dict) -> bytes:
        from lib.models import filter_picker, published_chat_aliases

        try:
            payload = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            return raw
        published = published_chat_aliases(_gate_role_env())
        filtered = filter_picker(payload, admin=self._chat_admin(email, headers), published=published)
        return json.dumps(filtered).encode()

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
        return self._with_dlp(str(user.get("email") or ""), status, [("Content-Type", "application/json")], json.dumps(cleaned).encode())

    def _with_dlp(self, email: str, status: int, headers: list, raw: bytes):
        labels = dlp_labels(raw.decode("utf-8", "replace") if raw else "")
        if not labels:
            return status, headers, raw
        self._audit("dlp.warning", {"user": email, "labels": labels, "outcome": "warn"})
        return status, list(headers) + [("X-Wingman-DLP", ",".join(labels))], raw

    def _chat_request(self, body: bytes, user: dict, model: str = "") -> bytes:
        try:
            payload = json.loads(body.decode() or "{}")
        except json.JSONDecodeError:
            return body
        if not isinstance(payload, dict):
            return body
        filtered = filter_chat_body(payload, self._policy(), user, self._catalog(), self.clock())
        if model:
            filtered["model"] = model
        note = self._memory_note(str(user.get("email") or ""))
        messages = filtered.get("messages")
        if note and isinstance(messages, list):
            filtered["messages"] = [{"role": "system", "content": note}, *messages]
        return json.dumps(filtered).encode()

    def _retrieval_clock(self, email: str, action: str) -> str:
        """When the directory groups were actually confirmed.

        A grace window extends the last known groups on purpose. Outside that
        window, a recent failed attempt must not make a days-old check look fresh.
        """
        from lib.security.controls import membership_stale

        member = self._member(email)
        now = self.clock()
        if action == "grace" or member.get("directory_state") == "grace":
            if not self._grace_over(member, now, int(self.book.settings()["grace_minutes"])):
                return now.isoformat()
        if action == "refresh":
            return now.isoformat()
        succeeded = _when(member.get("succeeded_at"))
        if succeeded is None:
            return "1970-01-01T00:00:00+00:00"
        if membership_stale(succeeded, now) and member.get("directory_state") not in {"ok", ""}:
            return succeeded.isoformat()
        if membership_stale(succeeded, now) and action == "keep":
            # Refresh was skipped because a recent attempt exists, but the last
            # success is older than the window. Retrieval has to see that age.
            return succeeded.isoformat()
        return succeeded.isoformat()

    def _swap_board(self):
        from lib.engine_swap import SwapBoard

        return SwapBoard(self.sessions_path.parent / "engine-swap.json")

    def _begin_model_turn(self) -> dict:
        try:
            return self._swap_board().start()
        except OSError:
            return {"action": "serve", "model": "", "id": "", "passthrough": True}

    def _end_model_turn(self, ticket: dict) -> None:
        ident = str((ticket or {}).get("id") or "")
        if not ident:
            return
        try:
            self._swap_board().finish(ident)
        except OSError:
            return

    def _memory_store(self):
        from lib.memory import MemoryStore

        return MemoryStore(self.sessions_path.parent / "memory")

    def _memory_note(self, email: str) -> str:
        if not email:
            return ""
        try:
            return self._memory_store().prompt_note(email)
        except Exception:
            return ""

    def _memory_api(self, method: str, target: str, user: dict, body: bytes):
        from lib.memory import MemoryError, MemoryStore

        email = str(user.get("email") or "")
        store = MemoryStore(self.sessions_path.parent / "memory")
        try:
            payload = json.loads(body.decode() or "{}") if body else {}
        except json.JSONDecodeError:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        try:
            if target.startswith("/api/wingman/memory"):
                if method == "GET":
                    return self._json(200, {"policy": store.policy(), "memory": store.record(email)})
                if method == "POST":
                    saved = store.save_record(
                        email,
                        text=payload.get("text") if "text" in payload else None,
                        enabled=payload.get("enabled") if "enabled" in payload else None,
                    )
                    return self._json(200, {"memory": saved})
            if target.startswith("/api/wingman/history"):
                if method == "GET":
                    chat_id = str(payload.get("id") or "")
                    if chat_id:
                        return self._json(200, {"chat": store.read_chat(email, chat_id)})
                    return self._json(200, {"chats": store.list_chats(email)})
                if method == "POST":
                    saved = store.save_chat(email, str(payload.get("id") or ""), payload.get("messages") or [])
                    return self._json(200, saved)
        except MemoryError as exc:
            return self._json(400, {"detail": str(exc)})
        return self._json(404, {"detail": "That page is not part of Wingman."})

    def _refuse_mutation(self, method: str, target: str, user: dict):
        from lib.retrieval import keep_item

        ident = self._knowledge_id(target) or self._file_id(target)
        if self._break_glass(str(user.get("email") or "")):
            return None
        if ident:
            kind = "collection" if "/api/v1/knowledge/" in target else "file"
            probe = {"id": ident, "type": kind}
            if not keep_item(probe, self._policy(), user, self._catalog(), self.clock()):
                self._note(f"refused {method} {target}")
                detail = DENIED_KNOWLEDGE if kind == "collection" else DENIED_FILE
                return self._json(403, {"detail": detail})
            return None
        bare = target.split("?", 1)[0].rstrip("/")
        if bare in {"/api/v1/knowledge", "/api/v1/knowledge/create"}:
            self._note(f"refused {method} {target}: knowledge create")
            return self._json(403, {"detail": "Knowledge bases are created by an administrator."})
        return None

    def _signin(self, body: bytes, headers: dict, client: str):
        try:
            payload = json.loads(body.decode() or "{}")
        except json.JSONDecodeError:
            return self._json(400, {"detail": "Sign-in needs an email and a password."})
        if not isinstance(payload, dict):
            return self._json(400, {"detail": "Sign-in needs an email and a password."})
        email = str(payload.get("email") or "").strip()
        code = str(payload.get("totp") or "").strip()
        # A lock on the email alone lets anyone who can guess the address
        # freeze that person out. Count this address together with the email.
        lock = _lock_key(email, client)
        if client and not self.signin_rates.allow(client, self.clock()):
            self._note("refused sign-in: too many attempts from this address")
            return self._json(429, {"detail": "Too many sign-in attempts from this address. Wait and try again."})
        if email and locked(self.lockouts, lock, self.clock()):
            self._note("refused sign-in: account locked")
            return self._json(429, {"detail": LOCKED_ACCOUNT})
        if email and self._locked_down() and not self._break_glass(email):
            self._note("refused sign-in: lockdown")
            return self._json(403, {"detail": LOCKDOWN})
        if not email or not code:
            self._note("refused sign-in: authenticator code missing")
            return self._json(401, {"detail": NEED_CODE})
        secret = totp_secret(self.secrets_dir, email, self.admin_email or os.environ.get("WEBUI_ADMIN_EMAIL", ""))
        if not secret or not self._code_ok(secret, email, code):
            if email:
                note_failure(self.lockouts, lock, self.clock())
            self._note("refused sign-in: authenticator code rejected")
            return self._json(401, {"detail": BAD_CODE})
        if self.book.disabled(email):
            self._note("refused sign-in: account disabled by an administrator")
            return self._end(DISABLED_ACCOUNT)
        forward = {key: value for key, value in payload.items() if key != "totp"}
        status, _headers, raw = self._proxy("POST", "/api/v1/auths/signin", {}, json.dumps(forward).encode())
        if status != 200:
            note_failure(self.lockouts, lock, self.clock())
            self._note("refused sign-in: directory rejected the password")
            detail = PASSWORD_REJECTED
            try:
                upstream = json.loads(raw.decode() or "{}")
                reason = str(upstream.get("detail") or "") if isinstance(upstream, dict) else ""
            except json.JSONDecodeError:
                reason = ""
            if reason:
                detail = f"{PASSWORD_REJECTED} {reason}"
            return self._json(401, {"detail": detail})
        try:
            parsed = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            return self._json(502, {"detail": "Sign-in did not finish."})
        token = str(parsed.get("token") or "")
        if not token:
            return self._json(502, {"detail": "Sign-in did not finish."})
        note_success(self.lockouts, lock, self.clock())
        try:
            self._remember(token, email, headers, client)
        except Exception as exc:
            from lib.sessions import SessionError

            if isinstance(exc, SessionError):
                self._note("refused sign-in: revoked token")
                return self._end(REVOKED_SESSION)
            raise
        self._touch(email)
        self._note("accepted sign-in")
        # The browser session is this cookie. Returning only the JSON token leaves
        # Open WebUI on the splash: later calls have no session and come back 401.
        cookie = f"token={token}; Path=/{self._cookie_flags(headers)}"
        response_headers = [("Content-Type", "application/json"), ("Set-Cookie", cookie)]
        for key, value in _headers:
            if key.lower() == "set-cookie" and not value.lower().startswith("token="):
                response_headers.append((key, value))
        return 200, response_headers, raw

    def _code_ok(self, secret: str, email: str, code: str) -> bool:
        import hmac

        moment = int(self.clock().timestamp())
        current = moment // 30
        with self._totp_lock:
            for offset in (0, -30, 30):
                if not hmac.compare_digest(code, totp_code(secret, moment + offset)):
                    continue
                step = (moment + offset) // 30
                mark = f"{email.strip().lower()}:{step}"
                if mark in self._used_totp:
                    return False
                self._used_totp.add(mark)
                window = {current - 1, current, current + 1}
                self._used_totp = {item for item in self._used_totp if _totp_mark_step(item) in window}
                return True
            return False

    def _cookie_flags(self, headers: dict) -> str:
        proto = self._header(headers, "x-forwarded-proto").split(",")[0].strip().lower()
        secure = "; Secure" if proto == "https" else ""
        return f"; HttpOnly; SameSite=Lax{secure}"

    def _oauth(self, method, path, headers, body, client: str = ""):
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
        email = str(claims.get("email") or claims.get("preferred_username") or "")
        if email and self.book.disabled(email):
            self._note("refused Microsoft sign-in: account disabled by an administrator")
            return self._end(DISABLED_ACCOUNT)
        if token_cookie and email:
            self._remember(token_cookie, email, headers, client)
            self._touch(email)
        kept = [("Content-Type", "application/json")]
        if token_cookie and sso_mfa_ok(claims):
            kept.append(("Set-Cookie", f"token={token_cookie}; Path=/{self._cookie_flags(headers)}"))
        return status, kept, raw

    def _remember(self, token: str, email: str, headers: dict, client: str) -> None:
        self.sessions[token] = email
        self.book.record(
            token,
            email,
            device=device_label(self._header(headers, "user-agent")),
            ip=client_ip(headers, client),
            now=self.clock(),
        )

    def _authenticate(self, headers: dict, *, touch: bool = True):
        token = self._bearer(headers)
        if not token:
            return "", self._json(401, {"detail": NEED_SESSION})
        status, record = self.book.accept(token, self.clock(), self.book.settings(), touch=touch)
        if status != "ok":
            return "", self._end(self._session_message(status))
        return str(record.get("email") or ""), None

    def _session_message(self, status: str) -> str:
        if status == "disabled":
            return DISABLED_ACCOUNT
        if status == "idle":
            return IDLE_SESSION
        if status == "absolute":
            return WORKDAY_SESSION
        if status == "revoked":
            return REVOKED_SESSION
        return NEED_SESSION

    def _directory(self, email: str, headers: dict) -> tuple[str, list[str]]:
        member = self._member(email)
        settings = self.book.settings()
        now = self.clock()
        groups = list(member["groups"])
        succeeded = _when(member["succeeded_at"])
        attempted = _when(member["attempted_at"])
        since = _when(member["unreachable_since"])
        if not refresh_due(succeeded, attempted, now, int(settings["refresh_minutes"])):
            if member["directory_state"] == "paused" or self._grace_over(member, now, int(settings["grace_minutes"])):
                return "pause", groups
            if not groups:
                groups = self._groups(headers, email)
            return "keep", groups
        result = self._refresh(email, groups)
        action, new_since = apply_directory_result(result, since, now, int(settings["grace_minutes"]))
        member["attempted_at"] = now.isoformat()
        if action == "refresh":
            member["groups"] = list(result.groups)
            member["succeeded_at"] = now.isoformat()
            member["unreachable_since"] = ""
            member["directory_state"] = "ok"
            member["grace_logged"] = False
            member["pause_logged"] = False
            self._save_member(email, member)
            return "refresh", list(result.groups)
        if action == "end":
            member["directory_state"] = "end"
            self._save_member(email, member)
            self._audit("directory.rejected", {"user": email, "reason": result.detail or result.status, "actor": "chat-gate"})
            try:
                self.book.revoke_user(email, actor="chat-gate", reason=result.detail or f"The directory reported this account as {result.status}.", now=now)
            except SessionError:
                self._note("could not record the directory rejection")
            return "end", []
        if action == "grace":
            kept = list(member["groups"]) or list(result.groups)
            if not kept:
                kept = self._groups(headers, email)
            member["groups"] = kept
            member["unreachable_since"] = (new_since or now).isoformat()
            member["directory_state"] = "grace"
            if not member["grace_logged"]:
                self._audit(
                    "directory.grace",
                    {"user": email, "reason": "The directory could not be reached. Last known groups stay in use.", "actor": "chat-gate"},
                )
                member["grace_logged"] = True
            self._save_member(email, member)
            return "grace", kept
        member["unreachable_since"] = (new_since or now).isoformat()
        member["directory_state"] = "paused"
        if not member["pause_logged"]:
            self._audit(
                "directory.paused",
                {"user": email, "reason": "The directory stayed unreachable past the grace window. Chat is paused.", "actor": "chat-gate"},
            )
            member["pause_logged"] = True
        self._save_member(email, member)
        return "pause", list(member["groups"])

    def _grace_over(self, member: dict, now: datetime, grace_minutes: int) -> bool:
        if member.get("directory_state") not in {"grace", "paused"}:
            return False
        since = _when(member.get("unreachable_since"))
        if since is None:
            return False
        return now >= since + timedelta(minutes=grace_minutes)

    def _refresh(self, email: str, groups: list[str]) -> RefreshResult:
        if self.refresher:
            result = self.refresher(email, groups)
            if isinstance(result, RefreshResult):
                return result
            return RefreshResult(str(getattr(result, "status", "unreachable")), tuple(getattr(result, "groups", ()) or ()))
        return refresh_directory(
            email,
            auth=env_get("WINGMAN_AUTH", "local"),
            env=dict(os.environ),
            transport=self.transport,
        )

    def _locked_down(self) -> bool:
        return self.lockdown_path.is_file()

    def _break_glass(self, email: str) -> bool:
        admin = (self.admin_email or os.environ.get("WEBUI_ADMIN_EMAIL", "")).strip().lower()
        return bool(admin) and email.strip().lower() == admin

    def _audit(self, event: str, fields: dict) -> None:
        if not self.audit_dir:
            return
        try:
            from lib.security.auditlog import append_event

            append_event(self.audit_dir, event, fields)
        except OSError:
            self._note(f"audit skipped for {event}")

    def _skill_file(self, target: str):
        return self._static_page("skills", _SKILL_PAGES[target])

    def _brand_asset(self, target: str):
        from lib.branding import describe, load, manifest, read_asset, stylesheet

        runtime = self.sessions_path.parent
        record = load(runtime)
        if target == "/wingman/brand.js":
            path = Path(__file__).resolve().parents[1] / "share" / "brand.js"
            if not path.is_file():
                return self._json(404, {"detail": "That page is not on this server."})
            return 200, [("Content-Type", "text/javascript; charset=utf-8")], path.read_bytes()
        if target == "/wingman/brand.css":
            return 200, [("Content-Type", "text/css; charset=utf-8")], stylesheet(record).encode()
        if target == "/wingman/branding.json":
            return self._json(200, describe(record, "/wingman"))
        if target == "/wingman/manifest.webmanifest":
            icon = "/wingman/branding/favicon" if record.get("favicon") else ""
            body = json.dumps(manifest(record, icon, "/")).encode()
            return 200, [("Content-Type", "application/manifest+json")], body
        key = {
            "/wingman/branding/logo-light": "logo_light",
            "/wingman/branding/logo-dark": "logo_dark",
            "/wingman/branding/favicon": "favicon",
            "/wingman/favicon": "favicon",
        }.get(target)
        if key is None:
            return None
        raw, content_type = read_asset(runtime, key)
        if not raw:
            return self._json(404, {"detail": "That image is not on this server."})
        return 200, [("Content-Type", content_type), ("X-Content-Type-Options", "nosniff")], raw

    def _static_page(self, folder: str, item: tuple[str, str]):
        name, content_type = item
        path = Path(__file__).resolve().parents[1] / "share" / folder / name
        if not path.is_file():
            return self._json(404, {"detail": "That page is not on this server."})
        return 200, [("Content-Type", content_type)], path.read_bytes()

    def _copilot_api(self, method: str, path: str, user: dict, body: bytes, token: str = ""):
        email = str(user.get("email") or "")
        runtime = self.sessions_path.parent
        target = path.split("?", 1)[0]
        if method == "GET" and target.startswith("/api/wingman/copilot/file/"):
            ident = target.removeprefix("/api/wingman/copilot/file/")
            part = "chart" if "part=chart" in path else ""
            try:
                raw, name, content_type = open_download(runtime, ident, email, part)
            except CopilotError as exc:
                return self._json(403, {"detail": str(exc)})
            disposition = 'attachment; filename="' + Path(name).name.replace('"', "") + '"'
            return 200, [("Content-Type", content_type), ("Content-Disposition", disposition)], raw
        if method == "GET":
            return self._json(200, status_for(runtime, user))
        if method != "POST":
            return self._json(405, {"detail": "That action is not available."})
        try:
            payload = json.loads(body.decode() or "{}")
        except json.JSONDecodeError:
            return self._json(400, {"detail": "That request was not understood."})
        if not isinstance(payload, dict):
            return self._json(400, {"detail": "That request was not understood."})
        action = str(payload.get("action") or "")
        try:
            if action == "office":
                result = create_office(
                    runtime,
                    self._catalog(),
                    self._policy(),
                    user,
                    str(payload.get("kind") or ""),
                    str(payload.get("title") or ""),
                    str(payload.get("body") or ""),
                    list(payload.get("source_ids") or []),
                    self.clock(),
                )
                self._audit(
                    "copilot.office",
                    {"user": email, "kind": result["kind"], "file_id": result["id"], "skipped": len(result["skipped"]), "outcome": "ok"},
                )
            elif action == "meeting":
                result = create_meeting(
                    runtime,
                    user,
                    str(payload.get("name") or ""),
                    str(payload.get("content_b64") or ""),
                    str(payload.get("transcript") or ""),
                    self.clock(),
                    token=token,
                )
                from lib.speech import TRANSCRIBE_BUSY, TRANSCRIBE_FAILED

                outcome = "saved_no_transcript" if result.get("status") in {TRANSCRIBE_FAILED, TRANSCRIBE_BUSY} else "ok"
                self._audit(
                    "copilot.meeting",
                    {"user": email, "file_id": result["id"], "outcome": outcome, "diarization": result["diarization"]},
                )
            elif action == "mail":
                result = mail_help(
                    runtime,
                    user,
                    str(payload.get("mail_action") or ""),
                    str(payload.get("mailbox") or email),
                    payload.get("messages") if isinstance(payload.get("messages"), list) else [],
                    payload.get("draft") if isinstance(payload.get("draft"), dict) else {},
                    payload.get("events") if isinstance(payload.get("events"), list) else [],
                    self.clock(),
                    int(payload.get("duration_minutes") or 30),
                )
                self._audit(
                    "copilot.mail",
                    {"user": email, "mail_action": result.get("action"), "sent": False, "outlook_draft": result.get("outlook_draft", False), "outcome": "ok"},
                )
            elif action == "analysis":
                result = analyze_sheet(
                    runtime,
                    user,
                    str(payload.get("name") or ""),
                    str(payload.get("content_b64") or ""),
                    str(payload.get("question") or ""),
                    bool(payload.get("show_code")),
                    self.clock(),
                )
                self._audit("copilot.analysis", {"user": email, "file_id": result["id"], "outcome": "ok", "network": False})
            else:
                return self._json(400, {"detail": "That action is not available."})
        except CopilotError as exc:
            return self._json(400, {"detail": str(exc)})
        except (TypeError, ValueError):
            return self._json(400, {"detail": "That request was not understood."})
        return self._json(200, result)

    def _skill_api(self, method: str, user: dict, body: bytes):
        email = str(user.get("email") or "")
        groups = list(user.get("groups") or [])
        path = self.sessions_path.parent / "skills.json"
        notices = self.sessions_path.parent / "skill-notifications.jsonl"
        try:
            payload = json.loads(body.decode() or "{}") if method == "POST" else {}
        except json.JSONDecodeError:
            return self._json(400, {"detail": "That skill was not understood."})
        if not isinstance(payload, dict):
            return self._json(400, {"detail": "That skill was not understood."})
        try:
            if method == "GET":
                result = {"skills": list_visible(path, email, groups), "grants": []}
            elif method == "POST" and payload.get("action") == "submit":
                result = submit_skill(
                    path,
                    str(payload.get("id") or ""),
                    email,
                    str(payload.get("scope") or ""),
                    str(payload.get("group") or ""),
                    groups,
                    self.admin_email or os.environ.get("WEBUI_ADMIN_EMAIL", ""),
                    self.clock(),
                )
                write_notice(notices, result.get("notify") or [], result["id"], "A skill is waiting for approval.")
                outcome = "blocked" if result.get("status") == "blocked" else "pending"
                self._audit("skills.submit", {"user": email, "skill_id": result["id"], "scope": result.get("scope"), "group": result.get("group"), "outcome": outcome})
                self._audit("skillspector.scan", _scan_audit(email, result))
            elif method == "POST" and payload.get("action") == "update":
                result = update_skill(
                    path,
                    str(payload.get("id") or ""),
                    email,
                    str(payload.get("title") or ""),
                    str(payload.get("body") or ""),
                    _skill_flags(payload),
                    self.clock(),
                )
                self._audit("skillspector.scan", _scan_audit(email, result))
            elif method == "POST" and payload.get("action") == "use":
                result = use_skill(path, str(payload.get("id") or ""), email, groups, self.clock())
                self._audit("skills.use", {"user": email, "skill_id": result["id"], "version": result["version"], "outcome": "ok", "grants": []})
            elif method == "POST":
                result = create_skill(path, email, str(payload.get("title") or ""), str(payload.get("body") or ""), _skill_flags(payload), self.clock())
                self._audit("skills.create", {"user": email, "skill_id": result["id"], "outcome": "personal"})
                self._audit("skillspector.scan", _scan_audit(email, result))
            else:
                return self._json(405, {"detail": "That skill action is not available."})
        except SkillError as exc:
            return self._json(400, {"detail": str(exc)})
        return self._json(200, result)

    def _bearer(self, headers: dict) -> str:
        header = self._header(headers, "authorization")
        token = header.removeprefix("Bearer ").strip()
        if token:
            return token
        for part in self._header(headers, "cookie").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "token" and value:
                return value
        return ""

    def _header(self, headers: dict, name: str) -> str:
        for key, value in headers.items():
            if str(key).lower() == name:
                return str(value)
        return ""

    def _upgrade(self, headers: dict) -> bool:
        return "websocket" in self._header(headers, "upgrade").lower()

    def _end(self, detail: str):
        return 401, [("Content-Type", "application/json"), ("Connection", "close")], json.dumps({"detail": detail}).encode()

    def _pause(self):
        return 403, [("Content-Type", "application/json"), ("Connection", "close")], json.dumps({"detail": PAUSED}).encode()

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

    def _relay_websocket(self, handler) -> None:
        """Copy a WebSocket, including the opening handshake, to Open WebUI.

        The chat page asks for the model reply on /ws/socket.io. A normal HTTP
        proxy never completes that upgrade, so the bubble stays empty and the
        browser reconnects until the rate limit trips.
        """
        import select
        import socket

        headers = {key: value for key, value in handler.headers.items()}
        peer = handler.client_address[0] if isinstance(handler.client_address, tuple) else ""
        client = client_ip(headers, peer)
        if client and not self.rates.allow(client, self.clock()):
            self._note("refused: rate limit")
            self._write_handler(handler, *self._json(429, {"detail": "Too many requests from this address. Wait a minute and try again."}))
            return
        email, failure = self._authenticate(headers, touch=False)
        if failure:
            self._write_handler(handler, *failure)
            return
        action, _groups = self._directory(email, headers)
        if action == "end":
            self._write_handler(handler, *self._end(DIRECTORY_END))
            return
        if self._locked_down() and not self._break_glass(email):
            self._write_handler(handler, *self._json(403, {"detail": LOCKDOWN}))
            return
        if action == "pause":
            self._write_handler(handler, *self._pause())
            return
        parts = urlsplit(self.upstream)
        self.upstream_attempts += 1
        try:
            upstream = socket.create_connection((parts.hostname, parts.port or 80), timeout=30)
        except OSError:
            self._write_handler(handler, *self._json(502, {"detail": "webui-guard did not answer"}))
            return
        lines = [f"GET {handler.path} HTTP/1.1", f"Host: {parts.hostname}:{parts.port or 80}"]
        for key, value in headers.items():
            if key.lower() in {"host", "content-length", "upgrade", "x-wingman-gate"} or "\r" in value or "\n" in value:
                continue
            lines.append(f"{key}: {value}")
        lines.append("Upgrade: websocket")
        token = self._bearer(headers)
        if token and not any(key.lower() == "authorization" for key in headers):
            lines.append(f"Authorization: Bearer {token}")
        if self.gate_secret:
            lines.append(f"X-Wingman-Gate: {self.gate_secret}")
        try:
            upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = upstream.recv(4096)
                if not chunk:
                    break
                data += chunk
            handler.connection.sendall(data)
            status_line = data.split(b"\r\n", 1)[0]
            if b" 101 " not in status_line:
                upstream.settimeout(0.5)
                try:
                    while True:
                        more = upstream.recv(65536)
                        if not more:
                            break
                        handler.connection.sendall(more)
                except TimeoutError:
                    pass
                return
            left = handler.connection
            right = upstream
            left.settimeout(60)
            right.settimeout(60)
            pair = [left, right]
            while True:
                # A chat socket stays open for the whole visit. Re-read the
                # denylist instead of trusting the handshake for the next 90 seconds.
                readable, _writable, _errors = select.select(pair, [], [], 1)
                if not readable:
                    status, _row = self.book.accept(token, self.clock(), self.book.settings(), touch=False)
                    if status != "ok":
                        self._note("refused websocket: session closed")
                        return
                    continue
                for sock in readable:
                    other = right if sock is left else left
                    try:
                        chunk = sock.recv(65536)
                    except OSError:
                        return
                    if not chunk:
                        return
                    try:
                        other.sendall(chunk)
                    except OSError:
                        return
        except OSError:
            self._note("websocket relay closed")
        finally:
            handler.close_connection = True
            try:
                upstream.close()
            except OSError:
                pass

    def _write_handler(self, handler, status: int, headers: list[tuple[str, str]], raw: bytes) -> None:
        handler.send_response(status)
        for key, value in headers:
            if key.lower() in {"transfer-encoding", "content-length"}:
                continue
            handler.send_header(key, value)
        handler.send_header("Content-Length", str(len(raw)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        handler.wfile.write(raw)

    def _proxy(self, method: str, path: str, headers: dict, body: bytes, token: str = ""):
        """Forward one call. Transcriptions share two slots in this process.

        The guard has the same cap, but package upgrade and a speech restore
        recreate this process and leave the guard running. The cap has to be
        here, on the path the client actually calls.
        """
        target = routed_target(path).rstrip("/")
        if method.upper() != "POST" or target != "/api/v1/audio/transcriptions":
            return self._proxy_upstream(method, path, headers, body, token)
        if not _TRANSCRIBE_SLOTS.acquire(blocking=False):
            return 503, [("Content-Type", "application/json")], _TRANSCRIBE_BUSY
        try:
            return self._proxy_upstream(method, path, headers, body, token)
        finally:
            _TRANSCRIBE_SLOTS.release()

    def _proxy_upstream(self, method: str, path: str, headers: dict, body: bytes, token: str = ""):
        self.upstream_attempts += 1
        parts = urlsplit(self.upstream)
        outbound = {}
        for key, value in headers.items():
            if key.lower() in {"authorization", "content-type", "accept", "cookie"}:
                outbound[key] = value
        session = token or self._bearer(headers)
        if session and not any(key.lower() == "authorization" for key in outbound):
            outbound["Authorization"] = f"Bearer {session}"
        outbound = stamp(outbound, self.gate_secret)
        if body and "Content-Type" not in outbound and "content-type" not in {key.lower() for key in outbound}:
            outbound["Content-Type"] = "application/json"
        target = path.split("?", 1)[0]
        retry_status = method == "GET" or target in {"/api/chat/completions", "/api/v1/chat/completions"}
        # Ingest gives up at 120s. Three 60s tries never answer it. One refused
        # connection is retried. A silent upstream returns immediately.
        budget = _call_budget(method, path)
        name = parts.hostname or "webui-guard"
        refused = json.dumps({"detail": f"{name} did not answer"}).encode()
        for attempt in range(2):
            connection = HTTPConnection(parts.hostname, parts.port or 80, timeout=budget)
            live = None
            try:
                connection.request(method, path, body=body or None, headers=outbound)
                response = connection.getresponse()
                content_type = (response.getheader("Content-Type") or "").lower()
                if "text/event-stream" in content_type:
                    try:
                        connection.sock.settimeout(300)
                    except (OSError, AttributeError):
                        pass
                    response_headers = [(key, value) for key, value in response.getheaders()]
                    live = _LiveStream(response.status, response_headers, response, connection)
                    return response.status, response_headers, live
                raw = response.read()
                response_headers = [(key, value) for key, value in response.getheaders()]
                if response.status in {502, 503} and retry_status and attempt < 1:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                return response.status, response_headers, raw
            except TimeoutError:
                self._note(f"upstream timeout {method} {path}: {name}")
                return 504, [("Content-Type", "application/json")], refused
            except OSError:
                if live is not None:
                    live.close()
                if attempt < 1 and live is None:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                self._note(f"upstream error {method} {path}: {name}")
                return 502, [("Content-Type", "application/json")], refused
            finally:
                if live is None:
                    connection.close()
        return 502, [("Content-Type", "application/json")], refused

    def _json(self, status: int, payload: dict):
        return status, [("Content-Type", "application/json")], json.dumps(payload).encode()


def main() -> None:
    from http.server import ThreadingHTTPServer

    from lib.security.directory import live_transport

    state = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman"))
    gate = Gate(
        upstream=env_get("WINGMAN_UPSTREAM", "http://open-webui:8080"),
        policy_path=Path(env_get("WINGMAN_ACCESS", str(state / "access.yaml"))),
        catalog_path=Path(env_get("WINGMAN_CATALOG", str(state / "retrieval-catalog.json"))),
        membership_path=Path(env_get("WINGMAN_MEMBERSHIP", str(state / "membership.json"))),
        secrets_dir=Path(env_get("WINGMAN_SECRETS", str(state / "secrets"))),
        mode=env_get("WINGMAN_MFA", "totp"),
        admin_email=os.environ.get("WEBUI_ADMIN_EMAIL", ""),
        log=lambda message: print(message, flush=True),
        audit_dir=Path(env_get("WINGMAN_AUDIT_DIR", "/audit")),
        sessions_path=Path(env_get("WINGMAN_SESSIONS", str(state / "runtime" / "chat-sessions.json"))),
        transport=live_transport,
    )
    def _warm() -> None:
        while True:
            gate._proxy("GET", "/health", {}, b"")
            time.sleep(20)

    import threading

    threading.Thread(target=_warm, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", 8080), gate.handler())
    server.serve_forever()


if __name__ == "__main__":
    main()
