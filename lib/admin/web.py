"""Admin console HTTP front. It speaks to the host agent and has no shell."""

from __future__ import annotations

from lib.compat import env_get

import json
import os
import socket
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from lib.admin.helptext import help_catalog
from lib.security.controls import client_allowed
from lib.security.ratelimit import RateWindow
from lib.sessions import client_ip

ROOT = Path(__file__).resolve().parents[2]
SHARE = ROOT / "share" / "admin"
COOKIE = "wingman_admin"
_login_rates = RateWindow(limit=8, window_seconds=900)


def socket_path() -> Path:
    return Path(env_get("WINGMAN_ADMIN_SOCKET", "/run/wingman/admin.sock"))


def token_file() -> Path:
    return Path(env_get("WINGMAN_ADMIN_TOKEN_FILE", "/etc/wingman/secrets/admin-agent.token"))
FILES = {
    "/admin": ("index.html", "text/html; charset=utf-8"),
    "/admin/": ("index.html", "text/html; charset=utf-8"),
    "/admin/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/admin/app.css": ("app.css", "text/css; charset=utf-8"),
}


def exchange(path: Path, payload: dict, timeout: float = 30) -> dict:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(str(path))
        client.sendall(json.dumps(payload).encode() + b"\n")
        raw = b""
        while b"\n" not in raw and len(raw) < 2_000_000:
            block = client.recv(65536)
            if not block:
                break
            raw += block
    finally:
        client.close()
    return json.loads(raw.decode() or "{}")


class AdminHandler(BaseHTTPRequestHandler):
    server_version = "WingmanAdmin"

    def do_GET(self) -> None:  # noqa: N802
        if not self._allowed():
            self._json(403, {"ok": False, "error": "This console is not available from this address."})
            return
        path = urlparse(self.path).path
        if path in FILES:
            name, content_type = FILES[path]
            body = (SHARE / name).read_bytes()
            self._bytes(200, body, content_type)
            return
        if self._brand(path):
            return
        if path == "/admin/api/help":
            if not self._session_ok():
                return
            self._json(200, {"ok": True, "result": help_catalog()})
            return
        if path == "/admin/api/me":
            self._call("auth.who", {})
            return
        self._json(404, {"ok": False, "error": "That page is not part of the admin console."})

    def do_POST(self) -> None:  # noqa: N802
        if not self._allowed():
            self._json(403, {"ok": False, "error": "This console is not available from this address."})
            return
        path = urlparse(self.path).path
        if not _same_origin(self.headers.get("Origin", ""), self.headers.get("Host", ""), self.headers.get("Referer", "")):
            self._json(403, {"ok": False, "error": "That request did not come from this console."})
            return
        if path == "/admin/api/login":
            if not _login_rates.allow(self._client(), datetime.now(timezone.utc)):
                self._json(429, {"ok": False, "error": "Too many sign-in attempts from this address. Wait and try again."})
                return
            body = self._body()
            if body is None:
                self._json(400, {"ok": False, "error": "That content length is not accepted."})
                return
            self._forward(
                {
                    "command": "auth.login",
                    "args": {
                        "upn": body.get("upn", ""),
                        "password": body.get("password", ""),
                        "totp": body.get("totp", ""),
                        "assertion": body.get("assertion", ""),
                    },
                }
            )
            return
        if path == "/admin/api/logout":
            self._call("auth.logout", {})
            return
        if path == "/admin/api/call":
            body = self._body()
            if body is None:
                self._json(400, {"ok": False, "error": "That content length is not accepted."})
                return
            command = str(body.get("command", ""))
            args = body.get("args") or {}
            if not isinstance(args, dict):
                self._json(400, {"ok": False, "error": "That action was not understood."})
                return
            self._call(command, args)
            return
        self._json(404, {"ok": False, "error": "That page is not part of the admin console."})

    def _brand(self, path: str) -> bool:
        from lib.branding import describe, load, manifest, read_asset, stylesheet

        runtime = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman")) / "runtime"
        record = load(runtime)
        if path == "/admin/brand.css":
            self._bytes(200, stylesheet(record).encode(), "text/css; charset=utf-8")
            return True
        if path == "/admin/manifest.webmanifest":
            icon = "/admin/favicon"
            body = json.dumps(manifest(record, icon, "/admin/")).encode()
            self._bytes(200, body, "application/manifest+json")
            return True
        if path == "/admin/api/branding":
            self._json(200, {"ok": True, "result": describe(record, "/admin")})
            return True
        key = {
            "/admin/branding/logo-light": "logo_light",
            "/admin/branding/logo-dark": "logo_dark",
            "/admin/favicon": "favicon",
        }.get(path)
        if key is None:
            return False
        raw, content_type = read_asset(runtime, key)
        if not raw:
            self._json(404, {"ok": False, "error": "That image is not on this server."})
            return True
        self._bytes(200, raw, content_type)
        return True

    def _peer(self) -> str:
        return self.client_address[0] if isinstance(self.client_address, tuple) else ""

    def _client(self) -> str:
        # trusted_proxy_ips() resolves the caddy container. The TCP peer is then
        # 172.x, and the real client is the forwarded address, not the bridge.
        return client_ip(dict(self.headers.items()), self._peer())

    def _allowed(self) -> bool:
        # The address is already the forwarded client when the peer is trusted.
        # Passing it as the peer, with no second header, stops the Docker
        # bridge range in the allowlist from accepting every connection.
        return client_allowed(self._client(), "", env_get("WINGMAN_ADMIN_ALLOWLIST", ""), "")

    def log_message(self, fmt: str, *args) -> None:
        # Paths only. Bodies, including passwords, stay out of this log.
        super().log_message("%s", self.path)

    def _call(self, command: str, args: dict) -> None:
        session = _cookie(self.headers.get("Cookie", ""), COOKIE)
        if not session:
            self._json(401, {"ok": False, "error": "Sign in again."})
            return
        self._forward({"command": command, "args": args, "session": session})

    def _session_ok(self) -> bool:
        session = _cookie(self.headers.get("Cookie", ""), COOKIE)
        if not session:
            self._json(401, {"ok": False, "error": "Sign in again."})
            return False
        reply = self._ask({"command": "auth.who", "args": {}, "session": session})
        if not reply or not reply.get("ok"):
            self._json(401, {"ok": False, "error": "Sign in again."})
            return False
        return True

    def _ask(self, payload: dict) -> dict | None:
        if not socket_path().exists():
            return None
        try:
            payload["token"] = token_file().read_text().strip()
        except OSError:
            return None
        try:
            return exchange(socket_path(), payload)
        except (OSError, json.JSONDecodeError):
            return None

    def _forward(self, payload: dict) -> None:
        if not socket_path().exists():
            self._json(503, {"ok": False, "error": "The admin agent is not running on this server."})
            return
        try:
            payload["token"] = token_file().read_text().strip()
        except OSError:
            self._json(503, {"ok": False, "error": "The admin console cannot read its key."})
            return
        try:
            reply = exchange(socket_path(), payload)
        except (OSError, json.JSONDecodeError):
            self._json(503, {"ok": False, "error": "The admin agent did not answer."})
            return
        command = payload.get("command")
        if command == "auth.login" and reply.get("ok"):
            session = str(reply["result"].get("session", ""))
            public = {
                "ok": True,
                "result": {"upn": reply["result"].get("upn", ""), "groups": reply["result"].get("groups", [])},
            }
            self._json(200, public, set_cookie=session)
            return
        if command == "auth.logout":
            self._json(200 if reply.get("ok") else 400, reply, clear_cookie=True)
            return
        code = 200 if reply.get("ok") else 400
        if str(reply.get("error", "")).startswith("Sign in again"):
            code = 401
        self._last_ok = bool(reply.get("ok"))
        self._json(code, reply)

    def _body(self) -> dict | None:
        raw_length = self.headers.get("Content-Length", "0") or "0"
        try:
            length = int(raw_length)
        except ValueError:
            return None
        if length < 0:
            return None
        if length > 1_000_000:
            return {}
        raw = self.rfile.read(length) if length else b""
        try:
            found = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            return {}
        return found if isinstance(found, dict) else {}

    def _json(self, code: int, payload: dict, set_cookie: str = "", clear_cookie: bool = False) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if set_cookie:
            self.send_header("Set-Cookie", _cookie_header(set_cookie, self.headers.get("X-Forwarded-Proto", "")))
        if clear_cookie:
            self.send_header("Set-Cookie", _cookie_header("", self.headers.get("X-Forwarded-Proto", ""), clear=True))
        self.end_headers()
        self.wfile.write(body)

    def _bytes(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)


def _cookie(header: str, name: str) -> str:
    for part in header.split(";"):
        if "=" not in part:
            continue
        key, value = part.strip().split("=", 1)
        if key == name:
            return value
    return ""


def _same_origin(origin: str, host: str, referer: str = "") -> bool:
    """A state-changing request must name this host. A missing Origin is not a free pass."""
    if origin:
        return urlparse(origin).netloc == host
    if referer:
        return urlparse(referer).netloc == host
    return False


def _cookie_header(value: str, forwarded_proto: str, clear: bool = False) -> str:
    pieces = [f"{COOKIE}={value}", "HttpOnly", "SameSite=Lax", "Path=/admin"]
    if clear:
        pieces.append("Max-Age=0")
    else:
        pieces.append("Max-Age=28800")
    if forwarded_proto == "https":
        pieces.append("Secure")
    return "; ".join(pieces)


def main() -> None:
    bind = env_get("WINGMAN_ADMIN_BIND", "0.0.0.0")
    port = int(env_get("WINGMAN_ADMIN_PORT", "8080"))
    server = ThreadingHTTPServer((bind, port), AdminHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
