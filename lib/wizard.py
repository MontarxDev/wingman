"""Browser setup wizard. The CLI calls the same lib.setup.apply function."""

from __future__ import annotations

from lib.compat import env_get

import hmac
import json
import os
import secrets
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from lib import setup
from lib.guide import as_dicts

PAGE = Path(__file__).resolve().parents[1] / "share" / "wizard" / "index.html"
STATE_DIR = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman"))


WAITING_NOTE = "The setup wizard is still waiting on port 8790."


def _role_preview(data: dict) -> list:
    from lib.models import detect_hardware, role_preview

    engine = data.get("engine") or None
    if engine == "":
        engine = None
    answers = {
        "preset": str(data.get("preset") or ""),
        "us_only": bool(data.get("us_only")),
        "engine": engine,
        "concurrent_users": int(data.get("concurrent_users") or data.get("users") or 4),
        "vision": bool(data.get("vision")),
        "model": str(data.get("model") or ""),
    }
    return role_preview(detect_hardware(), answers)


def _install_model(users: int, vision: bool, engine: str | None) -> str:
    try:
        rows = _role_preview(
            {"concurrent_users": users, "vision": vision, "engine": engine or "", "us_only": False}
        )
    except (ValueError, OSError):
        return ""
    for row in rows:
        if row.get("role") == "main":
            return str(row.get("model") or "")
    return ""


def setup_failure_message(text: str) -> str:
    """A failed install leaves the listener up. Say that, instead of looking stuck."""
    body = (text or "Install did not finish.").rstrip()
    if WAITING_NOTE in body:
        return body
    return body + "\n" + WAITING_NOTE


def stop_setup_listener(server=None, run=None, leave=None) -> None:
    """Disable the setup unit and leave the process. Tests pass leave so this does not exit the suite.

    ``systemctl disable --now`` from inside this service waits for the process
    to exit, and the process would wait for systemctl, so port 8790 stayed
    open. Disable the unit for the next start, then close the socket and exit.
    """
    runner = run or subprocess.run
    runner(["systemctl", "disable", "wingman-setup.service"], check=False, capture_output=True)
    if leave is None:
        try:
            delay = float(env_get("WINGMAN_SETUP_EXIT_DELAY", "2"))
        except ValueError:
            delay = 2
        time.sleep(max(0.0, min(delay, 2.0)))
    if server is not None:
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
    (leave or os._exit)(0)


class WizardState:
    def __init__(self, mode: str, code: str):
        self.mode = mode
        self.code = code
        self.sessions: set[str] = set()
        self.progress = {"lines": [], "done": False, "error": "", "result": None, "running": False}
        self.lock = threading.Lock()
        self.attempts = {}


class Handler(BaseHTTPRequestHandler):
    server: "WizardServer"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data: blob:; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
        )
        cookie = getattr(self, "_cookie", None)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json")

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            raise ValueError("request is too large")
        raw = self.rfile.read(length) if length else b"{}"
        data = json.loads(raw.decode() or "{}")
        if not isinstance(data, dict):
            raise ValueError("expected an object")
        return data

    def _session(self) -> bool:
        header = self.headers.get("Cookie") or ""
        token = ""
        for part in header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "wingman_setup":
                token = value
        return token in self.server.state.sessions

    def _require(self) -> bool:
        if self._session():
            return True
        self._json(401, {"error": "Enter the setup code first."})
        return False

    def do_GET(self) -> None:
        if not self._host_ok():
            self._json(403, {"error": "Open this setup page on localhost."})
            return
        path = urlparse(self.path).path
        if path in {"/", "/setup", "/settings"}:
            page = PAGE.read_bytes()
            self._send(200, page, "text/html; charset=utf-8")
            return
        if path == "/api/meta":
            self._json(200, {"mode": self.server.state.mode, "installed": (STATE_DIR / "env").exists()})
            return
        if not self._require():
            return
        if path == "/api/state":
            info = setup.hardware()
            answers = {}
            answers_path = STATE_DIR / "answers.json"
            if answers_path.exists():
                answers = json.loads(answers_path.read_text())
            self._json(200, {"hardware": info, "answers": answers, "mode": self.server.state.mode, "ip": setup.lan_ip()})
            return
        if path == "/api/guide":
            self._json(200, {"topics": as_dicts()})
            return
        if path == "/api/security":
            from lib.security.malware import signature_status

            report = STATE_DIR / "security-report.json"
            if report.exists():
                payload = json.loads(report.read_text())
            else:
                payload = {"scanned_at": "", "images": [], "note": "No scan yet. Run sudo wingman security."}
            payload["signatures"] = signature_status()
            self._json(200, payload)
            return
        if path == "/api/progress":
            with self.server.state.lock:
                self._json(200, self.server.state.progress)
            return
        if path == "/api/volumes":
            from lib.volumes import DockerUnreadable, describe_kept_volumes, list_kept_volumes

            try:
                names = list_kept_volumes(strict=True)
            except DockerUnreadable as exc:
                self._json(
                    200,
                    {
                        "volumes": [],
                        "status": "unreadable",
                        "message": str(exc),
                        "delete_allowed": False,
                    },
                )
                return
            described = describe_kept_volumes(STATE_DIR, names)
            if names:
                described["status"] = "listed"
                described["delete_allowed"] = True
            else:
                described["status"] = "none"
                described["message"] = "None found"
                described["delete_allowed"] = False
            self._json(200, described)
            return
        self._json(404, {"error": "not found"})

    def _client(self) -> str:
        return self.client_address[0] if isinstance(self.client_address, tuple) else "unknown"

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(",")[0].strip()
        if host.startswith("["):
            name = host[1:].split("]", 1)[0]
        else:
            name = host.rsplit(":", 1)[0]
        return name.lower() in {"localhost", "127.0.0.1", "::1"}

    def _too_many(self) -> bool:
        peer = self._client()
        with self.server.state.lock:
            count = int(self.server.state.attempts.get(peer, 0)) + 1
            self.server.state.attempts[peer] = count
        return count > 8

    def do_POST(self) -> None:
        if not self._host_ok():
            self._json(403, {"error": "Open this setup page on localhost."})
            return
        path = urlparse(self.path).path
        try:
            data = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)})
            return
        if path == "/api/session":
            self._login(data)
            return
        if not self._require():
            return
        if path == "/api/test/entra":
            self._json(200, setup.test_entra(data.get("tenant_id", ""), data.get("client_id", "")))
            return
        if path == "/api/test/ldap":
            self._json(
                200,
                setup.test_ldap(
                    data.get("host", ""),
                    636,
                    True,
                    data.get("bind_dn", ""),
                    data.get("password", ""),
                    data.get("search_base", ""),
                ),
            )
            return
        if path == "/api/models":
            users = int(data.get("concurrent_users") or data.get("users") or 4)
            engine = data.get("engine") or None
            if engine == "":
                engine = None
            info = setup.hardware(users=users, vision=bool(data.get("vision")), engine=engine)
            info["install_model"] = _install_model(users, bool(data.get("vision")), engine)
            self._json(200, info)
            return
        if path == "/api/role-preview":
            self._json(200, {"roles": _role_preview(data)})
            return
        if path == "/api/install":
            self._start_install(data)
            return
        self._json(404, {"error": "not found"})

    def _login(self, data: dict) -> None:
        state = self.server.state
        host = (self.headers.get("Host") or "").split(",")[0].strip()
        origin = self.headers.get("Origin") or ""
        if origin and urlparse(origin).netloc != host:
            self._json(403, {"error": "That request did not come from this setup page."})
            return
        if self._too_many():
            self._json(429, {"error": "Too many attempts from this address. Read the code again from the server console."})
            return
        presented = data.get("code") or data.get("password") or ""
        if not hmac.compare_digest(str(presented), state.code):
            self._json(401, {"error": "That code does not match."})
            return
        token = secrets.token_urlsafe(24)
        state.sessions.add(token)
        self._cookie = f"wingman_setup={token}; HttpOnly; SameSite=Strict; Path=/"
        self._json(200, {"ok": True})

    def _start_install(self, data: dict) -> None:
        state = self.server.state
        with state.lock:
            if state.progress["running"]:
                self._json(409, {"error": "Setup is already running."})
                return
            state.progress = {"lines": [], "done": False, "error": "", "result": None, "running": True}

        from lib.progress import InstallLog

        tracker = InstallLog(path=STATE_DIR / "install.log", echo=None, interval=2)

        def publish(**updates) -> None:
            snap = tracker.snapshot()
            with state.lock:
                current = state.progress
                snap["lines"] = list(tracker.lines[-400:])
                snap["done"] = updates.get("done", current.get("done", False))
                snap["running"] = updates.get("running", current.get("running", True))
                snap["result"] = updates.get("result", current.get("result"))
                failure = tracker.failure
                if "error" in updates:
                    snap["error"] = updates["error"]
                elif current.get("error"):
                    snap["error"] = current["error"]
                elif failure:
                    snap["error"] = failure["text"]
                else:
                    snap["error"] = ""
                snap["failure"] = failure
                state.progress = snap

        tracker.on_change = publish
        publish(running=True, done=False, error="", result=None)

        def work() -> None:
            try:
                result = setup.apply(data, tracker)
                publish(result=result, done=True, running=False, error="")
                if state.mode == "setup":
                    stop_setup_listener(self.server)
            except Exception as exc:
                info = tracker.failure or tracker.fail(exc)
                publish(error=setup_failure_message(info["text"]), done=True, running=False)
            finally:
                tracker.close()
                publish(running=False)

        threading.Thread(target=work, daemon=True).start()
        self._json(202, {"ok": True})


class WizardServer(ThreadingHTTPServer):
    def __init__(self, address, state: WizardState):
        super().__init__(address, Handler)
        self.state = state


def _setup_code(mode: str) -> str:
    if mode == "settings":
        creds = parse_credentials(STATE_DIR / "admin-credentials")
        return creds.get("password", "")
    path = STATE_DIR / "setup-code"
    if path.exists():
        return path.read_text().strip()
    code = secrets.token_hex(16)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o750)
    path.write_text(code + "\n")
    path.chmod(0o600)
    return code


def parse_credentials(path: Path) -> dict[str, str]:
    values = {}
    if not path.exists():
        return values
    for line in path.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


def _announce(url: str, code: str) -> None:
    message = (
        f"Wingman setup\n  Open {url}\n  Setup code: {code}\n"
        "  The wizard listens on localhost only.\n"
        "  From another computer, forward that port to 127.0.0.1 with SSH.\n"
        f"  The code is also in {STATE_DIR / 'setup-code'}\n"
    )
    print(message, flush=True)
    url_path = STATE_DIR / "setup-url"
    url_path.write_text(url + "\n")
    url_path.chmod(0o600)
    try:
        subprocess.run(["wall"], input=message.encode(), check=False, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass
    _open_desktop(url)


def _open_desktop(url: str) -> None:
    # A package install must not steal the desktop. Set WINGMAN_OPEN_BROWSER=1 to opt in.
    if env_get("WINGMAN_OPEN_BROWSER") != "1" or not shutil.which("xdg-open"):
        return
    displays = []
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        displays.append((None, os.environ.copy()))
    run_user = Path("/run/user")
    if run_user.exists():
        for folder in run_user.iterdir():
            if not folder.name.isdigit():
                continue
            env = os.environ.copy()
            env["XDG_RUNTIME_DIR"] = str(folder)
            env.setdefault("DISPLAY", ":0")
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={folder}/bus"
            displays.append((int(folder.name), env))
    for uid, env in displays:
        try:
            if uid is None:
                subprocess.Popen(["xdg-open", url], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                import pwd

                user = pwd.getpwuid(uid).pw_name
                subprocess.Popen(
                    ["sudo", "-u", user, "xdg-open", url],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        except (OSError, KeyError):
            continue


def serve(mode: str = "setup", host: str | None = None, port: int | None = None) -> None:
    if mode == "setup" and (STATE_DIR / "env").exists() and env_get("WINGMAN_FORCE_SETUP") != "1":
        print("Wingman is already set up. Run: sudo wingman settings", flush=True)
        return
    if port is None:
        port = setup.setup_port()
    code = _setup_code(mode)
    if not code:
        raise SystemExit("No admin password is available for settings.")
    address = host or "127.0.0.1"
    try:
        server = WizardServer((address, port), WizardState(mode, code))
    except OSError as exc:
        raise SystemExit(
            f"Wingman setup cannot listen on {address}:{port} ({exc.strerror or exc}). "
            "That port is already in use. Stop the other program, or set WINGMAN_SETUP_PORT "
            "to a free port and run sudo wingman setup again."
        ) from exc
    url = f"http://{address}:{port}/{'setup' if mode == 'setup' else 'settings'}"
    if mode == "setup":
        _announce(url, code)
    else:
        print(f"Wingman settings: {url}", flush=True)
        print("Sign in with the break-glass admin password from /etc/wingman/admin-credentials", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
