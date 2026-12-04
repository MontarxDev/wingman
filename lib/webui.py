"""Small Open WebUI client used by ingest, access setup, and tests."""

from __future__ import annotations

from lib.compat import env_get

import json
import mimetypes
import os
import time
import uuid
import urllib.error
import urllib.request
from pathlib import Path


def _code_was_rejected(body: str) -> bool:
    text = (body or "").lower()
    return "authenticator code was rejected" in text or "reused" in text


def _totp_for(email: str) -> str:
    """Authenticator code for the chat gate. Empty when this host has no secret yet."""
    secrets = Path(env_get("WINGMAN_SECRETS", "/etc/wingman/secrets"))
    if not secrets.exists():
        return ""
    admin = os.environ.get("WEBUI_ADMIN_EMAIL", "")
    env_path = Path(env_get("WINGMAN_ENV_FILE", "/etc/wingman/env"))
    if not admin and env_path.is_file():
        for line in env_path.read_text().splitlines():
            if line.startswith("WEBUI_ADMIN_EMAIL="):
                admin = line.split("=", 1)[1].strip().strip('"').strip("'")
    from lib.retrieval import totp_secret
    from lib.security.controls import totp_code

    secret = totp_secret(secrets, email, admin)
    if not secret:
        return ""
    return totp_code(secret, int(time.time()))


def _redirect_target(current: str, location: str) -> str:
    return urllib.parse.urljoin(current, location.strip())


def _https_loopback(url: str) -> bool:
    """https://127.0.0.1 has no SNI. A redirect there stays unanswered."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip("[]").lower()
    return parsed.scheme == "https" and host in {"127.0.0.1", "localhost", "::1"}


class WebUIError(RuntimeError):
    def __init__(self, status: int, body: str, path: str):
        super().__init__(f"{path} -> {status}: {body[:500]}")
        self.status = status
        self.body = body
        self.path = path


class WebUI:
    def __init__(self, base_url: str, email: str, password: str, token_path: Path | None = None, headers: dict | None = None):
        self.base_url = base_url.rstrip("/")
        self.email = email
        self.password = password
        self.token_path = token_path
        self.extra_headers = dict(headers or {})
        self.token = ""
        self._signed_in_at = 0.0
        self.reauth = self._password_signin
        if token_path is not None and token_path.is_file():
            self.token = token_path.read_text().strip()

    def _remember_token(self, token: str) -> None:
        self.token = token
        if self.token_path is None or not token:
            return
        self.token_path.parent.mkdir(parents=True, exist_ok=True)
        self.token_path.write_text(token + "\n")
        try:
            os.chmod(self.token_path, 0o600)
        except OSError:
            pass

    def _forget_token(self) -> None:
        self.token = ""
        if self.token_path is not None:
            self.token_path.unlink(missing_ok=True)

    def signin(self, totp: str | None = None, *, force: bool = False) -> dict:
        return self.reauth(totp, force=force)

    def _password_signin(self, totp: str | None = None, *, force: bool = False) -> dict:
        now = time.time()
        if self.token and not force:
            return {"token": self.token}
        if not force and self._signed_in_at and now - self._signed_in_at < 60:
            raise WebUIError(429, "Sign-in is cooling down so Open WebUI is not rate limited.", "/api/v1/auths/signin")
        # A second sign-in in the same 30s step is rejected. Wait for the next
        # step and retry once here, so the 60s cooldown above is not hit.
        return self._post_signin(totp, allow_fresh_code=totp is None)

    def _post_signin(self, totp: str | None, *, allow_fresh_code: bool, retried: bool = False) -> dict:
        payload = {"email": self.email, "password": self.password}
        code = totp if totp is not None else _totp_for(self.email)
        if code:
            payload["totp"] = code
        self._signed_in_at = time.time()
        try:
            data = self.request("POST", "/api/v1/auths/signin", payload, auth=False)
        except WebUIError as exc:
            if (
                not retried
                and allow_fresh_code
                and exc.status == 401
                and _code_was_rejected(exc.body)
            ):
                time.sleep(31 - (time.time() % 30))
                return self._post_signin(None, allow_fresh_code=False, retried=True)
            raise
        self._remember_token(str(data.get("token") or ""))
        return data

    def request(self, method: str, path: str, payload=None, *, auth: bool = True, ok=(200, 201), timeout: int = 120, _retry: bool = False, _redirected: bool = False, _url: str | None = None):
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"Accept": "application/json", **self.extra_headers}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if auth:
            if not self.token:
                self.reauth()
            headers["Authorization"] = f"Bearer {self.token}"
        target = _url or (self.base_url + path)
        location = ""
        try:
            # Do not follow a 308 onto https://127.0.0.1. That handshake has no SNI.
            # A 301 from the public name is re-sent once, still as POST.
            from lib.setup import open_without_redirect

            with open_without_redirect(target, timeout=timeout, data=body, headers=headers, method=method) as response:
                raw = response.read().decode()
                status = response.status
                found = getattr(response, "headers", None)
                location = (found.get("Location") if found is not None else "") or ""
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode()
            status = exc.code
            if exc.headers is not None:
                location = exc.headers.get("Location") or ""
        if status in {301, 302, 307, 308} and not _redirected and location:
            follow = _redirect_target(target, location)
            if not _https_loopback(follow):
                return self.request(
                    method,
                    path,
                    payload,
                    auth=auth,
                    ok=ok,
                    timeout=timeout,
                    _retry=_retry,
                    _redirected=True,
                    _url=follow,
                )
        if status == 401 and auth and not _retry:
            self._forget_token()
            self.reauth(force=True)
            return self.request(method, path, payload, auth=auth, ok=ok, timeout=timeout, _retry=True)
        if status not in ok:
            raise WebUIError(status, raw, path)
        if not raw:
            return {}
        return json.loads(raw)

    def upload_file(self, path: Path, display_name: str | None = None) -> dict:
        if not self.token:
            self.signin()
        filename = citation_filename(display_name or path.name)
        body, content_type = encode_upload(path, filename)
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": content_type,
            "Accept": "application/json",
        }
        # Process in this request so Docling stores the citation name, not a later rename.
        request = urllib.request.Request(
            self.base_url + "/api/v1/files/?process=true&process_in_background=false",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=600) as response:
                raw = response.read().decode()
                status = response.status
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode()
            status = exc.code
        if status not in (200, 201):
            raise WebUIError(status, raw, "/api/v1/files/")
        uploaded = json.loads(raw)
        file_id = _uploaded_id(uploaded)
        if file_id:
            self.request("POST", f"/api/v1/files/{file_id}/rename", {"filename": filename})
        return uploaded


def citation_filename(relative: str) -> str:
    """File name only. The group folder is not the label a person sees."""
    parts = [part for part in Path(str(relative).replace(" / ", "/")).parts if part not in {"", ".", ".."}]
    name = parts[-1] if parts else Path(str(relative)).name
    return name.replace('"', "'").replace("\r", " ").replace("\n", " ").strip()


def _user_rows(payload) -> list:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("users", "items", "data"):
            rows = payload.get(key)
            if isinstance(rows, list):
                return [item for item in rows if isinstance(item, dict)]
    return []


def bcrypt_hash(password: str) -> str:
    """bcrypt hash for Open WebUI and oauth2-proxy. The plaintext is not returned.

    Python 3.13 removed the crypt module. libxcrypt still provides bcrypt, and
    the bcrypt package does too. hashlib has no bcrypt.
    """
    import ctypes
    import ctypes.util
    import os

    alphabet = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    raw = os.urandom(16)
    # 16 bytes become 22 bcrypt-base64 characters. Pad so the last bits are zero.
    bits = int.from_bytes(raw, "big") << 2
    chars = []
    for shift in range(126, -1, -6):
        chars.append(alphabet[(bits >> shift) & 63])
    setting = b"$2b$12$" + bytes(chars)
    hashed = ""
    try:
        import bcrypt

        hashed = bcrypt.hashpw(password.encode(), setting).decode()
    except Exception:
        hashed = ""
    if not hashed.startswith("$2"):
        library = ctypes.util.find_library("crypt") or "crypt"
        names = [library, "libcrypt.so.2", "libcrypt.so.1", "libcrypt.so"]
        for name in names:
            try:
                lib = ctypes.CDLL(name)
            except OSError:
                continue
            lib.crypt.restype = ctypes.c_char_p
            lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            result = lib.crypt(password.encode(), setting)
            hashed = result.decode() if result else ""
            if hashed.startswith("$2"):
                break
    if not str(hashed).startswith("$2"):
        raise RuntimeError("This system cannot hash a bcrypt password. Install libxcrypt or the bcrypt package.")
    if password and password == hashed:
        raise RuntimeError("Refusing to store the admin password.")
    return hashed


def admin_password_update(email: str, password: str) -> tuple[list[str], str]:
    """psql argv and stdin that set the Open WebUI auth hash.

    The plaintext password is not an argument and is not in the script.
    The hash travels as a psql variable, which is substituted only because the
    statement is read from stdin.
    """
    from lib.security.chats import psql_script

    hashed = bcrypt_hash(password)
    argv, script = psql_script(
        "UPDATE auth SET password = :'wingman_hash' WHERE lower(email) = lower(:'wingman_email')",
        {"wingman_hash": hashed, "wingman_email": email},
    )
    if password and (password in argv or password in script):
        raise RuntimeError("The admin password was not passed to the database.")
    return argv, script


def push_user_password(client, email: str, password: str, env: dict | None = None) -> str:
    """Set an existing chat password with the user update API. Add only a new account."""
    address = email.strip().lower()
    try:
        payload = client.request("GET", "/api/v1/users/all")
    except WebUIError:
        payload = client.request("GET", "/api/v1/users/")
    match = None
    for row in _user_rows(payload):
        if str(row.get("email") or "").strip().lower() == address:
            match = row
            break
    if match and match.get("id"):
        client.request(
            "POST",
            f"/api/v1/users/{match['id']}/update",
            {
                "role": match.get("role") or "user",
                "name": match.get("name") or address.split("@", 1)[0],
                "email": match.get("email") or address,
                "profile_image_url": match.get("profile_image_url") or "/user.png",
                "password": password,
            },
        )
    else:
        client.request(
            "POST",
            "/api/v1/auths/add",
            {"name": address.split("@", 1)[0], "email": address, "password": password, "role": "user"},
        )
        group = join_default_chat_group(client, env or {}, address)
        if group:
            return (
                "The chat service accepted a new local password. "
                f"Placed in {group}, which can use the default chat model."
            )
    return "The chat service accepted a new local password."


def _group_rows(payload) -> list:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("groups", "items", "data"):
            rows = payload.get(key)
            if isinstance(rows, list):
                return [item for item in rows if isinstance(item, dict)]
    return []


def join_default_chat_group(client, env: dict, email: str) -> str:
    """Add a new person to the group that can use the default chat model.

    Returns the group name, or "" when no such group is configured. Removing
    the person from the group, or taking the group off the model, is how an
    admin restricts them later.
    """
    from lib.access import default_chat_group

    group_name = default_chat_group(env or {})
    if not group_name:
        return ""
    address = email.strip().lower()
    try:
        payload = client.request("GET", "/api/v1/users/all")
    except WebUIError:
        payload = client.request("GET", "/api/v1/users/")
    user_id = ""
    for row in _user_rows(payload):
        if str(row.get("email") or "").strip().lower() == address and row.get("id"):
            user_id = str(row["id"])
            break
    if not user_id:
        return ""
    rows = _group_rows(client.request("GET", "/api/v1/groups/"))
    group_id = ""
    for row in rows:
        if row.get("name") == group_name and row.get("id"):
            group_id = str(row["id"])
            break
    if not group_id:
        created = client.request(
            "POST",
            "/api/v1/groups/create",
            {"name": group_name, "description": "New people start here so they can use the default chat model."},
        )
        if isinstance(created, dict) and created.get("id"):
            group_id = str(created["id"])
    if not group_id:
        return ""
    try:
        present = _member_ids(client.request("GET", f"/api/v1/groups/id/{group_id}/members"))
    except WebUIError:
        present = set()
    if user_id in present:
        return group_name
    try:
        client.request("POST", f"/api/v1/groups/id/{group_id}/users/add", {"user_ids": [user_id]})
    except WebUIError as exc:
        if exc.status in {400, 409} and "already" in exc.body.lower():
            return group_name
        raise
    return group_name


def _member_ids(payload) -> set[str]:
    if isinstance(payload, dict):
        raw = payload.get("user_ids")
        if isinstance(raw, list):
            return {str(item) for item in raw if str(item).strip()}
        rows = payload.get("items") or payload.get("users") or payload.get("data") or []
    elif isinstance(payload, list):
        rows = payload
    else:
        rows = []
    found: set[str] = set()
    for item in rows:
        if isinstance(item, str) and item.strip():
            found.add(item.strip())
        elif isinstance(item, dict) and item.get("id"):
            found.add(str(item["id"]))
    return found


def place_install_admin(env: dict, *, base: str = "http://127.0.0.1", timeout: int = 120) -> str:
    """Add the install admin to the default chat group. Empty when no group is configured."""
    from lib.access import default_chat_group

    email = str((env or {}).get("WEBUI_ADMIN_EMAIL") or "").strip()
    if not email or not default_chat_group(env or {}):
        return ""
    client = WebUI(base, email, str((env or {}).get("WEBUI_ADMIN_PASSWORD") or ""))
    request = getattr(client, "request", None)
    if request is not None:

        def limited(method, path, payload=None, **kwargs):
            kwargs.setdefault("timeout", timeout)
            return request(method, path, payload, **kwargs)

        client.request = limited
    client.signin()
    return join_default_chat_group(client, env, email)


def place_install_admin_when_ready(
    state,
    *,
    attempts: int = 3,
    pause: float = 1.0,
    sleep=time.sleep,
    base: str = "http://127.0.0.1",
) -> str:
    """Place the install admin once Open WebUI answers.

    A chat service that is not up yet leaves pending-admin-group. The next
    service start tries again. An admin who is already in the group stays there.
    """
    root = Path(state)
    env_path = root / "env"
    pending = root / "pending-admin-group"
    if not env_path.is_file():
        return ""
    from lib.render_env import parse_env

    env = parse_env(env_path.read_text())
    last = "Open WebUI did not answer."
    tries = max(1, attempts)
    for attempt in range(tries):
        try:
            group = place_install_admin(env, base=base, timeout=15)
        except WebUIError as exc:
            if exc.status not in {0, 502, 503, 504}:
                print(f"The install admin was not placed in the default chat group. {exc}")
                return ""
            last = str(exc)
        except (OSError, TimeoutError, ValueError) as exc:
            last = str(exc)
        else:
            if pending.exists():
                pending.unlink()
            if group:
                print(f"The install admin is in {group}, which can use the default chat model.")
            return group
        if attempt + 1 < tries:
            sleep(pause)
    pending.write_text("waiting\n")
    try:
        os.chmod(pending, 0o600)
    except OSError:
        pass
    print(
        "The install admin was not placed in the default chat group. "
        f"Open WebUI is not up yet ({last}). The next service start will try again."
    )
    return ""


def encode_upload(path: Path, filename: str) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    metadata = json.dumps({"name": filename}, separators=(",", ":")).encode()
    content = path.read_bytes()
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: {mime}\r\n\r\n"
    ).encode() + content + (
        f"\r\n--{boundary}\r\n"
        f'Content-Disposition: form-data; name="metadata"\r\n'
        f"Content-Type: application/json\r\n\r\n"
    ).encode() + metadata + f"\r\n--{boundary}--\r\n".encode()
    return body, f"multipart/form-data; boundary={boundary}"


def _uploaded_id(payload: dict) -> str:
    if not isinstance(payload, dict):
        return ""
    if payload.get("id"):
        return str(payload["id"])
    nested = payload.get("file")
    if isinstance(nested, dict) and nested.get("id"):
        return str(nested["id"])
    data = payload.get("data")
    if isinstance(data, dict) and data.get("id"):
        return str(data["id"])
    return ""


def knowledge_counts_from_files(files: dict) -> list[dict]:
    counts: dict[str, int] = {}
    for key in files:
        group = str(key).split("/", 1)[0] or "files"
        counts[group] = counts.get(group, 0) + 1
    return [{"name": name, "indexed": counts[name]} for name in sorted(counts)]


def _webui_port_open(host: str = "127.0.0.1", port: int = 80) -> bool:
    import socket

    try:
        with socket.create_connection((host, port), timeout=0.2):
            return True
    except OSError:
        return False


def knowledge_status(env: dict, state: Path) -> tuple[list[dict], str]:
    """Indexed file counts per knowledge base. Open WebUI when it answers, else the drop-folder index."""
    disk_files: dict = {}
    index_path = state / "ingest" / "ingested.json"
    if index_path.exists():
        try:
            disk_files = json.loads(index_path.read_text()).get("files") or {}
        except json.JSONDecodeError:
            disk_files = {}
    disk_rows = knowledge_counts_from_files(disk_files)
    web_rows = None
    if _webui_port_open() and env.get("WEBUI_ADMIN_EMAIL") and env.get("WEBUI_ADMIN_PASSWORD"):
        try:
            client = WebUI("http://127.0.0.1", env["WEBUI_ADMIN_EMAIL"], env["WEBUI_ADMIN_PASSWORD"])
            listing = client.request("GET", "/api/v1/knowledge/", timeout=8)
            items = listing.get("items", listing if isinstance(listing, list) else [])
            rows = []
            for item in items:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                detail = client.request("GET", f"/api/v1/knowledge/{item['id']}", timeout=8)
                files = detail.get("files") or []
                rows.append({"name": str(item.get("name") or item["id"]), "indexed": len(files)})
            web_rows = rows
        except (WebUIError, OSError, KeyError, TypeError, json.JSONDecodeError, TimeoutError):
            web_rows = None
    disk_total = sum(row["indexed"] for row in disk_rows)
    web_total = sum(row["indexed"] for row in web_rows) if web_rows is not None else -1
    if web_rows is None or (web_total == 0 and disk_total > 0):
        return disk_rows, "drop-folder index"
    return web_rows, "Open WebUI"


def knowledge_status_lines(env: dict, state: Path) -> list[str]:
    rows, source = knowledge_status(env, state)
    if not rows:
        return ["Knowledge bases: none indexed yet."]
    lines = [f"Knowledge bases ({source}):"]
    for row in rows:
        lines.append(f"  {row['name']}: {row['indexed']} indexed")
    return lines
