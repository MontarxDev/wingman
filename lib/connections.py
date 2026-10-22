"""Outside apps (remote MCP). Tokens stay encrypted. This module never opens a socket.

The catalog is a list of vendor URLs, not container digests. A free-form public
server, mcpo, a floating @latest tag, Monday's apps endpoint, and HubSpot's
developer tool are refused.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from lib.reuse import fence_untrusted
from lib.security.ratelimit import RateWindow
from lib.skillspector import ScanError, policy_path_for, scan_text

TIMEOUT_SECONDS = 20
WRITE_CONFIRM = "ALLOW WRITE"
SAVE_CONFIRM = "SAVE"
DISCONNECT_CONFIRM = "DISCONNECT"

_FIXED = (
    {
        "id": "monday",
        "title": "Monday.com",
        "url": "https://mcp.monday.com/mcp",
        "note": "Official Monday MCP. The apps endpoint is not this server.",
    },
    {
        "id": "atlassian",
        "title": "Atlassian",
        "url": "https://mcp.atlassian.com/v2/mcp",
        "note": "Official Atlassian remote MCP for Jira and Confluence.",
    },
    {
        "id": "slack",
        "title": "Slack",
        "url": "https://mcp.slack.com/mcp",
        "note": "Official Slack MCP. The person pastes a token from Slack's own sign-in. The issuer name and this host can differ.",
    },
    {
        "id": "hubspot",
        "title": "HubSpot",
        "url": "https://mcp.hubspot.com/",
        "note": "Official HubSpot CRM MCP. The local developer MCP is a different tool and is refused.",
    },
)

_GOOGLE = (
    ("google-gmail", "Gmail", "https://gmailmcp.googleapis.com/mcp/v1"),
    ("google-drive", "Google Drive", "https://drivemcp.googleapis.com/mcp/v1"),
    ("google-docs", "Google Docs", "https://docsmcp.googleapis.com/mcp/v1"),
    ("google-sheets", "Google Sheets", "https://sheetsmcp.googleapis.com/mcp/v1"),
    ("google-slides", "Google Slides", "https://slidesmcp.googleapis.com/mcp/v1"),
    ("google-calendar", "Google Calendar", "https://calendarmcp.googleapis.com/mcp/v1"),
    ("google-chat", "Google Chat", "https://chatmcp.googleapis.com/mcp/v1"),
    ("google-people", "Google People", "https://people.googleapis.com/mcp/v1"),
    ("google-classroom", "Google Classroom", "https://classroommcp.googleapis.com/mcp/v1"),
)


class ConnectionError(Exception):
    pass


def catalog() -> list[dict]:
    rows = [_public(item) for item in _FIXED]
    for ident, title, url in _GOOGLE:
        rows.append(
            _public(
                {
                    "id": ident,
                    "title": title,
                    "url": url,
                    "note": "Google Workspace developer preview. Each product is its own server.",
                    "preview": True,
                }
            )
        )
    rows.append(
        {
            "id": "salesforce",
            "title": "Salesforce",
            "url": "",
            "hosts": [],
            "needs_org": True,
            "preview": False,
            "note": "Use your own Salesforce address. It must be a salesforce.com or force.com host.",
        }
    )
    return rows


def _public(item: dict) -> dict:
    host = _hostname(item["url"])
    return {
        "id": item["id"],
        "title": item["title"],
        "url": item["url"],
        "hosts": [host],
        "needs_org": False,
        "preview": bool(item.get("preview")),
        "note": item["note"],
    }


def _hostname(url: str) -> str:
    parsed = urlsplit((url or "").strip())
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ConnectionError("A connection needs an https address with no user name in it.")
    return parsed.hostname.lower().rstrip(".")


def refuse(url: str) -> str:
    """Why a raw address is not a catalog connection. Empty means it is not one of the known bad shapes."""
    text = (url or "").strip()
    lowered = text.lower()
    if "@latest" in lowered:
        raise ConnectionError("A floating @latest address is refused.")
    if "mcpo" in lowered:
        raise ConnectionError("mcpo is refused. Wingman does not proxy MCP through it.")
    try:
        host = _hostname(text)
    except ConnectionError:
        raise
    path = urlsplit(text).path.lower()
    if host == "mcp.monday.com" and "apps" in path:
        raise ConnectionError("Monday's apps endpoint is refused. The catalog uses the official MCP path.")
    if "hubspot" in host and host != "mcp.hubspot.com":
        raise ConnectionError("HubSpot's developer MCP is refused. The catalog uses the CRM server only.")
    if host not in _approved_hosts() and not _salesforce_host(host):
        raise ConnectionError("That server is not in the Wingman catalog.")
    return ""


def _approved_hosts() -> set[str]:
    hosts = {_hostname(item["url"]) for item in _FIXED}
    hosts.update(_hostname(url) for _ident, _title, url in _GOOGLE)
    return hosts


def _salesforce_host(host: str) -> bool:
    return host == "salesforce.com" or host.endswith(".salesforce.com") or host.endswith(".force.com")


def resolve(product: str, org_url: str = "") -> dict:
    """The stored address is the catalog pin. A caller-supplied address is used only for Salesforce."""
    name = (product or "").strip().lower()
    if any(mark in name for mark in ("@latest", "mcpo")):
        raise ConnectionError("That app is not in the Wingman catalog.")
    if name == "salesforce":
        refuse(org_url)
        host = _hostname(org_url)
        if not _salesforce_host(host):
            raise ConnectionError("Salesforce must use your own salesforce.com or force.com address.")
        return {
            "id": "salesforce",
            "title": "Salesforce",
            "url": org_url.strip(),
            "hosts": [host],
            "needs_org": True,
            "preview": False,
            "note": "Salesforce org address.",
        }
    for item in catalog():
        if item["id"] == name and item["url"]:
            return dict(item)
    raise ConnectionError("That app is not in the Wingman catalog.")


def _groups(value) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        parts = [item.strip() for item in value.split(",")]
    elif isinstance(value, list):
        parts = [str(item).strip() for item in value]
    else:
        raise ConnectionError("Groups must be a list of names.")
    cleaned = []
    for part in parts:
        if not part:
            continue
        if "/" in part or "\\" in part or ".." in part:
            raise ConnectionError("A group name cannot contain a path.")
        cleaned.append(part)
    return cleaned


class ConnectionBook:
    def __init__(self, path: Path, key_path: Path, secret_dir: Path, rate: RateWindow | None = None):
        self.path = Path(path)
        self.key_path = Path(key_path)
        self.secret_dir = Path(secret_dir)
        self.rate = rate or RateWindow(limit=30, window_seconds=60)

    def connect(
        self,
        owner: str,
        product: str,
        token: str,
        *,
        org_url: str = "",
        read_only: bool = True,
        allow_groups=None,
        deny_groups=None,
        confirm: str = "",
    ) -> dict:
        address = _owner(owner)
        secret = (token or "").strip()
        if len(secret) < 8:
            raise ConnectionError("Paste the access token from that app. It stays encrypted on this server.")
        pinned = resolve(product, org_url)
        if read_only:
            if confirm != SAVE_CONFIRM:
                raise ConnectionError("Type SAVE to store this read-only connection.")
        elif confirm != WRITE_CONFIRM:
            raise ConnectionError("Type ALLOW WRITE before this connection may change data in that app.")
        row = {
            "id": f"{address}:{pinned['id']}",
            "owner": address,
            "product": pinned["id"],
            "title": pinned["title"],
            "url": pinned["url"],
            "hosts": list(pinned["hosts"]),
            "read_only": bool(read_only),
            "allow_groups": _groups(allow_groups),
            "deny_groups": _groups(deny_groups),
            "enabled": True,
        }
        if set(row["allow_groups"]) & set(row["deny_groups"]):
            raise ConnectionError("A group cannot be both allowed and denied.")
        try:
            report = scan_text(_descriptor(row), kind="connector", policy_path=policy_path_for(self.path))
        except ScanError as exc:
            raise ConnectionError(str(exc)) from exc
        row["skillspector"] = report
        row["token_stored"] = False
        row["enabled"] = False
        if report.get("blocked"):
            row["status"] = "blocked"
        elif report.get("needs_admin"):
            row["status"] = "pending"
            row["token_stored"] = True
        else:
            row["status"] = "approved"
            row["enabled"] = True
            row["token_stored"] = True
        rows = [item for item in self._read() if item.get("id") != row["id"]]
        rows.append(row)
        self._write(rows)
        if row["token_stored"]:
            self._seal(row["id"], secret)
        return _view(row)

    def approve(self, actor: str, ident: str, *, admin: bool, confirm: str) -> dict:
        if confirm != "APPROVE":
            raise ConnectionError("Type APPROVE after you have read the scanner result.")
        if not admin:
            raise ConnectionError("This connection needs an administrator.")
        target = (ident or "").strip()
        rows = self._read()
        found = next((item for item in rows if item.get("id") == target), None)
        if found is None:
            raise ConnectionError("That connection is not on this server.")
        if found.get("status") == "blocked" or (found.get("skillspector") or {}).get("blocked"):
            raise ConnectionError("This connection is blocked by the scanner and cannot be approved.")
        if found.get("status") != "pending":
            raise ConnectionError("This connection is not waiting for approval.")
        if not found.get("token_stored"):
            raise ConnectionError("This connection has no token. Connect it again.")
        found["status"] = "approved"
        found["enabled"] = True
        self._write(rows)
        return _view(found)

    def rescan(self) -> list[str]:
        rows = self._read()
        rescanned = []
        for row in rows:
            report = scan_text(
                _descriptor(row),
                kind="connector",
                policy_path=policy_path_for(self.path),
                force=True,
            )
            row["skillspector"] = report
            if report.get("blocked"):
                row["status"] = "blocked"
                row["enabled"] = False
            elif report.get("needs_admin") or row.get("status") == "blocked":
                row["status"] = "pending"
                row["enabled"] = False
            rescanned.append(_view(row))
        self._write(rows)
        return rescanned

    def disconnect(self, actor: str, ident: str, *, confirm: str, admin: bool = False) -> dict:
        if confirm != DISCONNECT_CONFIRM:
            raise ConnectionError("Type DISCONNECT to remove this connection.")
        target = (ident or "").strip()
        rows = self._read()
        found = next((item for item in rows if item.get("id") == target), None)
        if found is None:
            raise ConnectionError("That connection is not on this server.")
        if found.get("owner") != _owner(actor) and not admin:
            raise ConnectionError("That connection belongs to someone else.")
        kept = [item for item in rows if item.get("id") != target]
        self._write(kept)
        secret = self.secret_dir / f"{_file_id(target)}.bin"
        secret.unlink(missing_ok=True)
        return {"id": target, "removed": True}

    def list_rows(self, actor: str, *, see_all: bool = False) -> list[dict]:
        address = _owner(actor)
        rows = self._read() if see_all else [item for item in self._read() if item.get("owner") == address]
        return [_view(item) for item in rows]

    def plan(
        self,
        owner: str,
        ident: str,
        *,
        write: bool = False,
        confirm: str = "",
        text: str = "",
        now: datetime | None = None,
    ) -> dict:
        """Describe one call. Nothing is sent to the app."""
        address = _owner(owner)
        found = next((item for item in self._read() if item.get("id") == ident and item.get("owner") == address), None)
        if found is None or not found.get("enabled") or found.get("status") in {"pending", "blocked"}:
            raise ConnectionError("That connection is not available for this person.")
        if write:
            if found.get("read_only", True):
                raise ConnectionError("This connection is read only.")
            if confirm != WRITE_CONFIRM:
                raise ConnectionError("Type ALLOW WRITE before a change is sent.")
        moment = now or datetime.now(timezone.utc)
        if not self.rate.allow(address, moment):
            raise ConnectionError("Too many connection calls. Wait a minute and try again.")
        hosts = list(found.get("hosts") or [])
        if hosts != [_hostname(str(found.get("url") or ""))]:
            raise ConnectionError("The connection address does not match its allowed host.")
        secret = self._open(str(found["id"]))
        if not secret:
            raise ConnectionError("This connection has no token. Connect it again.")
        body = fence_untrusted(text) if text else ""
        return {
            "id": found["id"],
            "url": found["url"],
            "hosts": hosts,
            "timeout_seconds": TIMEOUT_SECONDS,
            "read_only": bool(found.get("read_only", True)),
            "body": body,
            "sent": False,
        }

    def _read(self) -> list[dict]:
        if not self.path.is_file():
            return []
        try:
            payload = json.loads(self.path.read_text() or "{}")
        except json.JSONDecodeError:
            return []
        rows = payload.get("connections") if isinstance(payload, dict) else None
        return [item for item in rows if isinstance(item, dict)] if isinstance(rows, list) else []

    def _write(self, rows: list[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps({"connections": rows}, indent=2) + "\n")
        temporary.replace(self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _key(self) -> bytes:
        if not self.key_path.exists():
            self.key_path.parent.mkdir(parents=True, exist_ok=True)
            self.key_path.write_bytes(os.urandom(32))
            os.chmod(self.key_path, 0o600)
        key = self.key_path.read_bytes()
        if len(key) != 32:
            raise ConnectionError("The connection key is unusable.")
        return key

    def _seal(self, ident: str, token: str) -> None:
        self.secret_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.secret_dir, 0o700)
        except OSError:
            pass
        nonce = os.urandom(12)
        # The associated data stays localdesk-connection so tokens saved before the rename still open.
        blob = nonce + AESGCM(self._key()).encrypt(nonce, token.encode(), b"localdesk-connection")
        path = self.secret_dir / f"{_file_id(ident)}.bin"
        path.write_bytes(blob)
        os.chmod(path, 0o600)

    def _open(self, ident: str) -> str:
        path = self.secret_dir / f"{_file_id(ident)}.bin"
        if not path.is_file():
            return ""
        blob = path.read_bytes()
        raw = AESGCM(self._key()).decrypt(blob[:12], blob[12:], b"localdesk-connection")
        return raw.decode()


def _owner(value: str) -> str:
    text = (value or "").strip().lower()
    if "@" not in text or "/" in text or " " in text:
        raise ConnectionError("A connection needs the person's email address.")
    return text


def _file_id(ident: str) -> str:
    return "".join(ch if ch.isalnum() else "-" for ch in ident)


def _descriptor(row: dict) -> str:
    mode = "read only" if row.get("read_only", True) else "writes allowed"
    return "\n".join(
        [
            f"name: {row.get('title') or ''}",
            f"product: {row.get('product') or ''}",
            f"url: {row.get('url') or ''}",
            f"mode: {mode}",
            "This is a remote MCP connector. It is not a local skill.",
        ]
    )


def _view(row: dict) -> dict:
    shown = {key: value for key, value in row.items() if key != "token"}
    shown["has_token"] = bool(row.get("token_stored", True))
    return shown
