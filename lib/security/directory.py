"""Silent directory refresh for an open chat session.

LDAP uses the service account over LDAPS. Entra uses an application Graph
lookup with read requests only. Tests pass a transport so nothing here opens a
network connection unless the process asks for the live transport.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class RefreshResult:
    status: str
    groups: tuple[str, ...] = ()
    detail: str = ""


def refresh_due(checked_at: datetime | None, attempted_at: datetime | None, now: datetime, refresh_minutes: int) -> bool:
    if attempted_at is not None and now < attempted_at + timedelta(minutes=refresh_minutes):
        return False
    if checked_at is None:
        return True
    return now >= checked_at + timedelta(minutes=refresh_minutes)


def apply_directory_result(result: RefreshResult, unreachable_since: datetime | None, now: datetime, grace_minutes: int) -> tuple[str, datetime | None]:
    if result.status == "ok":
        return "refresh", None
    if result.status in {"revoked", "disabled", "deleted"}:
        return "end", None
    started = unreachable_since or now
    if now < started + timedelta(minutes=grace_minutes):
        return "grace", started
    return "pause", started


def _escape_ldap(value: str) -> str:
    out = []
    for char in value:
        if char in {"*", "(", ")", "\\", "\x00"}:
            out.append("\\" + f"{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


def _cn(distinguished: str) -> str:
    first = distinguished.split(",", 1)[0]
    if first.upper().startswith("CN="):
        return first[3:]
    return first


def ldap_plan(env: dict, email: str) -> dict:
    host = str(env.get("LDAP_SERVER_HOST") or "").strip()
    mail_attr = str(env.get("LDAP_ATTRIBUTE_FOR_MAIL") or "mail").strip() or "mail"
    uri = f"ldaps://{host}:636"
    query = f"({mail_attr}={_escape_ldap(email.strip())})"
    argv = [
        "ldapsearch",
        "-LLL",
        "-o",
        "ldif-wrap=no",
        "-H",
        uri,
        "-D",
        str(env.get("LDAP_APP_DN") or ""),
        "-y",
        "{password_file}",
        "-b",
        str(env.get("LDAP_SEARCH_BASE") or ""),
        query,
        "memberOf",
        "userAccountControl",
        "mail",
    ]
    return {
        "kind": "ldap",
        "port": 636,
        "uri": uri,
        "argv": argv,
        "bind_password": str(env.get("LDAP_APP_PASSWORD") or ""),
    }


def graph_plan(env: dict, email: str) -> dict:
    tenant = str(env.get("MICROSOFT_CLIENT_TENANT_ID") or "").strip()
    quoted = urllib.parse.quote(email.strip())
    return {
        "kind": "graph",
        "user_method": "GET",
        "groups_method": "GET",
        "scope": "https://graph.microsoft.com/.default",
        "token_url": f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        "user_url": f"https://graph.microsoft.com/v1.0/users/{quoted}?$select=accountEnabled,mail",
        "groups_url": f"https://graph.microsoft.com/v1.0/users/{quoted}/transitiveMemberOf/microsoft.graph.group?$select=displayName",
        "client_id": str(env.get("MICROSOFT_CLIENT_ID") or ""),
        "client_secret": str(env.get("MICROSOFT_CLIENT_SECRET") or ""),
    }


def interpret_ldap(payload: dict) -> RefreshResult:
    if not isinstance(payload, dict):
        return RefreshResult("unreachable", (), "The directory answer could not be read.")
    if payload.get("error"):
        return RefreshResult("unreachable", (), "The directory could not be reached.")
    entries = payload.get("entries") or []
    if not entries:
        return RefreshResult("deleted", (), "The directory has no account for this person.")
    entry = entries[0] if isinstance(entries[0], dict) else {}
    try:
        control = int(str(entry.get("userAccountControl") or "0"))
    except ValueError:
        control = 0
    if control & 2:
        return RefreshResult("disabled", (), "The directory account is disabled.")
    member = entry.get("memberOf") or []
    if isinstance(member, str):
        member = [member]
    groups = tuple(name for name in (_cn(str(item)) for item in member) if name)
    return RefreshResult("ok", groups, "")


def interpret_graph(payload: dict) -> RefreshResult:
    if not isinstance(payload, dict):
        return RefreshResult("unreachable", (), "The directory answer could not be read.")
    token_error = str(payload.get("token_error") or "")
    if token_error in {"invalid_grant", "interaction_required"}:
        return RefreshResult("revoked", (), "The directory refresh was rejected.")
    if payload.get("error"):
        return RefreshResult("unreachable", (), "The directory could not be reached.")
    if int(payload.get("status") or 0) == 404:
        return RefreshResult("deleted", (), "The directory has no account for this person.")
    if payload.get("accountEnabled") is False:
        return RefreshResult("disabled", (), "The directory account is disabled.")
    groups = payload.get("groups") or []
    names = []
    for item in groups:
        if isinstance(item, str) and item.strip():
            names.append(item.strip())
        elif isinstance(item, dict) and item.get("displayName"):
            names.append(str(item["displayName"]).strip())
    return RefreshResult("ok", tuple(names), "")


def refresh_directory(email: str, *, auth: str, env: dict, transport) -> RefreshResult:
    kind = (auth or "local").lower()
    if kind not in {"ldap", "entra"}:
        return RefreshResult("unreachable", (), "No directory is configured.")
    if transport is None:
        return RefreshResult("unreachable", (), "Directory transport is not connected.")
    if kind == "ldap" and not (env.get("LDAP_SERVER_HOST") and env.get("LDAP_APP_DN")):
        return RefreshResult("unreachable", (), "LDAP is not configured.")
    if kind == "entra" and not (env.get("MICROSOFT_CLIENT_TENANT_ID") and env.get("MICROSOFT_CLIENT_ID")):
        return RefreshResult("unreachable", (), "Entra is not configured.")
    plan = ldap_plan(env, email) if kind == "ldap" else graph_plan(env, email)
    try:
        payload = transport(plan)
    except (OSError, TimeoutError):
        return RefreshResult("unreachable", (), "The directory could not be reached.")
    if kind == "ldap":
        return interpret_ldap(payload if isinstance(payload, dict) else {"error": "timeout"})
    return interpret_graph(payload if isinstance(payload, dict) else {"error": "timeout"})


def _parse_ldif(text: str) -> dict:
    entries = []
    current: dict = {}
    for line in text.splitlines():
        if not line.strip():
            if current:
                entries.append(current)
                current = {}
            continue
        if line.startswith(" "):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        value = value.lstrip()
        if key in current:
            existing = current[key]
            current[key] = existing + [value] if isinstance(existing, list) else [existing, value]
        else:
            current[key] = value
    if current:
        entries.append(current)
    normalized = []
    for entry in entries:
        member = entry.get("memberOf") or []
        if isinstance(member, str):
            member = [member]
        control = entry.get("userAccountControl") or "512"
        if isinstance(control, list):
            control = control[0]
        if not member and "dn" in entry and len(entry) == 1:
            continue
        normalized.append({"memberOf": member, "userAccountControl": str(control)})
    return {"entries": normalized}


def live_transport(plan: dict) -> dict:
    """Production transport. Unit tests inject their own and do not call this."""
    if plan.get("kind") == "ldap":
        return _ldap_call(plan)
    if plan.get("kind") == "graph":
        return _graph_call(plan)
    return {"error": "timeout"}


def _ldap_call(plan: dict) -> dict:
    password = str(plan.get("bind_password") or "")
    handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False)
    name = handle.name
    try:
        handle.write(password)
        handle.flush()
        os.chmod(name, 0o600)
        handle.close()
        argv = [name if part == "{password_file}" else part for part in (plan.get("argv") or [])]
        try:
            completed = subprocess.run(argv, capture_output=True, text=True, timeout=8, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return {"error": "timeout"}
        if completed.returncode != 0:
            return {"error": "timeout"}
        return _parse_ldif(completed.stdout or "")
    finally:
        try:
            os.remove(name)
        except OSError:
            pass


def _graph_call(plan: dict) -> dict:
    body = urllib.parse.urlencode(
        {
            "client_id": plan.get("client_id") or "",
            "client_secret": plan.get("client_secret") or "",
            "scope": plan.get("scope") or "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }
    ).encode()
    try:
        request = urllib.request.Request(plan["token_url"], data=body, method="POST")
        with urllib.request.urlopen(request, timeout=8) as response:
            token = json.loads(response.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode(errors="replace") or "{}")
        except (OSError, json.JSONDecodeError):
            payload = {}
        error = str(payload.get("error") or "")
        if error in {"invalid_grant", "interaction_required"}:
            return {"token_error": error}
        return {"error": "timeout"}
    except (OSError, TimeoutError, json.JSONDecodeError, urllib.error.URLError):
        return {"error": "timeout"}
    access = str(token.get("access_token") or "")
    if not access:
        return {"error": "timeout"}

    def fetch(url: str):
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {access}"})
        with urllib.request.urlopen(req, timeout=8) as response:
            return response.status, json.loads(response.read().decode() or "{}")

    try:
        status, user = fetch(plan["user_url"])
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": 404}
        return {"error": "timeout"}
    except (OSError, TimeoutError, json.JSONDecodeError, urllib.error.URLError):
        return {"error": "timeout"}
    try:
        _status, groups_payload = fetch(plan["groups_url"])
    except (OSError, TimeoutError, json.JSONDecodeError, urllib.error.URLError, urllib.error.HTTPError):
        return {"error": "timeout"}
    names = []
    for row in groups_payload.get("value") or []:
        if isinstance(row, dict) and row.get("displayName"):
            names.append(str(row["displayName"]))
    return {"accountEnabled": user.get("accountEnabled", True), "groups": names, "status": status}
