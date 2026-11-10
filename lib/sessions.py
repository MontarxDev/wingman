"""Chat sessions shared by the gate, the admin console, and the wingman CLI.

The bearer token is stored only as a hash. Every read takes the file lock, so a
revoke from another process is visible on the next request.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote

CONFIRM_EVERYONE = "sign out everyone"
SESSION_HOURS = (8, 10, 12)
IDLE_MINUTES = (30, 60, 120)
GRACE_MINUTES = (5, 15, 30)
REFRESH_MINUTES = 15


class SessionError(ValueError):
    pass


def normalize_settings(raw: dict | None) -> dict:
    raw = raw or {}

    def choice(value, allowed: tuple[int, ...], label: str, default: int) -> int:
        if value in (None, ""):
            value = default
        try:
            number = int(value)
        except (TypeError, ValueError) as exc:
            raise SessionError(label) from exc
        if number not in allowed:
            raise SessionError(label)
        return number

    return {
        "session_hours": choice(raw.get("session_hours"), SESSION_HOURS, "The workday sign-in is 8, 10, or 12 hours.", 8),
        "idle_minutes": choice(raw.get("idle_minutes"), IDLE_MINUTES, "The idle timeout is 30, 60, or 120 minutes.", 60),
        "grace_minutes": choice(raw.get("grace_minutes"), GRACE_MINUTES, "The directory grace window is 5, 15, or 30 minutes.", 15),
        "refresh_minutes": REFRESH_MINUTES,
    }


def device_label(user_agent: str) -> str:
    text = " ".join((user_agent or "").split())
    browser = "Browser"
    for name, label in (("Edg", "Edge"), ("Chrome", "Chrome"), ("Firefox", "Firefox"), ("Safari", "Safari")):
        if name in text:
            browser = label
            break
    platform = "Unknown system"
    for name in ("Windows", "Mac", "Android", "iPhone", "Linux"):
        if name in text:
            platform = name
            break
    if browser == "Browser" and platform == "Unknown system":
        return "Unknown device"
    return f"{browser} on {platform}"


_PROXY_CACHE: tuple[str, float, set[str]] | None = None


def _resolve_proxy_name(name: str, timeout: float = 0.25) -> set[str]:
    """Look up one proxy name without letting DNS stall the request path.

    An installed machine often has no container DNS. ``getaddrinfo("caddy")``
    can sit on a search domain for much longer than a unit test allows.
    """
    import ipaddress
    import socket
    import threading

    found: set[str] = set()

    def lookup() -> None:
        try:
            infos = socket.getaddrinfo(name, None)
        except OSError:
            return
        for info in infos:
            try:
                found.add(str(ipaddress.ip_address(info[4][0])))
            except ValueError:
                continue

    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(timeout)
    return found


def trusted_proxy_ips() -> set[str]:
    """Exact addresses allowed to set X-Forwarded-For. A network range is ignored.

    127.0.0.1 covers a gate reached on the host. The name ``caddy`` is the
    container on the web network. 172.16.0.0/12 is not trusted: another
    container could then pick the client address.
    """
    import ipaddress
    import os
    import time

    global _PROXY_CACHE
    raw = os.environ.get("WINGMAN_TRUSTED_PROXY", "127.0.0.1,::1,caddy")
    now = time.monotonic()
    cached = _PROXY_CACHE
    if cached is not None and cached[0] == raw and now - cached[1] < 30:
        return set(cached[2])
    found: set[str] = set()
    for item in raw.split(","):
        name = item.strip()
        if not name or "/" in name:
            continue
        try:
            found.add(str(ipaddress.ip_address(name)))
            continue
        except ValueError:
            pass
        found.update(_resolve_proxy_name(name))
    _PROXY_CACHE = (raw, now, set(found))
    return found


def client_ip(headers: dict, socket_ip: str = "") -> str:
    peer = (socket_ip or "").strip()
    if peer and peer in trusted_proxy_ips():
        forwarded = ""
        for key, value in headers.items():
            if str(key).lower() == "x-forwarded-for":
                forwarded = str(value)
                break
            if str(key).lower() == "x-real-ip" and not forwarded:
                forwarded = str(value)
        if forwarded:
            first = forwarded.split(",")[0].strip()
            if first:
                return first[:80]
    return (peer or "unknown")[:80]


def _normalize_token(token: str) -> str:
    """One form for the cookie, the Authorization header, and a percent-encoded copy."""
    text = (token or "").strip().strip('"').strip("'")
    if text.lower().startswith("bearer "):
        text = text[7:].strip()
    decoded = unquote(text).strip()
    if decoded.lower().startswith("bearer "):
        decoded = decoded[7:].strip()
    return decoded


def _token_hash(token: str) -> str:
    return hashlib.sha256(_normalize_token(token).encode()).hexdigest()


def _candidate_hashes(token: str) -> set[str]:
    """Hashes the gate and an older writer might have stored for this sign-in."""
    raw = (token or "").strip()
    folded = _normalize_token(token)
    found = set()
    for item in (raw, folded):
        if item:
            found.add(hashlib.sha256(item.encode()).hexdigest())
    if raw.lower().startswith("bearer "):
        found.add(hashlib.sha256(raw[7:].strip().encode()).hexdigest())
    return {item for item in found if item}


def _parse(value) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _reason(reason: str) -> str:
    text = " ".join((reason or "").split())
    if len(text) < 3:
        raise SessionError("Give a reason before doing this.")
    if len(text) > 300:
        raise SessionError("That reason is too long.")
    return text


def _blank() -> dict:
    return {"sessions": {}, "cutoffs": {}, "everyone_cutoff": "", "disabled": {}, "revoked_tokens": []}


def _revoked_list(data: dict) -> list:
    raw = data.get("revoked_tokens")
    if not isinstance(raw, list):
        data["revoked_tokens"] = []
        return data["revoked_tokens"]
    return raw


def _deny_token(data: dict, digest: str) -> None:
    if digest and digest not in _revoked_list(data):
        _revoked_list(data).append(digest)


class SessionBook:
    def __init__(self, path: Path):
        self.path = Path(path)

    def denylist_path(self) -> Path:
        """Hashes of revoked sign-ins. Rewriting the session file cannot clear this."""
        return self.path.with_name("revoked-tokens.json")

    def settings(self) -> dict:
        path = self.path.parent / "session-policy.json"
        if not path.is_file():
            return normalize_settings({})
        try:
            raw = json.loads(path.read_text() or "{}")
        except (OSError, json.JSONDecodeError):
            return normalize_settings({})
        try:
            return normalize_settings(raw if isinstance(raw, dict) else {})
        except SessionError:
            return normalize_settings({})

    def save_settings(self, raw: dict) -> dict:
        clean = normalize_settings(raw)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        path = self.path.parent / "session-policy.json"
        path.write_text(json.dumps(clean, indent=2) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return clean

    def record(self, token: str, email: str, *, device: str, ip: str, now: datetime) -> None:
        if not token or "@" not in (email or ""):
            raise SessionError("A session needs a person and a sign-in.")
        address = email.strip().lower()

        def change(data: dict) -> None:
            digest = _token_hash(token)
            if digest in _revoked_list(data) or digest in self._denied_hashes():
                raise SessionError("That sign-in was revoked.")
            data["sessions"][digest] = {
                "email": address,
                "device": device or "Unknown device",
                "ip": ip or "unknown",
                "issued_at": now.isoformat(),
                "last_seen": now.isoformat(),
            }

        self._mutate(change)

    def touch(self, token: str, now: datetime) -> None:
        def change(data: dict) -> None:
            row = data["sessions"].get(_token_hash(token))
            if row:
                row["last_seen"] = now.isoformat()

        self._mutate(change)

    def accept(self, token: str, now: datetime, settings: dict, *, touch: bool = True) -> tuple[str, dict]:
        found = {"status": "missing", "row": {}}

        def change(data: dict) -> None:
            status, row = self._judge(data, token, now, settings)
            if status == "ok" and touch:
                data["sessions"][_token_hash(token)]["last_seen"] = now.isoformat()
                row = dict(row)
                row["last_seen"] = now.isoformat()
            found["status"] = status
            found["row"] = row

        self._mutate(change)
        return found["status"], found["row"]

    def list_users(self, now: datetime | None = None) -> list[dict]:
        data = self._read()
        settings = self.settings()
        moment = now or datetime.now(timezone.utc)
        grouped: dict[str, list[dict]] = {}
        for row in data["sessions"].values():
            status, _row = self._judge_row(data, row, moment, settings)
            if status != "ok":
                continue
            grouped.setdefault(str(row.get("email") or ""), []).append(
                {
                    "device": row.get("device") or "Unknown device",
                    "ip": row.get("ip") or "unknown",
                    "last_seen": row.get("last_seen") or "",
                    "issued_at": row.get("issued_at") or "",
                }
            )
        for email in data["disabled"]:
            grouped.setdefault(email, [])
        users = []
        for email in sorted(key for key in grouped if key):
            users.append({"email": email, "disabled": email in data["disabled"], "sessions": grouped[email]})
        return users

    def revoke_user(self, email: str, *, actor: str, reason: str, now: datetime) -> dict:
        address = email.strip().lower()
        if "@" not in address:
            raise SessionError("Name the person's email address.")
        why = _reason(reason)
        counted = {"count": 0}

        def change(data: dict) -> None:
            data["cutoffs"][address] = now.isoformat()
            gone = [
                key
                for key, row in data["sessions"].items()
                if str(row.get("email") or "").strip().lower() == address
            ]
            for key in gone:
                _deny_token(data, key)
                data["sessions"].pop(key, None)
            self._remember_denied(gone)
            counted["count"] = len(gone)

        self._mutate(change)
        return {"count": counted["count"], "email": address, "actor": actor, "reason": why}

    def revoke_all(self, *, actor: str, reason: str, confirm: str, now: datetime) -> dict:
        if confirm != CONFIRM_EVERYONE:
            raise SessionError("Type sign out everyone to confirm.")
        why = _reason(reason)
        counted = {"count": 0}

        def change(data: dict) -> None:
            data["everyone_cutoff"] = now.isoformat()
            counted["count"] = len(data["sessions"])
            keys = list(data["sessions"])
            for key in keys:
                _deny_token(data, key)
            self._remember_denied(keys)

        self._mutate(change)
        return {"count": counted["count"], "actor": actor, "reason": why}

    def disable(self, email: str, *, actor: str, reason: str, now: datetime) -> dict:
        address = email.strip().lower()
        if "@" not in address:
            raise SessionError("Name the person's email address.")
        why = _reason(reason)

        def change(data: dict) -> None:
            data["disabled"][address] = {"at": now.isoformat(), "by": actor, "reason": why}
            data["cutoffs"][address] = now.isoformat()

        self._mutate(change)
        return {"email": address, "actor": actor, "reason": why, "disabled": True}

    def enable(self, email: str, *, actor: str, reason: str, now: datetime) -> dict:
        del now
        address = email.strip().lower()
        if "@" not in address:
            raise SessionError("Name the person's email address.")
        why = _reason(reason)

        def change(data: dict) -> None:
            data["disabled"].pop(address, None)

        self._mutate(change)
        return {"email": address, "actor": actor, "reason": why, "disabled": False}

    def disabled(self, email: str) -> bool:
        return email.strip().lower() in self._read()["disabled"]

    def _judge(self, data: dict, token: str, now: datetime, settings: dict) -> tuple[str, dict]:
        # Read the denylist on every check. A revoke from the admin agent is
        # another process, and rewriting this session file must not hide it.
        candidates = _candidate_hashes(token or "")
        denied = self._denied_hashes()
        revoked = set(_revoked_list(data))
        if candidates and (candidates & denied or candidates & revoked):
            return "revoked", {}
        digest = _token_hash(token or "")
        row = (data.get("sessions") or {}).get(digest)
        if row is None:
            for key, candidate in (data.get("sessions") or {}).items():
                if key in candidates:
                    digest = key
                    row = candidate
                    break
        if not row:
            return "missing", {}
        return self._judge_row(data, row, now, settings)

    def _judge_row(self, data: dict, row: dict, now: datetime, settings: dict) -> tuple[str, dict]:
        email = str(row.get("email") or "")
        folded = email.strip().lower()
        disabled = data.get("disabled") or {}
        if email in disabled or folded in disabled:
            return "disabled", row
        issued = _parse(row.get("issued_at"))
        if issued is None:
            return "missing", row
        everyone = _parse(data.get("everyone_cutoff"))
        cutoffs = data.get("cutoffs") or {}
        personal = _parse(cutoffs.get(folded) or cutoffs.get(email))
        if (everyone and issued <= everyone) or (personal and issued <= personal):
            return "revoked", row
        hours = int(settings.get("session_hours") or 8)
        idle = int(settings.get("idle_minutes") or 60)
        if now >= issued + timedelta(hours=hours):
            return "absolute", row
        seen = _parse(row.get("last_seen")) or issued
        if now >= seen + timedelta(minutes=idle):
            return "idle", row
        return "ok", row

    def _read(self) -> dict:
        if not self.path.exists():
            return _blank()
        box: dict = {}

        def change(data: dict) -> None:
            box["data"] = json.loads(json.dumps(data))

        self._mutate(change)
        return box.get("data") or _blank()

    def _mutate(self, change) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        with self.path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                handle.seek(0)
                try:
                    data = json.loads(handle.read() or "{}")
                except json.JSONDecodeError:
                    data = {}
                if not isinstance(data, dict):
                    data = {}
                data.setdefault("sessions", {})
                data.setdefault("cutoffs", {})
                data.setdefault("everyone_cutoff", "")
                data.setdefault("disabled", {})
                data.setdefault("revoked_tokens", [])
                if not isinstance(data["revoked_tokens"], list):
                    data["revoked_tokens"] = []
                change(data)
                text = json.dumps(data, indent=2) + "\n"
                handle.seek(0)
                handle.truncate()
                handle.write(text)
                handle.flush()
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _denied_hashes(self) -> set[str]:
        path = self.denylist_path()
        if not path.exists():
            return set()
        with path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                return set(self._read_denied(handle))
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _remember_denied(self, digests: list[str]) -> None:
        fresh = [item for item in digests if item]
        if not fresh:
            return
        path = self.denylist_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                current = self._read_denied(handle)
                for item in fresh:
                    if item not in current:
                        current.append(item)
                text = json.dumps({"tokens": current}, indent=2) + "\n"
                handle.seek(0)
                handle.truncate()
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _read_denied(self, handle) -> list[str]:
        handle.seek(0)
        raw = handle.read() or ""
        if not raw.strip():
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SessionError("The revoked sign-in list could not be read.") from exc
        tokens = data.get("tokens") if isinstance(data, dict) else None
        if not isinstance(tokens, list):
            raise SessionError("The revoked sign-in list could not be read.")
        return [str(item) for item in tokens if item]
