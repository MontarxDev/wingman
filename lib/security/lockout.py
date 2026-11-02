"""Count refused sign-ins. fail2ban watches sshd, not this application."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

LIMIT = 5
WINDOW_MINUTES = 15


def internal_client(client: str) -> bool:
    """True for a sign-in that came from this host, such as the installer."""
    return (client or "").strip().lower() in {"127.0.0.1", "::1", "localhost"}


def _now(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _read(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text() or "{}")
    except json.JSONDecodeError:
        return {}
    return payload if isinstance(payload, dict) else {}


def _write(path: Path, payload: dict, now: datetime | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Drop stale rows and cap the file so a flood of names cannot grow it forever.
    # The caller passes the same clock used to record the failure. Pruning with
    # the wall clock drops a test stamp that is older than the window.
    moment = _now(now) if now is not None else datetime.now(timezone.utc)
    pruned = {}
    for key, stamps in payload.items():
        recent = _recent(stamps if isinstance(stamps, list) else [], moment)
        if recent:
            pruned[key] = recent
    if len(pruned) > 256:
        ordered = sorted(pruned.items(), key=lambda item: item[1][-1])
        pruned = dict(ordered[-256:])
    path.write_text(json.dumps(pruned, indent=2) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _recent(stamps: list, now: datetime) -> list[str]:
    kept = []
    for value in stamps:
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        if now - parsed < timedelta(minutes=WINDOW_MINUTES):
            kept.append(parsed.isoformat())
    return kept


def locked(path: Path, key: str, now: datetime) -> bool:
    now = _now(now)
    stamps = _recent(_read(path).get(key.strip().lower(), []), now)
    return len(stamps) >= LIMIT


def note_failure(path: Path, key: str, now: datetime) -> int:
    now = _now(now)
    address = key.strip().lower()
    data = _read(path)
    stamps = _recent(data.get(address, []), now)
    stamps.append(now.isoformat())
    data[address] = stamps
    _write(path, data, now)
    return len(stamps)


def note_success(path: Path, key: str, now: datetime | None = None) -> None:
    data = _read(path)
    address = key.strip().lower()
    if address in data:
        del data[address]
        _write(path, data, now)
