#!/usr/bin/env python3
"""Scheduled LocalDesk jobs. Each one records a result and avoids printing secrets."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.security.auditlog import append_event
from lib.security.controls import (
    deprovision_actions,
    new_advisories,
    offboard_reason,
    purge_plan,
    restic_forget_args,
)
from lib.security.malware import signature_status

AUDIT = Path("/srv/localdesk/audit")
STATE = Path("/etc/localdesk")


def _note(event: str, fields: dict) -> None:
    if not AUDIT.exists():
        print(json.dumps({"event": event, **fields}))
        return
    append_event(AUDIT, event, fields)
    print(event)


def freshness() -> int:
    status = signature_status()
    _note("av.freshness", status)
    if status.get("level") == "crit":
        return 2
    return 0


def identity() -> int:
    snapshot = STATE / "identity-snapshot.json"
    if not snapshot.exists():
        print("No identity snapshot yet. Offboarding runs when the directory export is present.")
        return 0
    users = json.loads(snapshot.read_text())
    planned = []
    for user in users if isinstance(users, list) else []:
        reason = offboard_reason(user)
        if reason:
            planned.append({"upn": user.get("upn", ""), "actions": deprovision_actions(user, reason)})
    _note("group.sync_diff", {"offboarded": len(planned)})
    (STATE / "offboard-plan.json").write_text(json.dumps(planned, indent=2) + "\n")
    return 0


def retention() -> int:
    path = STATE / "chat-index.json"
    records = json.loads(path.read_text()) if path.exists() else []
    holds = set()
    hold_path = STATE / "holds.json"
    if hold_path.exists():
        holds = set((json.loads(hold_path.read_text()) or {}).get("holds", {}))
    days = "365"
    env = STATE / "env"
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith("LOCALDESK_CHAT_RETENTION_DAYS="):
                days = line.split("=", 1)[1].strip().strip('"')
    plan = purge_plan(records, datetime.now(timezone.utc), days, holds)
    _note("retention.purge", {"count": plan["count"]})
    return 0


def restore() -> int:
    print("Restore test records a plan. A live database restore runs on the office server.")
    print("pg_restore --list plus a 20-file checksum sample.")
    _note("backup.restore_test", {"ok": None, "reason": "not run on this timer invocation"})
    return 0


def advisory() -> int:
    cache = STATE / "advisories.json"
    payload = json.loads(cache.read_text()) if cache.exists() else {"advisories": []}
    known_path = STATE / "advisories-seen.json"
    known = set(json.loads(known_path.read_text())) if known_path.exists() else set()
    found = new_advisories(payload, known)
    _note("advisory.checked", {"new": len(found)})
    return 0


def backup() -> int:
    print("restic " + " ".join(restic_forget_args()))
    print("Nightly backup is local unless an SFTP target was named. The password is not printed.")
    return 0


def reboot() -> int:
    mode = "off"
    env = STATE / "env"
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith("LOCALDESK_AUTO_REBOOT="):
                mode = line.split("=", 1)[1].strip().strip('"')
    required = Path("/var/run/reboot-required").exists()
    if mode != "sun-03":
        if required:
            _note("admin.reboot_required", {"auto": "off"})
        else:
            print("Automatic reboot is off.")
        return 0
    if required:
        print("A reboot is required and the Sunday 03:00 window is selected.")
        print("This job does not reboot the machine by itself in this build. The alert is the control.")
        _note("admin.reboot_required", {"auto": "sun-03"})
    return 0


JOBS = {
    "freshness": freshness,
    "identity": identity,
    "retention": retention,
    "restore": restore,
    "advisory": advisory,
    "backup": backup,
    "reboot": reboot,
}


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in JOBS:
        names = ", ".join(sorted(JOBS))
        raise SystemExit(f"Usage: jobs.py <{names}>")
    raise SystemExit(JOBS[sys.argv[1]]())


if __name__ == "__main__":
    main()
