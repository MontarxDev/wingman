#!/usr/bin/env python3
"""Scheduled Wingman jobs. Each one records a result and avoids printing secrets."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.compat import env_get, prefixed_value
from lib.security.auditlog import append_event
from lib.security.controls import (
    deprovision_actions,
    new_advisories,
    offboard_reason,
    purge_plan,
    restic_forget_args,
)
from lib.security.malware import signature_status

AUDIT = Path(env_get("WINGMAN_AUDIT_DIR", "/srv/wingman/audit"))
STATE = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman"))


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


def retention(run=None) -> int:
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
            found = prefixed_value(line, "CHAT_RETENTION_DAYS")
            if found is not None and str(found).strip() != "":
                days = found
    plan = purge_plan(records, datetime.now(timezone.utc), days, holds)
    from lib.copilot import purge_expired

    removed = purge_expired(STATE / "runtime", datetime.now(timezone.utc), days, holds)
    postgres = "skipped"
    if str(days).strip().lower() != "never":
        try:
            window = int(str(days).strip())
        except ValueError:
            window = 0
        if window > 0:
            from lib.security.chats import DELETE_OLD, holds_value, psql_script

            cutoff = int((datetime.now(timezone.utc) - timedelta(days=window)).timestamp())
            tail, script = psql_script(DELETE_OLD, {"wingman_cutoff": str(cutoff), "wingman_holds": holds_value(holds)})
            argv = [
                "docker",
                "compose",
                "--env-file",
                str(env),
                "--project-directory",
                "/opt/wingman/compose",
                "-f",
                "/opt/wingman/compose/docker-compose.yml",
                "exec",
                "-T",
                "db",
                *tail,
            ]
            runner = run or subprocess.run
            completed = runner(argv, capture_output=True, text=True, check=False, input=script)
            postgres = "deleted" if getattr(completed, "returncode", 1) == 0 else "failed"
            if postgres == "failed":
                _note("retention.purge", {"count": plan["count"], "copilot": removed, "postgres": postgres})
                return 1
    _note("retention.purge", {"count": plan["count"], "copilot": removed, "postgres": postgres})
    return 0


def restore() -> int:
    from lib.backup import assess_restore, extract_latest_dump

    env_path = STATE / "env"
    password = ""
    if env_path.is_file():
        for line in env_path.read_text().splitlines():
            if line.startswith("RESTIC_PASSWORD="):
                password = line.split("=", 1)[1].strip().strip('"')
    repository = Path("/srv/wingman/restic")
    try:
        text = ""
        error = ""
        for name in ("/srv/wingman/backups/nightly/postgres.sql", "/srv/wingman/backups/manual/postgres.sql"):
            try:
                text = extract_latest_dump(repository, password, Path("/tmp/wingman-restore-test.sql"), name)
                if text:
                    break
            except RuntimeError as exc:
                error = str(exc)
                continue
        if not text:
            raise RuntimeError(error or "No backup snapshot contained a database dump.")
    except RuntimeError as exc:
        result = {"ok": False, "applied": False, "reason": str(exc)[:200]}
        _note("backup.restore_test", result)
        print(result["reason"])
        return 1
    result = assess_restore(text)
    _note("backup.restore_test", result)
    print("Restore test finished. The live database was not replaced.")
    return 0 if result["ok"] else 1


def advisory() -> int:
    cache = STATE / "advisories.json"
    payload = json.loads(cache.read_text()) if cache.exists() else {"advisories": []}
    known_path = STATE / "advisories-seen.json"
    known = set(json.loads(known_path.read_text())) if known_path.exists() else set()
    found = new_advisories(payload, known)
    _note("advisory.checked", {"new": len(found)})
    return 0


def backup() -> int:
    from lib.backup import take_encrypted_backup, write_dump

    env_path = STATE / "env"
    if not env_path.is_file():
        print("Wingman is not installed, so the nightly backup did not run.")
        return 1
    password = ""
    for line in env_path.read_text().splitlines():
        if line.startswith("RESTIC_PASSWORD="):
            password = line.split("=", 1)[1].strip().strip('"')
    compose = Path("/opt/wingman/compose/docker-compose.yml")
    dump = Path("/srv/wingman/backups/nightly/postgres.sql")
    write_dump(
        dump,
        [
            "docker",
            "compose",
            "--env-file",
            str(env_path),
            "-f",
            str(compose),
            "exec",
            "-T",
            "db",
            "pg_dump",
            "-U",
            "localdesk",
            "localdesk",
        ],
        cwd=compose.parent,
    )
    result = take_encrypted_backup(dump, [Path("/srv/wingman/shared"), STATE], Path("/srv/wingman/restic"), password)
    _note("backup.nightly", {"ok": True, "plaintext_dump": result["plaintext_dump"]})
    print("restic " + " ".join(restic_forget_args()))
    print("Nightly encrypted backup finished. The password was not printed.")
    return 0


def reboot() -> int:
    mode = "off"
    env = STATE / "env"
    if env.exists():
        for line in env.read_text().splitlines():
            found = prefixed_value(line, "AUTO_REBOOT")
            if found is not None:
                mode = found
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


def _state_root() -> Path:
    return Path(os.environ.get("WINGMAN_STATE_DIR") or "/etc/wingman")


def catalog() -> int:
    """Daily catalog refresh. Air-gap and a closed window do not fetch.

    The feed must be https, at most 8 MB, and the signed document must name
    an expiry. A catalog that is 14 days old or older raises an alert.
    """
    from lib.catalog_feed import CatalogError, ingest_feed, note_stale_catalog, pinned_catalog_key, read_https_limited
    from lib.network import downloads_open, effective_mode, load_state, reconcile

    root = _state_root()
    reconcile(root, audit_root=root / "audit")
    mode = effective_mode(load_state(root))
    revision = 1
    try:
        from lib.catalog_feed import load_catalog_state

        revision = int(load_catalog_state(root).get("revision") or 1)
    except CatalogError:
        revision = 1
    try:
        if note_stale_catalog(root, days=14):
            print("The catalog is 14 days old or older. Refresh it.")
    except CatalogError as exc:
        print("The catalog state file could not be read. It was not reset.")
        print(exc)
    if not downloads_open(mode):
        print(f"Catalog refresh is off while air-gapped (revision {revision}).")
        return 0
    env_path = root / "env"
    url = ""
    if env_path.is_file():
        for line in env_path.read_text().splitlines():
            if line.startswith("WINGMAN_CATALOG_URL="):
                url = line.split("=", 1)[1].strip().strip('"')
    try:
        pinned_catalog_key()
    except CatalogError:
        print("Catalog refresh is not configured. The public key is installed by the owner, not generated here.")
        return 0
    if not url:
        print("Catalog refresh is not configured. The public key is installed by the owner, not generated here.")
        return 0
    try:
        base = url.rstrip("/")
        catalog_bytes = read_https_limited(base)
        signature = read_https_limited(base + ".asc")
        manifest = read_https_limited(base + ".sha256")
        ingest_feed(
            root,
            catalog_bytes,
            signature,
            manifest,
            us_only=(root / "env").read_text().find("WINGMAN_US_ONLY=1") >= 0 if env_path.is_file() else False,
            actor="wingman",
            audit_root=root / "audit",
            mode=mode,
        )
    except (OSError, CatalogError, ValueError) as exc:
        print(f"Catalog refresh did not apply: {exc}")
        return 0
    print("Catalog refresh checked the signed feed.")
    return 0


def model_update() -> int:
    """Check for pinned updates while the server is online. Downloads stay on the admin action."""
    from lib.catalog_feed import update_flags
    from lib.network import downloads_open, effective_mode, load_state, reconcile

    root = _state_root()
    reconcile(root, audit_root=root / "audit")
    mode = effective_mode(load_state(root))
    if not downloads_open(mode):
        print("Model update checks are off while the server is air-gapped.")
        return 0
    flags = update_flags(root, mode=mode)
    ready = [name for name, due in flags.items() if due]
    if ready:
        print("Update available: " + ", ".join(ready))
    else:
        print("No model update is waiting.")
    return 0


def network_boot() -> int:
    from lib.network import NEED_NETFILTER, NetworkError, apply_saved_rules, fail_closed_on_boot, read_boot_id
    from lib.security.auditlog import append_event

    root = _state_root()
    try:
        fail_closed_on_boot(root, boot_id=read_boot_id(), audit_root=root / "audit")
    except FileNotFoundError:
        print(NEED_NETFILTER, file=sys.stderr)
        return 1
    except NetworkError as exc:
        append_event(root / "audit", "network.apply_failed", {"actor": "wingman", "reason": str(exc)})
        print(str(exc), file=sys.stderr)
        return 1
    try:
        apply_saved_rules(root)
    except FileNotFoundError:
        print(NEED_NETFILTER, file=sys.stderr)
        return 1
    except NetworkError as exc:
        append_event(root / "audit", "network.apply_failed", {"actor": "wingman", "reason": str(exc)})
        print(str(exc), file=sys.stderr)
        if str(exc) == NEED_NETFILTER:
            return 1
        return 0
    print("Network mode checked at boot.")
    return 0


def network_apply() -> int:
    """Load the saved rules after Docker creates DOCKER-USER. A restart of Docker runs this again."""
    from lib.network import NetworkError, apply_saved_rules
    from lib.security.auditlog import append_event

    root = _state_root()
    try:
        apply_saved_rules(root)
    except NetworkError as exc:
        append_event(root / "audit", "network.apply_failed", {"actor": "wingman", "reason": str(exc)})
        print(str(exc))
        return 0
    print("Network rules applied.")
    return 0


def network_reconcile() -> int:
    """Resolve allowlist addresses again. CDN addresses change."""
    from lib.network import reconcile

    root = _state_root()
    reconcile(root, audit_root=root / "audit")
    print("Network allowlist reconciled.")
    return 0


def network_revert() -> int:
    from lib.network import revert_window

    root = _state_root()
    revert_window(root, audit_root=root / "audit")
    print("The online window is closed.")
    return 0


JOBS = {
    "freshness": freshness,
    "identity": identity,
    "retention": retention,
    "restore": restore,
    "advisory": advisory,
    "backup": backup,
    "reboot": reboot,
    "catalog": catalog,
    "model-update": model_update,
    "network-boot": network_boot,
    "network-apply": network_apply,
    "network-revert": network_revert,
    "network-reconcile": network_reconcile,
}


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in JOBS:
        names = ", ".join(sorted(JOBS))
        raise SystemExit(f"Usage: jobs.py <{names}>")
    raise SystemExit(JOBS[sys.argv[1]]())


if __name__ == "__main__":
    main()
