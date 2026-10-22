"""Encrypted backups. A plaintext database dump is only a temporary file."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def assess_restore(dump_text: str) -> dict:
    """A weekly test reads a snapshot. It does not replace the live database."""
    text = dump_text or ""
    ok = "PostgreSQL database dump" in text or "CREATE TABLE" in text
    return {
        "ok": ok,
        "applied": False,
        "reason": "" if ok else "The snapshot had no database dump.",
    }


def take_encrypted_backup(dump: Path, paths: list[Path], repository: Path, password: str) -> dict:
    """Copy the dump into restic, then delete the plaintext file either way."""
    from lib.supply import restic_backup

    try:
        restic_backup([dump, *paths], repository, password)
    finally:
        if dump.exists():
            dump.unlink()
    if dump.exists():
        raise RuntimeError("The plaintext database dump was left on disk.")
    return {"ok": True, "plaintext_dump": False, "repository": str(repository)}


def write_dump(dump: Path, command: list[str], run=subprocess.run, cwd: Path | None = None) -> None:
    dump.parent.mkdir(parents=True, exist_ok=True)
    with dump.open("w", encoding="utf-8") as handle:
        completed = run(command, stdout=handle, check=False, cwd=str(cwd) if cwd else None)
    if getattr(completed, "returncode", 1) != 0:
        dump.unlink(missing_ok=True)
        raise RuntimeError("The database dump failed, and no plaintext file was kept.")
    os.chmod(dump, 0o600)


def extract_latest_dump(repository: Path, password: str, dest: Path, snapshot_path: str, run=subprocess.run) -> str:
    """Return the newest snapshot's database text. The temp file is removed."""
    import shutil

    restic = shutil.which("restic")
    if not restic:
        raise RuntimeError("restic is not installed, so the restore test cannot run.")
    if not password:
        raise RuntimeError("RESTIC_PASSWORD is missing.")
    env = os.environ.copy()
    env["RESTIC_REPOSITORY"] = str(repository)
    env["RESTIC_PASSWORD"] = password
    dest.parent.mkdir(parents=True, exist_ok=True)
    completed = run(
        [restic, "dump", "latest", snapshot_path],
        cwd=str(repository),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    text = getattr(completed, "stdout", "") or ""
    if getattr(completed, "returncode", 1) != 0:
        err = (getattr(completed, "stderr", "") or "restic dump failed").strip()
        raise RuntimeError(err.splitlines()[-1][:200])
    try:
        dest.write_text(text)
    finally:
        dest.unlink(missing_ok=True)
    return text
