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


def apply_backup_restore(
    *,
    snapshot: str,
    repository: Path,
    password: str,
    staging: Path,
    stop_command: list[str],
    start_command: list[str],
    psql_command: list[str],
    verify_command: list[str],
    allowed_roots: list[Path] | None = None,
    run=subprocess.run,
) -> dict:
    """Stop services, load the database dump, copy files back, start, and verify.

    restic restore nests absolute paths under the target directory. postgres.sql
    is loaded with psql. Other files are copied back only under the allowed roots.
    """
    if not password:
        raise RuntimeError("The restore did not finish.")
    roots = [Path(item) for item in (allowed_roots or [Path("/srv/wingman"), Path("/etc/wingman")])]
    staging = Path(staging)
    if staging.exists():
        import shutil

        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)

    def invoke(argv: list[str], *, stdin: str | None = None, env: dict | None = None):
        kwargs = {"capture_output": True, "text": True, "check": False}
        if stdin is not None:
            kwargs["input"] = stdin
        if env is not None:
            kwargs["env"] = env
        completed = run(argv, **kwargs)
        if isinstance(completed, str):
            return subprocess.CompletedProcess(argv, 0, completed, "")
        return completed

    def failed(completed) -> None:
        if getattr(completed, "returncode", 1) == 0:
            return
        raise RuntimeError("The restore did not finish.")

    try:
        failed(invoke(stop_command))
        from lib.supply import restic_environment

        import shutil

        restic = shutil.which("restic") or "restic"
        failed(
            invoke(
                [restic, "restore", snapshot, "--target", str(staging)],
                env=restic_environment(Path(repository), password),
            )
        )
        dump = _find_dump(staging)
        failed(invoke(psql_command, stdin=dump.read_text(errors="replace")))
        copied = _copy_restored_files(staging, dump, roots)
        failed(invoke(start_command))
        failed(invoke(verify_command))
    except RuntimeError:
        raise
    except Exception:
        raise RuntimeError("The restore did not finish.") from None
    return {"ran": True, "snapshot": snapshot, "files": copied}


def _find_dump(staging: Path) -> Path:
    named = [path for path in staging.rglob("postgres.sql") if path.is_file() and not path.is_symlink()]
    if not named:
        named = [path for path in staging.rglob("*.sql") if path.is_file() and not path.is_symlink()]
    if not named:
        raise RuntimeError("The restore did not finish.")
    return sorted(named, key=lambda path: len(path.parts))[0]


def _copy_restored_files(staging: Path, dump: Path, roots: list[Path]) -> int:
    import shutil

    copied = 0
    for path in staging.rglob("*"):
        if not path.is_file() or path.is_symlink() or path.resolve() == dump.resolve():
            continue
        original = Path("/") / path.relative_to(staging)
        if not any(_within(original, root) for root in roots):
            continue
        if original.is_symlink():
            continue
        original.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, original)
        copied += 1
    return copied


def _within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return False
    return True


def extract_latest_dump(repository: Path, password: str, dest: Path, snapshot_path: str, run=subprocess.run) -> str:
    """Return the newest snapshot's database text. The temp file is removed."""
    import shutil

    restic = shutil.which("restic")
    if not restic:
        raise RuntimeError("restic is not installed, so the restore test cannot run.")
    if not password:
        raise RuntimeError("RESTIC_PASSWORD is missing.")
    from lib.supply import restic_environment

    env = restic_environment(repository, password)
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
