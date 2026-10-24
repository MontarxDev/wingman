"""Encrypted backups. A plaintext database dump is only a temporary file."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

_DB_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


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
    """Stop services, replace the database, copy files back, start, and verify.

    A plain pg_dump has CREATE TABLE and no DROP. Loading it into the live
    database fails with "relation access_grant already exists" and used to
    leave Open WebUI and the gate stopped. This drops and recreates the
    database first. If that load fails, the previous database is put back
    and the services are started again.

    restic restore nests absolute paths under the target directory.
    """
    if not password:
        raise RuntimeError("The restore did not finish.")
    roots = [Path(item) for item in (allowed_roots or [Path("/srv/wingman"), Path("/etc/wingman")])]
    staging = Path(staging)
    if staging.exists():
        import shutil

        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)
    database = _database_name(psql_command)
    needs_start = False
    replaced = False
    safety = staging / "safety.sql"
    file_backup = staging / "file-backup"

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

    def restart() -> None:
        invoke(start_command)

    try:
        failed(invoke(stop_command))
        needs_start = True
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
        saved = invoke(_pg_dump_argv(psql_command))
        failed(saved)
        saved_text = getattr(saved, "stdout", "") or ""
        if "PostgreSQL database dump" not in saved_text:
            raise RuntimeError("The restore did not finish.")
        safety.write_text(saved_text)
        os.chmod(safety, 0o600)
        failed(invoke(_maintenance_argv(psql_command), stdin=_reset_sql(database)))
        replaced = True
        failed(invoke(psql_command, stdin=dump.read_text(errors="replace")))
        copied = _copy_restored_files(staging, dump, roots, backup=file_backup)
        failed(invoke(start_command))
        failed(invoke(verify_command))
        needs_start = False
    except RuntimeError:
        _roll_back(invoke, psql_command, database, safety if replaced else None, file_backup, roots)
        if needs_start:
            restart()
        raise
    except Exception:
        _roll_back(invoke, psql_command, database, safety if replaced else None, file_backup, roots)
        if needs_start:
            restart()
        raise RuntimeError("The restore did not finish.") from None
    return {"ran": True, "snapshot": snapshot, "files": copied}


def _find_dump(staging: Path) -> Path:
    named = [path for path in staging.rglob("postgres.sql") if path.is_file() and not path.is_symlink()]
    if not named:
        named = [path for path in staging.rglob("*.sql") if path.is_file() and not path.is_symlink()]
    if not named:
        raise RuntimeError("The restore did not finish.")
    return sorted(named, key=lambda path: len(path.parts))[0]


def _database_name(psql_command: list[str]) -> str:
    if "-d" in psql_command:
        name = psql_command[psql_command.index("-d") + 1]
    else:
        name = os.environ.get("PGDATABASE") or "localdesk"
    if not _DB_NAME.fullmatch(name):
        raise RuntimeError("The restore did not finish.")
    return name


def _maintenance_argv(psql_command: list[str]) -> list[str]:
    """Same psql invocation, connected to the maintenance database so DROP DATABASE can run."""
    argv = list(psql_command)
    if "-d" in argv:
        argv[argv.index("-d") + 1] = "postgres"
    else:
        argv.extend(["-d", "postgres"])
    return argv


def _pg_dump_argv(psql_command: list[str]) -> list[str]:
    argv: list[str] = []
    skip = False
    replaced = False
    for arg in psql_command:
        if skip:
            skip = False
            continue
        if arg in {"-v", "-f", "-c"}:
            skip = True
            continue
        if Path(arg).name == "psql" and not replaced:
            argv.append(str(Path(arg).with_name("pg_dump")) if arg != "psql" else "pg_dump")
            replaced = True
            continue
        argv.append(arg)
    return argv


def _reset_sql(name: str) -> str:
    return (
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        f"WHERE datname = '{name}' AND pid <> pg_backend_pid();\n"
        f"DROP DATABASE IF EXISTS {name};\n"
        f"CREATE DATABASE {name};\n"
    )


def _roll_back(invoke, psql_command: list[str], database: str, safety: Path | None, file_backup: Path, roots: list[Path]) -> None:
    if safety is not None and safety.is_file() and safety.stat().st_size:
        invoke(_maintenance_argv(psql_command), stdin=_reset_sql(database))
        invoke(psql_command, stdin=safety.read_text(errors="replace"))
    if file_backup.is_dir():
        _copy_restored_files(file_backup, file_backup / "postgres.sql", roots, backup=None)


def _copy_restored_files(staging: Path, dump: Path, roots: list[Path], backup: Path | None = None) -> int:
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
        if backup is not None and original.is_file():
            saved = backup / path.relative_to(staging)
            saved.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(original, saved)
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
