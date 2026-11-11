"""Docker volumes that survive purge. A new Postgres password must match them."""

from __future__ import annotations

import subprocess
from pathlib import Path

VOLUME_PREFIXES = ("localdesk_", "wingman_")


class VolumeChoice(RuntimeError):
    """An existing database volume has no saved password, and reset was not chosen."""

    choice = "volumes"


def matching_volumes(names) -> list[str]:
    found = []
    for name in names or []:
        text = str(name).strip()
        if text.startswith(VOLUME_PREFIXES):
            found.append(text)
    return sorted(set(found))


def database_volumes(names) -> list[str]:
    return [name for name in matching_volumes(names) if name.endswith("_pgdata")]


def kept_volume_message(names) -> str:
    listed = matching_volumes(names)
    if listed:
        present = ", ".join(listed)
        return (
            "Volumes were not deleted automatically. "
            f"Still present: {present}. "
            "Remove localdesk_* and wingman_* volumes with docker volume rm if you are sure."
        )
    return (
        "Volumes were not deleted automatically. "
        "Remove localdesk_* and wingman_* volumes with docker volume rm if you are sure."
    )


def volume_reset_message(names) -> str:
    listed = ", ".join(matching_volumes(names))
    return (
        "Docker volumes from an earlier install are still here ("
        + listed
        + "). They keep the previous database password and the previous admin password. "
        "No saved copy of /etc/wingman/env was found at /var/lib/wingman/recovery/env, "
        "so a new password would not match those volumes and chat sign-in would fail. "
        "Restore that file from backup into /etc/wingman/env or /var/lib/wingman/recovery/env and run the install again, "
        "or start empty by running docker volume rm on "
        + listed
        + " (or choose reset). "
        "Wingman will not delete those volumes and will not invent a password while they exist."
    )


def docker_volumes_unreadable_message() -> str:
    return (
        "Docker is installed, but its volume list could not be read. "
        "Wingman will not guess that no volumes are left, because a new password would not match a kept database. "
        "Start Docker and run the install again. "
        "If localdesk_* or wingman_* volumes are still present and /var/lib/wingman/recovery/env is missing, "
        "restore /etc/wingman/env from backup or run docker volume rm on those volumes to start empty. "
        "Wingman will not delete volumes automatically."
    )


def _wants_reset(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def list_kept_volumes(run=None, *, strict: bool = False) -> list[str]:
    runner = run or subprocess.run
    try:
        completed = runner(
            ["docker", "volume", "ls", "-q"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        if strict:
            raise VolumeChoice(docker_volumes_unreadable_message()) from None
        return []
    code = getattr(completed, "returncode", 0)
    stdout = getattr(completed, "stdout", "") or ""
    if isinstance(stdout, bytes):
        stdout = stdout.decode()
    if strict and code not in (0, None):
        raise VolumeChoice(docker_volumes_unreadable_message())
    return matching_volumes(stdout.splitlines())


def recheck_kept_volumes(
    existing,
    reset,
    restore_password: str = "",
    restore_admin: str = "",
    remove=None,
    run=None,
) -> tuple[dict, list[str]]:
    """List volumes again after Docker is up, before a new password is written."""
    names = list_kept_volumes(run, strict=True)
    kept = reconcile_database(
        existing,
        names,
        reset,
        remove=remove,
        restore_password=restore_password,
        restore_admin=restore_admin,
    )
    return kept, names


def _docker_volume_rm(names: list[str]) -> None:
    for name in names:
        completed = subprocess.run(
            ["docker", "volume", "rm", name],
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            raise VolumeChoice(
                f"Could not remove Docker volume {name}. Stop the containers that use it, then choose reset again. "
                "A new database password was not written."
            )


def load_kept_env(state, recovery=None) -> dict:
    """Read the live env, or the copy purge saved because the volumes were kept."""
    from lib.render_env import parse_env

    paths = [Path(state) / "env", Path(recovery) if recovery else Path("/var/lib/wingman/recovery/env")]
    for path in paths:
        if path.is_file():
            return parse_env(path.read_text())
    return {}


def reconcile_database(
    existing: dict | None,
    volumes,
    reset,
    remove=None,
    restore_password: str = "",
    restore_admin: str = "",
) -> dict:
    """Reuse a saved Postgres password, or require an explicit volume reset.

    A fresh install with no database volume returns ``existing`` unchanged so a
    new password can be generated. Reset deletes every matching volume and
    drops the saved password so the new database is initialized empty.
    A restore password is the previous database password typed by the operator.
    """
    kept = dict(existing or {})
    names = matching_volumes(volumes)
    databases = database_volumes(names)
    typed = str(restore_password or "").strip()
    if typed and not kept.get("POSTGRES_PASSWORD", "").strip():
        kept["POSTGRES_PASSWORD"] = typed
    admin = str(restore_admin or "").strip()
    if admin:
        kept["WEBUI_ADMIN_PASSWORD"] = admin
    saved = kept.get("POSTGRES_PASSWORD", "").strip()
    if databases and not saved and not _wants_reset(reset):
        raise VolumeChoice(volume_reset_message(names))
    if names and _wants_reset(reset):
        (remove or _docker_volume_rm)(names)
        kept.pop("POSTGRES_PASSWORD", None)
    return kept
