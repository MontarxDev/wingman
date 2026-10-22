"""Docker volumes that survive purge. A new Postgres password must match them."""

from __future__ import annotations

import subprocess

VOLUME_PREFIXES = ("localdesk_", "wingman_")


class VolumeChoice(RuntimeError):
    """An existing database volume has no saved password, and reset was not chosen."""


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
        + "). The database volume keeps the previous Postgres password, so a new password "
        "would make chat sign-in fail. Restore that password into /etc/wingman/env, "
        "or choose reset to delete localdesk_* and wingman_* volumes and start empty. "
        "Wingman will not invent a password while the database volume exists."
    )


def _wants_reset(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def list_kept_volumes(run=None) -> list[str]:
    runner = run or subprocess.run
    completed = runner(
        ["docker", "volume", "ls", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    stdout = getattr(completed, "stdout", "") or ""
    if isinstance(stdout, bytes):
        stdout = stdout.decode()
    return matching_volumes(stdout.splitlines())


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


def reconcile_database(existing: dict | None, volumes, reset, remove=None) -> dict:
    """Reuse a saved Postgres password, or require an explicit volume reset.

    A fresh install with no database volume returns ``existing`` unchanged so a
    new password can be generated. Reset deletes every matching volume and
    drops the saved password so the new database is initialized empty.
    """
    kept = dict(existing or {})
    names = matching_volumes(volumes)
    databases = database_volumes(names)
    saved = kept.get("POSTGRES_PASSWORD", "").strip()
    if databases and not saved and not _wants_reset(reset):
        raise VolumeChoice(volume_reset_message(names))
    if names and _wants_reset(reset):
        (remove or _docker_volume_rm)(names)
        kept.pop("POSTGRES_PASSWORD", None)
    return kept
