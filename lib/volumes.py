"""Docker volumes that survive purge. A new Postgres password must match them."""

from __future__ import annotations

import subprocess
from pathlib import Path

VOLUME_PREFIXES = ("localdesk_", "wingman_")


class VolumeChoice(RuntimeError):
    """An existing database volume has no saved password, and reset was not chosen."""

    choice = "volumes"

    def __init__(self, message: str = "", volumes=None):
        super().__init__(message)
        self.volumes = list(volumes or [])


class DockerUnreadable(VolumeChoice):
    """The volume list could not be read. This is not the missing-env choice."""

    choice = "docker"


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
        "No saved copy of /etc/wingman/env was found at /var/lib/wingman-recovery/env or at the older path /var/lib/wingman/recovery/env. "
        "Choose one of three ways to continue. "
        "Restore the env file from backup into /etc/wingman/env or /var/lib/wingman-recovery/env and run the install again. "
        "Or type the old passwords: the previous database password and the previous admin password. "
        "Or delete these volumes and start empty by running docker volume rm on "
        + listed
        + ". On the command line, pass --reset-volumes and type delete when asked. "
        "Deleting them removes the previous database and chats."
    )


def saved_settings_message(names) -> str:
    listed = ", ".join(matching_volumes(names))
    return f"Saved settings were found. The data in these volumes is kept: {listed}."


def volume_status_message(names, existing) -> str:
    """Warn about a missing env only when the kept env has no database password."""
    listed = matching_volumes(names)
    if not listed:
        return ""
    saved = str((existing or {}).get("POSTGRES_PASSWORD") or "").strip()
    if saved:
        return saved_settings_message(listed)
    return volume_reset_message(listed)


def describe_kept_volumes(state, names) -> dict:
    return {
        "volumes": matching_volumes(names),
        "message": volume_status_message(names, load_kept_env(state)),
    }


def docker_missing_message() -> str:
    return (
        "Docker isn't installed or is not on PATH. "
        "Wingman will not guess that no volumes are left, because a new password would not match a kept database. "
        "Install Docker and use Retry. No volumes were changed."
    )


def docker_volumes_unreadable_message() -> str:
    return (
        "Couldn't read Docker. "
        "Wingman will not guess that no volumes are left, because a new password would not match a kept database. "
        "Start Docker and use Retry. No volumes were changed."
    )


def confirmed_volume_names(value) -> list[str]:
    """The exact volume names the operator was shown, in order, without blanks."""
    if isinstance(value, str):
        value = value.split(",")
    names = []
    for item in value or []:
        text = str(item).strip()
        if text and text not in names:
            names.append(text)
    return names


def changed_volume_message(names) -> str:
    listed = ", ".join(names) if names else "None found"
    return (
        "The volume list changed before anything was deleted. "
        "Nothing was deleted. "
        "The volumes here now: "
        + listed
        + ". Type delete to confirm this list. "
        "On the command line, pass --reset-volumes and type delete when asked."
    )


def require_typed_delete(reset, confirm, volumes) -> None:
    """Refuse to delete volumes until the operator types delete."""
    if not _wants_reset(reset):
        return
    if str(confirm or "").strip() == "delete":
        return
    names = matching_volumes(volumes)
    listed = ", ".join(names) if names else "None found"
    raise VolumeChoice(
        "These volumes will be removed: "
        + listed
        + ". Type delete to confirm. On the command line, pass --reset-volumes and type delete when asked.",
        names,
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
    except FileNotFoundError:
        if strict:
            raise DockerUnreadable(docker_missing_message()) from None
        return []
    except OSError:
        if strict:
            raise DockerUnreadable(docker_volumes_unreadable_message()) from None
        return []
    code = getattr(completed, "returncode", 0)
    stdout = getattr(completed, "stdout", "") or ""
    if isinstance(stdout, bytes):
        stdout = stdout.decode()
    if strict and code not in (0, None):
        raise DockerUnreadable(docker_volumes_unreadable_message())
    return matching_volumes(stdout.splitlines())


def recheck_kept_volumes(
    existing,
    reset,
    restore_password: str = "",
    restore_admin: str = "",
    remove=None,
    run=None,
    confirm_volumes=None,
) -> tuple[dict, list[str]]:
    """List volumes again after Docker is up, before a new password is written.

    This is the pre-delete check. A volume that was not on the list shown to
    the operator stops the install, and nothing is deleted.
    """
    names = list_kept_volumes(run, strict=True)
    kept = reconcile_database(
        existing,
        names,
        reset,
        remove=remove,
        restore_password=restore_password,
        restore_admin=restore_admin,
        confirm_volumes=confirm_volumes,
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
    """Read the live env, or the copy purge saved because the volumes were kept.

    The old path under the wingman home is used only if the new recovery
    file is missing. After a successful write to the new path, that leftover
    copy is removed. A symlink or a file not owned by root is not used.
    """
    from lib.render_env import parse_env
    from lib.units import RecoveryRefused, legacy_recovery_bytes, new_recovery_bytes, read_checked_path, read_env_bytes

    def parsed(blob: bytes | None) -> dict | None:
        if not blob:
            return None
        return parse_env(blob.decode())

    live = parsed(read_env_bytes(Path(state) / "env"))
    if live:
        return live
    if recovery is not None:
        return parsed(read_checked_path(Path(recovery))) or {}
    current = parsed(new_recovery_bytes("/"))
    if current:
        return current
    try:
        old = parsed(legacy_recovery_bytes("/"))
    except RecoveryRefused:
        raise VolumeChoice(
            "The older saved env file could not be used. "
            "Restore a copy of /etc/wingman/env into /var/lib/wingman-recovery/env, "
            "type the previous passwords, or delete the volumes and start empty."
        ) from None
    return old or {}


def reconcile_database(
    existing: dict | None,
    volumes,
    reset,
    remove=None,
    restore_password: str = "",
    restore_admin: str = "",
    confirm_volumes=None,
    apply_delete: bool = True,
) -> dict:
    """Reuse a saved Postgres password, or require an explicit volume reset.

    A fresh install with no database volume returns ``existing`` unchanged so a
    new password can be generated. Reset deletes only the volumes named in
    ``confirm_volumes``. If the live list is not that exact set, nothing is
    deleted. ``apply_delete`` is false for the early check, before Docker is up.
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
        raise VolumeChoice(volume_reset_message(names), names)
    if names and _wants_reset(reset):
        allowed = confirmed_volume_names(confirm_volumes)
        if set(names) != set(allowed):
            raise VolumeChoice(changed_volume_message(names), names)
        if apply_delete:
            (remove or _docker_volume_rm)(list(names))
            kept.pop("POSTGRES_PASSWORD", None)
    return kept
