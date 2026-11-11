"""Host systemd units Wingman installs. Purge stops these after the package files are gone."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

UNITS = (
    "wingman-setup.service",
    "wingman-admin-agent.service",
    "wingman-security.timer",
    "wingman-security.service",
    "wingman-egress.timer",
    "wingman-egress.service",
    "wingman-egress-proxy.service",
    "wingman-sources.timer",
    "wingman-sources.service",
    "wingman-freshness.timer",
    "wingman-identity.timer",
    "wingman-retention.timer",
    "wingman-restore.timer",
    "wingman-advisory.timer",
    "wingman-backup.timer",
    "wingman-reboot.timer",
    "localdesk-setup.service",
    "localdesk-admin-agent.service",
)


def stop_command() -> list[str]:
    return ["systemctl", "disable", "--now", *UNITS]


def stop_units(names: list[str] | None = None, run=None) -> None:
    """Stop and disable one unit at a time. A missing unit does not skip the rest."""
    invoke = run if run is not None else subprocess.run
    for name in names if names is not None else units_to_stop():
        for action in ("stop", "disable"):
            try:
                if run is None:
                    invoke(
                        ["systemctl", action, name],
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                else:
                    invoke(["systemctl", action, name], check=False)
            except OSError:
                continue


# host_setup.sh copies these into /etc/systemd/system. The package does not own
# them, so dpkg leaves them behind. localdesk-job@.service is the 0.2.x template.
PURGE_UNIT_FILES = (
    "wingman-security.service",
    "wingman-security.timer",
    "wingman-egress.service",
    "wingman-egress.timer",
    "wingman-egress-proxy.service",
    "wingman-job@.service",
    "wingman-admin-agent.service",
    "wingman-sources.service",
    "wingman-sources.timer",
    "wingman-freshness.timer",
    "wingman-identity.timer",
    "wingman-retention.timer",
    "wingman-restore.timer",
    "wingman-advisory.timer",
    "wingman-backup.timer",
    "wingman-reboot.timer",
    "localdesk-job@.service",
)

PURGE_DIRECTORIES = (
    "opt/localdesk",
    "opt/wingman",
    "srv/localdesk",
    "srv/wingman",
    "etc/localdesk",
    "etc/wingman",
)


def units_to_stop() -> list[str]:
    """Every unit purge removes. The admin agent is first so it is stopped before its file is deleted."""
    ordered = ["wingman-admin-agent.service", "localdesk-admin-agent.service"]
    for name in (*PURGE_UNIT_FILES, *UNITS):
        if name not in ordered:
            ordered.append(name)
    return ordered


def recovery_env_path(root: str | Path = "/") -> Path:
    return Path(root) / "var" / "lib" / "wingman" / "recovery" / "env"


def read_volume_env(root: str | Path = "/") -> bytes | None:
    """Bytes of the live env, or of a recovery copy already written."""
    base = Path(root)
    for path in (base / "etc" / "wingman" / "env", recovery_env_path(base)):
        if path.is_file():
            return path.read_bytes()
    return None


def write_volume_env(root: str | Path, payload: bytes) -> Path:
    """Write the recovery copy last. Purge deletes /etc/wingman after this is read."""
    dest = recovery_env_path(root)
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(dest.parent, 0o700)
    dest.write_bytes(payload)
    os.chmod(dest, 0o600)
    for path in (dest.parent, dest):
        try:
            os.chown(path, 0, 0)
        except OSError:
            pass
    return dest


def preserve_volume_env(root: str | Path = "/") -> bool:
    """Keep the env file when volumes are kept. A later install reuses its passwords."""
    payload = read_volume_env(root)
    if payload is None:
        return False
    write_volume_env(root, payload)
    return True


LEGACY_ADMIN_UNIT = "localdesk-admin-agent.service"


def _is_host_root(base: Path) -> bool:
    try:
        return base.resolve() == Path("/").resolve()
    except OSError:
        return False


def cleanup_legacy_install(root: str | Path = "/", run=None) -> list[str]:
    """Remove leftovers a 0.2.4 purge left behind.

    Called after migrate() has copied real directories onto the Wingman paths.
    A symlink is unlinked and not followed, so it cannot delete the Wingman tree.
    A dangling /run/localdesk symlink is removed. Docker volumes are not touched.
    systemctl runs only for the host root, or when the caller passes run.
    """
    base = Path(root)
    notes: list[str] = []
    invoke = run
    if invoke is None and _is_host_root(base):
        invoke = subprocess.run
    for relative, successor in (("opt/localdesk", "opt/wingman"), ("srv/localdesk", "srv/wingman")):
        note = _drop_legacy_tree(base / relative, base / successor)
        if note:
            notes.append(note)
    dangling = base / "run" / "localdesk"
    if dangling.is_symlink() and not dangling.exists():
        dangling.unlink()
        notes.append(f"removed dangling {dangling}")
    unit_dirs = [
        base / "etc/systemd/system",
        base / "lib/systemd/system",
        base / "usr/lib/systemd/system",
    ]
    for directory in unit_dirs:
        if not directory.is_dir():
            continue
        for path in list(directory.glob("localdesk-*")):
            if not path.is_file() and not path.is_symlink():
                continue
            alias = path.is_symlink() and "wingman" in os.readlink(path)
            drop = path.name == LEGACY_ADMIN_UNIT or not path.is_symlink()
            if invoke is not None and (path.name == LEGACY_ADMIN_UNIT or not alias):
                try:
                    invoke(["systemctl", "stop", path.name], check=False)
                    invoke(["systemctl", "disable", path.name], check=False)
                    notes.append(f"stopped {path.name}")
                except OSError:
                    notes.append(f"skipped {path.name}")
            if drop:
                path.unlink()
                notes.append(f"removed {path}")
    return notes


def _drop_legacy_tree(path: Path, successor: Path) -> str | None:
    if path.is_symlink():
        path.unlink()
        return f"unlinked {path}"
    if not path.exists():
        return None
    if successor.exists():
        try:
            if path.resolve() == successor.resolve():
                return None
        except OSError:
            return None
    if path.is_dir():
        shutil.rmtree(path)
        return f"removed {path}"
    path.unlink()
    return f"removed {path}"


def remove_purge_files(root: str | Path = "/", run=None) -> list[str]:
    """Stop and disable every unit, then delete the files. Docker volumes are not touched.

    The env bytes are read first and written again after the trees are removed, so
    the recovery copy survives whichever of uninstall or postrm deletes /etc/wingman.
    """
    runner = run if run is not None else subprocess.run
    base = Path(root)
    payload = read_volume_env(base)
    if payload is not None:
        write_volume_env(base, payload)
    for name in units_to_stop():
        runner(["systemctl", "stop", name], check=False)
        runner(["systemctl", "disable", name], check=False)
    removed: list[str] = []
    unit_dir = base / "etc" / "systemd" / "system"
    for name in PURGE_UNIT_FILES:
        path = unit_dir / name
        if path.is_symlink() or path.is_file():
            path.unlink()
            removed.append(str(path))
    dropin = unit_dir / "wingman-egress-proxy.service.d" / "path.conf"
    if dropin.is_symlink() or dropin.is_file():
        dropin.unlink()
        removed.append(str(dropin))
    dropin_dir = unit_dir / "wingman-egress-proxy.service.d"
    if dropin_dir.is_dir() and not dropin_dir.is_symlink():
        try:
            dropin_dir.rmdir()
        except OSError:
            pass
        else:
            removed.append(str(dropin_dir))
    for relative in PURGE_DIRECTORIES:
        path = base / relative
        if path.is_symlink():
            path.unlink()
            removed.append(str(path))
        elif path.is_dir():
            shutil.rmtree(path)
            removed.append(str(path))
        elif path.exists():
            path.unlink()
            removed.append(str(path))
    if payload is not None:
        write_volume_env(base, payload)
    return removed
