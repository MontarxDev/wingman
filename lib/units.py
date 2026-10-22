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


# host_setup.sh copies these into /etc/systemd/system. The package does not own
# them, so dpkg leaves them behind. localdesk-job@.service is the 0.2.x template.
PURGE_UNIT_FILES = (
    "wingman-security.service",
    "wingman-security.timer",
    "wingman-egress.service",
    "wingman-egress.timer",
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


def preserve_volume_env(root: str | Path = "/") -> bool:
    """Keep the env file when volumes are kept. A later install reuses its passwords."""
    base = Path(root)
    source = base / "etc" / "wingman" / "env"
    if not source.is_file():
        return False
    dest = base / "var" / "lib" / "wingman" / "recovery" / "env"
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(dest.parent, 0o700)
    dest.write_bytes(source.read_bytes())
    os.chmod(dest, 0o600)
    return True


def remove_purge_files(root: str | Path = "/", run=None) -> list[str]:
    """Stop and disable every unit, then delete the files. Docker volumes are not touched."""
    runner = run if run is not None else subprocess.run
    base = Path(root)
    preserve_volume_env(base)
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
    return removed
