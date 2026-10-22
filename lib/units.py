"""Host systemd units Wingman installs. Purge stops these after the package files are gone."""

from __future__ import annotations

import shutil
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


def remove_purge_files(root: str | Path = "/") -> list[str]:
    """Delete leftover units and trees. Docker volumes are not touched."""
    base = Path(root)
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
