"""Host systemd units Wingman installs. Purge stops these after the package files are gone."""

from __future__ import annotations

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
