#!/usr/bin/env bash
# Stop the 0.2.4 admin unit only when its file is actually installed.
# postinst has set -e. systemctl on a missing unit, without this guard,
# aborted upgrades from 1.0.0-rc6 and from LocalDesk 0.2.4.
stop_legacy_admin_unit() {
  local root="${1:-}"
  local unit
  if [[ -n "${root}" ]]; then
    unit="${root%/}/etc/systemd/system/localdesk-admin-agent.service"
  else
    unit="/etc/systemd/system/localdesk-admin-agent.service"
  fi
  if [[ ! -e "${unit}" && ! -L "${unit}" ]]; then
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop localdesk-admin-agent.service || true
    systemctl disable localdesk-admin-agent.service || true
  fi
  rm -f "${unit}" || true
  return 0
}
