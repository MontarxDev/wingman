#!/usr/bin/env bash
# CIS Ubuntu 24.04 L1 subset, printed for evidence.
# This script does not change sshd. Apply the drop-in on the office server by hand.
set -euo pipefail

cat <<'EOF'
LocalDesk CIS-oriented checks (not applied by this run)
- PermitRootLogin no
- PasswordAuthentication no
- PubkeyAuthentication yes
- auditd rules installed from supply/host/audit/localdesk.rules
- unattended-upgrades security pocket only
- AppArmor stays enforcing
- unused filesystems are an accepted review item, not disabled here
- Docker bridge networking and the GPU driver are accepted deviations
OpenSCAP ssg-ubuntu2404 is not bundled. Run it on the office server and file the HTML report in the evidence pack.
EOF

if [[ "${LOCALDESK_APPLY_CIS:-}" == "1" ]]; then
  echo "Refusing to rewrite sshd from the installer. Copy supply/host/ssh/99-localdesk.conf yourself." >&2
  exit 1
fi
