#!/usr/bin/env bash
# Install the LocalDesk .deb on this Ubuntu machine and run the wizard end to end.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash tests/e2e_deb.sh" >&2
  exit 1
fi

if [[ "${1:-}" == "--reset" ]]; then
  if command -v localdesk >/dev/null 2>&1 && [[ -f /etc/localdesk/env ]]; then
    localdesk uninstall --yes || true
  fi
  if command -v docker >/dev/null 2>&1; then
    docker compose -f /opt/localdesk/compose/docker-compose.yml --env-file /etc/localdesk/env down -v --remove-orphans || true
    docker volume ls -q | grep '^localdesk' | xargs -r docker volume rm || true
  fi
  rm -rf /etc/localdesk /srv/localdesk/shared /srv/localdesk/backups
  dpkg --purge localdesk >/dev/null 2>&1 || true
fi

if [[ -f /etc/localdesk/env ]]; then
  echo "LocalDesk is already configured. Re-run with --reset to start clean." >&2
  exit 1
fi

install -d -m 0750 /etc/localdesk
cat > /etc/localdesk/setup.env <<'EOF'
LOCALDESK_E2E=1
LOCALDESK_SKIP_FIREWALL=1
LOCALDESK_SKIP_GPU=1
EOF
chmod 600 /etc/localdesk/setup.env

bash "${ROOT}/packaging/build-deb.sh"
apt-get update
apt-get install -y python3-venv python3-pip "${ROOT}/dist/localdesk_"*"_amd64.deb"

python3 -m venv /opt/localdesk-e2e-venv
/opt/localdesk-e2e-venv/bin/pip install --upgrade pip
/opt/localdesk-e2e-venv/bin/pip install playwright
/opt/localdesk-e2e-venv/bin/playwright install --with-deps chromium
/opt/localdesk-e2e-venv/bin/python "${ROOT}/tests/e2e_wizard.py"
/opt/localdesk-e2e-venv/bin/python "${ROOT}/tests/permissions.py"

echo "End-to-end install passed."
