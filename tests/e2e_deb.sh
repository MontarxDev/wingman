#!/usr/bin/env bash
# Install the Wingman .deb on this Ubuntu machine and run the wizard end to end.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash tests/e2e_deb.sh" >&2
  exit 1
fi

if [[ "${1:-}" == "--reset" ]]; then
  if command -v wingman >/dev/null 2>&1 && [[ -f /etc/wingman/env ]]; then
    wingman uninstall --yes || true
  fi
  if command -v docker >/dev/null 2>&1; then
    docker compose -f /opt/wingman/compose/docker-compose.yml --env-file /etc/wingman/env down -v --remove-orphans || true
    docker volume ls -q | grep '^wingman' | xargs -r docker volume rm || true
  fi
  rm -rf /etc/wingman /srv/wingman/shared /srv/wingman/backups
  dpkg --purge wingman >/dev/null 2>&1 || true
fi

if [[ -f /etc/wingman/env ]]; then
  echo "Wingman is already configured. Re-run with --reset to start clean." >&2
  exit 1
fi

install -d -m 0750 /etc/wingman
cat > /etc/wingman/setup.env <<'EOF'
WINGMAN_E2E=1
WINGMAN_SKIP_FIREWALL=1
WINGMAN_SKIP_GPU=1
EOF
chmod 600 /etc/wingman/setup.env

bash "${ROOT}/packaging/build-deb.sh"
apt-get update
apt-get install -y python3-venv python3-pip "${ROOT}/dist/wingman_"*"_amd64.deb"

python3 -m venv /opt/wingman-e2e-venv
/opt/wingman-e2e-venv/bin/pip install --upgrade pip
/opt/wingman-e2e-venv/bin/pip install playwright
/opt/wingman-e2e-venv/bin/playwright install --with-deps chromium
dump_e2e_failure() {
  echo "diag dump: webui-guard ollama-proxy ollama open-webui"
  docker compose --env-file /etc/wingman/env -f /opt/wingman/compose/docker-compose.yml logs --tail 300 webui-guard ollama-proxy ollama open-webui || true
  echo "diag dump: wingman-setup"
  journalctl -u wingman-setup --no-pager || true
  timeout 120 python3 "${ROOT}/tests/e2e_diag.py" --dump || true
}
on_err() {
  status=$?
  dump_e2e_failure
  exit "${status}"
}
trap on_err ERR

/opt/wingman-e2e-venv/bin/python "${ROOT}/tests/e2e_wizard.py"
# Probes only. A timeout here is a diag line, not a failed install.
timeout 120 /opt/wingman-e2e-venv/bin/pip install py-spy || echo "diag: pyspy install failed"
python3 "${ROOT}/tests/e2e_diag.py" || true
/opt/wingman-e2e-venv/bin/python "${ROOT}/tests/permissions.py"

echo "End-to-end install passed."
