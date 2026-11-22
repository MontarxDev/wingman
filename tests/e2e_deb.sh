#!/usr/bin/env bash
# Install the Wingman .deb on this Ubuntu machine and run the wizard end to end.
#
# WINGMAN_E2E_HOLD_BEFORE_PURGE=1 waits after "End-to-end install passed."
# until /run/wingman-e2e-continue exists, or for WINGMAN_E2E_HOLD_SECONDS
# (default 600). CI does not set it. While it waits, run: sudo wingman status
# Then continue with: sudo touch /run/wingman-e2e-continue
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
WINGMAN_FORBID_WHEEL_FETCH=1
EOF
chmod 600 /etc/wingman/setup.env

bash "${ROOT}/scripts/preflight_compose_mounts.sh"
if ! bash "${ROOT}/scripts/preflight_skillspector_wheelhouse.sh"; then
  echo "Staging the locked SkillSpector wheelhouse before the package build."
  if ! python3 -m pip --version >/dev/null 2>&1; then
    apt-get update
    apt-get install -y python3-pip
  fi
  bash "${ROOT}/scripts/ci_populate_skillspector_wheels.sh"
fi
bash "${ROOT}/packaging/build-deb.sh"
apt-get update
apt-get install -y python3-venv python3-pip "${ROOT}/dist/wingman_"*"_amd64.deb"

python3 -m venv /opt/wingman-e2e-venv
cleanup_e2e_venv() {
  rm -rf /opt/wingman-e2e-venv
}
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
trap cleanup_e2e_venv EXIT
/opt/wingman-e2e-venv/bin/pip install --upgrade pip
/opt/wingman-e2e-venv/bin/pip install playwright
/opt/wingman-e2e-venv/bin/playwright install --with-deps chromium

/opt/wingman-e2e-venv/bin/python "${ROOT}/tests/e2e_wizard.py"
# Probes only. A timeout here is a diag line, not a failed install.
timeout 120 /opt/wingman-e2e-venv/bin/pip install py-spy || echo "diag: pyspy install failed"
python3 "${ROOT}/tests/e2e_diag.py" || true
/opt/wingman-e2e-venv/bin/python "${ROOT}/tests/permissions.py"

if ! grep -F "Using the bundled SkillSpector wheelhouse. Wheels were not downloaded." /etc/wingman/install.log; then
  echo "The wizard did not use the bundled SkillSpector wheelhouse." >&2
  exit 1
fi
echo "End-to-end install passed."

# Off unless the Tester sets it. CI leaves this unset and purges immediately.
if [[ "${WINGMAN_E2E_HOLD_BEFORE_PURGE:-}" == "1" ]]; then
  hold_seconds="${WINGMAN_E2E_HOLD_SECONDS:-600}"
  echo "Holding before purge for ${hold_seconds}s. Next command: sudo wingman status"
  echo "Continue the purge with: sudo touch /run/wingman-e2e-continue"
  waited=0
  while [[ ! -f /run/wingman-e2e-continue ]]; do
    if [[ "${waited}" -ge "${hold_seconds}" ]]; then
      echo "Hold timed out after ${hold_seconds}s. Continuing to purge." >&2
      break
    fi
    sleep 1
    waited=$((waited + 1))
  done
  rm -f /run/wingman-e2e-continue
fi

# uninstall --yes only stops services. --purge deletes Wingman files and units
# and keeps Docker volumes. apt purge removes the package itself.
# A standard install keeps localdesk_caddy-config, localdesk_caddy-data,
# localdesk_ollama, localdesk_pgdata, localdesk_skillspector, and localdesk_webui.
wingman uninstall --yes --purge
DEBIAN_FRONTEND=noninteractive apt-get purge -y wingman
left=0
for path in /opt/wingman /etc/wingman /usr/bin/wingman /srv/wingman; do
  if [[ -e "${path}" ]]; then
    echo "left behind: ${path}" >&2
    left=1
  fi
done
while IFS= read -r unit; do
  if [[ -n "${unit}" ]]; then
    echo "left behind: ${unit}" >&2
    left=1
  fi
done < <(find /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system -name 'wingman*' -print 2>/dev/null || true)
if [[ "${left}" -ne 0 ]]; then
  exit 1
fi
if command -v docker >/dev/null 2>&1; then
  volumes="$(docker volume ls -q | grep -E 'wingman|localdesk' || true)"
  if [[ -z "${volumes}" ]]; then
    echo "uninstall removed Docker volumes" >&2
    exit 1
  fi
  echo "Docker volumes kept:"
  printf '%s\n' "${volumes}"
fi
recovery=/var/lib/wingman-recovery/env
recovery_dir=/var/lib/wingman-recovery
if [[ ! -f "${recovery}" ]]; then
  echo "recovery env missing after purge" >&2
  exit 1
fi
recovery_mode="$(stat -c %a "${recovery}")"
recovery_owner="$(stat -c %u "${recovery}")"
recovery_group="$(stat -c %g "${recovery}")"
dir_mode="$(stat -c %a "${recovery_dir}")"
dir_owner="$(stat -c %u "${recovery_dir}")"
dir_group="$(stat -c %g "${recovery_dir}")"
if [[ "${recovery_mode}" != "600" || "${recovery_owner}" != "0" || "${recovery_group}" != "0" ]]; then
  echo "recovery env is mode ${recovery_mode} uid ${recovery_owner} gid ${recovery_group}, expected 600 root:root" >&2
  exit 1
fi
if [[ "${dir_mode}" != "700" || "${dir_owner}" != "0" || "${dir_group}" != "0" ]]; then
  echo "recovery dir is mode ${dir_mode} uid ${dir_owner} gid ${dir_group}, expected 700 root:root" >&2
  exit 1
fi

# Reinstall over the kept volumes. The recovery env supplies the old passwords.
# Do not pass --reset and do not delete the volumes.
install -d -m 0750 /etc/wingman
cat > /etc/wingman/setup.env <<'EOF'
WINGMAN_E2E=1
WINGMAN_SKIP_FIREWALL=1
WINGMAN_SKIP_GPU=1
WINGMAN_FORBID_WHEEL_FETCH=1
EOF
chmod 600 /etc/wingman/setup.env
apt-get install -y "${ROOT}/dist/wingman_"*"_amd64.deb"
/opt/wingman-e2e-venv/bin/python "${ROOT}/tests/e2e_wizard.py"
/opt/wingman-e2e-venv/bin/python "${ROOT}/tests/permissions.py"
echo "Reinstall over kept volumes passed."
cleanup_e2e_venv
