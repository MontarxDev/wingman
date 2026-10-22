#!/usr/bin/env bash
# Host packages for LocalDesk. Idempotent. Called only from lib/setup.py.
# The helpers above the main guard can be sourced by tests.
set -euo pipefail

# Ubuntu 24.04, or a derivative whose os-release says it is Ubuntu noble.
localdesk_os_supported() {
  if [[ "${LOCALDESK_ALLOW_OTHER_OS:-}" == "1" ]]; then
    return 0
  fi
  if [[ "${VERSION_ID:-}" == "24.04" ]]; then
    return 0
  fi
  local word
  for word in ${ID_LIKE:-}; do
    if [[ "${word}" == "ubuntu" && "${UBUNTU_CODENAME:-}" == "noble" ]]; then
      return 0
    fi
  done
  return 1
}

# Docker and NVIDIA apt lines follow the Ubuntu codename, not a derivative's own.
localdesk_repo_codename() {
  printf '%s\n' "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
}

localdesk_docker_repo_line() {
  local arch="${1:-amd64}"
  local repo_codename
  repo_codename="$(localdesk_repo_codename)"
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu %s stable\n' \
    "${arch}" "${repo_codename}"
}

# The published NVIDIA list uses $(ARCH). A list that still names VERSION_CODENAME,
# or the derivative codename, is rewritten to the Ubuntu codename.
localdesk_nvidia_list() {
  local repo_codename expression
  repo_codename="$(localdesk_repo_codename)"
  expression='s#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g'
  expression+="; s|\\\$VERSION_CODENAME|${repo_codename}|g"
  expression+="; s|\\\${VERSION_CODENAME}|${repo_codename}|g"
  if [[ -n "${VERSION_CODENAME:-}" && "${VERSION_CODENAME}" != "${repo_codename}" ]]; then
    expression+="; s|${VERSION_CODENAME}|${repo_codename}|g"
  fi
  sed -e "${expression}"
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "LocalDesk setup must run as root." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  if ! localdesk_os_supported; then
    echo "LocalDesk supports Ubuntu 24.04 and Ubuntu noble derivatives. This system is ${PRETTY_NAME:-unknown}." >&2
    echo "Set LOCALDESK_ALLOW_OTHER_OS=1 to continue anyway." >&2
    exit 1
  fi
fi

apt-get update
apt-get install -y ca-certificates curl gnupg ldap-utils

# Published signing keys. A download that does not match is deleted.
DOCKER_KEY_FINGERPRINT="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
NVIDIA_KEY_FINGERPRINT="C95B321B61E88C1809C4F759DDCAE044F796ECB0"

key_fingerprint() {
  gpg --show-keys --with-colons "$1" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}'
}

require_fingerprint() {
  local file="$1"
  local expected="$2"
  local actual
  actual="$(key_fingerprint "${file}")"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "Signing key ${file} fingerprint ${actual:-missing} did not match ${expected}." >&2
    rm -f "${file}"
    exit 1
  fi
}

install_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
      echo "Docker is already installed."
      return
    fi
  fi
  install -m 0755 -d /etc/apt/keyrings
  if [[ -f /etc/apt/keyrings/docker.asc ]] && [[ "$(key_fingerprint /etc/apt/keyrings/docker.asc)" != "${DOCKER_KEY_FINGERPRINT}" ]]; then
    rm -f /etc/apt/keyrings/docker.asc
  fi
  if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc.part
    chmod a+r /etc/apt/keyrings/docker.asc.part
    require_fingerprint /etc/apt/keyrings/docker.asc.part "${DOCKER_KEY_FINGERPRINT}"
    mv /etc/apt/keyrings/docker.asc.part /etc/apt/keyrings/docker.asc
  fi
  require_fingerprint /etc/apt/keyrings/docker.asc "${DOCKER_KEY_FINGERPRINT}"
  # shellcheck disable=SC1091
  . /etc/os-release
  arch="$(dpkg --print-architecture)"
  localdesk_docker_repo_line "${arch}" > /etc/apt/sources.list.d/docker.list
  apt-get update
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl enable --now docker || true
  fi
  if ! docker info >/dev/null 2>&1 && command -v service >/dev/null 2>&1; then
    service docker start || true
  fi
  if ! docker info >/dev/null 2>&1; then
    mkdir -p /var/log
    nohup dockerd >/var/log/dockerd.log 2>&1 &
    for _ in $(seq 1 60); do
      if docker info >/dev/null 2>&1; then
        break
      fi
      sleep 1
    done
  fi
  docker info >/dev/null
  # Docker programs nftables. A previous daemon can leave iptables-legacy
  # FORWARD policy DROP, which silently blocks Compose networks.
  if [[ -x /usr/sbin/iptables-legacy ]] && iptables-legacy -S FORWARD 2>/dev/null | grep -q '^-P FORWARD DROP'; then
    if iptables -S FORWARD 2>/dev/null | grep -q DOCKER-FORWARD; then
      iptables-legacy -F FORWARD || true
      iptables-legacy -P FORWARD ACCEPT || true
      echo "Cleared stale iptables-legacy rules so containers can reach each other."
    fi
  fi
  echo "Docker is ready."
}

install_docker

if [[ "${LOCALDESK_SKIP_GPU:-}" != "1" ]] && command -v nvidia-smi >/dev/null 2>&1; then
  if ! dpkg -s nvidia-container-toolkit >/dev/null 2>&1; then
    curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey -o /tmp/nvidia-container-toolkit.asc
    require_fingerprint /tmp/nvidia-container-toolkit.asc "${NVIDIA_KEY_FINGERPRINT}"
    rm -f /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
    gpg --batch --yes --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg /tmp/nvidia-container-toolkit.asc
    rm -f /tmp/nvidia-container-toolkit.asc
    chmod a+r /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
    require_fingerprint /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg "${NVIDIA_KEY_FINGERPRINT}"
    # shellcheck disable=SC1091
    . /etc/os-release
    curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
      | localdesk_nvidia_list \
      > /etc/apt/sources.list.d/nvidia-container-toolkit.list
    apt-get update
    apt-get install -y nvidia-container-toolkit
    nvidia-ctk runtime configure --runtime=docker
    if command -v systemctl >/dev/null 2>&1; then
      systemctl restart docker || service docker restart || true
    fi
  fi
elif [[ "${LOCALDESK_SKIP_GPU:-}" != "1" ]] && lspci 2>/dev/null | grep -qi nvidia; then
  echo "An NVIDIA GPU is present but nvidia-smi does not work yet."
  apt-get install -y ubuntu-drivers-common || true
  ubuntu-drivers install || true
  echo "If a driver was just installed, reboot and run LocalDesk setup again. Continuing on CPU for now."
fi

if [[ "${LOCALDESK_SKIP_FIREWALL:-}" == "1" || -f /.dockerenv ]]; then
  echo "Skipping the firewall."
else
  apt-get install -y ufw
  setup_port="${LOCALDESK_SETUP_PORT:-8790}"
  if [[ ! "${setup_port}" =~ ^[0-9]+$ ]] || (( 10#${setup_port} < 1 || 10#${setup_port} > 65535 )); then
    echo "LOCALDESK_SETUP_PORT must be a TCP port from 1 to 65535, not '${setup_port}'." >&2
    exit 1
  fi
  ufw default deny incoming
  ufw default allow outgoing
  # SSH only from private networks. Port 80 stays open so Caddy can finish certificates.
  ufw allow from 10.0.0.0/8 to any port 22 proto tcp
  ufw allow from 172.16.0.0/12 to any port 22 proto tcp
  ufw allow from 192.168.0.0/16 to any port 22 proto tcp
  ufw deny 3310/tcp comment "clamd-local-only" || true
  tls_source="${LOCALDESK_TLS_SOURCE:-acme}"
  if [[ "${tls_source}" == "acme" ]]; then
    ufw allow 80/tcp
    ufw allow 443/tcp
  else
    ufw allow from 10.0.0.0/8 to any port 80 proto tcp
    ufw allow from 172.16.0.0/12 to any port 80 proto tcp
    ufw allow from 192.168.0.0/16 to any port 80 proto tcp
    ufw allow from 10.0.0.0/8 to any port 443 proto tcp
    ufw allow from 172.16.0.0/12 to any port 443 proto tcp
    ufw allow from 192.168.0.0/16 to any port 443 proto tcp
  fi
  ufw --force enable
  echo "Firewall allows SSH, HTTP, and HTTPS. Wizard port ${setup_port} stays on localhost."
fi

if ! getent group localdesk >/dev/null; then
  groupadd --system localdesk
fi
install -d -m 2770 -o root -g localdesk /srv/localdesk/shared /srv/localdesk/backups /etc/localdesk /etc/localdesk/ingest
chmod 750 /etc/localdesk
install -d -m 0700 /srv/localdesk/quarantine /srv/localdesk/audit /srv/localdesk/evidence /etc/localdesk/secrets /etc/localdesk/runtime
chmod 0700 /srv/localdesk/quarantine /srv/localdesk/audit /srv/localdesk/evidence /etc/localdesk/secrets /etc/localdesk/runtime
if [[ ! -s /etc/localdesk/secrets/admin-agent.token ]]; then
  ( umask 077; openssl rand -hex 32 > /etc/localdesk/secrets/admin-agent.token )
fi
if [[ "${LOCALDESK_SKIP_SUPPLY:-}" != "1" ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y unattended-upgrades auditd fail2ban bzip2 clamav-daemon clamav-freshclam
  install -D -m 0644 "$(dirname "$0")/../supply/host/clamav/freshclam.conf" /etc/clamav/freshclam.conf
  if [[ -f /etc/clamav/clamd.conf ]] && ! grep -q '^TCPSocket ' /etc/clamav/clamd.conf; then
    printf '\nTCPSocket 3310\nTCPAddr 127.0.0.1\n' >> /etc/clamav/clamd.conf
  fi
  systemctl enable --now clamav-freshclam || true
  systemctl enable --now clamav-daemon || true
  install -D -m 0644 "$(dirname "$0")/../supply/host/apt/52localdesk-unattended" /etc/apt/apt.conf.d/52localdesk-unattended
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
  install -D -m 0644 "$(dirname "$0")/../supply/host/audit/localdesk.rules" /etc/audit/rules.d/localdesk.rules
  augenrules --load || true
  install -D -m 0644 "$(dirname "$0")/../supply/host/fail2ban/localdesk-caddy.conf" /etc/fail2ban/filter.d/localdesk-caddy.conf
  install -D -m 0644 "$(dirname "$0")/../supply/host/fail2ban/jail.local" /etc/fail2ban/jail.d/localdesk.local
  systemctl enable --now fail2ban || true
  systemctl enable --now auditd || true
  python3 "$(dirname "$0")/install_supply.py"
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    install -m 0644 "$(dirname "$0")/../supply/host/localdesk-security.service" /etc/systemd/system/localdesk-security.service
    install -m 0644 "$(dirname "$0")/../supply/host/localdesk-security.timer" /etc/systemd/system/localdesk-security.timer
    install -m 0644 "$(dirname "$0")/../supply/host/localdesk-egress.service" /etc/systemd/system/localdesk-egress.service
    install -m 0644 "$(dirname "$0")/../supply/host/localdesk-egress.timer" /etc/systemd/system/localdesk-egress.timer
    install -m 0644 "$(dirname "$0")/../supply/host/localdesk-job@.service" /etc/systemd/system/localdesk-job@.service
    install -m 0644 "$(dirname "$0")/../supply/host/localdesk-admin-agent.service" /etc/systemd/system/localdesk-admin-agent.service
    install -m 0644 "$(dirname "$0")/../supply/host/localdesk-sources.service" /etc/systemd/system/localdesk-sources.service
    install -m 0644 "$(dirname "$0")/../supply/host/localdesk-sources.timer" /etc/systemd/system/localdesk-sources.timer
    for timer in freshness identity retention restore advisory backup reboot; do
      install -m 0644 "$(dirname "$0")/../supply/host/localdesk-${timer}.timer" "/etc/systemd/system/localdesk-${timer}.timer"
    done
    systemctl daemon-reload
    systemctl enable --now localdesk-security.timer localdesk-egress.timer || true
    systemctl enable --now localdesk-admin-agent.service || true
    systemctl enable --now localdesk-sources.timer || true
    systemctl enable --now localdesk-freshness.timer localdesk-identity.timer localdesk-retention.timer localdesk-restore.timer localdesk-advisory.timer localdesk-backup.timer localdesk-reboot.timer || true
  fi
fi

echo "Host preparation finished."
