#!/usr/bin/env bash
# Host packages for Wingman. Idempotent. Called only from lib/setup.py.
# The helpers above the main guard can be sourced by tests.
set -euo pipefail

# shellcheck disable=SC1091
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/promote-env.sh"
promote_wingman_env

# Ubuntu 22.04/24.04, Debian 12/13, Ubuntu derivatives such as Linux Mint,
# and Arch derivatives: Arch, EndeavourOS, Manjaro, Omarchy.
wingman_os_family() {
  case "${ID:-}" in
    arch|endeavouros|manjaro|omarchy)
      printf 'arch\n'
      return
      ;;
  esac
  local word
  for word in ${ID_LIKE:-}; do
    if [[ "${word}" == "arch" ]]; then
      printf 'arch\n'
      return
    fi
  done
  if [[ "${ID:-}" == "debian" ]]; then
    printf 'debian\n'
    return
  fi
  if [[ -n "${UBUNTU_CODENAME:-}" || "${ID:-}" == "ubuntu" || "${ID:-}" == "linuxmint" || "${ID:-}" == "pop" || "${ID:-}" == "elementary" || "${ID:-}" == "zorin" ]]; then
    printf 'ubuntu\n'
    return
  fi
  if [[ "${VERSION_ID:-}" == "24.04" || "${VERSION_ID:-}" == "22.04" || "${VERSION_CODENAME:-}" == "noble" || "${VERSION_CODENAME:-}" == "jammy" ]]; then
    printf 'ubuntu\n'
    return
  fi
  for word in ${ID_LIKE:-}; do
    if [[ "${word}" == "ubuntu" ]]; then
      printf 'ubuntu\n'
      return
    fi
  done
  for word in ${ID_LIKE:-}; do
    if [[ "${word}" == "debian" ]]; then
      printf 'debian\n'
      return
    fi
  done
  printf 'other\n'
}

wingman_os_supported() {
  if [[ "${WINGMAN_ALLOW_OTHER_OS:-}" == "1" ]]; then
    return 0
  fi
  local family codename
  family="$(wingman_os_family)"
  codename="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
  if [[ "${family}" == "ubuntu" && ( "${codename}" == "noble" || "${codename}" == "jammy" || "${VERSION_ID:-}" == "24.04" || "${VERSION_ID:-}" == "22.04" ) ]]; then
    return 0
  fi
  if [[ "${family}" == "debian" && ( "${VERSION_CODENAME:-}" == "bookworm" || "${VERSION_CODENAME:-}" == "trixie" || "${VERSION_ID:-}" == "12" || "${VERSION_ID:-}" == "13" ) ]]; then
    return 0
  fi
  if [[ "${family}" == "arch" ]]; then
    return 0
  fi
  return 1
}

# One package per line: "role name". Roles are base, gpu, and supply.
# Arch names are official core/extra packages. Nothing here is an AUR helper.
wingman_package_plan() {
  local family
  family="$(wingman_os_family)"
  if [[ "${family}" == "arch" ]]; then
    printf '%s\n' \
      "base docker" \
      "base docker-compose" \
      "base docker-buildx" \
      "base python" \
      "base python-cryptography" \
      "base base-devel" \
      "base yara" \
      "base openldap" \
      "base curl" \
      "base ca-certificates" \
      "base gnupg" \
      "base bzip2" \
      "gpu nvidia-container-toolkit" \
      "supply clamav" \
      "supply ufw" \
      "supply fail2ban" \
      "supply audit" \
      "supply iptables" \
      "supply ipset"
    return
  fi
  printf '%s\n' \
    "base docker-ce" \
    "base docker-ce-cli" \
    "base containerd.io" \
    "base docker-buildx-plugin" \
    "base docker-compose-plugin" \
    "base ldap-utils" \
    "base curl" \
    "base ca-certificates" \
    "base gnupg" \
    "base bzip2" \
    "base build-essential" \
    "base python3-dev" \
    "base python3-cryptography" \
    "base libyara-dev" \
    "gpu nvidia-container-toolkit" \
    "supply clamav-daemon" \
    "supply clamav-freshclam" \
    "supply ufw" \
    "supply fail2ban" \
    "supply auditd" \
    "supply unattended-upgrades" \
    "supply iptables" \
    "supply ipset"
}

# systemd units enabled after the packages are present. The same names exist
# on Arch and on Debian. ClamAV's updater is freshclam; the daemon is separate.
wingman_service_plan() {
  printf '%s\n' \
    "docker.service" \
    "clamav-freshclam.service" \
    "clamav-daemon.service" \
    "fail2ban.service" \
    "auditd.service"
}

# What to do about a GPU. The third argument is 1 when nvidia-smi already works.
# Arch never names an AUR package. AMD stays on Ollama in both families.
wingman_gpu_plan() {
  local family devices have_smi
  family="${1:-$(wingman_os_family)}"
  devices="${2:-}"
  have_smi="${3:-0}"
  if [[ "${have_smi}" == "1" ]]; then
    printf '%s\n' "package nvidia-container-toolkit" "command nvidia-ctk runtime configure --runtime=docker"
    return
  fi
  if printf '%s\n' "${devices}" | grep -qi nvidia; then
    if [[ "${family}" == "arch" ]]; then
      printf '%s\n' \
        "package nvidia-open" \
        "note Install nvidia-open from the official extra repository, then reboot. The AUR is not used. vLLM waits until nvidia-smi works."
    else
      printf '%s\n' \
        "package ubuntu-drivers-common" \
        "command ubuntu-drivers install" \
        "note If a driver was just installed, reboot and run Wingman setup again. Continuing on CPU for now."
    fi
    return
  fi
  if printf '%s\n' "${devices}" | grep -Eqi 'radeon|amd/ati|advanced micro devices'; then
    printf '%s\n' "note An AMD graphics card is present. Chat stays on Ollama. vLLM in this package is the NVIDIA path."
    if [[ "${family}" == "arch" ]]; then
      printf '%s\n' "note The official linux-firmware package covers the display driver. ROCm is not installed."
    fi
  fi
}

# docker info text. "ready" when the NVIDIA container runtime is registered.
wingman_gpu_container_status() {
  local info="${1:-}"
  if printf '%s\n' "${info}" | grep -Eqi 'nvidia|libnvidia-container'; then
    printf 'ready\n'
    return 0
  fi
  printf 'missing\n'
  return 1
}

wingman_apply_firewall_rules() {
  setup_port="${WINGMAN_SETUP_PORT:-8790}"
  if [[ ! "${setup_port}" =~ ^[0-9]+$ ]] || (( 10#${setup_port} < 1 || 10#${setup_port} > 65535 )); then
    echo "WINGMAN_SETUP_PORT must be a TCP port from 1 to 65535, not '${setup_port}'." >&2
    return 1
  fi
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow from 10.0.0.0/8 to any port 22 proto tcp
  ufw allow from 172.16.0.0/12 to any port 22 proto tcp
  ufw allow from 192.168.0.0/16 to any port 22 proto tcp
  ufw deny 3310/tcp comment "clamd-local-only" || true
  tls_source="${WINGMAN_TLS_SOURCE:-acme}"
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
  wingman_publish_rules "${tls_source}"
  echo "Firewall allows SSH, HTTP, and HTTPS. Wizard port ${setup_port} stays on localhost."
}

# Docker publishes 80 and 443 on the host before ufw sees the packet.
# When the certificate is not a public ACME cert, drop those ports from
# anywhere except private networks. ACME stays reachable so issuance works.
wingman_publish_rules() {
  local tls_source="${1:-${WINGMAN_TLS_SOURCE:-acme}}"
  local ipt net
  for ipt in iptables ip6tables; do
    if ! command -v "${ipt}" >/dev/null 2>&1; then
      continue
    fi
    while "${ipt}" -D DOCKER-USER -j WINGMAN-PUBLISH 2>/dev/null; do
      :
    done
    "${ipt}" -F WINGMAN-PUBLISH 2>/dev/null || true
    "${ipt}" -X WINGMAN-PUBLISH 2>/dev/null || true
    if [[ "${tls_source}" == "acme" ]]; then
      continue
    fi
    "${ipt}" -N WINGMAN-PUBLISH
    "${ipt}" -A WINGMAN-PUBLISH -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    if [[ "${ipt}" == "iptables" ]]; then
      for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8; do
        "${ipt}" -A WINGMAN-PUBLISH -s "${net}" -p tcp -m multiport --dports 80,443 -j RETURN
      done
    else
      for net in fc00::/7 fe80::/10 ::1/128; do
        "${ipt}" -A WINGMAN-PUBLISH -s "${net}" -p tcp -m multiport --dports 80,443 -j RETURN || true
      done
    fi
    "${ipt}" -A WINGMAN-PUBLISH -p tcp -m multiport --dports 80,443 -j DROP
    "${ipt}" -A WINGMAN-PUBLISH -j RETURN
    if "${ipt}" -S DOCKER-USER >/dev/null 2>&1 || "${ipt}" -N DOCKER-USER 2>/dev/null; then
      "${ipt}" -C DOCKER-USER -j WINGMAN-PUBLISH 2>/dev/null || "${ipt}" -I DOCKER-USER 1 -j WINGMAN-PUBLISH
    fi
  done
  if [[ "${tls_source}" == "acme" ]]; then
    echo "Published HTTP and HTTPS stay open for certificate issuance."
  else
    echo "Published HTTP and HTTPS are limited to private networks."
  fi
}

wingman_apply_accounts() {
  if ! getent group wingman >/dev/null; then
    groupadd --system wingman
  fi
  if ! getent passwd wingman >/dev/null; then
    useradd --system --gid wingman --home-dir /var/lib/wingman --shell /usr/sbin/nologin --comment "Wingman service" wingman
  fi
  install -d -m 0750 -o wingman -g wingman /var/lib/wingman
  # install.sh resets the tree to root:root. The deb's postinst sets the group;
  # this covers a checkout install and a second run.
  if [[ -d /opt/wingman ]]; then
    chgrp -R wingman /opt/wingman
  fi
  install -d -m 2770 -o root -g wingman /srv/wingman/shared /srv/wingman/backups /etc/wingman /etc/wingman/ingest
  chmod 750 /etc/wingman
  install -d -m 0700 /srv/wingman/quarantine /srv/wingman/audit /srv/wingman/evidence /etc/wingman/secrets /etc/wingman/secrets/totp /etc/wingman/runtime
  chmod 0700 /srv/wingman/quarantine /srv/wingman/audit /srv/wingman/evidence /etc/wingman/secrets /etc/wingman/runtime
  if [[ ! -s /etc/wingman/runtime/admin-allowlist.txt ]]; then
    cat > /etc/wingman/runtime/admin-allowlist.txt <<'EOF'
# Private networks and this server. An empty file denies the admin console.
127.0.0.1
::1
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
EOF
    chmod 644 /etc/wingman/runtime/admin-allowlist.txt
  fi
  if [[ ! -s /etc/wingman/secrets/admin-agent.token ]]; then
    ( umask 077; openssl rand -hex 32 > /etc/wingman/secrets/admin-agent.token )
  fi
  if [[ ! -s /etc/wingman/secrets/webui-gate ]]; then
    ( umask 077; openssl rand -hex 32 > /etc/wingman/secrets/webui-gate )
  fi
}

# Replace the packaged /opt/wingman prefix with the tree that is actually running.
# bin/wingman uses the checkout when /opt/wingman has no setup.py. The unit has
# to start the proxy from that same tree or it never opens its port.
# The .deb installs /usr/bin/wingman. install.sh installs /usr/local/bin/wingman.
# A unit that hardcodes the deb path exits 203/EXEC on Arch.
wingman_cli_path() {
  local deb_bin="${WINGMAN_DEB_BIN:-/usr/bin/wingman}"
  local local_bin="${WINGMAN_LOCAL_BIN:-/usr/local/bin/wingman}"
  if [[ -n "${WINGMAN_CLI:-}" ]]; then
    printf '%s\n' "${WINGMAN_CLI}"
    return
  fi
  if [[ -x "${deb_bin}" ]] && command -v dpkg >/dev/null 2>&1 && dpkg -s wingman >/dev/null 2>&1; then
    printf '%s\n' "${deb_bin}"
    return
  fi
  if [[ -x "${local_bin}" ]]; then
    printf '%s\n' "${local_bin}"
    return
  fi
  if [[ -x "${deb_bin}" ]]; then
    printf '%s\n' "${deb_bin}"
    return
  fi
  printf '%s\n' "${local_bin}"
}

wingman_render_unit() {
  local src="$1"
  local root="$2"
  local cli="${3:-$(wingman_cli_path)}"
  python3 - "${src}" "${root}" "${cli}" <<'PY'
import pathlib
import sys

src, root, cli = sys.argv[1:]
text = pathlib.Path(src).read_text().replace("/opt/wingman", root)
text = text.replace("/usr/bin/wingman", cli)
sys.stdout.write(text)
PY
}

wingman_unit_error() {
  local unit="$1"
  local why="$2"
  echo "Wingman could not start ${unit} (${why})." >&2
  echo "The install stops here so a dead host service cannot remove /run/wingman and break the containers that mount it." >&2
  systemctl --no-pager --full status "${unit}" >&2 || true
  journalctl -u "${unit}" -n 40 --no-pager >&2 || true
}

# Long-running services and timers. A crash loop is not "active".
wingman_require_unit() {
  local unit="$1"
  local state="" attempt=0
  if ! systemctl enable --now "${unit}"; then
    wingman_unit_error "${unit}" "systemctl enable --now failed"
    if journalctl -u "${unit}" -n 40 --no-pager 2>/dev/null | grep -q "Wingman needs the ipset and iptables packages"; then
      echo "Wingman needs the ipset and iptables packages. Run: sudo apt install ipset iptables" >&2
    fi
    return 1
  fi
  while (( attempt < 8 )); do
    attempt=$((attempt + 1))
    state="$(systemctl is-active "${unit}" 2>/dev/null || true)"
    if [[ "${state}" == "active" ]]; then
      return 0
    fi
    if [[ "${state}" == "failed" || "${state}" == "inactive" ]]; then
      break
    fi
    sleep 0.25
  done
  wingman_unit_error "${unit}" "state ${state:-unknown}"
  if journalctl -u "${unit}" -n 40 --no-pager 2>/dev/null | grep -q "Wingman needs the ipset and iptables packages"; then
    echo "Wingman needs the ipset and iptables packages. Run: sudo apt install ipset iptables" >&2
  fi
  return 1
}

# Oneshot jobs. systemctl start waits and returns the service's exit code.
wingman_require_oneshot() {
  local unit="$1"
  if ! systemctl start "${unit}"; then
    wingman_unit_error "${unit}" "systemctl start failed"
    return 1
  fi
}

wingman_install_unit() {
  local name="$1"
  local root="$2"
  wingman_render_unit "${root}/supply/host/${name}" "${root}" > "/etc/systemd/system/${name}"
  chmod 0644 "/etc/systemd/system/${name}"
}

wingman_apply_units() {
  local root
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  install -D -m 0644 "${root}/supply/host/clamav/freshclam.conf" /etc/clamav/freshclam.conf
  if [[ -f /etc/clamav/clamd.conf ]] && ! grep -q '^TCPSocket ' /etc/clamav/clamd.conf; then
    printf '\nTCPSocket 3310\nTCPAddr 127.0.0.1\n' >> /etc/clamav/clamd.conf
  fi
  systemctl enable --now clamav-freshclam.service || true
  systemctl enable --now clamav-daemon.service || true
  install -D -m 0644 "${root}/supply/host/audit/wingman.rules" /etc/audit/rules.d/wingman.rules
  augenrules --load || true
  install -D -m 0644 "${root}/supply/host/fail2ban/wingman-caddy.conf" /etc/fail2ban/filter.d/wingman-caddy.conf
  install -D -m 0644 "${root}/supply/host/fail2ban/jail.local" /etc/fail2ban/jail.d/wingman.local
  systemctl enable --now fail2ban.service || true
  systemctl enable --now auditd.service || true
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    wingman_install_unit wingman-security.service "${root}"
    wingman_install_unit wingman-security.timer "${root}"
    wingman_install_unit wingman-egress.service "${root}"
    wingman_install_unit wingman-egress.timer "${root}"
    wingman_install_unit wingman-egress-proxy.service "${root}"
    wingman_install_unit wingman-job@.service "${root}"
    wingman_install_unit wingman-admin-agent.service "${root}"
    wingman_install_unit wingman-sources.service "${root}"
    wingman_install_unit wingman-sources.timer "${root}"
    local timer
    for timer in freshness identity retention restore advisory backup reboot catalog model-update; do
      wingman_install_unit "wingman-${timer}.timer" "${root}"
    done
    wingman_install_unit wingman-network-boot.service "${root}"
    wingman_install_unit wingman-network-apply.service "${root}"
    wingman_install_unit wingman-network-reconcile.service "${root}"
    wingman_install_unit wingman-network-reconcile.timer "${root}"
    install -D -m 0644 "${root}/supply/host/tmpfiles.d/wingman.conf" /etc/tmpfiles.d/wingman.conf
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
      systemd-tmpfiles --create /etc/tmpfiles.d/wingman.conf || true
    fi
    # This boot, even if the admin agent never stays up.
    install -d -m 0750 -o root -g wingman /run/wingman
    if ! id -u wingman-download >/dev/null 2>&1; then
      useradd --system --no-create-home --shell /usr/sbin/nologin wingman-download
    fi
    usermod -aG wingman wingman-download
    install -d -m 0755 /var/lib/wingman
    if [[ ! -e /var/lib/wingman/network-traffic.json ]]; then
      install -m 0640 -o wingman-download -g wingman-download /dev/null /var/lib/wingman/network-traffic.json
    fi
    systemctl daemon-reload
    wingman_require_unit wingman-admin-agent.service
    wingman_require_oneshot wingman-sources.service
    wingman_require_unit wingman-sources.timer
    wingman_require_unit wingman-security.timer
    wingman_require_unit wingman-egress.timer
    wingman_require_unit wingman-freshness.timer
    wingman_require_unit wingman-identity.timer
    wingman_require_unit wingman-retention.timer
    wingman_require_unit wingman-restore.timer
    wingman_require_unit wingman-advisory.timer
    wingman_require_unit wingman-backup.timer
    wingman_require_unit wingman-reboot.timer
    wingman_require_unit wingman-catalog.timer
    wingman_require_unit wingman-model-update.timer
    # Next boot. Setup applies the mode itself after the last download.
    systemctl enable wingman-network-boot.service
    systemctl enable wingman-network-apply.service
    # OnBootSec may already have passed, so this can run immediately.
    # An open install window makes the job leave the rules alone.
    systemctl enable --now wingman-network-reconcile.timer
    # The proxy binds the egress gateway. That address does not exist until
    # egress.sh creates the bridge, which retries this service.
    systemctl enable --now wingman-egress-proxy.service || true
  fi
}

# Docker and NVIDIA apt lines follow the Ubuntu codename, not a derivative's own.
wingman_repo_codename() {
  printf '%s\n' "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
}

wingman_docker_repo_line() {
  local arch="${1:-amd64}"
  local family repo_codename
  family="$(wingman_os_family)"
  if [[ "${family}" == "debian" ]]; then
    repo_codename="${VERSION_CODENAME:-}"
    if [[ -z "${repo_codename}" && "${VERSION_ID:-}" == "12" ]]; then
      repo_codename="bookworm"
    fi
    if [[ -z "${repo_codename}" && "${VERSION_ID:-}" == "13" ]]; then
      repo_codename="trixie"
    fi
    printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian %s stable\n' \
      "${arch}" "${repo_codename}"
    return
  fi
  repo_codename="$(wingman_repo_codename)"
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu %s stable\n' \
    "${arch}" "${repo_codename}"
}

# The published NVIDIA list uses $(ARCH). A list that still names VERSION_CODENAME,
# or the derivative codename, is rewritten to the Ubuntu codename.
wingman_nvidia_list() {
  local repo_codename expression
  repo_codename="$(wingman_repo_codename)"
  expression='s#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g'
  expression+="; s|\\\$VERSION_CODENAME|${repo_codename}|g"
  expression+="; s|\\\${VERSION_CODENAME}|${repo_codename}|g"
  if [[ -n "${VERSION_CODENAME:-}" && "${VERSION_CODENAME}" != "${repo_codename}" ]]; then
    expression+="; s|${VERSION_CODENAME}|${repo_codename}|g"
  fi
  sed -e "${expression}"
}

wingman_need_window() {
  echo 'This needs an online window. Run: sudo wingman network window --hours 2 --reason "<why>" --confirm WINDOW' >&2
  exit 1
}

# Packages before any download. The same sentence is what Python prints.
wingman_require_packages() {
  local root
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  PYTHONPATH="${root}${PYTHONPATH:+:${PYTHONPATH}}" python3 - <<'PY'
import sys
from lib.network import NetworkError, ensure_setup_packages
try:
    ensure_setup_packages()
except NetworkError as exc:
    print(exc, file=sys.stderr)
    raise SystemExit(1)
PY
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Wingman setup must run as root." >&2
  exit 1
fi

wingman_require_packages

export DEBIAN_FRONTEND=noninteractive

wingman_run_arch() {
  local names=() line role name
  while IFS= read -r line; do
    role="${line%% *}"
    name="${line#* }"
    if [[ "${role}" == "gpu" ]]; then
      continue
    fi
    names+=("${name}")
  done < <(wingman_package_plan)
  if [[ "${WINGMAN_OFFLINE_HOST:-}" == "1" ]]; then
    if ! command -v docker >/dev/null 2>&1; then
      wingman_need_window
    fi
    echo "Air-gap is on. Package downloads are skipped."
  else
    pacman -Sy --needed --noconfirm "${names[@]}"
  fi
  systemctl enable --now docker.service || true
  if ! docker info >/dev/null 2>&1; then
    echo "Docker did not start. On Arch, enable the docker service and run setup again." >&2
    exit 1
  fi
  echo "Docker is ready."
  if [[ "${WINGMAN_SKIP_GPU:-}" != "1" ]]; then
    local devices have_smi
    devices="$(lspci 2>/dev/null || true)"
    have_smi=0
    if command -v nvidia-smi >/dev/null 2>&1; then
      have_smi=1
    fi
    wingman_gpu_plan arch "${devices}" "${have_smi}"
    if [[ "${have_smi}" == "1" ]]; then
      if [[ "${WINGMAN_OFFLINE_HOST:-}" == "1" ]]; then
        if ! command -v nvidia-ctk >/dev/null 2>&1; then
          wingman_need_window
        fi
      else
        pacman -S --needed --noconfirm nvidia-container-toolkit
      fi
      nvidia-ctk runtime configure --runtime=docker
      systemctl restart docker.service || true
      info="$(docker info 2>/dev/null || true)"
      if wingman_gpu_container_status "${info}" >/dev/null; then
        echo "Docker can use the NVIDIA container runtime."
      else
        echo "nvidia-container-toolkit is installed from the official repositories. Docker does not list the nvidia runtime yet. Restart docker, then run: nvidia-ctk runtime configure --runtime=docker" >&2
      fi
    fi
  fi
  if [[ "${WINGMAN_SKIP_FIREWALL:-}" == "1" || -f /.dockerenv ]]; then
    echo "Skipping the firewall."
  else
    wingman_apply_firewall_rules
  fi
  modprobe ip_tables >/dev/null 2>&1 || true
  modprobe iptable_filter >/dev/null 2>&1 || true
  modprobe nf_tables >/dev/null 2>&1 || true
  wingman_apply_accounts
  if [[ "${WINGMAN_OFFLINE_HOST:-}" == "1" || "${WINGMAN_SKIP_SUPPLY:-}" != "1" ]]; then
    wingman_apply_units
    python3 "$(dirname "$0")/install_supply.py"
  fi
  echo "Arch host preparation finished. System updates stay a manual pacman -Syu. The AUR is not used."
}

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  if ! wingman_os_supported; then
    echo "Wingman supports Ubuntu 22.04/24.04, Debian 12/13, Linux Mint, Arch, EndeavourOS, Manjaro, and Omarchy. This system is ${PRETTY_NAME:-unknown}." >&2
    echo "Set WINGMAN_ALLOW_OTHER_OS=1 to continue anyway." >&2
    exit 1
  fi
  if [[ "$(wingman_os_family)" == "arch" ]]; then
    wingman_run_arch
    exit 0
  fi
fi

if [[ "${WINGMAN_OFFLINE_HOST:-}" == "1" ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    wingman_need_window
  fi
  echo "Air-gap is on. Package downloads are skipped."
else
  apt-get update
  apt-get install -y ca-certificates curl gnupg ldap-utils
fi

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
  if [[ "${WINGMAN_OFFLINE_HOST:-}" == "1" ]]; then
    wingman_need_window
  fi
  install -m 0755 -d /etc/apt/keyrings
  if [[ -f /etc/apt/keyrings/docker.asc ]] && [[ "$(key_fingerprint /etc/apt/keyrings/docker.asc)" != "${DOCKER_KEY_FINGERPRINT}" ]]; then
    rm -f /etc/apt/keyrings/docker.asc
  fi
  if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
    docker_gpg="https://download.docker.com/linux/ubuntu/gpg"
    if [[ "$(wingman_os_family)" == "debian" ]]; then
      docker_gpg="https://download.docker.com/linux/debian/gpg"
    fi
    curl -fsSL "${docker_gpg}" -o /etc/apt/keyrings/docker.asc.part
    chmod a+r /etc/apt/keyrings/docker.asc.part
    require_fingerprint /etc/apt/keyrings/docker.asc.part "${DOCKER_KEY_FINGERPRINT}"
    mv /etc/apt/keyrings/docker.asc.part /etc/apt/keyrings/docker.asc
  fi
  require_fingerprint /etc/apt/keyrings/docker.asc "${DOCKER_KEY_FINGERPRINT}"
  # shellcheck disable=SC1091
  . /etc/os-release
  arch="$(dpkg --print-architecture)"
  wingman_docker_repo_line "${arch}" > /etc/apt/sources.list.d/docker.list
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

if [[ "${WINGMAN_SKIP_GPU:-}" != "1" ]] && command -v nvidia-smi >/dev/null 2>&1; then
  if ! dpkg -s nvidia-container-toolkit >/dev/null 2>&1; then
    if [[ "${WINGMAN_OFFLINE_HOST:-}" == "1" ]]; then
      wingman_need_window
    fi
    nvidia_asc="$(mktemp)"
    cleanup_nvidia_asc() { rm -f "${nvidia_asc}"; }
    trap cleanup_nvidia_asc EXIT
    curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey -o "${nvidia_asc}"
    require_fingerprint "${nvidia_asc}" "${NVIDIA_KEY_FINGERPRINT}"
    rm -f /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
    gpg --batch --yes --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg "${nvidia_asc}"
    rm -f "${nvidia_asc}"
    chmod a+r /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
    require_fingerprint /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg "${NVIDIA_KEY_FINGERPRINT}"
    # shellcheck disable=SC1091
    . /etc/os-release
    curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
      | wingman_nvidia_list \
      > /etc/apt/sources.list.d/nvidia-container-toolkit.list
    apt-get update
    apt-get install -y nvidia-container-toolkit
    nvidia-ctk runtime configure --runtime=docker
    if command -v systemctl >/dev/null 2>&1; then
      systemctl restart docker || service docker restart || true
    fi
  fi
elif [[ "${WINGMAN_SKIP_GPU:-}" != "1" && "${WINGMAN_OFFLINE_HOST:-}" != "1" ]] && lspci 2>/dev/null | grep -qi nvidia; then
  wingman_gpu_plan "$(wingman_os_family)" "$(lspci 2>/dev/null || true)" 0
  apt-get install -y ubuntu-drivers-common || true
  ubuntu-drivers install || true
elif [[ "${WINGMAN_SKIP_GPU:-}" != "1" ]] && lspci 2>/dev/null | grep -Eqi 'radeon|amd/ati|advanced micro devices'; then
  wingman_gpu_plan "$(wingman_os_family)" "$(lspci 2>/dev/null || true)" 0
fi

if [[ "${WINGMAN_SKIP_FIREWALL:-}" == "1" || -f /.dockerenv ]]; then
  echo "Skipping the firewall."
else
  if [[ "${WINGMAN_OFFLINE_HOST:-}" == "1" ]]; then
    if ! command -v ufw >/dev/null 2>&1; then
      wingman_need_window
    fi
  else
    apt-get install -y ufw
  fi
  wingman_apply_firewall_rules
fi

# The code runner calls iptables on the default runtime. Load the filter
# modules it needs. A kernel that does not have one is not a failed install.
modprobe ip_tables >/dev/null 2>&1 || true
modprobe iptable_filter >/dev/null 2>&1 || true
modprobe nf_tables >/dev/null 2>&1 || true

wingman_apply_accounts
if [[ "${WINGMAN_OFFLINE_HOST:-}" == "1" ]]; then
  wingman_apply_units
  python3 "$(dirname "$0")/install_supply.py"
elif [[ "${WINGMAN_SKIP_SUPPLY:-}" != "1" ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y unattended-upgrades auditd fail2ban bzip2 clamav-daemon clamav-freshclam iptables ipset build-essential python3-dev python3-cryptography libyara-dev
  install -D -m 0644 "$(dirname "$0")/../supply/host/apt/52wingman-unattended" /etc/apt/apt.conf.d/52wingman-unattended
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
  wingman_apply_units
  python3 "$(dirname "$0")/install_supply.py"
fi

echo "Host preparation finished."
