#!/usr/bin/env bash
# Deny container egress except names on the allowlist. Host traffic is untouched.
# Web traffic is redirected to the hostname proxy. Addresses are not snapshotted:
# GitHub's CDN answers a different address on the next lookup, and a rule written
# for the previous address drops the download.
set -euo pipefail

# shellcheck disable=SC1091
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/promote-env.sh"
promote_wingman_env

# Remove the chains this script adds. A failed run must not leave the DROP rule
# in place, or every later container connection dies before the proxy exists.
rollback_wingman_egress() {
  local ipt="${WINGMAN_IPTABLES:-iptables}"
  local subnet="${WINGMAN_EGRESS_SUBNET:-172.30.80.0/24}"
  local proxy_port="${WINGMAN_EGRESS_PROXY_PORT:-15080}"
  while "${ipt}" -D INPUT -s "${subnet}" -p tcp --dport "${proxy_port}" -j ACCEPT 2>/dev/null; do
    :
  done
  if command -v ufw >/dev/null 2>&1; then
    ufw --force delete allow from "${subnet}" to any port "${proxy_port}" proto tcp >/dev/null 2>&1 || true
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now wingman-egress-proxy.service >/dev/null 2>&1 || true
  fi
  if [[ -f /run/wingman-egress-proxy.pid ]]; then
    local proxy_pid
    proxy_pid="$(cat /run/wingman-egress-proxy.pid 2>/dev/null || true)"
    if [[ -n "${proxy_pid}" ]]; then
      kill "${proxy_pid}" 2>/dev/null || true
    fi
    rm -f /run/wingman-egress-proxy.pid
  fi
  while "${ipt}" -D DOCKER-USER -j WINGMAN-EGRESS 2>/dev/null; do
    :
  done
  "${ipt}" -F WINGMAN-EGRESS 2>/dev/null || true
  "${ipt}" -X WINGMAN-EGRESS 2>/dev/null || true
  while "${ipt}" -t nat -D PREROUTING -p tcp -m addrtype ! --dst-type LOCAL -j WINGMAN-EGRESS 2>/dev/null; do
    :
  done
  while "${ipt}" -t nat -D PREROUTING -i docker0 -p tcp -j WINGMAN-EGRESS 2>/dev/null; do
    :
  done
  while "${ipt}" -t nat -D PREROUTING -i 'br+' -p tcp -j WINGMAN-EGRESS 2>/dev/null; do
    :
  done
  "${ipt}" -t nat -F WINGMAN-EGRESS 2>/dev/null || true
  "${ipt}" -t nat -X WINGMAN-EGRESS 2>/dev/null || true
}

if [[ "${WINGMAN_EGRESS_LIB:-}" == "1" ]]; then
  return 0
fi

if [[ "${WINGMAN_EGRESS_ROLLBACK:-}" == "1" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Egress rollback must run as root." >&2
    exit 1
  fi
  rollback_wingman_egress
  echo "Container egress rules were removed."
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Egress rules must be installed as root." >&2
  exit 1
fi
if [[ "${WINGMAN_SKIP_EGRESS:-}" == "1" ]]; then
  echo "Skipping the egress allowlist."
  exit 0
fi

egress_ok=0
on_exit() {
  if [[ "${egress_ok}" -ne 1 ]]; then
    echo "Egress setup failed. Removing the container drop rules." >&2
    rollback_wingman_egress || true
  fi
}
trap on_exit EXIT

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
allow="${WINGMAN_EGRESS_ALLOWLIST:-${ROOT}/supply/egress-allowlist.txt}"
updates="${WINGMAN_EGRESS_UPDATES:-${ROOT}/supply/egress-updates.txt}"
flag="${WINGMAN_EGRESS_UPDATES_FLAG:-/etc/wingman/egress-updates-open}"
extra="${WINGMAN_EGRESS_EXTRA:-/etc/wingman/egress-extra.txt}"
port="${WINGMAN_EGRESS_PROXY_PORT:-15080}"
subnet="${WINGMAN_EGRESS_SUBNET:-172.30.80.0/24}"
gateway="${WINGMAN_EGRESS_GATEWAY:-172.30.80.1}"
export WINGMAN_EGRESS_ALLOWLIST="${allow}"
export WINGMAN_EGRESS_UPDATES="${updates}"
export WINGMAN_EGRESS_UPDATES_FLAG="${flag}"
export WINGMAN_EGRESS_EXTRA="${extra}"
export WINGMAN_EGRESS_PROXY_PORT="${port}"
export WINGMAN_EGRESS_PROXY_BIND="${gateway}"
export WINGMAN_EGRESS_SUBNET="${subnet}"
export WINGMAN_EGRESS_GATEWAY="${gateway}"

if ! command -v iptables >/dev/null 2>&1; then
  echo "iptables is not installed, so the egress allowlist was not applied." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is not installed, so the egress proxy was not started." >&2
  exit 1
fi

install -d -m 0750 /etc/wingman
(
  umask 077
  {
    printf 'WINGMAN_EGRESS_ALLOWLIST=%s\n' "${allow}"
    printf 'WINGMAN_EGRESS_UPDATES=%s\n' "${updates}"
    printf 'WINGMAN_EGRESS_UPDATES_FLAG=%s\n' "${flag}"
    printf 'WINGMAN_EGRESS_EXTRA=%s\n' "${extra}"
    printf 'WINGMAN_EGRESS_PROXY_PORT=%s\n' "${port}"
    printf 'WINGMAN_EGRESS_PROXY_BIND=%s\n' "${gateway}"
    printf 'WINGMAN_EGRESS_SUBNET=%s\n' "${subnet}"
    printf 'WINGMAN_EGRESS_GATEWAY=%s\n' "${gateway}"
  } > /etc/wingman/egress-proxy.env
)
chmod 0600 /etc/wingman/egress-proxy.env

start_proxy() {
  local proxy="${ROOT}/scripts/egress_proxy.py"
  local started=0
  if [[ ! -f "${proxy}" ]]; then
    echo "Egress proxy is missing: ${proxy}" >&2
    exit 1
  fi
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1 \
      && [[ -f /etc/systemd/system/wingman-egress-proxy.service ]]; then
    # The packaged unit says /opt/wingman. A checkout install leaves that
    # directory empty and bin/wingman uses this tree instead.
    install -d -m 0755 /etc/systemd/system/wingman-egress-proxy.service.d
    cat > /etc/systemd/system/wingman-egress-proxy.service.d/path.conf <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/python3 ${proxy}
EOF
    systemctl daemon-reload
    systemctl enable wingman-egress-proxy.service >/dev/null 2>&1 || true
    if systemctl restart wingman-egress-proxy.service; then
      started=1
    fi
  fi
  if [[ "${started}" -ne 1 ]]; then
    if [[ -f /run/wingman-egress-proxy.pid ]]; then
      local old
      old="$(cat /run/wingman-egress-proxy.pid 2>/dev/null || true)"
      if [[ -n "${old}" ]]; then
        kill "${old}" 2>/dev/null || true
      fi
    fi
    mkdir -p /var/log
    python3 "${proxy}" >>/var/log/wingman-egress-proxy.log 2>&1 &
    echo "$!" > /run/wingman-egress-proxy.pid
  fi
  # A refused connection is expected until the process binds. Do not print that traceback.
  if python3 - "${gateway}" "${port}" <<'PY'
import socket
import sys
import time

gateway, port = sys.argv[1], int(sys.argv[2])
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    try:
        sock = socket.create_connection((gateway, port), 0.5)
    except OSError:
        time.sleep(0.25)
        continue
    sock.close()
    sys.exit(0)
sys.exit(1)
PY
  then
    return 0
  fi
  echo "Egress proxy did not open its port." >&2
  exit 1
}

if iptables -S DOCKER-USER 2>/dev/null | grep -q -- '-j LOCALDESK-EGRESS'; then
  while iptables -D DOCKER-USER -j LOCALDESK-EGRESS 2>/dev/null; do
    :
  done
fi
iptables -F LOCALDESK-EGRESS 2>/dev/null || true
iptables -X LOCALDESK-EGRESS 2>/dev/null || true

iptables -N WINGMAN-EGRESS 2>/dev/null || iptables -F WINGMAN-EGRESS
if ! iptables -C DOCKER-USER -j WINGMAN-EGRESS 2>/dev/null; then
  iptables -I DOCKER-USER 1 -j WINGMAN-EGRESS
fi
iptables -A WINGMAN-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A WINGMAN-EGRESS -p udp --dport 53 -j RETURN
iptables -A WINGMAN-EGRESS -p tcp --dport 53 -j RETURN
# Port 80 and 443 are redirected to the proxy before they reach this chain.
# Anything else from a container is dropped. Names are checked by the proxy.
iptables -A WINGMAN-EGRESS -j DROP

install_redirect() {
  iptables -t nat -N WINGMAN-EGRESS 2>/dev/null || iptables -t nat -F WINGMAN-EGRESS
  # Container-to-container and link-local addresses stay on the bridge.
  iptables -t nat -A WINGMAN-EGRESS -d 10.0.0.0/8 -j RETURN
  iptables -t nat -A WINGMAN-EGRESS -d 172.16.0.0/12 -j RETURN
  iptables -t nat -A WINGMAN-EGRESS -d 192.168.0.0/16 -j RETURN
  iptables -t nat -A WINGMAN-EGRESS -d 127.0.0.0/8 -j RETURN
  iptables -t nat -A WINGMAN-EGRESS -d 169.254.0.0/16 -j RETURN
  iptables -t nat -A WINGMAN-EGRESS -p tcp --dport 80 -j REDIRECT --to-ports "${port}"
  iptables -t nat -A WINGMAN-EGRESS -p tcp --dport 443 -j REDIRECT --to-ports "${port}"
  # Older builds matched only docker0 and br+. BuildKit's bridge often did not
  # match, so the packet reached the filter DROP and never arrived here.
  while iptables -t nat -D PREROUTING -i docker0 -p tcp -j WINGMAN-EGRESS 2>/dev/null; do
    :
  done
  while iptables -t nat -D PREROUTING -i 'br+' -p tcp -j WINGMAN-EGRESS 2>/dev/null; do
    :
  done
  if ! iptables -t nat -C PREROUTING -p tcp -m addrtype ! --dst-type LOCAL -j WINGMAN-EGRESS 2>/dev/null; then
    iptables -t nat -I PREROUTING 1 -p tcp -m addrtype ! --dst-type LOCAL -j WINGMAN-EGRESS
  fi
}

if command -v docker >/dev/null 2>&1; then
  current="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' localdesk_egress 2>/dev/null || true)"
  if [[ -z "${current}" ]]; then
    docker network create --driver bridge --subnet "${subnet}" --gateway "${gateway}" localdesk_egress
  elif [[ "${current}" != "${subnet}" ]]; then
    attached="$(docker network inspect -f '{{len .Containers}}' localdesk_egress 2>/dev/null || echo 1)"
    if [[ "${attached}" == "0" ]]; then
      docker network rm localdesk_egress
      docker network create --driver bridge --subnet "${subnet}" --gateway "${gateway}" localdesk_egress
    fi
  fi
fi

# ufw's default deny incoming drops the container network before it can open the proxy.
iptables -C INPUT -s "${subnet}" -p tcp --dport "${port}" -j ACCEPT 2>/dev/null \
  || iptables -I INPUT 1 -s "${subnet}" -p tcp --dport "${port}" -j ACCEPT
if command -v ufw >/dev/null 2>&1; then
  ufw allow from "${subnet}" to any port "${port}" proto tcp comment wingman-egress-proxy >/dev/null 2>&1 || true
fi

start_proxy
install_redirect
if [[ -f "${flag}" ]]; then
  echo "Registry and model hosts are open for this admin update."
fi
egress_ok=1
echo "Container egress is limited to the hostname allowlist."
