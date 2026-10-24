#!/usr/bin/env bash
# Deny container egress except the names in the allowlist. Host traffic is untouched.
set -euo pipefail

# shellcheck disable=SC1091
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/promote-env.sh"
promote_wingman_env

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Egress rules must be installed as root." >&2
  exit 1
fi
if [[ "${WINGMAN_SKIP_EGRESS:-}" == "1" ]]; then
  echo "Skipping the egress allowlist."
  exit 0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
allow="${WINGMAN_EGRESS_ALLOWLIST:-${ROOT}/supply/egress-allowlist.txt}"
updates="${WINGMAN_EGRESS_UPDATES:-${ROOT}/supply/egress-updates.txt}"
flag="${WINGMAN_EGRESS_UPDATES_FLAG:-/etc/wingman/egress-updates-open}"
extra="/etc/wingman/egress-extra.txt"
if ! command -v iptables >/dev/null 2>&1; then
  echo "iptables is not installed, so the egress allowlist was not applied." >&2
  exit 1
fi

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

allow_one() {
  local name="$1"
  local ips
  ips="$(getent ahosts "${name}" 2>/dev/null | awk '{print $1}' | sort -u || true)"
  if [[ -z "${ips}" ]]; then
    echo "Could not resolve ${name}; it stays blocked." >&2
    return 0
  fi
  local ip
  for ip in ${ips}; do
    case "${ip}" in
      *:*) ;;
      *) iptables -A WINGMAN-EGRESS -d "${ip}/32" -j RETURN ;;
    esac
  done
}

read_list() {
  local file="$1"
  local line
  [[ -f "${file}" ]] || return 0
  while IFS= read -r line; do
    line="${line%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "${line}" ]] && continue
    allow_one "${line}"
  done < "${file}"
}

read_list "${allow}"
if [[ -f "${flag}" ]]; then
  echo "Registry and model hosts are open for this admin update."
  read_list "${updates}"
fi
read_list "${extra}"

iptables -A WINGMAN-EGRESS -j DROP
echo "Container egress is limited to the allowlist."
