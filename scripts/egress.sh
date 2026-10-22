#!/usr/bin/env bash
# Deny container egress except the names in the allowlist. Host traffic is untouched.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Egress rules must be installed as root." >&2
  exit 1
fi
if [[ "${LOCALDESK_SKIP_EGRESS:-}" == "1" ]]; then
  echo "Skipping the egress allowlist."
  exit 0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
allow="${LOCALDESK_EGRESS_ALLOWLIST:-${ROOT}/supply/egress-allowlist.txt}"
updates="${LOCALDESK_EGRESS_UPDATES:-${ROOT}/supply/egress-updates.txt}"
flag="${LOCALDESK_EGRESS_UPDATES_FLAG:-/etc/localdesk/egress-updates-open}"
extra="/etc/localdesk/egress-extra.txt"
if ! command -v iptables >/dev/null 2>&1; then
  echo "iptables is not installed, so the egress allowlist was not applied." >&2
  exit 1
fi

iptables -N LOCALDESK-EGRESS 2>/dev/null || iptables -F LOCALDESK-EGRESS
if ! iptables -C DOCKER-USER -j LOCALDESK-EGRESS 2>/dev/null; then
  iptables -I DOCKER-USER 1 -j LOCALDESK-EGRESS
fi
iptables -A LOCALDESK-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A LOCALDESK-EGRESS -p udp --dport 53 -j RETURN
iptables -A LOCALDESK-EGRESS -p tcp --dport 53 -j RETURN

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
      *) iptables -A LOCALDESK-EGRESS -d "${ip}/32" -j RETURN ;;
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

iptables -A LOCALDESK-EGRESS -j DROP
echo "Container egress is limited to the allowlist."
