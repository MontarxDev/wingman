#!/usr/bin/env bash
# Download the AC-7 guest images into ${AC7_DIR}. No sudo.
# A real run refuses unless this host is omarchy and the user is davis.
# --dry-run only prints that identity, HEADs the image URLs, and downloads
# the checksum files into a temporary directory.
set -euo pipefail

AC7_DIR="${AC7_DIR:-${HOME}/wingman-test/vm/ac7}"
DEBIAN_BUILD_ID="${DEBIAN_BUILD_ID:-20261103-2651}"
# Documented on https://linuxmint-installation-guide.readthedocs.io/en/latest/verify.html
MINT_FPR="27DEB15644C6B3CF3BD7D291300F846BA25BAE09"

UBUNTU_DIR_URL="https://cloud-images.ubuntu.com/releases/noble/release"
UBUNTU_NAME="ubuntu-24.04-server-cloudimg-amd64.img"
DEBIAN_DIR_URL="https://cloud.debian.org/images/cloud/trixie/${DEBIAN_BUILD_ID}"
DEBIAN_NAME="debian-13-generic-amd64-${DEBIAN_BUILD_ID}.qcow2"
MINT_DIR_URL="https://mirrors.edge.kernel.org/linuxmint/stable/22.3"
MINT_NAME="linuxmint-22.3-xfce-64bit.iso"

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
elif [[ $# -gt 0 ]]; then
  echo "usage: fetch_images.sh [--dry-run]" >&2
  exit 2
fi

hostname
whoami

host_name="$(hostname)"
user_name="$(whoami)"
if [[ "${host_name}" != "omarchy" || "${user_name}" != "davis" ]]; then
  if [[ "${DRY_RUN}" -eq 0 ]]; then
    echo "refusing: hostname must be omarchy and the user must be davis" >&2
    exit 1
  fi
  echo "dry-run: a real fetch would refuse on ${host_name} as ${user_name}" >&2
fi

http_code() {
  local url="$1"
  local code
  code="$(curl -sS -I -L --max-time 60 -o /dev/null -w '%{http_code}' "${url}" || true)"
  printf '%s\n' "${code:-000}"
}

fetch_to() {
  local url="$1"
  local dest="$2"
  local code
  local tmp
  tmp="${dest}.partial"
  code="$(curl -sS -L --max-time 120 --retry 2 -o "${tmp}" -w '%{http_code}' "${url}" || true)"
  code="${code:-000}"
  printf '%s %s\n' "${code}" "${url}"
  if [[ "${code}" != "200" ]]; then
    rm -f "${tmp}"
    return 1
  fi
  mv "${tmp}" "${dest}"
}

one_sum() {
  local sumfile="$1"
  local name="$2"
  local algo="$3"
  local dir
  local linefile
  dir="$(dirname "${sumfile}")"
  linefile="${dir}/${name}.${algo}"
  awk -v name="${name}" '
    {
      file = $2
      sub(/^\*/, "", file)
      sub(/^\.\//, "", file)
      if (file == name) {
        print $1 "  " name
      }
    }
  ' "${sumfile}" >"${linefile}"
  if [[ ! -s "${linefile}" ]]; then
    echo "checksum entry missing for ${name}" >&2
    return 1
  fi
  (cd "${dir}" && "${algo}sum" -c "${name}.${algo}")
}

verified() {
  local image="$1"
  local sumfile="$2"
  local name="$3"
  local algo="$4"
  [[ -f "${image}" && -f "${sumfile}" ]] || return 1
  one_sum "${sumfile}" "${name}" "${algo}"
}

DRY_FAIL=0
dry_get() {
  local url="$1"
  local dest="$2"
  if ! fetch_to "${url}" "${dest}"; then
    DRY_FAIL=1
  fi
}

head_one() {
  local url="$1"
  local code
  code="$(http_code "${url}")"
  printf 'HEAD %s %s\n' "${code}" "${url}"
  if [[ "${code}" != "200" ]]; then
    DRY_FAIL=1
  fi
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
  work="$(mktemp -d)"
  trap 'rm -rf "${work}"' EXIT
  head_one "${UBUNTU_DIR_URL}/${UBUNTU_NAME}"
  head_one "${DEBIAN_DIR_URL}/${DEBIAN_NAME}"
  head_one "${MINT_DIR_URL}/${MINT_NAME}"
  dry_get "${UBUNTU_DIR_URL}/SHA256SUMS" "${work}/SHA256SUMS"
  dry_get "${DEBIAN_DIR_URL}/SHA512SUMS" "${work}/SHA512SUMS"
  dry_get "${MINT_DIR_URL}/sha256sum.txt" "${work}/sha256sum.txt"
  dry_get "${MINT_DIR_URL}/sha256sum.txt.gpg" "${work}/sha256sum.txt.gpg"
  exit "${DRY_FAIL}"
fi

mkdir -p "${AC7_DIR}/ubuntu" "${AC7_DIR}/debian" "${AC7_DIR}/mint"

download_checked() {
  local dir_url="$1"
  local name="$2"
  local sum_name="$3"
  local algo="$4"
  local dest_dir="$5"
  local image="${dest_dir}/${name}"
  local sumfile="${dest_dir}/${sum_name}"
  if [[ ! -f "${sumfile}" ]]; then
    fetch_to "${dir_url}/${sum_name}" "${sumfile}"
  fi
  if verified "${image}" "${sumfile}" "${name}" "${algo}"; then
    echo "skip verified ${image}"
    return 0
  fi
  echo "download ${dir_url}/${name}"
  fetch_to "${dir_url}/${name}" "${image}"
  one_sum "${sumfile}" "${name}" "${algo}"
}

download_checked "${UBUNTU_DIR_URL}" "${UBUNTU_NAME}" "SHA256SUMS" "sha256" "${AC7_DIR}/ubuntu"
download_checked "${DEBIAN_DIR_URL}" "${DEBIAN_NAME}" "SHA512SUMS" "sha512" "${AC7_DIR}/debian"

mint_dir="${AC7_DIR}/mint"
mint_sums="${mint_dir}/sha256sum.txt"
mint_sig="${mint_dir}/sha256sum.txt.gpg"
mint_iso="${mint_dir}/${MINT_NAME}"
if [[ ! -f "${mint_sums}" || ! -f "${mint_sig}" ]]; then
  fetch_to "${MINT_DIR_URL}/sha256sum.txt" "${mint_sums}"
  fetch_to "${MINT_DIR_URL}/sha256sum.txt.gpg" "${mint_sig}"
fi

# Re-check the signature when the checksum file changes. A trust warning is
# not a failure. A missing or different fingerprint is.
verify_mint_signature() {
  local gnupg
  local fpr_line
  local status
  gnupg="$(mktemp -d)"
  chmod 700 "${gnupg}"
  cleanup_gpg() { rm -rf "${gnupg}"; }
  trap cleanup_gpg RETURN
  gpg --batch --homedir "${gnupg}" --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys "${MINT_FPR}"
  fpr_line="$(gpg --batch --homedir "${gnupg}" --with-colons --fingerprint "${MINT_FPR}" | awk -F: '$1 == "fpr" { print $10; exit }')"
  if [[ "${fpr_line}" != "${MINT_FPR}" ]]; then
    echo "mint key fingerprint mismatch" >&2
    exit 1
  fi
  status="$(gpg --batch --status-fd 1 --homedir "${gnupg}" --verify "${mint_sig}" "${mint_sums}" 2>/dev/null || true)"
  if ! grep -q "VALIDSIG ${MINT_FPR}" <<<"${status}"; then
    echo "mint checksum signature failed" >&2
    exit 1
  fi
}

mint_stamp="${mint_dir}/sha256sum.txt.fpr"
sums_hash="$(sha256sum "${mint_sums}" | awk 'NR==1 { print $1 }')"
if [[ ! -f "${mint_stamp}" || "$(cat "${mint_stamp}")" != "${MINT_FPR} ${sums_hash}" ]]; then
  verify_mint_signature
  printf '%s %s\n' "${MINT_FPR}" "${sums_hash}" >"${mint_stamp}"
else
  echo "skip verified mint checksum signature"
fi

if verified "${mint_iso}" "${mint_sums}" "${MINT_NAME}" "sha256"; then
  echo "skip verified ${mint_iso}"
else
  echo "download ${MINT_DIR_URL}/${MINT_NAME}"
  fetch_to "${MINT_DIR_URL}/${MINT_NAME}" "${mint_iso}"
  one_sum "${mint_sums}" "${MINT_NAME}" "sha256"
fi

if [[ -s "${mint_dir}/casper/vmlinuz" && -s "${mint_dir}/casper/initrd.lz" ]]; then
  echo "skip extracted casper kernel"
else
  if ! command -v bsdtar >/dev/null 2>&1; then
    echo "bsdtar is required to read the Mint ISO" >&2
    exit 1
  fi
  bsdtar -x -f "${mint_iso}" -C "${mint_dir}" casper/vmlinuz casper/initrd.lz
fi
echo "fetch complete ${AC7_DIR}"
