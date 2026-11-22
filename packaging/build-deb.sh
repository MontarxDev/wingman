#!/usr/bin/env bash
# Build dist/wingman_<version>_amd64.deb from this tree.
# The same SOURCE_DATE_EPOCH produces the same sha256.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Release builds keep the VERSION file. A dev build adds a suffix that sorts
# in commit order: +git<unix time>.<short sha>. A bare sha does not.
deb_version() {
  local root="$1"
  local version short
  version="$(tr -d '[:space:]' < "${root}/VERSION")"
  short="$(git -C "${root}" rev-parse --short=12 HEAD 2>/dev/null || echo nogit)"
  if [[ "${WINGMAN_DEV_BUILD:-}" == "1" ]]; then
    local stamp
    stamp="$(git -C "${root}" log -1 --format=%ct 2>/dev/null || true)"
    if [[ -z "${stamp}" || "${short}" == "nogit" ]]; then
      printf '%s+dev\n' "${version}"
    else
      printf '%s+git%s.%s\n' "${version}" "${stamp}" "${short}"
    fi
  else
    printf '%s\n' "${version}"
  fi
}

VERSION="$(tr -d '[:space:]' < "${ROOT}/VERSION")"
DEB_VERSION="$(deb_version "${ROOT}")"
ARCH="amd64"
STAGE="$(mktemp -d)"
PKG="${STAGE}/wingman_${DEB_VERSION}_${ARCH}"

export TZ=UTC
export LC_ALL=C
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  SOURCE_DATE_EPOCH="$(git -C "${ROOT}" log -1 --format=%ct 2>/dev/null || true)"
  if [[ -z "${SOURCE_DATE_EPOCH}" ]]; then
    SOURCE_DATE_EPOCH=1700000000
  fi
fi
export SOURCE_DATE_EPOCH

PYTHONPATH="${ROOT}" python3 -c 'from pathlib import Path; from lib.skillspector import assert_packaged_wheelhouse; assert_packaged_wheelhouse(Path("'"${ROOT}"'"))'

cleanup() { rm -rf "${STAGE}"; }
trap cleanup EXIT

mkdir -p "${PKG}/DEBIAN" "${PKG}/usr/bin" "${PKG}/lib/systemd/system" "${PKG}/opt/wingman"
list="$(mktemp)"
(
  cd "${ROOT}"
  find . \
    -path './.git' -prune -o \
    -path './dist' -prune -o \
    -path './tests' -prune -o \
    -path './packaging' -prune -o \
    -path './debian' -prune -o \
    -path './.github' -prune -o \
    -name '__pycache__' -prune -o \
    -name '*.pyc' -prune -o \
    -name '*.deb' -prune -o \
    -print
) | sed '/^\.$/d' | LC_ALL=C sort > "${list}"
tar --no-recursion --mtime="@${SOURCE_DATE_EPOCH}" -C "${ROOT}" -T "${list}" -cf - | tar -C "${PKG}/opt/wingman" -xf -
rm -f "${list}"
STAMP="$(PYTHONPATH="${ROOT}" python3 -m lib.build_stamp --root "${ROOT}" --write "${PKG}/opt/wingman/BUILD_COMMIT")"
install -m 0755 "${ROOT}/bin/wingman" "${PKG}/usr/bin/wingman"
install -m 0755 "${ROOT}/bin/localdesk" "${PKG}/usr/bin/localdesk"
install -m 0644 "${ROOT}/packaging/wingman-setup.service" "${PKG}/lib/systemd/system/wingman-setup.service"
install -m 0755 "${ROOT}/packaging/postinst" "${PKG}/DEBIAN/postinst"
install -m 0755 "${ROOT}/packaging/prerm" "${PKG}/DEBIAN/prerm"
install -m 0755 "${ROOT}/packaging/postrm" "${PKG}/DEBIAN/postrm"

cat > "${PKG}/DEBIAN/control" <<EOF
Package: wingman
Version: ${DEB_VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Depends: python3 (>= 3.12), python3-venv, python3-pip, python3-cryptography, ca-certificates, curl, gnupg, python3-dev, libyara-dev, ipset, iptables
Recommends: build-essential
Replaces: localdesk
Conflicts: localdesk
Provides: localdesk
Maintainer: Wingman <wingman@localhost>
Homepage: https://github.com/MontarxDev/wingman
Vcs-Git: https://github.com/MontarxDev/wingman.git
Vcs-Browser: https://github.com/MontarxDev/wingman
X-Wingman-Commit: ${STAMP}
Description: Private local AI server
 Wingman installs a local chat assistant and a browser setup wizard.
 Docker is installed on first setup. Knowledge bases stay on this machine.
 Built from commit ${STAMP}.
EOF

# Checkout and tar both apply umask, so 022 and 0002 used to hash differently.
# Force directories to 0755, scripts to 0755, and every other file to 0644.
normalize_modes() {
  local root="$1"
  local path meta rel mode target script
  while IFS= read -r -d '' path; do
    if [[ -L "${path}" ]]; then
      continue
    fi
    if [[ -d "${path}" ]]; then
      chmod 0755 "${path}"
      continue
    fi
    if [[ -f "${path}" ]]; then
      chmod 0644 "${path}"
      if [[ "$(head -c 2 "${path}")" == "#!" ]]; then
        chmod 0755 "${path}"
      fi
    fi
  done < <(find "${root}" -print0 | LC_ALL=C sort -z)
  if command -v git >/dev/null 2>&1 && git -C "${ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    while IFS=$'\t' read -r meta rel || [[ -n "${meta}" ]]; do
      [[ -z "${rel}" ]] && continue
      mode="${meta%% *}"
      if [[ "${mode}" != "100755" ]]; then
        continue
      fi
      target="${root}/opt/wingman/${rel}"
      if [[ -f "${target}" && ! -L "${target}" ]]; then
        chmod 0755 "${target}"
      fi
    done < <(git -C "${ROOT}" ls-files -s)
  fi
  for script in \
    "${root}/DEBIAN/postinst" \
    "${root}/DEBIAN/prerm" \
    "${root}/DEBIAN/postrm" \
    "${root}/usr/bin/wingman" \
    "${root}/usr/bin/localdesk"
  do
    if [[ -f "${script}" ]]; then
      chmod 0755 "${script}"
    fi
  done
  if [[ -f "${root}/DEBIAN/control" ]]; then
    chmod 0644 "${root}/DEBIAN/control"
  fi
  # Group wingman can read this tree. Other accounts cannot. postinst sets
  # that group; --root-owner-group would otherwise leave root:root, and the
  # egress proxy could not open its script. Bytecode can be decompiled, so
  # the protection is the directory mode, not a fake compilation step.
  if [[ -d "${root}/opt/wingman" ]]; then
    while IFS= read -r -d '' path; do
      if [[ -d "${path}" ]]; then
        chmod 0750 "${path}"
      elif [[ -f "${path}" ]]; then
        if [[ "$(head -c 2 "${path}")" == "#!" ]]; then
          chmod 0750 "${path}"
        else
          chmod 0640 "${path}"
        fi
      fi
    done < <(find "${root}/opt/wingman" -print0 | LC_ALL=C sort -z)
  fi
}

clamp_mtime() {
  find "$1" -print0 | LC_ALL=C sort -z | while IFS= read -r -d '' path; do
    touch -h -d "@${SOURCE_DATE_EPOCH}" "${path}" 2>/dev/null || touch -d "@${SOURCE_DATE_EPOCH}" "${path}"
  done
}
normalize_modes "${PKG}"
clamp_mtime "${PKG}"

mkdir -p "${ROOT}/dist"
DEB="${ROOT}/dist/wingman_${DEB_VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${PKG}" "${DEB}"
(
  cd "${ROOT}/dist"
  sha256sum "wingman_${DEB_VERSION}_${ARCH}.deb" > SHA256SUMS
)
if command -v syft >/dev/null 2>&1; then
  syft "file:${DEB}" -o "spdx-json=${ROOT}/dist/sbom.spdx.json"
fi
if [[ -z "${WINGMAN_GPG_FINGERPRINT:-}" && -n "${LOCALDESK_GPG_FINGERPRINT:-}" ]]; then
  printf 'warning: LOCALDESK_GPG_FINGERPRINT is deprecated; set WINGMAN_GPG_FINGERPRINT instead\n' >&2
  WINGMAN_GPG_FINGERPRINT="${LOCALDESK_GPG_FINGERPRINT}"
fi
if [[ -n "${WINGMAN_GPG_FINGERPRINT:-}" ]]; then
  gpg --batch --yes --local-user "${WINGMAN_GPG_FINGERPRINT}" --detach-sign --armor --output "${DEB}.asc" "${DEB}"
fi
echo "Built ${DEB}"
