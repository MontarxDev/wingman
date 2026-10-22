#!/usr/bin/env bash
# Build dist/wingman_<version>_amd64.deb from this tree.
# The same SOURCE_DATE_EPOCH produces the same sha256.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(tr -d '[:space:]' < "${ROOT}/VERSION")"
ARCH="amd64"
STAGE="$(mktemp -d)"
PKG="${STAGE}/wingman_${VERSION}_${ARCH}"

export TZ=UTC
export LC_ALL=C
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  SOURCE_DATE_EPOCH="$(git -C "${ROOT}" log -1 --format=%ct 2>/dev/null || true)"
  if [[ -z "${SOURCE_DATE_EPOCH}" ]]; then
    SOURCE_DATE_EPOCH=1700000000
  fi
fi
export SOURCE_DATE_EPOCH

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
    -path './.github' -prune -o \
    -name '__pycache__' -prune -o \
    -name '*.pyc' -prune -o \
    -name '*.deb' -prune -o \
    -print
) | sed '/^\.$/d' | LC_ALL=C sort > "${list}"
tar --no-recursion --mtime="@${SOURCE_DATE_EPOCH}" -C "${ROOT}" -T "${list}" -cf - | tar -C "${PKG}/opt/wingman" -xf -
rm -f "${list}"
install -m 0755 "${ROOT}/bin/wingman" "${PKG}/usr/bin/wingman"
install -m 0755 "${ROOT}/bin/localdesk" "${PKG}/usr/bin/localdesk"
install -m 0644 "${ROOT}/packaging/wingman-setup.service" "${PKG}/lib/systemd/system/wingman-setup.service"
install -m 0755 "${ROOT}/packaging/postinst" "${PKG}/DEBIAN/postinst"
install -m 0755 "${ROOT}/packaging/prerm" "${PKG}/DEBIAN/prerm"
install -m 0755 "${ROOT}/packaging/postrm" "${PKG}/DEBIAN/postrm"

cat > "${PKG}/DEBIAN/control" <<EOF
Package: wingman
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Depends: python3 (>= 3.12), ca-certificates, curl, gnupg
Replaces: localdesk
Conflicts: localdesk
Provides: localdesk
Maintainer: Wingman <wingman@localhost>
Homepage: https://github.com/MontarxDev/wingman
Vcs-Git: https://github.com/MontarxDev/wingman.git
Vcs-Browser: https://github.com/MontarxDev/wingman
Description: Private local AI server
 Wingman installs a local chat assistant and a browser setup wizard.
 Docker is installed on first setup. Knowledge bases stay on this machine.
EOF

clamp_mtime() {
  find "$1" -print0 | LC_ALL=C sort -z | while IFS= read -r -d '' path; do
    touch -h -d "@${SOURCE_DATE_EPOCH}" "${path}" 2>/dev/null || touch -d "@${SOURCE_DATE_EPOCH}" "${path}"
  done
}
clamp_mtime "${PKG}"

mkdir -p "${ROOT}/dist"
DEB="${ROOT}/dist/wingman_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${PKG}" "${DEB}"
(
  cd "${ROOT}/dist"
  sha256sum "wingman_${VERSION}_${ARCH}.deb" > SHA256SUMS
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
