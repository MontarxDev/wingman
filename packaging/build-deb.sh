#!/usr/bin/env bash
# Build dist/localdesk_<version>_amd64.deb from this tree.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(tr -d '[:space:]' < "${ROOT}/VERSION")"
ARCH="amd64"
STAGE="$(mktemp -d)"
PKG="${STAGE}/localdesk_${VERSION}_${ARCH}"

cleanup() { rm -rf "${STAGE}"; }
trap cleanup EXIT

mkdir -p "${PKG}/DEBIAN" "${PKG}/usr/bin" "${PKG}/lib/systemd/system" "${PKG}/opt/localdesk"
tar -C "${ROOT}" \
  --exclude .git \
  --exclude dist \
  --exclude tests \
  --exclude packaging \
  --exclude .github \
  --exclude __pycache__ \
  --exclude '*.pyc' \
  --exclude '*.deb' \
  -cf - . | tar -C "${PKG}/opt/localdesk" -xf -
install -m 0755 "${ROOT}/bin/localdesk" "${PKG}/usr/bin/localdesk"
install -m 0644 "${ROOT}/packaging/localdesk-setup.service" "${PKG}/lib/systemd/system/localdesk-setup.service"
install -m 0755 "${ROOT}/packaging/postinst" "${PKG}/DEBIAN/postinst"
install -m 0755 "${ROOT}/packaging/prerm" "${PKG}/DEBIAN/prerm"

cat > "${PKG}/DEBIAN/control" <<EOF
Package: localdesk
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Depends: python3 (>= 3.12), ca-certificates, curl, gnupg
Maintainer: LocalDesk <localdesk@localhost>
Description: Private local AI server
 LocalDesk installs a local chat assistant and a browser setup wizard.
 Docker is installed on first setup. Knowledge bases stay on this machine.
EOF

mkdir -p "${ROOT}/dist"
DEB="${ROOT}/dist/localdesk_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${PKG}" "${DEB}"
(
  cd "${ROOT}/dist"
  sha256sum "localdesk_${VERSION}_${ARCH}.deb" > SHA256SUMS
)
if command -v syft >/dev/null 2>&1; then
  syft "file:${DEB}" -o "spdx-json=${ROOT}/dist/sbom.spdx.json"
fi
if [[ -n "${LOCALDESK_GPG_FINGERPRINT:-}" ]]; then
  gpg --batch --yes --local-user "${LOCALDESK_GPG_FINGERPRINT}" --detach-sign --armor --output "${DEB}.asc" "${DEB}"
fi
echo "Built ${DEB}"
