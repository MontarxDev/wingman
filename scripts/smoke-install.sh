#!/usr/bin/env bash
# Install the built deb into a bare Ubuntu 24.04 container and check the
# binaries the package depends on. Run this locally, or have Tester run it
# before a full virtual-machine install. It is not part of CI.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEB="${1:-}"

if [[ -z "${DEB}" ]]; then
  "${ROOT}/packaging/build-deb.sh"
  DEB="$(find "${ROOT}/dist" -maxdepth 1 -name 'wingman_*_amd64.deb' -print | LC_ALL=C sort | tail -n 1)"
fi
if [[ ! -f "${DEB}" ]]; then
  echo "No deb to install. Pass the path, or let this script build one." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is not installed, so the Ubuntu 24.04 smoke container cannot start." >&2
  exit 1
fi

mapfile -t BINS < <(
  PYTHONPATH="${ROOT}" python3 -c 'from tests.test_deb_dependencies import binaries_from_depends; print("\n".join(binaries_from_depends()))'
)
if [[ "${#BINS[@]}" -eq 0 ]]; then
  echo "The dependency list was empty." >&2
  exit 1
fi

echo "Installing $(basename "${DEB}") in ubuntu:24.04"
docker run --rm -i \
  -v "${DEB}:/tmp/wingman.deb:ro" \
  ubuntu:24.04 \
  bash -s -- "${BINS[@]}" <<'EOS'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
dpkg -i /tmp/wingman.deb || true
apt-get -f install -y
missing=0
for bin in "$@"; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "missing ${bin}" >&2
    missing=1
  fi
done
if [[ "${missing}" -ne 0 ]]; then
  exit 1
fi
wingman version
# No systemd here, so this does not start units. It does check that each
# non-root User can read the script that unit executes.
python3 - <<'PY'
import subprocess
import sys
from pathlib import Path

units = list(Path("/opt/wingman/supply/host").glob("*.service"))
units += list(Path("/lib/systemd/system").glob("wingman-*.service"))
failed = False
for unit in units:
    user = ""
    scripts = []
    for line in unit.read_text().splitlines():
        if line.startswith("User="):
            user = line.split("=", 1)[1].strip()
        elif line.startswith("ExecStart="):
            scripts.extend(
                token
                for token in line.split("=", 1)[1].split()
                if token.startswith("/") and token.endswith((".py", ".sh"))
            )
    if not user or user == "root":
        continue
    for script in scripts:
        read = subprocess.run(["runuser", "-u", user, "--", "test", "-r", script], check=False)
        if read.returncode != 0:
            print(f"{user} cannot read {script}", file=sys.stderr)
            failed = True
            continue
        if script.endswith(".py"):
            parsed = subprocess.run(
                [
                    "runuser",
                    "-u",
                    user,
                    "--",
                    "python3",
                    "-c",
                    "import ast,sys; ast.parse(open(sys.argv[1]).read())",
                    script,
                ],
                check=False,
            )
            if parsed.returncode != 0:
                print(f"{user} cannot parse {script}", file=sys.stderr)
                failed = True
if failed:
    sys.exit(1)
PY
# No systemd in this container, so nothing enables the boot unit or the
# reconcile timer. This does not cover that install order. It does check the
# boot job's first run: no mode file must not write one or load air-gap.
mkdir -p /tmp/wingman-empty
WINGMAN_STATE_DIR=/tmp/wingman-empty WINGMAN_IPTABLES_RESTORE=1 python3 /opt/wingman/scripts/jobs.py network-boot
if [[ -e /tmp/wingman-empty/network-mode.json ]]; then
  echo "A boot with no mode file wrote network-mode.json." >&2
  exit 1
fi
EOS
