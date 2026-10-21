#!/usr/bin/env bash
# One-command install. The browser wizard and this script both call lib.setup.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash install.sh" >&2
  exit 1
fi

SOURCE=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ ! -f "${SOURCE}/lib/setup.py" ]]; then
  SOURCE="/tmp/localdesk-src"
  rm -rf "${SOURCE}"
  git clone --depth 1 "${LOCALDESK_REPO:-https://github.com/MontarxDev/localdesk-ai.git}" "${SOURCE}"
fi

install -d /opt/localdesk
tar -C "${SOURCE}" --exclude .git --exclude dist --exclude tests -cf - . | tar -C /opt/localdesk -xf -
install -m 0755 "${SOURCE}/bin/localdesk" /usr/local/bin/localdesk
export LOCALDESK_ROOT=/opt/localdesk
export PYTHONPATH=/opt/localdesk
exec python3 -m lib.cli install "$@"
