#!/usr/bin/env bash
# One-command install. The browser wizard and this script both call lib.setup.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash install.sh" >&2
  exit 1
fi

promote_wingman_env() {
  local key suffix new
  while IFS= read -r key; do
    case "${key}" in
      LOCALDESK_*)
        suffix="${key#LOCALDESK_}"
        new="WINGMAN_${suffix}"
        if [[ -z "${!new:-}" ]]; then
          printf 'warning: %s is deprecated; set %s instead\n' "${key}" "${new}" >&2
          export "${new}=${!key}"
        fi
        ;;
    esac
  done < <(compgen -e)
}
promote_wingman_env

SOURCE=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ ! -f "${SOURCE}/lib/setup.py" ]]; then
  SOURCE="/tmp/wingman-src"
  rm -rf "${SOURCE}"
  git clone --depth 1 "${WINGMAN_REPO:-https://github.com/MontarxDev/localdesk-ai.git}" "${SOURCE}"
fi

install -d /opt/wingman
tar -C "${SOURCE}" --exclude .git --exclude dist --exclude tests -cf - . | tar -C /opt/wingman -xf -
install -m 0755 "${SOURCE}/bin/wingman" /usr/local/bin/wingman
install -m 0755 "${SOURCE}/bin/localdesk" /usr/local/bin/localdesk
export WINGMAN_ROOT=/opt/wingman
export PYTHONPATH=/opt/wingman
python3 -c 'from lib.compat import migrate; migrate()'
exec python3 -m lib.cli install "$@"
