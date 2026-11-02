#!/usr/bin/env bash
# One-command install. The browser wizard and this script both call lib.setup.
# --version TAG clones that tag or branch before install, so a candidate can be
# tried before it is merged to main.
set -euo pipefail

REF=""
DEB=""
ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --deb)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Give a package file after --deb." >&2
        exit 1
      fi
      DEB="$2"
      shift 2
      ;;
    --deb=*)
      DEB="${1#--deb=}"
      if [[ -z "${DEB}" ]]; then
        echo "Give a package file after --deb." >&2
        exit 1
      fi
      shift
      ;;
    --version)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Give a tag or branch after --version." >&2
        exit 1
      fi
      REF="$2"
      shift 2
      ;;
    --version=*)
      REF="${1#--version=}"
      if [[ -z "${REF}" ]]; then
        echo "Give a tag or branch after --version." >&2
        exit 1
      fi
      shift
      ;;
    *)
      ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ -n "${REF}" ]]; then
  case "${REF}" in
    *..* | -* | *[!A-Za-z0-9._/-]*)
      echo "That tag or branch name is not allowed." >&2
      exit 1
      ;;
  esac
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash install.sh" >&2
  exit 1
fi

if [[ -n "${DEB}" ]]; then
  if [[ ! -f "${DEB}" ]]; then
    echo "That package file was not found." >&2
    exit 1
  fi
  apt-get install -y "${DEB}"
  exit 0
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

CLEAN_SOURCE=""
cleanup_install() {
  if [[ -n "${CLEAN_SOURCE}" && -d "${CLEAN_SOURCE}" ]]; then
    rm -rf "${CLEAN_SOURCE}"
  fi
}
trap cleanup_install EXIT

if [[ -n "${REF}" || ! -f "${SOURCE}/lib/setup.py" ]]; then
  CLEAN_SOURCE="$(mktemp -d)"
  SOURCE="${CLEAN_SOURCE}"
  repo="${WINGMAN_REPO:-https://github.com/MontarxDev/wingman.git}"
  if [[ -n "${REF}" ]]; then
    git clone --depth 1 --branch "${REF}" "${repo}" "${SOURCE}"
    # A branch is how this pull request is installed. A tag must be signed.
    if git -C "${SOURCE}" rev-parse "refs/tags/${REF}^{commit}" >/dev/null 2>&1; then
      if ! git -C "${SOURCE}" verify-tag "${REF}" >/dev/null 2>&1; then
        echo "Refusing unsigned tag ${REF}." >&2
        exit 1
      fi
      echo "Verified the signature on ${REF}."
    else
      echo "Using branch ${REF}. Branches are not signed."
    fi
  else
    git clone --depth 1 "${repo}" "${SOURCE}"
  fi
fi

install -d /opt/wingman
tar -C "${SOURCE}" --exclude .git --exclude dist --exclude tests -cf - . | tar --no-same-owner -C /opt/wingman -xf -
chown -R root:root /opt/wingman
chmod -R go-w /opt/wingman
install -m 0755 "${SOURCE}/bin/wingman" /usr/local/bin/wingman
install -m 0755 "${SOURCE}/bin/localdesk" /usr/local/bin/localdesk
export WINGMAN_ROOT=/opt/wingman
export PYTHONPATH=/opt/wingman
# The checkout is often the cwd. Python would import ./lib ahead of
# /opt/wingman and stage wheels into the checkout. -P ignores the cwd.
cd /opt/wingman
python3 -P -c 'from lib.compat import migrate; migrate()'
exec python3 -P -m lib.cli install "${ARGS[@]}"
