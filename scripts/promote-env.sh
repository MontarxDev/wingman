#!/usr/bin/env bash
# Copy deprecated LOCALDESK_* names onto WINGMAN_* when the new name is unset.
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
