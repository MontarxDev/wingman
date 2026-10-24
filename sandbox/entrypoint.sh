#!/bin/sh
# Start the code runner without the upstream entrypoint.
# That script exits when iptables fails, and this container is not given
# the capability that would let a process undo a firewall rule. The sandbox
# network is internal, so there is no route to the office network.
set -eu
if [ -n "${OPEN_TERMINAL_API_KEY_FILE:-}" ] && [ -z "${OPEN_TERMINAL_API_KEY:-}" ] && [ -r "${OPEN_TERMINAL_API_KEY_FILE}" ]; then
  IFS= read -r OPEN_TERMINAL_API_KEY < "${OPEN_TERMINAL_API_KEY_FILE}"
  export OPEN_TERMINAL_API_KEY
fi
exec open-terminal "$@"
