#!/usr/bin/env bash
# Static check used before a VM install. A read-only service must not bind a
# file inside a read-only parent: runc cannot create that mountpoint.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
python3 -c 'from lib.compose_mounts import assert_readonly_binds; assert_readonly_binds()'
