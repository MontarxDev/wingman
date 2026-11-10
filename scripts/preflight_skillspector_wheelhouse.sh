#!/usr/bin/env bash
# Offline check of the locked SkillSpector wheelhouse.
# This does not download, call pip, or rewrite supply/skillspector.lock.json.
# scripts/prepare_skillspector_wheelhouse.sh is the separate online staging step.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
python3 - <<'PY'
import json
import sys
from pathlib import Path

from lib.skillspector import WheelhouseError, child_wheelhouse, docker_wheelhouse, offline_wheelhouse_preflight

root = Path(".").resolve()
lock = json.loads((root / "supply" / "skillspector.lock.json").read_text())
try:
    offline_wheelhouse_preflight(child_wheelhouse(root), lock, role="child")
    offline_wheelhouse_preflight(docker_wheelhouse(root), lock, role="docker-context")
except WheelhouseError as exc:
    sys.stderr.write(str(exc) + "\n")
    sys.exit(1)
print("locked wheelhouse ok")
PY
