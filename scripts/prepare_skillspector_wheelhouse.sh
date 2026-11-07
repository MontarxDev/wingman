#!/usr/bin/env bash
# Authorized online preparation. The image build does not run this script.
# It downloads only the one pinned SkillSpector wheel. It does not pip-resolve
# and it does not download the dependency closure. Those wheels must be the
# files named in supply/skillspector.lock.json.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIN="${ROOT}/supply/skillspector.pin"
HOUSE="${WINGMAN_SKILLSPECTOR_WHEELHOUSE:-${ROOT}/supply/wheels}"

python3 - "$PIN" "$HOUSE" <<'PY'
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

pin = json.loads(Path(sys.argv[1]).read_text())
house = Path(sys.argv[2])
house.mkdir(parents=True, exist_ok=True)
wheel = house / pin["wheel"]
if not wheel.is_file() or hashlib.sha256(wheel.read_bytes()).hexdigest() != pin["sha256"]:
    try:
        with urllib.request.urlopen(pin["url"], timeout=30) as response:
            wheel.write_bytes(response.read())
    except Exception as exc:
        sys.stderr.write(
            "SkillSpector download failed within 30 seconds. "
            "Open egress for github.com and release-assets.githubusercontent.com, "
            f"or place the wheel at {wheel}.\n{exc}\n"
        )
        sys.exit(1)
if hashlib.sha256(wheel.read_bytes()).hexdigest() != pin["sha256"]:
    sys.stderr.write("SkillSpector wheel hash does not match the pin.\n")
    sys.exit(1)
print(wheel)
PY
