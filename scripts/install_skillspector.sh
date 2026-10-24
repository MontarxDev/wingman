#!/usr/bin/env bash
# Install the pinned SkillSpector wheel after checking its sha256.
# The scanner runs later with --no-llm inside a network namespace.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIN="${ROOT}/supply/skillspector.pin"
VENV="${WINGMAN_SKILLSPECTOR_VENV:-/opt/wingman/skillspector-venv}"
WHEEL="${WINGMAN_SKILLSPECTOR_WHEEL:-}"

python3 - "$PIN" "$WHEEL" "$VENV" <<'PY'
import hashlib
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

pin_path, wheel_arg, venv = sys.argv[1:]
pin = json.loads(Path(pin_path).read_text())
expected = pin["sha256"]
wheel = Path(wheel_arg) if wheel_arg else Path("/tmp") / pin["wheel"]
if wheel_arg == "" and not wheel.is_file():
    urllib.request.urlretrieve(pin["url"], wheel)
digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
if digest != expected:
    sys.stderr.write("SkillSpector wheel hash does not match the pin.\n")
    sys.exit(1)
venv_path = Path(venv)
subprocess.run([sys.executable, "-m", "venv", "--copies", str(venv_path)], check=True)
pip = venv_path / "bin" / "pip"
subprocess.run([str(pip), "install", "--disable-pip-version-check", str(wheel)], check=True)
binary = venv_path / "bin" / "skillspector"
version = subprocess.run([str(binary), "--version"], check=True, capture_output=True, text=True)
if pin["version"] not in version.stdout:
    sys.stderr.write("SkillSpector version does not match the pin.\n")
    sys.exit(1)
print(binary)
PY
