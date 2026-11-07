#!/usr/bin/env bash
# Install the pinned SkillSpector wheel after checking its sha256.
# The scanner runs later with --no-llm inside a network namespace.
# An older venv is left untouched until the new one is ready. python -m venv
# --copies on an rc7 venv, whose python is a symlink to /usr/bin/python3,
# fails with "are the same file" and does not replace that venv.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIN="${ROOT}/supply/skillspector.pin"
VENV="${WINGMAN_SKILLSPECTOR_VENV:-/opt/wingman/skillspector-venv}"
WHEEL="${WINGMAN_SKILLSPECTOR_WHEEL:-}"

python3 - "$PIN" "$WHEEL" "$VENV" <<'PY'
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

pin_path, wheel_arg, venv = sys.argv[1:]
pin = json.loads(Path(pin_path).read_text())
expected = pin["sha256"]
wheel = Path(wheel_arg) if wheel_arg else Path("/tmp") / pin["wheel"]
if wheel_arg == "" and not wheel.is_file():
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
digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
if digest != expected:
    sys.stderr.write("SkillSpector wheel hash does not match the pin.\n")
    sys.exit(1)


def discard(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        path.unlink()
    else:
        shutil.rmtree(path)


venv_path = Path(venv)
venv_path.parent.mkdir(parents=True, exist_ok=True)
staging = Path(str(venv_path) + ".new")
previous = Path(str(venv_path) + ".old")
discard(staging)
subprocess.run([sys.executable, "-m", "venv", "--copies", str(staging)], check=True)
pip = staging / "bin" / "pip"
command = [str(pip), "install", "--disable-pip-version-check"]


def offline_artifact(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(".whl") or name.endswith(".tar.gz") or name.endswith(".zip")


links = [path for path in wheel.parent.iterdir() if path != wheel and offline_artifact(path)]
if links:
    lock_path = Path(pin_path).with_name("skillspector.lock.json")
    if lock_path.is_file():
        lock = json.loads(lock_path.read_text())
        for item in lock["wheels"]:
            staged = wheel.parent / item["filename"]
            if not staged.is_file():
                sys.stderr.write(
                    "Pinned wheelhouse is missing "
                    + item["filename"]
                    + ". Place the locked wheels next to the SkillSpector wheel. pip is created by the venv and is not one of those wheels.\n"
                )
                sys.exit(1)
            digest = hashlib.sha256(staged.read_bytes()).hexdigest()
            if digest != item["sha256"]:
                sys.stderr.write("Pinned wheel hash does not match the lock: " + item["filename"] + ".\n")
                sys.exit(1)
    command.extend(["--no-index", "--find-links", str(wheel.parent)])
command.append(str(wheel))
subprocess.run(command, check=True)
binary = staging / "bin" / "skillspector"
version = subprocess.run([str(binary), "--version"], check=True, capture_output=True, text=True)
if pin["version"] not in version.stdout:
    discard(staging)
    sys.stderr.write("SkillSpector version does not match the pin.\n")
    sys.exit(1)
discard(previous)
moved = False
if venv_path.exists() or venv_path.is_symlink():
    venv_path.rename(previous)
    moved = True
try:
    staging.rename(venv_path)
except Exception:
    if moved and not venv_path.exists() and previous.exists():
        previous.rename(venv_path)
    raise
# pip records the staging path in shebangs. Point those at the final directory.
# Lengths differ, so this only rewrites small text scripts, not the copied Python.
old = str(staging).encode()
new = str(venv_path).encode()
targets = [venv_path / "pyvenv.cfg"]
bindir = venv_path / "bin"
if bindir.is_dir():
    targets.extend(path for path in bindir.iterdir() if path.is_file() and not path.is_symlink())
for path in targets:
    if path.stat().st_size > 1_000_000:
        continue
    data = path.read_bytes()
    if old not in data:
        continue
    script = data.startswith(b"#!") or path.name == "pyvenv.cfg" or path.name.lower().startswith("activate")
    if script:
        path.write_bytes(data.replace(old, new))
installed = venv_path / "bin" / "skillspector"
version = subprocess.run([str(installed), "--version"], check=False, capture_output=True, text=True)
if version.returncode != 0 or pin["version"] not in version.stdout:
    # Put the previous venv back. The new tree is incomplete.
    broken = Path(str(venv_path) + ".broken")
    discard(broken)
    if venv_path.exists() or venv_path.is_symlink():
        venv_path.rename(broken)
    if previous.exists() or previous.is_symlink():
        previous.rename(venv_path)
    discard(broken)
    sys.stderr.write(version.stderr or "SkillSpector version does not match the pin.\n")
    sys.exit(1)
discard(previous)
print(venv_path / "bin" / "skillspector")
PY
