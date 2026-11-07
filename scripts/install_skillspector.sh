#!/usr/bin/env bash
# Offline install of the locked SkillSpector wheelhouse.
# This script does not download. scripts/prepare_skillspector_wheelhouse.sh
# is the separate online step, and it fetches only the pinned scanner wheel.
# An older venv is left untouched until the new one is ready. python -m venv
# --copies on an rc7 venv, whose python is a symlink to /usr/bin/python3,
# fails with "are the same file" and does not replace that venv.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIN="${ROOT}/supply/skillspector.pin"
LOCK="${ROOT}/supply/skillspector.lock.json"
VENV="${WINGMAN_SKILLSPECTOR_VENV:-/opt/wingman/skillspector-venv}"
HOUSE="${WINGMAN_SKILLSPECTOR_WHEELHOUSE:-}"

python3 - "$PIN" "$LOCK" "$VENV" "$HOUSE" "$ROOT" <<'PY'
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

pin_path, lock_path, venv, house_arg, root = sys.argv[1:]
sys.path.insert(0, root)
from lib.skillspector import WheelhouseError, child_wheelhouse, require_locked_wheelhouse

pin = json.loads(Path(pin_path).read_text())
lock_file = Path(lock_path)
if not lock_file.is_file():
    sys.stderr.write("The SkillSpector lock is required. Offline install does not resolve dependencies.\n")
    sys.exit(1)
lock = json.loads(lock_file.read_text())
house = Path(house_arg) if house_arg else child_wheelhouse(Path(root))
try:
    require_locked_wheelhouse(house, lock)
except WheelhouseError as exc:
    sys.stderr.write(f"{house}: {exc}\n")
    sys.exit(1)
wheel = house / pin["wheel"]
if hashlib.sha256(wheel.read_bytes()).hexdigest() != pin["sha256"]:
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
command = [
    str(pip),
    "install",
    "--disable-pip-version-check",
    "--no-index",
    "--find-links",
    str(house),
    "--only-binary=:all:",
    str(wheel),
]
subprocess.run(command, check=True, env={**os.environ, "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"})


def distribution_version(tree: Path) -> str:
    """Read the installed Version field. Do not execute the scanner CLI."""
    libs = list((tree / "lib").glob("python*/site-packages"))
    if len(libs) != 1:
        sys.stderr.write("SkillSpector site-packages was not found.\n")
        sys.exit(1)
    metas = list(libs[0].glob("skillspector-*.dist-info/METADATA"))
    if len(metas) != 1:
        sys.stderr.write("SkillSpector distribution metadata was not found.\n")
        sys.exit(1)
    for line in metas[0].read_text(encoding="utf-8").splitlines():
        if line.startswith("Version:"):
            return line.split(":", 1)[1].strip()
    sys.stderr.write("SkillSpector distribution metadata has no version.\n")
    sys.exit(1)


def require_pinned_version(tree: Path) -> None:
    if distribution_version(tree) != pin["version"]:
        discard(tree)
        sys.stderr.write("SkillSpector distribution version does not match the pin.\n")
        sys.exit(1)


require_pinned_version(staging)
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
shebang = installed.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
if not shebang or not shebang[0].startswith("#!") or str(venv_path) not in shebang[0]:
    broken = Path(str(venv_path) + ".broken")
    discard(broken)
    if venv_path.exists() or venv_path.is_symlink():
        venv_path.rename(broken)
    if previous.exists() or previous.is_symlink():
        previous.rename(venv_path)
    discard(broken)
    sys.stderr.write("SkillSpector launcher does not point at the installed venv.\n")
    sys.exit(1)
if distribution_version(venv_path) != pin["version"]:
    broken = Path(str(venv_path) + ".broken")
    discard(broken)
    if venv_path.exists() or venv_path.is_symlink():
        venv_path.rename(broken)
    if previous.exists() or previous.is_symlink():
        previous.rename(venv_path)
    discard(broken)
    sys.stderr.write("SkillSpector distribution version does not match the pin.\n")
    sys.exit(1)
discard(previous)
print(venv_path / "bin" / "skillspector")
PY
