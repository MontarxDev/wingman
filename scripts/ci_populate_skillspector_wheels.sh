#!/usr/bin/env bash
# Populate supply/wheels for CI from supply/skillspector.lock.json.
# Each group is fetched with:
#   pip download --require-hashes --only-binary=:all: --no-deps
# for CPython 3.12 on the locked manylinux / py3 tags. The pin wheel comes
# from its recorded URL. The lock is not rewritten. The installer still
# stages through stage_locked_wheelhouse(); this script only fills the
# checkout the tests and image build copy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

python3 - <<'PY'
import json
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(".").resolve()
lock = json.loads((root / "supply" / "skillspector.lock.json").read_text())
pin = json.loads((root / "supply" / "skillspector.pin").read_text())
dest = root / "supply" / "wheels"
dest.mkdir(parents=True, exist_ok=True)
wheels = lock.get("wheels")
if not isinstance(wheels, list) or len(wheels) != 66:
    raise SystemExit(f"The SkillSpector lock does not list 66 wheels ({len(wheels) if isinstance(wheels, list) else 0}).")


def selector(filename: str) -> tuple:
    """Pip platform flags that select this locked filename on CPython 3.12."""
    python_tag, abi_tag, platform = filename[:-4].split("-")[-3:]
    if python_tag.startswith("py") or abi_tag == "none":
        return ("py", "none", ("any",))
    if abi_tag == "abi3":
        return ("cp", "abi3", tuple(platform.split(".")))
    return ("cp", abi_tag, tuple(platform.split(".")))


groups: dict[tuple, list[str]] = {}
for item in wheels:
    filename = str(item["filename"])
    digest = str(item["sha256"])
    if filename == pin.get("wheel"):
        if digest != pin.get("sha256") or not str(pin.get("url") or "").startswith("https://"):
            raise SystemExit("The SkillSpector pin does not match the locked wheel.")
        line = f"{item['name']} @ {pin['url']} --hash=sha256:{digest}"
    else:
        line = f"{item['name']}=={item['version']} --hash=sha256:{digest}"
    groups.setdefault(selector(filename), []).append(line)

for (implementation, abi, platforms), lines in groups.items():
    with tempfile.NamedTemporaryFile("w", prefix="wm-wheels-", suffix=".txt", delete=False) as handle:
        handle.write("\n".join(lines) + "\n")
        requirements = handle.name
    command = [
        sys.executable,
        "-m",
        "pip",
        "download",
        "--require-hashes",
        "--only-binary=:all:",
        "--no-deps",
        "--disable-pip-version-check",
        "--python-version",
        "312",
        "--implementation",
        implementation,
        "--abi",
        abi,
    ]
    for platform in platforms:
        command.extend(["--platform", platform])
    command.extend(["--dest", str(dest), "-r", requirements])
    subprocess.run(command, check=True)
PY

bash "${ROOT}/scripts/preflight_skillspector_wheelhouse.sh"
