"""Wheels fetched on the host and copied into an image build.

Compose on Docker 29 with buildx refuses `network: host` unless the build is
started as `docker buildx build --network host --allow network.host`. The
image build therefore does not use the network. These wheels are the copies
the Dockerfile installs with `--no-index`.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

CODE_RUNNER_REQUIREMENTS = (
    "pandas==3.0.6",
    "matplotlib==3.11.2",
    "openpyxl==3.1.5",
    "python-docx==1.2.0",
    "python-pptx==1.0.2",
    "defusedxml==0.7.1",
)


def wheel_platforms() -> list[str]:
    machine = os.uname().machine.lower()
    if machine in {"x86_64", "amd64"}:
        arch = "x86_64"
    elif machine in {"aarch64", "arm64"}:
        arch = "aarch64"
    else:
        raise RuntimeError(f"Cannot choose a wheel platform for {machine}.")
    return [
        f"manylinux2014_{arch}",
        f"manylinux_2_17_{arch}",
        f"manylinux_2_28_{arch}",
        f"manylinux_2_34_{arch}",
    ]


def download_command(pip: list[str], dest: Path, requirements: list[str]) -> list[str]:
    command = [
        *pip,
        "download",
        "--disable-pip-version-check",
        "--dest",
        str(dest),
        "--only-binary=:all:",
        "--python-version",
        "312",
        "--implementation",
        "cp",
        "--abi",
        "cp312",
        "--abi",
        "abi3",
    ]
    for name in wheel_platforms():
        command.extend(["--platform", name])
    command.extend(requirements)
    return command


def _pip_argv() -> list[str]:
    pip = [sys.executable, "-m", "pip"]
    probe = subprocess.run([*pip, "--version"], capture_output=True, text=True, check=False)
    if probe.returncode == 0:
        return pip
    folder = Path(tempfile.mkdtemp(prefix="wingman-pip-"))
    subprocess.run([sys.executable, "-m", "venv", str(folder)], check=True)
    return [str(folder / "bin" / "pip")]


def ensure_wheels(dest: Path, requirements: list[str], stamp: str, run=None) -> None:
    """Download when the stamp is missing. A later install with the same stamp does nothing."""
    dest.mkdir(parents=True, exist_ok=True)
    marker = dest / ".complete"
    if marker.is_file() and marker.read_text() == stamp and any(dest.glob("*.whl")):
        return
    invoke = run or subprocess.run
    command = download_command(_pip_argv() if run is None else [sys.executable, "-m", "pip"], dest, requirements)
    completed = invoke(command, check=False)
    code = getattr(completed, "returncode", 0)
    if code != 0:
        raise RuntimeError(f"Could not download wheels for the image build ({code}).")
    marker.write_text(stamp)


def buildx_host_argv(dockerfile: Path, context: Path, tag: str, build_args: list[tuple[str, str]] | None = None) -> list[str]:
    """The command Compose will not run for us.

    Docker 29 bake rejects `network: host` in the compose file. COMPOSE_BAKE=false
    does not lift that. An image that still has to reach the network is built
    before compose, with the privilege named on the command line.
    """
    command = [
        "docker",
        "buildx",
        "build",
        "--network",
        "host",
        "--allow",
        "network.host",
        "--load",
        "-f",
        str(dockerfile),
        "-t",
        tag,
    ]
    for key, value in build_args or []:
        command.extend(["--build-arg", f"{key}={value}"])
    command.append(str(context))
    return command
