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


def python_tag(version: tuple[int, int] | None = None) -> str:
    """CPython tag for a host. The image is always cp312; the venv is the host's."""
    major, minor = (sys.version_info.major, sys.version_info.minor) if version is None else version
    if major != 3 or not 10 <= minor <= 14:
        raise RuntimeError(f"SkillSpector on the host supports Python 3.10 through 3.14, not {major}.{minor}.")
    return f"cp{major}{minor}"


def wheel_supports(filename: str, tag: str) -> bool:
    """True when this wheel or sdist can be installed on tag (for example cp314)."""
    lowered = filename.lower()
    if lowered.endswith(".tar.gz") or lowered.endswith(".zip"):
        return True
    if not lowered.endswith(".whl"):
        return False
    pieces = filename[:-4].split("-")
    if len(pieces) < 5 or not tag.startswith("cp") or not tag[2:].isdigit():
        return False
    want = int(tag[2:])
    py_tags = pieces[-3].split(".")
    abi_tags = pieces[-2].split(".")
    for item in py_tags:
        if item == "py3":
            return True
        if item.startswith("py3") and item[2:].isdigit() and int(item[2:]) <= want:
            return True
        if item.startswith("cp") and item[2:].isdigit():
            have = int(item[2:])
            if "abi3" in abi_tags and have <= want:
                return True
            if have == want:
                return True
    return False


def download_command(
    pip: list[str],
    dest: Path,
    requirements: list[str],
    python_tag: str = "cp312",
    only_binary: bool = True,
) -> list[str]:
    """Cross-download for the image. Requires --only-binary=:all:."""
    version = python_tag[2:]
    command = [*pip, "download", "--disable-pip-version-check", "--dest", str(dest), "--only-binary=:all:"]
    if not only_binary:
        raise RuntimeError("An sdist download cannot set --python-version or --platform.")
    command.extend(
        [
            "--python-version",
            version,
            "--implementation",
            "cp",
            "--abi",
            python_tag,
            "--abi",
            "abi3",
        ]
    )
    for name in wheel_platforms():
        command.extend(["--platform", name])
    command.extend(requirements)
    return command


def host_download_command(pip: list[str], dest: Path, requirements: list[str], only_binary: bool = True) -> list[str]:
    """Download for the interpreter that is running pip. No --python-version or --platform.

    Those flags require --only-binary=:all:, so they cannot be used to fetch an
    sdist such as yara-python when the host is CPython 3.14 and no wheel exists.
    """
    command = [*pip, "download", "--disable-pip-version-check", "--dest", str(dest)]
    if only_binary:
        command.append("--only-binary=:all:")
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


def ensure_wheels(
    dest: Path,
    requirements: list[str],
    stamp: str,
    run=None,
    python_tag: str = "cp312",
    allow_sdist: bool = False,
) -> None:
    """Download when the stamp is missing. A later install with the same stamp does nothing.

    The image tag is cp312 and stays binary-only. The host wheelhouse uses the
    running interpreter, with no --python-version or --platform. A package with
    no wheel (yara-python on CPython 3.14) is downloaded as an sdist and built
    with pip wheel on the host.
    """
    dest.mkdir(parents=True, exist_ok=True)
    marker = dest / ".complete"
    full_stamp = f"{stamp}\n{python_tag}\n{'sdist' if allow_sdist else 'binary'}\n"
    if marker.is_file() and marker.read_text() == full_stamp and any(dest.glob("*.whl")):
        return
    invoke = run or subprocess.run
    pip = [sys.executable, "-m", "pip"] if run is not None else _pip_argv()
    if allow_sdist:
        command = host_download_command(pip, dest, requirements, only_binary=True)
    else:
        command = download_command(pip, dest, requirements, python_tag=python_tag, only_binary=True)
    completed = invoke(command, check=False)
    code = getattr(completed, "returncode", 0)
    if code != 0 and allow_sdist:
        fallback = host_download_command(pip, dest, [*requirements, "setuptools", "wheel", "cython"], only_binary=False)
        completed = invoke(fallback, check=False)
        code = getattr(completed, "returncode", 0)
    if code != 0:
        raise RuntimeError(f"Could not download wheels for {python_tag} ({code}).")
    if allow_sdist:
        for sdist in sorted(dest.glob("*.tar.gz")):
            built = invoke(
                [*pip, "wheel", "--no-deps", "--disable-pip-version-check", "--wheel-dir", str(dest), str(sdist)],
                check=False,
            )
            if getattr(built, "returncode", 0) != 0:
                raise RuntimeError(f"Could not build {sdist.name} for the host interpreter.")
    marker.write_text(full_stamp)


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
