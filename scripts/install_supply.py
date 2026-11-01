#!/usr/bin/env python3
"""Install pinned host tools after checking SHA-256. Refuses a floating URL."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.compat import env_get

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "supply" / "binaries.lock"
DEST = Path("/usr/local/bin")


def parse_lock(text: str) -> list[dict[str, str]]:
    rows = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, digest, url, kind = line.split()
        if url.endswith("/latest") or ":latest" in url or name == "latest":
            raise ValueError(f"Refusing a floating download for {name}")
        if len(digest) != 64:
            raise ValueError(f"{name} is missing a SHA-256")
        rows.append({"name": name, "sha256": digest, "url": url, "kind": kind})
    return rows


def verify_bytes(payload: bytes, digest: str) -> None:
    actual = hashlib.sha256(payload).hexdigest()
    if actual != digest:
        raise ValueError(f"SHA-256 mismatch: expected {digest}, got {actual}")


def _write_exec(path: Path, payload: bytes) -> None:
    path.write_bytes(payload)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def install_payload(name: str, kind: str, payload: bytes, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if kind == "binary":
        _write_exec(dest / name, payload)
        return
    import bz2
    import io

    if kind == "bz2":
        blob = bz2.decompress(payload)
        _write_exec(dest / name, blob)
        return
    if kind == "tar.gz":
        archive = tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz")
    elif kind == "tar.bz2":
        archive = tarfile.open(fileobj=io.BytesIO(payload), mode="r:bz2")
    else:
        raise ValueError(f"Unknown package kind {kind}")
    member = next((item for item in archive.getmembers() if item.isfile() and item.name.endswith(name)), None)
    if member is None:
        member = next((item for item in archive.getmembers() if item.isfile() and Path(item.name).name == name), None)
    if member is None and name == "gvisor":
        _extract_gvisor(archive, dest)
        return
    if member is None:
        raise ValueError(f"{name} was not inside the archive")
    extracted = archive.extractfile(member)
    if extracted is None:
        raise ValueError(f"{name} could not be read")
    _write_exec(dest / name, extracted.read())


def _extract_gvisor(archive: tarfile.TarFile, dest: Path) -> None:
    """Install every binary from the release.

    release-20261012.0 puts them in gvisor-bin/ and no longer ships a top-level
    gvisor_sentry. Older tarballs still use the file names at the archive root.
    """
    files = [item for item in archive.getmembers() if item.isfile() and not item.issym() and not item.islnk()]
    bundled = [item for item in files if item.name.startswith("gvisor-bin/") or "/gvisor-bin/" in item.name]
    chosen = bundled or files
    wrote: list[str] = []
    for item in chosen:
        base = Path(item.name).name
        if not base or base.startswith(".") or ".." in Path(item.name).parts:
            continue
        extracted = archive.extractfile(item)
        if extracted is None:
            continue
        _write_exec(dest / base, extracted.read())
        wrote.append(base)
    if "runsc" not in wrote:
        raise ValueError("The gVisor archive did not contain runsc.")


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "wingman-supply"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def gvisor_daemon(existing: dict | None, runsc_path: str) -> dict:
    """Add runsc without dropping other runtimes, including NVIDIA."""
    data = dict(existing or {})
    runtimes = data.get("runtimes")
    runtimes = dict(runtimes) if isinstance(runtimes, dict) else {}
    runtimes["runsc"] = {"path": runsc_path, "runtimeArgs": ["--platform=systrap"]}
    data["runtimes"] = runtimes
    return data


def register_gvisor(runsc: Path, daemon_path: Path, restart=None) -> bool:
    """Merge runsc into daemon.json. Restart Docker only when the file changes."""
    existing_text = daemon_path.read_text() if daemon_path.is_file() else ""
    try:
        existing = json.loads(existing_text) if existing_text.strip() else {}
    except json.JSONDecodeError:
        existing = {}
    if not isinstance(existing, dict):
        existing = {}
    rendered = json.dumps(gvisor_daemon(existing, str(runsc)), indent=2) + "\n"
    if rendered == existing_text:
        return False
    daemon_path.parent.mkdir(parents=True, exist_ok=True)
    daemon_path.write_text(rendered)
    if env_get("WINGMAN_SKIP_DOCKER_RESTART") == "1":
        return True
    if restart is not None:
        restart()
        return True
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "restart", "docker"], check=False)
    else:
        subprocess.run(["service", "docker", "restart"], check=False)
    return True


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("Supply tools are installed as root.")
    if env_get("WINGMAN_SKIP_SUPPLY") == "1":
        print("Skipping pinned supply tools.")
        return
    for row in parse_lock(LOCK.read_text()):
        print(f"Downloading {row['name']}")
        payload = download(row["url"])
        verify_bytes(payload, row["sha256"])
        install_payload(row["name"], row["kind"], payload, DEST)
        print(f"Installed {row['name']}")
    runsc = DEST / "runsc"
    if runsc.exists():
        changed = register_gvisor(runsc, Path("/etc/docker/daemon.json"))
        if env_get("WINGMAN_SKIP_DOCKER_RESTART") == "1":
            print("gVisor runtime registered. Docker was not restarted.")
        elif changed:
            print("gVisor runtime registered and Docker was restarted.")
        else:
            print("gVisor runtime was already registered.")


if __name__ == "__main__":
    main()
