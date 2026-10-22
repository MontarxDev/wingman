#!/usr/bin/env python3
"""Install pinned host tools after checking SHA-256. Refuses a floating URL."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import tarfile
import urllib.request
from pathlib import Path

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
        for item in archive.getmembers():
            if item.isfile() and Path(item.name).name in {"runsc", "containerd-shim-runsc-v1"}:
                extracted = archive.extractfile(item)
                if extracted is None:
                    continue
                _write_exec(dest / Path(item.name).name, extracted.read())
        return
    if member is None:
        raise ValueError(f"{name} was not inside the archive")
    extracted = archive.extractfile(member)
    if extracted is None:
        raise ValueError(f"{name} could not be read")
    _write_exec(dest / name, extracted.read())


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "localdesk-supply"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("Supply tools are installed as root.")
    if os.environ.get("LOCALDESK_SKIP_SUPPLY") == "1":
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
        import subprocess

        subprocess.run([str(runsc), "install"], check=False)
        print("gVisor runtime registered. Restart Docker if containers were already running.")


if __name__ == "__main__":
    main()
