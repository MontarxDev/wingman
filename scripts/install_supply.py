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
try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass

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
    """Install an executable without writing a file that is currently running.

    Opening /usr/local/bin/runsc for write while gVisor is in use raises
    errno 26 (text file busy). The same bytes are left untouched. A changed
    file is written beside it and renamed into place.
    """
    try:
        if path.is_file() and hashlib.sha256(path.read_bytes()).digest() == hashlib.sha256(payload).digest():
            return
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_bytes(payload)
    temporary.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    os.replace(temporary, path)


def install_payload(name: str, kind: str, payload: bytes, dest: Path, *, sha256: str = "") -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if kind == "binary":
        _write_exec(dest / name, payload)
    elif kind == "bz2":
        import bz2

        _write_exec(dest / name, bz2.decompress(payload))
    elif kind in {"tar.gz", "tar.bz2"}:
        import io

        mode = "r:gz" if kind == "tar.gz" else "r:bz2"
        archive = tarfile.open(fileobj=io.BytesIO(payload), mode=mode)
        member = next((item for item in archive.getmembers() if item.isfile() and item.name.endswith(name)), None)
        if member is None:
            member = next((item for item in archive.getmembers() if item.isfile() and Path(item.name).name == name), None)
        if member is None and name == "gvisor":
            _extract_gvisor(archive, dest)
        else:
            if member is None:
                raise ValueError(f"{name} was not inside the archive")
            extracted = archive.extractfile(member)
            if extracted is None:
                raise ValueError(f"{name} could not be read")
            _write_exec(dest / name, extracted.read())
    else:
        raise ValueError(f"Unknown package kind {kind}")
    # verify_bytes has already accepted this digest. Record it so a later
    # air-gap re-run can tell a stale tool from the lock.
    if sha256:
        from lib.network import record_supply_digest

        record_supply_digest(name, sha256)


def _gvisor_target(name: str, dest: Path) -> Path | None:
    """Map one archive member onto the layout runsc expects.

    release-20261012.0 has runsc and containerd-shim-runsc-v1 at the archive
    root, and gvisor_sentry under gvisor-bin/. The runtime looks for
    /usr/local/bin/gvisor-bin/gvisor_sentry, so that directory is kept.
    Root names stay at dest. A member that tries to climb out is ignored.
    """
    if name.startswith("/"):
        return None
    parts = [part for part in Path(name).parts if part not in {"", "."}]
    if not parts or any(part == ".." for part in parts):
        return None
    if "gvisor-bin" in parts:
        relative = Path(*parts[parts.index("gvisor-bin") :])
        return dest / relative
    return dest / parts[-1]


def _extract_gvisor(archive: tarfile.TarFile, dest: Path) -> None:
    """Install root binaries and the nested sentry from the same archive."""
    for item in archive.getmembers():
        if not item.isfile() or item.issym() or item.islnk():
            continue
        target = _gvisor_target(item.name, dest)
        if target is None:
            continue
        extracted = archive.extractfile(item)
        if extracted is None:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_exec(target, extracted.read())
    # Older tarballs keep runsc under gvisor-bin/. Docker still calls /usr/local/bin/runsc.
    for name in ("runsc", "containerd-shim-runsc-v1"):
        nested = dest / "gvisor-bin" / name
        root_path = dest / name
        if nested.is_file() and not root_path.exists():
            _write_exec(root_path, nested.read_bytes())
    if not (dest / "runsc").is_file():
        raise ValueError("The gVisor archive did not contain runsc.")


def installed_names(row: dict) -> tuple[str, ...]:
    """Files this row leaves in /usr/local/bin. gVisor extracts runsc, not a file named gvisor."""
    if row["name"] == "gvisor":
        return ("runsc",)
    return (row["name"],)


def supply_ready(rows: list[dict], dest: Path) -> bool:
    """True when every pinned tool is installed and its recorded sha256 is the lock's."""
    from lib.network import supply_rows_match

    return supply_rows_match(rows, dest)


def install_rows(rows: list[dict], dest: Path, fetch, *, closed: bool) -> None:
    """Download each row. An air-gapped server reuses the local files or stops first."""
    if closed:
        if supply_ready(rows, dest):
            print("Pinned supply tools are already installed. Nothing was downloaded.", flush=True)
            return
        from lib.network import UPDATES_WINDOW

        raise SystemExit(UPDATES_WINDOW)
    for row in rows:
        print(f"Downloading {row['name']}", flush=True)
        payload = fetch(row["url"])
        verify_bytes(payload, row["sha256"])
        install_payload(row["name"], row["kind"], payload, dest, sha256=row["sha256"])
        print(f"Installed {row['name']}", flush=True)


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
        print("Skipping pinned supply tools.", flush=True)
        return
    from lib.network import enforced_airgap

    rows = parse_lock(LOCK.read_text())
    state = Path(os.environ.get("WINGMAN_STATE_DIR") or "/etc/wingman")
    install_rows(rows, DEST, download, closed=enforced_airgap(state))
    runsc = DEST / "runsc"
    if runsc.exists():
        changed = register_gvisor(runsc, Path("/etc/docker/daemon.json"))
        if env_get("WINGMAN_SKIP_DOCKER_RESTART") == "1":
            print("gVisor runtime registered. Docker was not restarted.", flush=True)
        elif changed:
            print("gVisor runtime registered and Docker was restarted.", flush=True)
        else:
            print("gVisor runtime was already registered.", flush=True)


if __name__ == "__main__":
    main()
