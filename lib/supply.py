"""Lockfile checks, update briefing, and encrypted backups."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "supply" / "images.lock.json"


def load_lock(path: Path | None = None) -> dict:
    return json.loads((path or LOCK).read_text())


def reference_parts(reference: str) -> tuple[str, str]:
    if "@sha256:" not in reference:
        raise ValueError(f"{reference} is not pinned by digest")
    image, digest = reference.split("@", 1)
    if image.endswith(":latest") or ":latest@" in reference or digest == "sha256:" or "latest" in image.split(":")[-1]:
        raise ValueError(f"Refusing a floating tag in {reference}")
    if not digest.startswith("sha256:") or len(digest) != len("sha256:") + 64:
        raise ValueError(f"Bad digest on {reference}")
    return image, digest


def assert_versions_match_lock(versions: dict[str, str], lock: dict | None = None) -> None:
    lock = lock or load_lock()
    for row in lock["images"]:
        pinned = versions.get(row["id"])
        if pinned != row["reference"]:
            raise ValueError(f"{row['id']} does not match the lockfile")
        reference_parts(row["reference"])


def version_at_least(found: str, minimum: str) -> bool:
    def parts(value: str) -> list[int]:
        cleaned = value.split("@", 1)[0].split(":")[-1]
        cleaned = cleaned[1:] if cleaned.startswith("v") else cleaned
        numbers = []
        for piece in cleaned.replace("-", ".").split("."):
            digits = "".join(ch for ch in piece if ch.isdigit())
            if not digits:
                break
            numbers.append(int(digits))
        return numbers or [0]

    left, right = parts(found), parts(minimum)
    width = max(len(left), len(right))
    return (left + [0] * width)[:width] >= (right + [0] * width)[:width]


def assert_minimums(lock: dict | None = None) -> None:
    lock = lock or load_lock()
    for row in lock["images"]:
        if not version_at_least(row["reference"], row["min"]):
            raise ValueError(f"{row['id']} {row['reference']} is older than {row['min']}")


def update_briefing(lock: dict | None = None) -> str:
    lock = lock or load_lock()
    lines = [
        f"Pinned images checked {lock.get('verified', '')}.",
        "This does not float to a latest tag. A backup runs first.",
        "Type yes to back up and apply these versions.",
        "",
    ]
    lines.append("ClamAV runs from the Ubuntu packages. Its container image is not started.")
    for row in lock["images"]:
        if row.get("enabled") is False:
            continue
        lines.append(f"- {row['id']}: {row['reference']}")
        if row.get("changelog"):
            lines.append(f"  notes: {row['changelog']}")
        if row.get("advisory"):
            lines.append(f"  advisories: {row['advisory']}")
    lines.append("")
    lines.append("Unsigned images must match this digest. A weekly scan records vulnerabilities.")
    lines.append("Container images are not updated by unattended-upgrades. Watchtower is not used.")
    return "\n".join(lines) + "\n"


def confirm_update(answer: str) -> bool:
    return answer.strip().lower() == "yes"


_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def parse_registry_digest(raw: str) -> str:
    """Read the manifest-list digest from `docker buildx imagetools` JSON or a bare sha256 line."""
    text = raw.strip()
    if _DIGEST.fullmatch(text):
        return text
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Could not read a registry digest") from exc
    if isinstance(payload, dict):
        for key in ("digest", "Digest"):
            digest = payload.get(key)
            if isinstance(digest, str) and _DIGEST.fullmatch(digest):
                return digest
        manifest = payload.get("Manifest") or payload.get("manifest")
        if isinstance(manifest, dict):
            for key in ("digest", "Digest"):
                digest = manifest.get(key)
                if isinstance(digest, str) and _DIGEST.fullmatch(digest):
                    return digest
    raise ValueError("Could not read a registry digest")


def assert_registry_digest(reference: str, observed: str) -> None:
    _image, expected = reference_parts(reference)
    found = parse_registry_digest(observed)
    if found != expected:
        raise ValueError(f"{reference} registry digest {found} does not match the lock {expected}")


def _docker_manifest_digest(tag: str) -> str:
    completed = subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", "--format", "{{json .Manifest}}", tag],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode == 0 and completed.stdout.strip():
        return completed.stdout
    raise RuntimeError(
        f"Could not read the registry digest for {tag}: {completed.stderr.strip() or 'docker buildx imagetools failed'}"
    )


def cosign_verify(reference: str, run=None) -> None:
    """Check a publisher signature. Unsigned pins use digest comparison instead."""
    if run is None:
        cosign = shutil.which("cosign")
        if not cosign:
            raise RuntimeError("cosign is not installed, so a signed image cannot be checked")

        def run(command: list[str]) -> None:
            subprocess.run(command, check=True)

        run([cosign, "verify", reference])
        return
    run(["cosign", "verify", reference])


def verify_live_digests(lock: dict | None = None, inspect=None, cosign_run=None) -> None:
    """Refuse the update when a tag's registry digest moved, or a required cosign check fails."""
    lock = lock or load_lock()
    if inspect is None:
        if shutil.which("docker") is None:
            raise RuntimeError("docker is required to confirm image digests before an update")
        inspect = _docker_manifest_digest
    for row in lock["images"]:
        if row.get("enabled") is False:
            continue
        image, _digest = reference_parts(row["reference"])
        assert_registry_digest(row["reference"], inspect(image))
        if row.get("signature") == "cosign":
            cosign_verify(row["reference"], cosign_run)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def restic_environment(repository: Path, password: str) -> dict:
    """Give restic a writable home. A systemd oneshot does not set HOME."""
    env = os.environ.copy()
    home = repository.parent / "home"
    home.mkdir(parents=True, exist_ok=True)
    cache = home / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home, 0o700)
    except OSError:
        pass
    env["HOME"] = str(home)
    env["XDG_CACHE_HOME"] = str(cache)
    env["RESTIC_CACHE_DIR"] = str(home / "restic")
    env["RESTIC_REPOSITORY"] = str(repository)
    env["RESTIC_PASSWORD"] = password
    return env


def restic_backup(paths: list[Path], repository: Path, password: str, log=print) -> None:
    restic = shutil.which("restic")
    if not restic:
        raise RuntimeError("restic is not installed, so the encrypted backup cannot run.")
    if not password:
        raise RuntimeError("RESTIC_PASSWORD is missing.")
    repository.mkdir(parents=True, exist_ok=True)
    os.chmod(repository, 0o700)
    env = restic_environment(repository, password)
    probe = subprocess.run([restic, "snapshots"], cwd=str(repository), env=env, capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        subprocess.run([restic, "init"], cwd=str(repository), env=env, check=True)
    command = [restic, "backup", "--tag", "localdesk", *[str(path) for path in paths if path.exists()]]
    log("restic backup (the password is not printed)")
    subprocess.run(command, env=env, check=True)
