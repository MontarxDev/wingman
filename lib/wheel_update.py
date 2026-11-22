"""Signed updates for the bundled SkillSpector wheelhouse.

The wheels shipped in the installer are the offline baseline. A newer set is
used only when an administrator has configured an https manifest and that
manifest's lock is signed by the pinned key. Nothing here is published. With
the manifest URL unset, no host is contacted.

The private signing key is not in this repository. The public key and its
fingerprint are supplied on the installed system.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from lib.skillspector import WheelhouseError, require_locked_wheelhouse

MANIFEST_ENV = "WINGMAN_SKILLSPECTOR_MANIFEST_URL"
FINGERPRINT_ENV = "WINGMAN_SKILLSPECTOR_UPDATE_FINGERPRINT"
INSTALL_BUDGET_SECONDS = 5.0
UPDATE_BUDGET_SECONDS = 30.0


class WheelUpdateError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def manifest_is_configured(env: dict | None = None) -> bool:
    return bool(_setting(MANIFEST_ENV, env))


def refresh_signed_wheelhouse(
    base: Path,
    log=lambda _message: None,
    *,
    fetcher=None,
    env: dict | None = None,
    apply: bool = True,
    rebuild=None,
    budget: float = INSTALL_BUDGET_SECONDS,
    snapshot_dir: Path | None = None,
) -> dict:
    """Check for a newer signed wheelhouse. A failed check keeps the files on disk.

    ``fetcher(url, timeout)`` returns bytes. The default fetcher is used only
    when a manifest URL is configured. A hash-wrong bundle is not handled here;
    the caller must reject that set before asking for an update.
    """
    result = {"applied": False, "available": False, "reason": "", "version": "", "digest": "", "snapshot": ""}
    try:
        outcome = _refresh(Path(base), fetcher, env, apply, rebuild, budget, snapshot_dir)
        result.update(outcome)
    except WheelUpdateError as exc:
        result["reason"] = exc.reason
    except (OSError, ValueError):
        result["reason"] = "The SkillSpector update check did not finish. The bundled wheelhouse stays."
    if result["reason"]:
        log(result["reason"])
    return result


def hold_wheelhouse(base: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    live = Path(base) / "supply" / "wheels"
    if live.is_dir():
        shutil.copytree(live, dest / "wheels", dirs_exist_ok=True)
    lock = Path(base) / "supply" / "skillspector.lock.json"
    if lock.is_file():
        shutil.copy2(lock, dest / "skillspector.lock.json")


def restore_wheel_snapshot(snapshot: str, base: Path) -> None:
    folder = Path(snapshot or "")
    wheels = folder / "wheels"
    if not wheels.is_dir():
        return
    live = Path(base) / "supply" / "wheels"
    if live.exists():
        shutil.rmtree(live)
    shutil.copytree(wheels, live)
    lock = folder / "skillspector.lock.json"
    if lock.is_file():
        target = Path(base) / "supply" / "skillspector.lock.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(lock, target)


def _refresh(base, fetcher, env, apply, rebuild, budget, snapshot_dir) -> dict:
    url = _setting(MANIFEST_ENV, env)
    if not url:
        raise WheelUpdateError("No SkillSpector manifest URL is set. The bundled wheelhouse stays.")
    manifest = _https(url, "The SkillSpector manifest URL is not https. The bundled wheelhouse stays.")
    key_path = base / "supply" / "skillspector-update.pub"
    fingerprint = _setting(FINGERPRINT_ENV, env)
    if not key_path.is_file() or not fingerprint:
        raise WheelUpdateError("No SkillSpector update key is configured. The bundled wheelhouse stays.")
    deadline = time.monotonic() + max(float(budget), 0.1)

    def fetch(target: str) -> bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        getter = fetcher or _urlopen_bytes
        try:
            return getter(target, remaining)
        except TimeoutError as exc:
            raise WheelUpdateError("The SkillSpector update check timed out. The bundled wheelhouse stays.") from exc
        except OSError as exc:
            raise WheelUpdateError("The SkillSpector update check did not finish. The bundled wheelhouse stays.") from exc

    try:
        payload = fetch(manifest)
    except WheelUpdateError:
        raise
    try:
        signature = fetch(manifest + ".asc")
    except WheelUpdateError as exc:
        if "did not finish" in exc.reason:
            raise WheelUpdateError("The SkillSpector update lock is unsigned. The bundled wheelhouse stays.") from exc
        raise
    verify_detached(payload, signature, key_path.read_bytes(), fingerprint)
    try:
        lock = json.loads(payload.decode())
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise WheelUpdateError("The signed SkillSpector lock could not be read. The bundled wheelhouse stays.") from exc
    version = _lock_version(lock)
    installed = _installed_version(base)
    if not installed:
        raise WheelUpdateError("The installed SkillSpector version is unknown. The bundled wheelhouse stays.")
    if _version_key(version) < _version_key(installed):
        raise WheelUpdateError("The signed SkillSpector lock is older than the installed set. The bundled wheelhouse stays.")
    if _version_key(version) == _version_key(installed):
        raise WheelUpdateError("The signed SkillSpector lock is not newer than the installed set. The bundled wheelhouse stays.")
    wheel_base = _https(
        str(lock.get("wheel_base") or ""),
        "The signed SkillSpector lock does not name an https wheel source. The bundled wheelhouse stays.",
    )
    _assert_tags_and_closure(lock)
    staging = Path(tempfile.mkdtemp(prefix="skillspector-update-"))
    moved = False
    try:
        for item in lock["wheels"]:
            filename = str(item["filename"])
            body = fetch(wheel_base.rstrip("/") + "/" + filename)
            expected = item.get("bytes")
            if isinstance(expected, int) and expected >= 0 and len(body) < expected:
                raise WheelUpdateError("The SkillSpector wheel download was truncated. The bundled wheelhouse stays.")
            (staging / filename).write_bytes(body)
        try:
            require_locked_wheelhouse(staging, lock)
        except WheelhouseError as exc:
            raise WheelUpdateError(
                "A SkillSpector wheel hash does not match the signed lock. The bundled wheelhouse stays."
            ) from exc
        digest = hashlib.sha256(payload).hexdigest()
        if not apply:
            return {
                "applied": False,
                "available": True,
                "reason": "A newer signed SkillSpector wheelhouse is available.",
                "version": version,
                "digest": digest,
                "snapshot": "",
            }
        snap = _snapshot_current(base, snapshot_dir, installed)
        live = base / "supply" / "wheels"
        if live.exists():
            shutil.rmtree(live)
        staging.rename(live)
        moved = True
        try:
            lock_path = base / "supply" / "skillspector.lock.json"
            temporary = lock_path.with_suffix(".json.new")
            temporary.write_bytes(payload)
            os.replace(temporary, lock_path)
            if rebuild is not None and not rebuild():
                raise WheelUpdateError("The SkillSpector image was not rebuilt. The previous wheelhouse stays.")
        except Exception:
            restore_wheel_snapshot(str(snap), base)
            raise
        return {
            "applied": True,
            "available": True,
            "reason": f"Using signed SkillSpector wheelhouse {version}. The previous set was kept for revert.",
            "version": version,
            "digest": digest,
            "snapshot": str(snap),
        }
    finally:
        if not moved and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def verify_detached(payload: bytes, signature: bytes, public_key: bytes, fingerprint: str) -> None:
    """Accept the lock only when gpgv accepts the detached signature and the key matches."""
    expected = _fingerprint(fingerprint)
    if not signature or not signature.strip():
        raise WheelUpdateError("The SkillSpector update lock is unsigned. The bundled wheelhouse stays.")
    with tempfile.TemporaryDirectory() as raw:
        folder = Path(raw)
        home = folder / "gnupg"
        home.mkdir(mode=0o700)
        child = os.environ.copy()
        child["GNUPGHOME"] = str(home)
        key_path = folder / "key.asc"
        key_path.write_bytes(public_key)
        data = folder / "lock.json"
        data.write_bytes(payload)
        sig = folder / "lock.json.asc"
        sig.write_bytes(signature)
        ring = folder / "keyring.gpg"
        imported = subprocess.run(
            ["gpg", "--batch", "--no-default-keyring", "--keyring", str(ring), "--import", str(key_path)],
            capture_output=True,
            text=True,
            env=child,
            check=False,
        )
        if imported.returncode != 0:
            raise WheelUpdateError("The SkillSpector update key could not be read. The bundled wheelhouse stays.")
        shown = subprocess.run(
            ["gpg", "--batch", "--no-default-keyring", "--keyring", str(ring), "--with-colons", "--list-keys"],
            capture_output=True,
            text=True,
            env=child,
            check=False,
        )
        present = set()
        for line in shown.stdout.splitlines():
            if not line.startswith("fpr:"):
                continue
            parts = line.split(":")
            if len(parts) > 9 and parts[9]:
                present.add(parts[9].upper())
        if expected not in present:
            raise WheelUpdateError("The SkillSpector update key is not the pinned fingerprint. The bundled wheelhouse stays.")
        verified = subprocess.run(
            ["gpgv", "--status-fd", "1", "--keyring", str(ring), str(sig), str(data)],
            capture_output=True,
            text=True,
            check=False,
        )
        if verified.returncode != 0:
            raise WheelUpdateError("The SkillSpector update signature was rejected. The bundled wheelhouse stays.")
        signed_by = ""
        for line in verified.stdout.splitlines():
            if not line.startswith("[GNUPG:] VALIDSIG "):
                continue
            fields = line.split()
            # VALIDSIG <fingerprint> ... [primary-fpr]
            if len(fields) >= 3:
                signed_by = fields[2].upper()
            if len(fields) >= 12 and fields[-1]:
                primary = fields[-1].upper()
                if primary == expected or signed_by == expected:
                    signed_by = expected
                    break
        if signed_by != expected:
            raise WheelUpdateError("The SkillSpector update signature was not made by the pinned key. The bundled wheelhouse stays.")


def _snapshot_current(base: Path, snapshot_dir: Path | None, installed: str) -> Path:
    snap = snapshot_dir or Path(tempfile.mkdtemp(prefix="skillspector-snapshot-"))
    if snap.exists():
        snap = snap.with_name(snap.name + "-" + installed)
    snap.mkdir(parents=True, exist_ok=True)
    hold_wheelhouse(base, snap)
    return snap


def _installed_version(base: Path) -> str:
    lock_path = base / "supply" / "skillspector.lock.json"
    if lock_path.is_file():
        try:
            version = json.loads(lock_path.read_text()).get("version")
        except json.JSONDecodeError:
            version = ""
        if version:
            return str(version)
    pin_path = base / "supply" / "skillspector.pin"
    if pin_path.is_file():
        try:
            return str(json.loads(pin_path.read_text()).get("version") or "")
        except json.JSONDecodeError:
            return ""
    return ""


def _lock_version(lock: dict) -> str:
    if not isinstance(lock, dict):
        raise WheelUpdateError("The signed SkillSpector lock could not be read. The bundled wheelhouse stays.")
    version = str(lock.get("version") or "").strip()
    if not version or "latest" in version.lower():
        raise WheelUpdateError("The signed SkillSpector lock has no version. The bundled wheelhouse stays.")
    wheels = lock.get("wheels")
    if not isinstance(wheels, list) or not wheels:
        raise WheelUpdateError("The signed SkillSpector lock has no wheels. The bundled wheelhouse stays.")
    matched = False
    for item in wheels:
        if isinstance(item, dict) and item.get("name") == "skillspector":
            matched = True
            if str(item.get("version") or "") != version:
                raise WheelUpdateError(
                    "The signed SkillSpector lock version does not match its wheel. The bundled wheelhouse stays."
                )
    if not matched:
        raise WheelUpdateError("The signed SkillSpector lock does not include the scanner wheel. The bundled wheelhouse stays.")
    return version


def _assert_tags_and_closure(lock: dict) -> None:
    names: list[str] = []
    for item in lock["wheels"]:
        if not isinstance(item, dict):
            raise WheelUpdateError("The signed SkillSpector lock has an incomplete entry. The bundled wheelhouse stays.")
        name = str(item.get("name") or "")
        if not name or name in names:
            raise WheelUpdateError("The signed SkillSpector lock repeats a wheel name. The bundled wheelhouse stays.")
        names.append(name)
        filename = str(item.get("filename") or "")
        tags = item.get("tags") or []
        if not tags and filename.endswith(".whl"):
            tags = ["-".join(filename[:-4].split("-")[-3:])]
        for tag in tags:
            if not _tag_ok(str(tag)):
                raise WheelUpdateError("A SkillSpector wheel tag is not one this installer accepts. The bundled wheelhouse stays.")
    present = set(names)
    for item in lock["wheels"]:
        for dep in item.get("requires") or []:
            dep_name = str(dep).split(";", 1)[0].split()[0].strip()
            if dep_name and dep_name not in present:
                raise WheelUpdateError("The signed SkillSpector lock is missing a required wheel. The bundled wheelhouse stays.")


def _tag_ok(tag: str) -> bool:
    if tag == "py3-none-any":
        return True
    parts = tag.split("-")
    if len(parts) < 3:
        return False
    python, abi, platform = parts[0], parts[1], "-".join(parts[2:])
    if "manylinux" not in platform or "x86_64" not in platform:
        return False
    if python == "cp312":
        return True
    return python == "cp310" and abi == "abi3"


def _version_key(value: str) -> tuple:
    numbers = []
    for piece in value.replace("-", ".").split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        if not digits:
            break
        numbers.append(int(digits))
    return tuple(numbers or [0])


def _fingerprint(value: str) -> str:
    text = "".join(str(value or "").split()).upper()
    if len(text) not in {40, 64} or any(ch not in "0123456789ABCDEF" for ch in text):
        raise WheelUpdateError("The SkillSpector update key fingerprint is not set. The bundled wheelhouse stays.")
    return text


def _https(value: str, reason: str) -> str:
    text = (value or "").strip()
    parts = urlsplit(text)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise WheelUpdateError(reason)
    return text


def _setting(name: str, env: dict | None) -> str:
    source = os.environ if env is None else env
    value = str(source.get(name) or "").strip()
    if value or env is not None:
        return value
    path = Path("/etc/wingman/setup.env")
    if not path.is_file():
        return ""
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return ""
    for line in lines:
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _urlopen_bytes(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "wingman-skillspector-update"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except TimeoutError:
        raise
    except Exception as exc:
        raise OSError(str(exc.__class__.__name__)) from exc
