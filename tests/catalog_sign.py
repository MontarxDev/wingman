"""Throwaway catalog signatures for tests. The repository has no signing key."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from lib.catalog_feed import manifest_for, verify_feed_bytes

_HOME: Path | None = None
_FINGERPRINT = ""
_PUBLIC = b""


def _gpg(home: Path, *args: str, text: str = "") -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["GNUPGHOME"] = str(home)
    return subprocess.run(
        ["gpg", "--batch", "--pinentry-mode", "loopback", *args],
        input=text,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _key() -> tuple[Path, str, bytes]:
    global _HOME, _FINGERPRINT, _PUBLIC
    if _HOME is not None:
        return _HOME, _FINGERPRINT, _PUBLIC
    home = Path(tempfile.mkdtemp(prefix="wingman-catalog-key-"))
    home.chmod(0o700)
    generated = _gpg(
        home,
        "--gen-key",
        text=(
            "%no-protection\n"
            "Key-Type: RSA\n"
            "Key-Length: 2048\n"
            "Name-Real: Catalog Test\n"
            "Name-Email: catalog-test@example.invalid\n"
            "Expire-Date: 0\n"
            "%commit\n"
        ),
    )
    if generated.returncode != 0:
        raise AssertionError(generated.stderr)
    shown = _gpg(home, "--with-colons", "--list-keys", "catalog-test@example.invalid")
    fingerprint = ""
    for line in shown.stdout.splitlines():
        if line.startswith("fpr:"):
            fingerprint = line.split(":")[9]
            break
    exported = _gpg(home, "--armor", "--export", "catalog-test@example.invalid")
    if exported.returncode != 0 or not fingerprint:
        raise AssertionError(shown.stderr or exported.stderr)
    _HOME = home
    _FINGERPRINT = fingerprint
    _PUBLIC = exported.stdout.encode()
    return home, fingerprint, _PUBLIC


def sign_bytes(payload: bytes) -> tuple[bytes, bytes, str]:
    home, fingerprint, public = _key()
    folder = home / "sign"
    folder.mkdir(exist_ok=True)
    data = folder / "catalog.json"
    data.write_bytes(payload)
    signature = folder / "catalog.json.asc"
    if signature.exists():
        signature.unlink()
    signed = _gpg(home, "--detach-sign", "--armor", "--local-user", fingerprint, "--output", str(signature), str(data))
    if signed.returncode != 0:
        raise AssertionError(signed.stderr)
    return signature.read_bytes(), public, fingerprint


def signed_feed(payload: dict):
    """Sign a catalog document. Tests use this throwaway key and no other."""
    body = dict(payload)
    body.setdefault("revision", 1)
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    signature, public, fingerprint = sign_bytes(raw)
    checked = verify_feed_bytes(raw, signature, manifest_for(raw), public, fingerprint)
    return checked["payload"], checked["proof"], raw, signature, public, fingerprint


def prove(payload: dict):
    """Sign a catalog document and return the verified payload plus its proof."""
    payload, proof, _raw, _signature, _public, _fingerprint = signed_feed(payload)
    return payload, proof
