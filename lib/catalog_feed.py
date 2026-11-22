"""Signed catalog feed, approval queue, and pinned model updates.

The owner creates the offline signing key later, on one machine, and installs
only the public half. This repository does not contain a signing key. Tests
create a throwaway key of their own. `load_catalog_document` refuses a payload
that has not been through signature verification, so an unsigned file cannot
replace a SHA-256 pin.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from lib.models import (
    DigestError,
    find_candidate,
    load_catalog_document,
    snapshot_revision,
    sync_role_aliases,
)
from lib.network import downloads_open, effective_mode, load_state
from lib.security.auditlog import append_event
from lib.wheel_update import WheelUpdateError, verify_detached


class CatalogError(ValueError):
    pass


class CatalogProof:
    """Issued only after the signature, the manifest, and the revision check."""

    __slots__ = ("token",)

    def __init__(self, token: str) -> None:
        self.token = token


_ISSUED: dict[str, str] = {}
_ISSUED_LIMIT = 32
_FILE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
_FILE_HASH = re.compile(r"^[0-9a-f]{64}$")
_REVISION = re.compile(r"^[0-9a-f]{40}$")


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _digest(payload: dict) -> str:
    return hashlib.sha256(_canonical(payload)).hexdigest()


def _issue(payload: dict) -> CatalogProof:
    token = os.urandom(32).hex()
    _ISSUED[token] = _digest(payload)
    while len(_ISSUED) > _ISSUED_LIMIT:
        _ISSUED.pop(next(iter(_ISSUED)))
    return CatalogProof(token)


def proof_covers(payload, proof) -> bool:
    if not isinstance(payload, dict) or not isinstance(proof, CatalogProof):
        return False
    return _ISSUED.get(proof.token) == _digest(payload)


def manifest_for(catalog_bytes: bytes, name: str = "catalog.json") -> bytes:
    digest = hashlib.sha256(catalog_bytes).hexdigest()
    return f"{digest}  {name}\n".encode()


def check_manifest(catalog_bytes: bytes, manifest: bytes) -> None:
    text = (manifest or b"").decode("utf-8", "replace").strip()
    if not text:
        raise CatalogError("The catalog manifest is missing. The catalog was refused.")
    digest = text.split()[0].strip().lower()
    actual = hashlib.sha256(catalog_bytes).hexdigest()
    if len(digest) != 64 or digest != actual:
        raise CatalogError("The catalog manifest does not match the file. The catalog was refused.")


def _revision(payload: dict) -> int:
    try:
        value = int(payload.get("revision"))
    except (TypeError, ValueError) as exc:
        raise CatalogError("The catalog has no revision number. The catalog was refused.") from exc
    if value < 1:
        raise CatalogError("The catalog has no revision number. The catalog was refused.")
    return value


def verify_feed_bytes(
    catalog_bytes: bytes,
    signature: bytes,
    manifest: bytes,
    public_key: bytes,
    fingerprint: str,
) -> dict:
    """Check the manifest and the detached signature, then return a proof."""
    if not signature or not signature.strip():
        raise CatalogError("The catalog is unsigned. The catalog was refused.")
    check_manifest(catalog_bytes, manifest)
    try:
        verify_detached(catalog_bytes, signature, public_key, fingerprint)
    except WheelUpdateError as exc:
        raise CatalogError("The catalog signature was rejected. The catalog was refused.") from exc
    try:
        payload = json.loads(catalog_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CatalogError("The catalog could not be read. The catalog was refused.") from exc
    if not isinstance(payload, dict):
        raise CatalogError("The catalog could not be read. The catalog was refused.")
    _revision(payload)
    proof = _issue(payload)
    return {"payload": payload, "proof": proof}


def _state_path(root: Path) -> Path:
    return Path(root) / "catalog-state.json"


def load_catalog_state(root: Path) -> dict:
    path = _state_path(root)
    state = {
        "revision": 1,
        "refreshed": "",
        "pending": [],
        "approved": {},
        "filtered": [],
        "installed": {},
        "alerts": [],
    }
    if not path.is_file():
        return state
    try:
        loaded = json.loads(path.read_text() or "{}")
    except OSError:
        return state
    except json.JSONDecodeError as exc:
        raise CatalogError("The catalog state file is not valid JSON. It was not reset.") from exc
    if isinstance(loaded, dict):
        state.update(loaded)
    if not isinstance(state.get("pending"), list):
        state["pending"] = []
    if not isinstance(state.get("approved"), dict):
        state["approved"] = {}
    if not isinstance(state.get("installed"), dict):
        state["installed"] = {}
    return state


def _write_state(root: Path, state: dict) -> None:
    path = _state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state, indent=2) + "\n"
    temporary = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    lock_path = path.with_name(path.name + ".lock")
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        import fcntl

        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        fd = os.open(temporary, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, payload.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        os.close(lock_fd)


def pinned_catalog_key(prefix: Path | None = None) -> tuple[bytes, str]:
    """The key shipped in the install. A caller cannot hand in a different one."""
    root = Path(prefix) if prefix is not None else Path(os.environ.get("WINGMAN_PREFIX") or "/opt/wingman")
    key_path = root / "supply" / "catalog-pubkey.asc"
    finger_path = root / "supply" / "catalog-fingerprint.txt"
    if not key_path.is_file() or not finger_path.is_file():
        raise CatalogError("The catalog public key is not installed. The catalog was refused.")
    key = key_path.read_bytes()
    text = key.decode("utf-8", "replace")
    if "BEGIN PGP PUBLIC KEY BLOCK" not in text or text.lstrip().startswith("#"):
        raise CatalogError("The catalog public key is a placeholder. The catalog was refused.")
    fingerprint = ""
    for line in finger_path.read_text().splitlines():
        item = line.strip()
        if item and not item.startswith("#"):
            fingerprint = item.split()[0]
            break
    if not re.fullmatch(r"[0-9A-Fa-f]{40}", fingerprint or ""):
        raise CatalogError("The catalog public key is a placeholder. The catalog was refused.")
    return key, fingerprint.upper()


def _require_signed_expiry(payload: dict, now: datetime | None) -> None:
    """The expiry is inside the signed document. A missing or past date is refused."""
    expires = str(payload.get("expires") or "").strip()
    if not expires:
        raise CatalogError("The signed catalog has no expiry date.")
    try:
        when = datetime.strptime(expires[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise CatalogError("The signed catalog expiry date is not valid.") from exc
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    if when.date() < moment.astimezone(timezone.utc).date():
        raise CatalogError("The signed catalog has expired.")


def note_stale_catalog(root: Path, *, days: int = 14) -> bool:
    """Record an alert when the catalog is 14 days old or older."""
    age = catalog_age_days(root)
    if age is None or age < days:
        return False
    state = load_catalog_state(root)
    alerts = [row for row in (state.get("alerts") or []) if isinstance(row, dict)]
    if not any(row.get("label") == "catalog-stale" for row in alerts):
        alerts.append({"label": "catalog-stale", "age_days": age})
        state["alerts"] = alerts
        _write_state(root, state)
    return True


def read_https_limited(url: str, *, limit: int = 8 * 1024 * 1024) -> bytes:
    """Fetch one https document. http is refused. More than 8 MB is refused."""
    import urllib.request

    if not str(url).lower().startswith("https://"):
        raise CatalogError("The catalog address must start with https://.")
    with urllib.request.urlopen(url, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise CatalogError("The catalog feed is larger than 8 MB.")
    return data


def catalog_banner(revision: int, refreshed: str) -> str:
    if refreshed:
        return f"Catalog revision {revision}, refreshed on {refreshed}."
    return f"Catalog revision {revision}, not refreshed yet."


def catalog_age_days(root: Path, *, now: datetime | None = None) -> int | None:
    state = load_catalog_state(root)
    refreshed = str(state.get("refreshed") or "")
    if not refreshed:
        return None
    try:
        day = datetime.strptime(refreshed[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return max(0, (moment.astimezone(timezone.utc).date() - day.date()).days)


def _license_text(row: dict) -> str:
    return str(row.get("license") or row.get("licence") or "")


def queue_eligible(row: dict, *, us_only: bool, allow_non_commercial: bool) -> bool:
    """US-only and the license rules run before a row can wait for approval."""
    if not isinstance(row, dict) or not row.get("id"):
        return False
    country = str(row.get("hq_country") or "").strip().upper()
    if us_only and country != "US":
        return False
    licence = _license_text(row)
    if not licence.strip():
        return False
    non_commercial = bool(row.get("non_commercial")) or "non-commercial" in licence.lower() or "research" in licence.lower()
    if non_commercial and not allow_non_commercial:
        return False
    return True


def _changed(row: dict) -> bool:
    current = find_candidate(str(row.get("id") or ""))
    if current is None:
        return True
    files = tuple(
        (str(item.get("name")), str(item.get("sha256")))
        for item in (row.get("files") or [])
        if isinstance(item, dict)
    )
    if files and files != tuple(current.files):
        return True
    if str(row.get("revision") or "") and str(row.get("revision") or "") != str(current.revision or ""):
        return True
    return False


def _stamp(moment: datetime | None = None) -> str:
    when = moment or datetime.now(timezone.utc)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).strftime("%Y-%m-%d")


def ingest_feed(
    root: Path,
    catalog_bytes: bytes,
    signature: bytes,
    manifest: bytes,
    *,
    us_only: bool = False,
    allow_non_commercial: bool = True,
    now: datetime | None = None,
    audit_root: Path | None = None,
    actor: str = "",
    mode: str = "online",
    prefix: Path | None = None,
) -> dict:
    if not downloads_open(mode):
        raise CatalogError("Catalog refresh is off while the server is air-gapped.")
    public_key, fingerprint = pinned_catalog_key(prefix)
    checked = verify_feed_bytes(catalog_bytes, signature, manifest, public_key, fingerprint)
    payload = checked["payload"]
    proof = checked["proof"]
    if not proof_covers(payload, proof):
        raise CatalogError("The catalog document has not passed signature verification.")
    _require_signed_expiry(payload, now)
    try:
        load_catalog_document(payload, proof=proof)
    except ValueError as exc:
        message = str(exc)
        if "not in this build's catalog" not in message:
            raise CatalogError(message) from exc
    incoming = _revision(payload)
    state = load_catalog_state(root)
    current = int(state.get("revision") or 1)
    seen = int(state.get("seen_revision") or 0)
    baseline = max(current, seen)
    if incoming <= baseline:
        raise CatalogError("The catalog is older than the one already installed. The revision number must go up.")
    pending = []
    filtered = []
    for row in payload.get("models") or []:
        if not isinstance(row, dict) or not row.get("id"):
            continue
        if not queue_eligible(row, us_only=us_only, allow_non_commercial=allow_non_commercial):
            filtered.append(str(row["id"]))
            continue
        if _changed(row):
            tagged = dict(row)
            tagged["seen_revision"] = incoming
            pending.append(tagged)
    state["pending"] = pending
    state["filtered"] = filtered
    state["refreshed"] = _stamp(now)
    state["seen_revision"] = incoming
    _write_state(root, state)
    if audit_root is not None:
        append_event(
            Path(audit_root),
            "catalog.refresh",
            {
                "actor": actor or "wingman",
                "at": state["refreshed"],
                "revision": incoming,
                "pending": [row["id"] for row in pending],
                "filtered": filtered,
            },
        )
    return {
        "revision": current,
        "seen_revision": incoming,
        "refreshed": state["refreshed"],
        "pending": [row["id"] for row in pending],
        "filtered": filtered,
        "banner": catalog_banner(current, state["refreshed"]),
    }


def is_selectable(root: Path, model_id: str) -> bool:
    state = load_catalog_state(root)
    pending = {str(row.get("id")) for row in state.get("pending") or [] if isinstance(row, dict)}
    approved = state.get("approved") or {}
    if model_id in approved and model_id not in pending:
        return True
    if model_id in pending and find_candidate(model_id) is None:
        return False
    if model_id in pending and find_candidate(model_id) is not None:
        return True
    if model_id in approved:
        return True
    return find_candidate(model_id) is not None and model_id not in pending


def approve_entry(
    root: Path,
    model_id: str,
    *,
    actor: str,
    reason: str,
    audit_root: Path | None = None,
    us_only: bool = False,
    allow_non_commercial: bool = True,
) -> dict:
    why = (reason or "").strip()
    if not why:
        raise CatalogError("A reason is required.")
    state = load_catalog_state(root)
    pending = [row for row in state.get("pending") or [] if isinstance(row, dict)]
    chosen = next((row for row in pending if str(row.get("id")) == model_id), None)
    if chosen is None:
        raise CatalogError(f"{model_id} is not waiting for approval.")
    seen = int(state.get("seen_revision") or 0)
    try:
        row_seen = int(chosen.get("seen_revision") or 0)
    except (TypeError, ValueError):
        row_seen = 0
    if not seen or row_seen != seen:
        raise CatalogError("That row is from an older catalog.")
    if not queue_eligible(chosen, us_only=us_only, allow_non_commercial=allow_non_commercial):
        raise CatalogError("That model does not pass the US-only and license checks.")
    approved = dict(state.get("approved") or {})
    approved[model_id] = chosen
    state["approved"] = approved
    state["pending"] = [row for row in pending if str(row.get("id")) != model_id]
    if state.get("seen_revision"):
        state["revision"] = int(state["seen_revision"])
    _write_state(root, state)
    if audit_root is not None:
        append_event(
            Path(audit_root),
            "catalog.approve",
            {"actor": actor, "reason": why, "model": model_id, "at": state.get("refreshed") or ""},
        )
    return {"model": model_id, "selectable": is_selectable(root, model_id), "reason": why}


def hash_downloaded(candidate, folder: Path) -> None:
    """Hash every catalog file. A missing file or a mismatch raises DigestError."""
    root = Path(folder)
    if not candidate.files:
        raise DigestError(f"{candidate.id} has no SHA-256 pin in the catalog.")
    for name, expected in candidate.files:
        path = root / name
        if not path.is_file():
            raise DigestError(f"{candidate.id} is missing {name}.")
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        got = digest.hexdigest()
        want = str(expected).strip().lower()
        if want.startswith("sha256:"):
            want = want[7:]
        if got != want:
            raise DigestError(f"{candidate.id} {name} SHA-256 mismatch. The file was refused.")


def _validated_files(row: dict) -> tuple[str, tuple[tuple[str, str], ...]]:
    """One path segment, a 64-character hash, and a 40-character revision."""
    revision = str(row.get("revision") or "").strip().lower()
    if not _REVISION.fullmatch(revision):
        raise CatalogError("The model revision is not a 40 character hash.")
    files = []
    for item in row.get("files") or []:
        if not isinstance(item, dict):
            raise CatalogError("A catalog file name was refused.")
        name = str(item.get("name") or "")
        digest = str(item.get("sha256") or "").strip().lower()
        if digest.startswith("sha256:"):
            digest = digest[7:]
        if not _FILE_NAME.fullmatch(name) or name in {".", ".."}:
            raise CatalogError("A catalog file name was refused.")
        if not _FILE_HASH.fullmatch(digest):
            raise CatalogError("A catalog file hash was refused.")
        files.append((name, digest))
    if not files:
        raise CatalogError("That model has no pinned files.")
    return revision, tuple(files)


def candidate_for_update(root: Path, model_id: str, *, us_only: bool, allow_non_commercial: bool = False):
    """The approved row when there is one, otherwise the built-in catalog entry.

    US-only and the license check run before the candidate exists. File names,
    hashes, and the revision are checked before an approved row can replace it.
    """
    from dataclasses import replace

    from lib.models import Candidate

    state = load_catalog_state(root)
    approved = state.get("approved") if isinstance(state.get("approved"), dict) else {}
    row = approved.get(model_id)
    builtin = find_candidate(model_id)
    if isinstance(row, dict):
        if not queue_eligible(row, us_only=us_only, allow_non_commercial=allow_non_commercial):
            raise CatalogError("That model does not pass the US-only and license checks.")
        revision, files = _validated_files(row)
        if builtin is None:
            return Candidate(
                id=str(row.get("id") or model_id),
                family=str(row.get("family") or ""),
                params_b=float(row.get("params_b") or 0),
                layers=int(row.get("layers") or 0),
                kv_heads=int(row.get("kv_heads") or 0),
                head_dim=int(row.get("head_dim") or 0),
                context=int(row.get("context") or 0),
                tools=bool(row.get("tools")),
                instruct=True,
                code=False,
                vision=False,
                ollama_tag=str(row.get("ollama_tag") or ""),
                ollama_gb=float(row.get("ollama_gb") or 0),
                vllm_repo=str(row.get("vllm_repo") or ""),
                vllm_quant=str(row.get("vllm_quant") or ""),
                vllm_gb=float(row.get("vllm_gb") or 0),
                quality=0,
                maker=str(row.get("maker") or ""),
                hq_country=str(row.get("hq_country") or ""),
                licence=_license_text(row),
                files=files,
                revision=revision,
                non_commercial=bool(row.get("non_commercial")),
            )
        return replace(
            builtin,
            revision=revision,
            files=files,
            hq_country=str(row.get("hq_country") or builtin.hq_country),
            licence=_license_text(row) or builtin.licence,
            non_commercial=bool(row.get("non_commercial")),
        )
    if builtin is None:
        raise CatalogError("That model is not approved and is not in the built-in catalog.")
    synthetic = {
        "id": builtin.id,
        "hq_country": builtin.hq_country,
        "license": builtin.licence,
        "non_commercial": builtin.non_commercial,
    }
    if not queue_eligible(synthetic, us_only=us_only, allow_non_commercial=True):
        raise CatalogError("That model does not pass the US-only and license checks.")
    return builtin


def apply_pinned_update(candidate, dest, fetch, *, alert=None) -> str:
    """Download beside the live folder, check the hash, then rename it into place.

    A mismatch deletes the temporary folder and leaves the installed model.
    """
    revision = snapshot_revision(candidate)
    folder = Path(dest)
    folder.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=folder.name + ".", dir=str(folder.parent)))
    try:
        fetch(candidate, staging, revision)
        hash_downloaded(candidate, staging)
        from lib.models import _reclaim_root

        _reclaim_root(staging)
        if folder.exists():
            previous = folder.with_name(folder.name + ".previous")
            if previous.exists():
                shutil.rmtree(previous)
            folder.rename(previous)
            try:
                staging.rename(folder)
            except OSError:
                if not folder.exists():
                    previous.rename(folder)
                raise
            shutil.rmtree(previous, ignore_errors=True)
        else:
            staging.rename(folder)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        if alert is not None:
            alert(candidate.id)
        raise
    return revision


def raise_mismatch_alert(root: Path, model_id: str, audit_root: Path | None = None) -> None:
    state = load_catalog_state(root)
    alerts = list(state.get("alerts") or [])
    alerts.append({"label": "catalog-mismatch", "model": model_id})
    state["alerts"] = alerts[-50:]
    _write_state(root, state)
    if audit_root is not None:
        append_event(
            Path(audit_root),
            "model.update.mismatch",
            {"model": model_id, "actor": "wingman"},
        )


def note_installed(root: Path, model_id: str, revision: str) -> None:
    state = load_catalog_state(root)
    installed = dict(state.get("installed") or {})
    installed[model_id] = revision
    state["installed"] = installed
    _write_state(root, state)


def update_flags(root: Path, *, mode: str) -> dict[str, bool]:
    """When the server is online, compare installed revisions with the catalog."""
    if not downloads_open(mode):
        return {}
    state = load_catalog_state(root)
    flags: dict[str, bool] = {}
    installed = state.get("installed") or {}
    approved = state.get("approved") or {}
    for model_id, current in installed.items():
        row = approved.get(model_id)
        if isinstance(row, dict) and str(row.get("revision") or "") and str(row.get("revision")) != str(current):
            flags[model_id] = True
            continue
        item = find_candidate(model_id)
        if item is not None and item.revision and str(item.revision) != str(current):
            flags[model_id] = True
            continue
        flags[model_id] = False
    return flags


def keep_aliases(client, role_map: dict, group_ids: list[str] | None = None) -> list[dict]:
    """Point the same wingman-<role> names at the model after an update."""
    return sync_role_aliases(client, role_map, group_ids)


def refresh_allowed(root: Path, *, boot_id: str = "") -> bool:
    state = load_state(root)
    return downloads_open(effective_mode(state, boot_id=boot_id))
