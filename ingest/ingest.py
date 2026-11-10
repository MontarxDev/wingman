#!/usr/bin/env python3
"""Watch /srv/wingman/shared/<group> and index files into that group's knowledge base.

The knowledge base is readable only by the matching Open WebUI group. A folder
never becomes visible to everyone unless the group name is listed in
WINGMAN_PUBLIC_GROUPS.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.compat import env_get

from lib.access import assert_private, grants_for_groups, group_grants, is_public_grant, public_grants
from lib.security.malware import IngestBlocked, clam_scan, gate, interpret_clam
from lib.webui import WebUI, WebUIError, citation_filename

SHARED = Path(env_get("WINGMAN_SHARED", "/shared"))
SOURCES = Path(env_get("WINGMAN_SOURCES", "/sources"))
STATE_PATH = Path(env_get("WINGMAN_INGEST_STATE", "/state/ingested.json"))
INTERVAL = int(env_get("WINGMAN_INGEST_INTERVAL", "15"))
BASE = env_get("WINGMAN_WEBUI_INTERNAL", "http://open-webui:8080")
# A failed pass must not spin. The gate allows 120 requests a minute.
BACKOFF_FLOOR = 15
BACKOFF_CAP = 60
RATE_WINDOW = 60
# file id for a digest already uploaded in this process, so a retry does not upload again
_pending_uploads: dict[str, str] = {}


def load_state() -> dict:
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text())
    return {"files": {}}


def save_state(state: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = STATE_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2))
    temporary.replace(STATE_PATH)


def public_names() -> set[str]:
    return {part.strip() for part in env_get("WINGMAN_PUBLIC_GROUPS", "").split(",") if part.strip()}


def file_id(payload: dict) -> str:
    if "id" in payload:
        return payload["id"]
    return payload["file"]["id"] if "file" in payload else payload["data"]["id"]


TEXT_SUFFIXES = {".txt", ".md", ".markdown", ".csv", ".log", ".rst"}


def _file_error(client: WebUI, file_id_value: str) -> str:
    """Open WebUI stores the extractor or embedding error on the file, not on the status poll."""
    try:
        detail = client.request("GET", f"/api/v1/files/{file_id_value}")
    except WebUIError:
        return ""
    if not isinstance(detail, dict):
        return ""
    data = detail.get("data") if isinstance(detail.get("data"), dict) else {}
    error = data.get("error") or detail.get("error") or ""
    return str(error).replace("\n", " ").strip()[:500]


def wait_until_processed(client: WebUI, file_id_value: str) -> None:
    deadline = time.time() + 180
    while time.time() < deadline:
        status = client.request("GET", f"/api/v1/files/{file_id_value}/process/status")
        state = status.get("status") if isinstance(status, dict) else status
        if state in {"completed", "done"}:
            return
        if state in {"failed", "error"}:
            error = _file_error(client, file_id_value)
            detail = f" {error}" if error else ""
            raise RuntimeError(f"file processing failed: {status}.{detail}".rstrip())
        time.sleep(2)
    raise TimeoutError(f"file {file_id_value} was not processed in time")


def ensure_group(client: WebUI, name: str) -> dict:
    groups = client.request("GET", "/api/v1/groups/")
    for group in groups:
        if group.get("name") == name:
            return group
    return client.request(
        "POST",
        "/api/v1/groups/create",
        {"name": name, "description": f"Directory group {name}"},
    )


def ensure_knowledge(client: WebUI, group: dict) -> dict:
    name = group["name"]
    listing = client.request("GET", "/api/v1/knowledge/")
    items = listing.get("items", listing if isinstance(listing, list) else [])
    existing = next((item for item in items if item.get("name") == name), None)
    grants = public_grants() if name in public_names() else group_grants(group["id"], write=False)
    if name not in public_names():
        if any(is_public_grant(grant) for grant in grants):
            raise RuntimeError("refusing to create a public knowledge base")
    if existing:
        client.request(
            "POST",
            f"/api/v1/knowledge/{existing['id']}/access/update",
            {"access_grants": grants},
        )
        existing["access_grants"] = grants
        _note_catalog({"id": existing["id"], "knowledge": name, "kind": "collection", "name": name, "text": "", "allow_groups": [name]})
        return existing
    started = time.monotonic()
    try:
        created = client.request(
            "POST",
            "/api/v1/knowledge/create",
            {
                "name": name,
                "description": f"Files dropped in /srv/wingman/shared/{name}",
                "access_grants": grants,
            },
        )
    except (WebUIError, TimeoutError, OSError):
        print(f"ingest: knowledge/create {name} {time.monotonic() - started:.1f}s", flush=True)
        raise
    print(f"ingest: knowledge/create {name} {time.monotonic() - started:.1f}s", flush=True)
    _note_catalog({"id": created["id"], "knowledge": name, "kind": "collection", "name": name, "text": "", "allow_groups": [name]})
    return created


def _note_catalog(document: dict) -> None:
    raw = env_get("WINGMAN_CATALOG", "")
    if not raw:
        return
    from lib.retrieval import remember

    remember(Path(raw), document)


def retry_delay(previous: float, *, failed: bool, limited: bool) -> float:
    """Seconds before the next pass.

    A clean pass keeps the configured interval. A failed pass grows from
    BACKOFF_FLOOR and stops at BACKOFF_CAP. A 429 waits out the rate window.
    """
    if limited:
        return float(RATE_WINDOW)
    if not failed:
        return float(INTERVAL)
    if previous < BACKOFF_FLOOR:
        return float(BACKOFF_FLOOR)
    return float(min(BACKOFF_CAP, previous * 2))


def _limited(exc: BaseException) -> bool:
    return isinstance(exc, WebUIError) and exc.status == 429


def _allow_groups(knowledge_name: str, allow_groups: list[str] | None) -> list[str]:
    """The folder's own groups. Nothing wider."""
    if allow_groups is not None:
        return list(allow_groups)
    if knowledge_name:
        return [knowledge_name]
    return []


def _snippet(path: Path) -> str:
    try:
        return path.read_bytes()[:200_000].decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _plain_text(path: Path) -> str:
    """UTF-8 text the slim image can index when its own loader marks the file failed."""
    if path.suffix.lower() not in TEXT_SUFFIXES:
        return ""
    return _snippet(path)


def ingest_file(
    client: WebUI,
    knowledge_id: str,
    path: Path,
    citation: str | None = None,
    knowledge_name: str = "",
    allow_groups: list[str] | None = None,
) -> None:
    verdict = gate(path)
    if verdict == "infected":
        raise RuntimeError(f"{path.name} was blocked by the virus scan and was not sent to Docling.")
    if citation is None:
        relative = path.relative_to(SHARED) if path.is_relative_to(SHARED) else Path(path.name)
        citation = citation_filename(str(relative))
    groups = _allow_groups(knowledge_name, allow_groups)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    cache_key = f"{knowledge_name}\n{citation or path.name}\n{digest}"
    uploaded_id = _pending_uploads.get(cache_key, "")
    if not uploaded_id:
        uploaded = client.upload_file(path, citation)
        uploaded_id = file_id(uploaded)
        _pending_uploads[cache_key] = uploaded_id
    # The gate allows GET /api/v1/files/<id> only after this catalog row exists.
    # The status poll is the next call, so the row has to be written first.
    if knowledge_name or groups:
        _note_catalog(
            {
                "id": uploaded_id,
                "knowledge": knowledge_name,
                "kind": "file",
                "name": citation or path.name,
                "text": _snippet(path),
                "allow_groups": groups,
            }
        )
    try:
        wait_until_processed(client, uploaded_id)
    except RuntimeError:
        text = _plain_text(path)
        if not text:
            raise
        # The built-in loader can fail on a plain note. Send the text we already read.
        client.request(
            "POST",
            "/api/v1/retrieval/process/file",
            {"file_id": uploaded_id, "content": text},
        )
        wait_until_processed(client, uploaded_id)
    client.request("POST", f"/api/v1/knowledge/{knowledge_id}/file/add", {"file_id": uploaded_id})
    if knowledge_name or groups:
        _note_catalog(
            {
                "id": uploaded_id,
                "knowledge": knowledge_name,
                "kind": "file",
                "name": citation or path.name,
                "text": _snippet(path),
                "allow_groups": groups,
            }
        )
    _pending_uploads.pop(cache_key, None)


def source_mirrors(root: Path) -> list[tuple[Path, dict]]:
    """Local mirrors that are not paused. The remote system is not contacted here."""
    found = []
    if not root.exists():
        return found
    for folder in sorted(path for path in root.iterdir() if path.is_dir()):
        meta_path = folder / "meta.json"
        mirror = folder / "mirror"
        if not meta_path.is_file() or not mirror.is_dir():
            continue
        meta = json.loads(meta_path.read_text())
        if meta.get("paused"):
            continue
        found.append((mirror, meta))
    return found


def ensure_source_knowledge(client: WebUI, meta: dict) -> dict:
    name = meta["name"]
    group_ids = [ensure_group(client, group_name)["id"] for group_name in meta.get("groups") or []]
    grants = grants_for_groups(group_ids, write=False)
    assert_private(grants)
    listing = client.request("GET", "/api/v1/knowledge/")
    items = listing.get("items", listing if isinstance(listing, list) else [])
    existing = next((item for item in items if item.get("name") == name), None)
    if existing:
        client.request("POST", f"/api/v1/knowledge/{existing['id']}/access/update", {"access_grants": grants})
        existing["access_grants"] = grants
        _note_catalog(
            {
                "id": existing["id"],
                "knowledge": name,
                "kind": "collection",
                "name": name,
                "text": "",
                "allow_groups": list(meta.get("groups") or []),
            }
        )
        return existing
    created = client.request(
        "POST",
        "/api/v1/knowledge/create",
        {"name": name, "description": f"Read-only source {name}", "access_grants": grants},
    )
    _note_catalog(
        {
            "id": created["id"],
            "knowledge": name,
            "kind": "collection",
            "name": name,
            "text": "",
            "allow_groups": list(meta.get("groups") or []),
        }
    )
    return created


def scan_sources(client: WebUI, state: dict, root: Path | None = None) -> tuple[bool, bool]:
    failed = False
    limited = False
    for mirror, meta in source_mirrors(root or SOURCES):
        try:
            knowledge = ensure_source_knowledge(client, meta)
        except (WebUIError, RuntimeError, ValueError) as exc:
            print(f"ingest: skipping source {meta.get('name')}: {exc}", flush=True)
            failed = True
            limited = limited or _limited(exc)
            continue
        source_id = meta.get("id") or mirror.parent.name
        from lib.security.files import iter_regular_files

        for file_path in iter_regular_files(mirror):
            relative = str(file_path.relative_to(mirror))
            key = f"sources/{source_id}/{relative}"
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            if state["files"].get(key) == digest:
                continue
            try:
                ingest_file(
                    client,
                    knowledge["id"],
                    file_path,
                    citation_filename(f"{meta['name']}/{relative}"),
                    meta["name"],
                    list(meta.get("groups") or []),
                )
            except (WebUIError, RuntimeError, TimeoutError, IngestBlocked) as exc:
                print(f"ingest: {key} failed: {exc}", flush=True)
                failed = True
                limited = limited or _limited(exc)
                continue
            state["files"][key] = digest
            save_state(state)
            print(f"ingest: indexed {key}", flush=True)
    return failed, limited


def scan_once(client: WebUI, state: dict) -> tuple[bool, bool]:
    failed = False
    limited = False
    if not SHARED.exists():
        return scan_sources(client, state)
    for folder in sorted(path for path in SHARED.iterdir() if path.is_dir() and not path.name.startswith(".")):
        try:
            group = ensure_group(client, folder.name)
            knowledge = ensure_knowledge(client, group)
        except (WebUIError, RuntimeError, TimeoutError, OSError) as exc:
            print(f"ingest: skipping {folder.name}: {BASE} {exc}", flush=True)
            failed = True
            limited = limited or _limited(exc)
            continue
        from lib.security.files import iter_regular_files

        for file_path in iter_regular_files(folder):
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            key = str(file_path.relative_to(SHARED))
            if state["files"].get(key) == digest:
                continue
            try:
                ingest_file(client, knowledge["id"], file_path, knowledge_name=folder.name)
            except (WebUIError, RuntimeError, TimeoutError, IngestBlocked) as exc:
                print(f"ingest: {key} failed: {exc}", flush=True)
                failed = True
                limited = limited or _limited(exc)
                continue
            state["files"][key] = digest
            save_state(state)
            print(f"ingest: indexed {key}", flush=True)
    source_failed, source_limited = scan_sources(client, state)
    return failed or source_failed, limited or source_limited


def refresh_host_token(client: WebUI, token_path: Path, seen: str) -> str:
    """Load the host token when it appears or changes. Never deletes the file.

    The wizard writes this file after ingest has started. A 401 only clears the
    copy in memory; the next pass reads the file again.
    """
    try:
        current = token_path.read_text().strip() if token_path.is_file() else ""
    except OSError:
        current = ""
    if current != seen or client.token != current:
        client.token = current
    return current


def _no_admin_secret(totp: str | None = None, *, force: bool = False) -> dict:
    del totp, force
    raise WebUIError(401, "Ingest does not keep the admin password. Refresh the token on the host.", "/api/v1/auths/signin")


def adopt_host_token(client: WebUI, token_path: Path, totp: str | None = None, *, force: bool = False) -> dict:
    """Use the host file as the Bearer token. Sign-in is only for an empty file."""
    del totp, force
    current = ""
    try:
        if token_path.is_file():
            current = token_path.read_text().strip()
    except OSError:
        current = ""
    if not current:
        _no_admin_secret()
    client.token = current
    return {"token": current}


def _probe_chat(base: str) -> None:
    """One line per address. A later timeout can be matched to a connect failure."""
    import socket
    from urllib.parse import urlsplit

    parts = urlsplit(base)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    print(f"ingest: chat {base}", flush=True)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        print(f"ingest: resolve {host}: {exc}", flush=True)
        return
    seen: set[str] = set()
    for info in infos:
        ip = info[4][0]
        if ip in seen:
            continue
        seen.add(ip)
        sock = socket.socket(info[0], info[1], info[2])
        try:
            sock.settimeout(3)
            sock.connect(info[4])
            print(f"ingest: connect {ip}:{port} ok", flush=True)
        except OSError as exc:
            print(f"ingest: connect {ip}:{port} {exc}", flush=True)
        finally:
            sock.close()


def main() -> None:
    email = os.environ.get("WEBUI_ADMIN_EMAIL", "")
    token_path = Path(env_get("WINGMAN_WEBUI_TOKEN", "/state/webui-token"))
    try:
        _probe_chat(BASE)
    except Exception as exc:
        print(f"ingest: probe {exc}", flush=True)
    # No token_path on the client. WebUI forgets a 401 by unlinking that path,
    # which would erase the token the wizard just wrote.
    client = WebUI(BASE, email, "")

    def reauth(totp: str | None = None, *, force: bool = False) -> dict:
        return adopt_host_token(client, token_path, totp, force=force)

    client.reauth = reauth
    seen = ""
    state = load_state()
    delay = float(INTERVAL)
    while True:
        seen = refresh_host_token(client, token_path, seen)
        failed = False
        limited = False
        try:
            failed, limited = scan_once(client, state)
        except WebUIError as exc:
            print(f"ingest: {exc}", flush=True)
            failed = True
            limited = exc.status == 429
            if exc.status == 401:
                client.token = ""
        except Exception as exc:  # keep the watcher alive across WebUI restarts
            print(f"ingest: {exc}", flush=True)
            failed = True
        delay = retry_delay(delay, failed=failed, limited=limited)
        time.sleep(delay)


if __name__ == "__main__":
    main()
