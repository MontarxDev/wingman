#!/usr/bin/env python3
"""Watch /srv/localdesk/shared/<group> and index files into that group's knowledge base.

The knowledge base is readable only by the matching Open WebUI group. A folder
never becomes visible to everyone unless the group name is listed in
LOCALDESK_PUBLIC_GROUPS.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.access import group_grants, is_public_grant, public_grants
from lib.webui import WebUI, WebUIError

SHARED = Path(os.environ.get("LOCALDESK_SHARED", "/shared"))
STATE_PATH = Path(os.environ.get("LOCALDESK_INGEST_STATE", "/state/ingested.json"))
INTERVAL = int(os.environ.get("LOCALDESK_INGEST_INTERVAL", "15"))
BASE = os.environ.get("LOCALDESK_WEBUI_INTERNAL", "http://open-webui:8080")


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
    return {part.strip() for part in os.environ.get("LOCALDESK_PUBLIC_GROUPS", "").split(",") if part.strip()}


def file_id(payload: dict) -> str:
    if "id" in payload:
        return payload["id"]
    return payload["file"]["id"] if "file" in payload else payload["data"]["id"]


def wait_until_processed(client: WebUI, file_id_value: str) -> None:
    deadline = time.time() + 180
    while time.time() < deadline:
        status = client.request("GET", f"/api/v1/files/{file_id_value}/process/status")
        state = status.get("status") if isinstance(status, dict) else status
        if state in {"completed", "done"}:
            return
        if state in {"failed", "error"}:
            raise RuntimeError(f"file processing failed: {status}")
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
        return existing
    created = client.request(
        "POST",
        "/api/v1/knowledge/create",
        {
            "name": name,
            "description": f"Files dropped in /srv/localdesk/shared/{name}",
            "access_grants": grants,
        },
    )
    return created


def interpret_clam(reply: str) -> str:
    text = reply.strip()
    if text.endswith("OK"):
        return "ok"
    if text.endswith("FOUND"):
        return "infected"
    raise RuntimeError(f"ClamAV reply was not understood: {text}")


def clam_scan(path: Path) -> str:
    """Scan a dropped file before Docling sees it. Fail closed when a scanner is required."""
    host = os.environ.get("CLAMD_HOST", "").strip()
    required = os.environ.get("CLAMD_REQUIRED", "1") == "1"
    if not host:
        if required:
            raise RuntimeError("ClamAV is required, but CLAMD_HOST is empty.")
        return "skipped"
    limit = int(os.environ.get("LOCALDESK_MAX_UPLOAD_BYTES", str(20 * 1024 * 1024)))
    payload = path.read_bytes()
    if len(payload) > limit:
        raise RuntimeError(f"{path.name} is larger than the {limit} byte limit.")
    port = int(os.environ.get("CLAMD_PORT", "3310"))
    with socket.create_connection((host, port), timeout=60) as sock:
        sock.sendall(b"zINSTREAM\0")
        view = memoryview(payload)
        offset = 0
        chunk = 1024 * 64
        while offset < len(view):
            piece = view[offset : offset + chunk]
            sock.sendall(struct.pack("!I", len(piece)) + piece.tobytes())
            offset += chunk
        sock.sendall(struct.pack("!I", 0))
        reply = b""
        while b"\0" not in reply:
            block = sock.recv(4096)
            if not block:
                break
            reply += block
    return interpret_clam(reply.split(b"\0", 1)[0].decode("utf-8", "replace"))


def ingest_file(client: WebUI, knowledge_id: str, path: Path) -> None:
    verdict = clam_scan(path)
    if verdict == "infected":
        raise RuntimeError(f"{path.name} was blocked by the virus scan and was not sent to Docling.")
    uploaded = client.upload_file(path)
    uploaded_id = file_id(uploaded)
    wait_until_processed(client, uploaded_id)
    client.request("POST", f"/api/v1/knowledge/{knowledge_id}/file/add", {"file_id": uploaded_id})


def scan_once(client: WebUI, state: dict) -> None:
    if not SHARED.exists():
        return
    for folder in sorted(path for path in SHARED.iterdir() if path.is_dir() and not path.name.startswith(".")):
        try:
            group = ensure_group(client, folder.name)
            knowledge = ensure_knowledge(client, group)
        except (WebUIError, RuntimeError) as exc:
            print(f"ingest: skipping {folder.name}: {exc}", flush=True)
            continue
        for file_path in sorted(path for path in folder.rglob("*") if path.is_file() and not path.name.startswith(".")):
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            key = str(file_path.relative_to(SHARED))
            if state["files"].get(key) == digest:
                continue
            try:
                ingest_file(client, knowledge["id"], file_path)
            except (WebUIError, RuntimeError, TimeoutError) as exc:
                print(f"ingest: {key} failed: {exc}", flush=True)
                continue
            state["files"][key] = digest
            save_state(state)
            print(f"ingest: indexed {key}", flush=True)


def main() -> None:
    email = os.environ["WEBUI_ADMIN_EMAIL"]
    password = os.environ["WEBUI_ADMIN_PASSWORD"]
    client = WebUI(BASE, email, password)
    state = load_state()
    while True:
        try:
            scan_once(client, state)
        except Exception as exc:  # keep the watcher alive across WebUI restarts
            print(f"ingest: {exc}", flush=True)
            client.token = ""
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
