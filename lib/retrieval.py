"""Query-time retrieval filter.

Open WebUI still stores the chunks. This module decides which of them a person
may receive: shared collections, uploads, model attachments, search hits, and
citations. A missing policy, an unknown id, or a directory check older than
15 minutes is a deny.
"""

from __future__ import annotations

from lib.compat import env_get

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

from lib.reuse import fence_untrusted
from lib.security.controls import load_policy, membership_stale, new_breakglass, retrieval_allowed

_LOCK = threading.Lock()
_SOURCE = re.compile(r"<source\b[^>]*>.*?</source>", re.IGNORECASE | re.DOTALL)
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{11,}")


def _now(value: datetime | None = None) -> datetime:
    current = value or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current


def _when(value) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def group_names(value) -> list[str]:
    names = []
    for item in value or []:
        if isinstance(item, str) and item.strip():
            names.append(item.strip())
        elif isinstance(item, dict) and item.get("name"):
            names.append(str(item["name"]).strip())
    return names


class Catalog:
    def __init__(self, documents: list[dict] | None = None):
        self.documents = [dict(item) for item in (documents or [])]

    def add(self, document: dict) -> None:
        self.upsert(document)

    def upsert(self, document: dict) -> None:
        ident = str(document.get("id") or "")
        if not ident:
            raise ValueError("A catalog document needs an id.")
        kept = [item for item in self.documents if str(item.get("id")) != ident]
        kept.append(dict(document))
        self.documents = kept

    def get(self, ident: str) -> dict | None:
        for item in self.documents:
            if str(item.get("id")) == str(ident):
                return item
        return None

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps({"documents": self.documents}, indent=2) + "\n"
        temporary = path.with_suffix(path.suffix + ".tmp")
        try:
            temporary.write_text(text)
            temporary.replace(path)
        except OSError:
            path.write_text(text)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @classmethod
    def load(cls, path: Path) -> "Catalog":
        if not path.is_file():
            return cls()
        try:
            payload = json.loads(path.read_text() or "{}")
        except json.JSONDecodeError:
            return cls()
        documents = payload.get("documents") if isinstance(payload, dict) else None
        if not isinstance(documents, list):
            return cls()
        return cls([item for item in documents if isinstance(item, dict)])


def _citation_basename(name: str) -> str:
    text = str(name or "").strip()
    if " / " in text:
        text = text.split(" / ")[-1].strip()
    base = Path(text).name
    return base


def annotate_citations(payload, catalog: Catalog):
    """Show the file name. An empty label, a folder name, or "folder / file" becomes the file."""
    if isinstance(payload, list):
        return [annotate_citations(item, catalog) for item in payload]
    if not isinstance(payload, dict):
        return payload
    source = payload.get("source")
    if isinstance(source, dict):
        current = str(source.get("name") or "").strip()
        if not current.startswith("/"):
            ident = str(source.get("id") or source.get("file_id") or "")
            document = catalog.get(ident) if ident else None
            catalog_name = str(document.get("name") or "") if document else ""
            if not catalog_name:
                meta = payload.get("metadata")
                if isinstance(meta, dict):
                    catalog_name = str(meta.get("name") or "")
                elif isinstance(meta, list) and meta and isinstance(meta[0], dict):
                    catalog_name = str(meta[0].get("name") or "")
            base = _citation_basename(catalog_name) if catalog_name and not catalog_name.startswith("/") else ""
            folder = catalog_name.split(" / ")[0].strip() if " / " in catalog_name else ""
            replace = False
            if not current and base:
                replace = True
            elif base and current in {catalog_name, folder, f"{folder} / {base}"}:
                replace = True
            elif " / " in current:
                base = _citation_basename(current)
                replace = bool(base)
            if replace and base:
                source = dict(source)
                source["name"] = base
                payload = dict(payload)
                payload["source"] = source
    return {key: annotate_citations(value, catalog) if key != "source" else value for key, value in payload.items()}


def remember(path: Path, document: dict) -> None:
    with _LOCK:
        catalog = Catalog.load(path)
        catalog.upsert(document)
        catalog.save(path)


def enroll_totp(secrets_dir: Path, email: str) -> str:
    """Write a per-user authenticator secret. The caller shows it once."""
    secret = new_breakglass()["totp_secret"]
    folder = secrets_dir / "totp"
    folder.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(folder, 0o700)
    except OSError:
        pass
    safe = email.strip().lower().replace("/", "_")
    path = folder / safe
    from lib.env_scope import _write_private

    _write_private(path, secret + "\n")
    return secret


def remove_totp(secrets_dir: Path, email: str) -> None:
    """Delete a per-user authenticator secret. A missing file is fine."""
    safe = email.strip().lower().replace("/", "_")
    path = secrets_dir / "totp" / safe
    try:
        path.unlink()
    except FileNotFoundError:
        return


def totp_secret(secrets_dir: Path, email: str, admin_email: str = "") -> str:
    safe = email.strip().lower().replace("/", "_")
    personal = secrets_dir / "totp" / safe
    if personal.is_file():
        return personal.read_text().strip()
    if admin_email and email.strip().lower() == admin_email.strip().lower():
        shared = secrets_dir / "breakglass.totp"
        if shared.is_file():
            return shared.read_text().strip()
    return ""


def mfa_mode(auth: str, explicit: str | None = None) -> str:
    if explicit in {"totp", "entra"}:
        return explicit
    return "entra" if auth == "entra" else "totp"


def sso_mfa_ok(claims: dict | None) -> bool:
    """True when the identity provider says this sign-in used MFA."""
    claims = claims or {}
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    if any(str(item).lower() == "mfa" for item in amr):
        return True
    acrs = claims.get("acrs") or []
    if isinstance(acrs, str):
        acrs = [acrs]
    return any("mfa" in str(item).lower() for item in acrs)


def jwt_payload(token: str) -> dict:
    parts = (token or "").split(".")
    if len(parts) < 2:
        return {}
    import base64

    padded = parts[1] + ("=" * (-len(parts[1]) % 4))
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()))
    except (json.JSONDecodeError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _checked(user: dict, now: datetime) -> datetime | None:
    return _when(user.get("checked_at"))


def _stale(user: dict, now: datetime) -> bool:
    checked = _checked(user, now)
    if checked is None:
        return True
    return membership_stale(checked, now)


def document_visible(document: dict, policy: dict, user: dict, now: datetime | None = None) -> bool:
    now = _now(now)
    if _stale(user, now):
        return False
    groups = group_names(user.get("groups"))
    knowledge = str(document.get("knowledge") or "")
    kind = str(document.get("kind") or "")
    if kind == "upload" and not knowledge:
        owner = str(document.get("owner") or "").strip().lower()
        return bool(owner) and owner == str(user.get("email") or "").strip().lower()
    if not knowledge:
        return False
    row = (policy.get("knowledge") or {}).get(knowledge)
    checked = _checked(user, now)
    if row is not None:
        return retrieval_allowed(policy, knowledge, groups, checked, now)
    allow = document.get("allow_groups") or []
    deny = document.get("deny_groups") or []
    if allow or deny:
        synthetic = {"knowledge": {knowledge: {"allow_groups": list(allow), "deny_groups": list(deny)}}}
        return retrieval_allowed(synthetic, knowledge, groups, checked, now)
    return False


def _matches(item: dict, catalog: Catalog) -> list[dict]:
    found: list[dict] = []
    seen: set[str] = set()

    def take(document: dict | None) -> None:
        if not document:
            return
        ident = str(document.get("id"))
        if ident in seen:
            return
        seen.add(ident)
        found.append(document)

    idents = []
    for key in ("id", "file_id", "collection_name", "resource_id"):
        if item.get(key):
            idents.append(str(item[key]))
    for ident in item.get("collection_names") or []:
        idents.append(str(ident))
    for ident in idents:
        take(catalog.get(ident))
    if found:
        return found
    name = str(item.get("name") or item.get("filename") or "")
    heads = {name}
    if " / " in name:
        heads.add(name.split(" / ", 1)[0])
    knowledge = str(item.get("knowledge") or "")
    if knowledge:
        heads.add(knowledge)
    for document in catalog.documents:
        if document.get("name") in heads or document.get("knowledge") in heads:
            take(document)
    return found


def keep_item(item: dict, policy: dict, user: dict, catalog: Catalog, now: datetime | None = None) -> bool:
    if not isinstance(item, dict):
        return False
    documents = _matches(item, catalog)
    if not documents:
        return False
    return all(document_visible(document, policy, user, now) for document in documents)


def _clean_items(items, policy, user, catalog, now) -> list:
    kept = []
    for item in items or []:
        if isinstance(item, dict) and keep_item(item, policy, user, catalog, now):
            kept.append(item)
    return kept


def filter_chat_body(body: dict, policy: dict, user: dict, catalog: Catalog, now: datetime | None = None) -> dict:
    """Drop collections, files, and model knowledge the caller cannot retrieve."""
    now = _now(now)
    body = json.loads(json.dumps(body))
    if isinstance(body.get("files"), list):
        body["files"] = _clean_items(body.get("files"), policy, user, catalog, now)
    metadata = body.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("files"), list):
        metadata["files"] = _clean_items(metadata.get("files"), policy, user, catalog, now)
    for key in ("model", "model_item"):
        model = body.get(key)
        if not isinstance(model, dict):
            continue
        info = model.get("info")
        if not isinstance(info, dict):
            continue
        meta = info.get("meta")
        if not isinstance(meta, dict) or not isinstance(meta.get("knowledge"), list):
            continue
        meta["knowledge"] = _clean_items(meta.get("knowledge"), policy, user, catalog, now)
    return disarm_untrusted(body)


_UNTRUSTED_MARKS = ("[untrusted document]", "<source", "resource-id=")


def carries_untrusted(body: dict) -> bool:
    """True when this turn includes a document, an upload, or retrieved text."""
    if isinstance(body.get("files"), list) and body["files"]:
        return True
    for key in ("model", "model_item"):
        model = body.get(key)
        if not isinstance(model, dict):
            continue
        info = model.get("info")
        if isinstance(info, dict):
            meta = info.get("meta")
            if isinstance(meta, dict) and meta.get("knowledge"):
                return True
    try:
        blob = json.dumps(body.get("messages") or "")
    except (TypeError, ValueError):
        return False
    return any(mark in blob for mark in _UNTRUSTED_MARKS)


def disarm_untrusted(body: dict) -> dict:
    """A document must not be able to call a tool or start an outbound action.

    Tool definitions are removed for that turn. A tool result that arrived
    inside the same request is dropped. The model still answers from the text.
    """
    if not isinstance(body, dict) or not carries_untrusted(body):
        return body
    cleaned = dict(body)
    cleaned.pop("tools", None)
    cleaned.pop("functions", None)
    cleaned["tool_choice"] = "none"
    messages = []
    for message in cleaned.get("messages") or []:
        if not isinstance(message, dict):
            messages.append(message)
            continue
        if message.get("role") == "tool":
            continue
        if message.get("tool_calls"):
            message = {key: value for key, value in message.items() if key != "tool_calls"}
        messages.append(message)
    cleaned["messages"] = messages
    return cleaned


def _denied_tokens(policy: dict, user: dict, catalog: Catalog, now: datetime) -> set[str]:
    tokens: set[str] = set()
    for document in catalog.documents:
        if document_visible(document, policy, user, now):
            continue
        for marker in (document.get("id"), document.get("knowledge"), document.get("name")):
            if marker and len(str(marker)) >= 4:
                tokens.add(str(marker))
        text = str(document.get("text") or "")
        if len(text) >= 8:
            tokens.add(text)
        tokens.update(token for token in _TOKEN.findall(text))
    return tokens


def _source_allowed(block: str, policy: dict, user: dict, catalog: Catalog, now: datetime) -> bool:
    denied = _denied_tokens(policy, user, catalog, now)
    if any(token and token in block for token in denied):
        return False
    for ident in re.findall(r'resource-id="([^"]+)"', block):
        document = catalog.get(ident)
        if document is None or not document_visible(document, policy, user, now):
            return False
    return True


def scrub_text(text: str, policy: dict, user: dict, catalog: Catalog, now: datetime | None = None) -> str:
    now = _now(now)
    if not isinstance(text, str) or not text:
        return text

    def replace(match: re.Match) -> str:
        block = match.group(0)
        if _source_allowed(block, policy, user, catalog, now):
            return block
        return ""

    cleaned = _SOURCE.sub(replace, text)
    for token in sorted(_denied_tokens(policy, user, catalog, now), key=len, reverse=True):
        if len(token) >= 8:
            cleaned = cleaned.replace(token, "")
    return cleaned


def _citation_visible(payload: dict, policy: dict, user: dict, catalog: Catalog, now: datetime) -> bool:
    item = {}
    source = payload.get("source")
    if isinstance(source, dict):
        item.update(source)
    metadata = payload.get("metadata")
    if isinstance(metadata, list) and metadata and isinstance(metadata[0], dict):
        item.setdefault("id", metadata[0].get("file_id") or metadata[0].get("id"))
        item.setdefault("knowledge", metadata[0].get("knowledge") or metadata[0].get("collection_name"))
        item.setdefault("name", metadata[0].get("name"))
    elif isinstance(metadata, dict):
        item.setdefault("id", metadata.get("file_id") or metadata.get("id"))
        item.setdefault("knowledge", metadata.get("knowledge"))
    if not item:
        return False
    return keep_item(item, policy, user, catalog, now)


def scrub_payload(payload, policy: dict, user: dict, catalog: Catalog, now: datetime | None = None):
    now = _now(now)
    if isinstance(payload, str):
        return scrub_text(payload, policy, user, catalog, now)
    if isinstance(payload, list):
        cleaned = []
        for item in payload:
            if isinstance(item, dict) and ("source" in item or "document" in item) and not _citation_visible(item, policy, user, catalog, now):
                continue
            cleaned.append(scrub_payload(item, policy, user, catalog, now))
        return cleaned
    if isinstance(payload, dict):
        if "documents" in payload and "metadatas" in payload:
            return _scrub_hits(payload, policy, user, catalog, now)
        return {key: scrub_payload(value, policy, user, catalog, now) for key, value in payload.items()}
    return payload


def _scrub_hits(payload: dict, policy: dict, user: dict, catalog: Catalog, now: datetime) -> dict:
    documents = payload.get("documents")
    metadatas = payload.get("metadatas")
    if not isinstance(documents, list):
        return {key: scrub_payload(value, policy, user, catalog, now) for key, value in payload.items()}
    new_docs = []
    new_meta = []
    for index, row in enumerate(documents):
        meta_row = metadatas[index] if isinstance(metadatas, list) and index < len(metadatas) and isinstance(metadatas[index], list) else []
        if not isinstance(row, list):
            new_docs.append(scrub_payload(row, policy, user, catalog, now))
            new_meta.append(meta_row)
            continue
        kept_docs = []
        kept_meta = []
        for chunk_index, chunk in enumerate(row):
            meta = meta_row[chunk_index] if chunk_index < len(meta_row) and isinstance(meta_row[chunk_index], dict) else {}
            item = {
                "id": meta.get("file_id") or meta.get("id"),
                "knowledge": meta.get("knowledge") or meta.get("collection_name"),
                "name": meta.get("name") or meta.get("source"),
                "type": "file",
            }
            if not keep_item(item, policy, user, catalog, now):
                continue
            kept = scrub_text(chunk, policy, user, catalog, now) if isinstance(chunk, str) else chunk
            kept_docs.append(fence_untrusted(kept) if isinstance(kept, str) else kept)
            kept_meta.append(meta)
        new_docs.append(kept_docs)
        new_meta.append(kept_meta)
    payload = dict(payload)
    payload["documents"] = new_docs
    payload["metadatas"] = new_meta
    return payload


def scrub_messages(body: dict, policy: dict, user: dict, catalog: Catalog, now: datetime | None = None) -> dict:
    return scrub_payload(body, policy, user, catalog, now)


def load_runtime(access_path: Path | None = None, catalog_path: Path | None = None) -> tuple[dict, Catalog]:
    access = access_path or Path(env_get("WINGMAN_ACCESS", "/etc/wingman/access.yaml"))
    catalog = catalog_path or Path(env_get("WINGMAN_CATALOG", "/etc/wingman/retrieval-catalog.json"))
    text = access.read_text() if access.is_file() else "knowledge: {}\n"
    return load_policy(text), Catalog.load(catalog)


def runtime_user(user: dict | None, membership_path: Path | None = None) -> dict:
    user = dict(user or {})
    user["groups"] = group_names(user.get("groups"))
    user["email"] = str(user.get("email") or "")
    if user.get("checked_at"):
        return user
    path = membership_path or Path(env_get("WINGMAN_MEMBERSHIP", "/etc/wingman/membership.json"))
    raw = None
    if path.is_file():
        try:
            raw = (json.loads(path.read_text() or "{}") or {}).get(user["email"].lower())
        except json.JSONDecodeError:
            raw = None
    if isinstance(raw, dict):
        checked = str(raw.get("checked_at") or "")
    else:
        checked = str(raw or "")
    user["checked_at"] = checked
    return user
