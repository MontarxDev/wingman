"""Per-service environment slices. Containers do not receive the whole install file."""

from __future__ import annotations

import os
import sys
from pathlib import Path


class EnvParseError(ValueError):
    """The install env file could not be read. The message is safe to print."""

_DENY = {
    "WINGMAN_SMTP_PASSWORD",
    "POSTGRES_PASSWORD",
    "LDAP_BIND_PASSWORD",
    "ENTRA_CLIENT_SECRET",
}

_WEBUI_PREFIXES = (
    "WEBUI_",
    "ENABLE_",
    "OAUTH_",
    "MICROSOFT_",
    "LDAP_",
    "RAG_",
    "OLLAMA_",
    "OPENAI_",
    "USER_PERMISSIONS_",
    "AUDIT_",
    "DEFAULT_",
    "PGVECTOR_",
    "BYPASS_",
    "CONTENT_EXTRACTION_",
    "DOCLING_",
    "WEB_SEARCH_",
    "SEARXNG_",
    "HF_HUB_",
    "SCARF_",
    "ANONYMIZED_",
    "WHISPER_",
    "AUDIO_",
    "TRANSFORMERS_",
)

_NAMED = {
    "DATABASE_URL",
    "PGVECTOR_DB_URL",
    "VECTOR_DB",
    "JWT_EXPIRES_IN",
    "DO_NOT_TRACK",
    "GLOBAL_LOG_LEVEL",
    "WINGMAN_E2E_TASK_DUMP",
}


# The gate refreshes directory groups from the process environment. These are
# the keys that code reads. The rest of the install file stays off the container.
_CHAT_GATE_KEYS = (
    "WEBUI_ADMIN_EMAIL",
    "WINGMAN_AUTH",
    "LDAP_SERVER_HOST",
    "LDAP_ATTRIBUTE_FOR_MAIL",
    "LDAP_APP_DN",
    "LDAP_SEARCH_BASE",
    "LDAP_APP_PASSWORD",
    "MICROSOFT_CLIENT_TENANT_ID",
    "MICROSOFT_CLIENT_ID",
    "MICROSOFT_CLIENT_SECRET",
    "WINGMAN_ROLE_MAIN",
    "WINGMAN_ROLE_FAST",
    "WINGMAN_ROLE_TASK",
    "WINGMAN_ROLE_VISION",
    "WINGMAN_ROLE_CODE",
    "WINGMAN_ROLE_HELP",
    "WINGMAN_ALIAS_MAIN",
    "WINGMAN_ALIAS_FAST",
    "WINGMAN_ALIAS_TASK",
    "WINGMAN_ALIAS_VISION",
    "WINGMAN_ALIAS_CODE",
    "WINGMAN_ALIAS_HELP",
    "WHISPER_MODEL",
)


_PROXY_ROLES = ("MAIN", "FAST", "TASK", "EMBED", "RERANK", "VISION", "GUARD", "CODE", "SPEECH", "HELP")


def scoped_env(env: dict, service: str) -> dict:
    if service == "chat-gate":
        return {key: env[key] for key in _CHAT_GATE_KEYS if key in env}
    if service == "ingest":
        keys = ("WEBUI_ADMIN_EMAIL", "WINGMAN_PUBLIC_GROUPS", "WINGMAN_INGEST_INTERVAL")
        return {key: env[key] for key in keys if key in env}
    if service == "ollama-proxy":
        kept = {}
        for role in _PROXY_ROLES:
            for prefix in ("WINGMAN_ALIAS_", "WINGMAN_ROLE_"):
                key = prefix + role
                if key in env:
                    kept[key] = env[key]
        return kept
    if service == "open-webui":
        kept = {}
        for key, value in env.items():
            if key in _DENY:
                continue
            if key in _NAMED or key.startswith(_WEBUI_PREFIXES):
                kept[key] = value
        return kept
    return {}


def _closed_quote(value: str) -> bool:
    if len(value) < 2 or not value.startswith('"'):
        return True
    if not value.endswith('"'):
        return False
    inner = value[1:-1]
    escaped = False
    for char in inner:
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == '"':
            return False
    return not escaped


def require_env_text(text: str) -> None:
    """Refuse a file that is not KEY=value text. The error names the line."""
    if "\x00" in text:
        raise EnvParseError(
            "Wingman could not read the env file. It contains characters that are not text. "
            "The file was left in place. Fix it and run the update again."
        )
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if not key or any(char.isspace() for char in key):
            raise EnvParseError(
                f"Wingman could not read the env file. Line {number} has no setting name. "
                "The file was left in place. Fix it and run the update again."
            )
        if value.startswith('"') and not _closed_quote(value):
            raise EnvParseError(
                f"Wingman could not read the env file. Line {number} has an unfinished quoted value. "
                "The file was left in place. Fix it and run the update again."
            )


def _write_private(path: Path, text: str) -> None:
    """Create the file as mode 0600. A symlink is refused, and the mode is set before the bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def write_service_envs(env: dict, directory: Path, *, only_missing: bool = False, warnings: list | None = None) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for service in ("open-webui", "chat-gate", "ingest", "ollama-proxy"):
        lines = [f"{key}={value}" for key, value in scoped_env(env, service).items()]
        body = "\n".join(lines) + ("\n" if lines else "")
        path = directory / service
        if only_missing and path.exists():
            try:
                current = path.read_text()
            except OSError:
                current = ""
            if current != body and warnings is not None:
                warnings.append(f"Left {path.name} unchanged. It does not match the generated settings.")
            continue
        _write_private(path, body)


def ensure_service_env_dir(env_path: Path, warnings: list | None = None) -> Path | None:
    """Write env.d files that are missing. Leave a hand-edited file in place.

    Compose refuses to start when env.d/ollama-proxy is absent. Fresh setup
    writes the directory. An upgrade writes a missing file and warns when an
    existing file would change, instead of replacing it.
    """
    path = Path(env_path)
    if not path.is_file():
        return None
    from lib.render_env import parse_env

    try:
        text = path.read_text()
    except OSError as exc:
        raise EnvParseError(
            "Wingman could not read the env file. The file was left in place. Fix it and run the update again."
        ) from exc
    require_env_text(text)
    notes = warnings if warnings is not None else []
    start = len(notes)
    directory = path.parent / "env.d"
    proxy = directory / "ollama-proxy"
    before = proxy.read_text() if proxy.is_file() else None
    write_service_envs(parse_env(text), directory, only_missing=True, warnings=notes)
    for line in notes[start:]:
        print(line, file=sys.stderr)
    if not proxy.is_file() or before == proxy.read_text():
        return None
    return proxy
