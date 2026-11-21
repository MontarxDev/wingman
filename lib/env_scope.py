"""Per-service environment slices. Containers do not receive the whole install file."""

from __future__ import annotations

import os
from pathlib import Path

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


def _write_private(path: Path, text: str) -> None:
    """Create the file as mode 0600. A later chmod would leave a 0644 window."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def write_service_envs(env: dict, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for service in ("open-webui", "chat-gate", "ingest", "ollama-proxy"):
        lines = [f"{key}={value}" for key, value in scoped_env(env, service).items()]
        text = "\n".join(lines) + ("\n" if lines else "")
        _write_private(directory / service, text)


def ensure_service_env_dir(env_path: Path) -> Path | None:
    """Write env.d beside an install env file. A missing file is left alone.

    Compose refuses to start when env.d/ollama-proxy is absent. Fresh setup
    writes the directory. An upgrade of an older install has to write it too.
    """
    path = Path(env_path)
    if not path.is_file():
        return None
    from lib.render_env import parse_env

    directory = path.parent / "env.d"
    proxy = directory / "ollama-proxy"
    before = proxy.read_text() if proxy.is_file() else None
    write_service_envs(parse_env(path.read_text()), directory)
    if before == proxy.read_text():
        return None
    return proxy
