"""Shared secret between the chat gate and the Open WebUI guard.

A container that can route to the chat service still has to present this
header. The gate adds it. Callers do not. Comparison is constant-time.
An empty secret refuses every request.
"""

from __future__ import annotations

import hmac
from pathlib import Path

HEADER = "X-Wingman-Gate"


def load_secret(path: str | Path | None) -> str:
    if not path:
        return ""
    file = Path(path)
    try:
        return file.read_text().strip() if file.is_file() else ""
    except OSError:
        return ""


def header_ok(presented: str, secret: str) -> bool:
    if not secret or not presented:
        return False
    try:
        return hmac.compare_digest(presented, secret)
    except (TypeError, ValueError):
        return False


def request_allowed(peer: str, path: str, presented: str, secret: str) -> bool:
    """Local health checks may run inside the guard. Everything else needs the secret."""
    bare = (path or "").split("?", 1)[0].rstrip("/") or "/"
    if bare in {"/health", "/healthz"} and (peer or "") in {"127.0.0.1", "::1"}:
        return True
    return header_ok(presented, secret)


def stamp(headers: dict, secret: str) -> dict:
    """Return a copy that carries the gate secret and drops a caller-supplied one."""
    cleaned = {key: value for key, value in headers.items() if key.lower() != HEADER.lower()}
    if secret:
        cleaned[HEADER] = secret
    return cleaned
