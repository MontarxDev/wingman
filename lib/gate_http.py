"""Request checks shared by chat-gate and webui-guard.

Both containers mount /opt/wingman. Each process keeps its own semaphore.
The slot count is read here so the two copies cannot drift.
"""

from __future__ import annotations

import os
from urllib.parse import unquote

_STATIC_PREFIXES = ("/_app/", "/static/", "/assets/", "/favicon", "/audio/", "/manifest")
_STATIC_SUFFIXES = (".js", ".css", ".png", ".svg", ".woff", ".woff2", ".map", ".ico", ".webp", ".gif", ".jpg", ".jpeg")


def static_asset(target: str) -> bool:
    """The chat page loads many files at once. Those must not trip the sign-in limit."""
    path = target.split("?", 1)[0]
    if path.startswith(_STATIC_PREFIXES):
        return True
    return path.endswith(_STATIC_SUFFIXES)


BUSY_MARKER = "Transcription is busy"
BUSY_DETAIL = BUSY_MARKER + ". Try again in a few minutes."
BUSY_MEETING = BUSY_MARKER + ". The recording was saved; try again in a few minutes."


def routed_target(path: str) -> str:
    """The path Uvicorn dispatches. The query is not part of the route."""
    return unquote(path.split("?", 1)[0])


def transcribe_limit() -> int:
    raw = os.environ.get("WINGMAN_GUARD_TRANSCRIBE_SLOTS", "")
    try:
        value = int(str(raw).strip() or "2")
    except ValueError:
        return 2
    if value <= 0:
        return 2
    return value


def _dot_segment(path: str) -> bool:
    return "//" in path or "/./" in path or "/../" in path or path.endswith("/.") or path.endswith("/..")


def accepted_target(target: str) -> bool:
    """False when the raw path is not the route the server will dispatch.

    Uvicorn decodes %XX before routing, so a check of the raw path misses
    /api/v1/%66iles. '//' and dot segments are the same kind of mismatch.
    A '%' stays only for a static prefix. A suffix such as .js is not enough,
    and an /api path is never that prefix.
    """
    if not target.startswith("/") or _dot_segment(target):
        return False
    if "%" not in target:
        return True
    decoded = unquote(target)
    if not decoded.startswith("/") or "%" in decoded or _dot_segment(decoded) or decoded.startswith("/api"):
        return False
    return decoded.startswith(_STATIC_PREFIXES)
