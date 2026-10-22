"""Open WebUI filter. Inlet runs before retrieval. request runs after it.

Both calls use the same query-time rules as the chat gate. A collection, file,
upload, or model attachment that is not allowed never becomes a chunk, and a
chunk that still arrives is removed before the model sees it.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if "/opt/wingman" not in sys.path:
    sys.path.insert(0, "/opt/wingman")

from lib.compat import env_get

from lib.security.controls import retrieval_allowed  # noqa: E402


def allow(policy: dict, knowledge: str, groups: list[str], checked_at: datetime, now: datetime) -> bool:
    return retrieval_allowed(policy, knowledge, groups, checked_at, now)


def _user(raw: dict | None) -> dict:
    raw = raw or {}
    groups = raw.get("groups") or []
    if groups and isinstance(groups[0], dict):
        groups = [item.get("name") for item in groups if item.get("name")]
    return {
        "email": raw.get("email") or "",
        "groups": groups,
        "checked_at": raw.get("checked_at") or "",
    }


def _runtime():
    from lib.retrieval import load_runtime, runtime_user

    policy, catalog = load_runtime(
        Path(env_get("WINGMAN_ACCESS", "/etc/wingman/access.yaml")),
        Path(env_get("WINGMAN_CATALOG", "/etc/wingman/retrieval-catalog.json")),
    )
    return policy, catalog


class Filter:
    def __init__(self):
        self.file_handler = False
        self.toggle = False

    def inlet(self, body: dict, __user__: dict | None = None) -> dict:
        from lib.retrieval import filter_chat_body, runtime_user

        policy, catalog = _runtime()
        user = runtime_user(_user(__user__))
        if __user__ and __user__.get("checked_at"):
            user["checked_at"] = __user__["checked_at"]
        return filter_chat_body(body, policy, user, catalog, datetime.now(timezone.utc))

    def request(self, body: dict, __user__: dict | None = None) -> dict:
        from lib.retrieval import runtime_user, scrub_messages

        policy, catalog = _runtime()
        user = runtime_user(_user(__user__))
        if __user__ and __user__.get("checked_at"):
            user["checked_at"] = __user__["checked_at"]
        return scrub_messages(body, policy, user, catalog, datetime.now(timezone.utc))
