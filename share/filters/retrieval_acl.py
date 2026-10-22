"""Query-time access check. Open WebUI should call this before it returns chunks.

Membership older than 15 minutes is denied until the directory sync runs again.
A knowledge base with no policy entry is denied. deny_groups win.
"""

from __future__ import annotations

from datetime import datetime

from lib.security.controls import retrieval_allowed


def allow(policy: dict, knowledge: str, groups: list[str], checked_at: datetime, now: datetime) -> bool:
    return retrieval_allowed(policy, knowledge, groups, checked_at, now)
