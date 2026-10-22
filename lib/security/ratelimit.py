"""In-process request counter.

The pinned Caddy image has no rate-limit module. This counter is the gap.
It lives in the chat-gate process and resets when that process restarts.
"""

from __future__ import annotations

from datetime import datetime, timezone


class RateWindow:
    def __init__(self, limit: int = 120, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self.hits: dict[str, list[datetime]] = {}

    def allow(self, client: str, now: datetime) -> bool:
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        address = (client or "").strip() or "unknown"
        kept = []
        for stamp in self.hits.get(address, []):
            if (now - stamp).total_seconds() < self.window_seconds:
                kept.append(stamp)
        if len(kept) >= self.limit:
            self.hits[address] = kept
            return False
        kept.append(now)
        self.hits[address] = kept
        return True
