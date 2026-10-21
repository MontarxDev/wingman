"""
title: Laya Router
author: localdesk
version: 0.1.0
description: Optional CPU router. Never attaches a knowledge base outside the user's groups.
"""

from __future__ import annotations

import json
import urllib.request

try:
    from pydantic import BaseModel, Field
except ImportError:  # Unit tests import the routing helpers without Open WebUI's deps.
    BaseModel = None
    Field = None


def decide_route(user_groups, candidate, group_kb) -> str | None:
    """Fail closed. A missing group list or an out-of-group id is not attached."""
    if not candidate or not user_groups:
        return None
    allowed = set()
    for name in user_groups:
        allowed.update(group_kb.get(name, []))
    if candidate in allowed:
        return candidate
    return None


def filter_attachments(files, user_groups, group_kb, laya_choice):
    kept = list(files or [])
    chosen = decide_route(user_groups, laya_choice, group_kb)
    if chosen and not any(item.get("id") == chosen for item in kept):
        kept.append({"type": "collection", "id": chosen})
    return kept


class Filter:
    def __init__(self):
        if BaseModel is None:
            raise RuntimeError("pydantic is required to run this filter inside Open WebUI")

        class Valves(BaseModel):
            laya_url: str = Field(default="http://laya-serve:8000")
            laya_api_key: str = Field(default="")
            # JSON object: {"Staff": ["knowledge-id"], ...}. Only these ids may be attached.
            group_knowledge: str = Field(default="{}")
            priority: int = 0

        self.valves = Valves()
        self.Valves = Valves

    def inlet(self, body: dict, __user__: dict | None = None) -> dict:
        user = __user__ or {}
        groups = user.get("groups") or []
        if groups and isinstance(groups[0], dict):
            groups = [item.get("name") for item in groups if item.get("name")]
        try:
            mapping = json.loads(self.valves.group_knowledge or "{}")
        except json.JSONDecodeError:
            mapping = {}
        choice = _ask_laya(self.valves.laya_url, self.valves.laya_api_key, body, list(mapping.keys()))
        body["files"] = filter_attachments(body.get("files"), groups, mapping, choice)
        return body


def _ask_laya(url: str, api_key: str, body: dict, group_names: list[str]) -> str | None:
    """Ask Laya which group knowledge base fits. Errors return None (no route)."""
    if not url or not group_names:
        return None
    messages = body.get("messages") or []
    text = ""
    if messages:
        text = messages[-1].get("content") or ""
        if not isinstance(text, str):
            text = ""
    payload = {
        "state": text[:4000],
        "questions": [
            {
                "id": "kb",
                "type": "choice",
                "choices": group_names,
            }
        ],
    }
    data = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(url.rstrip("/") + "/v1/systemone", data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            parsed = json.loads(response.read().decode())
    except Exception:
        return None
    answers = parsed.get("answers") or parsed.get("result") or []
    if isinstance(answers, dict):
        choice = answers.get("kb") or answers.get("choice")
        return choice if isinstance(choice, str) else None
    if isinstance(answers, list) and answers:
        first = answers[0]
        if isinstance(first, dict):
            value = first.get("choice") or first.get("value")
            return value if isinstance(value, str) else None
    return None
