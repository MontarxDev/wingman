"""Switch the chat model without cutting off a reply that already started.

A new turn waits while replies that began on the old model are still running.
When the last of those replies finishes, the next turn is sent to the new model.
Nothing here restarts a container. The caller does that after `phase` is steady.
"""

from __future__ import annotations

import fcntl
import json
import os
import time
from pathlib import Path


class SwapError(Exception):
    pass


def _blank() -> dict:
    return {
        "phase": "steady",
        "active_model": "",
        "active_engine": "",
        "pending_model": "",
        "pending_engine": "",
        "previous_model": "",
        "inflight": 0,
        "open": [],
        "held": [],
    }


class SwapBoard:
    def __init__(self, path: Path):
        self.path = Path(path)

    def status(self) -> dict:
        state = self._read()
        return {
            "phase": state.get("phase") or "steady",
            "active_model": state.get("active_model") or "",
            "active_engine": state.get("active_engine") or "",
            "pending_model": state.get("pending_model") or "",
            "pending_engine": state.get("pending_engine") or "",
            "previous_model": state.get("previous_model") or "",
            "inflight": int(state.get("inflight") or 0),
            "held": len(state.get("held") or []),
        }

    def request(self, *, model: str, engine: str) -> dict:
        model = (model or "").strip()
        engine = (engine or "").strip().lower()
        if engine not in {"ollama", "vllm", "both"}:
            raise SwapError("The engine must be ollama, vllm, or both.")
        if not model:
            raise SwapError("Name the model people should use next.")

        def change(state: dict) -> None:
            active = state.get("active_model") or ""
            inflight = len(state.get("open") or [])
            state["inflight"] = inflight
            # A reply that started before any model was recorded still counts.
            # Switching immediately would send the next turn at an engine that
            # is not listening yet, and the client times out with no status.
            if inflight <= 0:
                state["previous_model"] = active
                state["active_model"] = model
                state["active_engine"] = engine
                state["pending_model"] = ""
                state["pending_engine"] = ""
                state["phase"] = "steady"
                state["held"] = []
                return
            if not active:
                running = ""
                for row in state.get("open") or []:
                    running = str(row.get("model") or "")
                    if running:
                        break
                state["active_model"] = running
            state["phase"] = "draining"
            state["pending_model"] = model
            state["pending_engine"] = engine

        self._update(change)
        return self.status()

    def start(self, requested: str = "") -> dict:
        """Give this turn a model. A turn that arrives during a drain is held."""
        box: dict = {}

        def change(state: dict) -> None:
            if state.get("phase") == "draining" and state.get("open"):
                ident = os.urandom(8).hex()
                held = list(state.get("held") or [])
                held.append(ident)
                state["held"] = held
                box["ticket"] = {
                    "action": "hold",
                    "model": state.get("pending_model") or "",
                    "id": ident,
                    "passthrough": False,
                    "message": (
                        "A model change is finishing replies that already started. "
                        "Send this message again in a few seconds. The reply in progress is left alone."
                    ),
                }
                return
            if state.get("phase") == "draining":
                _promote(state)
            ident = os.urandom(8).hex()
            model = state.get("active_model") or requested
            open_rows = list(state.get("open") or [])
            open_rows.append({"id": ident, "model": model})
            state["open"] = open_rows
            state["inflight"] = len(open_rows)
            box["ticket"] = {"action": "serve", "model": model, "id": ident, "passthrough": False}

        self._update(change)
        return box["ticket"]

    def finish(self, ticket_id: str) -> dict:
        if not ticket_id:
            return self.status()

        def change(state: dict) -> None:
            state["open"] = [row for row in (state.get("open") or []) if row.get("id") != ticket_id]
            state["inflight"] = len(state["open"])
            if state.get("phase") == "draining" and not state["open"]:
                _promote(state)

        self._update(change)
        return self.status()

    def await_turn(self, ticket: dict, timeout: float = 25) -> dict:
        """Hold a new turn until the replies already running have finished.

        The wait does not keep the board lock, so the live stream can record
        that it ended. When the drain finishes, this turn is served on the
        model that just became active instead of hanging on a closed port.
        """
        if (ticket or {}).get("action") != "hold":
            return ticket
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = self._read()
            if (state.get("phase") or "steady") != "draining" or int(state.get("inflight") or 0) <= 0:
                return self.start(str(ticket.get("model") or ""))
            time.sleep(0.05)
        return ticket

    def _read(self) -> dict:
        if not self.path.is_file():
            return _blank()
        try:
            payload = json.loads(self.path.read_text() or "{}")
        except json.JSONDecodeError:
            return _blank()
        return payload if isinstance(payload, dict) else _blank()

    def _update(self, change) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                handle.seek(0)
                try:
                    state = json.loads(handle.read() or "{}")
                except json.JSONDecodeError:
                    state = {}
                if not isinstance(state, dict):
                    state = {}
                for key, value in _blank().items():
                    state.setdefault(key, value)
                change(state)
                text = json.dumps(state, indent=2) + "\n"
                handle.seek(0)
                handle.truncate()
                handle.write(text)
                handle.flush()
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass


def _promote(state: dict) -> None:
    state["previous_model"] = state.get("active_model") or ""
    state["active_model"] = state.get("pending_model") or state.get("active_model") or ""
    state["active_engine"] = state.get("pending_engine") or state.get("active_engine") or ""
    state["pending_model"] = ""
    state["pending_engine"] = ""
    state["phase"] = "steady"
    state["held"] = []


def engine_steps(current: str, target: str) -> list[str]:
    """What to start and stop after the drain, without running Docker."""
    current = (current or "ollama").lower()
    target = (target or "ollama").lower()
    if target == current:
        return ["keep the running engine"]
    steps = []
    if target in {"vllm", "both"} and current == "ollama":
        steps.append("start vllm and wait until it answers")
    if target == "ollama" and current in {"vllm", "both"}:
        steps.append("keep ollama for embeddings")
        steps.append("stop vllm after the drain reaches zero")
    if target == "both":
        steps.append("leave both engines up")
    if target == "vllm":
        steps.append("route new chats to vllm")
        steps.append("keep ollama for embeddings")
    if not steps:
        steps.append("route new chats to the selected engine")
    return steps
