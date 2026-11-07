"""Shared offline wheelhouse check for installer and image tests.

The check reads the lock and the selected directory. It does not download,
rewrite the lock, or start pip. A missing set is reported here, before those
heavy steps.
"""

from __future__ import annotations

import json
from pathlib import Path

from lib.skillspector import child_wheelhouse, docker_wheelhouse, offline_wheelhouse_preflight

ROOT = Path(__file__).resolve().parents[1]


def require_offline_wheelhouse(role: str) -> Path:
    lock = json.loads((ROOT / "supply" / "skillspector.lock.json").read_text())
    directory = docker_wheelhouse(ROOT) if role == "docker-context" else child_wheelhouse(ROOT)
    offline_wheelhouse_preflight(directory, lock, role=role)
    return directory
