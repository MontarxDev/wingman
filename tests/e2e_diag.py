#!/usr/bin/env python3
"""Time one direct knowledge create and one embed. Always exits 0.

These lines are diagnostic. They do not change the later ingest assertions.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

# Each probe is killed here if Open WebUI or the proxy never returns.
HARD_TIMEOUT = 150
ENV_PATH = Path("/etc/wingman/env")
COMPOSE = Path("/opt/wingman/compose/docker-compose.yml")
TOKEN = Path("/etc/wingman/ingest/webui-token")


def _compose(mode: str, token: str) -> None:
    command = [
        "docker",
        "compose",
        "--env-file",
        str(ENV_PATH),
        "-f",
        str(COMPOSE),
        "exec",
        "-T",
        "-e",
        "WINGMAN_DIAG_TOKEN",
        "open-webui",
        "python3",
        "-m",
        "lib.e2e_diag",
        mode,
    ]
    env = dict(os.environ)
    if token:
        env["WINGMAN_DIAG_TOKEN"] = token
    try:
        completed = subprocess.run(
            command,
            env=env,
            text=True,
            capture_output=True,
            timeout=HARD_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = ((exc.stdout or "") + (exc.stderr or "")).strip()
        if out:
            print(out, flush=True)
        print(f"diag: {mode} -> timeout in {HARD_TIMEOUT:.1f}s", flush=True)
        return
    text = ((completed.stdout or "") + (completed.stderr or "")).strip()
    if text:
        print(text, flush=True)
    if completed.returncode != 0 and "diag:" not in text:
        print(f"diag: {mode} -> error in 0.0s exit {completed.returncode}", flush=True)


def main() -> None:
    token = ""
    try:
        if TOKEN.is_file():
            token = TOKEN.read_text().strip()
    except OSError:
        token = ""
    if not token:
        print("diag: direct knowledge/create -> error in 0.0s missing token", flush=True)
    _compose("direct", token)
    _compose("embed", token)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"diag: probes -> error in 0.0s {exc}", flush=True)
    sys.exit(0)
