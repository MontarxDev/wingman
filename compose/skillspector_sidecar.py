"""SkillSpector scans for the chat gate.

This process is started with no network. It runs the pinned scanner directly.
The chat-gate container cannot unshare a network namespace, so it sends the
skill text here over a unix socket instead.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ["WINGMAN_SKILLSPECTOR_ISOLATED"] = "1"
os.environ.pop("WINGMAN_SKILLSPECTOR_SOCKET", None)

from lib.skillspector import (  # noqa: E402
    _direct_scan,
    _finish_report,
    build_scan_env,
    read_pin,
    scan_text,
)


def scan_directory(path: str) -> dict:
    """Scan a skill directory with the binary. No unshare: this container has no network."""
    allowed = os.environ.get("WINGMAN_SKILLSPECTOR_SCAN_ROOT", "").strip()
    binary = os.environ.get("WINGMAN_SKILLSPECTOR", "").strip()
    if not allowed or not binary:
        return {"blocked": True, "recommendation": "UNSCANNED", "score": None}
    root = Path(path).resolve()
    base = Path(allowed).resolve()
    if root != base and base not in root.parents:
        return {"blocked": True, "recommendation": "UNSCANNED", "score": None}
    command = _direct_scan(binary, root, llm=False)
    if "unshare" in command:
        return {"blocked": True, "recommendation": "UNSCANNED", "score": None}
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=120,
        env=build_scan_env(llm=False),
        check=False,
    )
    report = _finish_report(completed, read_pin(), llm=False)
    if report is None:
        return {"blocked": True, "recommendation": "UNSCANNED", "score": None}
    return report


def handle(request: dict) -> dict:
    report = scan_text(
        str(request.get("text") or ""),
        kind=str(request.get("kind") or "skill"),
        llm=bool(request.get("llm")),
    )
    if request.get("directory"):
        report["directory"] = scan_directory(str(request.get("directory")))
    return report


def serve(path: str) -> None:
    sock_path = Path(path)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists() or sock_path.is_symlink():
        sock_path.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    os.chmod(sock_path, 0o660)
    server.listen(4)
    while True:
        conn, _addr = server.accept()
        with conn:
            data = b""
            while b"\n" not in data and len(data) < 1_000_000:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            if not data.strip():
                continue
            try:
                request = json.loads(data.decode())
                if not isinstance(request, dict):
                    raise ValueError("scan request")
                report = handle(request)
            except Exception:
                report = {
                    "score": None,
                    "severity": "CRITICAL",
                    "recommendation": "UNSCANNED",
                    "blocked": True,
                    "findings": [],
                }
            conn.sendall((json.dumps(report) + "\n").encode())


def main() -> None:
    listen = os.environ.get("WINGMAN_SKILLSPECTOR_LISTEN", "/skillspector/skillspector.sock")
    serve(listen)


if __name__ == "__main__":
    main()
