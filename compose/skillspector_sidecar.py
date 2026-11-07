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
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ["WINGMAN_SKILLSPECTOR_ISOLATED"] = "1"
os.environ.pop("WINGMAN_SKILLSPECTOR_SOCKET", None)

from lib.skillspector import (  # noqa: E402
    ScanError,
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
    try:
        command = _direct_scan(binary, root, llm=False)
    except ScanError:
        return {"blocked": True, "recommendation": "UNSCANNED", "score": None}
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


def _total_timeout() -> float:
    """Deadline for reading the request only. It does not cover the scan."""
    return float(os.environ.get("WINGMAN_SKILLSPECTOR_TOTAL_TIMEOUT", "15"))


def _write_timeout() -> float:
    """Deadline for the reply, measured after the scan returns."""
    return float(os.environ.get("WINGMAN_SKILLSPECTOR_WRITE_TIMEOUT", "5"))


def _request_limit() -> int:
    return int(os.environ.get("WINGMAN_SKILLSPECTOR_REQUEST_LIMIT", "262144"))


def _unscanned_bytes() -> bytes:
    report = {
        "score": None,
        "severity": "CRITICAL",
        "recommendation": "UNSCANNED",
        "blocked": True,
        "findings": [],
    }
    return (json.dumps(report) + "\n").encode()


def own_socket(path: Path) -> None:
    """The socket is owned by the non-root scanner user, mode 0660."""
    uid = int(os.environ.get("WINGMAN_SKILLSPECTOR_UID", "65532"))
    gid = int(os.environ.get("WINGMAN_SKILLSPECTOR_GID", "65532"))
    os.chown(path, uid, gid)
    os.chmod(path, 0o660)


def read_request(conn: socket.socket, deadline: float | None = None) -> bytes | None:
    """Read one JSON line. Slow drips and stalls share one monotonic deadline."""
    limit = _request_limit()
    if deadline is None:
        deadline = time.monotonic() + _total_timeout()
    data = b""
    while b"\n" not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or len(data) >= limit:
            return None
        conn.settimeout(remaining)
        try:
            chunk = conn.recv(min(4096, limit - len(data) + 1))
        except socket.timeout:
            return None
        if not chunk:
            return None
        data += chunk
        if len(data) > limit:
            return None
    line, _, _rest = data.partition(b"\n")
    if len(line) > limit:
        return None
    return line


def send_report(conn: socket.socket, payload: bytes, deadline: float | None = None) -> None:
    if len(payload) > 1_048_576:
        payload = _unscanned_bytes()
    if deadline is None:
        deadline = time.monotonic() + _write_timeout()
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return
    conn.settimeout(remaining)
    conn.sendall(payload)


def serve(path: str, once: bool = False) -> None:
    sock_path = Path(path)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(sock_path.parent, 0o750)
    if sock_path.exists() or sock_path.is_symlink():
        sock_path.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(sock_path))
        own_socket(sock_path)
        server.listen(4)
        while True:
            conn, _addr = server.accept()
            with conn:
                try:
                    line = read_request(conn)
                    if not line or not line.strip():
                        send_report(conn, _unscanned_bytes())
                    else:
                        try:
                            request = json.loads(line.decode())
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
                        send_report(conn, (json.dumps(report) + "\n").encode())
                except (socket.timeout, OSError):
                    pass
            if once:
                break
    finally:
        server.close()


def main() -> None:
    listen = os.environ.get("WINGMAN_SKILLSPECTOR_LISTEN", "/skillspector/skillspector.sock")
    serve(listen)


if __name__ == "__main__":
    main()
