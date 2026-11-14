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
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.skillspector import (  # noqa: E402
    _finish_report,
    _markdown,
    build_scan_env,
    gate,
    read_pin,
)

# Set only by main(). An environment variable cannot turn this on.
_live = False


def _unscanned_directory() -> dict:
    return {"blocked": True, "recommendation": "UNSCANNED", "score": None}


def _activate() -> None:
    global _live
    _live = True


def _status_allows(path: str) -> bool:
    """CapInh, CapPrm, CapEff, and CapAmb are 0, and NoNewPrivs is 1.

    A missing or unreadable status file is a refusal.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return False
    fields: dict[str, str] = {}
    for line in text.splitlines():
        name, sep, value = line.partition(":")
        if sep:
            fields[name.strip()] = value.strip()
    for name in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        raw = fields.get(name)
        if not raw:
            return False
        try:
            if int(raw, 16) != 0:
                return False
        except ValueError:
            return False
    return fields.get("NoNewPrivs") == "1"


def _read_resids():
    """Real, effective, and saved ids. Missing calls are a refusal."""
    try:
        uids = tuple(os.getresuid())
        gids = tuple(os.getresgid())
        groups = list(os.getgroups())
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    if len(uids) != 3 or len(gids) != 3:
        return None
    return uids, gids, groups


def _ids_allow(uids: tuple[int, ...], gids: tuple[int, ...], groups: list[int]) -> bool:
    try:
        if any(int(value) == 0 for value in (*uids, *gids)):
            return False
    except (TypeError, ValueError):
        return False
    return not groups


def _credentials_allow_scan(status_path: str = "/proc/self/status") -> bool:
    """Every real, effective, and saved uid and gid is nonzero.

    Supplementary groups are empty, the four capability sets are 0, and
    NoNewPrivs is 1. Unreadable ids or status are a refusal. The process
    flag and the environment are not consulted.
    """
    ids = _read_resids()
    if ids is None:
        return False
    return _ids_allow(*ids) and _status_allows(status_path)


def _starttime(stat: str) -> str | None:
    end = stat.rfind(")")
    if end < 0:
        return None
    fields = stat[end + 2 :].split()
    if len(fields) <= 19:
        return None
    return fields[19]


def _proc_identity(pid: int) -> dict | None:
    """Interpreter, argv, start time, and credential fields for one live pid."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        argv = [part.decode("utf-8", "replace") for part in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0") if part]
        exe = os.readlink(f"/proc/{pid}/exe")
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    except OSError:
        return None
    start = _starttime(stat)
    if start is None or not argv or not exe:
        return None
    return {"start": start, "exe": exe, "argv": argv, "status": status}


def _same_process(first: dict, second: dict) -> bool:
    return first["start"] == second["start"] and first["exe"] == second["exe"] and first["argv"] == second["argv"]


def _observe_launch(pid: int, expected: list[str]) -> str:
    """Two reads of one live process. A shebang exe is the interpreter, not the script.

    The cmdline must be the expected launcher argv, optionally preceded by that
    interpreter. An exit or a different start time is unestablished.
    """
    first = _proc_identity(pid)
    second = _proc_identity(pid)
    if first is None or second is None or not _same_process(first, second):
        return "scanner-cred unestablished"
    argv = first["argv"]
    if argv != expected and argv[1:] != expected:
        return "scanner-cred unestablished"
    keys = ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapAmb", "NoNewPrivs")
    fields: dict[str, str] = {}
    for line in first["status"].splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip() in keys:
            fields[name.strip()] = ",".join(value.split())
    interpreter = Path(first["exe"]).name
    parts = [
        f"pid={pid}",
        f"start={first['start']}",
        f"interpreter={interpreter}",
        "argv=" + "|".join(argv),
    ]
    for name in keys:
        parts.append(f"{name}={fields.get(name, 'missing')}")
    return "scanner-cred " + " ".join(parts)


def _wait_for_scanner_cred(pid: int, expected: list[str], still_running, timeout: float = 2.0) -> str:
    """Retry a two-read observation until it is established or the child is gone.

    A shebang exec can still be in progress on the first snapshot, which looks
    unestablished. The unit tests already wait for this; the live launch path
    must wait too.
    """
    observed = "scanner-cred unestablished"
    deadline = time.monotonic() + timeout
    while True:
        observed = _observe_launch(pid, expected)
        if "interpreter=" in observed:
            return observed
        if not still_running() or time.monotonic() >= deadline:
            return observed
        time.sleep(0.02)


def _run_pinned(binary: str, root: Path) -> dict:
    if not _live or not _credentials_allow_scan():
        return _unscanned_directory()
    command = [binary, "scan", str(root), "--format", "json", "--no-llm"]
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=build_scan_env(llm=False),
    )
    sys.stderr.write(_wait_for_scanner_cred(proc.pid, command, lambda: proc.poll() is None) + "\n")
    sys.stderr.flush()
    try:
        stdout, stderr = proc.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
    completed = subprocess.CompletedProcess(command, proc.returncode if proc.returncode is not None else 1, stdout, stderr)
    report = _finish_report(completed, read_pin(), llm=False)
    if report is None:
        return _unscanned_directory()
    return gate(report, "high")


def scan_directory(path: str) -> dict:
    """Scan a directory only after this process was started as the sidecar.

    ``WINGMAN_SKILLSPECTOR_ISOLATED`` and the parent uid do not authorize it.
    """
    if not _live:
        return _unscanned_directory()
    allowed = os.environ.get("WINGMAN_SKILLSPECTOR_SCAN_ROOT", "").strip()
    binary = os.environ.get("WINGMAN_SKILLSPECTOR", "").strip()
    if not allowed or not binary:
        return _unscanned_directory()
    root = Path(path).resolve()
    base = Path(allowed).resolve()
    if root != base and base not in root.parents:
        return _unscanned_directory()
    return _run_pinned(binary, root)


def handle(request: dict) -> dict:
    if not _live:
        report = {"score": None, "severity": "CRITICAL", "recommendation": "UNSCANNED", "blocked": True, "findings": []}
    else:
        binary = os.environ.get("WINGMAN_SKILLSPECTOR", "").strip()
        text = str(request.get("text") or "")
        kind = str(request.get("kind") or "skill")
        if not binary:
            report = {"score": None, "severity": "CRITICAL", "recommendation": "UNSCANNED", "blocked": True, "findings": []}
        else:
            with tempfile.TemporaryDirectory(prefix="wingman-scan-") as tmp:
                folder = Path(tmp)
                (folder / "SKILL.md").write_text(_markdown(kind, text), encoding="utf-8")
                report = _run_pinned(binary, folder)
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
    if not _credentials_allow_scan():
        raise SystemExit("The scanner credentials are not acceptable.")
    _activate()
    listen = os.environ.get("WINGMAN_SKILLSPECTOR_LISTEN", "/skillspector/skillspector.sock")
    serve(listen)


if __name__ == "__main__":
    main()
