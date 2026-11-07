"""Kernel credential preflight for the scanner socket.

Exit 0: the cases this environment can run behaved correctly.
Exit 2: the kernel case could not be represented. That is untested, not a pass.
Lines starting with UNTESTED name the cases that were not executed.
"""

from __future__ import annotations

import ctypes
import importlib.util
import os
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNER_UID = 65532
SCANNER_GID = 65532


def set_capabilities(mask: int) -> None:
    """Install one capability mask. Production keeps only CHOWN, SETGID, and SETUID."""
    libc = ctypes.CDLL(None, use_errno=True)

    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [
            ("effective", ctypes.c_uint32),
            ("permitted", ctypes.c_uint32),
            ("inheritable", ctypes.c_uint32),
        ]

    header = Header(0x20080522, 0)
    data = (Data * 2)()
    data[0].effective = mask
    data[0].permitted = mask
    if libc.syscall(126, ctypes.byref(header), data) != 0:
        raise OSError(ctypes.get_errno(), "capset")


# CAP_CHOWN=0, CAP_SETGID=6, CAP_SETUID=7. No DAC override, no DAC read, no FOWNER.
PRODUCTION_CAPS = (1 << 0) | (1 << 6) | (1 << 7)


def load_entry():
    spec = importlib.util.spec_from_file_location(
        "skillspector_entrypoint",
        ROOT / "compose" / "skillspector-entrypoint.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _migrated_directory(directory: Path, mode: int) -> None:
    """A 65532-owned directory with a stale socket.

    Namespace root must not chown this directory. That chown returns EPERM
    when CAP_CHOWN is absent and when the directory group is not mapped
    into the user namespace. uid 65532 creates the directory and the socket,
    corrects an inherited group, and sets the mode.
    """
    report_read, report_write = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(report_read)
        try:
            os.setgid(SCANNER_GID)
            os.setuid(SCANNER_UID)
            directory.mkdir()
            if directory.stat().st_gid != SCANNER_GID:
                os.chown(directory, -1, SCANNER_GID)
            os.chmod(directory, mode)
            held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            held.bind(str(directory / "skillspector.sock"))
            held.close()
            os.chmod(directory / "skillspector.sock", 0o660)
            info = directory.stat()
            sock = (directory / "skillspector.sock").stat()
            ready = (
                info.st_uid == SCANNER_UID
                and info.st_gid == SCANNER_GID
                and stat.S_IMODE(info.st_mode) == mode
                and sock.st_uid == SCANNER_UID
                and sock.st_gid == SCANNER_GID
                and stat.S_IMODE(sock.st_mode) == 0o660
            )
            os.write(report_write, b"1" if ready else b"0")
        except Exception:
            os.write(report_write, b"0")
        os._exit(0)
    os.close(report_write)
    os.waitpid(child, 0)
    created = os.read(report_read, 1) == b"1"
    os.close(report_read)
    if not created:
        raise RuntimeError("the scanner uid could not create the stale socket")


def kernel_child() -> int:
    entry = load_entry()
    notes = ["UNTESTED: setgroups is frozen by the user-namespace gid map, so supplementary-group connect was not executed"]
    root = Path(tempfile.mkdtemp(prefix="wm-priv-"))
    os.chmod(root, 0o755)
    install = root / "install"
    install.mkdir()
    (install / "code.py").write_text("x")
    os.chmod(install, 0o750)
    before = install.stat().st_mode

    fresh = root / "fresh"
    fresh.mkdir()
    os.chmod(fresh, 0o755)
    narrow = root / "migrated0700"
    groupish = root / "migrated0750"
    # The scanner uid creates these. Its supplementary groups still include
    # the namespace root group, so group write is required, not only other.
    os.chmod(root, 0o1777)
    _migrated_directory(narrow, 0o700)
    _migrated_directory(groupish, 0o750)
    os.chmod(root, 0o755)
    # Production root has CHOWN, SETGID, and SETUID only. Claim runs after that.
    set_capabilities(PRODUCTION_CAPS)
    for directory, label in ((narrow, "0700"), (groupish, "0750")):
        try:
            os.listdir(directory)
            notes.append(f"FAIL restricted-root-listed-{label}")
        except OSError as exc:
            notes.append(f"restricted-root-list-{label}-denied:{exc.errno}")
    entry.claim_socket_volume(str(fresh), SCANNER_UID, SCANNER_GID)
    entry.claim_socket_volume(str(narrow), SCANNER_UID, SCANNER_GID)
    entry.claim_socket_volume(str(groupish), SCANNER_UID, SCANNER_GID)
    try:
        os.chmod(fresh, 0o755)
        notes.append("FAIL chmod-after-chown-still-works")
    except OSError as exc:
        notes.append(f"chmod-after-chown-denied:{exc.errno}")
    report_read, report_write = os.pipe()
    owner = os.fork()
    if owner == 0:
        os.close(report_read)
        os.setgid(SCANNER_GID)
        os.setuid(SCANNER_UID)
        deferred = (narrow / "skillspector.sock").is_socket() and (groupish / "skillspector.sock").is_socket()
        entry.ensure_socket_mode(str(narrow))
        entry.ensure_socket_mode(str(groupish))
        ready = (
            deferred
            and stat.S_IMODE(narrow.stat().st_mode) == 0o750
            and stat.S_IMODE(groupish.stat().st_mode) == 0o750
            and not (narrow / "skillspector.sock").exists()
            and not (groupish / "skillspector.sock").exists()
        )
        os.write(report_write, b"1" if ready else b"0")
        os._exit(0 if ready else 1)
    os.close(report_write)
    _, owner_status = os.waitpid(owner, 0)
    notes.append(f"stale-deferred-then-removed={os.read(report_read, 1).decode()}")
    os.close(report_read)
    notes.append(f"migrated-after-drop={os.waitstatus_to_exitcode(owner_status)}")
    notes.append(f"fresh-mode={stat.S_IMODE(fresh.stat().st_mode):04o}")
    notes.append(f"fresh-uid={fresh.stat().st_uid}")
    notes.append(f"install-unchanged={int(install.stat().st_mode == before)}")
    try:
        os.listdir(fresh)
        notes.append("FAIL root-without-caps-listed-directory")
    except OSError as exc:
        notes.append(f"root-without-caps-list-denied:{exc.errno}")

    sys.stdout.write("\n".join(notes) + "\n")
    sys.stdout.flush()
    ok = (
        stat.S_IMODE(fresh.stat().st_mode) == 0o750
        and fresh.stat().st_uid == SCANNER_UID
        and "restricted-root-list-0700-denied:13" in notes
        and "restricted-root-list-0750-denied:13" in notes
        and "stale-deferred-then-removed=1" in notes
        and any(line.startswith("chmod-after-chown-denied:") for line in notes)
        and any(line.startswith("root-without-caps-list-denied:") for line in notes)
        and "migrated-after-drop=0" in notes
        and install.stat().st_mode == before
    )
    return 0 if ok else 1


def _spawn(fn) -> tuple[int, str]:
    parent_read, child_write = os.pipe()
    child_read, parent_write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(parent_read)
        os.close(parent_write)
        try:
            os.unshare(os.CLONE_NEWUSER)
            os.write(child_write, b"R")
            if os.read(child_read, 1) != b"G":
                os._exit(9)
            code = fn()
            os._exit(code)
        except Exception:
            import traceback
            sys.stdout.write(traceback.format_exc())
            sys.stdout.flush()
            os._exit(1)
    os.close(child_write)
    os.close(child_read)
    if os.read(parent_read, 1) != b"R":
        os.kill(pid, 9)
        raise RuntimeError("child did not enter a user namespace")
    Path(f"/proc/{pid}/setgroups").write_text("deny")
    subprocess.run(
        ["newuidmap", str(pid), "0", str(os.getuid()), "1", str(SCANNER_UID), "100000", "1"],
        check=True,
    )
    subprocess.run(
        ["newgidmap", str(pid), "0", str(os.getgid()), "1", str(SCANNER_GID), "100000", "1"],
        check=True,
    )
    os.write(parent_write, b"G")
    os.close(parent_write)
    _, status = os.waitpid(pid, 0)
    os.close(parent_read)
    return os.waitstatus_to_exitcode(status), ""


def _missing_map_helpers() -> list[str]:
    path = os.environ.get("PATH", "").split(":")
    missing = []
    for name in ("newuidmap", "newgidmap"):
        if not any((Path(item) / name).is_file() for item in path if item):
            missing.append(name)
    return missing


def main() -> int:
    missing = _missing_map_helpers()
    if missing:
        verb = "is" if len(missing) == 1 else "are"
        print(f"UNTESTED: {' and '.join(missing)} {verb} not available; kernel credential cases were not run")
        return 2
    code, _ = _spawn(kernel_child)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
