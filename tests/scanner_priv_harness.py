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


def drop_all_capabilities() -> None:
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
    if libc.syscall(126, ctypes.byref(header), data) != 0:
        raise OSError(ctypes.get_errno(), "capset")


def load_entry():
    spec = importlib.util.spec_from_file_location(
        "skillspector_entrypoint",
        ROOT / "compose" / "skillspector-entrypoint.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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
    migrated = root / "migrated"
    migrated.mkdir()
    os.chmod(migrated, 0o700)
    os.chown(migrated, SCANNER_UID, SCANNER_GID)
    entry.claim_socket_volume(str(fresh), SCANNER_UID, SCANNER_GID)
    entry.claim_socket_volume(str(migrated), SCANNER_UID, SCANNER_GID)
    owner = os.fork()
    if owner == 0:
        os.setgid(SCANNER_GID)
        os.setuid(SCANNER_UID)
        entry.ensure_socket_mode(str(migrated))
        os._exit(0 if stat.S_IMODE(migrated.stat().st_mode) == 0o750 else 1)
    _, owner_status = os.waitpid(owner, 0)
    notes.append(f"migrated-after-drop={os.waitstatus_to_exitcode(owner_status)}")
    drop_all_capabilities()
    try:
        os.chmod(fresh, 0o750)
        notes.append("FAIL chmod-after-chown-still-works")
    except OSError as exc:
        notes.append(f"chmod-after-chown-denied:{exc.errno}")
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
        except Exception as exc:
            sys.stdout.write(f"EXC {type(exc).__name__}: {exc}\n")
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


def main() -> int:
    if not any(Path(item, "newuidmap").is_file() for item in os.environ.get("PATH", "").split(":")):
        print("UNTESTED: newuidmap is not available; kernel credential cases were not run")
        return 2
    code, _ = _spawn(kernel_child)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
