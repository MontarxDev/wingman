"""Read-only diagnostic for the harness user namespace.

Exit 0 always. One JSON object on stdout. The only directory this process
creates is a mkdtemp, and it is removed before return. The namespace is the
harness namespace: unshare(CLONE_NEWUSER), setgroups deny, then newuidmap and
newgidmap of 0 to the caller and 65532 to the first subordinate id.
"""

from __future__ import annotations

import errno
import json
import os
import pwd
import subprocess
import sys
import tempfile
from pathlib import Path

SCANNER_ID = 65532
SYSCTLS = (
    "kernel.apparmor_restrict_unprivileged_userns",
    "kernel.apparmor_restrict_unprivileged_unconfined",
    "kernel.apparmor_restrict_unprivileged_userns_complain",
)


def _errno_name(number: int | None) -> str | None:
    if number is None:
        return None
    return errno.errorcode.get(number, "EUNKNOWN")


def _read_text(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError:
        return None


def _read_attr(path: str) -> str | None:
    try:
        raw = Path(path).read_bytes().split(b"\x00", 1)[0]
    except OSError:
        return None
    text = raw.decode("utf-8", "replace").strip()
    return text or None


def _sysctl(name: str) -> str:
    path = Path("/proc/sys").joinpath(*name.split("."))
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        return f"unreadable:{_errno_name(exc.errno)}:{exc.errno}"


def _first_subid(path: str, uid: int, name: str) -> int:
    keys = {name, str(uid)}
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split(":")
        if len(parts) != 3 or parts[0] not in keys:
            continue
        start = int(parts[1])
        count = int(parts[2])
        if count < 1:
            continue
        return start
    raise OSError(errno.ENOENT, "no subordinate id", path)


def _outside() -> dict:
    enabled = _read_text("/sys/module/apparmor/parameters/enabled")
    try:
        completed = subprocess.run(
            ["aa-status", "--enabled"],
            capture_output=True,
            text=True,
            check=False,
        )
        aa_rc: int | None = completed.returncode
    except OSError:
        aa_rc = None
    return {
        "sysctl": {name: _sysctl(name) for name in SYSCTLS},
        "apparmor_enabled": None if enabled is None else enabled.strip(),
        "aa_status_enabled_rc": aa_rc,
    }


def _status_field(name: str) -> str | None:
    text = _read_text("/proc/self/status")
    if text is None:
        return None
    prefix = name + ":"
    for line in text.splitlines():
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip()
    return None


def _unlink_as_scanner(scratch: Path) -> None:
    """Unlink a 65532-owned scratch before the host process has to."""
    pid = os.fork()
    if pid == 0:
        try:
            os.setgid(SCANNER_ID)
            os.setuid(SCANNER_ID)
            scratch.unlink()
        except OSError:
            pass
        os._exit(0)
    os.waitpid(pid, 0)


def _release_scratch(scratch: Path, chown_ok: bool) -> None:
    """Give the scratch file back to namespace root, or remove it as uid 65532."""
    if chown_ok:
        try:
            os.chown(scratch, 0, 0)
        except OSError:
            try:
                os.chmod(scratch.parent, 0o777)
            except OSError:
                pass
            _unlink_as_scanner(scratch)
            return
    try:
        if scratch.is_symlink() or scratch.exists():
            scratch.unlink()
    except OSError:
        if chown_ok:
            _unlink_as_scanner(scratch)


def _inside_record(work: Path) -> dict:
    scratch = work / "chown-65532"
    fd = os.open(scratch, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o644)
    os.close(fd)
    chown: dict
    chown_ok = False
    try:
        os.chown(scratch, SCANNER_ID, SCANNER_ID)
    except OSError as exc:
        chown = {"ok": False, "errno": exc.errno, "errno_name": _errno_name(exc.errno)}
    else:
        chown_ok = True
        chown = {"ok": True, "errno": None, "errno_name": None}
    _release_scratch(scratch, chown_ok)
    return {
        "uid_map": _read_text("/proc/self/uid_map"),
        "gid_map": _read_text("/proc/self/gid_map"),
        "setgroups": _read_text("/proc/self/setgroups"),
        "attr_current": _read_attr("/proc/self/attr/current"),
        "apparmor_current": _read_attr("/proc/self/attr/apparmor/current"),
        "cap_eff": _status_field("CapEff"),
        "chown_65532": chown,
    }


def _map_child(pid: int, helper: str, outside: int, subid: int) -> None:
    result = subprocess.run(
        [helper, str(pid), "0", str(outside), "1", str(SCANNER_ID), str(subid), "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().replace("\n", " ")[:300]
        raise OSError(errno.EPERM, f"{helper} exited {result.returncode} {detail}", helper)


def _remove_work(work: Path) -> str | None:
    """Remove the diagnostic directory. Return its path if it is still present."""
    try:
        if work.is_symlink() or not work.is_dir():
            work.unlink()
        else:
            for child in list(work.iterdir()):
                if child.is_symlink() or not child.is_dir():
                    child.unlink()
                else:
                    child.rmdir()
            work.rmdir()
    except OSError:
        pass
    try:
        work.lstat()
    except FileNotFoundError:
        return None
    return str(work)


def _run_namespace() -> dict:
    uid = os.getuid()
    gid = os.getgid()
    name = pwd.getpwuid(uid).pw_name
    sub_uid = _first_subid("/etc/subuid", uid, name)
    sub_gid = _first_subid("/etc/subgid", gid, name)
    work = Path(tempfile.mkdtemp(prefix="wm-userns-diag-"))
    os.chmod(work, 0o755)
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
            os.write(child_write, json.dumps(_inside_record(work)).encode())
        except OSError as exc:
            try:
                os.write(child_write, json.dumps({"child_error": f"{_errno_name(exc.errno)}:{exc.errno} {exc.strerror}"}).encode())
            except OSError:
                pass
        except Exception as exc:
            try:
                os.write(child_write, json.dumps({"child_error": f"{type(exc).__name__}: {exc}"[:300]}).encode())
            except OSError:
                pass
        os._exit(0)
    os.close(child_write)
    os.close(child_read)
    status = 0
    raw = b""
    leftover: str | None = None
    try:
        if os.read(parent_read, 1) != b"R":
            raise OSError(errno.ECHILD, "child did not unshare")
        Path(f"/proc/{pid}/setgroups").write_text("deny", encoding="utf-8")
        _map_child(pid, "newuidmap", uid, sub_uid)
        _map_child(pid, "newgidmap", gid, sub_gid)
        os.write(parent_write, b"G")
        chunks = []
        while True:
            block = os.read(parent_read, 4096)
            if not block:
                break
            chunks.append(block)
        raw = b"".join(chunks)
    finally:
        try:
            os.close(parent_write)
        except OSError:
            pass
        try:
            _, status = os.waitpid(pid, 0)
        except OSError:
            status = 0
        try:
            os.close(parent_read)
        except OSError:
            pass
        leftover = _remove_work(work)
        _run_namespace.leftover = leftover
    if os.WIFSIGNALED(status):
        raise OSError(errno.ECHILD, f"child signal {os.WTERMSIG(status)}")
    if not raw:
        raise OSError(errno.ECHILD, "child produced no record")
    record = json.loads(raw.decode("utf-8", "replace"))
    if isinstance(record, dict) and "child_error" in record:
        raise OSError(errno.EPERM, str(record["child_error"]))
    return record


def main() -> int:
    report = {"outside": _outside(), "inside": None, "namespace_error": None, "leftover": None}
    _run_namespace.leftover = None
    try:
        report["inside"] = _run_namespace()
    except Exception as exc:
        report["namespace_error"] = f"{type(exc).__name__}: {exc}"[:500]
    leftover = getattr(_run_namespace, "leftover", None)
    if leftover:
        report["leftover"] = f"leftover: {leftover}"
        print(f"leftover: {leftover}", file=sys.stderr)
    json.dump(report, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
