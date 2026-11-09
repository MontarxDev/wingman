"""Kernel credential preflight for the scanner socket.

Exit 0: the cases this environment can run behaved correctly.
Exit 2: the kernel case could not be represented. That is untested, not a pass.
Lines starting with UNTESTED name the cases that were not executed.
"""

from __future__ import annotations

import ctypes
import errno
import importlib.util
import os
import pwd
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNER_UID = 65532
SCANNER_GID = 65532
MS_NOSUID = 2
MS_NODEV = 4
MS_REC = 16384
MS_PRIVATE = 1 << 18


class HarnessError(RuntimeError):
    """A sanitized namespace failure. It never includes file contents."""


def _errno_text(number: int | None) -> str:
    if number is None:
        return "none"
    return f"{errno.errorcode.get(number, 'EUNKNOWN')}:{number}"


def _credential_state() -> str:
    def read(name: str) -> str:
        try:
            return " ".join(Path(f"/proc/self/{name}").read_text(encoding="utf-8").split())
        except OSError as exc:
            return f"unreadable:{_errno_text(exc.errno)}"

    try:
        groups = list(os.getgroups())
    except OSError as exc:
        groups = [f"unreadable:{_errno_text(exc.errno)}"]
    return (
        f"uid={os.getuid()}/{os.geteuid()} gid={os.getgid()}/{os.getegid()} groups={groups} "
        f"uid_map:{read('uid_map')} gid_map:{read('gid_map')} setgroups:{read('setgroups')}"
    )


def _format_oserror(exc: OSError, syscall: str, path: str | None) -> str:
    target = path or "-"
    if len(target) > 180:
        target = "..." + target[-160:]
    detail = str(exc).splitlines()[0][:240]
    return (
        f"{type(exc).__name__} errno={_errno_text(exc.errno)} "
        f"syscall={syscall} path={target} detail={detail} {_credential_state()}"
    )


def _mount_fields(path: Path) -> str:
    try:
        target = str(path.resolve())
    except OSError:
        target = str(path)
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return f"mountinfo=unreadable:{_errno_text(exc.errno)}"
    best: tuple[int, str] | None = None
    for line in lines:
        parts = line.split()
        if "-" not in parts or len(parts) < 10:
            continue
        sep = parts.index("-")
        point = parts[4]
        options = parts[5]
        fstype = parts[sep + 1] if len(parts) > sep + 1 else "?"
        superopts = parts[sep + 3] if len(parts) > sep + 3 else ""
        if point != "/" and target != point and not target.startswith(point + "/"):
            continue
        if point == "/" or target == point or target.startswith(point + "/"):
            score = len(point)
            rendered = f"fstype={fstype} mount={point} options={options} super={superopts}"
            if best is None or score > best[0]:
                best = (score, rendered)
    return best[1] if best else "fstype=unknown"


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mount.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_ulong,
        ctypes.c_char_p,
    ]
    libc.mount.restype = ctypes.c_int
    return libc


def _mount(source: str | None, target: str, fstype: str | None, flags: int, data: str | None) -> None:
    result = _libc().mount(
        None if source is None else source.encode(),
        os.fsencode(target),
        None if fstype is None else fstype.encode(),
        flags,
        None if data is None else data.encode(),
    )
    if result != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), target)


def _read_pipe(fd: int, limit: int) -> bytes:
    chunks = []
    remaining = limit
    while remaining > 0:
        block = os.read(fd, remaining)
        if not block:
            break
        chunks.append(block)
        remaining -= len(block)
    return b"".join(chunks)


def _fork_call(fn) -> None:
    """Run fn in a forked child and raise the child's errno, syscall, and maps.

    The report is the exception text plus credential maps. Captured stderr is
    appended and truncated. File contents are not read.
    """
    status_read, status_write = os.pipe()
    error_read, error_write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(status_read)
        os.close(error_read)
        os.dup2(error_write, 2)
        os.close(error_write)
        try:
            fn()
            os.write(status_write, b"1")
        except HarnessError as exc:
            os.write(status_write, b"0" + str(exc).encode()[:3000])
        except OSError as exc:
            os.write(status_write, b"0" + _format_oserror(exc, "child", None).encode()[:3000])
        except Exception as exc:
            text = f"{type(exc).__name__} syscall=child path=- detail={exc} {_credential_state()}"
            os.write(status_write, b"0" + text.encode()[:3000])
        os._exit(0)
    os.close(status_write)
    os.close(error_write)
    _, wait_status = os.waitpid(pid, 0)
    stderr = _read_pipe(error_read, 500).decode("utf-8", "replace").strip()
    os.close(error_read)
    raw = _read_pipe(status_read, 4000)
    os.close(status_read)
    signal = f" signal={os.WTERMSIG(wait_status)}" if os.WIFSIGNALED(wait_status) else ""
    stderr_text = f" stderr={stderr}" if stderr else " stderr="
    if os.WIFSIGNALED(wait_status) or not raw or raw[:1] != b"1":
        detail = raw[1:].decode("utf-8", "replace") if raw[:1] == b"0" else "no status"
        raise HarnessError(detail + signal + stderr_text)


def _first_subid(path: str) -> int:
    """First subordinate id this user may map. The host id 100000 is not assumed."""
    user = pwd.getpwuid(os.getuid()).pw_name
    keys = {user, str(os.getuid())}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise HarnessError(
            f"preflight uid_map: cannot read {path} errno={_errno_text(exc.errno)} {_credential_state()}"
        ) from None
    owned = {os.getuid(), os.getgid()}
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split(":")
        if len(parts) != 3 or parts[0] not in keys:
            continue
        try:
            start = int(parts[1])
            count = int(parts[2])
        except ValueError:
            continue
        for offset in range(max(count, 0)):
            candidate = start + offset
            if candidate in owned or candidate < 0:
                continue
            return candidate
    raise HarnessError(f"preflight uid_map: no subordinate id for {user} in {path} {_credential_state()}")


def _map_ids(helper: str, pid: int, outside: int, extra_inside: int, extra_outside: int, use_extra: bool) -> None:
    command = [helper, str(pid), "0", str(outside), "1"]
    if use_extra:
        command += [str(extra_inside), str(extra_outside), "1"]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        kind = "uid_map" if "uid" in helper else "gid_map"
        stderr = result.stderr.strip().replace("\n", " ")[:400]
        raise HarnessError(
            f"preflight {kind}: {helper} exited {result.returncode} "
            f"errno=none syscall={helper} path=/proc/{pid}/{kind} stderr={stderr} "
            f"command={' '.join(command)} {_credential_state()}"
        )


def _probe_scanner_ids() -> None:
    def body() -> None:
        syscall = "setgid"
        try:
            os.setgid(SCANNER_GID)
            syscall = "setuid"
            os.setuid(SCANNER_UID)
        except OSError as exc:
            raise HarnessError(_format_oserror(exc, syscall, "-")) from None

    try:
        _fork_call(body)
    except HarnessError as exc:
        raise HarnessError("preflight uid_map: " + str(exc)) from None


def _probe_chown(work: Path) -> None:
    scratch = work / "preflight-chown"
    syscall = "open"
    try:
        fd = os.open(scratch, os.O_CREAT | os.O_WRONLY, 0o644)
        os.close(fd)
        syscall = "chown"
        os.chown(scratch, SCANNER_UID, SCANNER_GID)
    except OSError as exc:
        raise HarnessError(
            "preflight chown-65532: "
            + _format_oserror(exc, syscall, str(scratch))
            + " "
            + _mount_fields(work)
        ) from None
    finally:
        try:
            scratch.unlink()
        except OSError:
            pass


def preflight(work: Path) -> None:
    """Check scanner-id mapping and chown 65532 in this namespace's work directory.

    Both checks run. A failure names `preflight uid_map` or `preflight chown-65532`
    and includes the errno, syscall, path, ids, and map files.
    """
    problems = []
    try:
        _probe_scanner_ids()
    except HarnessError as exc:
        problems.append(str(exc))
    try:
        _probe_chown(work)
    except HarnessError as exc:
        problems.append(str(exc))
    if problems:
        raise HarnessError("\n".join(problems))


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
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), "capset")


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


def _clear_parent_setgid(directory: Path) -> None:
    """A setgid parent forces an inherited group. chown of an unmapped group is EPERM."""
    parent = directory.parent
    info = parent.stat()
    if info.st_uid != os.geteuid() or not info.st_mode & stat.S_ISGID:
        return
    os.chmod(parent, stat.S_IMODE(info.st_mode) & ~stat.S_ISGID)


def _migrated_directory(directory: Path, mode: int) -> None:
    """A 65532-owned directory with a stale socket.

    Namespace root must not chown this directory. chown returns EPERM when the
    directory's current group is outside the user-namespace gid map, even if
    this process holds CAP_CHOWN. The parent setgid bit is cleared first so
    uid 65532 creates the directory and the socket with its own fsgid.
    """
    _clear_parent_setgid(directory)

    def create() -> None:
        syscall = "setgid"
        path = "-"
        try:
            os.setgid(SCANNER_GID)
            syscall = "setuid"
            os.setuid(SCANNER_UID)
            syscall, path = "mkdir", str(directory)
            directory.mkdir()
            if directory.stat().st_gid != SCANNER_GID:
                syscall = "chown"
                os.chown(directory, -1, SCANNER_GID)
            syscall = "chmod"
            os.chmod(directory, mode)
            path = str(directory / "skillspector.sock")
            syscall = "bind"
            held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            held.bind(path)
            held.close()
            syscall = "chmod"
            os.chmod(path, 0o660)
            info = directory.stat()
            sock = (directory / "skillspector.sock").stat()
            if not (
                info.st_uid == SCANNER_UID
                and info.st_gid == SCANNER_GID
                and stat.S_IMODE(info.st_mode) == mode
                and sock.st_uid == SCANNER_UID
                and sock.st_gid == SCANNER_GID
                and stat.S_IMODE(sock.st_mode) == 0o660
            ):
                raise HarnessError(
                    "ownership mismatch "
                    f"dir={info.st_uid}:{info.st_gid}:{stat.S_IMODE(info.st_mode):04o} "
                    f"sock={sock.st_uid}:{sock.st_gid}:{stat.S_IMODE(sock.st_mode):04o} "
                    f"expected={SCANNER_UID}:{SCANNER_GID}:{mode:04o} socket-mode=0660 "
                    + _credential_state()
                )
        except HarnessError:
            raise
        except OSError as exc:
            raise HarnessError(_format_oserror(exc, syscall, path)) from None

    _fork_call(create)


def _private_work_root() -> Path:
    """A tmpfs the user namespace owns, so /tmp setgid, ACLs, and host chown do not apply."""
    try:
        _mount("none", "/", "none", MS_REC | MS_PRIVATE, None)
    except OSError as exc:
        raise HarnessError(
            "preflight workdir: " + _format_oserror(exc, "mount", "/") + " " + _mount_fields(Path("/"))
        ) from None
    root = Path(tempfile.mkdtemp(prefix="wm-priv-"))
    try:
        _mount("tmpfs", str(root), "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777")
    except OSError as exc:
        raise HarnessError(
            "preflight workdir: " + _format_oserror(exc, "mount", str(root)) + " " + _mount_fields(root)
        ) from None
    return root


def kernel_child() -> int:
    entry = load_entry()
    notes = ["UNTESTED: setgroups is frozen by the user-namespace gid map, so supplementary-group connect was not executed"]
    root = _private_work_root()
    preflight(root)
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
    # Supplementary groups still include the namespace root group, because
    # setgroups is denied once the gid map is installed. Group write is
    # required on this directory, not only the other class.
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
        try:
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
            if not ready:
                raise HarnessError(
                    "deferred cleanup mismatch "
                    f"narrow={stat.S_IMODE(narrow.stat().st_mode):04o} "
                    f"groupish={stat.S_IMODE(groupish.stat().st_mode):04o} "
                    f"sockets={int((narrow / 'skillspector.sock').exists())},"
                    f"{int((groupish / 'skillspector.sock').exists())} "
                    + _credential_state()
                )
            os.write(report_write, b"1")
        except (Exception, SystemExit) as exc:
            if isinstance(exc, HarnessError):
                text = str(exc)
            elif isinstance(exc, OSError):
                text = _format_oserror(exc, "ensure_socket_mode", str(narrow))
            else:
                text = (
                    f"{type(exc).__name__} syscall=ensure_socket_mode path={narrow} "
                    f"detail={exc} {_credential_state()}"
                )
            os.write(report_write, b"0" + text.encode()[:2000])
        os._exit(0)
    os.close(report_write)
    _, owner_status = os.waitpid(owner, 0)
    raw = _read_pipe(report_read, 2500)
    os.close(report_read)
    notes.append(f"stale-deferred-then-removed={'1' if raw[:1] == b'1' else '0'}")
    if raw[:1] != b"1":
        detail = raw[1:].decode("utf-8", "replace").replace("\n", " ")[:500]
        signal = f" signal={os.WTERMSIG(owner_status)}" if os.WIFSIGNALED(owner_status) else ""
        notes.append(f"stale-deferred-detail:{detail}{signal}")
    if os.WIFSIGNALED(owner_status):
        notes.append(f"migrated-after-drop=signal-{os.WTERMSIG(owner_status)}")
    else:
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


def _spawn(fn, *, map_scanner: bool = True) -> tuple[int, str]:
    parent_read, child_write = os.pipe()
    child_read, parent_write = os.pipe()
    output_read, output_write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(parent_read)
        os.close(parent_write)
        os.close(output_read)
        os.dup2(output_write, 1)
        os.dup2(output_write, 2)
        os.close(output_write)
        # fd 1 is already the captured pipe. Replacing sys.stdout would let the
        # old wrapper close that fd when it is collected.
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
        try:
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
            os.write(child_write, b"R")
            if os.read(child_read, 1) != b"G":
                os._exit(9)
            code = fn()
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(code)
        except Exception as exc:
            text = str(exc) if isinstance(exc, HarnessError) else f"{type(exc).__name__} {exc}\n{_credential_state()}"
            sys.stdout.write(text + "\n")
            sys.stdout.flush()
            os._exit(1)
    os.close(child_write)
    os.close(child_read)
    os.close(output_write)
    try:
        if os.read(parent_read, 1) != b"R":
            os.kill(pid, 9)
            raise HarnessError("preflight uid_map: child did not enter a user namespace " + _credential_state())
        Path(f"/proc/{pid}/setgroups").write_text("deny")
        sub_uid = _first_subid("/etc/subuid") if map_scanner else 0
        sub_gid = _first_subid("/etc/subgid") if map_scanner else 0
        _map_ids("newuidmap", pid, os.getuid(), SCANNER_UID, sub_uid, map_scanner)
        _map_ids("newgidmap", pid, os.getgid(), SCANNER_GID, sub_gid, map_scanner)
        os.write(parent_write, b"G")
    except Exception:
        try:
            os.kill(pid, 9)
        except OSError:
            pass
        os.waitpid(pid, 0)
        os.close(output_read)
        raise
    finally:
        os.close(parent_write)
        os.close(parent_read)
    _, status = os.waitpid(pid, 0)
    output = _read_pipe(output_read, 16000).decode("utf-8", "replace")
    os.close(output_read)
    if os.WIFSIGNALED(status):
        raise HarnessError(f"child signal={os.WTERMSIG(status)} stderr={output.strip()[:500]} {_credential_state()}")
    return os.waitstatus_to_exitcode(status), output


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
    try:
        code, output = _spawn(kernel_child)
    except HarnessError as exc:
        print(exc)
        return 1
    sys.stdout.write(output)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
