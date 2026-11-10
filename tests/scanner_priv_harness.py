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
_ACL_ABSENT = {errno.ENODATA, errno.EOPNOTSUPP, errno.ENOTSUP}
if hasattr(errno, "ENOATTR"):
    _ACL_ABSENT.add(errno.ENOATTR)
_WRAPPERS: set[tuple[int, int]] = set()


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


def uid_map_rows(text: str) -> list[tuple[int, int, int]]:
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and all(part.isdigit() for part in parts):
            rows.append((int(parts[0]), int(parts[1]), int(parts[2])))
    return rows


def execution_mode(euid: int, uid_map: str) -> str:
    """real-root only for euid 0 in the initial user namespace.

    A user namespace root is also euid 0, but its uid_map is the map newuidmap
    wrote. The initial namespace, including an unprivileged process, shows
    `0 0 4294967295`.
    """
    if euid == 0 and uid_map_rows(uid_map) == [(0, 0, 4294967295)]:
        return "real-root"
    return "userns"


def _uid_map_text() -> str:
    try:
        return Path("/proc/self/uid_map").read_text(encoding="utf-8")
    except OSError:
        return ""


def real_root_mode() -> bool:
    return execution_mode(os.geteuid(), _uid_map_text()) == "real-root"


def choose_harness_mode(*, real_root: bool, github_actions: str | None, opt_in: str | None) -> str:
    """CI root stays in a user namespace unless WINGMAN_HARNESS_REAL_ROOT=1.

    Outside GitHub Actions, real root in the initial namespace is real-root.
    """
    if real_root and (github_actions != "true" or opt_in == "1"):
        return "real-root"
    return "userns"


def selected_harness_mode() -> str:
    return choose_harness_mode(
        real_root=real_root_mode(),
        github_actions=os.environ.get("GITHUB_ACTIONS"),
        opt_in=os.environ.get("WINGMAN_HARNESS_REAL_ROOT"),
    )


def _full_initial_uid_map() -> bool:
    return uid_map_rows(_uid_map_text()) == [(0, 0, 4294967295)]


def _set_no_new_privs() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), "prctl")


def drop_to_scanner_credentials() -> None:
    """Drop to uid/gid 65532.

    Real root follows the entrypoint order with the three-id calls: setresgid,
    setgroups([]), then setresuid. NoNewPrivs is set while still root so the
    dropped task keeps it. A user namespace cannot call setgroups after the
    gid map is installed, so that path stays setgid then setuid.
    """
    if not real_root_mode():
        syscall = "setgid"
        try:
            os.setgid(SCANNER_GID)
            syscall = "setuid"
            os.setuid(SCANNER_UID)
        except OSError as exc:
            raise HarnessError(_format_oserror(exc, syscall, "-")) from None
        return
    syscall = "setresgid"
    try:
        os.setresgid(SCANNER_GID, SCANNER_GID, SCANNER_GID)
        syscall = "setgroups"
        os.setgroups([])
        syscall = "prctl"
        _set_no_new_privs()
        syscall = "setresuid"
        os.setresuid(SCANNER_UID, SCANNER_UID, SCANNER_UID)
    except OSError as exc:
        raise HarnessError(_format_oserror(exc, syscall, "-")) from None


def _status_value(name: str) -> str:
    try:
        lines = Path("/proc/self/status").read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    prefix = name + ":"
    for line in lines:
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip()
    return ""


def real_root_drop_note() -> str:
    """Require the production credential result after a real-root drop."""
    try:
        groups = list(os.getgroups())
    except OSError as exc:
        groups = [f"unreadable:{_errno_text(exc.errno)}"]
    resuid = os.getresuid()
    resgid = os.getresgid()
    nnp = _status_value("NoNewPrivs")
    caps = {name: _status_value(name) for name in ("CapInh", "CapPrm", "CapEff", "CapAmb")}
    caps_zero = all(value and int(value, 16) == 0 for value in caps.values())
    if (
        groups
        or resuid != (SCANNER_UID, SCANNER_UID, SCANNER_UID)
        or resgid != (SCANNER_GID, SCANNER_GID, SCANNER_GID)
        or nnp != "1"
        or not caps_zero
    ):
        raise HarnessError(
            "real-root drop mismatch "
            f"resuid={resuid[0]},{resuid[1]},{resuid[2]} "
            f"resgid={resgid[0]},{resgid[1]},{resgid[2]} "
            f"groups={groups} nnp={nnp or 'missing'} "
            f"caps={caps} {_credential_state()}"
        )
    return "setgroups-cleared=1 nnp=1 caps-zero=1"


def _cap_eff() -> int:
    text = _status_value("CapEff")
    if not text:
        return 0
    try:
        return int(text, 16)
    except ValueError:
        return 0


def _apparmor_label() -> str:
    for path in ("/proc/self/attr/apparmor/current", "/proc/self/attr/current"):
        try:
            raw = Path(path).read_bytes().split(b"\x00", 1)[0]
        except OSError:
            continue
        text = raw.decode("utf-8", "replace").strip()
        if text:
            return text
    return ""


def _sysctl_value(name: str) -> str:
    try:
        return Path("/proc/sys").joinpath(*name.split(".")).read_text(encoding="utf-8").strip()
    except OSError as exc:
        return f"unreadable:{_errno_text(exc.errno)}"


def apparmor_userns_message(exc: OSError, *, cap_eff: int, label: str, restrict: str) -> str | None:
    """Name an AppArmor userns denial. CapEff can still contain CAP_CHOWN.

    The unprivileged_userns profile denies the LSM capability hook. /proc
    status keeps the namespace cap set. chown of a different uid or gid calls
    capable(CAP_CHOWN) and returns EPERM; a same-uid chown does not. Mount
    mediation returns EACCES.
    """
    if exc.errno not in (errno.EPERM, errno.EACCES):
        return None
    if (cap_eff & 1) == 0:
        return None
    if "unprivileged_userns" not in label:
        return None
    return (
        "preflight apparmor-userns: "
        f"kernel.apparmor_restrict_unprivileged_userns={restrict} label={label}"
    )


def _probe_scanner_ids() -> None:
    def body() -> None:
        drop_to_scanner_credentials()

    try:
        _fork_call(body)
    except HarnessError as exc:
        raise HarnessError("preflight uid_map: " + str(exc)) from None


def _probe_chown(work: Path) -> None:
    """Chown in this process, the same one newuidmap mapped after unshare."""
    scratch = work / "preflight-chown"
    syscall = "open"
    try:
        fd = os.open(scratch, os.O_CREAT | os.O_WRONLY, 0o644)
        os.close(fd)
        syscall = "chown"
        os.chown(scratch, SCANNER_UID, SCANNER_GID)
    except OSError as exc:
        denial = apparmor_userns_message(
            exc,
            cap_eff=_cap_eff(),
            label=_apparmor_label(),
            restrict=_sysctl_value("kernel.apparmor_restrict_unprivileged_userns"),
        )
        if denial:
            raise HarnessError(denial) from None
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


def _work_root_label(work: Path) -> str:
    return f"work-root=directory:{work}"


def preflight(work: Path) -> str:
    """Check scanner-id mapping and chown 65532 in this namespace's work directory.

    Both checks run. A failure names `preflight uid_map` or `preflight chown-65532`
    and includes the errno, syscall, path, ids, map files, and which work root was used.
    The returned line names that directory path.
    """
    label = _work_root_label(work)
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
        raise HarnessError(label + "\n" + "\n".join(problems))
    return label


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
        syscall = "drop"
        path = "-"
        try:
            drop_to_scanner_credentials()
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


def _strip_acls(path: Path) -> None:
    """Drop POSIX access and default ACLs. A filesystem without ACLs is unchanged."""
    for name in ("system.posix_acl_default", "system.posix_acl_access"):
        try:
            os.removexattr(path, name)
        except OSError as exc:
            if exc.errno in _ACL_ABSENT:
                continue
            raise


def _default_acl(path: Path) -> str:
    try:
        names = os.listxattr(path)
    except OSError as exc:
        if exc.errno in _ACL_ABSENT:
            return ""
        raise
    return ",".join(name for name in names if name == "system.posix_acl_default")


def _base_candidates() -> list[Path]:
    """TMPDIR when set, then /tmp. Home and the runtime dir are last resorts.

    Real-root mode uses only /tmp. A caller TMPDIR must not move that tree.
    """
    if real_root_mode():
        return [Path("/tmp")]
    found: list[Path] = []
    if os.environ.get("TMPDIR"):
        found.append(Path(os.environ["TMPDIR"]))
    found.append(Path("/tmp"))
    if os.environ.get("XDG_RUNTIME_DIR"):
        found.append(Path(os.environ["XDG_RUNTIME_DIR"]))
    found.append(Path.home())
    found.append(Path.cwd())
    return found


def _blocked_ancestor(path: Path, *, include_self: bool) -> tuple[Path, int] | None:
    """An ancestor whose mode lacks other-execute. Sticky /tmp still qualifies."""
    try:
        resolved = path.resolve()
    except OSError as exc:
        raise HarnessError(
            f"preflight workdir: {path} ancestor {path} "
            f"mode unreadable:{_errno_text(exc.errno)} not traversable by mapped 65532"
        ) from None
    chain = [resolved, *resolved.parents] if include_self else list(resolved.parents)
    for ancestor in chain:
        try:
            info = ancestor.lstat()
        except OSError as exc:
            raise HarnessError(
                f"preflight workdir: {resolved} ancestor {ancestor} "
                f"mode unreadable:{_errno_text(exc.errno)} not traversable by mapped 65532"
            ) from None
        if stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_IXOTH:
            continue
        return ancestor, stat.S_IMODE(info.st_mode)
    return None


def _require_ancestors(work: Path) -> None:
    """uid 65532 must be able to walk to the work root. Owner access is not enough."""
    blocked = _blocked_ancestor(work, include_self=False)
    if blocked is None:
        return
    ancestor, mode = blocked
    raise HarnessError(
        f"preflight workdir: {work.resolve()} ancestor {ancestor} "
        f"mode {mode:04o} not traversable by mapped 65532"
    )


def _reject_base(base: Path) -> str | None:
    try:
        resolved = base.resolve()
        info = resolved.lstat()
    except OSError as exc:
        return f"{base}:{_errno_text(exc.errno)}"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return f"{resolved}:not-a-directory"
    if not os.access(resolved, os.W_OK | os.X_OK):
        return f"{resolved}:not-writable"
    try:
        blocked = _blocked_ancestor(resolved, include_self=True)
    except HarnessError as exc:
        return str(exc).removeprefix("preflight workdir: ")
    if blocked is None:
        return None
    ancestor, mode = blocked
    return f"{resolved} ancestor {ancestor} mode {mode:04o} not traversable by mapped 65532"


def _remove_path(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        path.unlink()
        return
    try:
        children = list(path.iterdir())
    except OSError:
        # A directory owned by uid 65532 can be empty and still unlistable here.
        path.rmdir()
        return
    for child in children:
        _remove_path(child)
    path.rmdir()


def _owned_work_parent() -> Path:
    """A fresh directory under a base uid 65532 can traverse.

    The directory is created with mkdtemp, so the name is not chosen in advance.
    Real-root mode asks only for /tmp. Otherwise home, XDG_RUNTIME_DIR, and the
    working directory are used only when they and every ancestor have
    other-execute. A mode-0700 home does not qualify.
    """
    rejected: list[str] = []
    for base in _base_candidates():
        reason = _reject_base(base)
        if reason is not None:
            rejected.append(f"{base}:{reason}" if not str(base) in reason else reason)
            continue
        try:
            parent = Path(tempfile.mkdtemp(prefix="wm-priv-", dir=base))
        except OSError as exc:
            rejected.append(_format_oserror(exc, "mkdtemp", str(base)))
            continue
        syscall = "chown"
        try:
            os.chown(parent, os.geteuid(), os.getgid())
            syscall = "chmod"
            os.chmod(parent, 0o755)
            syscall = "removexattr"
            _strip_acls(parent)
            blocked = _blocked_ancestor(parent, include_self=True)
            if blocked is not None:
                ancestor, mode = blocked
                raise HarnessError(
                    f"preflight workdir: {parent.resolve()} ancestor {ancestor} "
                    f"mode {mode:04o} not traversable by mapped 65532"
                )
        except (OSError, HarnessError) as exc:
            _discard_directory(parent)
            if isinstance(exc, HarnessError):
                rejected.append(str(exc))
            else:
                rejected.append(_format_oserror(exc, syscall, str(parent)))
            continue
        _remember_wrapper(parent)
        return parent
    raise HarnessError(
        "preflight workdir: " + " ".join(rejected) + " " + _credential_state()
    )


def _established(path: Path) -> list[str]:
    """Owner, mapped primary gid, mode 0755, no setgid, and no default ACL."""
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    problems: list[str] = []
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        problems.append("not-a-directory")
    if info.st_uid != os.geteuid():
        problems.append(f"uid={info.st_uid} expected={os.geteuid()}")
    if info.st_gid != os.getgid():
        problems.append(f"gid={info.st_gid} expected={os.getgid()}")
    if mode != 0o755:
        problems.append(f"mode={mode:04o} expected=0755")
    if info.st_mode & stat.S_ISGID:
        problems.append("S_ISGID")
    acls = _default_acl(path)
    if acls:
        problems.append(f"default_acl={acls}")
    return problems


def _work_root() -> Path:
    """Create the harness directory without mounting.

    The parent is a private mkdtemp under /tmp, or under TMPDIR when that
    directory and its ancestors are traversable by a mapped uid 65532. The
    work directory is then chowned to the mapped primary gid, setgid is
    cleared, and default ACLs are removed. stat and the ancestor walk must
    pass before any uid 65532 step.
    """
    parent = _owned_work_parent()
    try:
        root = Path(tempfile.mkdtemp(prefix="wm-priv-", dir=parent))
    except OSError as exc:
        _discard_work_root(parent)
        raise HarnessError(
            "preflight workdir: " + _format_oserror(exc, "mkdtemp", str(parent)) + " " + _mount_fields(parent)
        ) from None
    syscall = "chown"
    try:
        os.chown(root, os.geteuid(), os.getgid())
        syscall = "chmod"
        os.chmod(root, 0o755)
        syscall = "removexattr"
        _strip_acls(root)
        problems = _established(root)
        if problems:
            raise HarnessError(
                "preflight workdir: "
                + " ".join(problems)
                + f" path={root} parent={parent} "
                + _credential_state()
                + " "
                + _mount_fields(root)
            )
        _require_ancestors(root)
    except (OSError, HarnessError) as exc:
        try:
            _discard_work_root(root)
        except HarnessError as leftover:
            detail = str(exc) if isinstance(exc, HarnessError) else _format_oserror(exc, syscall, str(root))
            raise HarnessError(detail + " " + str(leftover)) from None
        if isinstance(exc, HarnessError):
            raise
        raise HarnessError(
            "preflight workdir: " + _format_oserror(exc, syscall, str(root)) + " " + _mount_fields(root)
        ) from None
    return root


def _present(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _inode(path: Path) -> tuple[int, int] | None:
    try:
        info = path.lstat()
    except OSError:
        return None
    return info.st_dev, info.st_ino


def _remember_wrapper(path: Path) -> None:
    key = _inode(path)
    if key is not None:
        _WRAPPERS.add(key)


def _discard_directory(path: Path) -> None:
    """Remove one directory tree. Raise if that path is still present."""
    if not _present(path):
        return
    try:
        _remove_path(path)
    except OSError as exc:
        if _present(path):
            raise HarnessError(
                f"preflight workdir: discard left {path} errno={_errno_text(exc.errno)} syscall=rmdir path={path}"
            ) from None
    if _present(path):
        raise HarnessError(f"preflight workdir: discard left {path} errno=EEXIST:17")


def _discard_work_root(root: Path) -> None:
    """Remove the work tree and the private parent mkdtemp created for it.

    A second call is a no-op once both directories are gone. A directory that
    is still present is reported with its path and errno.
    """

    def empty_owned() -> None:
        drop_to_scanner_credentials()
        if not root.is_dir() or root.is_symlink():
            return
        for child in list(root.iterdir()):
            try:
                paths = list(child.rglob("*")) if child.is_dir() and not child.is_symlink() else []
            except OSError:
                continue
            for item in sorted(paths, key=lambda path: len(path.parts), reverse=True):
                try:
                    if item.is_dir() and not item.is_symlink():
                        item.rmdir()
                    else:
                        item.unlink()
                except OSError:
                    pass

    errors: list[str] = []
    root_key = _inode(root)
    if _present(root):
        try:
            _fork_call(empty_owned)
        except HarnessError as exc:
            errors.append(str(exc))
        try:
            _remove_path(root)
        except OSError as exc:
            errors.append(f"errno={_errno_text(exc.errno)} syscall=rmdir path={root}")
    if _present(root):
        detail = " ".join(errors) if errors else "errno=EEXIST:17"
        raise HarnessError(f"preflight workdir: discard left {root} {detail}")
    if root_key is not None:
        _WRAPPERS.discard(root_key)
    parent = root.parent
    parent_key = _inode(parent)
    if parent_key not in _WRAPPERS or not _present(parent):
        return
    try:
        parent.rmdir()
    except OSError as exc:
        if _present(parent):
            raise HarnessError(
                f"preflight workdir: discard left {parent} errno={_errno_text(exc.errno)} syscall=rmdir path={parent}"
            ) from None
    if _present(parent):
        raise HarnessError(f"preflight workdir: discard left {parent} errno=EEXIST:17")
    _WRAPPERS.discard(parent_key)


def kernel_child() -> int:
    entry = load_entry()
    mode = execution_mode(os.geteuid(), _uid_map_text())
    sys.stdout.write(f"mode={mode}\n")
    sys.stdout.flush()
    notes = []
    if mode != "real-root":
        notes.append(
            "UNTESTED: setgroups is frozen by the user-namespace gid map, "
            "so supplementary-group connect was not executed"
        )
    root = _work_root()
    try:
        return _run_kernel_cases(entry, notes, root, mode)
    finally:
        _discard_work_root(root)


def _run_kernel_cases(entry, notes: list[str], root: Path, mode: str) -> int:
    notes.append(preflight(root))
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
            drop_to_scanner_credentials()
            proof = real_root_drop_note() if _full_initial_uid_map() else ""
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
            os.write(report_write, b"1" + proof.encode())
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
    if raw[:1] == b"1" and raw[1:]:
        notes.append(raw[1:].decode("utf-8", "replace"))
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
    recorded = "\n".join(notes)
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
        and (
            mode != "real-root"
            or (
                "setgroups-cleared=1" in recorded
                and "nnp=1" in recorded
                and "caps-zero=1" in recorded
            )
        )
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
            os.unshare(os.CLONE_NEWUSER)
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
    if selected_harness_mode() == "real-root":
        try:
            return kernel_child()
        except HarnessError as exc:
            print(exc)
            return 1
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
