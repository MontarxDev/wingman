"""Host systemd units Wingman installs. Purge stops these after the package files are gone."""

from __future__ import annotations

import errno
import os
import shutil
import stat
import subprocess
import time
from pathlib import Path

UNITS = (
    "wingman-setup.service",
    "wingman-admin-agent.service",
    "wingman-security.timer",
    "wingman-security.service",
    "wingman-egress.timer",
    "wingman-egress.service",
    "wingman-egress-proxy.service",
    "wingman-sources.timer",
    "wingman-sources.service",
    "wingman-freshness.timer",
    "wingman-identity.timer",
    "wingman-retention.timer",
    "wingman-restore.timer",
    "wingman-advisory.timer",
    "wingman-backup.timer",
    "wingman-reboot.timer",
    "wingman-catalog.timer",
    "wingman-model-update.timer",
    "wingman-network-boot.service",
    "wingman-network-apply.service",
    "wingman-network-window.service",
    "wingman-network-window.timer",
    "wingman-network-reconcile.service",
    "wingman-network-reconcile.timer",
    "localdesk-setup.service",
    "localdesk-admin-agent.service",
)


def stop_command() -> list[str]:
    return ["systemctl", "disable", "--now", *UNITS]


def stop_units(names: list[str] | None = None, run=None) -> None:
    """Stop and disable one unit at a time. A missing unit does not skip the rest."""
    invoke = run if run is not None else subprocess.run
    for name in names if names is not None else units_to_stop():
        for action in ("stop", "disable"):
            try:
                if run is None:
                    invoke(
                        ["systemctl", action, name],
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                else:
                    invoke(["systemctl", action, name], check=False)
            except OSError:
                continue


# host_setup.sh copies these into /etc/systemd/system. The package does not own
# them, so dpkg leaves them behind. localdesk-job@.service is the 0.2.x template.
PURGE_UNIT_FILES = (
    "wingman-security.service",
    "wingman-security.timer",
    "wingman-egress.service",
    "wingman-egress.timer",
    "wingman-egress-proxy.service",
    "wingman-job@.service",
    "wingman-admin-agent.service",
    "wingman-sources.service",
    "wingman-sources.timer",
    "wingman-freshness.timer",
    "wingman-identity.timer",
    "wingman-retention.timer",
    "wingman-restore.timer",
    "wingman-advisory.timer",
    "wingman-backup.timer",
    "wingman-reboot.timer",
    "wingman-catalog.timer",
    "wingman-model-update.timer",
    "wingman-network-boot.service",
    "wingman-network-apply.service",
    "wingman-network-window.service",
    "wingman-network-window.timer",
    "wingman-network-reconcile.service",
    "wingman-network-reconcile.timer",
    "localdesk-job@.service",
)

PURGE_DIRECTORIES = (
    "opt/localdesk",
    "opt/wingman",
    "srv/localdesk",
    "srv/wingman",
    "etc/localdesk",
    "etc/wingman",
)


def units_to_stop() -> list[str]:
    """Every unit purge removes. The admin agent is first so it is stopped before its file is deleted."""
    ordered = ["wingman-admin-agent.service", "localdesk-admin-agent.service"]
    for name in (*PURGE_UNIT_FILES, *UNITS):
        if name not in ordered:
            ordered.append(name)
    return ordered


class RecoveryRefused(OSError):
    """A recovery path is a symlink or is not owned by root."""


def recovery_env_path(root: str | Path = "/") -> Path:
    return Path(root) / "var" / "lib" / "wingman-recovery" / "env"


def legacy_recovery_path(root: str | Path = "/") -> Path:
    return Path(root) / "var" / "lib" / "wingman" / "recovery" / "env"


def _open_nofollow(path: Path, flags: int) -> int:
    try:
        return os.open(path, flags | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EPERM, errno.ENOTDIR):
            raise RecoveryRefused(f"refusing symlink {path}") from exc
        raise


def read_env_bytes(path: Path) -> bytes | None:
    """Read /etc/wingman/env. A symlink at the final component is refused."""
    try:
        fd = _open_nofollow(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RecoveryRefused(f"refusing {path}: not a regular file")
        return _read_fd(fd)
    finally:
        os.close(fd)


def _read_anchored(root: str | Path, parts: tuple[str, ...], trusted_from: int) -> bytes | None:
    """Open each component from the previous directory fd and read the file fd.

    O_NOFOLLOW applies to the component being opened, so replacing an earlier
    name with a symlink after that directory was opened cannot change the fd.
    Components at and after trusted_from must be owned by root.
    """
    try:
        current = os.open(os.fspath(root), os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise RecoveryRefused(f"refusing symlink {root}") from exc
        raise
    try:
        for index, name in enumerate(parts):
            last = index == len(parts) - 1
            flags = os.O_RDONLY | os.O_NOFOLLOW
            if not last:
                flags |= os.O_DIRECTORY
            try:
                opened = os.open(name, flags, dir_fd=current)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise RecoveryRefused(f"refusing symlink {name}") from exc
                raise
            os.close(current)
            current = opened
            info = os.fstat(current)
            if last:
                if not stat.S_ISREG(info.st_mode):
                    raise RecoveryRefused(f"refusing {name}: not a regular file")
            elif not stat.S_ISDIR(info.st_mode):
                raise RecoveryRefused(f"refusing {name}: not a directory")
            if index >= trusted_from:
                if info.st_uid != 0 or info.st_gid != 0:
                    raise RecoveryRefused(f"refusing {name}: not owned by root")
                mode = stat.S_IMODE(info.st_mode)
                if last:
                    if mode & 0o077:
                        raise RecoveryRefused(f"refusing {name}: group or world can read it")
                elif mode != 0o700:
                    raise RecoveryRefused(f"refusing {name}: mode is not 0700")
            if last:
                return _read_fd(current)
    finally:
        os.close(current)


def legacy_recovery_bytes(root: str | Path = "/") -> bytes | None:
    """One-time read of the old recovery file.

    The wingman home above recovery/ is not trusted. recovery/ and env are
    opened from the parent directory fd, must be root-owned, and a symlink
    at any component is refused. The bytes come from that file fd.
    """
    return _read_anchored(root, ("var", "lib", "wingman", "recovery", "env"), 3)


def new_recovery_bytes(root: str | Path = "/") -> bytes | None:
    """Read /var/lib/wingman-recovery/env from directory fds."""
    return _read_anchored(root, ("var", "lib", "wingman-recovery", "env"), 2)


def read_checked_path(path: Path) -> bytes | None:
    """Read a caller-supplied recovery file from directory fds.

    No component is followed. Ownership is not re-checked here: the caller
    already chose the file, and /etc/wingman/env does not use this function.
    """
    path = Path(path)
    if path.is_absolute():
        parts = path.parts[1:]
        return _read_anchored("/", parts, len(parts))
    return _read_anchored(".", tuple(path.parts), len(path.parts))



_MAX_ENV_BYTES = 1_000_000


def _read_fd(fd: int, limit: int = _MAX_ENV_BYTES) -> bytes:
    """Read a file descriptor fully. Refuse a truncated secret file."""
    chunks: list[bytes] = []
    got = 0
    while True:
        piece = os.read(fd, min(65536, (limit - got) + 1))
        if not piece:
            break
        got += len(piece)
        if got > limit:
            raise RecoveryRefused("refusing env: file is larger than 1 MB")
        chunks.append(piece)
    return b"".join(chunks)


def _write_fd(fd: int, payload: bytes) -> None:
    """Write every byte. os.write can return a short count."""
    view = memoryview(payload)
    written = 0
    while written < len(view):
        count = os.write(fd, view[written:])
        if count == 0:
            raise OSError("short write to recovery env")
        written += count


def unlink_legacy_recovery_env(root: str | Path = "/") -> bool:
    """Remove the leftover secret copy after a successful write to the new path.

    Walks var/lib/wingman/recovery with directory fds and O_NOFOLLOW. Unlinks
    env only when it is a regular file owned by root, or by the writer when
    this process is not root. Symlinks and foreign-owned files are left alone.
    """
    dir_parts = ("var", "lib", "wingman", "recovery")
    try:
        current = os.open(os.fspath(root), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return False
    try:
        for name in dir_parts:
            try:
                opened = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            except (FileNotFoundError, OSError):
                return False
            os.close(current)
            current = opened
        try:
            fd = os.open("env", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=current)
        except (FileNotFoundError, OSError):
            return False
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISREG(info.st_mode):
            return False
        if os.geteuid() == 0:
            if info.st_uid != 0 or info.st_gid != 0:
                return False
        elif info.st_uid != os.geteuid() or info.st_gid != os.getegid():
            return False
        os.unlink("env", dir_fd=current)
        return True
    finally:
        os.close(current)


def write_volume_env(root: str | Path, payload: bytes) -> Path:
    """Write /var/lib/wingman-recovery/env without following a symlink.

    The directory is created at 0700 and owned by root when this process is
    root. An existing directory that is not 0700, or that root does not own,
    is refused and is not replaced.
    """
    parent = Path(root) / "var" / "lib"
    parent.mkdir(parents=True, exist_ok=True)
    dest_dir = parent / "wingman-recovery"
    created = False
    try:
        dirfd = os.open(dest_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        os.mkdir(dest_dir, 0o700)
        created = True
        dirfd = os.open(dest_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EPERM, errno.ENOTDIR):
            raise RecoveryRefused(f"refusing recovery directory {dest_dir}") from exc
        raise
    try:
        if created:
            try:
                os.fchown(dirfd, 0, 0)
            except OSError:
                if os.geteuid() == 0:
                    raise
            os.fchmod(dirfd, 0o700)
        info = os.fstat(dirfd)
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryRefused(f"refusing {dest_dir}: mode is not 0700")
        if os.geteuid() == 0:
            if info.st_uid != 0 or info.st_gid != 0:
                raise RecoveryRefused(f"refusing {dest_dir}: not owned by root")
        elif info.st_uid != os.geteuid() or info.st_gid != os.getegid():
            raise RecoveryRefused(f"refusing {dest_dir}: not owned by the writer")
        tmp_name = f".env-{os.getpid()}-{time.time_ns()}"
        fd = os.open(
            tmp_name,
            os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY,
            0o600,
            dir_fd=dirfd,
        )
        try:
            _write_fd(fd, payload)
            os.fchmod(fd, 0o600)
            if os.geteuid() == 0:
                os.fchown(fd, 0, 0)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.replace(tmp_name, "env", src_dir_fd=dirfd, dst_dir_fd=dirfd)
            os.fsync(dirfd)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=dirfd)
            except OSError:
                pass
            raise
    finally:
        os.close(dirfd)
    try:
        unlink_legacy_recovery_env(root)
    except OSError:
        pass
    return dest_dir / "env"


def read_volume_env(root: str | Path = "/") -> bytes | None:
    """Bytes of the live env, or of a recovery copy already written."""
    base = Path(root)
    live = read_env_bytes(base / "etc" / "wingman" / "env")
    if live:
        return live
    current = new_recovery_bytes(base)
    if current:
        return current
    return legacy_recovery_bytes(base)


def preserve_volume_env(root: str | Path = "/") -> bool:
    """Keep the env file when volumes are kept. A later install reuses its passwords."""
    payload = read_volume_env(root)
    if payload is None:
        return False
    write_volume_env(root, payload)
    return True


LEGACY_ADMIN_UNIT = "localdesk-admin-agent.service"


def _is_host_root(base: Path) -> bool:
    try:
        return base.resolve() == Path("/").resolve()
    except OSError:
        return False


def cleanup_legacy_install(root: str | Path = "/", run=None) -> list[str]:
    """Remove leftovers a 0.2.4 purge left behind.

    Called after migrate() has copied real directories onto the Wingman paths.
    A symlink is unlinked and not followed, so it cannot delete the Wingman tree.
    A dangling /run/localdesk symlink is removed. Docker volumes are not touched.
    systemctl runs only for the host root, or when the caller passes run.
    """
    base = Path(root)
    notes: list[str] = []
    invoke = run
    if invoke is None and _is_host_root(base):
        invoke = subprocess.run
    for relative, successor in (("opt/localdesk", "opt/wingman"), ("srv/localdesk", "srv/wingman")):
        note = _drop_legacy_tree(base / relative, base / successor)
        if note:
            notes.append(note)
    dangling = base / "run" / "localdesk"
    if dangling.is_symlink() and not dangling.exists():
        dangling.unlink()
        notes.append(f"removed dangling {dangling}")
    unit_dirs = [
        base / "etc/systemd/system",
        base / "lib/systemd/system",
        base / "usr/lib/systemd/system",
    ]
    for directory in unit_dirs:
        if not directory.is_dir():
            continue
        for path in list(directory.glob("localdesk-*")):
            if not path.is_file() and not path.is_symlink():
                continue
            alias = path.is_symlink() and "wingman" in os.readlink(path)
            drop = path.name == LEGACY_ADMIN_UNIT or not path.is_symlink()
            if invoke is not None and (path.name == LEGACY_ADMIN_UNIT or not alias):
                try:
                    invoke(["systemctl", "stop", path.name], check=False)
                    invoke(["systemctl", "disable", path.name], check=False)
                    notes.append(f"stopped {path.name}")
                except OSError:
                    notes.append(f"skipped {path.name}")
            if drop:
                path.unlink()
                notes.append(f"removed {path}")
    return notes


def _drop_legacy_tree(path: Path, successor: Path) -> str | None:
    if path.is_symlink():
        path.unlink()
        return f"unlinked {path}"
    if not path.exists():
        return None
    if successor.exists():
        try:
            if path.resolve() == successor.resolve():
                return None
        except OSError:
            return None
    if path.is_dir():
        shutil.rmtree(path)
        return f"removed {path}"
    path.unlink()
    return f"removed {path}"


def remove_purge_files(root: str | Path = "/", run=None) -> list[str]:
    """Stop and disable every unit, then delete the files. Docker volumes are not touched.

    The env bytes are read first and written again after the trees are removed, so
    the recovery copy survives whichever of uninstall or postrm deletes /etc/wingman.
    """
    runner = run if run is not None else subprocess.run
    base = Path(root)
    payload = read_volume_env(base)
    if payload is not None:
        write_volume_env(base, payload)
    for name in units_to_stop():
        runner(["systemctl", "stop", name], check=False)
        runner(["systemctl", "disable", name], check=False)
    removed: list[str] = []
    unit_dir = base / "etc" / "systemd" / "system"
    for name in PURGE_UNIT_FILES:
        path = unit_dir / name
        if path.is_symlink() or path.is_file():
            path.unlink()
            removed.append(str(path))
    dropin = unit_dir / "wingman-egress-proxy.service.d" / "path.conf"
    if dropin.is_symlink() or dropin.is_file():
        dropin.unlink()
        removed.append(str(dropin))
    dropin_dir = unit_dir / "wingman-egress-proxy.service.d"
    if dropin_dir.is_dir() and not dropin_dir.is_symlink():
        try:
            dropin_dir.rmdir()
        except OSError:
            pass
        else:
            removed.append(str(dropin_dir))
    for relative in PURGE_DIRECTORIES:
        path = base / relative
        if path.is_symlink():
            path.unlink()
            removed.append(str(path))
        elif path.is_dir():
            shutil.rmtree(path)
            removed.append(str(path))
        elif path.exists():
            path.unlink()
            removed.append(str(path))
    if payload is not None:
        write_volume_env(base, payload)
    return removed
