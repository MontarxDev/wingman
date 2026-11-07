"""Claim the socket volume as root, then scan as uid 65532.

A Docker named volume is owned by root and hides the directory baked into the
image. This process chowns only /skillspector, then drops privileges. It does
not change the install tree, state, or secrets.
"""

from __future__ import annotations

import os
import stat
import sys

SOCKET_DIR = os.environ.get("WINGMAN_SKILLSPECTOR_SOCKET_DIR", "/skillspector")
RUNTIME_UID = 65532
RUNTIME_GID = 65532
SIDECAR = os.environ.get(
    "WINGMAN_SKILLSPECTOR_SIDECAR",
    "/opt/scanner/compose/skillspector_sidecar.py",
)


def unix_allows(mode: int, owner: int, group: int, client_uid: int, client_groups: set[int], bit: int) -> bool:
    """Owner, group, or other bit. uid 0 is not a bypass: cap_drop removes DAC override."""
    perms = mode & 0o777
    if client_uid == owner:
        return bool(perms & (bit << 6))
    if group in client_groups:
        return bool(perms & (bit << 3))
    return bool(perms & bit)


def claim_socket_volume(directory: str, uid: int, gid: int) -> None:
    """Prepare one real socket directory. Do not follow links or claim other paths.

    Mode is changed only while this process still owns the directory. chown
    comes after that, because a root process without CAP_FOWNER cannot chmod
    a directory it has already given away.
    """
    if os.path.islink(directory):
        raise SystemExit("socket directory is a symlink")
    os.makedirs(directory, mode=0o750, exist_ok=True)
    info = os.lstat(directory)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise SystemExit("socket directory is not a directory")
    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        item = os.lstat(path)
        if stat.S_ISLNK(item.st_mode) or name != "skillspector.sock" or not stat.S_ISSOCK(item.st_mode):
            raise SystemExit("unexpected socket directory entry")
        os.unlink(path)
    info = os.lstat(directory)
    if info.st_uid == os.geteuid():
        os.chmod(directory, 0o750)
        if info.st_uid != uid or info.st_gid != gid:
            os.chown(directory, uid, gid)
        return
    if info.st_uid == uid and info.st_gid == gid:
        return
    raise SystemExit("socket directory has an unexpected owner")


def ensure_socket_mode(directory: str) -> None:
    """Fix the mode after the drop, when this process is the directory owner."""
    info = os.lstat(directory)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise SystemExit("socket directory is not a directory")
    if info.st_uid != os.geteuid():
        raise SystemExit("scanner does not own the socket directory")
    if (info.st_mode & 0o777) != 0o750:
        os.chmod(directory, 0o750)


def drop_to_scanner() -> None:
    """Drop every supplementary group, then the primary gid, then the uid."""
    os.setgroups([])
    os.setgid(RUNTIME_GID)
    os.setuid(RUNTIME_UID)


def main() -> None:
    if os.geteuid() == 0:
        claim_socket_volume(SOCKET_DIR, RUNTIME_UID, RUNTIME_GID)
        drop_to_scanner()
    if os.geteuid() != RUNTIME_UID:
        raise SystemExit("The scanner must run as uid 65532.")
    ensure_socket_mode(SOCKET_DIR)
    os.execv(sys.executable, [sys.executable, "-u", SIDECAR])


if __name__ == "__main__":
    main()
