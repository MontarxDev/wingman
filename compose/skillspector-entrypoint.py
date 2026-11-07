"""Claim the socket volume as root, then scan as uid 65532.

A Docker named volume is owned by root and hides the directory baked into the
image. This process chowns only /skillspector, then drops privileges. It does
not change the install tree, state, or secrets.
"""

from __future__ import annotations

import os
import sys

SOCKET_DIR = os.environ.get("WINGMAN_SKILLSPECTOR_SOCKET_DIR", "/skillspector")
RUNTIME_UID = 65532
RUNTIME_GID = 65532
SIDECAR = os.environ.get(
    "WINGMAN_SKILLSPECTOR_SIDECAR",
    "/opt/scanner/compose/skillspector_sidecar.py",
)


def unix_allows(mode: int, owner: int, group: int, client_uid: int, client_groups: set[int], bit: int) -> bool:
    """True when client_uid may use the owner, group, or other bit."""
    if client_uid == 0:
        return True
    perms = mode & 0o777
    if client_uid == owner:
        return bool(perms & (bit << 6))
    if group in client_groups:
        return bool(perms & (bit << 3))
    return bool(perms & bit)


def claim_socket_volume(directory: str, uid: int, gid: int) -> None:
    """Make one socket directory usable by the scanner user. Nothing else."""
    os.makedirs(directory, mode=0o750, exist_ok=True)
    os.chown(directory, uid, gid)
    os.chmod(directory, 0o750)
    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        try:
            os.lchown(path, uid, gid)
        except OSError:
            if not os.path.isdir(path):
                os.unlink(path)


def main() -> None:
    if os.geteuid() == 0:
        claim_socket_volume(SOCKET_DIR, RUNTIME_UID, RUNTIME_GID)
        os.setgid(RUNTIME_GID)
        os.setuid(RUNTIME_UID)
    if os.geteuid() != RUNTIME_UID:
        raise SystemExit("The scanner must run as uid 65532.")
    os.execv(sys.executable, [sys.executable, "-u", SIDECAR])


if __name__ == "__main__":
    main()
