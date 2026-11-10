"""Walk a folder without following links out of that folder."""

from __future__ import annotations

from pathlib import Path


def iter_regular_files(root: Path):
    """Real files whose resolved path stays inside `root`.

    A symlink to /etc/passwd, or a symlink to another directory, is skipped.
    """
    base = Path(root)
    try:
        root_resolved = base.resolve()
    except OSError:
        return
    if not root_resolved.is_dir():
        return
    for path in sorted(base.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.name.startswith("."):
            continue
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if not _inside(resolved, root_resolved):
            continue
        yield path


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True
