"""The commit a package or image was built from.

A git checkout uses ``git rev-parse HEAD``. A GitHub or ``git archive``
tarball has no ``.git``; ``export-subst`` fills ``COMMIT`` with the full
hash. ``WINGMAN_BUILD_COMMIT`` overrides both. Anything else is ``unknown``.
"""

from __future__ import annotations

import argparse
import os
import subprocess
from collections.abc import Mapping
from pathlib import Path

UNKNOWN = "unknown"


def normalize_commit(value: str) -> str | None:
    text = value.strip().lower()
    if text == UNKNOWN:
        return UNKNOWN
    if len(text) == 40 and all(character in "0123456789abcdef" for character in text):
        return text
    return None


def _file_commit(path: Path) -> str | None:
    try:
        return normalize_commit(path.read_text())
    except OSError:
        return None


def _git_head(root: Path) -> str | None:
    if not (root / ".git").exists():
        return None
    try:
        output = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
            timeout=5,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return normalize_commit(output)


def resolve_commit(root: Path, environ: Mapping[str, str] | None = None) -> str:
    """Commit for a new build. Does not read a previously written stamp."""
    env = os.environ if environ is None else environ
    forced = normalize_commit(env.get("WINGMAN_BUILD_COMMIT", ""))
    if forced:
        return forced
    recorded = _file_commit(Path(root) / "COMMIT")
    if recorded:
        return recorded
    found = _git_head(Path(root))
    if found:
        return found
    return UNKNOWN


def read_stamp(root: Path, environ: Mapping[str, str] | None = None) -> str:
    """Commit recorded in an installed tree, otherwise the build-time source."""
    recorded = _file_commit(Path(root) / "BUILD_COMMIT")
    if recorded:
        return recorded
    return resolve_commit(root, environ)


def write_stamp(path: Path, commit: str) -> str:
    value = normalize_commit(commit) or UNKNOWN
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value + "\n")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve and record the build commit")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--write", type=Path)
    args = parser.parse_args(argv)
    commit = resolve_commit(args.root)
    if args.write is not None:
        commit = write_stamp(args.write, commit)
    print(commit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
