"""Wingman names, with a lossless read of an existing LocalDesk install.

Environment reads prefer WINGMAN_*. LOCALDESK_* still works and warns once.
migrate() moves the on-disk trees, keeps every byte, and rewrites path strings
and environment keys in configuration and env files. It does not rewrite
program files, and it does not rename the Postgres role, the Docker Compose
project, or stored organization names.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
from pathlib import Path

# Longer paths first so /var/lib is not partially rewritten as /var.
PATH_PAIRS = (
    ("/var/lib/localdesk", "/var/lib/wingman"),
    ("/var/log/localdesk", "/var/log/wingman"),
    ("/etc/localdesk", "/etc/wingman"),
    ("/opt/localdesk", "/opt/wingman"),
    ("/srv/localdesk", "/srv/wingman"),
    ("/run/localdesk", "/run/wingman"),
    ("/usr/local/bin/localdesk", "/usr/local/bin/wingman"),
    ("/usr/bin/localdesk", "/usr/bin/wingman"),
)

DIR_PAIRS = (
    ("etc/localdesk", "etc/wingman"),
    ("opt/localdesk", "opt/wingman"),
    ("srv/localdesk", "srv/wingman"),
    ("var/lib/localdesk", "var/lib/wingman"),
    ("run/localdesk", "run/wingman"),
)

FILE_PAIRS = (
    ("var/log/localdesk-setup.log", "var/log/wingman-setup.log"),
    ("run/localdesk-setup.pid", "run/wingman-setup.pid"),
)

UNIT_DIRS = (
    "etc/systemd/system",
    "lib/systemd/system",
    "usr/lib/systemd/system",
)

ROLE_ALIASES = {
    "LocalDesk-Admins": "Wingman-Admins",
    "LocalDesk-Auditors": "Wingman-Auditors",
    "LocalDesk-Helpdesk": "Wingman-Helpdesk",
    "LocalDesk-SkillApprovers": "Wingman-SkillApprovers",
    "LocalDesk-Users": "Wingman-Users",
}

_SKIP_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".pdf",
    ".zip",
    ".gz",
    ".bz2",
    ".xz",
    ".woff",
    ".ttf",
    ".ico",
    ".deb",
    ".jsonl",
    ".sqlite",
    ".db",
    ".so",
    ".pyc",
}

# migrate() used to rewrite every text file under the destination, including
# Wingman's own Python. That rewrote the legacy-key detectors, and the alias
# reader then skipped the real WINGMAN_* keys. Only these files are configuration.
_CONFIG_NAMES = {"env", ".env", "caddyfile", "environment"}
_CONFIG_SUFFIXES = {".service", ".timer", ".socket", ".mount", ".conf", ".env"}

_warned: set[str] = set()


def _suffix(name: str) -> str:
    if name.startswith("WINGMAN_"):
        return name[len("WINGMAN_") :]
    if name.startswith("LOCALDESK_"):
        return name[len("LOCALDESK_") :]
    return name


def env_get(name: str, default=None):
    """Return WINGMAN_<suffix>, else LOCALDESK_<suffix> with one warning."""
    suffix = _suffix(name)
    current = "WINGMAN_" + suffix
    previous = "LOCALDESK_" + suffix
    if current in os.environ:
        return os.environ[current]
    if previous in os.environ:
        if previous not in _warned:
            _warned.add(previous)
            print(
                f"warning: {previous} is deprecated; set {current} instead",
                file=sys.stderr,
            )
        return os.environ[previous]
    return default


def env_require(name: str) -> str:
    value = env_get(name, None)
    if value is None:
        raise KeyError("WINGMAN_" + _suffix(name))
    return value


def alias_env(values: dict) -> dict:
    """Expose LOCALDESK_* values under WINGMAN_* when the new key is absent."""
    if not any(str(key).startswith("LOCALDESK_") for key in values):
        return values
    found: dict = {}
    for key, value in values.items():
        name = str(key)
        if not name.startswith("LOCALDESK_"):
            found[name] = value
            continue
        current = "WINGMAN_" + name[len("LOCALDESK_") :]
        if current in values:
            continue
        if name not in _warned:
            _warned.add(name)
            print(f"warning: {name} is deprecated; set {current} instead", file=sys.stderr)
        found[current] = value
    return found


def prefixed_value(line: str, suffix: str):
    """Read WINGMAN_<suffix> or LOCALDESK_<suffix> from one env line."""
    text = line.strip()
    current = f"WINGMAN_{suffix}="
    previous = f"LOCALDESK_{suffix}="
    if text.startswith(current):
        return text.split("=", 1)[1].strip().strip('"')
    if text.startswith(previous):
        if previous[:-1] not in _warned:
            _warned.add(previous[:-1])
            print(
                f"warning: {previous[:-1]} is deprecated; set {current[:-1]} instead",
                file=sys.stderr,
            )
        return text.split("=", 1)[1].strip().strip('"')
    return None


def canonical_group(name: str) -> str:
    return ROLE_ALIASES.get(str(name), str(name))


def expand_groups(groups) -> set[str]:
    """Keep every directory group, and add the current role name for a legacy one."""
    found = {str(item) for item in groups or [] if str(item)}
    return found | {ROLE_ALIASES[name] for name in found if name in ROLE_ALIASES}


def group_set(groups) -> set[str]:
    return {canonical_group(item) for item in groups or []}


def in_group(groups, name: str) -> bool:
    return canonical_group(str(name)) in group_set(groups)


def rewrite_config(text: str) -> str:
    """Rewrite path strings and LOCALDESK_ keys. Values such as the Postgres role stay.

    A WINGMAN_* value that is already set is kept. An empty later LOCALDESK_*
    line is dropped so it cannot clear that value on the next read.
    """
    for old, new in PATH_PAIRS:
        text = text.replace(old, new)
    lines = text.splitlines(keepends=True)
    occupied: set[str] = set()
    for line in lines:
        key, value = _env_assignment(line)
        if key.startswith("WINGMAN_") and value.strip().strip('"'):
            occupied.add(key)
    rewritten: list[str] = []
    renamed: set[str] = set()
    for line in lines:
        key, value = _env_assignment(line)
        if key.startswith("LOCALDESK_"):
            current = "WINGMAN_" + key[len("LOCALDESK_") :]
            if current in occupied or current in renamed:
                continue
            ending = "\n" if line.endswith("\n") else ""
            indent = line[: len(line) - len(line.lstrip(" \t"))]
            rewritten.append(f"{indent}{current}={value}{ending}")
            if value.strip().strip('"'):
                renamed.add(current)
                occupied.add(current)
            continue
        if key.startswith("WINGMAN_") and key in renamed and not value.strip().strip('"'):
            continue
        rewritten.append(re.sub(r"(^|[^A-Za-z0-9_])LOCALDESK_", r"\1WINGMAN_", line))
    return "".join(rewritten)


def _env_assignment(line: str) -> tuple[str, str]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or "=" not in stripped:
        return "", ""
    key, value = stripped.split("=", 1)
    return key.strip(), value


def migrate(root: str | Path = "/") -> list[str]:
    """Move a LocalDesk install onto the Wingman paths without dropping a file."""
    base = Path(root)
    notes: list[str] = []
    for old_rel, new_rel in DIR_PAIRS:
        note = _migrate_dir(base / old_rel, base / new_rel)
        if note:
            notes.append(note)
    for old_rel, new_rel in FILE_PAIRS:
        note = _migrate_file(base / old_rel, base / new_rel)
        if note:
            notes.append(note)
    for rel in UNIT_DIRS:
        directory = base / rel
        if directory.is_dir():
            notes.extend(_migrate_units(directory))
    from lib.units import cleanup_legacy_install

    notes.extend(cleanup_legacy_install(base))
    notes.extend(_write_service_envs(base))
    return notes


def _write_service_envs(base: Path) -> list[str]:
    """An upgraded install needs env.d/ollama-proxy before compose starts."""
    from lib.env_scope import ensure_service_env_dir

    for relative in ("etc/wingman/env", "etc/localdesk/env"):
        written = ensure_service_env_dir(base / relative)
        if written is not None:
            return [f"wrote {written}"]
    return []


def _migrate_dir(old: Path, new: Path) -> str | None:
    if old.is_symlink() or not old.exists():
        return None
    if not new.exists():
        new.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(old), str(new))
        _rewrite_tree(new)
        old.symlink_to(new, target_is_directory=True)
        return f"moved {old} to {new}"
    _merge_tree(old, new)
    shutil.rmtree(old)
    old.symlink_to(new, target_is_directory=True)
    _rewrite_tree(new)
    return f"merged {old} into {new}"


def _migrate_file(old: Path, new: Path) -> str | None:
    if old.is_symlink() or not old.exists() or not old.is_file():
        return None
    new.parent.mkdir(parents=True, exist_ok=True)
    if not new.exists():
        shutil.move(str(old), str(new))
        _rewrite_file(new)
        old.symlink_to(new)
        return f"moved {old} to {new}"
    old_bytes = old.read_bytes()
    if new.read_bytes() != old_bytes:
        _keep_aside(new, old_bytes, old.stat().st_mode)
    old.unlink()
    old.symlink_to(new)
    return f"merged {old} into {new}"


def _merge_tree(old: Path, new: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(old):
        current = Path(dirpath)
        dirnames[:] = [name for name in dirnames if not (current / name).is_symlink()]
        relative = current.relative_to(old)
        target_dir = new / relative
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in filenames:
            src = current / name
            if src.is_symlink():
                dest = target_dir / name
                if not dest.exists() and not dest.is_symlink():
                    os.symlink(os.readlink(src), dest)
                continue
            dest = target_dir / name
            data = src.read_bytes()
            if not dest.exists():
                dest.write_bytes(data)
                os.chmod(dest, stat.S_IMODE(src.stat().st_mode))
            elif dest.is_file() and dest.read_bytes() != data:
                _keep_aside(dest, data, src.stat().st_mode)


def _keep_aside(dest: Path, data: bytes, mode: int) -> None:
    candidate = dest.with_name(dest.name + ".localdesk-migrated")
    counter = 1
    while candidate.exists():
        candidate = dest.with_name(f"{dest.name}.localdesk-migrated.{counter}")
        counter += 1
    candidate.write_bytes(data)
    os.chmod(candidate, stat.S_IMODE(mode))


def _migrate_units(directory: Path) -> list[str]:
    notes: list[str] = []
    for path in list(directory.iterdir()):
        if "localdesk" not in path.name:
            continue
        renamed = path.name.replace("localdesk", "wingman")
        dest = directory / renamed
        if path.is_symlink():
            if (dest.exists() or dest.is_symlink()) and path.resolve() == dest.resolve():
                continue
            target = os.readlink(path)
            updated = target.replace("localdesk", "wingman")
            if not dest.exists() and not dest.is_symlink():
                dest.symlink_to(updated)
            elif path.resolve() != dest.resolve():
                path.unlink()
                path.symlink_to(dest.name)
            notes.append(f"aliased unit {path.name}")
            continue
        if not dest.exists():
            shutil.move(str(path), str(dest))
            _rewrite_file(dest)
            path.symlink_to(dest.name)
            notes.append(f"moved unit {path.name}")
            continue
        data = path.read_bytes()
        if dest.read_bytes() != data:
            _keep_aside(dest, data, path.stat().st_mode)
        path.unlink()
        path.symlink_to(dest.name)
        notes.append(f"aliased unit {path.name}")
    return notes


def _rewrite_tree(root: Path) -> None:
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        dirnames[:] = [name for name in dirnames if not (current / name).is_symlink()]
        for name in filenames:
            _rewrite_file(current / name)


def _is_config_file(path: Path) -> bool:
    """Env files and systemd units. Program files (.py, .sh, .js, .html) are not."""
    name = path.name.lower()
    if name in _CONFIG_NAMES or name.startswith(".env"):
        return True
    return path.suffix.lower() in _CONFIG_SUFFIXES


def _rewritable(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    if ".localdesk-migrated" in path.name:
        return False
    if path.suffix.lower() in _SKIP_SUFFIXES:
        return False
    return _is_config_file(path)


def _rewrite_file(path: Path) -> None:
    if not _rewritable(path):
        return
    original = path.read_bytes()
    if b"\0" in original[:8192]:
        return
    try:
        text = original.decode("utf-8")
    except UnicodeDecodeError:
        return
    updated = rewrite_config(text)
    if updated == text:
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    path.write_text(updated)
    os.chmod(path, mode)
