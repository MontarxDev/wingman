"""Static check for file bind mounts on a read-only container root.

runc creates a missing file mountpoint with openat. Directory binds are
created with mkdir while the container root is still writable, and the root
is remounted read-only only after those mounts exist. A file whose parent is
already a read-only bind is the failure mode: openat returns EROFS. The file
must already be in that parent, or the parent must be a tmpfs, a named
volume, or a read-write bind.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose" / "docker-compose.yml"

_FILE_SOURCES = {"chat-gate", "ollama-proxy", "webui-gate", "htpasswd", "Caddyfile"}


def _flush_long(current: dict, pending: dict | None) -> None:
    if not pending:
        return
    source = str(pending.get("source") or "")
    target = str(pending.get("target") or "")
    if not source or not target:
        return
    read_only = str(pending.get("read_only") or "").lower() == "true"
    item = f"{source}:{target}"
    if read_only:
        item += ":ro"
    current["volumes"].append(item)


def _services(text: str) -> list[dict]:
    lines = text.splitlines()
    start = 0
    for index, line in enumerate(lines):
        if line == "services:":
            start = index + 1
            break
    services: list[dict] = []
    current: dict | None = None
    section = ""
    pending: dict | None = None
    for line in lines[start:]:
        if line.startswith("  ") and not line.startswith("   ") and line.rstrip().endswith(":"):
            if current is not None:
                _flush_long(current, pending)
            pending = None
            name = line.strip()[:-1]
            current = {"name": name, "read_only": False, "volumes": [], "tmpfs": []}
            services.append(current)
            section = ""
            continue
        if current is None:
            continue
        stripped = line.strip()
        if pending is not None and line.startswith("      ") and ":" in stripped and not stripped.startswith("-"):
            key, value = stripped.split(":", 1)
            pending[key.strip()] = value.strip().strip("'\"")
            continue
        if pending is not None:
            _flush_long(current, pending)
            pending = None
        if stripped == "<<: *lockdown" or stripped == "read_only: true":
            current["read_only"] = True
        elif stripped == "read_only: false":
            current["read_only"] = False
        if (
            line.startswith("    ")
            and not line.startswith("      ")
            and stripped.endswith(":")
            and not stripped.startswith("-")
        ):
            section = stripped[:-1]
            continue
        if not stripped.startswith("- "):
            continue
        item = stripped[2:].strip().strip("'\"")
        if section == "volumes" and item.startswith("type:"):
            pending = {"type": item.split(":", 1)[1].strip()}
            continue
        if section == "volumes":
            current["volumes"].append(item)
        elif section == "tmpfs":
            current["tmpfs"].append(item.split(":", 1)[0].strip())
    if current is not None:
        _flush_long(current, pending)
    return services


def _volume(item: str) -> dict | None:
    parts = item.split(":")
    if len(parts) < 2:
        return None
    option = ""
    if parts[-1] in {"ro", "rw", "z", "Z"}:
        option = parts[-1]
        parts = parts[:-1]
    if len(parts) < 2:
        return None
    target = parts[-1]
    source = ":".join(parts[:-1])
    named = "/" not in source and not source.startswith(("$", "."))
    return {"source": source, "target": target, "ro": option == "ro", "named": named}


def _install_suffix(source: str) -> str | None:
    """Path under the install tree, or None when this source is not that tree."""
    marker = "WINGMAN_INSTALL_DIR"
    if marker not in source:
        return None
    rest = source.split(marker, 1)[1]
    return rest.lstrip("}").lstrip("/")


def _file_bind(source: str, target: str, root: Path) -> bool:
    if source.endswith("/") or target.endswith("/"):
        return False
    base = target.rstrip("/").rsplit("/", 1)[-1]
    if "." in base:
        return True
    src = source.rstrip("/").rsplit("/", 1)[-1]
    if src in _FILE_SOURCES or src in {"README", "LICENSE", "Makefile", "Dockerfile", "VERSION", "TOKEN"}:
        return True
    rel = _install_suffix(source)
    if rel and (root / rel).is_file():
        return True
    if rel and (root / rel).is_dir():
        return False
    # A host path with no trailing slash and no dot in the name is still a
    # file when it is not the install tree. Directory mounts of that tree
    # are recognized above.
    if rel is None and "/" in source and not source.endswith("/"):
        return True
    return False


def _covers(mount: str, parent: str) -> bool:
    mount = mount.rstrip("/") or "/"
    parent = parent.rstrip("/") or "/"
    if mount == "/":
        return False
    return parent == mount or parent.startswith(mount + "/")


def _baked(covering: dict, target: str, root: Path) -> bool:
    """True when the file is already in the read-only tree being mounted."""
    prefix = _install_suffix(covering["source"])
    if prefix is None:
        return False
    rel = target[len(covering["target"].rstrip("/")) :].lstrip("/")
    path = root.joinpath(prefix, rel) if prefix else root / rel
    return path.is_file()


def readonly_file_mount_problems(text: str, root: Path | None = None) -> list[str]:
    """File binds on read_only services whose parent cannot accept openat."""
    tree = root or ROOT
    problems = []
    for service in _services(text):
        if not service["read_only"]:
            continue
        directories = []
        files = []
        for item in service["volumes"]:
            parsed = _volume(item)
            if parsed is None:
                continue
            if _file_bind(parsed["source"], parsed["target"], tree):
                files.append(parsed)
            else:
                directories.append({**parsed, "writable": not parsed["ro"]})
        for path in service["tmpfs"]:
            directories.append(
                {"source": "tmpfs", "target": path, "ro": False, "named": False, "writable": True}
            )
        def _nested(parsed: dict, kind: str) -> None:
            parent = parsed["target"].rsplit("/", 1)[0] or "/"
            covering = [row for row in directories if row is not parsed and _covers(row["target"], parent)]
            if not covering:
                return
            chosen = max(covering, key=lambda row: len(row["target"].rstrip("/")))
            if chosen["writable"]:
                return
            if kind == "file" and _baked(chosen, parsed["target"], tree):
                return
            if kind == "directory":
                prefix = _install_suffix(chosen["source"])
                if prefix is not None:
                    rel = parsed["target"][len(chosen["target"].rstrip("/")) :].lstrip("/")
                    path = tree.joinpath(prefix, rel) if prefix else tree / rel
                    if path.is_dir():
                        return
            problems.append(
                f"{service['name']} bind-mounts a {kind} at {parsed['target']} inside "
                f"read-only {chosen['target']}. The path is not in that tree, so runc "
                "has to create it and the write fails with a read-only filesystem."
            )

        for parsed in files:
            _nested(parsed, "file")
        for parsed in directories:
            if parsed.get("named") or parsed.get("source") == "tmpfs":
                continue
            _nested(parsed, "directory")
    return problems


def assert_readonly_binds(text: str | None = None, root: Path | None = None) -> None:
    """Raise before compose up when a file bind would fail inside a read-only parent."""
    if text is None:
        text = COMPOSE.read_text()
    problems = readonly_file_mount_problems(text, root)
    if problems:
        raise RuntimeError("Compose read-only file bind: " + " ".join(problems))
