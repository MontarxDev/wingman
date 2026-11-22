"""A non-root unit must be able to read every file it executes.

Modes come from packaging/build-deb.sh. The group owner comes from
packaging/postinst. Runtime files come from the install and egress scripts.
Nothing in that set may be world-writable.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNITS = ROOT / "supply" / "host"
PACKAGED_UNITS = ROOT / "packaging"
BUILD = ROOT / "packaging" / "build-deb.sh"
POSTINST = ROOT / "packaging" / "postinst"
HOST = ROOT / "scripts" / "host_setup.sh"
EGRESS = ROOT / "scripts" / "egress.sh"
COMPOSE = ROOT / "compose" / "docker-compose.yml"

PATH_KEYS = ("ExecStart", "WorkingDirectory", "ReadWritePaths", "EnvironmentFile", "ReadOnlyPaths")


def _mode(text: str) -> int:
    return int(text, 8)


def _tree_modes() -> tuple[str, str, int, int, int]:
    """owner, group, directory, file, shebang. dpkg-deb forces root:root unless postinst changes the group."""
    built = BUILD.read_text()
    posted = POSTINST.read_text()
    owner, group = "root", "root"
    if "--root-owner-group" in built:
        owner, group = "root", "root"
    if re.search(r"chgrp\s+-R\s+wingman\s+/opt/wingman", posted):
        group = "wingman"
    if re.search(r"chown\s+-R\s+root:wingman\s+/opt/wingman", posted):
        owner, group = "root", "wingman"
    return owner, group, 0o750, 0o640, 0o750


def _explicit_paths() -> dict[str, dict]:
    """Paths whose mode is named in the install scripts, not the package tree."""
    found: dict[str, dict] = {}

    def note(path: str, **fields) -> None:
        row = found.setdefault(path, {"owner": "root", "group": "root", "mode": None, "kind": "file"})
        for key, value in fields.items():
            if value is not None:
                row[key] = value

    for text in (HOST.read_text(), EGRESS.read_text(), POSTINST.read_text()):
        for line in text.splitlines():
            stripped = line.strip()
            install = re.match(
                r"install\s+-d\s+-m\s+([0-7]+)\s+-o\s+(\S+)\s+-g\s+(\S+)\s+(.*)$",
                stripped,
            )
            if install:
                mode, owner, group, rest = install.groups()
                for path in rest.split():
                    if path.startswith("/"):
                        note(path, mode=_mode(mode), owner=owner, group=group, kind="dir")
                continue
            placed = re.match(
                r"install\s+-m\s+([0-7]+)\s+-o\s+(\S+)\s+-g\s+(\S+)\s+\S+\s+(\S+)$",
                stripped,
            )
            if placed:
                mode, owner, group, path = placed.groups()
                if path.startswith("/"):
                    note(path, mode=_mode(mode), owner=owner, group=group, kind="file")
                continue
            changed = re.match(r"chmod\s+([0-7]+)\s+(\S+)$", stripped)
            if changed and changed.group(2).startswith("/"):
                note(changed.group(2), mode=_mode(changed.group(1)))
                continue
            grouped = re.match(r"chgrp\s+wingman\s+(\S+)$", stripped)
            if grouped and grouped.group(1).startswith("/"):
                note(grouped.group(1), group="wingman")
    # /etc/wingman is created root:wingman and then tightened to 0750.
    if re.search(r"chmod\s+750\s+/etc/wingman\b", HOST.read_text()):
        note("/etc/wingman", mode=0o750, owner="root", group="wingman", kind="dir")
    network = (ROOT / "lib" / "network.py").read_text()
    if 'mode=0o640, group="wingman"' in network:
        note("/etc/wingman/network-mode.json", mode=0o640, owner="root", group="wingman", kind="file")
    return found


def _meta(path: str, explicit: dict, tree: tuple) -> tuple[int, str, str, str]:
    owner, group, dir_mode, file_mode, script_mode = tree
    if path in explicit and explicit[path].get("mode") is not None:
        row = explicit[path]
        return row["mode"], row["owner"], row["group"], row["kind"]
    if path == "/opt/wingman" or path.startswith("/opt/wingman/"):
        rel = path[len("/opt/wingman") :].lstrip("/")
        repo = ROOT / rel if rel else ROOT
        if path == "/opt/wingman" or repo.is_dir():
            return dir_mode, owner, group, "dir"
        mode = file_mode
        if repo.is_file():
            try:
                if repo.read_bytes()[:2] == b"#!":
                    mode = script_mode
            except OSError:
                pass
        return mode, owner, group, "file"
    if path == "/etc/wingman" or (path.startswith("/etc/wingman/") and path.count("/") == 2):
        return 0o750, "root", "wingman", "dir"
    if path == "/var/lib/wingman":
        return 0o750, "wingman", "wingman", "dir"
    if path in {"/", "/opt", "/etc", "/usr", "/usr/bin", "/bin", "/var", "/var/lib", "/run"}:
        return 0o755, "root", "root", "dir"
    return 0o644, "root", "root", "file"


def _others_reach(path: str, explicit: dict, tree: tuple, mode: int) -> bool:
    """True when an account that is not root and not in the file's group can read it."""
    for directory in _parents(path):
        dmode, owner, group, _kind = _meta(directory, explicit, tree)
        if not _can(dmode, owner, group, "other", set(), "exec"):
            return False
    _dmode, owner, group, _kind = _meta(path, explicit, tree)
    return _can(mode, owner, group, "other", set(), "read")


def _can(mode: int, owner: str, group: str, user: str, groups: set[str], kind: str) -> bool:
    """kind is read, write, or exec."""
    shift = {"exec": 2, "write": 1, "read": 0}[kind]
    if user == "root" or owner == user:
        bit = 6 + (2 - shift)
    elif group in groups:
        bit = 3 + (2 - shift)
    else:
        bit = 2 - shift
    return bool(mode & (1 << bit))


def _parents(path: str) -> list[str]:
    parts = Path(path).parts
    out = []
    built = ""
    for part in parts[:-1]:
        built = part if not built else str(Path(built) / part)
        if built.startswith("/") and built != "/":
            out.append(built)
    return out


def _unit_texts() -> list[tuple[str, str]]:
    found = []
    for folder in (UNITS, PACKAGED_UNITS):
        if not folder.is_dir():
            continue
        for path in sorted(folder.glob("*.service")):
            found.append((path.name, path.read_text()))
    return found


def _paths_in(text: str) -> list[tuple[str, str]]:
    """(key, path). EnvironmentFile=- is still a path the user must read when the file exists."""
    rows = []
    for line in text.splitlines():
        if "=" not in line or line.startswith("#") or line.startswith("["):
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key not in PATH_KEYS:
            continue
        writable = key == "ReadWritePaths"
        for token in value.split():
            path = token[1:] if token.startswith("-") else token
            if path.startswith("/"):
                rows.append((key if not writable else "write", path))
    return rows


def _imported(script: Path) -> list[Path]:
    seen: set[Path] = set()
    pending = [script]
    while pending:
        path = pending.pop()
        if path in seen or not path.is_file() or path.suffix != ".py":
            continue
        seen.add(path)
        try:
            tree = ast.parse(path.read_text())
        except SyntaxError:
            continue
        modules: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.append(node.module)
        for name in modules:
            if not name.startswith("lib"):
                continue
            relative = Path(*name.split("."))
            candidate = ROOT / relative.with_suffix(".py")
            package = ROOT / relative / "__init__.py"
            if candidate.is_file():
                pending.append(candidate)
            if package.is_file():
                pending.append(package)
    return sorted(seen)


def _exec_scripts(text: str) -> list[str]:
    scripts = []
    for line in text.splitlines():
        if not line.startswith("ExecStart="):
            continue
        for token in line.split("=", 1)[1].split():
            if token.startswith("/") and token.endswith((".py", ".sh")):
                scripts.append(token)
    return scripts


def _compose_services() -> list[tuple[str, str]]:
    """(name, user). An omitted user is the image default and is not a host User=."""
    services = []
    name = ""
    user = ""
    for line in COMPOSE.read_text().splitlines():
        if line.startswith("  ") and not line.startswith("   ") and line.endswith(":"):
            if name:
                services.append((name, user))
            name = line.strip().rstrip(":")
            user = ""
            continue
        match = re.match(r"\s+user:\s+[\"']?([^\"']+)[\"']?\s*$", line)
        if match and name:
            user = match.group(1).strip()
    if name:
        services.append((name, user))
    return services


def _non_root(user: str) -> bool:
    token = user.strip()
    return bool(token) and token not in {"root", "0", "0:0"}


def access_problems() -> list[str]:
    tree = _tree_modes()
    explicit = _explicit_paths()
    problems = []
    checked = 0
    for unit, text in _unit_texts():
        user = ""
        groups: set[str] = set()
        for line in text.splitlines():
            if line.startswith("User="):
                user = line.split("=", 1)[1].strip()
            elif line.startswith("Group="):
                groups.add(line.split("=", 1)[1].strip())
            elif line.startswith("SupplementaryGroups="):
                groups.update(part for part in line.split("=", 1)[1].split() if part)
        if not _non_root(user):
            continue
        groups.add(user)
        checked += 1
        wanted = _paths_in(text)
        for script in _exec_scripts(text):
            relative = script[len("/opt/wingman/") :] if script.startswith("/opt/wingman/") else ""
            repo = ROOT / relative if relative else None
            if repo is not None and repo.is_file():
                for imported in _imported(repo):
                    wanted.append(("read", "/opt/wingman/" + imported.relative_to(ROOT).as_posix()))
                if script.endswith("egress_proxy.py"):
                    wanted.append(("read", "/etc/wingman/network-mode.json"))
        for key, path in wanted:
            for directory in _parents(path):
                mode, owner, group, _kind = _meta(directory, explicit, tree)
                if mode & 0o002:
                    problems.append(f"{unit} {directory} is world-writable")
                if not _can(mode, owner, group, user, groups, "exec"):
                    problems.append(f"{unit} user {user} cannot traverse {directory} ({oct(mode)} {owner}:{group})")
            mode, owner, group, kind = _meta(path, explicit, tree)
            if mode & 0o002:
                problems.append(f"{unit} {path} is world-writable")
            need = "write" if key == "write" else "exec" if kind == "dir" else "read"
            if not _can(mode, owner, group, user, groups, need):
                problems.append(f"{unit} user {user} cannot {need} {path} ({oct(mode)} {owner}:{group})")
            if need == "write" and not _can(mode, owner, group, user, groups, "read"):
                problems.append(f"{unit} user {user} cannot read {path} ({oct(mode)} {owner}:{group})")
    if checked == 0:
        problems.append("No non-root unit was checked.")
    setup = (ROOT / "lib" / "setup.py").read_text()
    for name, user in _compose_services():
        if not _non_root(user.split(":")[0]):
            continue
        # oauth2-proxy has no host account. The compose user is the image uid,
        # and the htpasswd file is chowned to that uid. The mount is the file,
        # so the container does not walk /etc/wingman.
        if name in {"oauth2-proxy", "oauth2-kuma"}:
            uid_text, _, gid_text = user.partition(":")
            try:
                uid = int(uid_text)
                gid = int(gid_text or uid_text)
            except ValueError:
                problems.append(f"compose service {name} user {user} is not a numeric id")
                continue
            if f"OAUTH2_PROXY_UID = {uid}" not in setup or f"OAUTH2_PROXY_GID = {gid}" not in setup:
                problems.append(f"compose service {name} runs as {user} but the password file is not owned by that id")
                continue
            if "os.chown(path, OAUTH2_PROXY_UID, OAUTH2_PROXY_GID)" not in setup or "path.chmod(0o640)" not in setup:
                problems.append(f"compose service {name} password file is not mode 0640 owned by {user}")
                continue
            from lib.setup import mounted_file_readable

            if not mounted_file_readable(0o640, uid, gid, uid, gid):
                problems.append(f"compose service {name} cannot read /etc/wingman/oauth2.htpasswd")
            continue
        problems.append(f"compose service {name} runs as {user} and has no host permission check yet")
    return problems


class ServicePermissionTests(unittest.TestCase):
    def test_non_root_units_can_read_what_they_run(self):
        problems = access_problems()
        self.assertEqual(problems, [])

    def test_the_package_tree_is_not_world_writable(self):
        _owner, _group, directory, regular, script = _tree_modes()
        for mode in (directory, regular, script):
            self.assertFalse(mode & 0o002)

    def test_the_mode_file_stays_group_readable(self):
        source = (ROOT / "lib" / "network.py").read_text()
        self.assertIn('mode=0o640, group="wingman"', source)

    def test_secrets_are_not_world_readable_or_reachable(self):
        """Secrets stay closed, and a 0644 file under /opt/wingman is still unreachable.

        The skillspector venv and its bytecode are created at install time and
        stay mode 0644. /opt/wingman is 0750, so other accounts cannot traverse
        to them. This does not chmod that tree.
        """
        setup = (ROOT / "lib" / "setup.py").read_text()
        cli = (ROOT / "lib" / "cli.py").read_text()
        host = HOST.read_text()
        for source, snippet in (
            (setup, '(STATE / "answers.json").chmod(0o600)'),
            (setup, "env_path.chmod(0o600)"),
            (setup, '(STATE / "admin-credentials").chmod(0o600)'),
            (setup, "os.chmod(key, 0o600)"),
            (setup, "os.chmod(secret_dir, 0o700)"),
            (setup, "totp_path.chmod(0o600)"),
            (setup, "path.chmod(0o600)"),
            (setup, "catalog.chmod(0o600)"),
            (setup, "membership.chmod(0o600)"),
            (setup, "cert.chmod(0o600)"),
            (cli, "password_path.chmod(0o600)"),
            (cli, "totp_path.chmod(0o600)"),
            (cli, "os.chmod(secret_dir, 0o700)"),
            (host, "umask 077"),
            (host, "install -d -m 0700"),
            (host, "/etc/wingman/secrets/admin-agent.token"),
            (host, "/etc/wingman/secrets/webui-gate"),
        ):
            self.assertIn(snippet, source)
        explicit = _explicit_paths()
        tree = _tree_modes()
        for directory in ("/opt/wingman", "/etc/wingman"):
            mode, owner, group, _kind = _meta(directory, explicit, tree)
            self.assertFalse(mode & 0o007, directory)
            self.assertFalse(_can(mode, owner, group, "other", set(), "exec"), directory)
        secrets = {
            "/etc/wingman/env": 0o600,
            "/etc/wingman/answers.json": 0o600,
            "/etc/wingman/admin-credentials": 0o600,
            "/etc/wingman/ldap-ca.crt": 0o600,
            "/etc/wingman/secrets": 0o700,
            "/etc/wingman/secrets/breakglass.totp": 0o600,
            "/etc/wingman/secrets/breakglass.password": 0o600,
            "/etc/wingman/secrets/admin-agent.token": 0o600,
            "/etc/wingman/secrets/webui-gate": 0o600,
            "/etc/wingman/runtime/retrieval-catalog.json": 0o600,
            "/etc/wingman/network-mode.json": 0o640,
        }
        for path, mode in secrets.items():
            self.assertFalse(mode & 0o004, path)
            self.assertFalse(_others_reach(path, explicit, tree, mode))
        venv_file = "/opt/wingman/skillspector-venv/lib/python3.12/site-packages/example.pyc"
        self.assertTrue(0o644 & 0o004)
        self.assertFalse(_others_reach(venv_file, explicit, tree, 0o644))
        supply = ROOT / "supply"
        for path in supply.rglob("*"):
            name = path.name.lower()
            self.assertNotIn("seckey", name)
            self.assertNotIn("private", name)
        self.assertTrue((supply / "catalog-pubkey.asc").is_file())
        self.assertTrue((supply / "catalog-fingerprint.txt").is_file())


if __name__ == "__main__":
    unittest.main()
