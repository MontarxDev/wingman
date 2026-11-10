"""Narrowed services must mount every secret their code opens, and no other."""

from __future__ import annotations

import ast
import json
import re
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from lib.chatgate import Gate
from lib.env_scope import scoped_env
from lib.security.lockout import internal_client, note_failure


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = (ROOT / "compose" / "docker-compose.yml").read_text()
LOCAL = ("lib", "compose", "ingest", "share")
SECRET_PART = re.compile(r"(secret|totp|breakglass|password|credential)", re.I)
SECRET_ENV = re.compile(r"(SECRET|PASSWORD|TOKEN|TOTP|CREDENTIAL)")
SERVICES = {
    "chat-gate": ROOT / "compose" / "chat_gate.py",
    "ingest": ROOT / "ingest" / "ingest.py",
    "open-webui": ROOT / "share" / "filters" / "retrieval_acl.py",
    "webui-guard": ROOT / "compose" / "webui_guard.py",
}


def _module_path(name: str) -> Path | None:
    parts = name.split(".")
    if not parts or parts[0] not in LOCAL:
        return None
    direct = ROOT.joinpath(*parts).with_suffix(".py")
    if direct.is_file():
        return direct
    packaged = ROOT.joinpath(*parts) / "__init__.py"
    if packaged.is_file():
        return packaged
    return None


def _imports(tree: ast.AST) -> set[str]:
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
        elif isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
    return found


def _closure(entry: Path) -> dict[Path, ast.AST]:
    pending = [entry]
    trees = {}
    while pending:
        path = pending.pop()
        if path in trees or not path.is_file():
            continue
        tree = ast.parse(path.read_text())
        trees[path] = tree
        for name in _imports(tree):
            target = _module_path(name)
            if target is not None and target not in trees:
                pending.append(target)
    return trees


def _calls(node: ast.AST) -> set[str]:
    names = set()
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        func = child.func
        if isinstance(func, ast.Name):
            names.add(func.id)
        elif isinstance(func, ast.Attribute):
            names.add(func.attr)
    return names


def _functions(tree: ast.AST) -> list[ast.AST]:
    return [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _classes(tree: ast.AST) -> dict[str, ast.ClassDef]:
    return {node.name: node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}


def _chain(node: ast.AST) -> list[tuple[str, str | None]]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _chain(node.left) + _chain(node.right)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [("str", node.value)]
    return [("var", None)]


def _secret_paths(node: ast.AST, root: str) -> set[str]:
    paths = set()
    parents = {}
    for parent in ast.walk(node):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    for child in ast.walk(node):
        if isinstance(child, ast.BinOp) and isinstance(child.op, ast.Div):
            parent = parents.get(child)
            if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div):
                continue
            items = _chain(child)
            while items and items[0][0] == "var":
                items.pop(0)
            parts = []
            for kind, value in items:
                if kind == "var":
                    break
                parts.append((value or "").strip("/"))
            if not parts or not any(SECRET_PART.search(part) for part in parts):
                continue
            if parts[0] == "secrets":
                path = "/etc/wingman/" + "/".join(parts)
            elif parts[0].startswith("/"):
                path = parts[0] if len(parts) == 1 else "/".join([parts[0].rstrip("/"), *parts[1:]])
            else:
                path = root.rstrip("/") + "/" + "/".join(parts)
            paths.add(path)
        elif isinstance(child, ast.Constant) and isinstance(child.value, str) and child.value.startswith("/") and SECRET_PART.search(child.value):
            paths.add(child.value)
    return paths


def _env_names(node: ast.AST) -> set[str]:
    required = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Subscript) and isinstance(child.slice, ast.Constant) and isinstance(child.slice.value, str):
            value = child.value
            if isinstance(value, ast.Attribute) and value.attr == "environ":
                required.add(child.slice.value)
        if not isinstance(child, ast.Call) or not child.args or not isinstance(child.args[0], ast.Constant):
            continue
        if not isinstance(child.args[0].value, str):
            continue
        name = child.args[0].value
        func = child.func
        matched = False
        if isinstance(func, ast.Name) and func.id == "env_get":
            matched = True
        elif isinstance(func, ast.Attribute) and func.attr == "get":
            base = func.value
            if isinstance(base, ast.Name) and base.id == "env":
                matched = True
            elif isinstance(base, ast.Attribute) and base.attr == "environ":
                matched = True
        if not matched or not SECRET_ENV.search(name):
            continue
        if len(child.args) > 1 and isinstance(child.args[1], ast.Constant) and child.args[1].value not in ("", None):
            continue
        required.add(name)
    return required


def _reachable(entry: Path) -> tuple[set[str], set[str]]:
    trees = _closure(entry)
    functions: dict[str, list[ast.AST]] = {}
    classes: dict[str, ast.ClassDef] = {}
    for tree in trees.values():
        for fn in _functions(tree):
            functions.setdefault(fn.name, []).append(fn)
        classes.update(_classes(tree))
    entry_tree = trees[entry]
    queue = list(_calls(entry_tree) | {fn.name for fn in _functions(entry_tree)})
    seen = set()
    nodes: list[ast.AST] = [entry_tree]
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        for fn in functions.get(name, []):
            nodes.append(fn)
            queue.extend(_calls(fn) - seen)
        if name in classes:
            for item in classes[name].body:
                if isinstance(item, ast.FunctionDef) and item.name == "__init__":
                    nodes.append(item)
                    queue.extend(_calls(item) - seen)
    root = "/etc/wingman/secrets"
    paths: set[str] = set()
    env_names: set[str] = set()
    for node in nodes:
        paths |= _secret_paths(node, root)
        env_names |= _env_names(node)
    return paths, env_names


def _service_block(name: str) -> str:
    services = "\n" + COMPOSE.split("\nservices:\n", 1)[1]
    marker = f"\n  {name}:\n"
    start = services.find(marker)
    if start < 0:
        raise AssertionError(f"{name} is not in the compose file")
    rest = services[start + len(marker):]
    end = len(rest)
    for match in re.finditer(r"\n  [a-z0-9-]+:\n", rest):
        end = match.start()
        break
    return marker[1:] + rest[:end]


def _mount_targets(block: str) -> set[str]:
    targets = set()
    for line in block.splitlines():
        stripped = line.strip()
        if not stripped.startswith("- "):
            continue
        item = stripped[2:].split("#", 1)[0].strip().strip("'\"")
        pieces = item.split(":")
        if len(pieces) < 2:
            continue
        target = pieces[-2] if pieces[-1] in {"ro", "rw"} else pieces[-1]
        if target.startswith("/"):
            targets.add(target)
    return targets


def _environment(block: str) -> dict[str, str]:
    found = {}
    indent = None
    for line in block.splitlines():
        if re.match(r"^    environment:\s*$", line):
            indent = 4
            continue
        if indent is None:
            continue
        if not line.strip():
            continue
        width = len(line) - len(line.lstrip(" "))
        if width <= indent:
            indent = None
            continue
        name, _, value = line.strip().partition(":")
        if name.replace("_", "").isalnum():
            found[name] = value.strip().strip("'\"")
    return found


def _covered(path: str, mounts: set[str]) -> bool:
    normalized = path.rstrip("/")
    for target in mounts:
        base = target.rstrip("/")
        if normalized == base or normalized.startswith(base + "/"):
            return True
    # The secrets directory is not mounted whole. Files inside it are.
    if normalized == "/etc/wingman/secrets":
        return any(target.startswith("/etc/wingman/secrets/") for target in mounts)
    return False


class ServiceSecretTests(unittest.TestCase):
    def test_every_secret_the_code_reads_is_mounted_and_allowed(self) -> None:
        for service, entry in SERVICES.items():
            paths, env_names = _reachable(entry)
            block = _service_block(service)
            mounts = _mount_targets(block)
            environment = _environment(block)
            for value in environment.values():
                bare = value.split()[0]
                if bare.rstrip("/") == "/etc/wingman/secrets":
                    continue
                if bare.startswith("/run/secrets") or bare.startswith("/etc/wingman/secrets/") or (bare.startswith("/") and SECRET_PART.search(bare)):
                    paths.add(bare)
            missing = sorted(path for path in paths if not _covered(path, mounts))
            self.assertEqual(missing, [], f"{service} reads {missing} but does not mount them")
            sample = {name: "present" for name in env_names}
            provided = set(environment) | set(scoped_env(sample, service))
            denied = sorted(name for name in env_names if name not in provided)
            self.assertEqual(denied, [], f"{service} reads {denied} but the env allowlist omits them")

    def test_the_gate_can_read_the_break_glass_authenticator(self) -> None:
        paths, _env = _reachable(SERVICES["chat-gate"])
        self.assertIn("/etc/wingman/secrets/breakglass.totp", paths)
        self.assertIn("/etc/wingman/secrets/totp", paths)
        block = _service_block("chat-gate")
        mounts = _mount_targets(block)
        self.assertIn("/etc/wingman/secrets/breakglass.totp", mounts)
        self.assertNotIn("/etc/wingman/secrets", mounts)


class InstallerLockoutTests(unittest.TestCase):
    def test_a_loopback_sign_in_does_not_extend_the_lock(self) -> None:
        self.assertTrue(internal_client("127.0.0.1"))
        self.assertFalse(internal_client("203.0.113.8"))
        root = Path(tempfile.mkdtemp())
        when = datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)
        sessions = root / "runtime" / "chat-sessions.json"
        gate = Gate(
            upstream="http://127.0.0.1:1",
            policy_path=root / "access.yaml",
            catalog_path=root / "catalog.json",
            membership_path=root / "membership.json",
            secrets_dir=root / "secrets",
            admin_email="admin@example.edu",
            sessions_path=sessions,
            clock=lambda: when,
        )
        from lib.chatgate import _lock_key

        email = "admin@example.edu"
        remote = _lock_key(email, "203.0.113.8")
        for _ in range(6):
            note_failure(gate.lockouts, remote, when)
        body = json.dumps({"email": email, "password": "secret", "totp": "000000"}).encode()
        status, _headers, _raw = gate.serve("POST", "/api/v1/auths/signin", {}, body, "203.0.113.8")
        self.assertEqual(status, 429)
        status, _headers, raw = gate.serve(
            "POST",
            "/api/v1/auths/signin",
            {"X-Wingman-Setup": "1"},
            body,
            "127.0.0.1",
        )
        self.assertEqual(status, 401)
        self.assertNotIn(b"locked", raw.lower())
        saved = json.loads(gate.lockouts.read_text())
        self.assertEqual(len(saved[remote]), 6)
        self.assertNotIn(_lock_key(email, "127.0.0.1"), saved)
        text = (ROOT / "scripts" / "apply_access.py").read_text()
        self.assertLess(text.find("note_success"), text.find("client.signin"))
