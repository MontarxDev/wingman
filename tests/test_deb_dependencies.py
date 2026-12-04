"""Static check that every external binary the package runs is a deb dependency.

No network and no Docker. The scanner reads lib/, compose/, and scripts/.
A binary is covered when debian/control Depends or Recommends names its package,
or when it is listed below with a reason. ipset has to be covered: the boot
path runs it before the stack starts.
"""

from __future__ import annotations

import ast
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN_ROOTS = (ROOT / "lib", ROOT / "compose", ROOT / "scripts")
CONTROL = ROOT / "debian" / "control"
BUILD_DEB = ROOT / "packaging" / "build-deb.sh"

# argv[0] or shutil.which() name -> Debian binary package.
BINARY_PACKAGES = {
    "ipset": "ipset",
    "iptables": "iptables",
    "iptables-restore": "iptables",
    "ip6tables": "iptables",
    "ip6tables-restore": "iptables",
    "python3": "python3",
    "pip": "python3-pip",
    "pip3": "python3-pip",
    "curl": "curl",
    "gpg": "gnupg",
    "gpgv": "gnupg",
}

# Tools the package runs that are not installed by this deb, and why.
ALLOWLIST = {
    "bash": "Essential on Debian. The package does not depend on it by name.",
    "apt-get": "apt is Essential. Setup uses it to install missing packages before it writes network state.",
    "git": "Used only while reading a checkout's commit. An installed server reads the packaged stamp.",
    "sudo": "Optional desktop helper so the wizard can open a browser as the signed-in user.",
    "umount": "util-linux is Essential. Share mounts are detached with it when a source is removed.",
    "wingman": "This package installs /usr/bin/wingman. It is not an external dependency.",
    "docker": "Host setup installs Docker from Docker's own repository, not docker.io.",
    "systemctl": "The host init is systemd. A container smoke test does not boot it.",
    "systemd-run": "Ships with systemd on the host. Used only to arm an online window.",
    "service": "SysV compatibility shim on hosts that do not use systemctl.",
    "openssl": "Certificate helper used during setup. The base image may already provide it.",
    "ldapsearch": "Optional directory test. Host setup installs ldap-utils when it configures LDAP.",
    "nvidia-smi": "Present only when an NVIDIA driver is installed on the host.",
    "ufw": "Host setup installs the firewall package when the firewall is not skipped.",
    "ollama": "Runs inside the Ollama container, not on the host package.",
    "wall": "Optional broadcast from bsdutils. Setup continues when it is absent.",
    "xdg-open": "Optional desktop helper. The wizard does not require a graphical session.",
    "restic": "Backup tool the administrator installs. Backup commands say so when it is missing.",
    "fail2ban-client": "Host setup installs fail2ban with the supply packages.",
    "cosign": "Optional image-signature tool. Verification is skipped when it is absent.",
    "clamscan": "Host setup installs clamav-daemon and freshclam with the supply packages.",
    "clamdscan": "Host setup installs clamav-daemon and freshclam with the supply packages.",
    "sigtool": "Ships with clamav, which host setup installs with the supply packages.",
    "freshclam": "Host setup installs clamav-freshclam with the supply packages.",
    "skillspector": "Installed into the Wingman venv by the setup step, not by the deb.",
    "trivy": "Optional image scanner. The security report says when it is absent.",
    "journalctl": "Ships with systemd on the host. Log follow uses it when a service has no container log.",
    "pkexec": "Optional desktop prompt. The readable admin address file is enough when it is present.",
}

RUNNERS = {
    "run",
    "Popen",
    "call",
    "check_call",
    "check_output",
    "_run",
    "_invoke",
    "invoke",
    "runner",
    "which",
}


def _control_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    name = ""
    value: list[str] = []
    for line in text.splitlines():
        if line.startswith((" ", "\t")) and name:
            value.append(line.strip())
            continue
        if ":" not in line:
            continue
        if name:
            fields[name] = " ".join(part for part in value if part)
        name, first = line.split(":", 1)
        name = name.strip()
        value = [first.strip()]
    if name:
        fields[name] = " ".join(part for part in value if part)
    return fields


def package_names(field: str) -> set[str]:
    names: set[str] = set()
    for part in (field or "").split(","):
        token = part.strip().split(" ", 1)[0].strip()
        if token:
            names.add(token)
    return names


def covered_packages() -> tuple[set[str], set[str]]:
    fields = _control_fields(CONTROL.read_text())
    return package_names(fields.get("Depends", "")), package_names(fields.get("Recommends", ""))


def _token(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        word = node.value.strip().split(" ", 1)[0]
        if not word or word.startswith("-") or "/" in word or word.startswith("$"):
            return ""
        return word
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        if node.value.id == "sys" and node.attr == "executable":
            return "python3"
    return ""


def _from_list(node: ast.AST) -> str:
    if not isinstance(node, (ast.List, ast.Tuple)) or not node.elts:
        return ""
    return _token(node.elts[0])


def _callee(node: ast.AST) -> str:
    func = getattr(node, "func", None)
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _string_items(node: ast.AST, constants: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return constants.get(node.id, ())
    if isinstance(node, (ast.List, ast.Tuple)):
        items = tuple(_token(elt) for elt in node.elts)
        if items and all(items):
            return items
    return ()


def _returned_command(fn: ast.AST) -> str:
    for node in ast.walk(fn):
        if isinstance(node, ast.Return) and node.value is not None:
            command = _from_list(node.value)
            if command:
                return command
    return ""


def _argv_param_functions(tree: ast.AST) -> set[str]:
    """Functions that place their first parameter into argv[0]."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.args.args:
            continue
        first = node.args.args[0].arg
        for call in ast.walk(node):
            if not isinstance(call, ast.Call) or _callee(call) not in RUNNERS or not call.args:
                continue
            arg = call.args[0]
            if isinstance(arg, (ast.List, ast.Tuple)) and arg.elts and isinstance(arg.elts[0], ast.Name):
                if arg.elts[0].id == first:
                    names.add(node.name)
    return names


def binaries_in_tree() -> dict[str, str]:
    """binary -> one source location. Interpreters named via sys.executable count as python3."""
    found: dict[str, str] = {}
    for root in SCAN_ROOTS:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.py")):
            try:
                tree = ast.parse(path.read_text(), filename=str(path))
            except SyntaxError:
                continue
            rel = path.relative_to(ROOT).as_posix()
            constants: dict[str, tuple[str, ...]] = {}
            returns: dict[str, str] = {}
            argv_funcs = _argv_param_functions(tree)

            def note(command: str) -> None:
                if command:
                    found.setdefault(command, rel)

            def resolve(node: ast.AST, local: dict[str, str]) -> str:
                command = _from_list(node) or _token(node)
                if command:
                    return command
                if isinstance(node, ast.Name):
                    return local.get(node.id) or returns.get(node.id, "")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    return returns.get(node.func.id, "")
                return ""

            def consider(call: ast.Call, local: dict[str, str], loops: dict[str, tuple[str, ...]]) -> None:
                name = _callee(call)
                if not call.args:
                    return
                arg = call.args[0]
                if name in argv_funcs:
                    note(_token(arg))
                if name not in RUNNERS:
                    return
                if isinstance(arg, ast.Name) and arg.id in loops:
                    for item in loops[arg.id]:
                        note(item)
                    return
                note(resolve(arg, local))

            def walk_expr(node: ast.AST, local: dict[str, str], loops: dict[str, tuple[str, ...]]) -> None:
                if isinstance(node, ast.Call):
                    consider(node, local, loops)
                generators = getattr(node, "generators", None)
                if generators is not None:
                    scoped = dict(loops)
                    for gen in generators:
                        items = _string_items(gen.iter, constants)
                        if isinstance(gen.target, ast.Name) and items:
                            scoped[gen.target.id] = items
                        walk_expr(gen.iter, local, scoped)
                        for clause in gen.ifs:
                            walk_expr(clause, local, scoped)
                    element = getattr(node, "elt", None) or getattr(node, "elt", None)
                    if element is not None:
                        walk_expr(element, local, scoped)
                    key = getattr(node, "key", None)
                    value = getattr(node, "value", None)
                    if key is not None:
                        walk_expr(key, local, scoped)
                    if value is not None and not isinstance(node, ast.Call):
                        walk_expr(value, local, scoped)
                    return
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.stmt, ast.excepthandler)):
                        continue
                    walk_expr(child, local, loops)

            def bind(target: ast.AST, value: ast.AST, local: dict[str, str]) -> None:
                items = _string_items(value, constants)
                if isinstance(target, ast.Name) and items:
                    constants[target.id] = items
                command = resolve(value, local)
                if isinstance(target, ast.Name) and command:
                    local[target.id] = command

            def walk_body(body: list[ast.stmt], local: dict[str, str], loops: dict[str, tuple[str, ...]]) -> None:
                for stmt in body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        returned = _returned_command(stmt)
                        if returned:
                            returns[stmt.name] = returned
                        walk_body(stmt.body, {}, {})
                        continue
                    if isinstance(stmt, ast.ClassDef):
                        walk_body(stmt.body, {}, {})
                        continue
                    if isinstance(stmt, ast.Assign):
                        walk_expr(stmt.value, local, loops)
                        for target in stmt.targets:
                            bind(target, stmt.value, local)
                        continue
                    if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                        walk_expr(stmt.value, local, loops)
                        bind(stmt.target, stmt.value, local)
                        continue
                    if isinstance(stmt, (ast.For, ast.AsyncFor)):
                        walk_expr(stmt.iter, local, loops)
                        nested = dict(loops)
                        items = _string_items(stmt.iter, constants)
                        if isinstance(stmt.target, ast.Name) and items:
                            nested[stmt.target.id] = items
                        walk_body(stmt.body, local, nested)
                        walk_body(stmt.orelse, local, loops)
                        continue
                    if isinstance(stmt, (ast.If, ast.While)):
                        walk_expr(stmt.test, local, loops)
                        walk_body(stmt.body, local, loops)
                        walk_body(stmt.orelse, local, loops)
                        continue
                    if isinstance(stmt, (ast.With, ast.AsyncWith)):
                        for item in stmt.items:
                            walk_expr(item.context_expr, local, loops)
                        walk_body(stmt.body, local, loops)
                        continue
                    if isinstance(stmt, ast.Try):
                        walk_body(stmt.body, local, loops)
                        walk_body(stmt.orelse, local, loops)
                        walk_body(stmt.finalbody, local, loops)
                        for handler in stmt.handlers:
                            walk_body(handler.body, local, loops)
                        continue
                    for child in ast.iter_child_nodes(stmt):
                        if isinstance(child, (ast.stmt, ast.excepthandler)):
                            continue
                        walk_expr(child, local, loops)

            walk_body(tree.body, {}, {})
    return found


def binaries_from_depends() -> list[str]:
    """Binaries the deb installs because their package is in Depends."""
    depends, _recommends = covered_packages()
    names = [binary for binary, package in sorted(BINARY_PACKAGES.items()) if package in depends]
    return names


class DebDependencyTests(unittest.TestCase):
    def test_every_external_binary_is_a_dependency_or_explained(self):
        depends, recommends = covered_packages()
        covered = depends | recommends
        discovered = binaries_in_tree()
        self.assertIn("ipset", discovered)
        self.assertIn("ipset", depends)
        self.assertIn("iptables", depends)
        missing = []
        uncovered = []
        for binary, where in sorted(discovered.items()):
            if binary in ALLOWLIST:
                self.assertTrue(ALLOWLIST[binary].strip(), binary)
                continue
            package = BINARY_PACKAGES.get(binary)
            if not package:
                missing.append(f"{binary} ({where})")
                continue
            if package not in covered:
                uncovered.append(f"{binary} -> {package} ({where})")
        self.assertEqual(missing, [], "Add a package map entry or an allowlist reason.")
        self.assertEqual(uncovered, [], "The package is not in debian/control Depends or Recommends.")
        script = BUILD_DEB.read_text()
        built = script[script.index("Depends:") : script.index("Replaces:")]
        for package in sorted(depends):
            self.assertIn(package, built)
        self.assertIn("Recommends:", script)
        self.assertIn("build-essential", script[script.index("Recommends:") : script.index("Replaces:")])

    def test_hugging_face_fetch_modules_import_in_the_deb_interpreter(self):
        """The installed CLI is system python3. The fetch must still import.

        /usr/bin/wingman execs `python3 -P -m lib.cli`. That interpreter does
        not get a venv, and Ubuntu has no python3-huggingface-hub package.
        The fetch therefore runs the same python3 with the pinned wheels the
        deb unpacks onto its path.
        """
        import ast
        import hashlib
        import json
        import subprocess
        import sys
        import zipfile

        launcher = (ROOT / "bin" / "wingman").read_text()
        self.assertIn("exec python3 -P -m lib.cli", launcher)
        source = (ROOT / "lib" / "models.py").read_text()
        self.assertIn("HF_HUB_DISABLE_XET", source)
        self.assertIn("ensure_hf_library", source)
        tree = ast.parse(source)
        script = ""
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "download_hf_snapshot":
                for child in ast.walk(node):
                    if isinstance(child, ast.Assign):
                        for target in child.targets:
                            if isinstance(target, ast.Name) and target.id == "script":
                                if isinstance(child.value, ast.Constant) and isinstance(child.value.value, str):
                                    script = child.value.value
        self.assertIn("huggingface_hub", script)
        modules = set()
        for node in ast.walk(ast.parse(script)):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split(".", 1)[0] for alias in node.names)
            if isinstance(node, ast.ImportFrom) and node.module:
                modules.add(node.module.split(".", 1)[0])
        stdlib = set(sys.stdlib_module_names)
        third = sorted(name for name in modules if name not in stdlib)
        self.assertEqual(third, ["huggingface_hub"])
        lock = json.loads((ROOT / "supply" / "hf-hub.lock.json").read_text())
        house = ROOT / "supply" / "hf-wheels"
        names = {row["name"] for row in lock["wheels"]}
        self.assertIn("huggingface_hub", names)
        self.assertNotIn("hf-xet", names)
        for row in lock["wheels"]:
            blob = (house / row["filename"]).read_bytes()
            self.assertEqual(hashlib.sha256(blob).hexdigest(), row["sha256"], row["filename"])
            self.assertEqual(len(blob), row["bytes"])
        unpacked = ROOT / "supply" / "hf-wheels"
        dest = Path(__file__).resolve().parent / ".hf-lib-check"
        if dest.exists():
            import shutil

            shutil.rmtree(dest)
        dest.mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(dest, True))
        for row in lock["wheels"]:
            with zipfile.ZipFile(house / row["filename"]) as archive:
                archive.extractall(dest)
        probe = "import importlib, sys\n" + "\n".join(
            f"importlib.import_module({name!r})" for name in sorted(modules)
        )
        completed = subprocess.run(
            [sys.executable, "-P", "-c", probe],
            check=False,
            capture_output=True,
            text=True,
            env={
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": str(dest),
                "PYTHONNOUSERSITE": "1",
                "HF_HUB_DISABLE_XET": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        # The same interpreter, without the unpacked wheels and without a
        # user-site copy, does not have the module. sudo wingman is that case.
        bare = subprocess.run(
            [sys.executable, "-P", "-c", "import huggingface_hub"],
            check=False,
            capture_output=True,
            text=True,
            env={
                "PATH": os.environ.get("PATH", ""),
                "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
        self.assertNotEqual(bare.returncode, 0)
        self.assertIn("No module named", bare.stderr)


if __name__ == "__main__":
    unittest.main()
