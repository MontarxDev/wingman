"""Host Python imports must be packaged, and units must exec the installed wingman."""

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STDLIB = set(sys.stdlib_module_names)

# Loaded when a host process imports the module. These crash the service if missing.
HOST_PACKAGES = {
    "cryptography": {"arch": "python-cryptography", "debian": "python3-cryptography"},
}

# Imported only inside a function, with a fallback or a container wheel.
# bcrypt uses libcrypt. Office files use the local writer when the library is absent.
OPTIONAL_CALLS = {"bcrypt", "docx", "openpyxl", "pptx", "pypdf"}

ENTRYPOINTS = (
    "scripts/admin_agent.py",
    "scripts/jobs.py",
    "scripts/security_scan.py",
    "scripts/egress_proxy.py",
    "scripts/apply_access.py",
    "scripts/install_supply.py",
    "lib/cli.py",
)


def _resolve(module: str) -> Path | None:
    parts = module.split(".")
    if parts[0] != "lib":
        return None
    path = ROOT.joinpath(*parts)
    file_path = path.with_suffix(".py")
    if file_path.is_file():
        return file_path
    init = path / "__init__.py"
    if init.is_file():
        return init
    return None


def _swallows(handler: ast.ExceptHandler) -> bool:
    kind = handler.type
    names: set[str] = set()
    if kind is None:
        names.add("bare")
    elif isinstance(kind, ast.Name):
        names.add(kind.id)
    elif isinstance(kind, ast.Tuple):
        names.update(item.id for item in kind.elts if isinstance(item, ast.Name))
    if not names & {"ImportError", "ModuleNotFoundError", "Exception", "BaseException", "bare"}:
        return False
    return not any(isinstance(node, ast.Raise) for node in ast.walk(handler))


class _Scan(ast.NodeVisitor):
    def __init__(self, path: Path, queue: list[Path]):
        self.path = path
        self.queue = queue
        self.function_depth = 0
        self.swallow_depth = 0
        self.startup: set[str] = set()
        self.calls: set[str] = set()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.function_depth += 1
        self.generic_visit(node)
        self.function_depth -= 1

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef

    def visit_Try(self, node: ast.Try) -> None:
        swallows = any(_swallows(handler) for handler in node.handlers)
        if swallows:
            self.swallow_depth += 1
        for statement in node.body:
            self.visit(statement)
        if swallows:
            self.swallow_depth -= 1
        for handler in node.handlers:
            self.visit(handler)
        for statement in node.orelse + node.finalbody:
            self.visit(statement)

    def _note(self, module: str) -> None:
        top = module.split(".", 1)[0]
        if not top or top in STDLIB or top == "lib":
            return
        if self.function_depth or self.swallow_depth:
            self.calls.add(top)
        else:
            self.startup.add(top)

    def _follow(self, module: str) -> None:
        if module != "lib" and not module.startswith("lib."):
            return
        path = _resolve(module)
        if path is not None:
            self.queue.append(path)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._note(alias.name)
            self._follow(alias.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level or not node.module:
            return
        self._note(node.module)
        if node.module == "lib":
            for alias in node.names:
                self._follow("lib." + alias.name)
        else:
            self._follow(node.module)


def host_imports() -> tuple[set[str], set[str]]:
    queue = [ROOT / relative for relative in ENTRYPOINTS]
    seen: set[Path] = set()
    startup: set[str] = set()
    calls: set[str] = set()
    while queue:
        path = queue.pop()
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        scanner = _Scan(path, queue)
        scanner.visit(ast.parse(path.read_text(), filename=str(path)))
        startup.update(scanner.startup)
        calls.update(scanner.calls)
    return startup, calls


def _bash(script: str, env: dict | None = None) -> subprocess.CompletedProcess:
    merged = os.environ.copy()
    merged.pop("WINGMAN_CLI", None)
    merged.pop("WINGMAN_DEB_BIN", None)
    merged.pop("WINGMAN_LOCAL_BIN", None)
    if env:
        merged.update(env)
    merged["BASH_ENV"] = ""
    return subprocess.run(
        ["bash", "-c", script],
        text=True,
        capture_output=True,
        env=merged,
        cwd=ROOT,
        check=False,
    )


class HostImportAuditTests(unittest.TestCase):
    def test_startup_imports_are_packaged_on_arch_and_debian(self):
        startup, calls = host_imports()
        self.assertIn("cryptography", startup)
        unknown = sorted(startup - set(HOST_PACKAGES))
        self.assertEqual(unknown, [], "host startup import has no distro package")
        unexpected = sorted(calls - set(HOST_PACKAGES) - OPTIONAL_CALLS)
        self.assertEqual(unexpected, [], "host function import is neither packaged nor a known fallback")
        plan = _bash(
            """
            set -euo pipefail
            source scripts/host_setup.sh
            echo ARCH
            ID=arch ID_LIKE= VERSION_CODENAME= VERSION_ID= wingman_package_plan
            echo DEBIAN
            ID=debian VERSION_ID=12 VERSION_CODENAME=bookworm wingman_package_plan
            """
        )
        self.assertEqual(plan.returncode, 0, plan.stderr)
        arch = plan.stdout.split("DEBIAN", 1)[0]
        debian = plan.stdout.split("DEBIAN", 1)[1]
        apt = (ROOT / "scripts" / "host_setup.sh").read_text()
        depends = (ROOT / "packaging" / "build-deb.sh").read_text()
        for module, packages in HOST_PACKAGES.items():
            self.assertIn(module, startup)
            self.assertIn(f"base {packages['arch']}", arch)
            self.assertIn(f"base {packages['debian']}", debian)
            self.assertIn(packages["debian"], apt[apt.index("apt-get install -y unattended-upgrades") :])
            self.assertIn(packages["debian"], depends[depends.index("Depends:") : depends.index("Replaces:")])

    def test_rendered_units_use_the_installed_wingman_path(self):
        folder = Path(tempfile.mkdtemp())
        deb = folder / "deb" / "wingman"
        local = folder / "local" / "wingman"
        deb.parent.mkdir()
        local.parent.mkdir()
        deb.write_text("#!/bin/sh\n")
        local.write_text("#!/bin/sh\n")
        deb.chmod(0o755)
        local.chmod(0o755)
        dpkg = folder / "dpkg"
        dpkg.write_text("#!/bin/sh\nif [ \"$1\" = \"-s\" ] && [ \"$2\" = \"wingman\" ]; then exit 0; fi\nexit 1\n")
        dpkg.chmod(0o755)
        rendered = _bash(
            """
            set -euo pipefail
            source scripts/host_setup.sh
            echo "DEB $(WINGMAN_DEB_BIN="$DEB" WINGMAN_LOCAL_BIN="$LOCAL" PATH="$FAKE:$PATH" wingman_cli_path)"
            echo "LOCAL $(WINGMAN_DEB_BIN="$MISSING" WINGMAN_LOCAL_BIN="$LOCAL" wingman_cli_path)"
            echo "DEFAULT $(WINGMAN_DEB_BIN="$MISSING" WINGMAN_LOCAL_BIN="$MISSING" wingman_cli_path)"
            wingman_render_unit supply/host/wingman-sources.service /opt/wingman /usr/local/bin/wingman
            echo "---UNITS---"
            for unit in supply/host/*.service; do
              wingman_render_unit "$unit" /opt/wingman /usr/local/bin/wingman
              printf '\\n---FILE %s---\\n' "$unit"
            done
            """,
            {
                "DEB": str(deb),
                "LOCAL": str(local),
                "MISSING": str(folder / "missing" / "wingman"),
                "FAKE": str(folder),
                "PATH": f"{folder}:{os.environ.get('PATH', '')}",
            },
        )
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        self.assertIn(f"DEB {deb}", rendered.stdout)
        self.assertIn(f"LOCAL {local}", rendered.stdout)
        self.assertIn(f"DEFAULT {folder / 'missing' / 'wingman'}", rendered.stdout)
        sources = rendered.stdout.split("---UNITS---", 1)[0]
        self.assertIn("ExecStart=/usr/local/bin/wingman sources sync", sources)
        self.assertNotIn("ExecStart=/usr/bin/wingman", sources)
        units = rendered.stdout.split("---UNITS---", 1)[1]
        self.assertNotIn("ExecStart=/usr/bin/wingman", units)
        self.assertIn("ExecStart=/usr/bin/python3 /opt/wingman/scripts/admin_agent.py", units)

    def test_run_directory_survives_a_stopped_agent_and_a_dead_service_fails_the_step(self):
        service = (ROOT / "supply" / "host" / "wingman-admin-agent.service").read_text()
        self.assertIn("RuntimeDirectory=wingman", service)
        self.assertIn("RuntimeDirectoryPreserve=yes", service)
        tmpfiles = (ROOT / "supply" / "host" / "tmpfiles.d" / "wingman.conf").read_text()
        self.assertIn("d /run/wingman 0750 root wingman", tmpfiles)
        setup = (ROOT / "scripts" / "host_setup.sh").read_text()
        self.assertIn("/etc/tmpfiles.d/wingman.conf", setup)
        self.assertIn("wingman_require_unit wingman-admin-agent.service", setup)
        self.assertIn("wingman_require_oneshot wingman-sources.service", setup)
        self.assertNotIn("systemctl enable --now wingman-admin-agent.service || true", setup)
        folder = Path(tempfile.mkdtemp())
        log = folder / "calls"
        systemctl = folder / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$LOG\"\n"
            "if [ \"$1\" = is-active ]; then echo failed; exit 3; fi\n"
            "exit 1\n"
        )
        systemctl.chmod(0o755)
        failed = _bash(
            """
            set -euo pipefail
            source scripts/host_setup.sh
            wingman_require_unit wingman-admin-agent.service
            """,
            {"PATH": f"{folder}:{os.environ.get('PATH', '')}", "LOG": str(log)},
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("Wingman could not start wingman-admin-agent.service", failed.stderr)
        self.assertIn("/run/wingman", failed.stderr)
        started = _bash(
            """
            set -euo pipefail
            source scripts/host_setup.sh
            wingman_require_oneshot wingman-sources.service
            """,
            {"PATH": f"{folder}:{os.environ.get('PATH', '')}", "LOG": str(log)},
        )
        self.assertNotEqual(started.returncode, 0)
        self.assertIn("wingman-sources.service", started.stderr)
        self.assertIn("systemctl start failed", started.stderr)


if __name__ == "__main__":
    unittest.main()
