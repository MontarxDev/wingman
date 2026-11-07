"""rc9 regressions. Each one failed on hardware after the rc8 release."""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.copilot import analyze, fresh_install_policy, load_policy, save_policy
from lib.render_env import ADMIN_CSP, MAINTENANCE_HTML, render_caddy
from lib.setup import _write_access_policy, replace_built_services
from tests.test_rc7 import CADDY_IMAGE, NOW, _caddy_cert_mounts, _docker, _free_port, _require

ROOT = Path(__file__).resolve().parents[1]


def _symlink_venv(path: Path) -> None:
    """An rc7 SkillSpector venv: bin/python3 is a symlink, not a copied interpreter."""
    if path.exists():
        shutil.rmtree(path)
    subprocess.run([sys.executable, "-m", "venv", str(path)], check=True, timeout=60)
    link = path / "bin" / "python3"
    if not link.is_symlink():
        raise AssertionError(f"{link} is not a symlink")


class SkillVenvUpgradeTests(unittest.TestCase):
    def test_an_rc7_symlink_venv_is_replaced_instead_of_copied_in_place(self) -> None:
        root = Path(tempfile.mkdtemp())
        venv = root / "skillspector-venv"
        _symlink_venv(venv)
        link = venv / "bin" / "python3"
        self.assertTrue(link.is_symlink())
        # The command rc8 ran on the existing directory. It must fail here, or this test is not the upgrade.
        same = subprocess.run(
            [sys.executable, "-m", "venv", "--copies", str(venv)],
            capture_output=True,
            text=True,
            check=False,
        )
        combined = same.stdout + same.stderr
        self.assertNotEqual(same.returncode, 0)
        self.assertIn("are the same file", combined)
        self.assertIn(str(link), combined)
        _symlink_venv(venv)
        from lib.skillspector import WheelhouseError
        from tests.skillspector_ready import require_offline_wheelhouse

        try:
            house = require_offline_wheelhouse("child")
        except WheelhouseError as exc:
            self.fail(str(exc))
        env = os.environ.copy()
        env["WINGMAN_SKILLSPECTOR_VENV"] = str(venv)
        env["WINGMAN_SKILLSPECTOR_WHEELHOUSE"] = str(house)
        installed = subprocess.run(
            ["bash", str(ROOT / "scripts" / "install_skillspector.sh")],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=180,
        )
        self.assertEqual(installed.returncode, 0, installed.stderr[-800:])
        python = venv / "bin" / "python3"
        self.assertTrue(python.is_file())
        self.assertFalse(python.is_symlink())
        self.assertFalse((root / "skillspector-venv.new").exists())
        self.assertFalse((root / "skillspector-venv.old").exists())
        version = subprocess.run(
            [str(venv / "bin" / "skillspector"), "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(version.returncode, 0, version.stderr[-400:])
        self.assertIn("2.13.0", version.stdout)


class FailedStepTests(unittest.TestCase):
    def test_a_failed_start_brings_the_code_runner_back(self) -> None:
        import lib.setup as setup

        calls = []

        def fake(env, log, *args, check=True, **kwargs):
            del env, log, kwargs
            calls.append((args, check))
            return 0

        def prepare() -> None:
            return None

        def start() -> None:
            raise RuntimeError("Command failed (1): docker compose up")

        notes = []
        with patch.object(setup, "_compose", fake):
            with self.assertRaises(RuntimeError):
                replace_built_services({}, notes.append, prepare, start)
        self.assertEqual(calls[0][0][:5], ("rm", "-s", "-f", "code-runner", "skillspector"))
        self.assertEqual(calls[-1][0][:6], ("up", "-d", "--no-build", "code-runner", "skillspector"))
        self.assertFalse(calls[-1][1])
        self.assertTrue(any("Starting it again" in line for line in notes))

    def test_a_failed_build_does_not_stop_the_code_runner(self) -> None:
        import lib.setup as setup

        calls = []

        def fake(env, log, *args, check=True, **kwargs):
            del env, log, kwargs, check
            calls.append(args)
            return 0

        def prepare() -> None:
            raise RuntimeError("build failed")

        def start() -> None:
            raise AssertionError("the containers were removed before the build finished")

        with patch.object(setup, "_compose", fake):
            with self.assertRaises(RuntimeError):
                replace_built_services({}, lambda _line: None, prepare, start)
        self.assertEqual(calls, [])


class GroupTotalTests(unittest.TestCase):
    def test_office_and_month_questions_use_group_totals(self) -> None:
        root = Path(tempfile.mkdtemp())
        runtime = root / "runtime"
        runtime.mkdir()
        fake = root / "bin"
        fake.mkdir()
        scanner = fake / "clamscan"
        scanner.write_text('#!/bin/sh\necho "$1: OK"\nexit 0\n')
        scanner.chmod(0o755)
        previous = os.environ.get("PATH")
        os.environ["PATH"] = str(fake) + os.pathsep + os.environ.get("PATH", "")
        os.environ["CLAMD_REQUIRED"] = "0"
        os.environ["WINGMAN_USE_CLAMSCAN"] = "1"
        os.environ["WINGMAN_CLAMSCAN"] = "clamscan"
        os.environ["WINGMAN_QUARANTINE"] = str(root / "quarantine")
        os.environ["WINGMAN_AUDIT_DIR"] = str(root / "audit")
        try:
            from openpyxl import Workbook
        except ImportError:
            self.skipTest("openpyxl is required to read the workbook")

        try:
            save_policy(runtime, {"groups": {"staff": {"analysis": True}}, "m365_drafts": False})
            # One North row is 135 and one South row is 100. Comparing those rows
            # says "North 135 beat South 100". The group totals are 480 and 460.
            book = Workbook()
            sheet = book.active
            sheet.append(["Month", "Points", "Office", "Score"])
            sheet.append(["Jan", 40, "North", 110])
            sheet.append(["Jan", 50, "North", 115])
            sheet.append(["Apr", 60, "North", 120])
            sheet.append(["Apr", 135, "North", 135])
            sheet.append(["Jan", 30, "South", 100])
            sheet.append(["Jan", 45, "South", 110])
            sheet.append(["Apr", 55, "South", 120])
            sheet.append(["Apr", 70, "South", 130])
            handle = tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False)
            handle.close()
            book.save(handle.name)
            payload = base64.b64encode(Path(handle.name).read_bytes()).decode()
            os.unlink(handle.name)
            user = {"email": "ada@example.edu", "groups": ["staff"]}

            def ask(question: str) -> str:
                return analyze(runtime, user, "offices.xlsx", payload, question, False, NOW)["answer"]

            office = ask("Which office beat the other?")
            self.assertIn("North 480 beat South 460", office)
            self.assertNotIn("North 135 beat South 100", office)
            month = ask("Which month beat the other?")
            self.assertIn("Apr 320 beat Jan 165", month)
            self.assertNotIn("Apr 135 beat Jan 30", month)
            average = ask("Which office has the higher average?")
            self.assertIn("North 120 beat South 115", average)
            total = ask("What is the total of Score?")
            self.assertIn("The total of Score is 940", total)
            self.assertNotIn("beat", total)
        finally:
            if previous is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = previous


class CopilotDefaultTests(unittest.TestCase):
    def test_a_fresh_install_writes_defaults_and_keeps_a_saved_policy(self) -> None:
        import lib.setup as setup

        self.assertFalse(fresh_install_policy(["staff"], m365_drafts="false")["m365_drafts"])
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            with patch.object(setup, "STATE", state):
                _write_access_policy({"groups": ["staff", "North Office"], "m365_drafts": False})
            policy = load_policy(state / "runtime")
            for name in ("staff", "North Office"):
                self.assertTrue(policy["groups"][name]["office"])
                self.assertTrue(policy["groups"][name]["meetings"])
                self.assertTrue(policy["groups"][name]["analysis"])
                self.assertFalse(policy["groups"][name]["mail"])
            self.assertFalse(policy["m365_drafts"])
            policy["groups"]["staff"]["mail"] = True
            policy["groups"]["staff"]["analysis"] = False
            save_policy(state / "runtime", policy)
            with patch.object(setup, "STATE", state):
                _write_access_policy({"groups": ["staff"], "m365_drafts": True})
            kept = load_policy(state / "runtime")
            self.assertTrue(kept["groups"]["staff"]["mail"])
            self.assertFalse(kept["groups"]["staff"]["analysis"])
            self.assertFalse(kept["m365_drafts"])
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            with patch.object(setup, "STATE", state):
                _write_access_policy({"groups": ["staff"], "m365_drafts": True})
            drafted = load_policy(state / "runtime")
            self.assertTrue(drafted["m365_drafts"])
            self.assertFalse(drafted["groups"]["staff"]["mail"])


class MaintenancePageTests(unittest.TestCase):
    def test_a_dead_chat_gate_shows_the_maintenance_page(self) -> None:
        text = render_caddy({})
        self.assertIn("handle_errors 502 503 504", text)
        self.assertIn("about 15 seconds", text)
        self.assertNotIn("<script", text.lower())
        self.assertIn(MAINTENANCE_HTML.strip(), text)
        admin = text.split("handle @wingman_admin", 1)[1].split("\thandle {", 1)[0]
        self.assertIn(ADMIN_CSP, admin)
        self.assertNotIn("handle_errors", admin)
        quick = (ROOT / "docs" / "QUICKSTART.md").read_text()
        self.assertIn("about 15 seconds", quick)
        self.assertNotIn("404", quick)
        matrix = (ROOT / "docs" / "requirements-matrix.md").read_text()
        self.assertIn("about 15 seconds", matrix)
        docker = _docker()
        _require(self, docker is not None, "docker is required")
        closed = _free_port()
        listen = _free_port()
        https_port = _free_port()
        caddy_text = text.replace("chat-gate:8080", f"127.0.0.1:{closed}")
        caddy_text = caddy_text.replace("admin:8080", f"127.0.0.1:{closed}")
        # The bare :80 site only redirects non-local clients. The maintenance
        # page is on the localhost site, which is the one that proxies chat.
        # https:// without a port binds 443. An installed machine already has
        # Wingman there, so the test container must not use the host network
        # or that port.
        caddy_text = caddy_text.replace(
            "http://127.0.0.1, http://localhost {",
            f"http://127.0.0.1:{listen}, http://localhost:{listen} {{",
            1,
        )
        caddy_text = caddy_text.replace(
            "https://127.0.0.1, https://localhost {",
            f"https://127.0.0.1:{https_port}, https://localhost:{https_port} {{",
            1,
        )
        caddy_text = caddy_text.replace("https:// {", f"https://:{https_port} {{", 1)
        root = Path(tempfile.mkdtemp())
        caddyfile = root / "Caddyfile"
        caddyfile.write_text(caddy_text)
        name = f"wingman-rc9-maint-{os.getpid()}"
        launched = subprocess.run(
            docker
            + [
                "run",
                "-d",
                "--name",
                name,
                "-p",
                f"127.0.0.1:{listen}:{listen}",
                "-v",
                f"{caddyfile}:/etc/caddy/Caddyfile:ro",
                *_caddy_cert_mounts(root),
                CADDY_IMAGE,
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=90,
        )
        self.assertEqual(launched.returncode, 0, launched.stderr[-400:])
        try:
            deadline = __import__("time").time() + 20
            body = ""
            status = 0
            while __import__("time").time() < deadline:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{listen}/", timeout=2) as response:
                        status = response.status
                        body = response.read().decode()
                        break
                except urllib.error.HTTPError as exc:
                    status = exc.code
                    body = exc.read().decode()
                    break
                except (urllib.error.URLError, TimeoutError, ConnectionError):
                    __import__("time").sleep(0.3)
            logs = subprocess.run(docker + ["logs", name], capture_output=True, text=True, check=False)
            detail = (logs.stdout + logs.stderr)[-800:]
            self.assertEqual(status, 503, detail)
            self.assertIn("Wingman is restoring a backup", body)
            self.assertIn("about 15 seconds", body)
            self.assertNotIn("<script", body.lower())
        finally:
            subprocess.run(docker + ["rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


if __name__ == "__main__":
    unittest.main()
