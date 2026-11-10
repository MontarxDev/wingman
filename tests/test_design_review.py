"""Dashboard and installer fixes from the design review."""

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from io import StringIO
from pathlib import Path

from lib.admin.agent import AdminAgent
from lib.security.ssrf import unsafe_host
from lib.tui import build_installer, read_key
from lib.models import Hardware


ROOT = Path(__file__).resolve().parents[1]


class InstallerInputTests(unittest.TestCase):
    def test_q_is_typed_and_only_escape_or_ctrl_c_quits(self):
        self.assertEqual(read_key(StringIO("q")), "q")
        self.assertEqual(read_key(StringIO("Q")), "Q")
        self.assertEqual(read_key(StringIO("\x03")), "quit")
        self.assertEqual(read_key(StringIO("\x1b")), "esc")
        installer = build_installer(Hardware(ram_gb=16, cpu_cores=8, disk_free_gb=80, gpus=()), chassis="3")
        installer.step = next(i for i, section in enumerate(installer.questions()) if section.id == "org_name")
        installer.play(["q", "Q"])
        self.assertIn("qQ", str(installer.values.get("org_name") or ""))
        screen = installer.render(width=20)
        self.assertIn("\r\n", screen)
        self.assertIn("Esc quits", screen.replace("\r\n", " "))
        self.assertNotIn("q quit", screen)
        self.assertTrue(any(len(line) <= 21 for line in screen.splitlines()))
        ids = [section.id for section in installer.questions()]
        self.assertNotIn("four_bit", ids)
        self.assertNotIn("quant", ids)
        installer.play(["space"])
        self.assertIn(" ", str(installer.values.get("org_name") or ""))
        fitted = build_installer(Hardware(ram_gb=8, cpu_cores=4, disk_free_gb=40, gpus=()), chassis="8")
        hardware = fitted.profile.get("hardware_line") or ""
        for step in (0, 1):
            fitted.step = step
            screen = fitted.render(width=80)
            self.assertLessEqual(len(screen.splitlines()), 24, screen)
            self.assertIn("Up/Down choose", screen)
            self.assertIn(hardware, screen.replace("\r", ""))
            self.assertFalse(any(line.startswith("·") for line in screen.splitlines()))
        text_step = next(i for i, section in enumerate(fitted.questions()) if section.kind == "text")
        fitted.step = text_step
        typed = fitted.render(width=80)
        self.assertNotIn("Up/Down choose", typed)
        self.assertIn("Left back", typed)
        self.assertIn("step-preset", (ROOT / "share" / "wizard" / "index.html").read_text())
        self.assertIn("step-memory", (ROOT / "share" / "wizard" / "index.html").read_text())
        self.assertIn("step-storage", (ROOT / "share" / "wizard" / "index.html").read_text())

    def test_the_browser_wizard_is_one_setting_at_a_time(self):
        page = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn('name="preset"', page)
        self.assertIn('name="memory"', page)
        self.assertIn('id="storage-root"', page)
        self.assertIn("function paneize", page)
        self.assertIn("function screens", page)
        self.assertIn("window.wingmanScreens", page)
        self.assertIn("If on:", page)
        self.assertIn("If off:", page)
        self._every_wizard_screen_has_a_control()

    def _every_wizard_screen_has_a_control(self) -> None:
        # Prerequisite: Node.js on PATH. tests/wizard_screens.mjs is the wizard walk.
        # A missing interpreter is a setup failure, not a skipped test.
        if shutil.which("node") is None:
            self.fail("Node.js is required on PATH to run tests/wizard_screens.mjs. Install Node.js and re-run this test.")
        completed = subprocess.run(
            ["node", str(ROOT / "tests" / "wizard_screens.mjs")],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-800:] or completed.stdout[-800:])
        report = json.loads(completed.stdout.strip().splitlines()[-1])
        self.assertGreaterEqual(report["count"], 10)
        self.assertEqual(report["first"], "step-welcome")
        self.assertEqual(report["last"], "step-review")


class AdminSurfaceTests(unittest.TestCase):
    def test_capability_test_does_not_pretend_it_ran(self):
        root = Path(tempfile.mkdtemp())
        agent = AdminAgent(root / "state", root / "data", root / "install", execute=False)
        note = agent.models_test({}, "admin")
        self.assertFalse(note["ok"])
        self.assertIn("did not run", note["note"])
        calls = []

        def runner(argv, **kwargs):
            calls.append(kwargs)
            return type("Done", (), {"stdout": "ok", "stderr": "", "returncode": 0})()

        live = AdminAgent(root / "state", root / "data", root / "install", runner=runner, execute=True)
        self.assertEqual(live._run(["echo"], capture_output=True, text=True, check=False), "ok")
        from lib.components import ComponentBook

        book = ComponentBook(root / "state", root / "install", runner=live._run, execute=True)
        ok, text = book._effect(["echo", "ok"])
        self.assertTrue(ok)
        self.assertIn("capture_output", calls[-1])

    def test_pages_ask_for_the_code_in_the_dialog_and_group_updates(self):
        html = (ROOT / "share" / "admin" / "index.html").read_text()
        script = (ROOT / "share" / "admin" / "app.js").read_text()
        css = (ROOT / "share" / "admin" / "app.css").read_text()
        self.assertIn('id="confirm-totp"', html)
        self.assertIn('id="nav-toggle"', html)
        self.assertIn("colSpan = 4", script)
        self.assertIn("function loadLibrary", script)
        self.assertIn("failedResult", script)
        self.assertIn("Type the file path before reindexing", script)
        self.assertIn("Saved office", script)
        self.assertIn(".sidebar.open", css)
        self.assertIn("html[data-theme=\"dark\"] button.secondary", css)
        self.assertIn('id="help-panel"', html)
        self.assertIn("function settle", script)
        self.assertIn('call("jobs.get"', script)
        self.assertIn("Run a capability test", html)
        self.assertIn('await settle(await call("models.test"))', script)
        self.assertNotIn('settle(call("models.test"))', script)
        self.assertIn("The change was rolled back.", script)
        self.assertIn("The backup failed, so nothing was changed.", script)
        self.assertIn("details.open = false", script)
        self.assertIn("login-points", html)
        self.assertIn("login-kicker", html)
        self.assertIn("[hidden] { display: none !important; }", css)
        self.assertIn("#login[hidden] { display: none; }", css)
        self.assertIn("font-weight: 400", (ROOT / "share" / "wizard" / "index.html").read_text())
        self.assertIn(".login-points", css)
        self.assertIn("Check all", html)
        self.assertIn("function jobIdOf", script)
        self.assertIn('outcome === "rolled-back"', script)
        self.assertIn('outcome === "backup-failed"', script)
        self.assertNotIn("Record a capability test", html)
        self.assertNotIn("top bar", html)
        from lib.render_env import render_caddy

        caddy = render_caddy({})
        self.assertIn("flush_interval 100ms", caddy)
        self.assertNotIn("flush_interval -1", caddy)
        from lib.setup import capability_targets

        ollama = capability_targets("ollama")
        self.assertEqual(ollama["tool"], "http://127.0.0.1:8090/api/chat/completions")
        self.assertEqual(ollama["model"], "http://ollama-proxy:11434/api/chat")
        self.assertEqual(ollama["service"], "webui-guard")
        self.assertIn("vllm:8000", capability_targets("vllm")["model"])
        host = (ROOT / "scripts" / "host_setup.sh").read_text()
        self.assertIn("admin-allowlist.txt", host)
        self.assertIn("WINGMAN-PUBLISH", host)

    def test_capability_check_waits_and_uses_reachable_urls(self):
        from unittest.mock import patch

        from lib.setup import _capability_check

        seen = []

        def probe(env, url, body, signin=False, service="webui-guard"):
            del env, body
            seen.append((url, signin, service))
            return {"choices": [{"message": {"content": "# Ready\nThe staff office code is STAFF-CANARY-9421. Source: office-notes."}}], "message": {"content": "ok", "tool_calls": [{"function": {"name": "get_weather"}}]}}

        with patch("lib.setup._wait_capability", return_value=True) as waited, patch("lib.setup._probe", side_effect=probe):
            _capability_check({"WINGMAN_ENGINE": "ollama", "WINGMAN_MODEL": "qwen2.5:0.5b"}, lambda message: None)
        waited.assert_called_once()
        urls = [item[0] for item in seen]
        self.assertIn("http://127.0.0.1:8090/api/chat/completions", urls)
        self.assertTrue(all("ollama-proxy:11434" in item or "127.0.0.1:8090" in item for item in urls))
        self.assertTrue(all(item[2] == "webui-guard" for item in seen))
        self.assertNotIn("http://ollama:11434/api/chat", urls)


class SsrfFormTests(unittest.TestCase):
    def test_numeric_and_resolved_loopback_are_refused(self):
        for host in ("2130706433", "127.1", "0x7f.0.0.1", "0177.0.0.1"):
            self.assertTrue(unsafe_host(host), host)
        self.assertTrue(unsafe_host("localtest.me", resolve=True))


class LocalhostKeyTests(unittest.TestCase):
    def test_the_localhost_key_is_not_group_readable(self):
        from lib.setup import write_localhost_cert

        folder = Path(tempfile.mkdtemp())
        write_localhost_cert(folder)
        mode = stat.S_IMODE((folder / "localhost.key").stat().st_mode)
        self.assertEqual(mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
