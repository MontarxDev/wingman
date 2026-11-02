"""Dashboard and installer fixes from the design review."""

import os
import stat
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
        self.assertIn("Esc quit", screen)
        self.assertNotIn("q quit", screen)
        self.assertTrue(any(len(line) <= 21 for line in screen.splitlines()))
        ids = [section.id for section in installer.questions()]
        self.assertNotIn("four_bit", ids)
        self.assertNotIn("quant", ids)

    def test_the_browser_wizard_is_one_setting_at_a_time(self):
        page = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn('name="preset"', page)
        self.assertIn('name="memory"', page)
        self.assertIn('id="storage-root"', page)
        self.assertIn("function paneize", page)
        self.assertIn("function screens", page)
        self.assertIn("If on:", page)
        self.assertIn("If off:", page)


class AdminSurfaceTests(unittest.TestCase):
    def test_capability_test_does_not_pretend_it_ran(self):
        root = Path(tempfile.mkdtemp())
        agent = AdminAgent(root / "state", root / "data", root / "install", execute=False)
        note = agent.models_test({}, "admin")
        self.assertFalse(note["ok"])
        self.assertIn("did not run", note["note"])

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
