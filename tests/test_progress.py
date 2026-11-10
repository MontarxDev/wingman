"""Install progress stays on the status line and out of the log file."""

import io
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.progress import MAX_SHOWN_ETA_SECONDS, InstallLog, Step, failure_text, parse_transfer, plain_why
from lib.setup import hide_progress_line, install_steps


class ProgressTests(unittest.TestCase):
    def test_transfer_lines_parse_and_ordinary_lines_do_not(self):
        ollama = parse_transfer("\x1b[2Kpulling abc 45% ▕██▏ 120 MB/1.0 GB 8.2 MB/s 1m45s")
        self.assertEqual(ollama["label"], "Model")
        self.assertAlmostEqual(ollama["done_mb"], 120, places=1)
        self.assertAlmostEqual(ollama["total_mb"], 1024, places=1)
        self.assertAlmostEqual(ollama["speed_mb_s"], 8.2, places=1)
        self.assertEqual(ollama["eta_seconds"], 105)
        docker = parse_transfer('{"id":"layer1","status":"Downloading","progressDetail":{"current":1048576,"total":10485760}}')
        self.assertAlmostEqual(docker["done_mb"], 1, places=2)
        self.assertIsNone(parse_transfer("Saving settings and folders."))
        self.assertTrue(hide_progress_line("pulling abc 45% ▕██▏ 12 MB/s"))
        self.assertFalse(hide_progress_line("Error: pull failed at 80%"))

    def test_log_stays_clean_while_the_status_line_moves(self):
        folder = Path("/tmp") / f"wingman-progress-{time.time_ns()}"
        folder.mkdir()
        echoed = []
        tty = io.StringIO()
        log = InstallLog(
            install_steps({"engine": "ollama", "e2e": True, "skip_firewall": True}),
            path=folder / "install.log",
            echo=echoed.append,
            tty=tty,
            interval=0.05,
        )
        try:
            log.begin("images")
            log.feed('{"id":"layer1","status":"Downloading","progressDetail":{"current":2097152,"total":10485760}}')
            log.feed("\x1b[2Kpulling abc 40% ▕██▏ 80 MB/200 MB 4 MB/s 0m30s")
            log("Saved the settings.")
            deadline = time.time() + 2
            while log.snapshot()["beats"] < 2 and time.time() < deadline:
                time.sleep(0.05)
            snap = log.snapshot()
            self.assertGreaterEqual(snap["beats"], 2)
            self.assertEqual(snap["step_name"], "Downloading container images")
            self.assertGreater(snap["step"], 0)
            self.assertEqual(snap["steps"], len(log.steps))
            self.assertGreater(snap["percent"], 0)
            self.assertIn("Still working, this step usually takes ~", snap["note"])
            self.assertGreater(snap["elapsed_seconds"], 0)
            line = log.status_line()
            self.assertIn(f"Step {snap['step']} of {snap['steps']}", line)
            self.assertIn("%", line)
            self.assertIn("MB", line)
            self.assertIn("MB/s", line)
            self.assertIn("ETA", line)
            self.assertIn("Still working", line)
            stored = (folder / "install.log").read_text()
            self.assertIn("Saved the settings.", stored)
            self.assertIn("Downloading container images", stored)
            self.assertNotIn("▕", stored)
            self.assertNotIn("MB/s", stored)
            self.assertNotIn("progressDetail", stored)
            self.assertTrue(any("Saved the settings." in item for item in echoed))
            self.assertIn("\r", tty.getvalue())
        finally:
            log.close()

    def test_failure_names_the_step_the_reason_and_the_retry(self):
        log = InstallLog(install_steps({"engine": "ollama", "skip_firewall": True}), interval=30)
        try:
            log.answers_saved = True
            log.begin("chat")
            info = log.fail(RuntimeError("Command failed (1): docker compose pull"))
            self.assertIn("Downloading the chat model", info["text"])
            self.assertIn("Why:", info["text"])
            self.assertIn("required command stopped", info["why"].lower())
            detail = plain_why(
                RuntimeError(
                    "Command failed (1): docker compose build\n"
                    "SkillSpector download failed within 30 seconds.\n"
                    "urlopen error timed out"
                ),
                "Downloading container images",
            )
            self.assertIn("SkillSpector download failed within 30 seconds.", detail)
            self.assertIn("urlopen error timed out", detail)
            self.assertNotIn("required command stopped", detail.lower())
            self.assertIn("sudo wingman install --config /etc/wingman/answers.json", info["retry"])
            self.assertEqual(info["text"], failure_text(info["step"], info["steps"], info["step_name"], info["why"], info["retry"]))
        finally:
            log.close()

    def test_time_left_keeps_counting_down(self):
        class Clock:
            def __init__(self):
                self.now = 1000.0

            def __call__(self):
                return self.now

        clock = Clock()
        log = InstallLog(
            [Step("chat", "Downloading the chat model", 15), Step("embed", "Embedding", 4), Step("ready", "Finishing", 15)],
            clock=clock,
            interval=60,
        )
        try:
            log.begin("chat")
            log.download = {"eta_seconds": 0, "percent": 1}
            first = log.snapshot()["remaining_seconds"]
            self.assertEqual(first, 34 * 60)
            clock.now += 180
            second = log.snapshot()["remaining_seconds"]
            self.assertEqual(second, first - 180)
            log.download = {"eta_seconds": 3600, "percent": 10}
            stuck = log.snapshot()["remaining_seconds"]
            self.assertLessEqual(stuck, second)
            clock.now += 20 * 60
            later = log.snapshot()["remaining_seconds"]
            self.assertLess(later, second)
            log.download = {"eta_seconds": 0, "percent": 90}
            high = log.snapshot()["percent"]
            log.download = {"eta_seconds": 0, "percent": 5}
            self.assertGreaterEqual(log.snapshot()["percent"], high)
        finally:
            log.close()

    def test_download_percent_cannot_move_the_bar_backwards(self):
        class Clock:
            def __init__(self):
                self.now = 0.0

            def __call__(self):
                return self.now

        log = InstallLog(
            [Step("images", "Downloading container images", 20), Step("chat", "Downloading the chat model", 15)],
            clock=Clock(),
            interval=60,
        )
        try:
            log.begin("images")
            log.download = {"percent": 80, "eta_seconds": 0}
            high = log.snapshot()["percent"]
            self.assertGreater(high, 20)
            log.download = {"percent": 5, "eta_seconds": 0}
            self.assertGreaterEqual(log.snapshot()["percent"], high)
        finally:
            log.close()

    def test_absurd_model_eta_is_hidden(self):
        parsed = parse_transfer("pulling abc 1% ▕▏ 12 MB/4.0 GB 0.4 KB/s 2617h16m4s")
        self.assertGreater(parsed["eta_seconds"], MAX_SHOWN_ETA_SECONDS)
        log = InstallLog([Step("chat", "Downloading the chat model", 15)], interval=60)
        try:
            log.begin("chat")
            log.feed("pulling abc 1% ▕▏ 12 MB/4.0 GB 0.4 KB/s 2617h16m4s")
            self.assertIsNone(log.snapshot()["download"]["eta_seconds"])
            self.assertNotIn("2617h", log.status_line())
            self.assertNotIn("ETA", log.status_line())
            log.feed("pulling abc 45% ▕██▏ 120 MB/1.0 GB 8.2 MB/s 1m45s")
            self.assertEqual(log.snapshot()["download"]["eta_seconds"], 105)
            self.assertIn("ETA 1m 45s", log.status_line())
        finally:
            log.close()

    def test_wizard_and_admin_pages_have_the_progress_and_source_hooks(self):
        root = Path(__file__).resolve().parents[1]
        wizard = (root / "share" / "wizard" / "index.html").read_text()
        self.assertIn('id="progress-step"', wizard)
        self.assertIn('id="progress-overall"', wizard)
        self.assertIn('id="progress-heartbeat"', wizard)
        self.assertIn("Still working, this step usually takes ~", wizard)
        self.assertIn("MB of", wizard)
        admin = (root / "share" / "admin" / "index.html").read_text()
        self.assertIn('class="sidebar"', admin)
        self.assertIn('id="theme-toggle"', admin)
        self.assertIn('id="page-state"', admin)
        self.assertIn('data-page="sources"', admin)
        self.assertIn('id="source-test"', admin)
