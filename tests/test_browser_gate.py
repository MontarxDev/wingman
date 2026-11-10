"""Real-browser sign-in. API tests never loaded the page the gate used to refuse."""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.admin.web import AdminHandler
from lib.chatgate import BAD_CODE, Gate
from lib.retrieval import enroll_totp
from lib.security.controls import totp_code


@unittest.skipUnless(os.environ.get("WINGMAN_BROWSER") == "1", "set WINGMAN_BROWSER=1 to open Chromium")
class BrowserGateTests(unittest.TestCase):
    def test_sign_in_chat_and_admin(self):
        from playwright.sync_api import sync_playwright

        root = Path("/tmp") / f"wingman-browser-{os.getpid()}"
        if root.exists():
            import shutil

            shutil.rmtree(root)
        secrets = root / "secrets"
        secrets.mkdir(parents=True)
        email = "ada@example.edu"
        secret = enroll_totp(secrets, email)
        (root / "access.yaml").write_text("knowledge: {}\n")
        (root / "membership.json").write_text("{}\n")

        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, status, body, content_type):
                raw = body if isinstance(body, bytes) else body.encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                page = """<!DOCTYPE html><html><body>
                <form method="post" action="/api/chat/completions">
                  <label for="message">Message</label>
                  <input id="message" name="message">
                  <button type="submit">Send</button>
                </form></body></html>"""
                self._send(200, page, "text/html; charset=utf-8")

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                if self.path.split("?", 1)[0] == "/api/v1/auths/signin":
                    self._send(200, json.dumps({"token": "browser-token", "email": email}), "application/json")
                    return
                self._send(200, "<!DOCTYPE html><html><body><p>Stored reply</p></body></html>", "text/html; charset=utf-8")
                del raw

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        up_port = upstream.server_address[1]
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        gate = Gate(
            upstream=f"http://127.0.0.1:{up_port}",
            policy_path=root / "access.yaml",
            catalog_path=root / "catalog.json",
            membership_path=root / "membership.json",
            secrets_dir=secrets,
            mode="totp",
            admin_email=email,
            sessions_path=root / "runtime" / "chat-sessions.json",
        )
        front = ThreadingHTTPServer(("127.0.0.1", 0), gate.handler())
        front_port = front.server_address[1]
        threading.Thread(target=front.serve_forever, daemon=True).start()
        allow = root / "admin-allowlist.txt"
        allow.write_text("127.0.0.1\n::1\n")
        previous_allow = os.environ.get("WINGMAN_ADMIN_ALLOWLIST")
        os.environ["WINGMAN_ADMIN_ALLOWLIST"] = str(allow)
        admin = ThreadingHTTPServer(("127.0.0.1", 0), AdminHandler)
        admin_port = admin.server_address[1]
        threading.Thread(target=admin.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as playwright:
                try:
                    browser = playwright.chromium.launch(
                        channel="chrome",
                        headless=True,
                        args=["--no-sandbox", "--disable-dev-shm-usage"],
                    )
                except Exception:
                    browser = playwright.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
                page = browser.new_page()
                page.goto(f"http://127.0.0.1:{front_port}/", wait_until="domcontentloaded")
                page.locator("#email").fill(email)
                page.locator("#password").fill("correct-horse")
                # A code from before the browser starts can be outside the gate's
                # ±30s window once Chromium has finished launching.
                current = totp_code(secret, int(__import__("time").time()))
                wrong = "000000" if current != "000000" else "111111"
                page.locator("#totp").fill(wrong)
                page.locator("#submit").click()
                page.locator("#status").get_by_text(BAD_CODE).wait_for(timeout=10000)
                self.assertTrue(page.locator("#signin").is_visible())
                page.locator("#totp").fill(totp_code(secret, int(__import__("time").time())))
                page.locator("#submit").click()
                try:
                    page.locator("#message").wait_for(timeout=10000)
                except Exception as exc:
                    status = page.locator("#status").inner_text()
                    raise AssertionError(f"chat did not open; sign-in status: {status}") from exc
                page.locator("#message").fill("hello")
                page.locator("button[type=submit]").click()
                page.get_by_text("Stored reply").wait_for(timeout=10000)
                page.goto(f"http://127.0.0.1:{admin_port}/admin", wait_until="domcontentloaded")
                page.locator("#upn").wait_for(timeout=10000)
                admin_modes = page.locator("#smtp-security option").evaluate_all("nodes => nodes.map(node => node.value)")
                self.assertEqual(admin_modes, ["starttls", "ssl", "none"])
                self.assertTrue(page.locator("#smtp-tls-verify").is_checked())
                wizard = Path(__file__).resolve().parents[1] / "share" / "wizard" / "index.html"
                page.goto(wizard.as_uri(), wait_until="domcontentloaded")
                page.evaluate("document.getElementById('step-security').hidden = false")
                page.locator('input[name="alerts"][value="smtp"]').check()
                self.assertTrue(page.locator("#smtp-tls-verify").is_checked())
                page.locator("#smtp-security").select_option("none")
                self.assertEqual(page.locator("#smtp-security").input_value(), "none")
                page.evaluate("document.getElementById('step-review').hidden = false")
                page.locator("#reset-volumes").check()
                self.assertTrue(page.locator("#reset-volumes").is_checked())
                self.assertIn("wingman_*", page.locator("#volume-note").inner_text())
                page.evaluate("document.getElementById('step-progress').hidden = false")
                page.evaluate(
                    """() => window.wingmanShowFailure({
                      error: "Docker volumes from an earlier install are still here. Choose reset or enter the previous admin password.",
                      failure: {
                        choice: "volumes",
                        why: "Choose reset to delete localdesk_* and wingman_* volumes, or enter the previous database password and the previous admin password."
                      }
                    })"""
                )
                self.assertIn("still waiting on port 8790", page.locator("#wizard-waiting").inner_text())
                self.assertIn("previous admin password", page.locator("#volume-choice-text").inner_text())
                page.locator("#volume-keep").click()
                self.assertTrue(page.locator("#restore-postgres").is_visible())
                self.assertTrue(page.locator("#restore-admin").is_visible())
                self.assertIn("start empty", page.locator("#volume-reset").inner_text())
                browser.close()
        finally:
            if previous_allow is None:
                os.environ.pop("WINGMAN_ADMIN_ALLOWLIST", None)
            else:
                os.environ["WINGMAN_ADMIN_ALLOWLIST"] = previous_allow
            front.shutdown()
            front.server_close()
            upstream.shutdown()
            upstream.server_close()
            admin.shutdown()
            admin.server_close()


if __name__ == "__main__":
    unittest.main()
