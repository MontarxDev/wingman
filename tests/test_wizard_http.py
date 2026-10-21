import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import setup, wizard

PORT = 8877


class WizardHttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path("/tmp") / f"localdesk-wizard-{os.getpid()}"
        self.tmp.mkdir(parents=True, exist_ok=True)
        (self.tmp / "setup-code").write_text("testcode\n")
        os.chmod(self.tmp / "setup-code", 0o600)
        wizard.STATE_DIR = self.tmp
        setup.STATE = self.tmp
        os.environ["LOCALDESK_SETUP_EXIT_DELAY"] = "30"
        os.environ["LOCALDESK_NO_BROWSER"] = "1"
        self.seen = {}

        def fake_apply(raw, log):
            log("install started")
            self.seen["raw"] = raw
            return {
                "url": "http://10.0.0.8",
                "ip": "10.0.0.8",
                "admin_email": raw.get("admin_email", ""),
                "credentials_file": "/etc/localdesk/admin-credentials",
                "shared_dir": "/srv/localdesk/shared",
                "domain_help": "Point DNS at 10.0.0.8, then run sudo localdesk domain.",
            }

        self.original = wizard.setup.apply
        wizard.setup.apply = fake_apply
        self.thread = threading.Thread(
            target=lambda: wizard.serve("setup", host="127.0.0.1", port=PORT),
            daemon=True,
        )
        self.thread.start()
        self._wait_for_port()

    def tearDown(self):
        wizard.setup.apply = self.original
        urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/meta", timeout=2).close()

    def _wait_for_port(self):
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/meta", timeout=1).close()
                return
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(0.05)
        self.fail("wizard did not start")

    def _request(self, method, path, payload=None, cookie=""):
        data = None if payload is None else json.dumps(payload).encode()
        headers = {}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        request = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                body = response.read().decode()
                return response.status, body, response.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(), exc.headers

    def test_code_gates_install(self):
        page, html, _ = self._request("GET", "/setup")
        self.assertEqual(page, 200)
        self.assertIn("Enter the setup code", html)
        status, _, _ = self._request("GET", "/api/state")
        self.assertEqual(status, 401)
        status, body, _ = self._request("POST", "/api/session", {"code": "nope"})
        self.assertEqual(status, 401)
        self.assertIn("does not match", body)
        status, _, headers = self._request("POST", "/api/session", {"code": "testcode"})
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.assertTrue(cookie.startswith("localdesk_setup="))
        status, body, _ = self._request("GET", "/api/state", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("recommended_model", body)
        status, _, _ = self._request(
            "POST",
            "/api/install",
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "later",
                "groups": ["staff"],
                "model": "qwen2.5:0.5b",
            },
            cookie=cookie,
        )
        self.assertEqual(status, 202)
        deadline = time.time() + 5
        progress = {}
        while time.time() < deadline:
            status, body, _ = self._request("GET", "/api/progress", cookie=cookie)
            self.assertEqual(status, 200)
            progress = json.loads(body)
            if progress.get("done"):
                break
            time.sleep(0.05)
        self.assertTrue(progress.get("done"))
        self.assertEqual(progress["result"]["url"], "http://10.0.0.8")
        self.assertEqual(self.seen["raw"]["admin_email"], "admin@example.edu")
        self.assertIn("install started", progress["lines"])


if __name__ == "__main__":
    unittest.main()
