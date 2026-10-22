import json
import os
import socket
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
        self.tmp = Path("/tmp") / f"wingman-wizard-{os.getpid()}"
        self.tmp.mkdir(parents=True, exist_ok=True)
        (self.tmp / "setup-code").write_text("testcode\n")
        os.chmod(self.tmp / "setup-code", 0o600)
        wizard.STATE_DIR = self.tmp
        setup.STATE = self.tmp
        os.environ["WINGMAN_SETUP_EXIT_DELAY"] = "30"
        os.environ["WINGMAN_NO_BROWSER"] = "1"
        self.seen = {}

        def fake_apply(raw, log):
            log("install started")
            self.seen["raw"] = raw
            return {
                "url": "http://10.0.0.8",
                "ip": "10.0.0.8",
                "admin_email": raw.get("admin_email", ""),
                "credentials_file": "/etc/wingman/admin-credentials",
                "shared_dir": "/srv/wingman/shared",
                "domain_help": "Point DNS at 10.0.0.8, then run sudo wingman domain.",
            }

        self.original = wizard.setup.apply
        wizard.setup.apply = fake_apply
        self.original_stop = wizard.stop_setup_listener
        wizard.stop_setup_listener = lambda *args, **kwargs: None
        self.thread = threading.Thread(
            target=lambda: wizard.serve("setup", host="127.0.0.1", port=PORT),
            daemon=True,
        )
        self.thread.start()
        self._wait_for_port()

    def tearDown(self):
        wizard.setup.apply = self.original
        wizard.stop_setup_listener = self.original_stop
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
        self.assertIn("many people send messages at the same time", html)
        self.assertIn('name="engine"', html)
        status, _, _ = self._request("GET", "/api/state")
        self.assertEqual(status, 401)
        status, body, _ = self._request("POST", "/api/session", {"code": "nope"})
        self.assertEqual(status, 401)
        self.assertIn("does not match", body)
        status, _, headers = self._request("POST", "/api/session", {"code": "testcode"})
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.assertTrue(cookie.startswith("wingman_setup="))
        status, body, _ = self._request("GET", "/api/state", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("recommended_model", body)
        status, _, _ = self._request("GET", "/api/guide")
        self.assertEqual(status, 401)
        status, body, _ = self._request("GET", "/api/guide", cookie=cookie)
        self.assertEqual(status, 200)
        guide = json.loads(body)
        ids = {topic["id"] for topic in guide["topics"]}
        self.assertIn("engine", ids)
        self.assertIn("docling", ids)
        topic = next(item for item in guide["topics"] if item["id"] == "engine")
        self.assertTrue(topic["what"] and topic["when"] and topic["tip"] and topic["more"])
        self.assertIn('data-guide="engine"', html)
        self.assertIn("fillGuides", html)
        self.assertIn("Learn more", html)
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


class SetupPortTests(unittest.TestCase):
    def tearDown(self):
        os.environ.pop("WINGMAN_SETUP_PORT", None)

    def test_default_port_is_8790(self):
        os.environ.pop("WINGMAN_SETUP_PORT", None)
        self.assertEqual(setup.setup_port(), 8790)

    def test_port_comes_from_the_environment(self):
        os.environ["WINGMAN_SETUP_PORT"] = "8791"
        self.assertEqual(setup.setup_port(), 8791)
        os.environ["WINGMAN_SETUP_PORT"] = "0"
        with self.assertRaises(SystemExit):
            setup.setup_port()
        os.environ["WINGMAN_SETUP_PORT"] = "nope"
        with self.assertRaises(SystemExit) as caught:
            setup.setup_port()
        self.assertIn("WINGMAN_SETUP_PORT", str(caught.exception))

    def test_busy_port_stops_with_a_clear_message(self):
        held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = held.getsockname()[1]
        state = Path("/tmp") / f"wingman-busy-{os.getpid()}"
        state.mkdir(parents=True, exist_ok=True)
        previous = wizard.STATE_DIR
        wizard.STATE_DIR = state
        os.environ["WINGMAN_NO_BROWSER"] = "1"
        try:
            with self.assertRaises(SystemExit) as caught:
                wizard.serve("setup", host="127.0.0.1", port=port)
            message = str(caught.exception)
            self.assertIn(str(port), message)
            self.assertIn("already in use", message)
            self.assertIn("WINGMAN_SETUP_PORT", message)
        finally:
            wizard.STATE_DIR = previous
            held.close()


if __name__ == "__main__":
    unittest.main()
