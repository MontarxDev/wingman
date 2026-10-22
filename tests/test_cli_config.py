import argparse
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import cli


class CliConfigTests(unittest.TestCase):
    def test_config_file_calls_the_shared_installer(self):
        seen = {}

        def fake_apply(raw, log=None):
            del log
            seen["raw"] = raw
            return {
                "url": "http://10.0.0.5",
                "admin_email": raw["admin_email"],
                "credentials_file": "/etc/localdesk/admin-credentials",
                "domain_help": "Create a DNS A record.",
            }

        original = cli.setup.apply
        original_euid = cli.os.geteuid
        original_state = cli.setup.STATE
        cli.setup.apply = fake_apply
        cli.os.geteuid = lambda: 0
        cli.setup.STATE = Path("/tmp") / f"localdesk-cli-{os.getpid()}"
        cli.setup.STATE.mkdir()
        path = Path("/tmp") / f"localdesk-answers-{os.getpid()}.json"
        path.write_text(
            json.dumps(
                {
                    "org_name": "Example University",
                    "admin_email": "admin@example.edu",
                    "auth": "later",
                    "groups": ["staff"],
                    "model": "qwen2.5:0.5b",
                }
            )
        )
        try:
            cli.cmd_install(argparse.Namespace(config=str(path)))
        finally:
            cli.setup.apply = original
            cli.os.geteuid = original_euid
            cli.setup.STATE = original_state
            path.unlink(missing_ok=True)
        self.assertEqual(seen["raw"]["org_name"], "Example University")
        self.assertEqual(seen["raw"]["auth"], "later")


if __name__ == "__main__":
    unittest.main()
