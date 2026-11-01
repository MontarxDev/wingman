"""Offline image wheels, the buildx fallback, and egress rollback."""

import os
import stat
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class WheelCommandTests(unittest.TestCase):
    def test_download_targets_cpython_312_and_buildx_names_the_privilege(self):
        from lib.image_wheels import CODE_RUNNER_REQUIREMENTS, buildx_host_argv, download_command, ensure_wheels

        command = download_command(["python3", "-m", "pip"], Path("/tmp/wheels"), ["defusedxml==0.7.1"])
        self.assertIn("--only-binary=:all:", command)
        self.assertIn("--python-version", command)
        self.assertEqual(command[command.index("--python-version") + 1], "312")
        self.assertIn("--platform", command)
        self.assertIn("defusedxml==0.7.1", command)
        argv = buildx_host_argv(Path("sandbox/Dockerfile"), Path("sandbox"), "wingman-code-runner:1.0.1")
        self.assertEqual(
            argv[:8],
            ["docker", "buildx", "build", "--network", "host", "--allow", "network.host", "--load"],
        )
        calls = []

        def run(cmd, check=False):
            del check
            calls.append(list(cmd))

            class Done:
                returncode = 0

            return Done()

        folder = Path("/tmp") / f"wingman-wheels-{os.getpid()}"
        folder.mkdir()
        try:
            ensure_wheels(folder, list(CODE_RUNNER_REQUIREMENTS), "stamp", run=run)
        finally:
            for path in folder.glob("*"):
                path.unlink()
            folder.rmdir()
        self.assertEqual(calls[0][1:4], ["-m", "pip", "download"])
        for req in CODE_RUNNER_REQUIREMENTS:
            self.assertIn(req, calls[0])
        dockerfile = (ROOT / "sandbox" / "Dockerfile").read_text()
        for req in CODE_RUNNER_REQUIREMENTS:
            self.assertIn(req, dockerfile)


class UnitPathTests(unittest.TestCase):
    def test_units_follow_the_tree_that_bin_wingman_would_use(self):
        launcher = (ROOT / "bin" / "wingman").read_text()
        self.assertIn('/opt/wingman', launcher)
        self.assertIn('lib/setup.py', launcher)
        rendered = subprocess.run(
            [
                "bash",
                "-c",
                "source scripts/host_setup.sh; wingman_render_unit supply/host/wingman-egress-proxy.service /home/dev/checkout",
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        self.assertIn("ExecStart=/usr/bin/python3 /home/dev/checkout/scripts/egress_proxy.py", rendered.stdout)
        self.assertNotIn("ExecStart=/usr/bin/python3 /opt/wingman/scripts/egress_proxy.py", rendered.stdout)
        egress = (ROOT / "scripts" / "egress.sh").read_text()
        self.assertIn("path.conf", egress)
        self.assertIn("ExecStart=/usr/bin/python3 ${proxy}", egress)
        self.assertLess(egress.index("trap on_exit EXIT"), egress.index("iptables -A WINGMAN-EGRESS -j DROP"))
        self.assertLess(egress.index("iptables -A WINGMAN-EGRESS -j DROP"), egress.index("egress_ok=1"))


class RollbackTests(unittest.TestCase):
    def test_failure_removes_the_drop_chain(self):
        folder = Path("/tmp") / f"wingman-iptables-{os.getpid()}"
        folder.mkdir()
        log = folder / "log"
        iptables = folder / "iptables"
        iptables.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$LOG\"\nexit 1\n")
        iptables.chmod(iptables.stat().st_mode | stat.S_IXUSR)
        env = os.environ.copy()
        env.update(
            {
                "WINGMAN_EGRESS_LIB": "1",
                "WINGMAN_IPTABLES": str(iptables),
                "LOG": str(log),
                "BASH_ENV": "",
            }
        )
        completed = subprocess.run(
            ["bash", "-c", "source scripts/egress.sh; rollback_wingman_egress"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        text = log.read_text()
        self.assertIn("-D DOCKER-USER -j WINGMAN-EGRESS", text)
        self.assertIn("-F WINGMAN-EGRESS", text)
        self.assertIn("-X WINGMAN-EGRESS", text)
        self.assertIn("-t nat -F WINGMAN-EGRESS", text)
        self.assertIn("-t nat -D PREROUTING -p tcp -m addrtype ! --dst-type LOCAL -j WINGMAN-EGRESS", text)


if __name__ == "__main__":
    unittest.main()
