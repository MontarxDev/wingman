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

    def test_a_non_312_host_gets_its_own_tag_and_an_sdist_fallback(self):
        from lib.image_wheels import download_command, ensure_wheels, python_tag, wheel_supports
        from lib.skillspector import stage_skillspector_wheel

        self.assertEqual(python_tag((3, 14)), "cp314")
        self.assertEqual(python_tag((3, 10)), "cp310")
        host = download_command(["python3", "-m", "pip"], Path("/tmp/host"), ["pyyaml>=6.0.1"], python_tag="cp314")
        self.assertEqual(host[host.index("--python-version") + 1], "314")
        self.assertIn("cp314", host)
        self.assertIn("--only-binary=:all:", host)
        self.assertNotIn("cp312", host)
        image = download_command(["python3", "-m", "pip"], Path("/tmp/image"), ["pyyaml>=6.0.1"])
        self.assertIn("cp312", image)
        self.assertNotIn("cp314", image)
        self.assertFalse(wheel_supports("pyyaml-6.0.3-cp312-cp312-manylinux_2_17_x86_64.whl", "cp314"))
        self.assertTrue(wheel_supports("pyyaml-6.0.3-cp314-cp314-manylinux_2_17_x86_64.whl", "cp314"))
        self.assertTrue(wheel_supports("pyyaml-6.0.3-py3-none-any.whl", "cp314"))
        self.assertTrue(wheel_supports("PyYAML-6.0.3.tar.gz", "cp314"))
        self.assertTrue(wheel_supports("yara_python-4.5.4-cp310-abi3-manylinux_2_17_x86_64.whl", "cp314"))
        self.assertFalse(wheel_supports("uuid_utils-0.19.0-cp314-abi3-manylinux_2_17_x86_64.whl", "cp312"))
        for name in ("regex", "numpy", "pydantic_core", "tiktoken", "orjson", "zstandard"):
            self.assertFalse(wheel_supports(f"{name}-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl", "cp314"))

        calls = []

        def run(cmd, check=False):
            del check
            calls.append(list(cmd))
            # A cp314 host has no yara-python wheel. The binary-only host
            # download fails. The unrestricted download is allowed to fetch
            # the sdist, and pip wheel builds it.
            binary_only = "--only-binary=:all:" in cmd
            cross = "--python-version" in cmd

            class Done:
                returncode = 1 if binary_only and not cross else 0

            if "download" in cmd and not binary_only:
                dest = Path(cmd[cmd.index("--dest") + 1])
                (dest / "yara-python-4.5.4.tar.gz").write_bytes(b"sdist")
            return Done()

        folder = Path("/tmp") / f"wingman-host-wheels-{os.getpid()}"
        try:
            ensure_wheels(folder, ["yara-python>=4.5.0"], "stamp", run=run, python_tag="cp314", allow_sdist=True)
            self.assertIn("--only-binary=:all:", calls[0])
            self.assertNotIn("--python-version", calls[0])
            self.assertNotIn("--platform", calls[0])
            self.assertNotIn("--only-binary=:all:", calls[1])
            self.assertNotIn("--python-version", calls[1])
            self.assertNotIn("--platform", calls[1])
            self.assertNotIn("--abi", calls[1])
            self.assertIn("yara-python>=4.5.0", calls[1])
            self.assertIn("wheel", calls[2])
            self.assertIn("--no-deps", calls[2])
            self.assertTrue(any(part.endswith("yara-python-4.5.4.tar.gz") for part in calls[2]))
            root = Path("/tmp") / f"wingman-stage-{os.getpid()}"
            supply = root / "supply"
            supply.mkdir(parents=True)
            payload = b"wheel-bytes"
            digest = __import__("hashlib").sha256(payload).hexdigest()
            (supply / "skillspector.pin").write_text(
                __import__("json").dumps(
                    {"wheel": "skillspector-2.13.0-py3-none-any.whl", "sha256": digest, "url": "https://example.invalid/wheel"}
                )
            )
            calls.clear()

            def opener(url):
                del url
                return payload

            staged = stage_skillspector_wheel(root, opener=opener, host_tag="cp314", wheel_run=run)
        finally:
            import shutil

            shutil.rmtree(folder, ignore_errors=True)
            shutil.rmtree(Path("/tmp") / f"wingman-stage-{os.getpid()}", ignore_errors=True)
        self.assertEqual(staged.parent.name, "host-wheels")
        self.assertTrue(str(staged).endswith("skillspector-2.13.0-py3-none-any.whl"))
        image_cmds = [cmd for cmd in calls if "/supply/wheels" in " ".join(cmd) and "host-wheels" not in " ".join(cmd)]
        host_cmds = [cmd for cmd in calls if "host-wheels" in " ".join(cmd)]
        self.assertTrue(image_cmds)
        self.assertTrue(host_cmds)
        self.assertIn("cp312", image_cmds[0])
        self.assertIn("--python-version", image_cmds[0])
        self.assertNotIn("cp314", image_cmds[0])
        self.assertNotIn("--python-version", host_cmds[0])
        self.assertNotIn("--platform", host_cmds[0])
        self.assertNotIn("cp312", host_cmds[0])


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
        self.assertNotIn("iptables -A WINGMAN-EGRESS -j DROP\n", egress)
        self.assertIn("-i 'br-+' -j DROP", egress)
        self.assertLess(egress.index("trap on_exit EXIT"), egress.rindex("\nwingman_install_egress_filter\n"))
        self.assertLess(egress.index("-i 'br-+' -j DROP"), egress.index("egress_ok=1"))
        self.assertLess(egress.index("-j WINGMAN-EGRESS"), egress.index("-j WINGMAN-PUBLISH"))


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
        self.assertIn("-D INPUT -s 172.30.80.0/24 -p tcp --dport 15080 -j ACCEPT", text)
        self.assertIn("-D DOCKER-USER -j WINGMAN-EGRESS", text)
        self.assertIn("-F WINGMAN-EGRESS", text)
        self.assertIn("-X WINGMAN-EGRESS", text)
        self.assertIn("-t nat -F WINGMAN-EGRESS", text)
        self.assertIn("-t nat -D PREROUTING -p tcp -m addrtype ! --dst-type LOCAL -j WINGMAN-EGRESS", text)
        self.assertIn("WINGMAN_EGRESS_ROLLBACK", (ROOT / "lib" / "setup.py").read_text())
        self.assertIn("WINGMAN_EGRESS_ROLLBACK", (ROOT / "lib" / "cli.py").read_text())


if __name__ == "__main__":
    unittest.main()
