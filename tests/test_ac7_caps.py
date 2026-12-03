"""AC-7 guest caps and the image fetch gate, without booting a guest."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VM = ROOT / "tests" / "ac7" / "vm.sh"
FETCH = ROOT / "tests" / "ac7" / "fetch_images.sh"


class GuestCapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self, smp: str, mem: str, *args: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["HOME"] = self.home
        env["AC7_SMP"] = smp
        env["AC7_MEM_MB"] = mem
        return subprocess.run(
            ["bash", str(VM), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_a_guest_over_2_vcpu_or_6g_is_refused_before_qemu(self) -> None:
        wide = self._run("4", "6144", "base", "debian13")
        self.assertEqual(wide.returncode, 1)
        self.assertIn("refusing guest smp=4: cap is 2 vCPU", wide.stderr)
        self.assertNotIn("qemu is missing", wide.stderr)

        tall = self._run("2", "8192", "base", "debian13")
        self.assertEqual(tall.returncode, 1)
        self.assertIn("refusing guest memory 8192 MB: cap is 6144 MB (6G)", tall.stderr)
        self.assertNotIn("qemu is missing", tall.stderr)

        small = self._run("2", "512", "test", "ubuntu2404", "a.deb", "ab", "tests.tgz")
        self.assertEqual(small.returncode, 1)
        self.assertIn("refusing guest memory 512 MB", small.stderr)

        zero = self._run("0", "6144", "scan", "debian13", "a.deb", "ab", "tests.tgz")
        self.assertEqual(zero.returncode, 1)
        self.assertIn("refusing guest smp=0", zero.stderr)

        words = self._run("two", "6144", "base", "debian13")
        self.assertEqual(words.returncode, 1)
        self.assertIn("must be integers", words.stderr)

    def test_the_default_cap_and_a_smaller_guest_are_allowed(self) -> None:
        default = self._run("2", "6144", "base", "debian13")
        self.assertEqual(default.returncode, 1)
        self.assertIn("qemu is missing", default.stderr)
        self.assertNotIn("refusing guest", default.stderr)

        quieter = self._run("1", "4096", "base", "mint223")
        self.assertEqual(quieter.returncode, 1)
        self.assertIn("qemu is missing", quieter.stderr)
        self.assertNotIn("refusing guest", quieter.stderr)

    def test_cleanup_still_runs_when_the_cap_would_refuse_a_boot(self) -> None:
        result = self._run("4", "8192", "cleanup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("refusing guest", result.stderr)

    def test_fetch_refuses_unless_the_host_is_omarchy_and_the_user_is_davis(self) -> None:
        env = os.environ.copy()
        env["HOME"] = self.home
        env["AC7_DIR"] = str(Path(self.home) / "images")
        result = subprocess.run(
            ["bash", str(FETCH)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("refusing: hostname must be omarchy and the user must be davis", result.stderr)
        self.assertFalse((Path(self.home) / "images").exists())

    def test_the_debian_image_is_a_pinned_build_and_wheels_are_not_fetched(self) -> None:
        fetch = FETCH.read_text(encoding="utf-8")
        self.assertIn('DEBIAN_BUILD_ID="${DEBIAN_BUILD_ID:-20261103-2651}"', fetch)
        self.assertIn("cloud/trixie/${DEBIAN_BUILD_ID}", fetch)
        self.assertNotIn("cloud/trixie/latest", fetch)
        script = VM.read_text(encoding="utf-8")
        self.assertEqual(script.count("WINGMAN_FORBID_WHEEL_FETCH=1"), 2)
        self.assertIn('TIMEOUT="${AC7_TIMEOUT_SECONDS:-1140}"', script)


if __name__ == "__main__":
    unittest.main()
