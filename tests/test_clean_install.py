"""Blank-guest install gaps: locked wheels, pip, and one-unit uninstall."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from lib.setup import ensure_scanner_wheelhouse, wheelhouse_failure
from lib.skillspector import WheelhouseError, require_locked_wheelhouse, stage_locked_wheelhouse
from lib.units import stop_units

ROOT = Path(__file__).resolve().parents[1]


class WheelhouseInstallTests(unittest.TestCase):
    def test_pip_is_a_package_dependency_because_staging_runs_it(self) -> None:
        control = (ROOT / "packaging" / "build-deb.sh").read_text()
        depends = control[control.index("Depends:") : control.index("Replaces:")]
        self.assertIn("python3-pip", depends)
        fetch = (ROOT / "lib" / "skillspector.py").read_text().split("def _fetch_locked_wheel", 1)[1].split("def _fetch_bytes", 1)[0]
        self.assertIn('"-m"', fetch)
        self.assertIn('"pip"', fetch)
        self.assertIn('"download"', fetch)

    def test_e2e_stages_the_wheelhouse_before_the_package_build(self) -> None:
        script = (ROOT / "tests" / "e2e_deb.sh").read_text()
        preflight = script.index("preflight_skillspector_wheelhouse.sh")
        populate = script.index("ci_populate_skillspector_wheels.sh")
        build = script.index("packaging/build-deb.sh")
        wizard = script.index("e2e_wizard.py")
        self.assertLess(preflight, populate)
        self.assertLess(populate, build)
        self.assertLess(build, wizard)
        self.assertIn("wingman uninstall --yes --purge", script)
        purge = script.index("apt-get purge -y wingman")
        self.assertLess(script.index("uninstall --yes --purge"), purge)
        self.assertIn("/opt/wingman", script[purge:])
        self.assertIn("/usr/bin/wingman", script[purge:])
        self.assertIn("Docker volumes", script[purge:])

    def test_a_missing_wheelhouse_stops_before_the_image_build(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            supply = base / "supply"
            supply.mkdir()
            lock = json.loads((ROOT / "supply" / "skillspector.lock.json").read_text())
            (supply / "skillspector.lock.json").write_text(json.dumps(lock))
            (supply / "wheels").mkdir()
            notes: list[str] = []
            with self.assertRaises(RuntimeError) as raised:
                ensure_scanner_wheelhouse(base, {"e2e": True}, notes.append)
            self.assertIn("scanner image was not built", str(raised.exception))
            self.assertIn("python3-pip", str(raised.exception))
            self.assertIn("missing=66", str(raised.exception))
            self.assertEqual(notes, [])
            with self.assertRaises(WheelhouseError) as blocked:
                require_locked_wheelhouse(supply / "wheels", lock)
            self.assertIn("missing=66", str(blocked.exception))

    def test_a_failed_stage_is_a_wizard_error_and_a_good_stage_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            supply = base / "supply"
            supply.mkdir()
            import hashlib

            payload = b"wheel-bytes"
            lock = {
                "wheels": [
                    {
                        "name": "sample",
                        "version": "1",
                        "filename": "sample-1-py3-none-any.whl",
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                ]
            }
            (supply / "skillspector.lock.json").write_text(json.dumps(lock))
            (supply / "skillspector.pin").write_text("{}\n")
            (supply / "wheels").mkdir()

            def broken() -> None:
                raise subprocess.CalledProcessError(1, ["python3", "-m", "pip", "download"])

            notes: list[str] = []
            with self.assertRaises(RuntimeError) as raised:
                ensure_scanner_wheelhouse(base, {}, notes.append, stage=broken)
            self.assertIn("python3-pip", str(raised.exception))
            self.assertIn("scanner image was not built", str(raised.exception))
            self.assertTrue(notes)

            def stage() -> None:
                folder = stage_locked_wheelhouse(base, fetch=lambda _item: payload)
                self.assertEqual(folder, supply / "wheels")

            ensure_scanner_wheelhouse(base, {}, notes.append, stage=stage)
        self.assertIn("python3-pip", wheelhouse_failure(OSError("No module named pip")))


class UninstallUnitTests(unittest.TestCase):
    def test_a_missing_unit_does_not_stop_the_others(self) -> None:
        calls: list[list[str]] = []

        def run(argv, check=False, **_kwargs):
            self.assertFalse(check)
            calls.append(list(argv))
            if argv[-1] == "wingman-admin-agent.service":
                return subprocess.CompletedProcess(argv, 1, "", "Failed to disable unit: Unit file wingman-admin-agent.service does not exist.")
            return subprocess.CompletedProcess(argv, 0, "", "")

        names = ["wingman-admin-agent.service", "wingman-security.service", "wingman-backup.timer"]
        stop_units(names, run)
        stopped = [argv[-1] for argv in calls if argv[1] == "stop"]
        disabled = [argv[-1] for argv in calls if argv[1] == "disable"]
        self.assertEqual(stopped, names)
        self.assertEqual(disabled, names)
        self.assertEqual(calls[0], ["systemctl", "stop", "wingman-admin-agent.service"])
        self.assertEqual(calls[-1], ["systemctl", "disable", "wingman-backup.timer"])


if __name__ == "__main__":
    unittest.main()
