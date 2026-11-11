"""Blank-guest install gaps: locked wheels, pip, and one-unit uninstall."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from lib.setup import ensure_scanner_wheelhouse, wheelhouse_failure
from lib.skillspector import WheelhouseError, assert_packaged_wheelhouse, require_locked_wheelhouse, stage_locked_wheelhouse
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
        self.assertIn("WINGMAN_FORBID_WHEEL_FETCH=1", script)
        bundled = script.index("Using the bundled SkillSpector wheelhouse. Wheels were not downloaded.")
        self.assertLess(wizard, bundled)
        self.assertLess(bundled, script.index("wingman uninstall --yes --purge"))
        self.assertIn("wingman uninstall --yes --purge", script)
        purge = script.index("apt-get purge -y wingman")
        self.assertLess(script.index("uninstall --yes --purge"), purge)
        self.assertIn("/opt/wingman", script[purge:])
        self.assertIn("/usr/bin/wingman", script[purge:])
        self.assertIn("Docker volumes", script[purge:])
        self.assertLess(script.rindex("find /etc/systemd/system"), script.rindex("cleanup_e2e_venv"))
        self.assertIn("/var/lib/wingman/recovery/env", script[purge:])
        self.assertLess(purge, script.index("recovery env missing after purge"))
        self.assertEqual(script.count("tests/e2e_wizard.py"), 2)
        self.assertEqual(script.count("tests/permissions.py"), 2)
        self.assertLess(script.index("recovery env missing after purge"), script.rindex("tests/e2e_wizard.py"))
        self.assertIn("trap cleanup_e2e_venv EXIT", script)
        self.assertIn("rm -rf /opt/wingman-e2e-venv", script)
        hold = script.index('if [[ "${WINGMAN_E2E_HOLD_BEFORE_PURGE:-}" == "1" ]]; then')
        self.assertIn("/run/wingman-e2e-continue", script)
        self.assertLess(script.index("End-to-end install passed."), hold)
        self.assertLess(hold, script.index("wingman uninstall --yes --purge"))

    def test_an_unreadable_install_says_to_use_sudo_instead_of_a_traceback(self) -> None:
        launcher = (ROOT / "bin" / "wingman").read_text()
        self.assertLess(
            launcher.index("wingman needs root or the LocalDesk-Admins/Wingman admin group"),
            launcher.index("exec python3 -P -m lib.cli"),
        )
        with tempfile.TemporaryDirectory() as raw:
            blocked = Path(raw) / "opt" / "wingman"
            (blocked / "lib").mkdir(parents=True)
            (blocked / "lib" / "setup.py").write_text("secret = 'not-for-this-test'\n")
            script = launcher.replace('ROOT="/opt/wingman"', f'ROOT="{blocked}"', 1)
            path = Path(raw) / "wingman"
            path.write_text(script)
            path.chmod(0o755)
            blocked.chmod(0)
            try:
                completed = subprocess.run(["bash", str(path), "version"], capture_output=True, text=True, check=False)
            finally:
                blocked.chmod(0o755)
        self.assertEqual(completed.returncode, 1)
        self.assertIn("run sudo wingman", completed.stderr)
        self.assertNotIn("No module named", completed.stderr + completed.stdout)
        self.assertNotIn("Traceback", completed.stderr + completed.stdout)

    def test_a_missing_install_tree_does_not_report_a_missing_module(self) -> None:
        launcher = (ROOT / "bin" / "wingman").read_text()
        with tempfile.TemporaryDirectory() as raw:
            usr = Path(raw) / "usr" / "bin"
            usr.mkdir(parents=True)
            script = launcher.replace('ROOT="/opt/wingman"', 'ROOT="/opt/wingman-not-installed"', 1)
            path = usr / "wingman"
            path.write_text(script)
            path.chmod(0o755)
            completed = subprocess.run(["bash", str(path), "version"], capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 1)
        self.assertIn("run sudo wingman", completed.stderr)
        self.assertNotIn("No module named", completed.stderr + completed.stdout)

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

    def test_build_refuses_a_bad_wheelhouse_and_install_uses_a_good_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            supply = base / "supply"
            wheels = supply / "wheels"
            wheels.mkdir(parents=True)
            payload = b"wheel-bytes"
            import hashlib

            digest = hashlib.sha256(payload).hexdigest()
            filename = "sample-1-py3-none-any.whl"
            lock = {"wheels": [{"name": "sample", "version": "1", "filename": filename, "sha256": digest}]}
            (supply / "skillspector.lock.json").write_text(json.dumps(lock))
            wheels.rmdir()
            with self.assertRaises(SystemExit) as absent:
                assert_packaged_wheelhouse(base)
            self.assertIn("wheelhouse is missing", str(absent.exception))
            wheels.mkdir()
            with self.assertRaises(SystemExit) as missing:
                assert_packaged_wheelhouse(base)
            self.assertIn("missing=1", str(missing.exception))
            (wheels / filename).write_bytes(payload)
            (wheels / "extra-1-py3-none-any.whl").write_bytes(b"extra")
            with self.assertRaises(SystemExit) as extra:
                assert_packaged_wheelhouse(base)
            self.assertIn("extra=1", str(extra.exception))
            (wheels / "extra-1-py3-none-any.whl").unlink()
            (wheels / filename).write_bytes(b"not-the-wheel")
            with self.assertRaises(SystemExit) as bad:
                assert_packaged_wheelhouse(base)
            self.assertIn("does not match", str(bad.exception))
            (wheels / filename).write_bytes(payload)
            assert_packaged_wheelhouse(base)

            calls: list[str] = []
            notes: list[str] = []
            ensure_scanner_wheelhouse(base, {"e2e": True}, notes.append, stage=lambda: calls.append("fetch"))
            self.assertEqual(calls, [])
            self.assertIn("Using the bundled SkillSpector wheelhouse. Wheels were not downloaded.", notes)
            (wheels / filename).write_bytes(b"tampered")
            with self.assertRaises(RuntimeError) as closed:
                ensure_scanner_wheelhouse(base, {}, notes.append, stage=lambda: calls.append("fetch"))
            self.assertEqual(calls, [])
            self.assertIn("were not downloaded", str(closed.exception))
            self.assertIn("does not match", str(closed.exception))
        assert_packaged_wheelhouse(ROOT)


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
