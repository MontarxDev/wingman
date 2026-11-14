"""rc5 regressions: purge stop order, kept volumes, iptables, bcrypt, wizard failure."""

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.progress import InstallLog, plain_why
from lib.units import PURGE_UNIT_FILES, RecoveryRefused, _MAX_ENV_BYTES, _read_fd, _write_fd, legacy_recovery_bytes, remove_purge_files, unlink_legacy_recovery_env, write_volume_env
from lib.volumes import (
    DockerUnreadable,
    VolumeChoice,
    describe_kept_volumes,
    docker_missing_message,
    docker_volumes_unreadable_message,
    list_kept_volumes,
    load_kept_env,
    recheck_kept_volumes,
    reconcile_database,
    require_typed_delete,
    volume_reset_message,
    volume_status_message,
)
from lib.webui import WebUI, WebUIError, admin_password_update
from lib.wizard import WAITING_NOTE, setup_failure_message

ROOT = Path(__file__).resolve().parents[1]
DB_SECRET = "db-secret-rc5"
ADMIN_SECRET = "admin-secret-rc5"


def _load_apply_access():
    spec = importlib.util.spec_from_file_location("apply_access", ROOT / "scripts" / "apply_access.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class KeptVolumeReinstallTests(unittest.TestCase):
    def test_purge_then_reinstall_over_kept_volumes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            unit_dir = base / "etc" / "systemd" / "system"
            unit_dir.mkdir(parents=True)
            for name in PURGE_UNIT_FILES:
                (unit_dir / name).write_text("[Unit]\nDescription=kept for the stop check\n")
            env_dir = base / "etc" / "wingman"
            env_dir.mkdir(parents=True)
            env_text = f"POSTGRES_PASSWORD={DB_SECRET}\nWEBUI_ADMIN_PASSWORD={ADMIN_SECRET}\n"
            (env_dir / "env").write_text(env_text)
            os.chmod(env_dir / "env", 0o600)
            volume = base / "var" / "lib" / "docker" / "volumes" / "localdesk_pgdata"
            volume.mkdir(parents=True)
            (volume / "PG_VERSION").write_text("16\n")
            events = []

            def run(argv, check=False):
                del check
                unit = unit_dir / argv[-1]
                events.append((argv[1], argv[-1], unit.exists()))

            removed = remove_purge_files(base, run=run)
            self.assertEqual(events[0], ("stop", "wingman-admin-agent.service", True))
            self.assertEqual(events[1], ("disable", "wingman-admin-agent.service", True))
            self.assertIn(("stop", "wingman-job@.service", True), events)
            self.assertFalse((unit_dir / "wingman-admin-agent.service").exists())
            self.assertEqual(list(unit_dir.iterdir()), [])
            self.assertFalse(env_dir.exists())
            self.assertGreaterEqual(len(removed), 16)
            self.assertTrue((volume / "PG_VERSION").is_file())
            recovery = base / "var" / "lib" / "wingman-recovery" / "env"
            self.assertEqual(recovery.read_text(), env_text)
            self.assertEqual(stat.S_IMODE(recovery.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(recovery.parent.stat().st_mode), 0o700)

            loaded = load_kept_env(base / "etc" / "wingman", recovery=recovery)
            self.assertEqual(loaded["POSTGRES_PASSWORD"], DB_SECRET)
            self.assertEqual(loaded["WEBUI_ADMIN_PASSWORD"], ADMIN_SECRET)

            def refuse(names):
                raise AssertionError(names)

            kept = reconcile_database(loaded, ["localdesk_pgdata"], False, remove=refuse)
            self.assertEqual(kept["POSTGRES_PASSWORD"], DB_SECRET)
            self.assertEqual(kept["WEBUI_ADMIN_PASSWORD"], ADMIN_SECRET)
            argv, script = admin_password_update("admin@example.edu", kept["WEBUI_ADMIN_PASSWORD"])
            joined = "\n".join(argv) + "\n" + script
            self.assertIn("wingman_hash=$2", joined)
            self.assertIn("-f", argv)
            self.assertNotIn("-c", argv)
            self.assertIn(":'wingman_hash'", script)
            self.assertNotIn(ADMIN_SECRET, joined)
            self.assertNotIn(DB_SECRET, joined)
            self.assertNotIn("$apr1$", joined)

    def test_recovery_env_survives_uninstall_then_postrm_and_postrm_alone(self):
        env_text = f"POSTGRES_PASSWORD={DB_SECRET}\nWEBUI_ADMIN_PASSWORD={ADMIN_SECRET}\n"
        postrm = ROOT / "packaging" / "postrm"

        def run_postrm(base: Path) -> None:
            completed = subprocess.run(
                [
                    "sudo",
                    "-n",
                    "env",
                    "WINGMAN_TEST_MODE=1",
                    f"WINGMAN_PURGE_ROOT={base}",
                    "bash",
                    str(postrm),
                    "purge",
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)

        def assert_recovery(base: Path, *, root_owned: bool) -> None:
            recovery = base / "var" / "lib" / "wingman-recovery" / "env"
            body = subprocess.run(["sudo", "-n", "cat", str(recovery)], capture_output=True, text=True, check=False)
            self.assertEqual(body.returncode, 0, body.stderr)
            self.assertEqual(body.stdout, env_text)
            info = subprocess.run(
                ["sudo", "-n", "stat", "-c", "%a %u %g", str(recovery), str(recovery.parent)],
                capture_output=True,
                text=True,
                check=False,
            )
            file_mode, file_uid, file_gid = info.stdout.splitlines()[0].split()
            dir_mode, dir_uid, dir_gid = info.stdout.splitlines()[1].split()
            self.assertEqual(file_mode, "600")
            self.assertEqual(dir_mode, "700")
            if root_owned:
                self.assertEqual((file_uid, file_gid, dir_uid, dir_gid), ("0", "0", "0", "0"))
            self.assertFalse((base / "etc" / "wingman").exists())

        base = Path(tempfile.mkdtemp())
        try:
            env_dir = base / "etc" / "wingman"
            env_dir.mkdir(parents=True)
            (env_dir / "env").write_text(env_text)
            os.chmod(env_dir / "env", 0o600)
            remove_purge_files(base, run=lambda *args, **kwargs: None)
            self.assertFalse(env_dir.exists())
            run_postrm(base)
            assert_recovery(base, root_owned=False)
            loaded = load_kept_env(base / "etc" / "wingman", recovery=base / "var" / "lib" / "wingman-recovery" / "env")
            self.assertEqual(loaded["POSTGRES_PASSWORD"], DB_SECRET)
            self.assertEqual(loaded["WEBUI_ADMIN_PASSWORD"], ADMIN_SECRET)
        finally:
            subprocess.run(["sudo", "-n", "rm", "-rf", str(base)], check=False)

        base = Path(tempfile.mkdtemp())
        try:
            env_dir = base / "etc" / "wingman"
            env_dir.mkdir(parents=True)
            (env_dir / "env").write_text(env_text)
            os.chmod(env_dir / "env", 0o600)
            run_postrm(base)
            assert_recovery(base, root_owned=True)
        finally:
            subprocess.run(["sudo", "-n", "rm", "-rf", str(base)], check=False)

    def test_saved_settings_are_not_described_as_missing(self):
        names = ["localdesk_pgdata", "localdesk_webui"]
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text(f"POSTGRES_PASSWORD={DB_SECRET}\n")
            os.chmod(state / "env", 0o600)
            found = describe_kept_volumes(state, names)
            (state / "env").write_text("OTHER=1\n")
            missing = describe_kept_volumes(state, names)
        self.assertIn("Saved settings were found", found["message"])
        self.assertIn("is kept", found["message"])
        self.assertNotIn("No saved copy", found["message"])
        self.assertNotIn(DB_SECRET, found["message"])
        self.assertIn("No saved copy", missing["message"])
        self.assertEqual(missing["message"], volume_status_message(names, {}))
        self.assertNotIn("will not delete", missing["message"].lower())

    def test_delete_lists_the_volumes_and_waits_for_the_word_delete(self):
        names = ["localdesk_pgdata", "localdesk_webui"]
        with self.assertRaises(VolumeChoice) as caught:
            require_typed_delete(True, "", names)
        text = str(caught.exception)
        self.assertIn("localdesk_pgdata", text)
        self.assertIn("localdesk_webui", text)
        self.assertIn("Type delete", text)
        self.assertIn("--reset-volumes", text)
        removed = []
        require_typed_delete(True, "delete", names)
        reconcile_database(
            {"POSTGRES_PASSWORD": DB_SECRET},
            names,
            True,
            remove=removed.append,
            confirm_volumes=names,
        )
        self.assertEqual(removed, [names])

    def test_delete_uses_the_exact_list_and_docker_failures_differ(self):
        class Done:
            def __init__(self, stdout: str = "", returncode: int = 0):
                self.stdout = stdout
                self.returncode = returncode

        listed = ["localdesk_pgdata", "localdesk_webui"]

        def exact(argv, capture_output=True, text=True, check=False):
            del argv, capture_output, text, check
            return Done("localdesk_pgdata\nlocaldesk_webui\n")

        removed = []
        kept, names = recheck_kept_volumes(
            {"POSTGRES_PASSWORD": DB_SECRET},
            True,
            run=exact,
            remove=removed.append,
            confirm_volumes=listed,
        )
        self.assertEqual(names, listed)
        self.assertEqual(removed, [listed])
        self.assertNotIn("POSTGRES_PASSWORD", kept)

        def extra(argv, capture_output=True, text=True, check=False):
            del argv, capture_output, text, check
            return Done("localdesk_pgdata\nlocaldesk_webui\nwingman_extra\n")

        removed = []
        with self.assertRaises(VolumeChoice) as caught:
            recheck_kept_volumes(
                {"POSTGRES_PASSWORD": DB_SECRET},
                True,
                run=extra,
                remove=removed.append,
                confirm_volumes=listed,
            )
        self.assertEqual(removed, [])
        self.assertEqual(
            caught.exception.volumes,
            ["localdesk_pgdata", "localdesk_webui", "wingman_extra"],
        )
        self.assertIn("wingman_extra", str(caught.exception))
        self.assertIn("Nothing was deleted", str(caught.exception))

        def unreadable(argv, capture_output=True, text=True, check=False):
            del argv, capture_output, text, check
            return Done("", 1)

        removed = []
        with self.assertRaises(DockerUnreadable) as blocked:
            recheck_kept_volumes(
                {},
                True,
                run=unreadable,
                remove=removed.append,
                confirm_volumes=listed,
            )
        self.assertEqual(removed, [])
        self.assertIn("Couldn't read Docker", str(blocked.exception))
        self.assertNotIn("Docker is installed", str(blocked.exception))

        def missing(argv, capture_output=True, text=True, check=False):
            del argv, capture_output, text, check
            raise FileNotFoundError("docker")

        with self.assertRaises(DockerUnreadable) as gone:
            list_kept_volumes(missing, strict=True)
        self.assertIn("not on PATH", str(gone.exception))
        self.assertNotIn("Couldn't read Docker", str(gone.exception))
        self.assertNotEqual(str(gone.exception), str(blocked.exception))

    def test_recovery_mode_and_a_failed_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            recovery = base / "var" / "lib" / "wingman" / "recovery"
            recovery.mkdir(parents=True)
            os.chmod(recovery, 0o755)
            env = recovery / "env"
            env.write_text("X=1\n")
            os.chmod(env, 0o600)
            real_fstat = os.fstat

            def stated(fd):
                info = real_fstat(fd)
                return os.stat_result(
                    (
                        info.st_mode,
                        info.st_ino,
                        info.st_dev,
                        info.st_nlink,
                        0,
                        0,
                        info.st_size,
                        info.st_atime,
                        info.st_mtime,
                        info.st_ctime,
                    )
                )

            with patch("lib.units.os.fstat", stated):
                with self.assertRaises(RecoveryRefused):
                    legacy_recovery_bytes(base)
            os.chmod(recovery, 0o700)
            os.chmod(env, 0o644)
            with patch("lib.units.os.fstat", stated):
                with self.assertRaises(RecoveryRefused):
                    legacy_recovery_bytes(base)
            os.chmod(env, 0o600)
            with patch("lib.units.os.fstat", stated):
                self.assertEqual(legacy_recovery_bytes(base), b"X=1\n")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            def boom(*args, **kwargs):
                del args, kwargs
                raise OSError("replace failed")

            with patch("lib.units.os.replace", boom):
                with self.assertRaises(OSError):
                    write_volume_env(base, b"X=1\n")
            dest = base / "var" / "lib" / "wingman-recovery"
            leftover = [path.name for path in dest.iterdir() if path.name.startswith(".env-")]
            self.assertEqual(leftover, [])

    def test_a_planted_recovery_dir_or_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            planted = base / "var" / "lib" / "wingman-recovery"
            planted.mkdir(parents=True)
            os.chmod(planted, 0o750)
            with self.assertRaises(RecoveryRefused):
                write_volume_env(base, b"X=1\n")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            parent = base / "var" / "lib"
            parent.mkdir(parents=True)
            (parent / "wingman-recovery").symlink_to(tmp)
            with self.assertRaises(RecoveryRefused):
                write_volume_env(base, b"X=1\n")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "var" / "lib" / "wingman"
            home.mkdir(parents=True)
            (home / "recovery").symlink_to(tmp)
            with self.assertRaises(RecoveryRefused):
                legacy_recovery_bytes(base)
        script = r"""
import os, pwd, stat, sys, tempfile
from pathlib import Path
sys.path.insert(0, os.environ["WINGMAN_ROOT"])
from lib.units import RecoveryRefused, write_volume_env
root = Path(tempfile.mkdtemp())
planted = root / "var" / "lib" / "wingman-recovery"
planted.mkdir(parents=True, mode=0o700)
user = pwd.getpwnam("nobody")
os.chown(planted, user.pw_uid, user.pw_gid)
os.chmod(planted, 0o700)
try:
    write_volume_env(root, b"X=1\n")
except RecoveryRefused:
    pass
else:
    raise SystemExit("planted directory was accepted")
fresh = Path(tempfile.mkdtemp())
dest = write_volume_env(fresh, b"K=v\n")
file_stat = dest.stat()
dir_stat = dest.parent.stat()
assert stat.S_IMODE(file_stat.st_mode) == 0o600
assert file_stat.st_uid == 0 and file_stat.st_gid == 0
assert stat.S_IMODE(dir_stat.st_mode) == 0o700
assert dir_stat.st_uid == 0 and dir_stat.st_gid == 0
import shutil
shutil.rmtree(root)
shutil.rmtree(fresh)
print("ok")
"""
        completed = subprocess.run(
            ["sudo", "-n", "env", f"WINGMAN_ROOT={ROOT}", sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)
        self.assertIn("ok", completed.stdout)

    def test_legacy_recovery_refuses_symlinks_and_reads_the_opened_fd(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "var" / "lib" / "wingman"
            home.mkdir(parents=True)
            other = base / "other"
            other.mkdir()
            (other / "env").write_text("PLANTED=1\n")
            (home / "recovery").symlink_to(other)
            with self.assertRaises(RecoveryRefused):
                legacy_recovery_bytes(base)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_lib = base / "var" / "lib-real" / "wingman" / "recovery"
            real_lib.mkdir(parents=True)
            (real_lib / "env").write_text("PLANTED=1\n")
            (base / "var" / "lib").symlink_to(base / "var" / "lib-real")
            with self.assertRaises(RecoveryRefused):
                legacy_recovery_bytes(base)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = base / "var" / "lib" / "wingman" / "recovery" / "env"
            env.parent.mkdir(parents=True)
            env.write_text("OWNED=1\n")
            with self.assertRaises(RecoveryRefused):
                legacy_recovery_bytes(base)
            self.assertIsNone(legacy_recovery_bytes(base / "missing"))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "var" / "lib" / "wingman"
            recovery = home / "recovery"
            recovery.mkdir(parents=True)
            os.chmod(recovery, 0o700)
            (recovery / "env").write_text("GOOD=1\n")
            os.chmod(recovery / "env", 0o600)
            attacker = base / "attacker"
            attacker.mkdir()
            (attacker / "env").write_text("BAD=1\n")
            real_open = os.open
            real_fstat = os.fstat
            swapped = {"done": False}

            def opened(path, flags, mode=0o777, *, dir_fd=None):
                descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
                if path == "recovery" and not swapped["done"]:
                    swapped["done"] = True
                    os.rename(recovery, home / "recovery.real")
                    (home / "recovery").symlink_to(attacker, target_is_directory=True)
                return descriptor

            def stated(fd):
                info = real_fstat(fd)
                return os.stat_result(
                    (info.st_mode, info.st_ino, info.st_dev, info.st_nlink, 0, 0, info.st_size, info.st_atime, info.st_mtime, info.st_ctime)
                )

            with patch("lib.units.os.open", opened), patch("lib.units.os.fstat", stated):
                payload = legacy_recovery_bytes(base)
            self.assertTrue(swapped["done"])
            self.assertTrue((home / "recovery").is_symlink())
            self.assertEqual(payload, b"GOOD=1\n")

    def test_purge_root_is_ignored_without_the_test_flag(self):
        postrm = ROOT / "packaging" / "postrm"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bindir = base / "bin"
            bindir.mkdir()
            log = base / "commands"
            for name in ("rm", "rmdir", "systemctl", "install", "mktemp", "chmod", "cat", "stat"):
                path = bindir / name
                path.write_text(f"#!/bin/sh\nprintf '%s\\n' \"{name} $*\" >> '{log}'\nexit 0\n")
                path.chmod(0o755)
            sentinel = base / "sentinel"
            (sentinel / "etc" / "wingman").mkdir(parents=True)
            (sentinel / "etc" / "wingman" / "env").write_text("POSTGRES_PASSWORD=not-used\n")
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env.get('PATH', '')}"
            env["WINGMAN_PURGE_ROOT"] = str(sentinel)
            env.pop("WINGMAN_TEST_MODE", None)
            completed = subprocess.run(
                ["bash", str(postrm), "purge"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            text = log.read_text()
            self.assertNotIn(str(sentinel), text)
            self.assertIn("/opt/wingman", text)
            self.assertTrue((sentinel / "etc" / "wingman" / "env").is_file())

    def test_recheck_refuses_kept_volumes_when_docker_comes_up_without_a_saved_env(self):
        class Done:
            def __init__(self, stdout: str, returncode: int = 0):
                self.stdout = stdout
                self.returncode = returncode

        def present(argv, capture_output=True, text=True, check=False):
            del argv, capture_output, text, check
            return Done("localdesk_pgdata\nlocaldesk_webui\n")

        with self.assertRaises(VolumeChoice) as caught:
            recheck_kept_volumes({}, False, run=present, remove=lambda names: None)
        text = str(caught.exception)
        self.assertIn("localdesk_pgdata", text)
        self.assertIn("localdesk_webui", text)
        self.assertIn("docker volume rm", text)
        self.assertIn("backup", text.lower())
        self.assertIn("/var/lib/wingman/recovery/env", text)
        self.assertGreater(len(text), 280)

        def refuse(found):
            raise AssertionError(found)

        kept, names = recheck_kept_volumes(
            {"POSTGRES_PASSWORD": DB_SECRET, "WEBUI_ADMIN_PASSWORD": ADMIN_SECRET},
            False,
            run=present,
            remove=refuse,
        )
        self.assertEqual(kept["POSTGRES_PASSWORD"], DB_SECRET)
        self.assertEqual(names, ["localdesk_pgdata", "localdesk_webui"])

        def unreadable(argv, capture_output=True, text=True, check=False):
            del argv, capture_output, text, check
            return Done("", 1)

        with self.assertRaises(VolumeChoice) as blocked:
            list_kept_volumes(unreadable, strict=True)
        self.assertIn("will not guess", str(blocked.exception))
        self.assertEqual(list_kept_volumes(unreadable, strict=False), [])
        self.assertEqual(blocked.exception.choice, "docker")
        self.assertNotIn("No saved copy", str(blocked.exception))

        setup_source = (ROOT / "lib" / "setup.py").read_text().split("def _apply", 1)[1]
        self.assertLess(setup_source.index("prepare_host("), setup_source.index("recheck_kept_volumes("))
        self.assertLess(setup_source.index("recheck_kept_volumes("), setup_source.index("build_env("))
        cli = (ROOT / "lib" / "cli.py").read_text().split("def cmd_uninstall", 1)[1].split("\ndef ", 1)[0]
        self.assertLess(cli.index("preserve_volume_env"), cli.index('_compose("down")'))

    def test_purge_removes_the_egress_proxy_drop_in_and_leaves_other_files(self):
        postrm = (ROOT / "packaging" / "postrm").read_text()
        dropin = "/etc/systemd/system/wingman-egress-proxy.service.d/path.conf"
        self.assertIn('rm -f "${root}' + dropin + '"', postrm)
        self.assertIn('rmdir "${root}/etc/systemd/system/wingman-egress-proxy.service.d"', postrm)
        self.assertNotIn("rm -rf /etc/systemd/system/wingman-egress-proxy.service.d", postrm)
        self.assertNotIn('rm -rf "${root}/etc/systemd/system/wingman-egress-proxy.service.d"', postrm)
        self.assertLess(postrm.index(dropin), postrm.index("daemon-reload"))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            drop = base / "etc" / "systemd" / "system" / "wingman-egress-proxy.service.d"
            drop.mkdir(parents=True)
            (drop / "path.conf").write_text("PATH=/usr/bin\n")
            removed = remove_purge_files(base, run=lambda *args, **kwargs: None)
            self.assertFalse((drop / "path.conf").exists())
            self.assertFalse(drop.exists())
            self.assertTrue(any(path.endswith("path.conf") for path in removed))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            drop = base / "etc" / "systemd" / "system" / "wingman-egress-proxy.service.d"
            drop.mkdir(parents=True)
            (drop / "path.conf").write_text("PATH=/usr/bin\n")
            (drop / "local-extra.conf").write_text("kept\n")
            remove_purge_files(base, run=lambda *args, **kwargs: None)
            self.assertFalse((drop / "path.conf").exists())
            self.assertEqual((drop / "local-extra.conf").read_text(), "kept\n")
            self.assertTrue(drop.is_dir())

    def test_missing_env_shows_the_full_volume_choice(self):
        names = ["localdesk_pgdata", "wingman_ollama"]
        with self.assertRaises(VolumeChoice) as caught:
            reconcile_database({}, names, False, remove=lambda found: None)
        message = str(caught.exception)
        self.assertGreater(len(message), 280)
        self.assertEqual(message, volume_reset_message(names))
        why = plain_why(caught.exception, "Preparing the server")
        self.assertEqual(why, " ".join(message.split()))
        self.assertNotIn("did not finish", why)
        self.assertIn("reset", why.lower())
        self.assertIn("admin password", why.lower())
        self.assertIn("database password", why.lower())
        log = InstallLog(interval=60)
        try:
            info = log.fail(caught.exception)
        finally:
            log.close()
        self.assertEqual(info["choice"], "volumes")
        self.assertIn(message, info["why"])
        self.assertNotIn("did not finish", info["text"])
        self.assertNotIn("Preparing the server did not finish", info["text"])
        shown = setup_failure_message(info["text"])
        self.assertIn(WAITING_NOTE, shown)
        self.assertIn("admin password", shown)



    def test_legacy_env_is_removed_after_a_successful_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            legacy = base / "var" / "lib" / "wingman" / "recovery"
            legacy.mkdir(parents=True)
            env = legacy / "env"
            env.write_bytes(b"OLD=1\n")
            os.chmod(legacy, 0o700)
            os.chmod(env, 0o600)
            dest = write_volume_env(base, b"NEW=1\n")
            self.assertEqual(dest.read_bytes(), b"NEW=1\n")
            self.assertFalse(env.exists())
            self.assertTrue(unlink_legacy_recovery_env(base) is False)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            legacy = base / "var" / "lib" / "wingman" / "recovery"
            legacy.mkdir(parents=True)
            os.chmod(legacy, 0o700)
            target = base / "secret"
            target.write_bytes(b"KEEP=1\n")
            (legacy / "env").symlink_to(target)
            dest = write_volume_env(base, b"NEW=1\n")
            self.assertTrue((legacy / "env").is_symlink())
            self.assertEqual(target.read_bytes(), b"KEEP=1\n")
            self.assertEqual(dest.read_bytes(), b"NEW=1\n")

    def test_a_refused_legacy_file_uses_a_clear_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            with patch("lib.units.read_env_bytes", return_value=None), patch(
                "lib.units.new_recovery_bytes", return_value=None
            ), patch(
                "lib.units.legacy_recovery_bytes",
                side_effect=RecoveryRefused("refusing symlink env"),
            ):
                with self.assertRaises(VolumeChoice) as caught:
                    load_kept_env(state)
        self.assertNotIn("refusing symlink", str(caught.exception))
        self.assertIn("could not be used", str(caught.exception))

    def test_unreadable_docker_message_is_not_duplicated(self):
        text = docker_volumes_unreadable_message()
        self.assertEqual(text.count("Couldn't read Docker"), 1)
        self.assertNotIn("The volume list could not be read", text)
        self.assertNotEqual(text, docker_missing_message())

    def test_recovery_reads_and_writes_are_complete(self):
        payload = b"abcdefghijkl" * 1000
        written = bytearray()

        def short(_fd, data):
            piece = bytes(data[:7]) or bytes(data)
            written.extend(piece)
            return len(piece)

        with patch("lib.units.os.write", short):
            _write_fd(3, payload)
        self.assertEqual(bytes(written), payload)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "env"
            path.write_bytes(payload)
            fd = os.open(path, os.O_RDONLY)
            try:
                self.assertEqual(_read_fd(fd), payload)
            finally:
                os.close(fd)
            big = Path(tmp) / "big"
            big.write_bytes(b"B" * (_MAX_ENV_BYTES + 1))
            fd = os.open(big, os.O_RDONLY)
            try:
                with self.assertRaises(RecoveryRefused) as caught:
                    _read_fd(fd)
            finally:
                os.close(fd)
            self.assertIn("larger than 1 MB", str(caught.exception))

    def test_reset_volumes_skips_the_delete_prompt_when_none_are_found(self):
        import argparse
        from lib import cli
        from lib import setup as setup_mod

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "answers.json"
            path.write_text('{"org_name": "Library", "admin_email": "admin@example.edu"}')
            ns = argparse.Namespace(config=str(path), classic=False, pull_only=False, reset_volumes=True)
            applied = {}

            def fake_apply(raw, tracker=None):
                applied.update(raw)
                return {
                    "url": "http://127.0.0.1",
                    "admin_email": "admin@example.edu",
                    "credentials_file": "/etc/wingman/admin-credentials",
                    "domain_help": "add a domain later",
                }

            with patch("os.geteuid", return_value=0), patch(
                "lib.volumes.list_kept_volumes", return_value=[]
            ), patch("lib.setup.apply", fake_apply), patch(
                "lib.memory.apply_answers"
            ), patch.object(setup_mod, "STATE", Path(tmp)), patch("sys.stdin") as stdin:
                stdin.readline.side_effect = AssertionError("delete prompt should be skipped")
                with patch("sys.stdout"), patch("sys.stderr"):
                    cli.cmd_install(ns)
        self.assertFalse(applied.get("reset_volumes"))
        self.assertNotIn("confirm_delete", applied)


class IptablesAndHashTests(unittest.TestCase):
    def _stub(self, path: Path, body: str) -> None:
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)

    def _run(self, nft: Path, legacy: Path, *args):
        env = os.environ.copy()
        env["WINGMAN_IPTABLES_NFT"] = str(nft)
        env["WINGMAN_IPTABLES_LEGACY"] = str(legacy)
        return subprocess.run(
            [str(ROOT / "sandbox" / "iptables-legacy"), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_wrapper_chooses_a_working_backend(self):
        wrapper = ROOT / "sandbox" / "iptables-legacy"
        self.assertTrue(os.access(wrapper, os.X_OK))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            nft = base / "nft"
            legacy = base / "legacy"
            log = base / "log"
            self._stub(nft, f'echo nft "$@" >> "{log}"\nexit 0\n')
            self._stub(legacy, f'echo legacy "$@" >> "{log}"\nexit 1\n')
            nft_result = self._run(nft, legacy, "-A", "OUTPUT", "-j", "DROP")
            self.assertEqual(nft_result.returncode, 0, nft_result.stderr)
            nft_log = log.read_text()
            self.assertIn("nft -t filter -S", nft_log)
            self.assertIn("nft -A OUTPUT -j DROP", nft_log)
            self.assertNotIn("legacy -A", nft_log)

            log.write_text("")
            self._stub(nft, f'echo nft "$@" >> "{log}"\nexit 1\n')
            self._stub(legacy, f'echo legacy "$@" >> "{log}"\nexit 0\n')
            legacy_result = self._run(nft, legacy, "-A", "OUTPUT", "-j", "DROP")
            self.assertEqual(legacy_result.returncode, 0, legacy_result.stderr)
            legacy_log = log.read_text()
            self.assertIn("legacy -A OUTPUT -j DROP", legacy_log)
            self.assertNotIn("nft -A", legacy_log)

            log.write_text("")
            self._stub(nft, f'echo nft "$@" >> "{log}"\nexit 1\n')
            self._stub(legacy, f'echo legacy "$@" >> "{log}"\nexit 1\n')
            neither = self._run(nft, legacy, "-A", "OUTPUT", "-j", "DROP")
            self.assertEqual(neither.returncode, 0)
            self.assertIn("iptables filter table is not available", neither.stderr)
            self.assertNotIn("-A OUTPUT", log.read_text())

    def test_htpasswd_is_bcrypt(self):
        from lib import setup

        previous = setup.STATE
        with tempfile.TemporaryDirectory() as tmp:
            setup.STATE = Path(tmp)
            try:
                setup._write_htpasswd(
                    {
                        "WEBUI_ADMIN_EMAIL": "admin@example.edu",
                        "WEBUI_ADMIN_PASSWORD": "not-printed",
                    }
                )
                path = Path(tmp) / "oauth2.htpasswd"
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
                body = path.read_text()
                email, hashed = body.strip().split(":", 1)
                self.assertEqual(email, "admin@example.edu")
                self.assertTrue(hashed.startswith("$2"))
                self.assertNotIn("$apr1$", body)
                self.assertNotIn("not-printed", body)
            finally:
                setup.STATE = previous

    def test_rejected_admin_password_does_not_become_a_cooldown(self):
        apply_access = _load_apply_access()

        class Rejecting(WebUI):
            def signin(self, totp=None, *, force=False):
                del totp, force
                raise WebUIError(401, "secret-body-not-shown", "/api/v1/auths/signin")

        client = Rejecting("http://127.0.0.1", "admin@example.edu", ADMIN_SECRET)
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"WINGMAN_STATE_DIR": tmp}):
                started = time.monotonic()
                with self.assertRaises(RuntimeError) as caught:
                    apply_access.sign_in(client)
                elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.5)
        message = str(caught.exception)
        self.assertIn("rejected the admin password", message)
        self.assertNotIn(ADMIN_SECRET, message)
        self.assertNotIn("secret-body-not-shown", message)
        self.assertNotIn("cooling down", message)


class WizardFailureTests(unittest.TestCase):
    def test_failed_install_says_the_wizard_is_still_waiting(self):
        html = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn('id="wizard-waiting"', html)
        self.assertIn(WAITING_NOTE, html)
        self.assertIn('id="volume-reset"', html)
        self.assertIn('id="volume-keep"', html)
        self.assertIn('id="restore-postgres"', html)
        self.assertIn('id="restore-admin"', html)
        self.assertIn("white-space: pre-wrap", html)
        self.assertNotIn("innerHTML", html)
        wizard = (ROOT / "lib" / "wizard.py").read_text()
        failure = wizard.split("except Exception as exc:", 1)[1].split("finally:", 1)[0]
        success = wizard.split("result = setup.apply", 1)[1].split("except Exception", 1)[0]
        self.assertNotIn("stop_setup_listener", failure)
        self.assertIn("setup_failure_message", failure)
        self.assertIn("stop_setup_listener", success)

        from lib import setup, wizard as wizard_mod

        message = volume_reset_message(["localdesk_pgdata", "wingman_ollama"])
        self.assertGreater(len(message), 280)
        port = 8894
        tmp = Path(tempfile.mkdtemp(prefix="wingman-rc5-wizard-"))
        (tmp / "setup-code").write_text("testcode\n")
        os.chmod(tmp / "setup-code", 0o600)
        previous_state = wizard_mod.STATE_DIR
        previous_setup = setup.STATE
        previous_apply = wizard_mod.setup.apply
        previous_stop = wizard_mod.stop_setup_listener
        stopped = []
        wizard_mod.STATE_DIR = tmp
        setup.STATE = tmp
        os.environ["WINGMAN_NO_BROWSER"] = "1"

        def fake_apply(raw, log):
            del raw, log
            raise VolumeChoice(message)

        def record_stop(*args, **kwargs):
            del args, kwargs
            stopped.append("stop")

        wizard_mod.setup.apply = fake_apply
        wizard_mod.stop_setup_listener = record_stop
        thread = threading.Thread(target=lambda: wizard_mod.serve("setup", host="127.0.0.1", port=port), daemon=True)
        thread.start()
        try:
            self._wait(port)
            status, _, headers = self._request(port, "POST", "/api/session", {"code": "testcode"})
            self.assertEqual(status, 200)
            cookie = headers["Set-Cookie"].split(";", 1)[0]
            status, _, _ = self._request(
                port,
                "POST",
                "/api/install",
                {"org_name": "Library", "admin_email": "admin@example.edu", "groups": ["staff"]},
                cookie=cookie,
            )
            self.assertEqual(status, 202)
            progress = {}
            deadline = time.time() + 5
            while time.time() < deadline:
                status, body, _ = self._request(port, "GET", "/api/progress", cookie=cookie)
                self.assertEqual(status, 200)
                progress = json.loads(body)
                if progress.get("done"):
                    break
                time.sleep(0.05)
            else:
                self.fail("failed install did not publish a result")
            self.assertIn(WAITING_NOTE, progress["error"])
            self.assertIn("admin password", progress["error"])
            self.assertIn("localdesk_pgdata", progress["error"])
            self.assertIn("Restore the env file", progress["error"])
            self.assertIn("type the old passwords", progress["error"])
            self.assertIn("start empty", progress["error"])
            self.assertIn("--reset-volumes", progress["error"])
            self.assertNotIn("will not delete", progress["error"].lower())
            self.assertNotIn("did not finish", progress["error"])
            self.assertNotIn("Preparing the server did not finish", progress["error"])
            self.assertEqual(progress["failure"]["choice"], "volumes")
            self.assertEqual(stopped, [])
            status, _, _ = self._request(port, "GET", "/api/meta")
            self.assertEqual(status, 200)
        finally:
            wizard_mod.setup.apply = previous_apply
            wizard_mod.stop_setup_listener = previous_stop
            wizard_mod.STATE_DIR = previous_state
            setup.STATE = previous_setup

    def _wait(self, port: int) -> None:
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/meta", timeout=1).close()
                return
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(0.05)
        self.fail("wizard did not start")

    def _request(self, port, method, path, payload=None, cookie=""):
        data = None if payload is None else json.dumps(payload).encode()
        headers = {}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read().decode(), response.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(), exc.headers


if __name__ == "__main__":
    unittest.main()
