"""Fixes from the Omarchy install: Python 3.14, bcrypt, gVisor, NAS, and model pulls."""

import io
import os
import stat
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lib.admin.agent import AgentError, AdminAgent
from lib.memory import MemoryError, MemoryStore
from lib.webui import bcrypt_hash


class TtyTests(unittest.TestCase):
    def test_python_314_refuses_read_write_on_dev_tty(self):
        from lib import cli

        class Handle:
            def read(self, size=-1):
                return ""

            def write(self, text):
                return len(text)

            def flush(self):
                return None

            def fileno(self):
                return 0

        def fake_open(path, mode="r", *args, **kwargs):
            del args, kwargs
            if path == "/dev/tty" and "+" in mode:
                raise io.UnsupportedOperation("File or stream is not seekable")
            if path == "/dev/tty":
                return Handle()
            raise FileNotFoundError(path)

        with mock.patch("builtins.open", fake_open):
            tty = cli._tty()
        self.assertIsNotNone(tty)
        tty.write("ok")
        self.assertEqual(tty.read(1), "")

    def test_raw_mode_error_falls_back_to_plain_prompts(self):
        from lib.models import Hardware
        from lib.tui import RawTerminalError, run_installer

        class Stream:
            def fileno(self):
                return 0

            def read(self, size=-1):
                return ""

            def write(self, text):
                return len(text)

            def flush(self):
                return None

        with mock.patch("termios.tcgetattr", side_effect=OSError(5, "Input/output error")):
            with self.assertRaises(RawTerminalError):
                run_installer(None, input_stream=Stream(), output_stream=Stream())

        from lib import cli

        fake = mock.Mock()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(cli, "_tty", return_value=fake), mock.patch(
                "lib.models.detect_hardware",
                return_value=Hardware(ram_gb=8, cpu_cores=4, disk_free_gb=40, gpus=()),
            ), mock.patch("lib.tui.build_installer", return_value=object()), mock.patch(
                "lib.tui.run_installer", side_effect=RawTerminalError("errno 5")
            ), mock.patch.object(cli, "prompt_answers", return_value={"fallback": True}) as prompts, mock.patch.object(
                cli.setup, "STATE", Path(tmp)
            ):
                self.assertEqual(cli._run_tui(), {"fallback": True})
        prompts.assert_called_once()
        fake.write.assert_called()


class BcryptTests(unittest.TestCase):
    def test_hash_is_bcrypt_without_the_crypt_module(self):
        hashed = bcrypt_hash("not-printed")
        self.assertTrue(hashed.startswith("$2"))
        self.assertNotIn("not-printed", hashed)


class GvisorArchiveTests(unittest.TestCase):
    def test_release_20261012_keeps_root_binaries_and_the_nested_sentry(self):
        from scripts.install_supply import install_payload

        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:bz2") as archive:
            for name, payload in (
                ("runsc", b"#!/bin/sh\necho runsc\n"),
                ("containerd-shim-runsc-v1", b"shim"),
                ("gvisor-bin/gvisor_sentry", b"sentry"),
                ("gvisor-bin/../../runsc", b"bad"),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
        folder = Path(tempfile.mkdtemp())
        install_payload("gvisor", "tar.bz2", buffer.getvalue(), folder)
        self.assertEqual((folder / "runsc").read_bytes().splitlines()[0], b"#!/bin/sh")
        self.assertEqual((folder / "containerd-shim-runsc-v1").read_bytes(), b"shim")
        self.assertEqual((folder / "gvisor-bin" / "gvisor_sentry").read_bytes(), b"sentry")
        self.assertFalse((folder / "gvisor_sentry").exists())
        self.assertTrue((folder / "runsc").stat().st_mode & stat.S_IXUSR)
        self.assertNotIn(b"bad", (folder / "runsc").read_bytes())

    def test_a_running_binary_is_left_alone_when_the_bytes_match(self):
        from scripts.install_supply import _write_exec

        folder = Path(tempfile.mkdtemp())
        binary = folder / "runsc"
        binary.write_bytes(b"#!/bin/sh\necho runsc\n")
        inode = binary.stat().st_ino
        _write_exec(binary, b"#!/bin/sh\necho runsc\n")
        self.assertEqual(binary.stat().st_ino, inode)
        _write_exec(binary, b"#!/bin/sh\necho newer\n")
        self.assertEqual(binary.read_bytes(), b"#!/bin/sh\necho newer\n")
        self.assertNotEqual(binary.stat().st_ino, inode)
        self.assertFalse(list(folder.glob(".runsc.*.tmp")))


class ModelInstallTests(unittest.TestCase):
    def test_a_failed_pull_is_not_reported_as_success(self):
        root = Path(tempfile.mkdtemp())

        class Failed:
            returncode = 1
            stdout = ""
            stderr = "pull failed: manifest unknown"

        agent = AdminAgent(root / "state", root / "data", root / "install", runner=lambda *args, **kwargs: Failed(), execute=True)
        with self.assertRaises(AgentError) as caught:
            agent.models_install({"name": "qwen2.5:0.5b", "confirm": "qwen2.5:0.5b"}, "admin@example.edu")
        self.assertIn("failed", str(caught.exception).lower())
        self.assertIn("manifest unknown", str(caught.exception))


class NasTests(unittest.TestCase):
    def test_a_world_open_share_is_refused_and_the_mount_is_written(self):
        home = Path(tempfile.mkdtemp())
        share = home / "share"
        share.mkdir()
        os.chmod(share, 0o777)
        store = MemoryStore(home / "state")
        with self.assertRaises(MemoryError) as caught:
            store.save_policy({"storage_root": str(share)}, actor="admin")
        self.assertIn("0777", str(caught.exception))
        from lib import setup

        previous = setup.STATE
        setup.STATE = home / "etc"
        setup.STATE.mkdir()
        try:
            setup.write_memory_mount("/mnt/nas/wingman")
            text = (setup.STATE / "memory-mount.yml").read_text()
        finally:
            setup.STATE = previous
        self.assertIn('"/mnt/nas/wingman:/mnt/nas/wingman"', text)
        self.assertIn("chat-gate", text)


if __name__ == "__main__":
    unittest.main()
