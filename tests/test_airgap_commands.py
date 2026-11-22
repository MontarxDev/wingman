"""Air-gap re-runs, setup prerequisites, and a deleted mode file."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def _installed(root: Path, mode: str = "airgap") -> None:
    (root / "answers.json").write_text(json.dumps({"preset": "finance", "network_mode": mode}) + "\n")
    (root / "env").write_text("WINGMAN_OLLAMA_PULL=0\n")
    (root / "network-mode.json").write_text(json.dumps({"mode": mode, "applied": True}) + "\n")


class AirgapRerunTests(unittest.TestCase):
    def test_installed_supply_is_reused_and_a_gap_refuses_before_dns(self):
        from lib.network import UPDATES_WINDOW
        from scripts.install_supply import install_rows

        rows = [{"name": "trivy", "sha256": "ab" * 32, "url": "https://example.invalid/trivy", "kind": "binary"}]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "bin"
            manifest = Path(tmp) / "supply-installed.json"
            manifest.write_text(json.dumps({"trivy": rows[0]["sha256"]}) + "\n")
            tool = dest / "trivy"
            tool.parent.mkdir()
            tool.write_bytes(b"#!/bin/sh\n")
            tool.chmod(0o755)
            fetched = []

            def fetch(_url):
                fetched.append(_url)
                raise AssertionError("download")

            with patch("lib.network.SUPPLY_MANIFEST", manifest):
                install_rows(rows, dest, fetch, closed=True)
                self.assertEqual(fetched, [])
                tool.unlink()
                with self.assertRaises(SystemExit) as refused:
                    install_rows(rows, dest, fetch, closed=True)
            self.assertEqual(str(refused.exception), UPDATES_WINDOW)
            self.assertEqual(fetched, [])

    def test_a_lock_hash_change_refuses_before_dns(self):
        from lib import network
        from lib.network import UPDATES_WINDOW
        from scripts.install_supply import install_rows

        self.assertEqual(network.SUPPLY_MANIFEST, Path("/var/lib/wingman/supply-installed.json"))

        trivy = b"trivy-bytes"
        cosign = b"cosign-bytes"
        rows = [
            {"name": "trivy", "sha256": hashlib.sha256(trivy).hexdigest(), "url": "https://example.invalid/trivy", "kind": "binary"},
            {"name": "cosign", "sha256": hashlib.sha256(cosign).hexdigest(), "url": "https://example.invalid/cosign", "kind": "binary"},
        ]
        payloads = {"https://example.invalid/trivy": trivy, "https://example.invalid/cosign": cosign}

        def fetch(url):
            fetched.append(url)
            return payloads[url]

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "bin"
            manifest = Path(tmp) / "supply-installed.json"
            fetched = []
            with patch("lib.network.SUPPLY_MANIFEST", manifest):
                install_rows(rows, dest, fetch, closed=False)
                self.assertEqual(manifest.stat().st_mode & 0o777, 0o644)
                recorded = json.loads(manifest.read_text())
                self.assertEqual(recorded["trivy"], rows[0]["sha256"])
                self.assertEqual(recorded["cosign"], rows[1]["sha256"])
                fetched.clear()
                install_rows(rows, dest, fetch, closed=True)
                self.assertEqual(fetched, [])
                rows[1] = dict(rows[1], sha256="cd" * 32)
                with self.assertRaises(SystemExit) as refused:
                    install_rows(rows, dest, fetch, closed=True)
                self.assertEqual(str(refused.exception), UPDATES_WINDOW)
                self.assertEqual(fetched, [])
                manifest.unlink()
                rows[1] = dict(rows[1], sha256=hashlib.sha256(cosign).hexdigest())
                with self.assertRaises(SystemExit) as missing:
                    install_rows(rows, dest, fetch, closed=True)
                self.assertEqual(str(missing.exception), UPDATES_WINDOW)
                self.assertEqual(fetched, [])

    def test_prepare_host_skips_the_network_on_an_installed_airgap_server(self):
        from lib.network import UPDATES_WINDOW
        from lib.setup import prepare_host

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _installed(root)
            before = (root / "network-mode.json").read_text()
            ran = []

            def host(_argv, _log, env=None):
                ran.append(dict(env or {}))

            with patch("lib.setup.STATE", root), patch("lib.network.ensure_setup_packages"), patch(
                "lib.setup._run", side_effect=host
            ), patch("lib.network.supply_rows_match", return_value=False):
                with self.assertRaises(SystemExit) as refused:
                    prepare_host({"network_mode": "airgap"}, log=lambda _line: None)
            self.assertEqual(str(refused.exception), UPDATES_WINDOW)
            self.assertEqual(ran, [])
            self.assertEqual((root / "network-mode.json").read_text(), before)

            with patch("lib.setup.STATE", root), patch("lib.network.ensure_setup_packages"), patch(
                "lib.setup._run", side_effect=host
            ), patch("lib.network.supply_rows_match", return_value=True):
                prepare_host({"network_mode": "airgap"}, log=lambda _line: None)
            self.assertEqual(ran[0].get("WINGMAN_OFFLINE_HOST"), "1")
            self.assertNotEqual(ran[0].get("WINGMAN_SKIP_SUPPLY"), "1")

    def test_update_refuses_before_a_pull(self):
        from lib.cli import cmd_update
        from lib.network import UPDATES_WINDOW

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _installed(root)
            pulled = []
            with patch("lib.setup.STATE", root), patch("lib.cli._compose", side_effect=lambda *_a, **_k: pulled.append(True)):
                with self.assertRaises(SystemExit) as refused:
                    cmd_update(type("Args", (), {"check": False, "yes": True})())
            self.assertEqual(str(refused.exception), UPDATES_WINDOW)
            self.assertEqual(pulled, [])

    def test_a_missing_wheelhouse_refuses_before_a_download(self):
        from lib.network import UPDATES_WINDOW
        from lib.setup import ensure_scanner_wheelhouse, install_skillspector

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _installed(root)
            base = Path(tmp) / "tree"
            (base / "supply").mkdir(parents=True)
            (base / "supply" / "skillspector.lock.json").write_text(json.dumps({"wheels": []}) + "\n")
            (base / "supply" / "wheels").mkdir()
            staged = []
            from lib.skillspector import WheelhouseError

            with patch("lib.setup.STATE", root), patch(
                "lib.skillspector.require_locked_wheelhouse", side_effect=WheelhouseError("missing")
            ), patch("lib.skillspector.stage_locked_wheelhouse", side_effect=lambda *_a, **_k: staged.append(True)):
                with self.assertRaises(RuntimeError) as blocked:
                    ensure_scanner_wheelhouse(base, {}, lambda _line: None)
            self.assertEqual(str(blocked.exception), UPDATES_WINDOW)
            self.assertEqual(staged, [])
            with patch("lib.setup.STATE", root), patch(
                "lib.skillspector.require_locked_wheelhouse", side_effect=WheelhouseError("missing")
            ), patch("lib.skillspector.stage_locked_wheelhouse", side_effect=lambda *_a, **_k: staged.append(True)):
                with self.assertRaises(RuntimeError) as blocked:
                    install_skillspector({}, lambda _line: None)
            self.assertEqual(str(blocked.exception), UPDATES_WINDOW)
            self.assertEqual(staged, [])

    def test_host_setup_skips_package_downloads_while_offline(self):
        text = (ROOT / "scripts" / "host_setup.sh").read_text()
        self.assertIn('WINGMAN_OFFLINE_HOST:-}', text)
        self.assertIn('sudo wingman network window --hours 2 --reason "<why>" --confirm WINDOW', text)
        self.assertLess(text.index("wingman_require_packages"), text.index("apt-get update"))
        self.assertLess(text.index("wingman_require_packages"), text.index("pacman -Sy --needed --noconfirm"))


class PrerequisiteTests(unittest.TestCase):
    def test_missing_packages_are_named_before_any_mode_file(self):
        from lib.network import NEED_NETFILTER, NetworkError
        from lib.setup import prepare_host

        netfilter = {"ipset", "iptables", "iptables-restore", "ip6tables", "ip6tables-restore"}

        def which(name, blocked):
            if name in blocked:
                return None
            return "/usr/bin/" + name

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("lib.setup.STATE", root), patch("shutil.which", side_effect=lambda name: which(name, netfilter)), patch(
                "lib.network._apt_install", return_value=False
            ), patch("lib.setup._run", side_effect=AssertionError("host setup")):
                with self.assertRaises(SystemExit) as refused:
                    prepare_host({"network_mode": "airgap"}, log=lambda _line: None)
            self.assertEqual(str(refused.exception), NEED_NETFILTER)
            self.assertFalse((root / "network-mode.json").exists())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocked = netfilter | {"pip3", "pip"}
            with patch("lib.setup.STATE", root), patch("shutil.which", side_effect=lambda name: which(name, blocked)), patch(
                "lib.network._apt_install", return_value=False
            ), patch("lib.setup._run", side_effect=AssertionError("host setup")):
                with self.assertRaises(SystemExit) as refused:
                    prepare_host({"network_mode": "airgap"}, log=lambda _line: None)
            self.assertEqual(
                str(refused.exception),
                "Wingman needs the python3-pip, ipset, and iptables packages. Run: sudo apt install python3-pip ipset iptables",
            )
            self.assertFalse((root / "network-mode.json").exists())
            self.assertIsInstance(SystemExit(str(refused.exception)), SystemExit)
            self.assertNotIsInstance(refused.exception, NetworkError)

    def test_an_installed_airgap_server_does_not_apt_for_a_missing_package(self):
        from lib.network import UPDATES_WINDOW
        from lib.setup import prepare_host

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _installed(root)
            before = (root / "network-mode.json").read_text()

            def which(name):
                if name in {"ipset", "iptables", "iptables-restore", "ip6tables", "ip6tables-restore"}:
                    return None
                return "/usr/bin/" + name

            with patch("lib.setup.STATE", root), patch("shutil.which", side_effect=which), patch(
                "lib.network._apt_install", side_effect=AssertionError("apt")
            ):
                with self.assertRaises(SystemExit) as refused:
                    prepare_host({"network_mode": "airgap"}, log=lambda _line: None)
            self.assertEqual(str(refused.exception), UPDATES_WINDOW)
            self.assertEqual((root / "network-mode.json").read_text(), before)

    def test_a_pacman_failure_does_not_leave_a_new_mode_file(self):
        from lib.setup import prepare_host

        def which(name):
            if name == "apt-get":
                return None
            if name in {"ipset", "iptables", "iptables-restore", "ip6tables", "ip6tables-restore"}:
                return None
            return "/usr/bin/" + name

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("lib.setup.STATE", root), patch("shutil.which", side_effect=which), patch(
                "lib.setup._run", side_effect=RuntimeError("pacman failed")
            ):
                with self.assertRaises(RuntimeError):
                    prepare_host({"network_mode": "airgap"}, log=lambda _line: None)
            self.assertFalse((root / "network-mode.json").exists())

        def which_present(name):
            if name == "apt-get":
                return None
            return "/usr/bin/" + name

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _installed(root)
            before = (root / "network-mode.json").read_text()
            with patch("lib.setup.STATE", root), patch("shutil.which", side_effect=which_present), patch(
                "lib.network.supply_rows_match", return_value=True
            ), patch("lib.setup._run", side_effect=RuntimeError("pacman failed")):
                with self.assertRaises(RuntimeError):
                    prepare_host({"network_mode": "airgap"}, log=lambda _line: None)
            self.assertEqual((root / "network-mode.json").read_text(), before)


class DeletedModeFileTests(unittest.TestCase):
    def test_restart_recreates_the_preset_and_start_is_not_the_command(self):
        from scripts.jobs import network_boot, network_reconcile

        unit = (ROOT / "supply" / "host" / "wingman-network-boot.service").read_text()
        self.assertIn("Type=oneshot", unit)
        self.assertIn("RemainAfterExit=yes", unit)
        self.assertIn("systemctl restart wingman-network-boot.service", unit)
        self.assertIn("systemctl start", unit)
        self.assertIn("does not run this program again", unit)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "answers.json").write_text(json.dumps({"network_mode": "airgap"}) + "\n")
            with patch.dict(os.environ, {"WINGMAN_STATE_DIR": str(root)}):
                network_boot()
            state = json.loads((root / "network-mode.json").read_text())
            self.assertEqual(state["mode"], "airgap")
            self.assertIs(state["applied"], True)
            (root / "network-mode.json").unlink()
            with patch.dict(os.environ, {"WINGMAN_STATE_DIR": str(root)}):
                self.assertEqual(network_reconcile(), 0)
            state = json.loads((root / "network-mode.json").read_text())
            self.assertEqual(state["mode"], "airgap")
            self.assertIs(state["applied"], True)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.dict(os.environ, {"WINGMAN_STATE_DIR": str(root)}):
                self.assertEqual(network_boot(), 0)
                self.assertEqual(network_reconcile(), 0)
            self.assertFalse((root / "network-mode.json").exists())


if __name__ == "__main__":
    unittest.main()
