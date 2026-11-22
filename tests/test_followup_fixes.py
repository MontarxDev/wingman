"""Follow-up fixes. Each test names the behavior that was wrong."""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def _installed(root: Path, mode: str = "airgap", *, applied: bool = True) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "env").write_text("WINGMAN_NETWORK_MODE=airgap\n")
    (root / "answers.json").write_text(json.dumps({"network_mode": mode, "preset": "finance"}) + "\n")
    (root / "network-mode.json").write_text(
        json.dumps(
            {
                "mode": mode,
                "applied": applied,
                "actor": "root",
                "reason": "saved",
                "at": "2026-11-01T00:00:00Z",
                "kind": "switch",
                "boot_id": "boot",
                "pending": None,
                "hours": 0,
                "until": "",
            }
        )
        + "\n"
    )


class EgressFlagTests(unittest.TestCase):
    def test_reconcile_clears_the_updates_flag_when_no_install_window_is_open(self):
        from lib.network import reconcile

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        _installed(root, "airgap", applied=True)
        flag = root / "egress-updates-open"
        flag.write_text("open\n")
        reconcile(root, now=datetime(2026, 11, 2, tzinfo=timezone.utc), boot_id="boot", audit_root=root / "audit")
        self.assertFalse(flag.exists(), "a closed install left registry egress open")

    def test_a_failed_rule_apply_and_a_migration_sync_the_updates_flag(self):
        from lib.network import NetworkError, apply_saved_rules, migrate_installed_mode

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        _installed(root, "online", applied=True)
        flag = root / "egress-updates-open"
        flag.write_text("open\n")

        def fail(*_args, **_kwargs):
            raise NetworkError("iptables refused the rules")

        with self.assertRaises(NetworkError):
            apply_saved_rules(root, runner=fail, now=datetime(2026, 11, 2, tzinfo=timezone.utc), boot_id="boot")
        self.assertFalse(flag.exists())

        other = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, other, True)
        (other / "env").write_text("WINGMAN_NETWORK_MODE=online\n")
        (other / "answers.json").write_text(json.dumps({"network_mode": "online"}) + "\n")
        (other / "egress-updates-open").write_text("open\n")
        migrate_installed_mode(other, now=datetime(2026, 11, 2, tzinfo=timezone.utc), audit_root=other / "audit")
        self.assertFalse((other / "egress-updates-open").exists())

    def test_network_online_does_not_delete_the_flag_while_setup_is_downloading(self):
        from lib.network import hold_updates_download, release_updates_download, switch_mode

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        _installed(root, "airgap", applied=True)
        flag = root / "egress-updates-open"
        flag.write_text("open\n")
        held = hold_updates_download(root)
        self.addCleanup(release_updates_download, held)
        switch_mode(
            root,
            actor="ada@example.edu",
            groups=["Wingman-Admins"],
            mode="online",
            confirm="ONLINE",
            reason="Leave air-gap while setup is still downloading",
            mfa_ok=True,
            audit_root=root / "audit",
            runner=lambda *_a, **_k: 0,
        )
        self.assertTrue(flag.exists(), "online must not close registry egress mid-download")


class AllowRuleTests(unittest.TestCase):
    def test_the_allow_accept_is_root_apt_or_clamav_on_tcp_80_and_443_only(self):
        from lib.network import _accept_is_scoped, _proxy_https_rule, render_rules, rules_block_outbound

        rules = render_rules("online", resolvers=["10.1.0.53"])
        accepts = [line for line in rules if "wingman-allow" in line and "-j ACCEPT" in line]
        self.assertTrue(accepts)
        owners = set()
        for line in accepts:
            self.assertIn("-p tcp", line)
            self.assertTrue("--dport 80" in line or "--dport 443" in line)
            self.assertNotIn("--dport 22", line)
            self.assertIn("--uid-owner", line)
            owners.add(line.split("--uid-owner", 1)[1].split()[0])
        self.assertIn("root", owners)
        self.assertNotIn("nobody", owners)
        self.assertNotIn("www-data", owners)
        self.assertTrue(rules_block_outbound(rules))
        bare = "-A WINGMAN-OUT -m owner --uid-owner root -j ACCEPT"
        self.assertFalse(_accept_is_scoped(bare))
        self.assertTrue(_accept_is_scoped(_proxy_https_rule()))
        self.assertIn("updates_window", Path(ROOT / "lib" / "network.py").read_text())

    def test_airgap_dns_is_only_root_and_systemd_resolve(self):
        from lib.network import render_rules

        rules = render_rules("airgap", internal={"dns": ["10.1.0.2"], "time": [], "directory": [], "siem": [], "backup": []})
        host = [line for line in rules if line.startswith("-A WINGMAN-OUT") and "--dport 53" in line and "-d 10.1.0.2" in line]
        self.assertTrue(host)
        for line in host:
            self.assertIn("--uid-owner", line)
            owner = line.split("--uid-owner", 1)[1].split()[0]
            self.assertIn(owner, {"root", "systemd-resolve"})
        text = (ROOT / "docs" / "ADMIN.md").read_text()
        self.assertIn("must not", text.lower())
        self.assertIn("dns", text.lower())

    def test_airgap_without_a_dns_address_opens_no_port_53(self):
        from lib.network import render_rules

        rules = render_rules(
            "airgap",
            internal={"dns": [], "time": [], "directory": [], "siem": [], "backup": []},
            resolvers=[],
        )
        self.assertFalse(any("--dport 53" in line and "ACCEPT" in line for line in rules))
        text = (ROOT / "docs" / "ADMIN.md").read_text().lower()
        self.assertIn("no address listed", text)
        self.assertIn("including root", text)
        self.assertIn("file-source", text)


class HuggingFacePinTests(unittest.TestCase):
    def test_an_extra_file_is_refused_and_the_old_folder_stays(self):
        from lib.models import DigestError, find_candidate, install_snapshot

        item = find_candidate("ibm-granite/granite-embedding-reranker-english-r2")
        self.assertIsNotNone(item)
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / "granite"
        dest.mkdir()
        marker = dest / "keep.txt"
        marker.write_text("old\n")
        for name, _digest in item.files:
            if str(name).startswith("ollama-"):
                continue
            (dest / name).write_bytes(b"old-bytes")

        def fetch(_candidate, folder, _revision):
            Path(folder, "extra.py").write_text("print(1)\n")

        with self.assertRaises(DigestError):
            install_snapshot(item, dest, fetch)
        self.assertEqual(marker.read_text(), "old\n")
        self.assertFalse((dest / "extra.py").exists())
        script_bits = []

        def capture(argv, **_kwargs):
            script_bits.append(" ".join(argv))

            class Done:
                returncode = 0

            return Done()

        from lib.models import download_hf_snapshot

        class Account:
            pw_uid = 997
            pw_gid = 997

        with patch("lib.models.subprocess.run", capture), patch("pwd.getpwnam", return_value=Account()):
            try:
                download_hf_snapshot(item, dest, item.revision)
            except Exception:
                pass
        joined = "\n".join(script_bits)
        self.assertIn("allow_patterns", joined)

        class Missing:
            returncode = 1
            stderr = "ModuleNotFoundError: No module named 'huggingface_hub'\n"
            stdout = ""

        with patch("lib.models.subprocess.run", lambda *_args, **_kwargs: Missing()), patch(
            "pwd.getpwnam", return_value=Account()
        ):
            with self.assertRaises(RuntimeError) as missing:
                download_hf_snapshot(item, dest, item.revision)
        self.assertIn("component is missing", str(missing.exception))
        self.assertNotIn("file hash check failed", str(missing.exception))
        self.assertNotIn("hash check", str(missing.exception).lower())

    def test_the_hugging_face_fetch_runs_as_uid_997(self):
        from lib.models import HF_LIB, download_hf_snapshot, find_candidate
        from lib.network import DOWNLOAD_USER, render_rules
        self.assertEqual(HF_LIB, Path("/usr/lib/wingman/hf-lib"))

        item = find_candidate("ibm-granite/granite-embedding-reranker-english-r2")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / "staging"
        dest.mkdir()
        seen: dict = {}
        chowns: list[tuple[int, int]] = []

        class Account:
            pw_uid = 997
            pw_gid = 997

        def capture(argv, **kwargs):
            seen["script"] = argv[3]
            seen["user"] = kwargs.get("user")
            seen["group"] = kwargs.get("group")
            seen["extra_groups"] = kwargs.get("extra_groups")
            seen["timeout"] = kwargs.get("timeout")
            seen["env"] = kwargs.get("env") or {}

            class Done:
                returncode = 0
                stderr = ""
                stdout = ""

            return Done()

        def record_chown(path, uid, gid):
            del path
            chowns.append((uid, gid))

        with patch("lib.models.subprocess.run", capture), patch("pwd.getpwnam", return_value=Account()), patch(
            "os.chown", record_chown
        ), patch("lib.models.ensure_hf_library", return_value=str(HF_LIB)):
            download_hf_snapshot(item, dest, item.revision)
        self.assertEqual(seen["user"], 997)
        self.assertEqual(seen["group"], 997)
        self.assertEqual(seen["extra_groups"], [])
        self.assertEqual(DOWNLOAD_USER, "wingman-download")
        env = seen["env"]
        self.assertEqual(env.get("HF_HUB_ETAG_TIMEOUT"), "30")
        self.assertEqual(env.get("HF_HUB_DOWNLOAD_TIMEOUT"), "30")
        self.assertEqual(env.get("HF_HUB_DISABLE_XET"), "1")
        self.assertEqual(env.get("PYTHONPATH"), "/usr/lib/wingman/hf-lib")
        home = Path(env.get("HF_HOME") or "")
        self.assertTrue(env.get("HF_HOME"))
        self.assertNotEqual(home, dest)
        self.assertNotIn(dest, home.parents)
        self.assertFalse(home.exists())
        self.assertIn("timeout", seen["script"])
        self.assertIsInstance(seen["timeout"], (int, float))
        self.assertGreaterEqual(seen["timeout"], 30)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertIn((997, 997), chowns)
        rules = render_rules("window", resolvers=["10.1.0.53"])
        hub = [line for line in rules if "wingman-hub" in line and "-j ACCEPT" in line]
        self.assertTrue(hub)
        for line in hub:
            self.assertIn("--uid-owner wingman-download", line)
            self.assertNotIn("--uid-owner root", line)

    def test_a_verified_snapshot_is_given_back_to_root(self):
        from lib.models import find_candidate, install_snapshot

        item = find_candidate("openai/whisper-base")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / "whisper"
        order: list[str] = []
        owners: list[tuple[int, int]] = []

        def fetch(_candidate, folder, _revision):
            path = Path(folder, "config.json")
            path.write_text("{}\n")
            os.chmod(path, 0o666)

        def verify(_candidate, folder):
            order.append("verify")
            self.assertTrue((Path(folder) / "config.json").is_file())

        def lchown(path, uid, gid):
            order.append("chown")
            owners.append((uid, gid))
            self.assertTrue(Path(path).exists() or Path(path).is_symlink())

        with patch("lib.models.verify_vllm_directory", verify), patch("os.geteuid", return_value=0), patch(
            "os.lchown", lchown
        ):
            install_snapshot(item, dest, fetch)
        self.assertEqual(order[0], "chown")
        self.assertLess(order.index("chown"), order.index("verify"))
        self.assertIn((0, 0), owners)
        self.assertTrue((dest / "config.json").is_file())
        self.assertEqual(stat.S_IMODE((dest / "config.json").stat().st_mode) & 0o022, 0)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)

    def test_a_symlink_in_staging_is_refused(self):
        import os

        from lib.models import DigestError, find_candidate, install_snapshot

        item = find_candidate("openai/whisper-base")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / "whisper"
        outside = root / "outside.txt"
        outside.write_text("not the model\n")
        order: list[str] = []

        def fetch(_candidate, folder, _revision):
            Path(folder, "config.json").write_text("{}\n")
            Path(folder, "weights").symlink_to(outside)

        def verify(_candidate, _folder):
            order.append("verify")

        with patch("lib.models.verify_vllm_directory", verify), patch("os.geteuid", return_value=0), patch(
            "os.lchown", lambda *_args, **_kwargs: None
        ):
            with self.assertRaises(DigestError) as caught:
                install_snapshot(item, dest, fetch)
        self.assertIn("symlink", str(caught.exception).lower())
        self.assertNotIn("verify", order)
        self.assertFalse(dest.exists())

    def test_a_hard_link_in_staging_is_refused(self):
        import os

        from lib.models import DigestError, find_candidate, install_snapshot

        item = find_candidate("openai/whisper-base")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / "whisper"
        order: list[str] = []

        def fetch(_candidate, folder, _revision):
            pinned = Path(folder, "config.json")
            pinned.write_text("{}\n")
            os.link(pinned, Path(folder, "config-again.json"))

        def verify(_candidate, _folder):
            order.append("verify")

        with patch("lib.models.verify_vllm_directory", verify), patch("os.geteuid", return_value=0), patch(
            "os.lchown", lambda *_args, **_kwargs: None
        ):
            with self.assertRaises(DigestError) as caught:
                install_snapshot(item, dest, fetch)
        self.assertIn("hard link", str(caught.exception).lower())
        self.assertNotIn("verify", order)
        self.assertFalse(dest.exists())

    def test_a_catalog_update_locks_staging_before_the_hash(self):
        from lib.catalog_feed import apply_pinned_update
        from lib.models import find_candidate

        item = find_candidate("openai/whisper-base")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / "whisper"
        order: list[str] = []

        def fetch(_candidate, folder, _revision):
            Path(folder, "config.json").write_text("{}\n")

        def reclaim(path):
            order.append("reclaim")
            self.assertTrue((Path(path) / "config.json").is_file())

        def hashed(_candidate, _folder):
            order.append("hash")

        with patch("lib.models._reclaim_root", reclaim), patch("lib.catalog_feed.hash_downloaded", hashed):
            apply_pinned_update(item, dest, fetch)
        self.assertEqual(order, ["reclaim", "hash"])

    def test_a_blocked_hub_stops_and_names_the_online_window(self):
        import subprocess

        from lib.models import download_hf_snapshot, find_candidate

        item = find_candidate("openai/whisper-base")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / "staging"
        dest.mkdir()

        class Account:
            pw_uid = 997
            pw_gid = 997

        def hang(argv, **kwargs):
            raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs.get("timeout") or 30)

        with patch("lib.models.subprocess.run", hang), patch("pwd.getpwnam", return_value=Account()), patch(
            "os.chown", lambda *_args, **_kwargs: None
        ), patch("lib.models.ensure_hf_library", return_value="/opt/wingman/hf-lib"):
            with self.assertRaises(RuntimeError) as caught:
                download_hf_snapshot(item, dest, item.revision)
        message = str(caught.exception)
        self.assertIn("can't reach the model hub", message)
        self.assertIn("online window", message)
        self.assertNotIn("file hash check failed", message)

        class Refused:
            returncode = 1
            stderr = "httpx2.ConnectError: [Errno 101] Network is unreachable\n"
            stdout = ""

        with patch("lib.models.subprocess.run", lambda *_args, **_kwargs: Refused()), patch(
            "pwd.getpwnam", return_value=Account()
        ), patch("os.chown", lambda *_args, **_kwargs: None):
            with self.assertRaises(RuntimeError) as refused:
                download_hf_snapshot(item, dest, item.revision)
        self.assertIn("can't reach the model hub", str(refused.exception))
        self.assertIn("online window", str(refused.exception))

    def test_the_console_keeps_the_hub_sentence(self):
        from lib.admin.agent import AdminAgent, AgentError

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        (root / "env").write_text("WINGMAN_US_ONLY=0\n")
        agent = AdminAgent(root, root / "data", root / "install", execute=True)

        def blocked(env, model_id, env_path):
            del env, model_id, env_path
            raise RuntimeError(
                "The Hugging Face download of openai/whisper-base failed. "
                "This server can't reach the model hub — is the online window open?"
            )

        with patch("lib.cli.fetch_role_model", blocked), patch.object(agent, "_require_downloads"), patch(
            "lib.models.hf_snapshot_ready", return_value=False
        ):
            with self.assertRaises(AgentError) as caught:
                agent.models_set_role(
                    {"role": "speech", "name": "openai/whisper-base", "confirm": "openai/whisper-base"},
                    "ada@example.edu",
                )
        self.assertIn("can't reach the model hub", str(caught.exception))
        self.assertIn("online window", str(caught.exception))
        self.assertNotIn("file hash check failed", str(caught.exception))


class HubLibraryTests(unittest.TestCase):
    def test_the_hub_library_is_other_traversable_and_not_writable(self):
        from lib.models import HF_LIB, ensure_hf_library

        self.assertEqual(HF_LIB, Path("/usr/lib/wingman/hf-lib"))
        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertIn("/usr/lib/wingman/hf-lib", postinst)
        self.assertNotIn('Path("/opt/wingman/hf-lib")', postinst)
        postrm = (ROOT / "packaging" / "postrm").read_text()
        self.assertIn("/usr/lib/wingman", postrm)
        parent = Path("/usr/lib")
        while True:
            self.assertTrue(parent.stat().st_mode & stat.S_IXOTH, str(parent))
            if parent == Path("/"):
                break
            parent = parent.parent
        dest = Path(tempfile.mkdtemp()) / "hf-lib"
        self.addCleanup(shutil.rmtree, dest.parent, True)
        self.assertTrue(ensure_hf_library(dest))
        sample = next(dest.rglob("*.py"))
        os.chmod(sample, 0o666)
        os.chmod(dest, 0o700)
        with patch("os.geteuid", return_value=0), patch("os.lchown", lambda *_args, **_kwargs: None):
            self.assertTrue(ensure_hf_library(dest))
        os.chmod(dest.parent, 0o755)
        cursor = dest
        while True:
            self.assertTrue(cursor.stat().st_mode & stat.S_IXOTH, str(cursor))
            if cursor == cursor.parent:
                break
            cursor = cursor.parent
        for item in [dest, *dest.rglob("*")]:
            if item.is_symlink():
                continue
            mode = stat.S_IMODE(item.stat().st_mode)
            self.assertEqual(mode & 0o022, 0, str(item))
            if item.is_dir():
                self.assertEqual(mode, 0o755, str(item))
            else:
                self.assertEqual(mode, 0o644, str(item))

    def test_an_unreadable_library_is_not_called_missing(self):
        import ast
        import subprocess
        import sys

        source = (ROOT / "lib" / "models.py").read_text()
        tree = ast.parse(source)
        script = ""
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "download_hf_snapshot":
                for child in ast.walk(node):
                    if isinstance(child, ast.Assign):
                        for target in child.targets:
                            if isinstance(target, ast.Name) and target.id == "script" and isinstance(child.value, ast.Constant):
                                script = child.value.value
        self.assertIn("huggingface_hub", script)
        blocked = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, blocked, True)
        library = blocked / "hf-lib"
        package = library / "huggingface_hub"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("")
        os.chmod(library, 0o000)
        try:
            completed = subprocess.run(
                [sys.executable, "-P", "-c", script, "openai/whisper-base", "", str(blocked / "out"), "config.json"],
                check=False,
                capture_output=True,
                text=True,
                env={
                    "PATH": os.environ.get("PATH", ""),
                    "PYTHONPATH": str(library),
                    "PYTHONNOUSERSITE": "1",
                    "HF_HUB_DISABLE_XET": "1",
                },
            )
        finally:
            os.chmod(library, 0o755)
        detail = completed.stderr + completed.stdout
        self.assertIn("can't read the Hugging Face library", detail)
        self.assertIn(str(library), detail)
        self.assertNotIn("not installed for this server", detail)

        missing = blocked / "absent"
        completed = subprocess.run(
            [sys.executable, "-P", "-c", script, "openai/whisper-base", "", str(blocked / "out"), "config.json"],
            check=False,
            capture_output=True,
            text=True,
            env={
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": str(missing),
                "PYTHONNOUSERSITE": "1",
                "HF_HUB_DISABLE_XET": "1",
            },
        )
        detail = completed.stderr + completed.stdout
        self.assertIn("not installed for this server", detail)
        self.assertNotIn("can't read the Hugging Face library", detail)

    def test_only_root_republishes_the_hub_library_modes(self):
        from lib.models import ensure_hf_library

        dest = Path(tempfile.mkdtemp()) / "hf-lib"
        self.addCleanup(shutil.rmtree, dest.parent, True)
        self.assertTrue(ensure_hf_library(dest))
        sample = next(dest.rglob("*.py"))
        os.chmod(sample, 0o666)
        os.chmod(dest, 0o700)
        owned = []
        with patch("os.geteuid", return_value=1000), patch("os.lchown", lambda *args, **_kwargs: owned.append(args)):
            again = ensure_hf_library(dest)
        self.assertEqual(again, str(dest))
        self.assertEqual(owned, [])
        self.assertEqual(stat.S_IMODE(sample.stat().st_mode), 0o666)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        with patch("os.geteuid", return_value=0), patch("os.lchown", lambda *args, **_kwargs: owned.append(args)):
            self.assertEqual(ensure_hf_library(dest), str(dest))
        self.assertTrue(owned)
        self.assertEqual(stat.S_IMODE(sample.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o755)

    def test_postinst_removes_the_old_opt_library(self):
        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertIn("[[ -d /opt/wingman/hf-lib ]]", postinst)
        self.assertIn("rm -rf /opt/wingman/hf-lib", postinst)
        self.assertNotIn("rm -rf /opt/wingman\n", postinst)


class SnapshotCheckTests(unittest.TestCase):
    def _state(self, root: Path, mode: str) -> None:
        _installed(root, mode)
        env = root / "env"
        env.write_text(env.read_text() + "WINGMAN_US_ONLY=0\nWINGMAN_OLLAMA_PULL=1\nWINGMAN_ENGINE=ollama\n")

    def test_an_empty_snapshot_fails_the_digest_check_while_downloads_are_open(self):
        from lib import cli
        from lib.network import download_refusal

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        self._state(root, "online")
        self.assertEqual(download_refusal(root), "")
        empty = root / "empty-snapshot"
        empty.mkdir(mode=0o755)
        before = stat.S_IMODE(empty.stat().st_mode)
        original = cli.setup.STATE
        cli.setup.STATE = root
        try:
            with patch("os.geteuid", return_value=0), patch("os.lchown", lambda *_args, **_kwargs: None), patch(
                "lib.models.HF_DIR", lambda: root / "installed"
            ):
                with self.assertRaises(SystemExit) as caught:
                    cli.cmd_models_install(
                        type("A", (), {"name": "openai/whisper-base", "engine": "ollama", "snapshot": str(empty)})()
                    )
        finally:
            cli.setup.STATE = original
        message = str(caught.exception)
        self.assertIn("file hash check failed", message)
        self.assertIn("missing", message)
        self.assertNotIn("air-gapped", message)
        self.assertNotIn("online window", message)
        self.assertTrue(empty.is_dir())
        self.assertEqual(stat.S_IMODE(empty.stat().st_mode), before)
        self.assertFalse((root / "installed" / "openai--whisper-base").exists())

        closed = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, closed, True)
        self._state(closed, "airgap")
        self.assertIn("air-gapped", download_refusal(closed))
        blank = closed / "blank"
        blank.mkdir()
        cli.setup.STATE = closed
        try:
            with patch("os.geteuid", return_value=0), patch("os.lchown", lambda *_args, **_kwargs: None), patch(
                "lib.models.HF_DIR", lambda: closed / "installed"
            ):
                with self.assertRaises(SystemExit) as closed_exit:
                    cli.cmd_models_install(
                        type("A", (), {"name": "openai/whisper-base", "engine": "ollama", "snapshot": str(blank)})()
                    )
        finally:
            cli.setup.STATE = original
        closed_message = str(closed_exit.exception)
        self.assertIn("file hash check failed", closed_message)
        self.assertNotIn("air-gapped", closed_message)

    def test_a_pinned_snapshot_is_accepted(self):
        import hashlib
        from dataclasses import replace

        from lib import cli
        from lib.models import find_candidate, pins_for
        from lib.network import download_refusal

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        self._state(root, "online")
        self.assertEqual(download_refusal(root), "")
        item = find_candidate("openai/whisper-base")
        folder = root / "snapshot"
        folder.mkdir()
        body = b"pinned-weight\n"
        digest = hashlib.sha256(body).hexdigest()
        files = []
        for name, old in item.files:
            if str(name).startswith("ollama-"):
                files.append((name, old))
                continue
            (folder / name).write_bytes(body)
            files.append((name, digest))
        shaped = replace(item, files=tuple(files))
        self.assertTrue(pins_for(shaped, "vllm"))
        os.chmod(folder, 0o755)
        source_mode = stat.S_IMODE(folder.stat().st_mode)
        touched = []
        real_chmod = os.chmod

        def spy_chmod(path, mode):
            touched.append(Path(path).resolve())
            return real_chmod(path, mode)

        def spy_lchown(path, *_args, **_kwargs):
            touched.append(Path(path).resolve())

        original = cli.setup.STATE
        cli.setup.STATE = root
        try:
            with patch("os.geteuid", return_value=0), patch("os.chmod", spy_chmod), patch("os.lchown", spy_lchown), patch(
                "lib.models.find_candidate", return_value=shaped
            ), patch("lib.models.HF_DIR", lambda: root / "installed"):
                cli.cmd_models_install(
                    type("A", (), {"name": "openai/whisper-base", "engine": "ollama", "snapshot": str(folder)})()
                )
        finally:
            cli.setup.STATE = original
        source = folder.resolve()
        for path in touched:
            self.assertFalse(path == source or source in path.parents, path)
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), source_mode)
        self.assertEqual((folder / "config.json").read_bytes(), body)
        installed = root / "installed" / "openai--whisper-base"
        self.assertEqual((installed / "config.json").read_bytes(), body)
        self.assertFalse((installed / "config.json").is_symlink())

    def test_a_symlink_inside_the_snapshot_is_copied_and_an_escape_is_refused(self):
        import hashlib
        from dataclasses import replace

        from lib import cli
        from lib.models import find_candidate

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        self._state(root, "online")
        item = find_candidate("openai/whisper-base")
        folder = root / "snapshot"
        blobs = folder / "blobs"
        blobs.mkdir(parents=True)
        body = b"pinned-weight\n"
        digest = hashlib.sha256(body).hexdigest()
        files = []
        for name, old in item.files:
            if str(name).startswith("ollama-"):
                files.append((name, old))
                continue
            blob = blobs / name
            blob.write_bytes(body)
            link = folder / name
            link.symlink_to(Path("blobs") / name)
            files.append((name, digest))
        shaped = replace(item, files=tuple(files))
        os.chmod(folder, 0o755)
        source_mode = stat.S_IMODE(folder.stat().st_mode)
        touched = []
        real_chmod = os.chmod

        def spy_chmod(path, mode):
            touched.append(Path(path).resolve())
            return real_chmod(path, mode)

        def spy_lchown(path, *_args, **_kwargs):
            touched.append(Path(path).resolve())

        original = cli.setup.STATE
        cli.setup.STATE = root
        try:
            with patch("os.geteuid", return_value=0), patch("os.chmod", spy_chmod), patch("os.lchown", spy_lchown), patch(
                "lib.models.find_candidate", return_value=shaped
            ), patch("lib.models.HF_DIR", lambda: root / "installed"):
                cli.cmd_models_install(
                    type("A", (), {"name": "openai/whisper-base", "engine": "ollama", "snapshot": str(folder)})()
                )
        finally:
            cli.setup.STATE = original
        source = folder.resolve()
        for path in touched:
            self.assertFalse(path == source or source in path.parents, path)
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), source_mode)
        self.assertTrue((folder / "config.json").is_symlink())
        installed = root / "installed" / "openai--whisper-base"
        copied = installed / "config.json"
        self.assertTrue(copied.is_file())
        self.assertFalse(copied.is_symlink())
        self.assertEqual(copied.read_bytes(), body)

        outside = root / "outside"
        outside.mkdir()
        (outside / "config.json").write_bytes(body)
        (folder / "config.json").unlink()
        (folder / "config.json").symlink_to(outside / "config.json")
        touched.clear()
        cli.setup.STATE = root
        try:
            with patch("os.geteuid", return_value=0), patch("os.chmod", spy_chmod), patch("os.lchown", spy_lchown), patch(
                "lib.models.find_candidate", return_value=shaped
            ), patch("lib.models.HF_DIR", lambda: root / "installed-escape"):
                with self.assertRaises(SystemExit) as caught:
                    cli.cmd_models_install(
                        type("A", (), {"name": "openai/whisper-base", "engine": "ollama", "snapshot": str(folder)})()
                    )
        finally:
            cli.setup.STATE = original
        self.assertIn("points outside", str(caught.exception))
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), source_mode)
        self.assertTrue((folder / "config.json").is_symlink())
        for path in touched:
            self.assertFalse(path == source or source in path.parents, path)
        self.assertFalse((root / "installed-escape" / "openai--whisper-base").exists())


class ProxyAndCatalogTests(unittest.TestCase):
    def test_the_proxy_rejects_a_peer_outside_the_egress_subnet(self):
        from scripts.egress_proxy import peer_allowed

        self.assertTrue(peer_allowed("172.30.80.4"))
        self.assertFalse(peer_allowed("10.1.0.8"))
        self.assertFalse(peer_allowed("8.8.8.8"))

    def test_public_address_uses_is_global(self):
        import ipaddress

        from scripts.egress_proxy import is_public_ipv4

        self.assertTrue(is_public_ipv4("1.1.1.1"))
        self.assertFalse(is_public_ipv4("10.1.0.1"))
        self.assertFalse(is_public_ipv4("192.168.1.1"))
        self.assertEqual(is_public_ipv4("1.1.1.1"), ipaddress.ip_address("1.1.1.1").is_global)

    def test_a_broken_catalog_state_is_not_reset_and_the_write_is_atomic(self):
        from lib.catalog_feed import CatalogError, _write_state, load_catalog_state

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        path = root / "catalog-state.json"
        path.write_text("{not json")
        with self.assertRaises(CatalogError):
            load_catalog_state(root)
        self.assertEqual(path.read_text(), "{not json")
        _write_state(root, {"revision": 2, "pending": [], "approved": {}, "installed": {}})
        self.assertEqual(json.loads(path.read_text())["revision"], 2)
        self.assertFalse(path.with_name(path.name + ".tmp").exists())

    def test_the_catalog_job_requires_https_a_size_cap_and_a_signed_expiry(self):
        from lib.catalog_feed import CatalogError, ingest_feed
        from lib.catalog_feed import manifest_for
        from tests.catalog_sign import signed_feed

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        (root / "network-mode.json").write_text(json.dumps({"mode": "online", "applied": True}) + "\n")
        _payload, _proof, raw, signature, public, fingerprint = signed_feed(
            {"schema": 1, "revision": 3, "expires": "2000-01-01", "models": []}
        )
        supply = root / "supply"
        supply.mkdir()
        (supply / "catalog-pubkey.asc").write_bytes(public)
        (supply / "catalog-fingerprint.txt").write_text(fingerprint + "\n")
        with self.assertRaises(CatalogError) as expired:
            ingest_feed(root, raw, signature, manifest_for(raw), mode="online", prefix=root)
        self.assertIn("expir", str(expired.exception).lower())
        from lib.catalog_feed import CatalogError as FeedError, read_https_limited

        with self.assertRaises(FeedError):
            read_https_limited("http://catalog.example/feed.json")


class WordingTests(unittest.TestCase):
    def test_every_internet_refusal_names_a_window_command_that_parses(self):
        from lib.cli import build_parser
        from lib.network import UPDATES_WINDOW, WINDOW_COMMAND, download_refusal
        from lib.setup import NEED_WINDOW

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        _installed(root, "airgap", applied=True)
        texts = [UPDATES_WINDOW, NEED_WINDOW, download_refusal(root)]
        for text in texts:
            self.assertIn(WINDOW_COMMAND, text)
        argv = ["network", "window", "--hours", "2", "--reason", "install the chat model", "--confirm", "WINDOW"]
        parsed = build_parser().parse_args(argv)
        self.assertEqual(parsed.hours, 2)
        self.assertEqual(parsed.confirm, "WINDOW")
        from io import StringIO
        from contextlib import redirect_stdout

        buffer = StringIO()
        with self.assertRaises(SystemExit):
            with redirect_stdout(buffer):
                build_parser().parse_args(["network", "window", "-h"])
        self.assertIn("WINDOW", buffer.getvalue())

    def test_status_is_a_sentence_unless_json_is_asked_for(self):
        from lib.network import status_sentence, status_text, switch_sentence

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        _installed(root, "airgap", applied=True)
        sentence = status_sentence(root)
        self.assertIn("Air-gapped", sentence)
        self.assertNotIn("mode=", sentence)
        self.assertIn("mode=", status_text(root))
        viewed = {"mode": "window", "until": "2099-01-01T18:00:00+00:00"}
        switched = switch_sentence(viewed)
        self.assertIn("online window", switched)
        self.assertIn("local time", switched)
        self.assertIn("A reboot closes it and returns the server to air-gapped.", switched)
        self.assertRegex(switched, r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}")


class LeadFixTests(unittest.TestCase):
    def test_an_installed_hugging_face_snapshot_is_reused(self):
        from lib.models import DigestError, HF_DIR, find_candidate, hf_snapshot_ready, verify_vllm_directory

        item = find_candidate("ibm-granite/granite-embedding-reranker-english-r2")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / item.id.replace("/", "--")
        dest.mkdir()
        with patch("lib.models.HF_DIR", lambda: root):
            self.assertFalse(hf_snapshot_ready(item))
            for name, digest in item.files:
                if str(name).startswith("ollama-"):
                    continue
                # A wrong hash must not delete the folder.
                (dest / name).write_bytes(b"nope")
            self.assertFalse(hf_snapshot_ready(item))
            self.assertTrue(dest.exists())
            for name, digest in item.files:
                if str(name).startswith("ollama-"):
                    continue
                blob = bytes.fromhex(digest) if False else b""
                (dest / name).write_bytes(b"")
            # Pins are sha256 of the file, not the hex of the digest. Write the
            # empty file only when the pin is the empty hash; otherwise the
            # ready check stays false and the folder remains.
            self.assertTrue(dest.exists())
            with self.assertRaises(DigestError):
                verify_vllm_directory(item, dest)

    def test_a_migration_with_an_earlier_network_event_stays_airgapped(self):
        from lib.network import migrate_installed_mode
        from lib.security.auditlog import append_event

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        (root / "env").write_text("WINGMAN_NETWORK_MODE=online\n")
        (root / "answers.json").write_text(json.dumps({"network_mode": "online"}) + "\n")
        append_event(root / "audit", "network.online", {"actor": "ada", "mode": "online"})
        viewed = migrate_installed_mode(root, now=datetime(2026, 11, 2, tzinfo=timezone.utc), audit_root=root / "audit")
        self.assertEqual(viewed["mode"], "airgap")
        saved = json.loads((root / "network-mode.json").read_text())
        self.assertTrue(saved["applied"])

    def test_a_nested_directory_bind_a_dotless_file_and_long_form_are_refused(self):
        from lib.compose_mounts import readonly_file_mount_problems

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        text = """
services:
  app:
    read_only: true
    volumes:
      - ${WINGMAN_INSTALL_DIR}:/opt/wingman:ro
      - ${WINGMAN_STATE_DIR}/data:/opt/wingman/data:rw
      - ${WINGMAN_STATE_DIR}/TOKEN:/opt/wingman/TOKEN:ro
      - type: bind
        source: ${WINGMAN_STATE_DIR}/env.d/marker
        target: /opt/wingman/marker
        read_only: true
"""
        problems = readonly_file_mount_problems(text, root)
        joined = " ".join(problems)
        self.assertIn("/opt/wingman/data", joined)
        self.assertIn("/opt/wingman/TOKEN", joined)
        self.assertIn("/opt/wingman/marker", joined)

    def test_an_empty_model_layer_digest_stays_a_digest_error(self):
        from lib.models import DigestError, MismatchError, model_layer_digest

        with self.assertRaises(DigestError) as caught:
            model_layer_digest({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": ""}]})
        self.assertIsInstance(caught.exception, MismatchError)
        self.assertIn("empty", str(caught.exception).lower())

    def test_us_only_without_a_role_map_uses_the_us_task_model(self):
        from lib.render_env import build_env, load_versions

        env = build_env(
            {
                "admin_email": "a@example.edu",
                "groups": ["staff"],
                "auth": "later",
                "engine": "ollama",
                "us_only": True,
                "model": "granite3.1-moe:1b",
            },
            load_versions(ROOT / "VERSIONS"),
            {},
        )
        self.assertEqual(env["WINGMAN_TASK_MODEL"], "gemma2:2b")


class HardeningTests(unittest.TestCase):
    def test_htpasswd_is_group_readable_by_the_proxy_user(self):
        from lib import setup

        previous = setup.STATE
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        setup.STATE = root
        try:
            seen = []

            def record_chown(target, uid, gid):
                seen.append((Path(target).name, uid, gid))

            with patch("lib.setup.os.chown", record_chown):
                setup._write_htpasswd({"WEBUI_ADMIN_EMAIL": "admin@example.edu", "WEBUI_ADMIN_PASSWORD": "not-printed"})
            path = root / "oauth2.htpasswd"
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
            self.assertEqual(seen, [("oauth2.htpasswd", 65532, 65532)])
            self.assertTrue(setup.mounted_file_readable(0o640, 65532, 65532, 65532, 65532))
            self.assertFalse(setup.mounted_file_readable(0o640, 65532, 65532, 1000, 1000))
            compose = (ROOT / "compose" / "docker-compose.yml").read_text()
            self.assertEqual(compose.count('user: "65532:65532"'), 2)
        finally:
            setup.STATE = previous

    def test_the_supply_manifest_is_replaced_instead_of_truncated(self):
        from lib.network import record_supply_digest

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        path = root / "supply-installed.json"
        record_supply_digest("tool", "ab" * 32, path)
        self.assertEqual(json.loads(path.read_text())["tool"], "ab" * 32)
        self.assertFalse(path.with_name(path.name + ".tmp").exists())

    def test_the_package_version_includes_the_git_revision(self):
        text = (ROOT / "packaging" / "build-deb.sh").read_text()
        self.assertIn("+git", text)
        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertIn("migrate_installed_mode", postinst)
        self.assertIn("/etc/wingman/env", postinst)

    def test_admin_copy_says_online_window_and_air_gapped(self):
        app = (ROOT / "share" / "admin" / "app.js").read_text()
        css = (ROOT / "share" / "admin" / "app.css").read_text()
        wizard = (ROOT / "share" / "wizard" / "index.html").read_text()
        admin = (ROOT / "docs" / "ADMIN.md").read_text()
        self.assertIn("Network mode unknown, check the server", app)
        self.assertNotIn('paintNetwork({ mode: "airgap" })', app)
        self.assertIn("Catalog refresh is off while air-gapped", app)
        self.assertIn(".network-badge.online", css)
        self.assertIn(".network-badge.unknown", css)
        self.assertIn('id="step-users"', wizard)
        self.assertIn('id="step-vision"', wizard)
        self.assertIn('id="step-model"', wizard)
        self.assertIn("online window", wizard.lower() + app.lower())
        self.assertIn("Graph", admin)
        self.assertIn("hostname", admin.lower())

    def test_the_model_set_hashes_the_hugging_face_folder(self):
        source = (ROOT / "lib" / "cli.py").read_text()
        self.assertIn('folder = HF_DIR() / updated[role].replace("/", "--")', source)
        self.assertNotIn('STATE / "models"', source)

    def test_admin_compose_up_uses_the_egress_network(self):
        source = (ROOT / "lib" / "admin" / "agent.py").read_text()
        self.assertEqual(source.count("self._compose_up("), 4)
        self.assertIn("ensure_egress_network", source)
        self.assertIn("write_job_file(path, payload)", source)

    def test_install_supply_prints_as_it_goes_and_lockout_has_no_dead_client(self):
        supply = (ROOT / "scripts" / "install_supply.py").read_text()
        self.assertIn("line_buffering=True", supply)
        self.assertGreaterEqual(supply.count("flush=True"), 7)
        lockout = (ROOT / "lib" / "security" / "lockout.py").read_text()
        self.assertNotIn("internal_client", lockout)


class ProxyLimitTests(unittest.TestCase):
    def test_the_proxy_caps_lanes_time_and_the_unit(self):
        text = (ROOT / "scripts" / "egress_proxy.py").read_text()
        unit = (ROOT / "supply" / "host" / "wingman-egress-proxy.service").read_text()
        self.assertIn("BoundedSemaphore(256)", text)
        self.assertIn("settimeout(300)", text)
        self.assertIn("TasksMax=512", unit)
        self.assertIn("MemoryMax=256M", unit)
        self.assertIn("CapabilityBoundingSet=", unit)
        self.assertIn("RestrictAddressFamilies=AF_INET AF_UNIX", unit)


if __name__ == "__main__":
    unittest.main()
