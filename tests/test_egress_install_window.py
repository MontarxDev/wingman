"""The running egress proxy during the install window.

systemd starts `python3 /opt/wingman/scripts/egress_proxy.py`. That puts the
scripts directory on sys.path, not the install root. An in-process import from
the test suite already has the repo on the path, so it cannot see that failure.
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

# Wizard steps 5-12 dial these through the proxy, or the installer dials them
# on the host while the same flag is open. Apt is not in this set: it is
# standing egress and steps 5-12 do not run apt.
STEP_HOSTS = (
    # 5 chat and 6 embed: ollama pull manifest, then the blob redirect.
    "registry.ollama.ai",
    "dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com",
    # 6 embed reranker and the vLLM step: Hugging Face.
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs-us-1.huggingface.co",
    "cas-bridge.xethub.hf.co",
    "hf.co",
    # 7 assistant (and a later restart) compose pull.
    "registry-1.docker.io",
    "auth.docker.io",
    "production.cloudflare.docker.com",
    "ghcr.io",
    "pkg-containers.githubusercontent.com",
    "quay.io",
    # Step 4 wheels, same open flag. Not a steps 5-12 call.
    "pypi.org",
    "files.pythonhosted.org",
)

# huggingface_hub now redirects blobs here. hf.co is the listed name, and a
# listed name covers its subdomains, so these are not separate allowlist lines.
HF_BLOB_HOSTS = (
    "cdn-lfs.hf.co",
    "transfer.xethub.hf.co",
)


def _names(path: Path) -> list[str]:
    found = []
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            found.append(line)
    return found


class InstallWindowProxyTests(unittest.TestCase):
    def test_the_running_proxy_allows_install_hosts_only_while_the_flag_is_open(self):
        from lib.network import seed_installed_mode

        updates = ROOT / "supply" / "egress-updates.txt"
        allow = ROOT / "supply" / "egress-allowlist.txt"
        listed = _names(updates)
        standing = _names(allow)
        for host in STEP_HOSTS:
            self.assertIn(host, listed)
        self.assertNotIn("r2.cloudflarestorage.com", listed)
        self.assertFalse(any(name.startswith("*") or "*" in name for name in listed))
        self.assertIn("archive.ubuntu.com", standing)
        self.assertIn("security.ubuntu.com", standing)

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            seed_installed_mode(state, "airgap", boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
            flag = state / "egress-updates-open"
            flag.write_text("open\n")
            extra = state / "egress-extra.txt"
            extra.write_text("")
            self.assertEqual(flag.read_text(), "open\n")
            port = _free_port()
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
            env.update(
                {
                    "WINGMAN_STATE_DIR": str(state),
                    "WINGMAN_EGRESS_ALLOWLIST": str(allow),
                    "WINGMAN_EGRESS_UPDATES": str(updates),
                    "WINGMAN_EGRESS_UPDATES_FLAG": str(flag),
                    "WINGMAN_EGRESS_EXTRA": str(extra),
                    "WINGMAN_EGRESS_PROXY_BIND": "127.0.0.1",
                    "WINGMAN_EGRESS_SUBNET": "127.0.0.0/8",
                    "WINGMAN_EGRESS_PROXY_PORT": str(port),
                }
            )
            out_path = state / "proxy.out"
            err_path = state / "proxy.err"
            stdout = open(out_path, "w")
            stderr = open(err_path, "w")
            proc = subprocess.Popen(
                [sys.executable, str(ROOT / "scripts" / "egress_proxy.py")],
                cwd=tmp,
                env=env,
                stdout=stdout,
                stderr=stderr,
            )
            try:
                _wait_until_listening(proc, out_path, err_path)
                blocked = "not-a-wingman-host.example"
                wide = "other.r2.cloudflarestorage.com"
                open_results = {host: _verdict(port, host, err_path) for host in listed}
                refused = {host: verdict for host, verdict in open_results.items() if verdict != "allowed"}
                self.assertEqual(refused, {})
                for host in HF_BLOB_HOSTS:
                    self.assertEqual(_verdict(port, host, err_path), "allowed", host)
                self.assertEqual(_verdict(port, blocked, err_path), "denied")
                self.assertEqual(_verdict(port, wide, err_path), "denied")
                for host in standing:
                    self.assertEqual(_verdict(port, host, err_path), "allowed", host)
                self.assertNotIn("mode check failed", err_path.read_text(errors="replace"))

                flag.unlink()
                closed = [host for host in (*listed, *HF_BLOB_HOSTS) if _verdict(port, host, err_path) != "denied"]
                self.assertEqual(closed, [], f"still allowed after the flag was removed: {closed}")
                self.assertEqual(_verdict(port, blocked, err_path), "denied")
                for host in standing:
                    self.assertEqual(_verdict(port, host, err_path), "allowed", host)

                mode = json.loads((state / "network-mode.json").read_text())
                mode["applied"] = True
                (state / "network-mode.json").write_text(json.dumps(mode) + "\n")
                for host in [*standing, listed[0], blocked]:
                    self.assertEqual(_verdict(port, host, err_path), "denied", host)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                stdout.close()
                stderr.close()

    def test_a_post_install_window_allows_registry_until_it_closes(self):
        from lib.cli import cmd_network_airgap, cmd_network_window, cmd_update
        from lib.network import download_refusal, enforced_airgap

        updates = ROOT / "supply" / "egress-updates.txt"
        allow = ROOT / "supply" / "egress-allowlist.txt"
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "answers.json").write_text(json.dumps({"network_mode": "airgap"}) + "\n")
            (state / "env").write_text("WINGMAN_OLLAMA_PULL=0\n")
            (state / "network-mode.json").write_text(
                json.dumps({"mode": "airgap", "applied": True}) + "\n"
            )
            flag = state / "egress-updates-open"
            extra = state / "egress-extra.txt"
            extra.write_text("")
            self.assertFalse(flag.exists())
            port = _free_port()
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
            env.update(
                {
                    "WINGMAN_STATE_DIR": str(state),
                    "WINGMAN_EGRESS_ALLOWLIST": str(allow),
                    "WINGMAN_EGRESS_UPDATES": str(updates),
                    "WINGMAN_EGRESS_UPDATES_FLAG": str(flag),
                    "WINGMAN_EGRESS_EXTRA": str(extra),
                    "WINGMAN_EGRESS_PROXY_BIND": "127.0.0.1",
                    "WINGMAN_EGRESS_SUBNET": "127.0.0.0/8",
                    "WINGMAN_EGRESS_PROXY_PORT": str(port),
                }
            )
            out_path = state / "proxy.out"
            err_path = state / "proxy.err"
            stdout = open(out_path, "w")
            stderr = open(err_path, "w")
            proc = subprocess.Popen(
                [sys.executable, str(ROOT / "scripts" / "egress_proxy.py")],
                cwd=tmp,
                env=env,
                stdout=stdout,
                stderr=stderr,
            )
            try:
                _wait_until_listening(proc, out_path, err_path)
                self.assertEqual(_verdict(port, "registry.ollama.ai", err_path), "denied")
                open_args = argparse.Namespace(confirm="WINDOW", reason="Install a model", hours=2, totp="")
                close_args = argparse.Namespace(confirm="AIRGAP", reason="Downloads finished", hours=None, totp="")
                with patch("lib.setup.STATE", state), patch("lib.cli._require_root"), patch("lib.cli._cli_totp"):
                    cmd_network_window(open_args)
                    self.assertEqual(download_refusal(state), "")
                    self.assertFalse(enforced_airgap(state))
                    self.assertIn("WINGMAN_OLLAMA_PULL=1", (state / "env").read_text())
                    pulled = []
                    with patch("lib.supply.assert_versions_match_lock"), patch(
                        "lib.supply.assert_minimums"
                    ), patch("lib.supply.update_briefing", return_value=""), patch(
                        "lib.supply.verify_live_digests"
                    ), patch("lib.cli.cmd_backup"), patch("lib.setup._retire_laya"), patch(
                        "lib.cli._compose", side_effect=lambda *args: pulled.append(args)
                    ):
                        cmd_update(argparse.Namespace(yes=True, check=False))
                    self.assertEqual(pulled, [("pull",), ("stop",), ("up", "-d")])
                self.assertEqual(_verdict(port, "registry.ollama.ai", err_path), "allowed")
                self.assertEqual(
                    _verdict(port, "dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com", err_path),
                    "allowed",
                )
                self.assertEqual(_verdict(port, "archive.ubuntu.com", err_path), "allowed")
                with patch("lib.setup.STATE", state), patch("lib.cli._require_root"), patch("lib.cli._cli_totp"):
                    cmd_network_airgap(close_args)
                self.assertFalse(flag.exists())
                self.assertEqual(_verdict(port, "registry.ollama.ai", err_path), "denied")
                self.assertIn("air-gapped", download_refusal(state))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                stdout.close()
                stderr.close()


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _wait_until_listening(proc: subprocess.Popen, out_path: Path, err_path: Path) -> None:
    deadline = time.time() + 5
    while time.time() < deadline:
        if "listening" in out_path.read_text(errors="replace"):
            return
        if proc.poll() is not None:
            raise AssertionError(err_path.read_text(errors="replace") or "egress proxy exited")
        time.sleep(0.05)
    raise AssertionError(err_path.read_text(errors="replace") or "egress proxy did not listen")


def _request(port: int, host: str) -> bytes:
    sock = socket.create_connection(("127.0.0.1", port), timeout=8)
    try:
        sock.settimeout(8)
        sock.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        try:
            return sock.recv(256)
        except socket.timeout:
            return b""
    finally:
        sock.close()


def _verdict(port: int, host: str, err_path: Path) -> str:
    data = _request(port, host)
    status = data.split(b"\r\n", 1)[0]
    if b" 403 " in status:
        return "denied"
    if b" 200 " in status:
        return "allowed"
    # The name was accepted and the dial failed. handle_client has not
    # filled `host` yet, so the log line says "unknown".
    deadline = time.time() + 1
    last_deny = -1
    last_dial = -1
    while time.time() < deadline:
        err = err_path.read_text(errors="replace")
        last_deny = -1
        last_dial = -1
        for index, line in enumerate(err.splitlines()):
            if f"egress denied {host} via proxy" in line:
                last_deny = index
            if f"no public address for {host}" in line or f"egress proxy: {host}:" in line:
                last_dial = index
        if last_deny >= 0 or last_dial >= 0:
            break
        time.sleep(0.02)
    if last_dial > last_deny:
        return "allowed"
    if last_deny >= 0:
        return "denied"
    return "no decision"
