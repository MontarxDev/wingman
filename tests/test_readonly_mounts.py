"""Read-only containers must not bind a missing file inside a read-only parent.

runc creates a file mountpoint with openat. Directory binds are created with
mkdir while the container root is still writable, and the root is remounted
read-only only after the mounts exist. A file whose parent is already a
read-only bind is different: openat returns EROFS, which is the wizard
failure `openat chat-gate.env: read-only file system`. The file has to
already be in that parent (a baked mountpoint) or the parent has to be a
tmpfs, a named volume, or a read-write bind.
"""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from lib.compose_mounts import readonly_file_mount_problems

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose" / "docker-compose.yml"


class ReadOnlyMountTests(unittest.TestCase):
    def test_shipped_compose_has_no_file_bind_inside_a_readonly_parent(self) -> None:
        problems = readonly_file_mount_problems(COMPOSE.read_text())
        self.assertEqual(problems, [])

    def test_a_file_inside_a_readonly_install_bind_is_rejected(self) -> None:
        sample = """
services:
  chat-gate:
    <<: *lockdown
    volumes:
      - ${WINGMAN_INSTALL_DIR}:/opt/wingman:ro
      - ${WINGMAN_STATE_DIR}/env.d/chat-gate:/opt/wingman/chat-gate.env:ro
    tmpfs:
      - /tmp
      - /run
"""
        problems = readonly_file_mount_problems(sample)
        self.assertEqual(len(problems), 1)
        self.assertIn("/opt/wingman/chat-gate.env", problems[0])
        self.assertIn("chat-gate", problems[0])

    def test_a_file_on_the_writable_root_or_under_tmpfs_is_accepted(self) -> None:
        sample = """
services:
  ollama-proxy:
    read_only: true
    volumes:
      - ${WINGMAN_INSTALL_DIR}/compose/ollama_proxy.py:/opt/wingman/ollama_proxy.py:ro
      - ${WINGMAN_STATE_DIR}/env.d/ollama-proxy:/opt/wingman/ollama-proxy.env:ro
    tmpfs:
      - /run
  gate:
    read_only: true
    volumes:
      - ${WINGMAN_STATE_DIR}/env.d/chat-gate:/run/wingman/chat-gate.env:ro
    tmpfs:
      - /run
"""
        self.assertEqual(readonly_file_mount_problems(sample), [])

    def test_a_file_already_in_the_bound_tree_is_a_baked_mountpoint(self) -> None:
        sample = """
services:
  chat-gate:
    read_only: true
    volumes:
      - ${WINGMAN_INSTALL_DIR}:/opt/wingman:ro
      - ${WINGMAN_INSTALL_DIR}/compose/chat_gate.py:/opt/wingman/compose/chat_gate.py:ro
"""
        self.assertEqual(readonly_file_mount_problems(sample), [])

    def test_the_gate_file_stays_private_and_is_mounted_on_the_run_tmpfs(self) -> None:
        writer = (ROOT / "lib" / "env_scope.py").read_text()
        self.assertIn("O_NOFOLLOW", writer)
        self.assertIn("0o600", writer)
        compose = COMPOSE.read_text()
        self.assertNotIn("/opt/wingman/chat-gate.env", compose)
        gate = compose.split("\n  chat-gate:\n", 1)[1].split("\n  webui-guard:\n", 1)[0]
        self.assertIn("WINGMAN_GATE_ENV: /run/wingman/chat-gate.env", gate)
        mount = gate.split("env.d/chat-gate:", 1)[1].splitlines()[0]
        self.assertIn("/run/wingman/chat-gate.env:ro", mount)
        self.assertIn("env_file:", gate)
        self.assertIn('"/run/wingman/chat-gate.env"', (ROOT / "lib" / "chatgate.py").read_text())
        script = (ROOT / "tests" / "e2e_deb.sh").read_text()
        self.assertLess(script.index("preflight_compose_mounts.sh"), script.index("packaging/build-deb.sh"))

    def test_compose_uses_the_egress_network_egress_sh_creates(self) -> None:
        block = COMPOSE.read_text().split("\n  egress:\n", 1)[1].split("\n  sandbox:\n", 1)[0]
        self.assertIn("name: localdesk_egress", block)
        self.assertIn("external: true", block)
        self.assertNotIn("ipam:", block)
        script = (ROOT / "scripts" / "egress.sh").read_text()
        self.assertIn("localdesk_egress", script)
        self.assertIn("172.30.80.0/24", script)
        self.assertIn("172.30.80.1", script)

    def test_a_missing_egress_network_is_created_on_the_pinned_subnet(self) -> None:
        from lib.setup import ensure_egress_network

        calls = []

        def runner(argv):
            calls.append(tuple(argv))
            if argv[1:3] == ["network", "inspect"]:
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="not found")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        ensure_egress_network(log=lambda *_args: None, runner=runner)
        self.assertEqual(calls[0][:3], ("docker", "network", "inspect"))
        self.assertEqual(calls[0][3], "localdesk_egress")
        self.assertEqual(calls[1][:5], ("docker", "network", "create", "--driver", "bridge"))
        self.assertIn("--subnet", calls[1])
        self.assertIn("172.30.80.0/24", calls[1])
        self.assertIn("172.30.80.1", calls[1])
        self.assertEqual(calls[1][-1], "localdesk_egress")

    def test_an_existing_egress_network_on_the_pinned_subnet_is_kept(self) -> None:
        from lib.setup import ensure_egress_network

        calls = []
        payload = [{"Name": "localdesk_egress", "IPAM": {"Config": [{"Subnet": "172.30.80.0/24"}]}, "Containers": {}}]

        def runner(argv):
            calls.append(tuple(argv))
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")

        ensure_egress_network(log=lambda *_args: None, runner=runner)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1:3], ("network", "inspect"))

    def test_a_busy_egress_network_on_another_subnet_is_left_in_place(self) -> None:
        from lib.setup import ensure_egress_network

        calls = []
        payload = [
            {
                "IPAM": {"Config": [{"Subnet": "172.18.0.0/16"}]},
                "Containers": {"abc": {"Name": "caddy"}},
            }
        ]

        def runner(argv):
            calls.append(tuple(argv))
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")

        ensure_egress_network(log=lambda *_args: None, runner=runner)
        self.assertEqual([row[1:3] for row in calls], [("network", "inspect")])
