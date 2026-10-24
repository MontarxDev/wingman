"""Baseline image pins, download checks, and container lockdown."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.render_env import pin_embed

ROOT = Path(__file__).resolve().parents[1]


def published_ports(text: str) -> list[str]:
    ports: list[str] = []
    in_ports = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("ports:"):
            in_ports = True
            continue
        if not in_ports:
            continue
        if stripped.startswith("- "):
            ports.append(stripped[2:].strip().strip("'\""))
            continue
        if stripped and not stripped.startswith("#"):
            in_ports = False
    return ports


class HardeningTests(unittest.TestCase):
    def test_images_are_digest_pinned(self):
        images = []
        for line in (ROOT / "VERSIONS").read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.endswith("_IMAGE"):
                images.append((key, value))
        self.assertGreaterEqual(len(images), 11)
        for key, value in images:
            self.assertIn("@sha256:", value, key)
            self.assertNotIn("latest", value.lower(), key)
            self.assertRegex(value, r"@sha256:[0-9a-f]{64}$")

    def test_compose_lockdown_and_published_ports(self):
        text = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertNotIn(":latest", text)
        self.assertNotIn("ipc: host", text)
        self.assertGreaterEqual(text.count("<<: *lockdown"), 11)
        self.assertGreaterEqual(text.count("no-new-privileges:true"), 1)
        self.assertIn("cap_drop:", text)
        self.assertIn("- ALL", text)
        self.assertGreaterEqual(text.count("./telemetry.env"), 11)
        self.assertEqual(
            published_ports(text),
            ["80:80", "443:443", "127.0.0.1:5678:5678", "127.0.0.1:3001:3001"],
        )
        runner = text.split("  code-runner:", 1)[1].split("  terminal-bridge:", 1)[0]
        self.assertIn("runtime: runsc", runner)
        self.assertNotIn("- NET_RAW", runner)
        self.assertNotIn("- NET_ADMIN", runner)
        self.assertIn("internal: true", text)
        self.assertNotIn("docker.sock", text)
        self.assertNotIn("trust-remote-code", text)
        self.assertNotIn("trust_remote_code", text)
        self.assertIn("--load-format", text)
        self.assertIn("safetensors", text)
        self.assertIn("--api-key", text)
        self.assertIn("NODES_EXCLUDE", text)
        proxy = (ROOT / "compose" / "ollama_proxy.py").read_text()
        self.assertIn("/api/create", proxy)
        self.assertIn("think", proxy)
        compose_proxy = text.split("ollama-proxy:", 1)[1].split("open-webui:", 1)[0]
        self.assertIn("ollama_proxy.py", compose_proxy)
        self.assertNotIn("docker.sock", compose_proxy)
        self.assertNotIn("8787", text)
        self.assertNotIn("5173", text)
        self.assertNotIn("8790", text)

    def test_other_build_files_have_no_floating_tags(self):
        for path in (
            ROOT / "sandbox" / "Dockerfile",
            ROOT / "addons" / "laya" / "network.yml",
        ):
            text = path.read_text()
            self.assertNotIn(":latest", text, path.name)
            self.assertIn("@sha256:", text, path.name)
        laya = (ROOT / "addons" / "laya" / "network.yml").read_text()
        self.assertIn("ports: []", laya)
        self.assertIn("no-new-privileges:true", laya)
        self.assertIn("cap_drop:", laya)
        searx = (ROOT / "compose" / "searxng" / "settings.yml").read_text()
        self.assertIn("enable_metrics: false", searx)

    def test_telemetry_is_off(self):
        env = (ROOT / "compose" / "telemetry.env").read_text()
        for key in ("DO_NOT_TRACK=1", "SCARF_NO_ANALYTICS=true", "HF_HUB_DISABLE_TELEMETRY=1", "ANONYMIZED_TELEMETRY=false"):
            self.assertIn(key, env)

    def test_apt_keys_are_fingerprint_checked(self):
        script = (ROOT / "scripts" / "host_setup.sh").read_text()
        self.assertIn("9DC858229FC7DD38854AE2D88D81803C0EBFCD88", script)
        self.assertIn("C95B321B61E88C1809C4F759DDCAE044F796ECB0", script)
        self.assertIn("require_fingerprint", script)
        self.assertIn("gpg --batch --yes --dearmor", script)

    def test_embedding_tags_are_exact(self):
        self.assertEqual(pin_embed("nomic-embed-text"), "nomic-embed-text:v1.5")
        self.assertEqual(pin_embed("all-minilm"), "all-minilm:22m")
        self.assertEqual(pin_embed("nomic-embed-text:latest"), "nomic-embed-text:v1.5")
        with self.assertRaises(ValueError):
            pin_embed("some-model:latest")
        self.assertEqual(pin_embed("qwen2.5:7b"), "qwen2.5:7b")
