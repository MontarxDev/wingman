"""Every rendered Caddyfile must load in the pinned Caddy image."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.render_env import render_caddy

ROOT = Path(__file__).resolve().parents[1]


def _caddy_image() -> str:
    for line in (ROOT / "VERSIONS").read_text().splitlines():
        if line.startswith("CADDY_IMAGE="):
            return line.split("=", 1)[1].strip()
    raise AssertionError("VERSIONS is missing CADDY_IMAGE")


def _variants() -> dict[str, str]:
    email = {"WEBUI_ADMIN_EMAIL": "admin@example.edu"}
    domain = {**email, "WINGMAN_DOMAIN": "assistant.example.edu"}
    return {
        "no-domain": render_caddy({}),
        "acme": render_caddy(domain),
        "company": render_caddy({**domain, "WINGMAN_TLS_SOURCE": "company"}),
        "internal": render_caddy({**domain, "WINGMAN_TLS_SOURCE": "internal"}),
        "sso-m365": render_caddy({**domain, "WINGMAN_SSO": "true", "WINGMAN_ADDONS": "m365"}),
    }


def _docker() -> list[str] | None:
    if subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        return ["docker"]
    if subprocess.run(["sudo", "-n", "docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        return ["sudo", "docker"]
    return None


class CaddyfileSyntaxTests(unittest.TestCase):
    def test_default_sni_is_a_global_option_in_every_variant(self):
        for name, text in _variants().items():
            head, _, rest = text.partition("servers {")
            inside = rest.split("}", 1)[0]
            self.assertIn("default_sni localhost", head, name)
            self.assertNotIn("default_sni", inside, name)
            self.assertIn("https://127.0.0.1, https://localhost", text, name)
            self.assertIn("http://127.0.0.1, http://localhost", text, name)

    def test_pinned_caddy_validates_every_variant(self):
        docker = _docker()
        if docker is None:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                self.fail("CI must run caddy validate in the pinned Caddy image")
            self.skipTest("docker is not running")
        image = _caddy_image()
        self.assertIn("@sha256:", image)
        pulled = subprocess.run(
            docker + ["pull", image],
            text=True,
            capture_output=True,
            check=False,
            timeout=300,
        )
        self.assertEqual(pulled.returncode, 0, pulled.stderr[-1000:] + pulled.stdout[-400:])
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            # The official image has no /var/log/caddy. Production mounts a volume
            # there. The container runs as this user so the test can delete the log.
            logdir = folder / "log"
            logdir.mkdir()
            logdir.chmod(0o777)
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(folder / "localhost.key"),
                    "-out",
                    str(folder / "localhost.crt"),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=DNS:localhost,IP:127.0.0.1",
                ],
                check=True,
                capture_output=True,
            )
            cert = folder / "localhost.crt"
            key = folder / "localhost.key"
            cert.chmod(0o644)
            key.chmod(0o644)
            for name, text in _variants().items():
                caddyfile = folder / "Caddyfile"
                caddyfile.write_text(text)
                completed = subprocess.run(
                    docker
                    + [
                        "run",
                        "--rm",
                        "--user",
                        f"{os.getuid()}:{os.getgid()}",
                        "-v",
                        f"{caddyfile}:/etc/caddy/Caddyfile:ro",
                        "-v",
                        f"{cert}:/etc/caddy/localhost.crt:ro",
                        "-v",
                        f"{key}:/etc/caddy/localhost.key:ro",
                        "-v",
                        f"{cert}:/etc/wingman/tls/cert.pem:ro",
                        "-v",
                        f"{key}:/etc/wingman/tls/key.pem:ro",
                        "-v",
                        f"{logdir}:/var/log/caddy",
                        image,
                        "caddy",
                        "validate",
                        "--config",
                        "/etc/caddy/Caddyfile",
                        "--adapter",
                        "caddyfile",
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=120,
                )
                detail = name + "\n" + completed.stderr + completed.stdout
                self.assertEqual(completed.returncode, 0, detail)
                self.assertIn("Valid configuration", completed.stdout, detail)


if __name__ == "__main__":
    unittest.main()
