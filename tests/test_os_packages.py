"""OS detection and package plans for Debian-family and Arch-family hosts."""

import os
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _bash(script: str, env: dict) -> subprocess.CompletedProcess:
    merged = os.environ.copy()
    merged.update(env)
    merged["BASH_ENV"] = ""
    return subprocess.run(
        ["bash", "-c", script],
        text=True,
        capture_output=True,
        env=merged,
        cwd=ROOT,
        check=False,
    )


PLAN = r"""
set -euo pipefail
source scripts/host_setup.sh
echo "FAMILY $(wingman_os_family)"
echo "PACKAGES"
wingman_package_plan
echo "SERVICES"
wingman_service_plan
echo "GPU"
wingman_gpu_plan "$(wingman_os_family)" "${WINGMAN_GPU_TEXT:-}" "${WINGMAN_HAVE_SMI:-0}"
"""


def _rows(text: str, heading: str) -> list[str]:
    body = text.split(heading, 1)[1]
    stop = len(body)
    for marker in ("PACKAGES", "SERVICES", "GPU"):
        if marker == heading.strip():
            continue
        found = body.find("\n" + marker + "\n")
        if found != -1:
            stop = min(stop, found)
    return [line.strip() for line in body[:stop].splitlines() if line.strip() and line.strip() != heading.strip()]


class PackagePlanTests(unittest.TestCase):
    def test_debian_and_arch_plans_use_their_own_official_packages(self):
        debian = _bash(PLAN, {"ID": "debian", "VERSION_ID": "12", "VERSION_CODENAME": "bookworm"})
        self.assertEqual(debian.returncode, 0, debian.stderr)
        self.assertIn("FAMILY debian", debian.stdout)
        debian_packages = _rows(debian.stdout, "PACKAGES")
        self.assertIn("base docker-ce", debian_packages)
        self.assertIn("base docker-compose-plugin", debian_packages)
        self.assertIn("supply clamav-daemon", debian_packages)
        self.assertIn("supply clamav-freshclam", debian_packages)
        self.assertIn("supply ufw", debian_packages)
        self.assertIn("supply unattended-upgrades", debian_packages)
        self.assertIn("base build-essential", debian_packages)
        self.assertIn("base python3-dev", debian_packages)
        self.assertIn("base libyara-dev", debian_packages)
        depends = (ROOT / "packaging" / "build-deb.sh").read_text()
        self.assertIn("build-essential", depends)
        self.assertIn("python3-dev", depends)
        self.assertIn("libyara-dev", depends)
        self.assertIn("supply iptables", debian_packages)

        arch = _bash(PLAN, {"ID": "arch", "VERSION_ID": "", "ID_LIKE": "", "VERSION_CODENAME": ""})
        self.assertEqual(arch.returncode, 0, arch.stderr)
        self.assertIn("FAMILY arch", arch.stdout)
        arch_packages = _rows(arch.stdout, "PACKAGES")
        self.assertIn("base docker", arch_packages)
        self.assertIn("base python", arch_packages)
        self.assertIn("base base-devel", arch_packages)
        self.assertIn("base yara", arch_packages)
        self.assertIn("base docker-compose", arch_packages)
        self.assertIn("base docker-buildx", arch_packages)
        self.assertIn("gpu nvidia-container-toolkit", arch_packages)
        self.assertIn("supply clamav", arch_packages)
        self.assertIn("supply ufw", arch_packages)
        self.assertIn("supply fail2ban", arch_packages)
        self.assertIn("supply audit", arch_packages)
        self.assertIn("supply iptables", arch_packages)
        self.assertNotIn("base docker-ce", arch_packages)
        self.assertNotIn("supply unattended-upgrades", arch_packages)
        joined = " ".join(arch_packages)
        self.assertNotIn("yay", joined)
        self.assertNotIn("paru", joined)
        services = _rows(arch.stdout, "SERVICES")
        self.assertIn("docker.service", services)
        self.assertIn("clamav-freshclam.service", services)
        self.assertIn("clamav-daemon.service", services)

    def test_arch_derivatives_are_detected_and_gpus_stay_on_official_packages(self):
        script = """
        set -euo pipefail
        source scripts/host_setup.sh
        wingman_os_supported
        printf '%s\n' "$(wingman_os_family)"
        """
        for identity in (
            {"ID": "endeavouros", "ID_LIKE": "arch"},
            {"ID": "manjaro", "ID_LIKE": "arch"},
            {"ID": "omarchy", "ID_LIKE": "arch"},
            {"ID": "garuda", "ID_LIKE": "arch"},
        ):
            result = _bash(script, identity)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "arch")
        nvidia = _bash(
            PLAN,
            {"ID": "manjaro", "ID_LIKE": "arch", "WINGMAN_GPU_TEXT": "VGA NVIDIA Corporation", "WINGMAN_HAVE_SMI": "0"},
        )
        self.assertIn("package nvidia-open", nvidia.stdout)
        self.assertIn("The AUR is not used.", nvidia.stdout)
        self.assertNotIn("ubuntu-drivers", nvidia.stdout)
        ready = _bash(
            PLAN,
            {"ID": "arch", "WINGMAN_GPU_TEXT": "VGA NVIDIA Corporation", "WINGMAN_HAVE_SMI": "1"},
        )
        self.assertIn("package nvidia-container-toolkit", ready.stdout)
        self.assertNotIn("package nvidia-open", ready.stdout)
        amd = _bash(
            PLAN,
            {"ID": "endeavouros", "ID_LIKE": "arch", "WINGMAN_GPU_TEXT": "VGA Advanced Micro Devices Radeon", "WINGMAN_HAVE_SMI": "0"},
        )
        self.assertIn("Chat stays on Ollama", amd.stdout)
        self.assertIn("linux-firmware", amd.stdout)
        self.assertIn("ROCm is not installed.", amd.stdout)
        status = _bash(
            """
            set -euo pipefail
            source scripts/host_setup.sh
            wingman_gpu_container_status "Runtimes: io.containerd.runc.v2 nvidia runc"
            """,
            {"ID": "arch"},
        )
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("ready", status.stdout)
        missing = _bash(
            """
            set -euo pipefail
            source scripts/host_setup.sh
            wingman_gpu_container_status "Runtimes: runc" || true
            """,
            {"ID": "arch"},
        )
        self.assertIn("missing", missing.stdout)


class ArchImageSmokeTests(unittest.TestCase):
    def test_archlinux_image_reports_the_arch_family(self):
        if shutil.which("docker") is None:
            self.skipTest("docker is not installed")
        probe = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if probe.returncode != 0:
            self.skipTest("docker is not running")
        scripts = ROOT / "scripts"
        completed = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{scripts}:/scripts:ro",
                "archlinux:latest",
                "bash",
                "-c",
                "set -a; . /etc/os-release; set +a; source /scripts/host_setup.sh; printf '%s\\n' \"$(wingman_os_family)\"; wingman_package_plan",
            ],
            text=True,
            capture_output=True,
            check=False,
            timeout=180,
        )
        if completed.returncode != 0 and "archlinux:latest" in (completed.stderr or ""):
            self.skipTest("archlinux image is not available: " + completed.stderr[-200:])
        self.assertEqual(completed.returncode, 0, completed.stderr[-500:])
        self.assertTrue(completed.stdout.startswith("arch\n"), completed.stdout)
        self.assertIn("base docker\n", completed.stdout)
        self.assertNotIn("yay", completed.stdout)
        self.assertNotIn("paru", completed.stdout)


if __name__ == "__main__":
    unittest.main()
