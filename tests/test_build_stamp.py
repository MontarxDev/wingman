"""The package records the commit it was built from, or the word unknown."""

import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from lib.build_stamp import read_stamp, resolve_commit, write_stamp
from lib.components import ComponentBook

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = "0123456789abcdef0123456789abcdef01234567"


class BuildStampTests(unittest.TestCase):
    def test_an_explicit_commit_is_written_and_a_missing_source_is_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "COMMIT").write_text("$Format:%H$\n")
            self.assertEqual(resolve_commit(root, {}), "unknown")
            self.assertEqual(resolve_commit(root, {"WINGMAN_BUILD_COMMIT": "not-a-commit"}), "unknown")
            self.assertEqual(resolve_commit(root, {"WINGMAN_BUILD_COMMIT": SAMPLE}), SAMPLE)
            (root / "COMMIT").write_text(SAMPLE + "\n")
            self.assertEqual(resolve_commit(root, {}), SAMPLE)
            self.assertEqual(resolve_commit(root, {"WINGMAN_BUILD_COMMIT": "unknown"}), "unknown")
            destination = root / "BUILD_COMMIT"
            cli = subprocess.run(
                [os.environ.get("PYTHON", "python3"), "-m", "lib.build_stamp", "--root", str(root), "--write", str(destination)],
                cwd=ROOT,
                env={"PYTHONPATH": str(ROOT), "WINGMAN_BUILD_COMMIT": SAMPLE},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli.returncode, 0, cli.stderr)
            self.assertEqual(cli.stdout.strip(), SAMPLE)
            self.assertEqual(destination.read_text(), SAMPLE + "\n")
            self.assertEqual(read_stamp(root, {}), SAMPLE)
            self.assertEqual(write_stamp(destination, "nope"), "unknown")
            self.assertEqual(destination.read_text(), "unknown\n")
            self.assertEqual(read_stamp(root, {}), "unknown")

    def test_a_checkout_uses_head_and_does_not_walk_into_a_parent_repo(self) -> None:
        head = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
        self.assertEqual(resolve_commit(ROOT, {}), head)
        nested = ROOT / "dist" / "stamp-fixture"
        nested.mkdir(parents=True, exist_ok=True)
        try:
            (nested / "COMMIT").write_text("$Format:%H$\n")
            self.assertEqual(resolve_commit(nested, {}), "unknown")
        finally:
            (nested / "COMMIT").unlink(missing_ok=True)
            nested.rmdir()

    def test_git_archive_expands_the_commit_file(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            (repo / ".gitattributes").write_text("COMMIT export-subst\n")
            (repo / "COMMIT").write_text("$Format:%H$\n")
            subprocess.run(["git", "add", ".gitattributes", "COMMIT"], cwd=repo, check=True)
            subprocess.run(
                ["git", "-c", "user.email=stamp@example.com", "-c", "user.name=stamp", "commit", "-q", "-m", "stamp"],
                cwd=repo,
                check=True,
            )
            head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            archive = subprocess.check_output(["git", "archive", "HEAD", "COMMIT"], cwd=repo)
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as bundle:
                payload = bundle.extractfile("COMMIT")
                self.assertIsNotNone(payload)
                assert payload is not None
                self.assertEqual(payload.read().decode().strip(), head)

    def test_the_package_script_and_images_publish_the_same_stamp(self) -> None:
        script = (ROOT / "packaging" / "build-deb.sh").read_text()
        self.assertIn("lib.build_stamp", script)
        self.assertIn("X-Wingman-Commit: ${STAMP}", script)
        self.assertIn("Built from commit ${STAMP}.", script)
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertEqual(compose.count("WINGMAN_BUILD_COMMIT: ${WINGMAN_BUILD_COMMIT:-unknown}"), 2)
        for relative in ("compose/skillspector.Dockerfile", "sandbox/Dockerfile"):
            text = (ROOT / relative).read_text()
            self.assertIn("ARG WINGMAN_BUILD_COMMIT=unknown", text)
            self.assertIn('LABEL org.opencontainers.image.revision="${WINGMAN_BUILD_COMMIT}"', text)

    def test_version_output_and_the_admin_identity_read_the_installed_stamp(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            install = Path(raw)
            (install / "VERSION").write_text("1.0.1\n")
            (install / "BUILD_COMMIT").write_text(SAMPLE + "\n")
            env = os.environ.copy()
            env["WINGMAN_ROOT"] = str(install)
            env["PYTHONPATH"] = str(ROOT)
            completed = subprocess.run(
                ["python3", "-c", "from lib.cli import cmd_version; cmd_version(None)"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout, f"version 1.0.1\ncommit {SAMPLE}\n")
            identity = ComponentBook(install / "state", install).product_identity()
            self.assertEqual(identity["version"], "1.0.1")
            self.assertEqual(identity["commit"], SAMPLE)


if __name__ == "__main__":
    unittest.main()
