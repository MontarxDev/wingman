"""Component updates stay pinned, backed up, and reversible."""

import argparse
import contextlib
import io
import json
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import setup
from lib.components import ComponentBook, ComponentError, automatic_ids
from lib.cli import cmd_components

ROOT = Path(__file__).resolve().parents[1]


def _digest(char: str) -> str:
    return "sha256:" + char * 64


class Recording:
    def __init__(self, fail=None):
        self.fail = fail or set()
        self.calls = []

    def __call__(self, argv, capture_output=True, text=True, check=False):
        del capture_output, text, check
        self.calls.append(list(argv))
        if argv[0] in self.fail or (len(argv) > 2 and argv[2] in self.fail):
            return "fail"
        if "imagetools" in argv and "imagetools" in self.fail:
            return "fail"
        if argv[:3] == ["wingman", "models", "test"] and "self-test" in self.fail:
            return "fail"
        return "ok"


class ComponentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = __import__("tempfile").TemporaryDirectory()
        self.state = Path(self.tmp.name)
        self.runner = Recording()
        self.book = ComponentBook(self.state, ROOT, runner=self.runner, execute=True)

    def tearDown(self):
        self.tmp.cleanup()

    def _row(self, name):
        return next(row for row in self.book.list_rows() if row["name"] == name)

    def _feed(self, component_id, reference, version):
        (self.state / "component-feed.json").write_text(
            json.dumps({component_id: {"version": version, "reference": reference}}) + "\n"
        )

    def _image(self, version, digest):
        return f"ghcr.io/open-webui/open-webui:{version}@{digest}"

    def test_catalog_covers_the_pinned_components_and_only_signatures_are_automatic(self):
        names = {row["name"] for row in self.book.list_rows()}
        for required in (
            "Wingman",
            "Open WebUI",
            "Ollama",
            "vLLM",
            "Docling",
            "ClamAV engine",
            "ClamAV signatures",
            "SkillSpector",
            "faster-whisper",
            "Caddy",
            "Postgres",
            "Uptime Kuma",
            "n8n",
            "Monday.com",
            "qwen2.5:7b",
        ):
            self.assertIn(required, names)
        self.assertEqual(automatic_ids(), ["clamav-signatures"])
        self.assertEqual([row["id"] for row in self.book.list_rows() if row["auto"]], ["clamav-signatures"])
        self.assertFalse(self._row("faster-whisper")["updatable"])
        self.assertFalse(self._row("Monday.com")["updatable"])
        self.assertEqual(self._row("Wingman")["installed"], (ROOT / "VERSION").read_text().strip())
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        upload = workflow.split("upload-artifact", 1)[1]
        self.assertIn("retention-days: 1", upload)
        self.assertIn("startsWith(github.ref, 'refs/tags/')", upload)
        self.assertIn("contains(steps.version.outputs.version, 'rc')", upload)
        self.assertNotIn("default_branch", upload)
        self.assertNotIn("sbom.spdx.json", upload)

    def test_check_does_not_contact_a_registry_and_refuses_latest(self):
        before = self.book.commands[:]
        checked = self.book.check("open-webui")
        self.assertEqual(checked["installed"], checked["latest"])
        self.assertEqual(checked["status"], "current")
        self.assertTrue(checked["checked_at"])
        self.assertEqual(self.book.commands, before)
        self._feed("open-webui", "ghcr.io/open-webui/open-webui:latest@" + _digest("a"), "latest")
        with self.assertRaises(ComponentError):
            self.book.check("open-webui")
        self.assertNotIn("https://", json.dumps(self.book.history()))

    def test_update_stops_without_confirmation_or_a_recorded_digest(self):
        with self.assertRaises(ComponentError):
            self.book.update("open-webui", actor="ada@example.edu", confirm="")
        with self.assertRaises(ComponentError):
            self.book.update("open-webui", actor="ada@example.edu", confirm="UPDATE")
        self.assertEqual(self.book.commands, [])
        self.assertFalse((self.state / "components-installed.json").exists())

    def test_a_failed_backup_does_not_pull(self):
        self.runner.fail.add("restic")
        self._feed("open-webui", self._image("v0.12.4-slim", _digest("b")), "v0.12.4-slim")
        self.book.check("open-webui")
        result = self.book.update("open-webui", actor="ada@example.edu", confirm="UPDATE")
        self.assertEqual(result["result"], "backup-failed")
        self.assertFalse(any("pull" in command for command in self.book.commands))
        self.assertEqual(self._row("Open WebUI")["installed"], "v0.12.3-slim")

    def test_update_verifies_the_digest_and_rolls_back_when_health_fails(self):
        installed = self._row("Open WebUI")["installed"]
        reference = self._image("v0.12.4-slim", _digest("c"))
        env = self.state / "env"
        shipped = next(row for row in self.book._shipped() if row["id"] == "open-webui")
        env.write_text(f"OPEN_WEBUI_IMAGE={shipped['reference']}\nWEBUI_SECRET_KEY=not-in-history\n")
        self._feed("open-webui", reference, "v0.12.4-slim")
        self.book.check("open-webui")
        self.assertEqual(self._row("Open WebUI")["status"], "available")
        result = self.book.update("open-webui", actor="ada@example.edu", confirm="UPDATE", health_ok=False)
        self.assertEqual(result["result"], "rolled-back")
        joined = [" ".join(command) for command in self.book.commands]
        self.assertLess(joined.index("restic backup --tag localdesk --tag component-open-webui"), joined.index("docker pull " + reference))
        self.assertLess(joined.index("docker compose exec -T db pg_dump -U localdesk localdesk"), joined.index("docker pull " + reference))
        self.assertIn("docker buildx imagetools inspect " + reference, joined)
        self.assertIn("wingman status", joined)
        self.assertIn("wingman models test", joined)
        self.assertLess(joined.index("docker pull " + reference), joined.index("restic restore component-open-webui --target " + str(self.state / "restore")))
        self.assertEqual(self._row("Open WebUI")["installed"], installed)
        self.assertIn(shipped["reference"], env.read_text())
        self.assertNotIn("v0.12.4-slim", env.read_text())
        blob = json.dumps(self.book.history())
        self.assertNotIn("https://", blob)
        self.assertNotIn("sha256:", blob)
        self.assertNotIn("not-in-history", blob)

    def test_a_successful_update_can_be_reverted_and_only_three_pins_are_kept(self):
        shipped = next(row for row in self.book._shipped() if row["id"] == "open-webui")
        env = self.state / "env"
        env.write_text(f"OPEN_WEBUI_IMAGE={shipped['reference']}\n")
        versions = ["v0.12.4-slim", "v0.12.5-slim", "v0.12.6-slim", "v0.12.7-slim"]
        for index, version in enumerate(versions):
            digest = _digest(chr(ord("d") + index))
            self._feed("open-webui", self._image(version, digest), version)
            self.book.check("open-webui")
            result = self.book.update("open-webui", actor="ada@example.edu", confirm="UPDATE")
            self.assertEqual(result["result"], "applied")
        self.assertEqual(self._row("Open WebUI")["installed"], "v0.12.7-slim")
        known = json.loads((self.state / "components-known.json").read_text())["open-webui"]
        self.assertEqual(len(known), 3)
        self.assertNotIn("v0.12.3-slim", [row["version"] for row in known])
        reverted = self.book.revert("open-webui", actor="ada@example.edu", confirm="REVERT")
        self.assertEqual(reverted["result"], "applied")
        self.assertEqual(self._row("Open WebUI")["installed"], "v0.12.6-slim")
        self.assertIn("v0.12.6-slim", env.read_text())
        with self.assertRaises(ComponentError):
            self.book.revert("connector-monday", actor="ada@example.edu", confirm="REVERT")

    def test_update_all_rolls_every_component_back_when_one_check_fails(self):
        web = next(row for row in self.book._shipped() if row["id"] == "open-webui")
        ollama = next(row for row in self.book._shipped() if row["id"] == "ollama")
        feed = {
            "open-webui": {"version": "v0.12.4-slim", "reference": self._image("v0.12.4-slim", _digest("k"))},
            "ollama": {
                "version": "0.41.0",
                "reference": "ollama/ollama:0.41.0@" + _digest("m"),
            },
        }
        (self.state / "component-feed.json").write_text(json.dumps(feed) + "\n")
        self.book.check("open-webui")
        self.book.check("ollama")
        result = self.book.update_all(actor="ada@example.edu", confirm="UPDATE ALL", health_for=lambda ident: ident != "ollama")
        self.assertEqual(result["result"], "rolled-back")
        self.assertEqual(result["failed"], "ollama")
        self.assertEqual(self._row("Open WebUI")["installed"], web["version"])
        self.assertEqual(self._row("Ollama")["installed"], ollama["version"])
        self.assertTrue(any(command[0] == "restic" and "backup" in command for command in result["commands"]))
        self.assertEqual(len([command for command in result["commands"] if command[:2] == ["restic", "backup"]]), 1)

    def test_signature_refresh_does_not_change_the_engine_and_the_cli_only_lists(self):
        engine = self._row("ClamAV engine")["installed"]
        result = self.book.update("clamav-signatures", actor="ada@example.edu", confirm="UPDATE")
        self.assertEqual(result["result"], "applied")
        self.assertIn(["freshclam"], result["commands"])
        self.assertEqual(self._row("ClamAV engine")["installed"], engine)
        self.runner.fail.add("freshclam")
        failed = self.book.update("clamav-signatures", actor="ada@example.edu", confirm="UPDATE")
        self.assertEqual(failed["result"], "failed")
        buffer = io.StringIO()
        previous = setup.STATE
        setup.STATE = self.state
        try:
            with contextlib.redirect_stdout(buffer):
                cmd_components(argparse.Namespace(components_command="list", name="", yes=False))
        finally:
            setup.STATE = previous
        text = buffer.getvalue()
        self.assertIn("Open WebUI", text)
        self.assertIn("ClamAV signatures", text)
        self.assertNotIn("docker pull", text)
        self.assertNotIn(":latest", text)
