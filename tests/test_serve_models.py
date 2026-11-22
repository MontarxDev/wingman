"""Installed reranker and speech models are what Open WebUI serves."""

from __future__ import annotations

import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.models import (
    FASTER_WHISPER,
    FINANCE_ROLES,
    GRANITE_RERANKER,
    OPEN_ROLES,
    DigestError,
    _copy_pinned_snapshot,
    download_hf_snapshot,
    find_candidate,
    retire_transformers_whisper,
    us_company,
)
from lib.render_env import build_env, load_versions
from lib.reuse import PINS

ROOT = Path(__file__).resolve().parents[1]


FULL_IMAGE = (
    "ghcr.io/open-webui/open-webui:v0.12.3@"
    "sha256:a537bbe1e6b428820f52ed4a029d7fff97062e24d5cf32c365fba36fd0542def"
)


class ImagePinTests(unittest.TestCase):
    def test_open_webui_is_the_full_image_and_mounts_the_model_dir(self) -> None:
        self.assertEqual(PINS["open-webui"], FULL_IMAGE)
        self.assertIn(FULL_IMAGE, (ROOT / "VERSIONS").read_text())
        lock = (ROOT / "supply" / "images.lock.json").read_bytes()
        self.assertEqual(lock, (ROOT / "versions.lock").read_bytes())
        self.assertIn(FULL_IMAGE.encode(), lock)
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        webui = compose.split("\n  open-webui:\n", 1)[1].split("\n  chat-gate:\n", 1)[0]
        self.assertIn("${WINGMAN_HF_DIR:-/var/lib/wingman/hf}:/var/lib/wingman/hf:ro", webui)
        self.assertIn("mem_limit: 6g", webui)
        self.assertIn("HF_HUB_OFFLINE", (ROOT / "lib" / "render_env.py").read_text())
        self.assertIn("TRANSFORMERS_OFFLINE", (ROOT / "lib" / "render_env.py").read_text())


class CatalogTests(unittest.TestCase):
    def test_speech_role_pins_the_ctranslate2_snapshot(self) -> None:
        item = find_candidate(FASTER_WHISPER)
        self.assertIsNotNone(item)
        self.assertEqual(item.revision, "ebe41f70d5b6dfa9166e2c581c45c9c0cfc57b66")
        pins = dict(item.files)
        self.assertEqual(pins["model.bin"], "d01c3014881c9c6f3133c182f3d2887eb6ca1c789a7538c5c007196857a0a6a9")
        self.assertEqual(pins["config.json"], "56a6d8110d311f19c8f0471e562832c7527f146b567275bfca59fcf7c184da9a")
        self.assertEqual(pins["tokenizer.json"], "fb7b63191e9bb045082c79fd742a3106a12c99513ab30df4a0d47fa6cb6fd0ab")
        self.assertEqual(pins["vocabulary.txt"], "34ce3fe1c5041027b3f8d42912270993f986dbc4bb34cf27f951e34a1e453913")
        self.assertIn("speech", item.roles)
        self.assertTrue(us_company(item))
        self.assertEqual(OPEN_ROLES["speech"], FASTER_WHISPER)
        self.assertEqual(FINANCE_ROLES["speech"], FASTER_WHISPER)
        kept = find_candidate("openai/whisper-base")
        self.assertIsNotNone(kept)
        self.assertIn("speech", kept.roles)


class ServingEnvTests(unittest.TestCase):
    def test_rerank_and_speech_use_verified_folders_only(self) -> None:
        from lib.setup import normalize

        answers = normalize(
            {"org_name": "Library", "admin_email": "admin@example.edu", "auth": "later", "groups": ["staff"]}
        )
        versions = load_versions(ROOT / "VERSIONS")
        empty = build_env(answers, versions, {})
        self.assertEqual(empty["RAG_RERANKING_MODEL"], "")
        self.assertEqual(empty["WHISPER_MODEL"], "")
        self.assertEqual(empty["WHISPER_MODEL_DIR"], "/var/lib/wingman/hf")
        self.assertEqual(empty["HF_HUB_OFFLINE"], "1")
        self.assertEqual(empty["TRANSFORMERS_OFFLINE"], "1")
        self.assertEqual(empty["RAG_RERANKING_MODEL_AUTO_UPDATE"], "false")
        self.assertEqual(empty["WHISPER_MODEL_AUTO_UPDATE"], "false")

        def paths(model_id: str) -> str:
            if model_id == GRANITE_RERANKER:
                return "/var/lib/wingman/hf/ibm-granite--granite-embedding-reranker-english-r2"
            if model_id == FASTER_WHISPER:
                return "/var/lib/wingman/hf/Systran--faster-whisper-base"
            return ""

        with patch("lib.models.verified_model_path", paths):
            ready = build_env(answers, versions, {})
        self.assertEqual(ready["RAG_RERANKING_MODEL"], paths(GRANITE_RERANKER))
        self.assertEqual(ready["WHISPER_MODEL"], paths(FASTER_WHISPER))
        self.assertEqual(ready["WHISPER_MODEL_DIR"], paths(FASTER_WHISPER))


class SnapshotNameTests(unittest.TestCase):
    def _item(self, name: str):
        base = find_candidate("openai/whisper-base")
        return replace(base, files=((name, "ab"),))

    def test_a_hub_cache_blob_symlink_is_copied_and_an_outside_link_is_refused(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        repo = root / "models--Systran--faster-whisper-base"
        snapshot = repo / "snapshots" / "ebe41f70"
        blobs = repo / "blobs"
        snapshot.mkdir(parents=True)
        blobs.mkdir()
        blob = blobs / "deadbeef"
        blob.write_bytes(b"weights")
        (snapshot / "config.json").symlink_to("../../blobs/deadbeef")
        dest = root / "staging"
        dest.mkdir()
        _copy_pinned_snapshot(self._item("config.json"), snapshot, dest)
        copied = dest / "config.json"
        self.assertTrue(stat.S_ISREG(copied.stat().st_mode))
        self.assertEqual(copied.read_bytes(), b"weights")
        self.assertTrue((snapshot / "config.json").is_symlink())

        outside = root / "outside"
        outside.write_bytes(b"nope")
        (snapshot / "config.json").unlink()
        (snapshot / "config.json").symlink_to(outside)
        with self.assertRaises(DigestError) as caught:
            _copy_pinned_snapshot(self._item("config.json"), snapshot, dest)
        self.assertIn("points outside the snapshot", str(caught.exception))

    def test_pin_names_cannot_climb_out_or_be_absolute(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        snapshot = root / "snap"
        snapshot.mkdir()
        (snapshot / "config.json").write_text("{}\n")
        for name in ("../secret", "/etc/passwd", "weights/../../secret"):
            with self.assertRaises(DigestError) as caught:
                _copy_pinned_snapshot(self._item(name), snapshot, root / "out")
            self.assertIn("is not a file name in the snapshot", str(caught.exception))


class DownloadAccountTests(unittest.TestCase):
    def _account(self):
        return type("Account", (), {"pw_uid": 997, "pw_gid": 997})()

    def test_a_non_root_caller_gets_a_plain_sentence(self) -> None:
        item = find_candidate("openai/whisper-base")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))

        def deny(*_args, **_kwargs):
            raise PermissionError(1, "Operation not permitted")

        with patch("lib.models.subprocess.run", deny), patch("pwd.getpwnam", return_value=self._account()), patch(
            "os.chown", lambda *_args, **_kwargs: None
        ), patch("lib.models.ensure_hf_library", return_value="/usr/lib/wingman/hf-lib"):
            with self.assertRaises(RuntimeError) as caught:
                download_hf_snapshot(item, root / "staging", item.revision)
        self.assertIs(type(caught.exception), RuntimeError)
        self.assertIn("Run this as root", str(caught.exception))
        self.assertIn("owned by root", str(caught.exception))

    def test_the_fetch_runs_in_its_home_and_a_timeout_says_timed_out(self) -> None:
        item = find_candidate("openai/whisper-base")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        dest = root / "staging"
        seen = {}

        def hang(argv, **kwargs):
            seen["cwd"] = kwargs.get("cwd")
            raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs.get("timeout") or 30)

        with patch("lib.models.subprocess.run", hang), patch("pwd.getpwnam", return_value=self._account()), patch(
            "os.chown", lambda *_args, **_kwargs: None
        ), patch("lib.models.ensure_hf_library", return_value="/usr/lib/wingman/hf-lib"):
            with self.assertRaises(RuntimeError) as caught:
                download_hf_snapshot(item, dest, item.revision)
        self.assertEqual(seen["cwd"], str(dest.parent / (dest.name + ".hf-home")))
        self.assertIn("timed out", str(caught.exception))
        self.assertIn("online window", str(caught.exception))

        class Slow:
            returncode = 1
            stderr = "httpx.ConnectTimeout: The read operation timed out\n"
            stdout = ""

        with patch("lib.models.subprocess.run", lambda *_args, **_kwargs: Slow()), patch(
            "pwd.getpwnam", return_value=self._account()
        ), patch("os.chown", lambda *_args, **_kwargs: None), patch(
            "lib.models.ensure_hf_library", return_value="/usr/lib/wingman/hf-lib"
        ):
            with self.assertRaises(RuntimeError) as slow:
                download_hf_snapshot(item, dest, item.revision)
        self.assertIn("timed out", str(slow.exception))
        self.assertIn("can't reach the model hub", str(slow.exception))


class ExistingFolderTests(unittest.TestCase):
    def test_an_extra_python_file_is_a_hash_failure_while_air_gapped(self) -> None:
        import lib.cli as cli

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        folder = root / "openai--whisper-base"
        folder.mkdir()
        (folder / "extra.py").write_text("print(1)\n")
        (root / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_ENGINE=ollama\nWINGMAN_OLLAMA_PULL=0\n")
        (root / "network-mode.json").write_text('{"mode": "airgap", "applied": true}\n')
        original_state = cli.setup.STATE
        original_euid = cli.os.geteuid
        cli.setup.STATE = root
        cli.os.geteuid = lambda: 0
        try:
            with patch("lib.models.HF_DIR", lambda: root):
                with self.assertRaises(SystemExit) as caught:
                    cli.cmd_models_set(type("A", (), {"role": "speech", "model": "openai/whisper-base"})())
        finally:
            cli.setup.STATE = original_state
            cli.os.geteuid = original_euid
        message = str(caught.exception)
        self.assertIn("file hash check failed", message)
        self.assertIn("unpinned", message)
        self.assertIn("extra.py", message)
        self.assertNotIn("air-gapped", message)
        self.assertNotIn("online window", message)


class WhisperQuarantineTests(unittest.TestCase):
    def test_the_transformers_folder_is_moved_and_kept(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        folder = root / "openai--whisper-base"
        folder.mkdir()
        (folder / "model.safetensors").write_text("weights\n")
        with patch("lib.models.HF_DIR", lambda: root):
            moved = retire_transformers_whisper()
        self.assertTrue(moved)
        kept = Path(moved) / "model.safetensors"
        self.assertEqual(kept.read_text(), "weights\n")
        self.assertFalse(folder.exists())
        self.assertEqual(stat.S_IMODE((root / ".wingman-quarantine").stat().st_mode), 0o700)


class MeetingSpeechTests(unittest.TestCase):
    def _scanner(self, root: Path) -> dict[str, str]:
        fake = root / "bin"
        fake.mkdir()
        scanner = fake / "clamscan"
        scanner.write_text("#!/bin/sh\necho \"$1: OK\"\nexit 0\n")
        scanner.chmod(0o755)
        return {
            "CLAMD_HOST": "",
            "CLAMD_REQUIRED": "0",
            "CLAMD_SOCKET": str(root / "missing.sock"),
            "WINGMAN_CLAMSCAN": "clamscan",
            "WINGMAN_USE_CLAMSCAN": "1",
            "PATH": str(fake),
            "WINGMAN_QUARANTINE": str(root / "quarantine"),
            "WINGMAN_AUDIT_DIR": str(root / "audit"),
        }

    def test_a_recording_without_a_speech_model_keeps_the_file_and_says_so(self) -> None:
        import base64
        from datetime import datetime, timezone

        from lib.copilot import create_meeting

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        runtime = root / "runtime"
        now = datetime(2026, 11, 22, tzinfo=timezone.utc)
        from lib.copilot import save_policy

        save_policy(runtime, {"groups": {"staff": {"meetings": True}}})
        with patch.dict(os.environ, self._scanner(root), clear=False):
            os.environ.pop("CLAMD_HOST", None)
            notes = create_meeting(
                runtime,
                {"email": "ada@example.edu", "groups": ["staff"]},
                "standup.wav",
                base64.b64encode(b"RIFFfake").decode(),
                "",
                now,
                gpu=False,
            )
        self.assertEqual(notes["transcript"], "")
        self.assertIn("No speech model is installed", notes["status"])
        self.assertIn("recording was saved", notes["status"])
        self.assertIn("no transcript", notes["status"])
        self.assertTrue(list((runtime / "copilot" / "meetings").glob("*.wav")))
        self.assertNotIn("urlopen", (ROOT / "lib" / "copilot.py").read_text())

    def test_a_recording_stores_the_transcript_from_the_product_path(self) -> None:
        import base64
        from datetime import datetime, timezone

        from lib.copilot import create_meeting, save_policy

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        runtime = root / "runtime"
        save_policy(runtime, {"groups": {"staff": {"meetings": True}}})
        seen = {}

        def fake(content: bytes, filename: str) -> str:
            seen["content"] = content
            seen["filename"] = filename
            return "Decision: Keep the notes."

        now = datetime(2026, 11, 22, tzinfo=timezone.utc)
        with patch.dict(os.environ, self._scanner(root), clear=False), patch("lib.speech.transcribe_recording", fake):
            os.environ.pop("CLAMD_HOST", None)
            notes = create_meeting(
                runtime,
                {"email": "ada@example.edu", "groups": ["staff"]},
                "standup.wav",
                base64.b64encode(b"RIFFfake").decode(),
                "",
                now,
                gpu=False,
            )
        self.assertEqual(seen["content"], b"RIFFfake")
        self.assertEqual(notes["transcript"], "Decision: Keep the notes.")
        self.assertEqual(notes["decisions"], ["Keep the notes."])
        self.assertIn("transcribed on this server", notes["status"])


class ModelsTestCommandTests(unittest.TestCase):
    def _root(self) -> Path:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        (root / "env").write_text(
            "WINGMAN_RERANKER=ibm-granite/granite-embedding-reranker-english-r2\n"
            "WINGMAN_ROLE_SPEECH=Systran/faster-whisper-base\n"
        )
        return root

    def test_rerank_prints_scores_from_the_container(self) -> None:
        import lib.cli as cli

        root = self._root()
        seen = {}

        def run(argv, **kwargs):
            del kwargs
            seen["argv"] = argv
            return subprocess.CompletedProcess(argv, 0, stdout=b"SCORE 1.5\nSCORE 0.2\n", stderr=b"")

        original_state = cli.setup.STATE
        original_euid = cli.os.geteuid
        cli.setup.STATE = root
        cli.os.geteuid = lambda: 0
        buf = io.StringIO()
        try:
            with patch("lib.models.verified_model_path", return_value="/var/lib/wingman/hf/ibm-granite--granite-embedding-reranker-english-r2"), patch(
                "lib.cli.subprocess.run", run
            ), redirect_stdout(buf):
                cli.cmd_models_test(type("A", (), {"role": "rerank", "wav": ""})())
        finally:
            cli.setup.STATE = original_state
            cli.os.geteuid = original_euid
        text = buf.getvalue()
        self.assertIn("open-webui", seen["argv"])
        self.assertIn("Where is the library?", seen["argv"][-1])
        self.assertIn("RAG_RERANKING_MODEL=/var/lib/wingman/hf/ibm-granite--granite-embedding-reranker-english-r2", seen["argv"])
        self.assertIn("Where is the library?", text)
        self.assertIn("The library is on the second floor. 1.5", text)
        self.assertIn("The cafeteria serves lunch at noon. 0.2", text)

    def test_rerank_without_a_model_and_speech_with_a_wav(self) -> None:
        import lib.cli as cli
        from lib.speech import SpeechMissing

        root = self._root()
        original_state = cli.setup.STATE
        original_euid = cli.os.geteuid
        cli.setup.STATE = root
        cli.os.geteuid = lambda: 0
        try:
            buf = io.StringIO()
            with patch("lib.models.verified_model_path", return_value=""), redirect_stdout(buf):
                with self.assertRaises(SystemExit):
                    cli.cmd_models_test(type("A", (), {"role": "rerank", "wav": ""})())
            self.assertIn("No reranker is installed", buf.getvalue())

            missing = io.StringIO()
            wav = root / "note.wav"
            wav.write_bytes(b"RIFFfake")
            with patch("lib.speech.transcribe_recording", side_effect=SpeechMissing("missing")), redirect_stdout(missing):
                with self.assertRaises(SystemExit):
                    cli.cmd_models_test(type("A", (), {"role": "speech", "wav": str(wav)})())
            self.assertIn("No speech model is installed", missing.getvalue())

            heard = io.StringIO()
            with patch("lib.speech.transcribe_recording", return_value="The library is upstairs."), redirect_stdout(heard):
                cli.cmd_models_test(type("A", (), {"role": "speech", "wav": str(wav)})())
            self.assertIn("Transcript: The library is upstairs.", heard.getvalue())

            with self.assertRaises(SystemExit) as caught:
                cli.cmd_models_test(type("A", (), {"role": "speech", "wav": ""})())
            self.assertIn("Pass a recording with --wav", str(caught.exception))
        finally:
            cli.setup.STATE = original_state
            cli.os.geteuid = original_euid


if __name__ == "__main__":
    unittest.main()
