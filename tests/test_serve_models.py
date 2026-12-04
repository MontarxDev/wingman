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

    def test_an_installed_reranker_role_enables_the_local_path_and_hybrid_search(self) -> None:
        from lib.env_scope import scoped_env
        from lib.models import GRANITE_RERANKER, publish_local_model_settings
        from lib.setup import normalize

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        folder = root / "ibm-granite--granite-embedding-reranker-english-r2"
        folder.mkdir()
        (folder / "config.json").write_text("{}\n")
        old = {
            "WINGMAN_ROLE_RERANK": GRANITE_RERANKER,
            "WINGMAN_RERANKER": "",
            "RAG_RERANKING_MODEL": "",
            "ENABLE_RAG_HYBRID_SEARCH": "false",
        }
        with patch("lib.models.HF_DIR", lambda: root), patch("lib.models.verify_vllm_directory"):
            publish_local_model_settings(old)
        path = "/var/lib/wingman/hf/ibm-granite--granite-embedding-reranker-english-r2"
        self.assertEqual(old["RAG_RERANKING_MODEL"], path)
        self.assertEqual(old["ENABLE_RAG_HYBRID_SEARCH"], "true")
        served = scoped_env(old, "open-webui")
        self.assertEqual(served["RAG_RERANKING_MODEL"], path)
        self.assertEqual(served["ENABLE_RAG_HYBRID_SEARCH"], "true")

        answers = normalize(
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "later",
                "groups": ["staff"],
                "reranker": "",
                "hybrid_search": False,
                "role_map": {"main": "qwen2.5:0.5b", "rerank": GRANITE_RERANKER},
            }
        )
        with patch("lib.models.HF_DIR", lambda: root), patch("lib.models.verify_vllm_directory"):
            rendered = build_env(answers, load_versions(ROOT / "VERSIONS"), {})
        self.assertEqual(rendered["RAG_RERANKING_MODEL"], path)
        self.assertEqual(rendered["ENABLE_RAG_HYBRID_SEARCH"], "true")

    def test_an_airgapped_preseed_skips_a_missing_reranker(self) -> None:
        from lib.models import publish_local_model_settings
        from lib.setup import _preseed_reranker

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        notes = []
        env = {"WINGMAN_ROLE_RERANK": GRANITE_RERANKER, "WINGMAN_RERANKER": ""}
        with patch("lib.models.HF_DIR", lambda: root), patch(
            "lib.network.download_refusal",
            return_value="Model downloads are blocked while air-gapped.",
        ), patch("lib.models.download_hf_snapshot", side_effect=AssertionError("downloaded")):
            _preseed_reranker(env, notes.append)
        self.assertEqual(
            notes,
            ["The reranker is not installed. Search stays on the embedding model while the network is closed."],
        )
        self.assertEqual(list(root.iterdir()), [])
        settings = {"WINGMAN_ROLE_RERANK": GRANITE_RERANKER, "WINGMAN_RERANKER": ""}
        with patch("lib.models.HF_DIR", lambda: root):
            publish_local_model_settings(settings)
        self.assertEqual(settings["RAG_RERANKING_MODEL"], "")
        self.assertEqual(settings["ENABLE_RAG_HYBRID_SEARCH"], "false")

    def test_a_failed_file_check_is_not_published_and_hybrid_is_turned_off(self) -> None:
        from lib.models import publish_local_model_settings

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        folder = root / "ibm-granite--granite-embedding-reranker-english-r2"
        folder.mkdir()
        (folder / "config.json").write_text("{}\n")
        failed = {
            "WINGMAN_ROLE_RERANK": GRANITE_RERANKER,
            "WINGMAN_RERANKER": "",
            "ENABLE_RAG_HYBRID_SEARCH": "true",
        }
        buf = io.StringIO()
        with patch("lib.models.HF_DIR", lambda: root), redirect_stdout(buf):
            publish_local_model_settings(failed)
        self.assertEqual(failed["RAG_RERANKING_MODEL"], "")
        self.assertEqual(failed["ENABLE_RAG_HYBRID_SEARCH"], "false")
        self.assertIn("The reranker failed its file check and is not in use.", buf.getvalue())

        empty = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(empty, True))
        absent = {"WINGMAN_RERANKER": GRANITE_RERANKER, "ENABLE_RAG_HYBRID_SEARCH": "true"}
        quiet = io.StringIO()
        with patch("lib.models.HF_DIR", lambda: empty), redirect_stdout(quiet):
            publish_local_model_settings(absent)
        self.assertEqual(absent["RAG_RERANKING_MODEL"], "")
        self.assertEqual(absent["ENABLE_RAG_HYBRID_SEARCH"], "false")
        self.assertEqual(quiet.getvalue(), "")

    def test_a_failed_rag_check_logs_the_reply_and_the_citation(self) -> None:
        from lib.models import grade

        ok, detail = grade("rag", {"message": {"content": "I do not know the office code."}})
        self.assertFalse(ok)
        self.assertIn("I do not know the office code.", detail)
        self.assertIn("citation", detail.casefold())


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
        folder = root / "Systran--faster-whisper-base"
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
                    cli.cmd_models_set(type("A", (), {"role": "speech", "model": "Systran/faster-whisper-base"})())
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

        def fake(content: bytes, filename: str, token: str = "") -> str:
            seen["content"] = content
            seen["filename"] = filename
            seen["token"] = token
            return "Decision: Keep the notes."

        now = datetime(2026, 11, 22, tzinfo=timezone.utc)
        env = self._scanner(root)
        env["WHISPER_MODEL"] = "/var/lib/wingman/hf/Systran--faster-whisper-base"
        with patch.dict(os.environ, env, clear=False), patch("lib.speech.transcribe_recording", fake):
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
        self.assertIn("A higher score means a better match.", text)
        self.assertIn("PASS", text)

    def test_rerank_without_a_model_and_speech_with_a_wav(self) -> None:
        import lib.cli as cli

        root = self._root()
        original_state = cli.setup.STATE
        original_euid = cli.os.geteuid
        cli.setup.STATE = root
        cli.os.geteuid = lambda: 0
        try:
            buf = io.StringIO()
            with patch("lib.models.verified_model_path", return_value=""), redirect_stdout(buf):
                cli.cmd_models_test(type("A", (), {"role": "rerank", "wav": ""})())
            self.assertIn("No reranker is installed", buf.getvalue())

            missing = io.StringIO()
            wav = root / "note.wav"
            wav.write_bytes(b"RIFFfake")
            with redirect_stdout(missing):
                with self.assertRaises(SystemExit):
                    cli.cmd_models_test(type("A", (), {"role": "speech", "wav": str(wav)})())
            self.assertIn("No speech model is installed", missing.getvalue())

            with self.assertRaises(SystemExit) as caught:
                cli.cmd_models_test(type("A", (), {"role": "speech", "wav": ""})())
            self.assertIn("Pass a recording with --file", str(caught.exception))
        finally:
            cli.setup.STATE = original_state
            cli.os.geteuid = original_euid


class MeetingRequestTests(unittest.TestCase):
    def test_transcription_posts_to_open_webui_with_the_caller_token(self) -> None:
        from lib.speech import transcribe_recording

        captured = {}

        class Reply:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"text": "The library is upstairs."}'

        def opened(request, timeout=None):
            captured["url"] = request.full_url
            captured["auth"] = request.get_header("Authorization")
            captured["type"] = request.get_header("Content-type")
            captured["body"] = request.data
            captured["timeout"] = timeout
            return Reply()

        with patch.dict(
            os.environ,
            {
                "WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base",
                "WINGMAN_UPSTREAM": "http://webui-guard:8080",
            },
        ), patch("lib.speech.urlopen", opened):
            text = transcribe_recording(b"RIFFfake", "note.wav", token="ada-token")
        self.assertEqual(text, "The library is upstairs.")
        self.assertEqual(captured["url"], "http://webui-guard:8080/api/v1/audio/transcriptions")
        self.assertEqual(captured["auth"], "Bearer ada-token")
        self.assertIn("multipart/form-data", captured["type"])
        self.assertIn(b'name="file"', captured["body"])
        self.assertIn(b"RIFFfake", captured["body"])
        self.assertNotIn(b"verified_model_path", captured["body"])
        self.assertNotIn(b"application/octet-stream", captured["body"])
        part = captured["body"].split(b"\r\n\r\n", 1)[0].decode()
        content_line = next(line for line in part.split("\r\n") if line.lower().startswith("content-type:"))
        self.assertTrue(content_line.split(":", 1)[1].strip().startswith("audio/"))
        boundary = captured["type"].split("boundary=", 1)[1]
        self.assertEqual(len(boundary), 32)
        self.assertNotEqual(boundary, "wingman-audio")

    def test_transcription_sends_the_gate_secret(self) -> None:
        from lib.speech import TRANSCRIBE_SECONDS, transcribe_recording

        captured = {}

        class Reply:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"text": "noted"}'

        def opened(request, timeout=None):
            captured["gate"] = request.get_header("X-wingman-gate")
            captured["timeout"] = timeout
            return Reply()

        secret = Path(tempfile.mkdtemp()) / "webui-gate"
        self.addCleanup(lambda: __import__("shutil").rmtree(secret.parent, True))
        secret.write_text("gate-secret\n")
        with patch.dict(
            os.environ,
            {
                "WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base",
                "WINGMAN_UPSTREAM": "http://webui-guard:8080",
                "WINGMAN_GATE_SECRET_FILE": str(secret),
            },
        ), patch("lib.speech.urlopen", opened):
            transcribe_recording(b"RIFFfake", "note.wav", token="ada-token")
        self.assertEqual(captured["gate"], "gate-secret")
        self.assertGreaterEqual(captured["timeout"], TRANSCRIBE_SECONDS)
        self.assertGreater(TRANSCRIBE_SECONDS, 180)

    def test_a_meeting_transcription_takes_a_chat_gate_slot_and_releases_it(self) -> None:
        import threading

        import lib.chatgate as chatgate
        from lib.speech import TRANSCRIBE_BUSY, transcribe_recording

        original = chatgate._TRANSCRIBE_SLOTS
        chatgate._TRANSCRIBE_SLOTS = threading.BoundedSemaphore(1)
        self.assertTrue(chatgate._TRANSCRIBE_SLOTS.acquire(blocking=False))
        try:
            with patch.dict(os.environ, {"WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base"}):
                with patch("lib.speech.urlopen", side_effect=AssertionError("posted while the slot was full")):
                    with self.assertRaises(RuntimeError) as caught:
                        transcribe_recording(b"RIFFfake", "note.wav", token="ada-token")
            self.assertEqual(str(caught.exception), TRANSCRIBE_BUSY)
            self.assertEqual(chatgate._TRANSCRIBE_SLOTS._value, 0)
            chatgate._TRANSCRIBE_SLOTS.release()

            class Reply:
                def __enter__(self):
                    return self

                def __exit__(self, *_args):
                    return False

                def read(self):
                    return b'{"text": "noted"}'

            def opened(request, timeout=None):
                opened.called = True
                return Reply()

            opened.called = False
            with patch.dict(os.environ, {"WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base"}), patch(
                "lib.speech.urlopen", opened
            ):
                text = transcribe_recording(b"RIFFfake", "note.wav", token="ada-token")
            self.assertTrue(opened.called)
            self.assertEqual(text, "noted")
            self.assertEqual(chatgate._TRANSCRIBE_SLOTS._value, 1)
        finally:
            chatgate._TRANSCRIBE_SLOTS = original

    def test_a_503_says_transcription_was_busy(self) -> None:
        import threading
        from email.message import Message
        from io import BytesIO
        from urllib.error import HTTPError

        import lib.chatgate as chatgate
        from lib.speech import TRANSCRIBE_BUSY, TRANSCRIBE_FAILED, TranscribeBusy, transcribe_recording

        original = chatgate._TRANSCRIBE_SLOTS
        chatgate._TRANSCRIBE_SLOTS = threading.BoundedSemaphore(1)
        calls = {"n": 0}

        def opened(request, timeout=None):
            calls["n"] += 1
            body = b'{"detail":"Transcription is busy. Try again in a few minutes."}' if calls["n"] == 1 else b'{"detail":"upstream unavailable"}'
            raise HTTPError(request.full_url, 503, "busy", Message(), BytesIO(body))

        try:
            with patch.dict(os.environ, {"WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base"}), patch(
                "lib.speech.urlopen", opened
            ):
                with self.assertRaises(TranscribeBusy) as caught:
                    transcribe_recording(b"RIFFfake", "note.wav", token="ada-token")
                self.assertEqual(str(caught.exception), TRANSCRIBE_BUSY)
                with self.assertRaises(RuntimeError) as other:
                    transcribe_recording(b"RIFFfake", "note.wav", token="ada-token")
            self.assertNotIsInstance(other.exception, TranscribeBusy)
            self.assertEqual(str(other.exception), TRANSCRIBE_FAILED)
            self.assertEqual(chatgate._TRANSCRIBE_SLOTS._value, 1)
        finally:
            chatgate._TRANSCRIBE_SLOTS = original

    def test_mp4_is_sent_as_audio_and_webm_stays_video(self) -> None:
        from lib.speech import _audio_body, _audio_type

        self.assertEqual(_audio_type("note.mp4"), "audio/mp4")
        self.assertEqual(_audio_type("note.webm"), "video/webm")
        body, _content_type = _audio_body("note.mp4", b"RIFFfake")
        self.assertIn(b'filename="note.mp4"', body)
        self.assertIn(b"Content-Type: audio/mp4", body)
        self.assertNotIn(b"video/mp4", body)

    def test_the_gate_file_supplies_whisper_model_when_the_process_env_does_not(self) -> None:
        from lib.speech import SpeechMissing, transcribe_recording

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        gate_env = root / "chat-gate.env"
        gate_env.write_text("WHISPER_MODEL=/var/lib/wingman/hf/Systran--faster-whisper-base\n")

        class Reply:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"text": "The library is upstairs."}'

        with patch.dict(os.environ, {"WINGMAN_GATE_ENV": str(gate_env), "WINGMAN_UPSTREAM": "http://webui-guard:8080"}):
            os.environ.pop("WHISPER_MODEL", None)
            with patch("lib.speech.urlopen", lambda *_args, **_kwargs: Reply()):
                try:
                    text = transcribe_recording(b"RIFFfake", "note.wav", token="ada-token")
                except SpeechMissing as exc:
                    self.fail(str(exc))
        self.assertEqual(text, "The library is upstairs.")

    def test_an_empty_whisper_model_is_the_no_model_result(self) -> None:
        from lib.env_scope import scoped_env
        from lib.speech import SpeechMissing, transcribe_recording

        published = scoped_env(
            {"WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base", "WEBUI_SECRET_KEY": "hidden"},
            "chat-gate",
        )
        self.assertEqual(published["WHISPER_MODEL"], "/var/lib/wingman/hf/Systran--faster-whisper-base")
        self.assertNotIn("WEBUI_SECRET_KEY", published)
        with patch.dict(os.environ, {"WHISPER_MODEL": ""}, clear=False):
            os.environ.pop("WHISPER_MODEL", None)
            with self.assertRaises(SpeechMissing):
                transcribe_recording(b"RIFFfake", "note.wav", token="ada-token")

    def test_the_cli_speech_check_uses_memory_and_a_timeout(self) -> None:
        import lib.cli as cli

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        wav = root / "note.wav"
        wav.write_bytes(b"RIFFfake")
        (root / "env").write_text("WHISPER_MODEL=/var/lib/wingman/hf/Systran--faster-whisper-base\n")
        seen = {}

        def run(argv, **kwargs):
            seen["argv"] = argv
            seen["timeout"] = kwargs.get("timeout")
            seen["input"] = kwargs.get("input")
            return subprocess.CompletedProcess(argv, 0, stdout=b"The library is upstairs.", stderr=b"")

        original_state = cli.setup.STATE
        original_euid = cli.os.geteuid
        cli.setup.STATE = root
        cli.os.geteuid = lambda: 0
        buf = io.StringIO()
        try:
            with patch("lib.cli.subprocess.run", run), redirect_stdout(buf):
                cli.cmd_models_test(type("A", (), {"role": "speech", "wav": str(wav)})())
        finally:
            cli.setup.STATE = original_state
            cli.os.geteuid = original_euid
        script = seen["argv"][-1]
        self.assertIn("BytesIO", script)
        self.assertNotIn("wingman-sample.wav", script)
        self.assertIsInstance(seen["timeout"], (int, float))
        self.assertGreater(seen["timeout"], 0)
        self.assertEqual(seen["input"], b"RIFFfake")
        self.assertIn("Transcript: The library is upstairs.", buf.getvalue())


class FailedTranscriptionTests(unittest.TestCase):
    def test_a_failed_transcription_still_saves_the_meeting_and_the_audit(self) -> None:
        import base64
        import json
        from datetime import datetime, timezone

        from lib.chatgate import Gate
        from lib.copilot import create_meeting, save_policy
        from lib.sessions import SessionBook

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        runtime = root / "runtime"
        now = datetime(2026, 11, 22, tzinfo=timezone.utc)
        save_policy(runtime, {"groups": {"staff": {"meetings": True}}})
        with patch.dict(os.environ, self._scanner(root) | {"WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base"}):
            os.environ.pop("CLAMD_HOST", None)
            with patch("lib.speech.transcribe_recording", side_effect=TimeoutError("timed out")):
                notes = create_meeting(
                    runtime,
                    {"email": "ada@example.edu", "groups": ["staff"]},
                    "standup.wav",
                    base64.b64encode(b"RIFFfake").decode(),
                    "",
                    now,
                    gpu=False,
                    token="ada-token",
                )
        self.assertEqual(notes["transcript"], "")
        self.assertEqual(notes["status"], "The recording was saved. Transcription did not finish.")
        self.assertTrue(list((runtime / "copilot" / "meetings").glob("*.wav")))
        self.assertTrue(list((runtime / "copilot" / "meetings").glob("*.json")))

        sessions = runtime / "chat-sessions.json"
        SessionBook(sessions).record("ada-token", "ada@example.edu", device="Chrome", ip="10.1.2.3", now=now)
        membership = root / "membership.json"
        membership.write_text(
            json.dumps(
                {
                    "ada@example.edu": {
                        "checked_at": now.isoformat(),
                        "succeeded_at": now.isoformat(),
                        "groups": ["staff"],
                        "directory_state": "ok",
                    }
                }
            )
        )
        (root / "access.yaml").write_text("knowledge: {}\n")
        (root / "retrieval-catalog.json").write_text("{}\n")
        save_policy(runtime, {"groups": {"staff": {"meetings": True}}})
        gate = Gate(
            upstream="http://webui-guard:8080",
            policy_path=root / "access.yaml",
            catalog_path=root / "retrieval-catalog.json",
            membership_path=membership,
            secrets_dir=root / "secrets",
            clock=lambda: now,
            audit_dir=root / "audit",
            sessions_path=sessions,
        )
        (root / "secrets").mkdir(exist_ok=True)
        with patch.dict(os.environ, self._scanner(root) | {"WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base"}), patch(
            "lib.speech.transcribe_recording", side_effect=OSError("connection refused")
        ):
            os.environ.pop("CLAMD_HOST", None)
            status, _headers, raw = gate.serve(
                "POST",
                "/api/wingman/copilot",
                {"Authorization": "Bearer ada-token"},
                json.dumps(
                    {"action": "meeting", "name": "standup.wav", "content_b64": base64.b64encode(b"RIFFfake").decode(), "transcript": ""}
                ).encode(),
                "10.1.2.3",
            )
        self.assertEqual(status, 200, raw)
        saved = json.loads(raw)
        self.assertEqual(saved["status"], "The recording was saved. Transcription did not finish.")
        log = "".join(path.read_text() for path in (root / "audit").glob("*.jsonl"))
        self.assertIn("copilot.meeting", log)
        self.assertIn(saved["id"], log)
        self.assertIn("saved_no_transcript", log)

    def test_a_busy_meeting_keeps_the_file_and_says_to_run_it_again(self) -> None:
        import base64
        from datetime import datetime, timezone

        from lib.copilot import create_meeting, save_policy
        from lib.speech import TRANSCRIBE_BUSY, TranscribeBusy

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        runtime = root / "runtime"
        now = datetime(2026, 11, 22, tzinfo=timezone.utc)
        save_policy(runtime, {"groups": {"staff": {"meetings": True}}})
        with patch.dict(os.environ, self._scanner(root) | {"WHISPER_MODEL": "/var/lib/wingman/hf/Systran--faster-whisper-base"}):
            os.environ.pop("CLAMD_HOST", None)
            with patch("lib.speech.transcribe_recording", side_effect=TranscribeBusy()):
                notes = create_meeting(
                    runtime,
                    {"email": "ada@example.edu", "groups": ["staff"]},
                    "standup.wav",
                    base64.b64encode(b"RIFFfake").decode(),
                    "",
                    now,
                    gpu=False,
                    token="ada-token",
                )
        self.assertEqual(notes["transcript"], "")
        self.assertEqual(notes["status"], TRANSCRIBE_BUSY)
        self.assertTrue(list((runtime / "copilot" / "meetings").glob("*.wav")))

    def _scanner(self, root: Path) -> dict[str, str]:
        fake = root / "bin"
        fake.mkdir(exist_ok=True)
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


class SpeechUpgradeTests(unittest.TestCase):
    def test_an_old_whisper_role_does_not_point_at_the_transformers_folder(self) -> None:
        from lib.models import FASTER_WHISPER, publish_local_model_settings

        old = {"WINGMAN_ROLE_SPEECH": "openai/whisper-base"}
        with patch("lib.models.verified_model_path", return_value="/var/lib/wingman/hf/openai--whisper-base"):
            publish_local_model_settings(old)
        self.assertEqual(old["WHISPER_MODEL"], "")

        ready = {"WINGMAN_ROLE_SPEECH": FASTER_WHISPER}
        with patch(
            "lib.models.verified_model_path",
            return_value="/var/lib/wingman/hf/Systran--faster-whisper-base",
        ):
            publish_local_model_settings(ready)
        self.assertEqual(ready["WHISPER_MODEL"], "/var/lib/wingman/hf/Systran--faster-whisper-base")

    def test_preseed_rewrites_whisper_base_and_installs_faster_whisper(self) -> None:
        from lib.models import FASTER_WHISPER
        from lib.setup import _preseed_speech

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        env = {"WINGMAN_ROLE_SPEECH": "openai/whisper-base"}
        calls = []

        def install(candidate, dest, fetch, environ=None):
            del fetch, environ
            calls.append((candidate.id, Path(dest)))
            raise RuntimeError("stop before the network")

        with patch("lib.models.HF_DIR", lambda: root), patch("lib.models.install_snapshot", install), patch(
            "lib.network.download_refusal", return_value=""
        ):
            with self.assertRaises(RuntimeError):
                _preseed_speech(env, lambda *_args: None)
        self.assertEqual(env["WINGMAN_ROLE_SPEECH"], FASTER_WHISPER)
        self.assertEqual(calls[0][0], FASTER_WHISPER)
        self.assertEqual(calls[0][1].name, "Systran--faster-whisper-base")

    def test_models_set_refuses_a_speech_model_other_than_faster_whisper(self) -> None:
        import lib.cli as cli

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        (root / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_ENGINE=ollama\n")
        original_state = cli.setup.STATE
        original_euid = cli.os.geteuid
        cli.setup.STATE = root
        cli.os.geteuid = lambda: 0
        try:
            with patch("lib.cli.fetch_role_model", side_effect=AssertionError("download")):
                with self.assertRaises(SystemExit) as caught:
                    cli.cmd_models_set(type("A", (), {"role": "speech", "model": "openai/whisper-base"})())
        finally:
            cli.setup.STATE = original_state
            cli.os.geteuid = original_euid
        self.assertIn("Systran/faster-whisper-base", str(caught.exception))

    def test_setting_speech_recreates_open_webui_and_chat_gate(self) -> None:
        from lib.models import containers_for_role_change

        restarted = containers_for_role_change("speech")
        self.assertIn("open-webui", restarted)
        self.assertIn("chat-gate", restarted)


if __name__ == "__main__":
    unittest.main()
