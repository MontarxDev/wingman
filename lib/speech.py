"""Transcribe a recording with the speech model Open WebUI already serves."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from lib.models import FASTER_WHISPER, verified_model_path

NO_SPEECH_STATUS = "No speech model is installed. The recording was saved. There is no transcript."

WHISPER_SCRIPT = (
    "import os, sys\n"
    "from faster_whisper import WhisperModel\n"
    "path = os.environ.get('WHISPER_MODEL') or ''\n"
    "raw = sys.stdin.buffer.read()\n"
    "open('/tmp/wingman-sample.wav', 'wb').write(raw)\n"
    "model = WhisperModel(path, device='cpu', compute_type='int8', local_files_only=True)\n"
    "segments, _info = model.transcribe('/tmp/wingman-sample.wav', vad_filter=True)\n"
    "sys.stdout.write(''.join(segment.text for segment in segments))\n"
)


class SpeechMissing(RuntimeError):
    """Raised when the installed speech folder is absent or does not verify."""


def transcribe_recording(content: bytes, filename: str) -> str:
    """Transcribe bytes with the installed faster-whisper folder inside Open WebUI."""
    del filename
    folder = verified_model_path(FASTER_WHISPER)
    if not folder:
        raise SpeechMissing(NO_SPEECH_STATUS)
    completed = _container_transcribe(folder, content)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or b"").decode(errors="replace").strip().splitlines()
        tail = detail[-1] if detail else "the container did not finish"
        raise RuntimeError(f"The recording was saved. Transcription did not finish. {tail}")
    return (completed.stdout or b"").decode(errors="replace").strip()


def _container_transcribe(folder: str, content: bytes) -> subprocess.CompletedProcess:
    """Run faster-whisper inside Open WebUI. This file does not import the CLI."""
    state = Path(os.environ.get("WINGMAN_STATE_DIR") or "/etc/wingman")
    install = Path(os.environ.get("WINGMAN_INSTALL_DIR") or "/opt/wingman")
    argv = [
        "docker",
        "compose",
        "--env-file",
        str(state / "env"),
        "--project-directory",
        str(install / "compose"),
        "-f",
        str(install / "compose" / "docker-compose.yml"),
        "exec",
        "-T",
        "-e",
        f"WHISPER_MODEL={folder}",
        "open-webui",
        "python3",
        "-c",
        WHISPER_SCRIPT,
    ]
    return subprocess.run(argv, input=content, capture_output=True, cwd=install / "compose")
