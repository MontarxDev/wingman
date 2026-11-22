"""Transcribe a recording through Open WebUI's local speech endpoint.

Chat-gate calls this. It has no model files and no Docker socket. The host
command `wingman models test speech` runs faster-whisper inside the container
on its own.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

NO_SPEECH_STATUS = "No speech model is installed. The recording was saved. There is no transcript."
TRANSCRIBE_FAILED = "The recording was saved. Transcription did not finish."


class SpeechMissing(RuntimeError):
    """Raised when chat-gate has no WHISPER_MODEL."""


def transcribe_recording(content: bytes, filename: str, token: str = "") -> str:
    """POST the recording to Open WebUI and return the transcript text."""
    if not str(os.environ.get("WHISPER_MODEL") or "").strip():
        raise SpeechMissing(NO_SPEECH_STATUS)
    upstream = str(os.environ.get("WINGMAN_UPSTREAM") or "http://webui-guard:8080").rstrip("/")
    body, content_type = _audio_body(filename, content)
    request = Request(
        f"{upstream}/api/v1/audio/transcriptions",
        data=body,
        headers={
            "Content-Type": content_type,
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=120) as response:
            payload = json.loads(response.read().decode() or "{}")
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise RuntimeError(TRANSCRIBE_FAILED) from exc
    if not isinstance(payload, dict):
        raise RuntimeError(TRANSCRIBE_FAILED)
    return str(payload.get("text") or "").strip()


def _audio_body(filename: str, content: bytes) -> tuple[bytes, str]:
    boundary = "wingman-audio"
    name = Path(filename or "recording.wav").name.replace('"', "") or "recording.wav"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{name}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
    return body, f"multipart/form-data; boundary={boundary}"
