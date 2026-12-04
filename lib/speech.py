"""Transcribe a recording through Open WebUI's local speech endpoint.

Chat-gate calls this. It has no model files and no Docker socket. The host
command `wingman models test speech` runs faster-whisper inside the container
on its own.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from lib.gate_http import BUSY_MARKER, BUSY_MEETING

NO_SPEECH_STATUS = "No speech model is installed. The recording was saved. There is no transcript."
TRANSCRIBE_FAILED = "The recording was saved. Transcription did not finish."
TRANSCRIBE_BUSY = BUSY_MEETING
# The guard waits 180s for transcription headers. Stay above that so its 504 returns first.
TRANSCRIBE_SECONDS = 190


class SpeechMissing(RuntimeError):
    """Raised when chat-gate has no WHISPER_MODEL."""


class TranscribeBusy(RuntimeError):
    """The transcription slot or the guard said this recording has to wait."""

    def __init__(self) -> None:
        super().__init__(TRANSCRIBE_BUSY)


def transcribe_recording(content: bytes, filename: str, token: str = "") -> str:
    """POST the recording to Open WebUI and return the transcript text."""
    from lib.chatgate import _TRANSCRIBE_SLOTS, _gate_file_env

    found = _gate_file_env()
    model = (found if found is not None else os.environ).get("WHISPER_MODEL", "")
    if not str(model or "").strip():
        raise SpeechMissing(NO_SPEECH_STATUS)
    if not _TRANSCRIBE_SLOTS.acquire(blocking=False):
        raise TranscribeBusy()
    try:
        return _post_transcription(filename, content, token)
    finally:
        _TRANSCRIBE_SLOTS.release()


def _post_transcription(filename: str, content: bytes, token: str) -> str:
    from lib.compat import env_get
    from lib.security.gate_secret import load_secret, stamp

    upstream = str(os.environ.get("WINGMAN_UPSTREAM") or "http://webui-guard:8080").rstrip("/")
    body, content_type = _audio_body(filename, content)
    headers = stamp(
        {
            "Content-Type": content_type,
            "Authorization": f"Bearer {token}",
        },
        load_secret(env_get("WINGMAN_GATE_SECRET_FILE", "")),
    )
    request = Request(
        f"{upstream}/api/v1/audio/transcriptions",
        data=body,
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=TRANSCRIBE_SECONDS) as response:
            payload = json.loads(response.read().decode() or "{}")
    except HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode(errors="replace")
        except OSError:
            detail = ""
        exc.close()
        if exc.code == 503 and BUSY_MARKER in detail:
            raise TranscribeBusy() from exc
        raise RuntimeError(TRANSCRIBE_FAILED) from exc
    except (URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise RuntimeError(TRANSCRIBE_FAILED) from exc
    if not isinstance(payload, dict):
        raise RuntimeError(TRANSCRIBE_FAILED)
    return str(payload.get("text") or "").strip()


def _audio_type(filename: str) -> str:
    """Send a type Open WebUI accepts. An mp4 meeting is audio/mp4. The name stays."""
    from lib.copilot import _content_type

    kind = _content_type(Path(filename or "").suffix.lower())
    if kind == "video/mp4":
        return "audio/mp4"
    if kind.startswith("audio/") or kind == "video/webm":
        return kind
    return "audio/wav"


def _audio_body(filename: str, content: bytes) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    name = Path(filename or "recording.wav").name.replace('"', "") or "recording.wav"
    kind = _audio_type(name)
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{name}"\r\n'
        f"Content-Type: {kind}\r\n\r\n"
    ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
    return body, f"multipart/form-data; boundary={boundary}"
