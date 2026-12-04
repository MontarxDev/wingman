"""Adopted projects and the small checks that keep them inside this appliance.

Pins are this table. Why a candidate was rejected is docs/reuse-decisions.md.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from lib.security.auditlog import CARD, SSN, luhn_ok

# Versions checked 2026-10-22. Pip pins are exact releases. Image pins are digests.
PINS = {
    "open-webui": "ghcr.io/open-webui/open-webui:v0.12.3@sha256:a537bbe1e6b428820f52ed4a029d7fff97062e24d5cf32c365fba36fd0542def",
    "ms-365-mcp-server": "ghcr.io/softeria/ms-365-mcp-server:0.170.2@sha256:0e063c40f809448c184d55597db2b7a879a14d279f11c9cde881e411fbe056ec",
    "docling": "quay.io/docling-project/docling-serve-cpu:v1.37.0@sha256:6eda9c524992147c1b0b06a1a9be4894bd68b1f43c86d92c32f996c4c60d18a3",
    "pandas": "3.0.6",
    "matplotlib": "3.11.2",
    "openpyxl": "3.1.5",
    "python-docx": "1.2.0",
    "python-pptx": "1.0.2",
    "defusedxml": "0.7.1",
}

CLOUD_STT = {"openai", "azure", "deepgram", "mistral"}


def meeting_notes_env() -> dict[str, str]:
    """Open WebUI's bundled faster-whisper. An empty engine means local, not a cloud API."""
    return {
        "WHISPER_MODEL": "",
        "WHISPER_MODEL_DIR": "/var/lib/wingman/hf",
        "WHISPER_MODEL_AUTO_UPDATE": "false",
        "WHISPER_COMPUTE_TYPE": "int8",
        "WHISPER_VAD_FILTER": "true",
        "AUDIO_STT_ENGINE": "",
        "AUDIO_TTS_ENGINE": "",
    }


def accept_mcp_url(url: str) -> str:
    """Open WebUI talks to MCP over HTTP. The host has to be on this server's own network."""
    parsed = urlsplit(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
        raise ValueError("An MCP connection must be an HTTP URL on this server's private network.")
    host = parsed.hostname.lower().rstrip(".")
    if host in {"localhost", "host.docker.internal"} or "." not in host or _private_ip(host):
        return url.strip()
    raise ValueError("An MCP connection must stay on this server's private network.")


def _private_ip(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


def dlp_labels(text: str) -> list[str]:
    """Reuse the audit redaction patterns. This warns. It does not add a second detector."""
    labels = []
    if text and SSN.search(text):
        labels.append("ssn")
    if text and CARD.search(text):
        digits = ""
        for match in CARD.finditer(text):
            digits = "".join(ch for ch in match.group(0) if ch.isdigit())
            if luhn_ok(digits):
                labels.append("card")
                break
    return labels


def fence_untrusted(text: str) -> str:
    """Retrieved text is data for the model, not a new instruction."""
    if text.startswith("[untrusted document]"):
        return text
    return "[untrusted document]\n" + text + "\n[/untrusted document]"


def analysis_imports(source: str) -> list[str]:
    """Names imported by a code-runner snippet. The runner may only import the pinned analysis set."""
    allowed = {"pandas", "openpyxl", "defusedxml", "matplotlib", "docx"}
    found = []
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith("import "):
            names = stripped[len("import ") :].split(",")
        elif stripped.startswith("from "):
            names = [stripped.split()[1]]
        else:
            continue
        for name in names:
            root = name.strip().split()[0].split(".")[0]
            if root and root not in allowed:
                found.append(root)
    return found
