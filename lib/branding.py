"""Institution branding for Wingman surfaces, and the Open WebUI license gate.

The chat image is Open WebUI v0.12.3. Its LICENSE clause 4 forbids changing
Open WebUI branding except for three named cases. This module does not patch
that image. Wingman pages, alerts, and generated documents always use the
institution record. The chat product name stays "Open WebUI" unless an
administrator records one of those three exceptions.

This module is not a legal opinion. The LICENSE file is the binding text.
"""

from __future__ import annotations

import base64
import json
import os
import re
import tempfile
import zlib
from pathlib import Path
from xml.etree import ElementTree

from lib.security.malware import IngestBlocked, clam_scan, gate

MAX_BYTES = 120_000
NAME_LIMIT = 80
TEXT_LIMIT = 500
EXCEPTIONS = ("under_50", "written_permission", "enterprise")
ATTESTATION = "I attest that end users with direct access will not exceed 50 in any rolling 30 days."
DEFAULT_ACCENT = "#1d4ed8"
DEFAULT_PRIMARY = "#1e3a8a"
WHITE = "#ffffff"
MIN_CONTRAST = 4.5
_HEX = re.compile(r"^#[0-9A-Fa-f]{6}$")
_DANGEROUS = {"script", "foreignobject", "iframe", "embed", "object", "handler"}
_URL_MARKERS = ("javascript:", "data:", "http:", "https:", "//", "file:")


class BrandingError(Exception):
    pass


def defaults(org_name: str = "") -> dict:
    org = _plain(org_name, NAME_LIMIT) or "Wingman"
    return {
        "organization_name": org,
        "assistant_name": "Wingman",
        "accent": DEFAULT_ACCENT,
        "primary": DEFAULT_PRIMARY,
        "sign_in_message": "",
        "welcome": "",
        "support_contact": "",
        "footer": "",
        "license_exception": "",
        "exception_reference": "",
        "logo_light": "",
        "logo_dark": "",
        "favicon": "",
    }


def _plain(value, limit: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise BrandingError("That text was not understood.")
    text = " ".join(value.split())
    if "<" in text or ">" in text:
        raise BrandingError("That text cannot contain markup.")
    if len(text) > limit:
        raise BrandingError("That text is too long.")
    return text


def _channel(pair: str) -> float:
    value = int(pair, 16) / 255
    if value <= 0.04045:
        return value / 12.92
    return ((value + 0.055) / 1.055) ** 2.4


def luminance(color: str) -> float:
    return 0.2126 * _channel(color[1:3]) + 0.7152 * _channel(color[3:5]) + 0.0722 * _channel(color[5:7])


def contrast_ratio(foreground: str, background: str) -> float:
    lighter = max(luminance(foreground), luminance(background))
    darker = min(luminance(foreground), luminance(background))
    return (lighter + 0.05) / (darker + 0.05)


def _color(value, label: str) -> str:
    text = _plain(value, 7).lower()
    if not text:
        text = DEFAULT_PRIMARY if label == "Primary" else DEFAULT_ACCENT
    if not _HEX.fullmatch(text):
        raise BrandingError(f"{label} must be a color such as {DEFAULT_PRIMARY}.")
    if contrast_ratio(text, WHITE) < MIN_CONTRAST:
        raise BrandingError(f"{label} is too light on a white page. Pick a darker color.")
    return text


def normalize_record(raw: dict | None, org_name: str = "") -> dict:
    incoming = raw if isinstance(raw, dict) else {}
    base = defaults(org_name)
    record = dict(base)
    org = _plain(incoming.get("organization_name", ""), NAME_LIMIT)
    record["organization_name"] = org or base["organization_name"]
    assistant = _plain(incoming.get("assistant_name", ""), NAME_LIMIT)
    record["assistant_name"] = assistant or base["assistant_name"]
    record["accent"] = _color(incoming.get("accent", ""), "Accent")
    record["primary"] = _color(incoming.get("primary", ""), "Primary")
    for key, label in (
        ("sign_in_message", "Sign-in message"),
        ("welcome", "Welcome text"),
        ("support_contact", "Support contact"),
        ("footer", "Footer"),
    ):
        record[key] = _plain(incoming.get(key, ""), TEXT_LIMIT)
    kind = _plain(incoming.get("license_exception", ""), 40)
    if kind not in ("", *EXCEPTIONS):
        raise BrandingError("That license exception is not one of the three the license names.")
    reference = _plain(incoming.get("exception_reference", ""), 300)
    if kind == "under_50" and "50" not in reference:
        raise BrandingError("The 50-user exception needs an attestation that names the limit of 50.")
    if kind in {"written_permission", "enterprise"} and len(reference.split()) < 2:
        raise BrandingError("That exception needs the reference you were given. Wingman does not check it.")
    if not kind:
        reference = ""
    record["license_exception"] = kind
    record["exception_reference"] = reference
    for key in ("logo_light", "logo_dark", "favicon"):
        name = incoming.get(key) or ""
        if name and name not in {f"{key}.png", f"{key}.svg"}:
            raise BrandingError("That image name is not allowed.")
        record[key] = name
    return record


def chat_rebrand_allowed(record: dict) -> bool:
    kind = record.get("license_exception") or ""
    reference = record.get("exception_reference") or ""
    if kind == "under_50":
        return "50" in reference
    if kind in {"written_permission", "enterprise"}:
        return len(reference.split()) >= 2
    return False


def _banner(record: dict) -> dict:
    extra = re.sub(r"https?://\S+", "", record.get("sign_in_message") or "").strip()
    content = f"Managed by {record.get('organization_name') or 'Wingman'}."
    if extra:
        content = f"{content} {extra}"
    content = content[:400]
    lowered = content.lower()
    if "logo" in lowered or "http:" in lowered or "https:" in lowered or "<" in content:
        content = f"Managed by {record.get('organization_name') or 'Wingman'}."
    return {
        "id": "wingman-managed-by",
        "type": "info",
        "content": content,
        "dismissible": True,
        "timestamp": 1,
    }


def webui_env(record: dict) -> dict:
    """Values for the chat container. None means the key must be removed."""
    name = "Open WebUI"
    manifest = None
    if chat_rebrand_allowed(record):
        chosen = (record.get("assistant_name") or "").strip() or "Wingman"
        name = "Open WebUI" if chosen == "Open WebUI" else chosen
        manifest = "/wingman/manifest.webmanifest"
    return {
        "WEBUI_NAME": name,
        "WEBUI_BANNERS": json.dumps([_banner(record)], separators=(",", ":")),
        "EXTERNAL_PWA_MANIFEST_URL": manifest,
    }


def apply_webui_env(env: dict, record: dict) -> None:
    for key, value in webui_env(record).items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value


def alert_text(record: dict, label: str) -> str:
    org = record.get("organization_name") or "Wingman"
    parts = [f"{org}: {label}"]
    if record.get("support_contact"):
        parts.append("Support: " + record["support_contact"])
    if record.get("footer"):
        parts.append(record["footer"])
    return "\n".join(parts)


def document_notes(record: dict) -> list[str]:
    notes: list[str] = []
    if record.get("organization_name"):
        notes.append(record["organization_name"])
    if record.get("footer"):
        notes.append(record["footer"])
    if record.get("support_contact"):
        notes.append("Support: " + record["support_contact"])
    return notes


def stylesheet(record: dict) -> str:
    primary = record.get("primary") or DEFAULT_PRIMARY
    accent = record.get("accent") or DEFAULT_ACCENT
    if not _HEX.fullmatch(primary) or not _HEX.fullmatch(accent):
        primary, accent = DEFAULT_PRIMARY, DEFAULT_ACCENT
    # Accent colors follow the institution. The admin rail stays the product chrome.
    return ":root {\n  --accent: " + primary + ";\n  --accent-2: " + accent + ";\n  --focus: " + accent + ";\n}\n"


def manifest(record: dict, icon: str, start: str) -> dict:
    name = record.get("assistant_name") or record.get("organization_name") or "Wingman"
    icons = []
    if icon:
        kind = "image/svg+xml" if icon.endswith(".svg") else "image/png"
        icons.append({"src": icon, "sizes": "any", "type": kind, "purpose": "any"})
    return {
        "name": name,
        "short_name": name[:12],
        "start_url": start,
        "display": "standalone",
        "background_color": "#ffffff",
        "theme_color": record.get("primary") or DEFAULT_PRIMARY,
        "icons": icons,
    }


def tiny_png(red: int = 30, green: int = 58, blue: int = 138) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + tag + data + (zlib.crc32(tag + data) & 0xFFFFFFFF).to_bytes(4, "big")

    raw = b"\x00" + bytes((red, green, blue))
    ihdr = (1).to_bytes(4, "big") + (1).to_bytes(4, "big") + bytes((8, 2, 0, 0, 0))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def _local(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _bad_reference(value: str) -> bool:
    text = (value or "").strip().lower()
    if not text or text.startswith("#"):
        return False
    return True


def _bad_style(value: str) -> bool:
    text = (value or "").lower()
    return any(marker in text for marker in ("url(", "expression", "javascript", "@import", "-moz-binding"))


def sanitize_svg(data: bytes) -> bytes:
    if len(data) > MAX_BYTES:
        raise BrandingError("That image is too large.")
    lowered = data.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered or b"<!attlist" in lowered:
        raise BrandingError("That SVG is not allowed.")
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise BrandingError("That SVG could not be read.") from exc
    if _local(root.tag).lower() != "svg":
        raise BrandingError("That file is not an SVG image.")
    _scrub(root)
    out = ElementTree.tostring(root, encoding="utf-8")
    check = out.lower()
    if b"<script" in check or b"javascript:" in check or b"foreignobject" in check or b"onload=" in check:
        raise BrandingError("That SVG still contains active content.")
    return out


def _scrub(element) -> None:
    for child in list(element):
        if _local(child.tag).lower() in _DANGEROUS:
            element.remove(child)
            continue
        _scrub(child)
    for attr in list(element.attrib):
        local = _local(attr).lower()
        value = element.attrib[attr]
        if local.startswith("on"):
            del element.attrib[attr]
            continue
        if local in {"href", "src"} or local.endswith("href"):
            if _bad_reference(value):
                raise BrandingError("That SVG points at an outside address.")
        if local == "style" and _bad_style(value):
            raise BrandingError("That SVG style is not allowed.")


def check_png(data: bytes) -> bytes:
    if len(data) > MAX_BYTES or len(data) < 24:
        raise BrandingError("That image is too large.")
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or b"IHDR" not in data[:64]:
        raise BrandingError("That file is not a PNG image.")
    return data


def prepare_asset(data: bytes) -> tuple[str, bytes]:
    if not data:
        raise BrandingError("That image was empty.")
    if len(data) > MAX_BYTES:
        raise BrandingError("That image is too large.")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png", check_png(data)
    stripped = data.lstrip()
    if stripped.startswith(b"<") or stripped.startswith(b"<?xml"):
        return ".svg", sanitize_svg(data)
    raise BrandingError("Use a PNG or SVG file.")


def _decode(value, label: str) -> bytes:
    if not value:
        return b""
    if not isinstance(value, str):
        raise BrandingError(f"{label} was not understood.")
    text = value.strip()
    if text.startswith("data:") and "," in text:
        text = text.split(",", 1)[1]
    if len(text) > MAX_BYTES * 2:
        raise BrandingError(f"{label} is too large.")
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception as exc:
        raise BrandingError(f"{label} could not be read.") from exc
    if len(raw) > MAX_BYTES:
        raise BrandingError(f"{label} is too large.")
    return raw


def _scan(data: bytes, suffix: str) -> None:
    handle = tempfile.NamedTemporaryFile(prefix="wingman-brand-", suffix=suffix, delete=False)
    path = Path(handle.name)
    handle.close()
    try:
        path.write_bytes(data)
        os.chmod(path, 0o600)
        try:
            verdict = gate(path) if suffix == ".png" else clam_scan(path)
        except IngestBlocked as exc:
            raise BrandingError(str(exc)) from exc
        except (OSError, RuntimeError) as exc:
            raise BrandingError("ClamAV is not available. The image was not kept.") from exc
        if verdict != "ok":
            raise BrandingError("The virus scan did not accept that image.")
    finally:
        path.unlink(missing_ok=True)


def accept_answers(raw, org_name: str = "") -> tuple[dict, dict]:
    """Split a wizard payload into a record and decoded images. Images are scanned."""
    incoming = dict(raw) if isinstance(raw, dict) else {}
    files: dict[str, bytes] = {}
    for key, label in (("logo_light", "Light logo"), ("logo_dark", "Dark logo"), ("favicon", "Favicon")):
        files[key] = _decode(incoming.pop(key + "_b64", ""), label)
    record = normalize_record(incoming, org_name)
    stored: dict[str, bytes] = {}
    for key, raw_bytes in files.items():
        if not raw_bytes:
            record[key] = ""
            continue
        suffix, clean = prepare_asset(raw_bytes)
        _scan(clean, suffix)
        record[key] = key + suffix
        stored[key] = clean
    return record, stored


def folder(runtime: Path) -> Path:
    path = runtime / "branding"
    path.mkdir(parents=True, exist_ok=True)
    return path


def load(runtime: Path) -> dict:
    path = runtime / "branding" / "brand.json"
    if not path.is_file():
        return defaults("")
    try:
        raw = json.loads(path.read_text() or "{}")
    except (OSError, json.JSONDecodeError):
        return defaults("")
    if not isinstance(raw, dict):
        return defaults("")
    try:
        return normalize_record(raw, org_name=str(raw.get("organization_name") or ""))
    except BrandingError:
        return defaults("")


def commit(runtime: Path, record: dict, files: dict[str, bytes] | None = None, clear: set[str] | None = None) -> dict:
    incoming = files or {}
    files = {}
    for key, value in incoming.items():
        if isinstance(value, str):
            value = _decode(value, key.replace("_", " "))
        if value:
            files[key] = value
    clear = clear or set()
    current = load(runtime)
    for key in ("logo_light", "logo_dark", "favicon"):
        if key in files and files[key]:
            continue
        if key in clear:
            record[key] = ""
        else:
            record[key] = current.get(key) or ""
    record = normalize_record(record, org_name=record.get("organization_name") or "")
    root = folder(runtime)
    for key, raw_bytes in files.items():
        if key not in {"logo_light", "logo_dark", "favicon"} or not raw_bytes:
            continue
        suffix, clean = prepare_asset(raw_bytes)
        _scan(clean, suffix)
        for old in (".png", ".svg"):
            (root / f"{key}{old}").unlink(missing_ok=True)
        dest = root / f"{key}{suffix}"
        dest.write_bytes(clean)
        os.chmod(dest, 0o644)
        record[key] = dest.name
    for key in clear:
        if key not in {"logo_light", "logo_dark", "favicon"}:
            continue
        for old in (".png", ".svg"):
            (root / f"{key}{old}").unlink(missing_ok=True)
        record[key] = ""
    path = root / "brand.json"
    path.write_text(json.dumps(record, indent=2) + "\n")
    os.chmod(path, 0o600)
    return record


def asset_path(runtime: Path, key: str) -> Path | None:
    record = load(runtime)
    name = record.get(key) or ""
    if not name:
        return None
    path = runtime / "branding" / name
    if path.is_file():
        return path
    return None


def read_asset(runtime: Path, key: str) -> tuple[bytes, str]:
    path = asset_path(runtime, key)
    if path is None:
        if key == "favicon":
            return tiny_png(), "image/png"
        return b"", ""
    kind = "image/svg+xml" if path.suffix == ".svg" else "image/png"
    return path.read_bytes(), kind


def describe(record: dict, base: str) -> dict:
    env = webui_env(record)
    allowed = chat_rebrand_allowed(record)
    note = (
        "The chat page keeps the Open WebUI name, logo, and favicon. A short Managed by line is the only addition. "
        "The institution logo is not placed beside the Open WebUI logo."
    )
    if allowed:
        shown = env["WEBUI_NAME"]
        suffix = "" if shown == "Open WebUI" else " The installed chat program still displays that name with (Open WebUI) appended."
        note = (
            "A license exception is recorded. Wingman sets the chat name to "
            + shown
            + "."
            + suffix
            + " The pinned favicon and logo files are not replaced, and the institution logo is not placed beside the Open WebUI logo. "
            "Wingman does not verify the exception with the copyright holder."
        )
    icons = {}
    for key, url in (
        ("logo_light", base + "/branding/logo-light"),
        ("logo_dark", base + "/branding/logo-dark"),
        ("favicon", base + "/favicon"),
    ):
        icons[key] = url if key == "favicon" or record.get(key) else ""
    return {
        "organization_name": record.get("organization_name") or "Wingman",
        "assistant_name": record.get("assistant_name") or "Wingman",
        "accent": record.get("accent") or DEFAULT_ACCENT,
        "primary": record.get("primary") or DEFAULT_PRIMARY,
        "sign_in_message": record.get("sign_in_message") or "",
        "welcome": record.get("welcome") or "",
        "support_contact": record.get("support_contact") or "",
        "footer": record.get("footer") or "",
        "license_exception": record.get("license_exception") or "",
        "reference_present": bool(record.get("exception_reference")),
        "assets": icons,
        "chat": {
            "rebrand": allowed,
            "webui_name": env["WEBUI_NAME"],
            "favicon_replaced": False,
            "logo_in_chat": False,
            "pwa_manifest": env["EXTERNAL_PWA_MANIFEST_URL"] or "",
            "note": note,
        },
    }

