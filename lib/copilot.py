"""Local office files, meeting notes, mailbox help, and spreadsheet answers.

Nothing in this module opens a socket. Microsoft 365 calls stay on the
existing per-user connector. This process only plans them and refuses send.
"""

from __future__ import annotations

from lib.compat import env_get

import base64
import csv
import io
import json
import os
import re
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from lib.retrieval import Catalog, document_visible
from lib.reuse import analysis_imports, fence_untrusted
from lib.security.malware import ALLOWED, IngestBlocked, clam_scan, gate, quarantine

FEATURES = ("office", "meetings", "mail", "analysis")
OFFICE_KINDS = ("docx", "xlsx", "pptx", "pdf")
MEDIA = {".wav", ".mp3", ".m4a", ".ogg", ".webm", ".mp4", ".mkv", ".flac", ".mpeg", ".mpga"}
SEND_ACTIONS = {
    "send",
    "send-mail",
    "send_mail",
    "reply",
    "reply-all",
    "forward",
    "send-draft",
    "send-draft-message",
}
DIARIZATION = "not available"
DIARIZATION_REASON = (
    "No trusted local diarization option vets clean. WhisperX was not adopted because a hostile "
    "config can load a class, and the diarization models are gated."
)
ANALYSIS_SCRIPT = """import pandas as pd
import openpyxl
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
frame = pd.read_csv("input.csv")
frame.to_csv("result.csv", index=False)
frame.to_excel("result.xlsx", index=False)
frame.head(20).plot(kind="bar")
plt.tight_layout()
plt.savefig("chart.png")
"""


class CopilotError(Exception):
    pass


def empty_policy() -> dict:
    return {"groups": {}, "m365_drafts": False}


def _opted_in(value) -> bool:
    """True only for a real yes. The string "false" must stay off."""
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return value is True


def fresh_install_policy(groups: list[str], m365_drafts=False) -> dict:
    """Defaults written when a new install has no copilot policy file.

    Office files, meeting notes, and spreadsheet analysis are on for each
    group the wizard created. Mail stays off. Outlook drafts follow an
    explicit install answer and stay off otherwise. An existing policy file
    is not replaced.
    """
    flags = {"office": True, "meetings": True, "mail": False, "analysis": True}
    named: list[str] = []
    for name in groups or []:
        if isinstance(name, str) and name not in named:
            named.append(name)
    return {"groups": {name: dict(flags) for name in named}, "m365_drafts": _opted_in(m365_drafts)}


def normalize_policy(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raise CopilotError("That policy was not understood.")
    incoming = raw.get("groups") or {}
    if not isinstance(incoming, dict):
        raise CopilotError("Name each group and the features it may use.")
    groups = {}
    for name, flags in incoming.items():
        if not isinstance(name, str) or not name.strip() or name != name.strip() or "/" in name or "\\" in name or ".." in name:
            raise CopilotError("That group name is not allowed.")
        if not isinstance(flags, dict):
            raise CopilotError("Each group needs a set of on or off features.")
        groups[name] = {feature: bool(flags.get(feature)) for feature in FEATURES}
    return {"groups": groups, "m365_drafts": bool(raw.get("m365_drafts"))}


def load_policy(runtime: Path) -> dict:
    path = runtime / "copilot" / "policy.json"
    if not path.is_file():
        return empty_policy()
    try:
        payload = json.loads(path.read_text() or "{}")
    except json.JSONDecodeError:
        return empty_policy()
    try:
        return normalize_policy(payload if isinstance(payload, dict) else {})
    except CopilotError:
        return empty_policy()


def save_policy(runtime: Path, policy: dict) -> dict:
    cleaned = normalize_policy(policy)
    path = runtime / "copilot" / "policy.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cleaned, indent=2) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return cleaned


def feature_enabled(policy: dict, groups: list[str], feature: str) -> bool:
    if feature not in FEATURES:
        return False
    have = set(groups or [])
    for name, flags in (policy.get("groups") or {}).items():
        if name in have and flags.get(feature):
            return True
    return False


def _require(policy: dict, groups: list[str], feature: str) -> None:
    if not feature_enabled(policy, groups, feature):
        raise CopilotError(f"{feature} is not turned on for your groups.")


def retention_days(value: str | None = None) -> str:
    days = (value if value is not None else env_get("WINGMAN_CHAT_RETENTION_DAYS", "365")).strip()
    if days not in {"30", "90", "365", "never"}:
        return "365"
    return days


def speed_estimate(gpu: bool) -> str:
    if gpu:
        return (
            "Planning estimate, not a measurement: on a GPU the base int8 model is often faster than the length of the recording."
        )
    return (
        "Planning estimate, not a measurement: on CPU the base int8 model is often several times slower than the length of the recording."
    )


def _gpu_present() -> bool:
    if env_get("WINGMAN_GPU", "").strip() in {"1", "true"}:
        return True
    return Path("/dev/nvidia0").exists()


def _stamp(now: datetime) -> str:
    return now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _new_id(now: datetime) -> str:
    return _stamp(now) + "-" + os.urandom(4).hex()


def _decode(content_b64: str, limit: int = 20 * 1024 * 1024) -> bytes:
    try:
        raw = base64.b64decode(content_b64 or "", validate=True)
    except (ValueError, TypeError) as exc:
        raise CopilotError("That file was not valid base64.") from exc
    if len(raw) > limit:
        raise CopilotError("That file is larger than 20 MB.")
    if not raw:
        raise CopilotError("That file was empty.")
    return raw


def _scan(path: Path, actor: str) -> str:
    suffix = path.suffix.lower()
    try:
        if suffix in ALLOWED or suffix == ".zip":
            return gate(path, actor=actor)
        if suffix not in MEDIA:
            path.unlink(missing_ok=True)
            raise CopilotError("That file type is not accepted.")
        verdict = clam_scan(path)
    except IngestBlocked as exc:
        raise CopilotError(str(exc)) from exc
    except OSError as exc:
        path.unlink(missing_ok=True)
        raise CopilotError(f"ClamAV is not available ({exc}). The file was not kept.") from exc
    if verdict == "infected":
        quarantine(path, "malware", actor=actor)
        raise CopilotError("The virus scan blocked that file.")
    if verdict != "ok":
        path.unlink(missing_ok=True)
        raise CopilotError("The virus scan did not accept that file.")
    return verdict


def _write_meta(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _store(folder: Path, ident: str, name: str, owner: str, raw: bytes, now: datetime, kind: str) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    safe = Path(name).name
    if not safe or safe in {".", ".."} or "/" in safe or "\\" in safe:
        safe = ident + Path(name).suffix
    target = folder / f"{ident}{Path(safe).suffix.lower()}"
    target.write_bytes(raw)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    _scan(target, owner)
    meta = {
        "id": ident,
        "name": safe,
        "owner": owner.strip().lower(),
        "kind": kind,
        "created": now.astimezone(timezone.utc).isoformat(),
        "retention_days": retention_days(),
        "path": target.name,
    }
    _write_meta(folder / f"{ident}.json", meta)
    return meta


def _visible_sources(catalog: Catalog, policy: dict, user: dict, ids: list[str], now: datetime) -> tuple[list[str], list[str]]:
    included: list[str] = []
    skipped: list[str] = []
    for ident in ids:
        document = catalog.get(str(ident)) if catalog else None
        if not document or not document_visible(document, policy, user, now):
            skipped.append(str(ident))
            continue
        text = str(document.get("text") or document.get("body") or "")
        if text:
            included.append(fence_untrusted(text))
    return included, skipped


def _template(runtime: Path, groups: list[str], kind: str) -> Path | None:
    root = runtime / "copilot" / "templates"
    for name in groups or []:
        path = root / name / f"template.{kind}"
        if path.is_file():
            return path
    return None


def _library_office(path: Path, kind: str, title: str, lines: list[str], template: Path | None, accent: str = "") -> str:
    if kind == "docx":
        from docx import Document

        document = Document(str(template)) if template else Document()
        heading = document.add_heading(title or "Wingman", level=1)
        if accent and heading.runs:
            try:
                from docx.shared import RGBColor

                heading.runs[0].font.color.rgb = RGBColor.from_string(accent.lstrip("#"))
            except (ValueError, AttributeError):
                pass
        for line in lines:
            document.add_paragraph(line)
        document.save(path)
        return "python-docx"
    if kind == "xlsx":
        from openpyxl import Workbook, load_workbook

        book = load_workbook(template) if template else Workbook()
        sheet = book.active
        sheet["A1"] = title or "Wingman"
        for index, line in enumerate(lines, start=2):
            sheet.cell(index, 1, line)
        book.save(path)
        return "openpyxl"
    if kind == "pptx":
        from pptx import Presentation

        deck = Presentation(str(template)) if template else Presentation()
        layout = deck.slide_layouts[0]
        slide = deck.slides.add_slide(layout)
        if slide.shapes.title is not None:
            slide.shapes.title.text = title or "Wingman"
        text = "\n".join(lines)
        placed = False
        for shape in slide.placeholders:
            if getattr(shape, "has_text_frame", False) and shape != slide.shapes.title:
                shape.text = text
                placed = True
                break
        if not placed:
            from pptx.util import Inches

            box = slide.shapes.add_textbox(Inches(0.5), Inches(1.5), Inches(9), Inches(5))
            box.text_frame.text = text
        deck.save(path)
        return "python-pptx"
    raise CopilotError("That office file type is not available.")


def _xml(text: str) -> str:
    return escape(text or "")


def _fallback_office(path: Path, kind: str, title: str, lines: list[str], accent: str = "") -> str:
    """Stdlib Open XML used when the slim chat image does not have the pinned libraries."""
    rows = [title or "Wingman", *lines]
    color = accent.lstrip("#") if len(accent) == 7 and accent.startswith("#") else ""
    if kind == "docx":
        paragraphs = []
        for index, line in enumerate(rows):
            paint = f'<w:rPr><w:color w:val="{color}"/></w:rPr>' if color and index == 0 else ""
            paragraphs.append(f"<w:p><w:r>{paint}<w:t>{_xml(line)}</w:t></w:r></w:p>")
        document = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
            + "".join(paragraphs)
            + "</w:body></w:document>"
        )
        parts = {
            "[Content_Types].xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/word/document.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                "</Types>"
            ),
            "_rels/.rels": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
                "</Relationships>"
            ),
            "word/document.xml": document,
        }
    elif kind == "xlsx":
        cells = ""
        for index, line in enumerate(rows, start=1):
            cells += f'<row r="{index}"><c r="A{index}" t="inlineStr"><is><t>{_xml(line)}</t></is></c></row>'
        parts = {
            "[Content_Types].xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                "</Types>"
            ),
            "_rels/.rels": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                "</Relationships>"
            ),
            "xl/workbook.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="Wingman" sheetId="1" r:id="rId1"/></sheets></workbook>'
            ),
            "xl/_rels/workbook.xml.rels": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
                "</Relationships>"
            ),
            "xl/worksheets/sheet1.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                + cells
                + "</sheetData></worksheet>"
            ),
        }
    elif kind == "pptx":
        parts = {
            "[Content_Types].xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
                '<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
                "</Types>"
            ),
            "_rels/.rels": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>'
                "</Relationships>"
            ),
            "ppt/presentation.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>'
            ),
            "ppt/_rels/presentation.xml.rels": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>'
                "</Relationships>"
            ),
            "ppt/slides/slide1.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
                'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree>'
                + "".join(f"<p:sp><p:txBody><a:p><a:r><a:t>{_xml(line)}</a:t></a:r></a:p></p:txBody></p:sp>" for line in rows)
                + "</p:spTree></p:cSld></p:sld>"
            ),
        }
    else:
        raise CopilotError("That office file type is not available.")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            archive.writestr(name, text)
    return "wingman-ooxml"


def write_pdf(path: Path, title: str, lines: list[str], accent: str = "") -> None:
    """A text-only PDF 1.4. No JavaScript, no embedded files, and no external addresses."""
    rows = [title or "Wingman", *lines] or [" "]
    chunks = [rows[index : index + 40] for index in range(0, len(rows), 40)]
    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    font_id = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page_ids: list[int] = []
    content_ids: list[int] = []
    for chunk in chunks:
        commands = ["BT"]
        if len(accent) == 7 and accent.startswith("#"):
            red = int(accent[1:3], 16) / 255
            green = int(accent[3:5], 16) / 255
            blue = int(accent[5:7], 16) / 255
            commands.append(f"{red:.3f} {green:.3f} {blue:.3f} rg")
        commands.extend(["/F1 12 Tf", "50 780 Td"])
        for index, line in enumerate(chunk):
            if index:
                commands.append("0 -16 Td")
            encoded = line.encode("latin-1", "replace").decode("latin-1")
            encoded = encoded.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            commands.append(f"({encoded[:180]}) Tj")
        commands.append("ET")
        stream = "\n".join(commands).encode("latin-1")
        content_ids.append(add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"))
        page_ids.append(0)
    pages_id = add(b"")
    for index, content_id in enumerate(content_ids):
        page = (
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Contents {content_id} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> >>"
        ).encode()
        page_ids[index] = add(page)
    kids = " ".join(f"{ident} 0 R" for ident in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Count {len(page_ids)} /Kids [{kids}] >>".encode()
    catalog_id = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode())
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(out.tell())
        out.write(f"{number} 0 obj\n".encode())
        out.write(body)
        out.write(b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {len(objects) + 1}\n".encode())
    out.write(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.write(f"{offset:010d} 00000 n \n".encode())
    out.write(f"trailer << /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    path.write_bytes(out.getvalue())


def create_office(
    runtime: Path,
    catalog: Catalog,
    access: dict,
    user: dict,
    kind: str,
    title: str,
    body: str,
    source_ids: list[str],
    now: datetime,
    engine: str = "auto",
) -> dict:
    groups = list(user.get("groups") or [])
    policy = load_policy(runtime)
    _require(policy, groups, "office")
    if kind not in OFFICE_KINDS:
        raise CopilotError("Choose a Word, Excel, PowerPoint, or PDF file.")
    owner = str(user.get("email") or "").strip().lower()
    included, skipped = _visible_sources(catalog, access, user, source_ids, now)
    lines = [line for line in (body or "").splitlines() if line.strip()]
    lines.extend(included)
    from lib.branding import document_notes, load as load_brand

    brand = load_brand(runtime)
    accent = str(brand.get("primary") or "")
    template = _template(runtime, groups, kind) if kind != "pdf" else None
    if template is None:
        lines.extend(document_notes(brand))
    title = title or str(brand.get("assistant_name") or brand.get("organization_name") or "Wingman")
    ident = _new_id(now)
    folder = runtime / "copilot" / "files"
    folder.mkdir(parents=True, exist_ok=True)
    filename = f"{ident}.{kind}"
    path = folder / filename
    generator = "pdf"
    if kind == "pdf":
        write_pdf(path, title, lines, accent)
    else:
        use_library = engine == "library" or (engine == "auto" and _office_importable(kind))
        if use_library:
            generator = _library_office(path, kind, title, lines, template, accent)
        else:
            if template:
                raise CopilotError("A company template needs the pinned office library, which is not installed in this process.")
            generator = _fallback_office(path, kind, title, lines, accent)
    _scan(path, owner)
    meta = {
        "id": ident,
        "name": f"{(title or 'wingman').strip() or 'wingman'}.{kind}",
        "owner": owner,
        "kind": kind,
        "created": now.astimezone(timezone.utc).isoformat(),
        "retention_days": retention_days(),
        "path": filename,
        "generator": generator,
        "skipped": skipped,
    }
    _write_meta(folder / f"{ident}.json", meta)
    return {
        "id": ident,
        "name": meta["name"],
        "kind": kind,
        "download": f"/api/wingman/copilot/file/{ident}",
        "skipped": skipped,
        "scanned": "ok",
        "generator": generator,
        "local": True,
    }


def _office_importable(kind: str) -> bool:
    try:
        if kind == "docx":
            import docx  # noqa: F401
        elif kind == "xlsx":
            import openpyxl  # noqa: F401
        elif kind == "pptx":
            import pptx  # noqa: F401
        else:
            return False
    except ImportError:
        return False
    return True


def structure_notes(transcript: str) -> dict:
    decisions: list[str] = []
    actions: list[dict] = []
    for raw in (transcript or "").splitlines():
        line = raw.strip()
        if line.lower().startswith("decision:"):
            decisions.append(line.split(":", 1)[1].strip())
        elif line.lower().startswith("action:"):
            rest = line.split(":", 1)[1].strip()
            owner, _, task = rest.partition("—")
            if not task:
                owner, _, task = rest.partition(" - ")
            actions.append({"owner": owner.strip(), "task": (task or rest).strip()})
    summary = ""
    if transcript.strip():
        summary = " ".join(transcript.split())[:500]
    return {"summary": summary, "decisions": decisions, "actions": actions}


def create_meeting(
    runtime: Path,
    user: dict,
    name: str,
    content_b64: str,
    transcript: str,
    now: datetime,
    gpu: bool | None = None,
    token: str = "",
) -> dict:
    policy = load_policy(runtime)
    _require(policy, list(user.get("groups") or []), "meetings")
    owner = str(user.get("email") or "").strip().lower()
    supplied = (transcript or "").strip()
    spoken = supplied
    status = ""
    suffix = Path(name or "").suffix.lower()
    ident = _new_id(now)
    folder = runtime / "copilot" / "meetings"
    if content_b64:
        if suffix not in MEDIA:
            raise CopilotError("Upload an audio or video file.")
        raw = _decode(content_b64)
        meta = _store(folder, ident, f"{ident}{suffix}", owner, raw, now, "meeting")
        if not supplied:
            # Imported by name so this file does not pull the chat gate into ingest.
            import importlib

            speech = importlib.import_module("lib.speech")
            try:
                spoken = speech.transcribe_recording(raw, f"{ident}{suffix}", token)
            except speech.SpeechMissing:
                spoken = ""
                status = speech.NO_SPEECH_STATUS
            except speech.TranscribeBusy:
                spoken = ""
                status = speech.TRANSCRIBE_BUSY
            except Exception:
                spoken = ""
                status = speech.TRANSCRIBE_FAILED
            else:
                status = "The recording was transcribed on this server."
    elif not spoken:
        raise CopilotError("Add a recording or type the transcript.")
    else:
        folder.mkdir(parents=True, exist_ok=True)
        safe_name = Path(name or "transcript.txt").name or "transcript.txt"
        meta = {
            "id": ident,
            "name": safe_name,
            "owner": owner,
            "kind": "meeting",
            "created": now.astimezone(timezone.utc).isoformat(),
            "retention_days": retention_days(),
        }
    notes = structure_notes(spoken)
    if supplied:
        weights = "A transcript was supplied with the recording. Weights were not downloaded."
    elif status:
        weights = status
    else:
        weights = "The recording was saved."
    record = {
        **meta,
        "transcript": spoken,
        "summary": notes["summary"] if spoken else status,
        "status": status,
        "decisions": notes["decisions"] if spoken else [],
        "actions": notes["actions"] if spoken else [],
        "diarization": DIARIZATION,
        "diarization_reason": DIARIZATION_REASON,
        "engine": "faster-whisper",
        "model": "Systran/faster-whisper-base",
        "compute": "int8",
        "weights": weights,
        "speed_estimate": speed_estimate(_gpu_present() if gpu is None else gpu),
        "speakers": [],
        "local": True,
        "retention_days": retention_days(),
    }
    _write_meta(folder / f"{ident}.json", record)
    public = {key: value for key, value in record.items() if key != "path"}
    public["download"] = f"/api/wingman/copilot/file/{ident}"
    public["scanned"] = "ok"
    return public


def _same_mailbox(user_email: str, mailbox: str) -> None:
    if mailbox.strip().lower() != user_email.strip().lower():
        raise CopilotError("Mail uses only the signed-in person's own mailbox.")


def _refuse_send(action: str) -> None:
    lowered = (action or "").strip().lower()
    if lowered in SEND_ACTIONS or "send" in lowered:
        raise CopilotError("Mail is never sent from Wingman.")


def find_meeting_times(events: list[dict], now: datetime, duration_minutes: int = 30) -> list[dict]:
    duration = timedelta(minutes=max(15, min(int(duration_minutes or 30), 240)))
    busy: list[tuple[datetime, datetime]] = []
    for item in events or []:
        if not isinstance(item, dict):
            continue
        start = _parse_time(str(item.get("start") or ""))
        end = _parse_time(str(item.get("end") or ""))
        if start and end and end > start:
            busy.append((start, end))
    slots = []
    day = now.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    for offset in range(0, 7):
        current = day + timedelta(days=offset)
        if current.weekday() >= 5:
            continue
        cursor = current.replace(hour=9)
        close = current.replace(hour=17)
        while cursor + duration <= close and len(slots) < 5:
            end = cursor + duration
            if end > now and not any(cursor < stop and end > start for start, stop in busy):
                slots.append({"start": cursor.isoformat(), "end": end.isoformat()})
            cursor += timedelta(minutes=30)
    return slots


def _parse_time(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def mail_help(
    runtime: Path,
    user: dict,
    action: str,
    mailbox: str,
    messages: list[dict] | None,
    draft: dict | None,
    events: list[dict] | None,
    now: datetime,
    duration_minutes: int = 30,
) -> dict:
    policy = load_policy(runtime)
    _require(policy, list(user.get("groups") or []), "mail")
    owner = str(user.get("email") or "").strip().lower()
    _same_mailbox(owner, mailbox)
    _refuse_send(action)
    lowered = action.strip().lower()
    if lowered == "summarize":
        rows = [item for item in (messages or []) if isinstance(item, dict)]
        subjects = [str(item.get("subject") or "").strip() for item in rows if str(item.get("subject") or "").strip()]
        summary = f"{len(rows)} messages."
        if subjects:
            summary += " Subjects: " + "; ".join(subjects[:8]) + "."
        if not rows:
            summary = "No messages were supplied. This server did not open the mailbox."
        return {"action": "summarize", "mailbox": owner, "summary": summary, "sent": False, "calls_graph": False, "local": True}
    if lowered == "times":
        return {
            "action": "times",
            "mailbox": owner,
            "slots": find_meeting_times(events or [], now, duration_minutes),
            "sent": False,
            "calls_graph": False,
            "local": True,
            "note": "Times are calculated from calendar events already supplied for this mailbox. This process did not call Microsoft.",
        }
    if lowered != "draft":
        raise CopilotError("Choose summarize, draft, or times.")
    text = str((draft or {}).get("body") or "").strip()
    subject = str((draft or {}).get("subject") or "").strip()
    if not text:
        raise CopilotError("A draft needs some text.")
    ident = _new_id(now)
    folder = runtime / "copilot" / "drafts"
    folder.mkdir(parents=True, exist_ok=True)
    outlook = bool(policy.get("m365_drafts"))
    record = {
        "id": ident,
        "owner": owner,
        "mailbox": owner,
        "subject": subject,
        "body": text,
        "created": now.astimezone(timezone.utc).isoformat(),
        "retention_days": retention_days(),
        "sent": False,
        "calls_graph": False,
        "outlook_draft": outlook,
        "graph_tool": "create-draft-email" if outlook else "",
        "scopes": "Mail.ReadWrite Calendars.Read Files.Read User.Read" if outlook else "Mail.Read Calendars.Read Files.Read User.Read",
    }
    if "Mail.Send" in record["scopes"]:
        raise CopilotError("Mail.Send is not a Wingman scope.")
    _write_meta(folder / f"{ident}.json", record)
    return {
        "id": ident,
        "action": "draft",
        "mailbox": owner,
        "subject": subject,
        "sent": False,
        "calls_graph": False,
        "outlook_draft": outlook,
        "graph_tool": record["graph_tool"],
        "scopes": record["scopes"],
        "local": True,
        "note": (
            "The draft is saved here and may be saved in Outlook with your own token. It is never sent."
            if outlook
            else "The draft is saved on this server only. Outlook draft saving is off, and the message is not sent."
        ),
    }


def _numeric(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def analyze(
    runtime: Path,
    user: dict,
    name: str,
    content_b64: str,
    question: str,
    show_code: bool,
    now: datetime,
) -> dict:
    policy = load_policy(runtime)
    _require(policy, list(user.get("groups") or []), "analysis")
    if analysis_imports(ANALYSIS_SCRIPT):
        raise CopilotError("The analysis script imports something outside the pinned set.")
    owner = str(user.get("email") or "").strip().lower()
    suffix = Path(name or "data.csv").suffix.lower()
    if suffix not in {".csv", ".xlsx"}:
        raise CopilotError("Upload a CSV or Excel file.")
    raw = _decode(content_b64)
    ident = _new_id(now)
    folder = runtime / "copilot" / "analysis" / ident
    folder.mkdir(parents=True, exist_ok=True)
    source = folder / f"input{suffix}"
    source.write_bytes(raw)
    try:
        os.chmod(source, 0o600)
    except OSError:
        pass
    _scan(source, owner)
    table = _read_table(source)
    answer = _answer_table(table, question)
    result = folder / "result.csv"
    with result.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(table["columns"])
        writer.writerows(table["rows"])
    chart = folder / "chart.svg"
    chart.write_text(_chart_svg(table))
    meta = {
        "id": ident,
        "name": "result.csv",
        "owner": owner,
        "kind": "analysis",
        "created": now.astimezone(timezone.utc).isoformat(),
        "retention_days": retention_days(),
        "path": f"analysis/{ident}/result.csv",
        "chart": f"analysis/{ident}/chart.svg",
        "runner": "The sandboxed code runner would run the fixed script on input.csv. This process did not start the container.",
    }
    _write_meta(runtime / "copilot" / "analysis" / f"{ident}.json", meta)
    return {
        "id": ident,
        "answer": answer,
        "download": f"/api/wingman/copilot/file/{ident}",
        "chart": f"/api/wingman/copilot/file/{ident}?part=chart",
        "code": ANALYSIS_SCRIPT if show_code else "",
        "scanned": "ok",
        "local": True,
        "network": False,
        "runner": meta["runner"],
    }


def _read_table(path: Path) -> dict:
    if path.suffix.lower() == ".xlsx":
        from openpyxl import load_workbook

        book = load_workbook(path, read_only=True, data_only=True)
        sheet = book.active
        rows = [list(row) for row in sheet.iter_rows(values_only=True)]
        book.close()
    else:
        text = path.read_text(errors="replace")
        rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return {"columns": [], "rows": []}
    columns = [str(item or "") for item in rows[0]]
    body = [[str(item or "") for item in row] for row in rows[1:]]
    return {"columns": columns, "rows": body}


def _column_numbers(table: dict, index: int) -> list[float]:
    numbers = []
    for row in table["rows"]:
        if len(row) <= index:
            continue
        value = _numeric(row[index])
        if value is not None:
            numbers.append(value)
    return numbers


def _named_column(columns: list[str], question: str) -> int | None:
    folded = question.lower()
    for index, name in enumerate(columns):
        label = (name or "").strip().lower()
        if label and label in folded:
            return index
    return None


def _answer_table(table: dict, question: str) -> str:
    columns = table["columns"]
    rows = table["rows"]
    if not columns:
        return "The file had no rows."
    asked = (question or "").strip()
    bits = [f"{len(rows)} data rows and {len(columns)} columns."]
    numeric_at = None
    for index, name in enumerate(columns):
        numbers = _column_numbers(table, index)
        if numbers:
            if numeric_at is None:
                numeric_at = index
            bits.append(f"{name or 'column ' + str(index + 1)} sums to {sum(numbers):g}.")
    direct = _direct_answer(table, asked, numeric_at)
    if direct:
        bits.append(direct)
    return " ".join(bits)


def _label_score(table: dict, index: int, folded: str) -> int:
    """Prefer the text column the question names, not the first text column."""
    header = (table["columns"][index] or "").strip().lower()
    texts = []
    for row in table["rows"]:
        if len(row) <= index or _numeric(row[index]) is not None:
            continue
        text = str(row[index]).strip()
        if text:
            texts.append(text)
    if len(texts) < 2:
        return -1
    score = 10 if header and header in folded else 0
    score += 5 * sum(1 for text in texts if text.lower() in folded)
    return score


def _comparison_answer(table: dict, question: str) -> str:
    """Name the winning group when the question compares two values.

    Rows that share a label are summed first. A question that asks for an
    average uses the mean of each group instead. One row per label is unchanged.
    """
    folded = (question or "").lower()
    if not any(token in folded for token in ("beat", "higher", "more than", "which", "greater", "outperform", "ahead of")):
        return ""
    columns = table["columns"]
    rows = table["rows"]
    if len(rows) < 2:
        return ""
    label_index = None
    best = -1
    for index in range(len(columns)):
        score = _label_score(table, index, folded)
        if score > best:
            best = score
            label_index = index
    if label_index is None or best < 0:
        return ""
    named = _named_column(columns, question)
    if named is not None and named != label_index and _column_numbers(table, named):
        value_index = named
    else:
        value_index = None
        for index in range(label_index + 1, len(columns)):
            if _column_numbers(table, index):
                value_index = index
                break
        if value_index is None:
            nearest = None
            for index in range(len(columns)):
                if index == label_index or not _column_numbers(table, index):
                    continue
                if nearest is None or abs(index - label_index) < abs(nearest - label_index):
                    nearest = index
            value_index = nearest
    if value_index is None:
        return ""
    pairs = []
    for row in rows:
        if len(row) <= max(label_index, value_index):
            continue
        label = str(row[label_index]).strip()
        value = _numeric(row[value_index])
        if label and value is not None:
            pairs.append((label, value))
    if len(pairs) < 2:
        return ""
    grouped: dict[str, list[float]] = {}
    order: list[str] = []
    for label, value in pairs:
        if label not in grouped:
            order.append(label)
            grouped[label] = []
        grouped[label].append(value)
    mean = any(word in folded for word in ("average", "mean", "avg"))
    totals = []
    for label in order:
        values = grouped[label]
        totals.append((label, sum(values) / len(values) if mean else sum(values)))
    if len(totals) < 2:
        return ""
    named = [pair for pair in totals if pair[0].lower() in folded]
    chosen = named if len(named) >= 2 else totals
    winner = max(chosen, key=lambda item: item[1])
    loser = min(chosen, key=lambda item: item[1])
    if winner[1] == loser[1]:
        return ""
    return f"{winner[0]} {winner[1]:g} beat {loser[0]} {loser[1]:g}."


def _direct_answer(table: dict, question: str, fallback: int | None) -> str:
    """Answer the question from the table. A restatement of the question is not an answer."""
    compared = _comparison_answer(table, question)
    if compared:
        return compared
    if not question:
        return ""
    columns = table["columns"]
    index = _named_column(columns, question)
    if index is None:
        index = fallback
    if index is None:
        folded = question.lower()
        if "how many" in folded or folded.startswith("count"):
            return f"There are {len(table['rows'])} rows."
        return ""
    numbers = _column_numbers(table, index)
    label = columns[index] or f"column {index + 1}"
    folded = question.lower()
    if not numbers:
        if "how many" in folded or "count" in folded:
            return f"There are {len(table['rows'])} rows."
        return ""
    if any(word in folded for word in ("average", "mean", "avg")):
        return f"The average of {label} is {sum(numbers) / len(numbers):g}."
    if any(word in folded for word in ("maximum", "highest", "largest")) or re.search(r"\bmax\b", folded):
        return f"The maximum of {label} is {max(numbers):g}."
    if any(word in folded for word in ("minimum", "lowest", "smallest")) or re.search(r"\bmin\b", folded):
        return f"The minimum of {label} is {min(numbers):g}."
    if "how many" in folded or re.search(r"\bcount\b", folded):
        return f"There are {len(table['rows'])} rows."
    return f"The total of {label} is {sum(numbers):g}."


def _chart_svg(table: dict) -> str:
    numbers: list[float] = []
    for row in table["rows"]:
        for cell in row:
            value = _numeric(cell)
            if value is not None:
                numbers.append(value)
                break
    numbers = numbers[:12] or [0]
    peak = max(abs(item) for item in numbers) or 1
    width = 40
    bars = []
    for index, value in enumerate(numbers):
        height = int(120 * (value / peak))
        bars.append(f'<rect x="{20 + index * width}" y="{140 - max(height, 0)}" width="24" height="{abs(height) or 1}" fill="#1f4b99"/>')
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="520" height="180" viewBox="0 0 520 180">'
        + "".join(bars)
        + "</svg>\n"
    )


def save_template(runtime: Path, group: str, kind: str, content_b64: str, actor: str) -> dict:
    policy = normalize_policy({"groups": {group: {}}, "m365_drafts": False})
    name = next(iter(policy["groups"]))
    if kind not in {"docx", "xlsx", "pptx"}:
        raise CopilotError("A template is a Word, Excel, or PowerPoint file.")
    raw = _decode(content_b64, limit=5 * 1024 * 1024)
    folder = runtime / "copilot" / "templates" / name
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"template.{kind}"
    path.write_bytes(raw)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    _scan(path, actor)
    return {"group": name, "kind": kind, "scanned": "ok"}


def open_download(runtime: Path, ident: str, owner: str, part: str = "") -> tuple[bytes, str, str]:
    if not re.fullmatch(r"[0-9TZabcedf-]+", ident or ""):
        raise CopilotError("That file is not available.")
    email = owner.strip().lower()
    meta_path = _meta_for(runtime, ident)
    if meta_path is None:
        raise CopilotError("That file is not available.")
    meta = json.loads(meta_path.read_text() or "{}")
    if str(meta.get("owner") or "") != email:
        raise CopilotError("You are not allowed to open this file.")
    if part == "chart":
        chart = runtime / "copilot" / str(meta.get("chart") or "")
        if not chart.is_file():
            raise CopilotError("That chart is not available.")
        return chart.read_bytes(), "chart.svg", "image/svg+xml"
    if meta.get("kind") == "analysis":
        path = runtime / "copilot" / str(meta.get("path") or "")
    else:
        path = meta_path.parent / str(meta.get("path") or "")
    if not path.is_file():
        raise CopilotError("That file is not available.")
    root = (runtime / "copilot").resolve()
    if not path.resolve().is_relative_to(root):
        raise CopilotError("That file is not available.")
    name = str(meta.get("name") or path.name)
    return path.read_bytes(), name, _content_type(path.suffix.lower())


def _meta_for(runtime: Path, ident: str) -> Path | None:
    root = runtime / "copilot"
    for folder in ("files", "meetings", "analysis"):
        path = root / folder / f"{ident}.json"
        if path.is_file():
            return path
    return None


def _content_type(suffix: str) -> str:
    return {
        ".pdf": "application/pdf",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ".csv": "text/csv; charset=utf-8",
        ".svg": "image/svg+xml",
        ".webm": "video/webm",
        ".wav": "audio/wav",
        ".mp3": "audio/mpeg",
        ".mp4": "video/mp4",
    }.get(suffix, "application/octet-stream")


def purge_expired(runtime: Path, now: datetime, days: str, holds: set[str] | None = None) -> int:
    if days == "never":
        return 0
    try:
        window = timedelta(days=int(days))
    except ValueError:
        window = timedelta(days=365)
    held = {item.strip().lower() for item in (holds or set())}
    removed = 0
    root = runtime / "copilot"
    if not root.exists():
        return 0
    for meta_path in root.rglob("*.json"):
        if meta_path.name == "policy.json":
            continue
        try:
            meta = json.loads(meta_path.read_text() or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(meta, dict) or "created" not in meta:
            continue
        owner = str(meta.get("owner") or "").lower()
        if owner in held:
            continue
        created = _parse_time(str(meta.get("created") or ""))
        if created is None or now < created + window:
            continue
        path_value = str(meta.get("path") or "")
        if meta.get("kind") == "analysis":
            target = runtime / "copilot" / path_value
            folder = target.parent
            if folder.is_dir() and str(folder.resolve()).startswith(str((runtime / "copilot" / "analysis").resolve())):
                for child in folder.iterdir():
                    child.unlink(missing_ok=True)
                folder.rmdir()
        else:
            sibling = meta_path.parent / path_value
            sibling.unlink(missing_ok=True)
        chart = str(meta.get("chart") or "")
        if chart:
            (runtime / "copilot" / chart).unlink(missing_ok=True)
        meta_path.unlink(missing_ok=True)
        removed += 1
    return removed


def status_for(runtime: Path, user: dict, gpu: bool | None = None) -> dict:
    policy = load_policy(runtime)
    groups = list(user.get("groups") or [])
    return {
        "email": str(user.get("email") or "").strip().lower(),
        "features": {feature: feature_enabled(policy, groups, feature) for feature in FEATURES},
        "m365_drafts": bool(policy.get("m365_drafts")),
        "retention_days": retention_days(),
        "speed_estimate": speed_estimate(_gpu_present() if gpu is None else gpu),
        "diarization": DIARIZATION,
        "diarization_reason": DIARIZATION_REASON,
        "local": True,
    }
