"""Optional Granite Docling V2 for scanned PDFs. Off unless an admin enables it.

`wingman docling-v2 enable` is the only download. The compose profile is not
started otherwise, and the Docling image keeps Hugging Face offline.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import time
import zlib
from pathlib import Path

REPO = "ibm-granite/granite-docling-v2-500m"
WEIGHT_DIR = REPO.replace("/", "--")
CONTAINER_WEIGHTS = f"/models/{WEIGHT_DIR}"
STANDARD = "http://docling:5001"
ROUTE = "http://docling-route:5001"
IMAGE_KEYS = ("DOCLING_IMAGE", "DOCLING_GPU_IMAGE", "DOCLING_VLM_GPU_IMAGE")
IMPORT_NOTE = (
    "That image is not on this computer, so the current image stays. "
    "Open Admin, then Updates, and use Import update file to load the image tar."
)
NOT_READY = "Document reading is not ready. This file was not read."
OCR_READY = "Document OCR is updated. Document reading is ready."
CONTAINER = "localdesk-docling-1"

# Docling Serve reads a nested model as one JSON form field.
VLM_LOCAL = {
    "repo_id": CONTAINER_WEIGHTS,
    "prompt": "Convert this page to docling.",
    "response_format": "doclang",
    "inference_framework": "transformers",
    "transformers_model_type": "automodel-imagetexttotext",
    "extra_generation_config": {"max_new_tokens": 8192, "skip_special_tokens": False},
    "temperature": 0.0,
    "scale": 2.0,
}
VLM_FIELDS = {
    "pipeline": "vlm",
    "vlm_pipeline_model_local": json.dumps(VLM_LOCAL, separators=(",", ":")),
}


def weights_ready(folder: Path) -> bool:
    return (Path(folder) / "config.json").is_file()


def is_scanned_pdf(body: bytes) -> bool:
    """A PDF with no font is a scan. Other files stay on the standard pipeline."""
    return b"%PDF" in body and b"/Font" not in body


def _boundary(content_type: str) -> str:
    for piece in content_type.split(";"):
        item = piece.strip()
        if item.lower().startswith("boundary="):
            return item.split("=", 1)[1].strip().strip('"')
    return ""


def _field_name(header: bytes) -> str:
    for line in header.split(b"\r\n"):
        if not line.lower().startswith(b"content-disposition:"):
            continue
        text = line.decode("latin1")
        marker = 'name="'
        start = text.find(marker)
        if start < 0:
            return ""
        start += len(marker)
        end = text.find('"', start)
        return text[start:end] if end > start else ""
    return ""


def _set_fields(body: bytes, boundary: str, fields: dict[str, str]) -> bytes:
    marker = b"--" + boundary.encode("ascii")
    seen: set[str] = set()
    kept: list[bytes] = []
    for piece in body.split(marker)[1:]:
        if piece.startswith(b"--"):
            continue
        raw = piece[2:] if piece.startswith(b"\r\n") else piece
        header, sep, _content = raw.partition(b"\r\n\r\n")
        if not sep:
            kept.append(piece if piece.startswith(b"\r\n") else b"\r\n" + piece)
            continue
        name = _field_name(header)
        if name in fields:
            seen.add(name)
            kept.append(
                b'\r\nContent-Disposition: form-data; name="'
                + name.encode("ascii")
                + b'"\r\n\r\n'
                + fields[name].encode()
                + b"\r\n"
            )
        else:
            kept.append(piece if piece.startswith(b"\r\n") else b"\r\n" + piece)
    for name, value in fields.items():
        if name in seen:
            continue
        kept.append(
            b'\r\nContent-Disposition: form-data; name="'
            + name.encode("ascii")
            + b'"\r\n\r\n'
            + value.encode()
            + b"\r\n"
        )
    return b"".join(marker + piece for piece in kept) + marker + b"--\r\n"


def prepare_request(content_type: str, body: bytes) -> tuple[str, str, bytes]:
    """Return upstream kind, content type, and body. Only a scanned PDF changes."""
    if not is_scanned_pdf(body):
        return "standard", content_type, body
    boundary = _boundary(content_type)
    if not boundary or "multipart/form-data" not in content_type.lower():
        return "vlm", content_type, body
    return "vlm", content_type, _set_fields(body, boundary, VLM_FIELDS)


def fetch_weights(dest: Path, refusal: str, download) -> str:
    """Download only when the snapshot is absent and a download is allowed."""
    folder = Path(dest)
    if weights_ready(folder):
        return "present"
    if refusal:
        raise SystemExit(refusal)
    folder.mkdir(parents=True, exist_ok=True)
    download(folder)
    if not weights_ready(folder):
        raise SystemExit("The Granite Docling V2 download did not include config.json.")
    return "downloaded"


def gpu_override(image: str) -> str:
    if "@sha256:" not in image or "latest" in image.lower():
        raise SystemExit("The Granite Docling V2 GPU image is not pinned.")
    return "services:\n  docling-vlm:\n" f"    image: {image}\n" "    gpus: all\n"


def _readable(path: Path) -> None:
    """The Docling image runs as uid 1001. It can read this tree and not write it."""
    if os.geteuid() != 0:
        return
    os.chmod(path, 0o755)
    for item in path.rglob("*"):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode):
            continue
        os.chmod(item, 0o755 if stat.S_ISDIR(info.st_mode) else 0o644)


def _download(dest: Path) -> None:
    from lib.models import DigestError, _reclaim_root, download_hf_snapshot

    try:
        download_hf_snapshot(None, dest, "", repo=REPO, everything=True)
        cache = dest / ".cache"
        if cache.exists():
            shutil.rmtree(cache)
        _reclaim_root(dest)
        _readable(dest)
    except DigestError as exc:
        raise SystemExit(f"The Granite Docling V2 download could not be locked: {exc}") from exc


def _save(answers: dict, env: dict) -> None:
    from lib.env_scope import write_service_envs
    from lib.render_env import format_env, publish_admin_url
    from lib.setup import STATE

    answers_path = STATE / "answers.json"
    answers_path.write_text(json.dumps(answers, indent=2) + "\n")
    answers_path.chmod(0o600)
    env_path = STATE / "env"
    env_path.write_text(format_env(env))
    env_path.chmod(0o600)
    publish_admin_url(STATE, env)
    write_service_envs(env, STATE / "env.d")
    _write_params(env)


def _repo_and_tag(name: str) -> tuple[str, str]:
    slash = name.rfind("/")
    colon = name.rfind(":")
    if colon > slash:
        return name[:colon], name[colon + 1 :]
    return name, ""


def image_forms(reference: str) -> list[str]:
    """`repo:tag@sha256:digest` is often not a name Docker will inspect.

    The image is still local when `repo@sha256:digest` or the image id works.
    """
    reference = reference.strip()
    forms = [reference]
    if "@sha256:" in reference:
        name, digest = reference.split("@", 1)
        digest = digest.strip()
        repo, _tag = _repo_and_tag(name)
        if repo and digest:
            forms.append(f"{repo}@{digest}")
        if digest:
            forms.append(digest)
    seen: list[str] = []
    for item in forms:
        if item and item not in seen:
            seen.append(item)
    return seen


def _inspect_result(completed) -> tuple[bool, str]:
    if isinstance(completed, str):
        text = completed.strip()
        ok = bool(text) and "No such image" not in text and "Error" not in text
        return ok, text
    ok = getattr(completed, "returncode", 1) == 0
    text = ((getattr(completed, "stdout", None) or "") + (getattr(completed, "stderr", None) or "")).strip()
    return ok, text


def _inspect(reference: str, runner) -> tuple[bool, str]:
    try:
        completed = runner(
            ["docker", "image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}", reference],
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, TypeError):
        return False, ""
    return _inspect_result(completed)


def image_loaded(reference: str, runner=None) -> bool:
    """True only when this image is local.

    A pin of the form `repo:tag@sha256:digest` is loaded when Docker can see
    `repo@sha256:digest`, the image id, or a local `repo:tag` whose id or
    RepoDigests contain that digest.
    """
    reference = (reference or "").strip()
    if not reference or any(char in reference for char in "\n\r \t"):
        return False
    run = runner or subprocess.run
    for form in image_forms(reference):
        ok, _text = _inspect(form, run)
        if ok:
            return True
    if "@sha256:" not in reference:
        return False
    name, digest = reference.split("@", 1)
    digest = digest.strip()
    repo, tag = _repo_and_tag(name)
    if not (repo and tag and digest):
        return False
    ok, text = _inspect(f"{repo}:{tag}", run)
    return bool(ok and digest in text)


def keep_loaded_images(proposed: dict, current: dict, runner=None, announce=None) -> tuple[dict, str]:
    """Keep the current pin when the proposed image is not loaded on this computer.

    `announce` names the pins whose absence should be told to the operator.
    A missing image that this operation does not use stays on the old pin
    without replacing a success note.
    """
    env = dict(proposed)
    missing: list[str] = []
    for key in IMAGE_KEYS:
        new = str(proposed.get(key) or "").strip()
        old = str(current.get(key) or "").strip()
        if not new or new == old:
            continue
        if image_loaded(new, runner):
            continue
        env[key] = old
        missing.append(key)
    if not missing:
        return env, ""
    told = set(IMAGE_KEYS if announce is None else announce)
    if any(key in told for key in missing):
        return env, IMPORT_NOTE
    return env, ""


def loaded_image_id(text: str) -> str:
    """The id or name from `docker load`. A digest tar loads without a tag."""
    for line in (text or "").splitlines():
        stripped = line.strip()
        lowered = stripped.lower()
        if lowered.startswith("loaded image id:") or lowered.startswith("loaded image:"):
            return stripped.split(":", 1)[1].strip()
    return ""


def _digest_token(value: str) -> str:
    """Hex of a digest, with or without the sha256: prefix. Short ids stay short."""
    text = (value or "").strip()
    if "@" in text:
        text = text.rsplit("@", 1)[1].strip()
    lower = text.lower()
    if lower.startswith("sha256:"):
        lower = lower[7:]
    if re.fullmatch(r"[0-9a-f]{12,64}", lower):
        return lower
    return ""


def _same_digest(left: str, right: str) -> bool:
    """True when two digests are the same id, including sha256: against bare hex."""
    a, b = _digest_token(left), _digest_token(right)
    if not a or not b:
        return False
    if a == b:
        return True
    short, long = (a, b) if len(a) <= len(b) else (b, a)
    return len(short) >= 12 and long.startswith(short)


def _digests_in(text: str) -> list[str]:
    found: list[str] = []
    for match in re.findall(r"sha256:([0-9a-fA-F]{12,64})", text or ""):
        token = match.lower()
        if token not in found:
            found.append(token)
    for match in re.findall(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])", text or ""):
        token = match.lower()
        if token not in found:
            found.append(token)
    return found


def pinned_images(env: dict | None, versions: dict | None = None) -> list[str]:
    """Target pins from the manifest, then whatever the current env still names."""
    pins: list[str] = []
    for source in (versions or {}, env or {}):
        for key in IMAGE_KEYS:
            value = str(source.get(key) or "").strip()
            if "@sha256:" in value and value not in pins:
                pins.append(value)
    return pins


def tag_loaded_image(load_output: str, pins: list[str], runner) -> str:
    """Tag a loaded tar to the pinned repo:tag when the digest matches.

    A `docker load` of an untagged tar has no RepoDigests. The loaded image id
    is the same digest the pin names, with or without a sha256: prefix. Matching
    only the text of RepoDigests misses that id.
    """
    loaded = loaded_image_id(load_output)
    if not loaded:
        return "The image tar did not name an image. It was not tagged."
    _ok, described = _inspect(loaded, runner)
    seen: list[str] = []
    loaded_digest = _digest_token(loaded)
    if loaded_digest:
        seen.append(loaded_digest)
    for token in _digests_in(described):
        if token not in seen:
            seen.append(token)
    matched = ""
    for candidate in pins:
        candidate = (candidate or "").strip()
        if "@" not in candidate:
            continue
        digest = candidate.split("@", 1)[1].strip()
        if any(_same_digest(digest, item) for item in seen) or (digest and digest in (described or "")):
            matched = candidate
            break
    if not matched:
        shown = loaded
        for token in described.replace('"', " ").replace(",", " ").replace("[", " ").replace("]", " ").split():
            if "@sha256:" in token:
                shown = token.split("@", 1)[1]
                break
            if token.startswith("sha256:") and shown == loaded:
                shown = token
        return f"The loaded image digest {shown} does not match a pinned image. It was not tagged."
    repo_tag = matched.split("@", 1)[0]
    try:
        runner(["docker", "tag", loaded, repo_tag], capture_output=True, text=True, check=False)
    except (OSError, TypeError):
        return f"The loaded image matches the pin, but it could not be tagged {repo_tag}."
    if image_loaded(matched, runner):
        return f"Imported and tagged {repo_tag}. The pin resolves."
    return f"The image was tagged {repo_tag}, but the pin {matched} still does not resolve."


def _write_params(env: dict) -> None:
    from lib.setup import STATE

    params = str(env.get("DOCLING_PARAMS") or "")
    path = STATE / "docling-params.yml"
    if not params:
        path.unlink(missing_ok=True)
        return
    safe = params.replace("'", "''")
    path.write_text(
        "services:\n"
        "  open-webui:\n"
        "    environment:\n"
        f"      DOCLING_PARAMS: '{safe}'\n"
    )


def _health(runner=None) -> str:
    run = runner or subprocess.run
    try:
        completed = run(
            [
                "docker",
                "inspect",
                "--format",
                "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
                CONTAINER,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, TypeError):
        return "missing"
    if isinstance(completed, str):
        text = completed.strip().lower()
    elif getattr(completed, "returncode", 1) != 0:
        return "missing"
    else:
        text = (getattr(completed, "stdout", "") or "").strip().lower()
    if text == "running":
        return "healthy"
    if text in {"healthy", "unhealthy", "starting"}:
        return text
    return "missing"


def wait_docling(progress, runner=None, timeout: float = 120, sleep=None) -> str:
    """Wait until the docling container is healthy, or return the last status."""
    progress("Waiting for document reading to be ready.")
    pause = sleep or time.sleep
    deadline = time.monotonic() + timeout
    last = "starting"
    while True:
        last = _health(runner)
        if last in {"healthy", "unhealthy", "missing"}:
            return last
        if time.monotonic() >= deadline:
            return last
        pause(2)


def _recreate(env: dict, *services: str, extra_profiles: tuple[str, ...] = ()) -> None:
    from lib.setup import _compose

    if not services:
        return
    _compose(
        env,
        print,
        "up",
        "-d",
        "--no-deps",
        "--force-recreate",
        *services,
        extra_profiles=extra_profiles,
    )


def _services_for(existing: dict, env: dict, *base: str) -> list[str]:
    services = list(base)
    url_changed = str(existing.get("DOCLING_SERVER_URL") or "") != str(env.get("DOCLING_SERVER_URL") or "")
    params_changed = str(existing.get("DOCLING_PARAMS") or "") != str(env.get("DOCLING_PARAMS") or "")
    if (url_changed or params_changed) and "open-webui" not in services:
        services.append("open-webui")
    return services


def document_bytes(body: bytes) -> bytes:
    """The PDF inside a multipart upload. A raw PDF is returned unchanged."""
    if body.startswith(b"%PDF"):
        return body
    start = body.find(b"%PDF")
    if start < 0:
        return body
    end = body.rfind(b"%%EOF")
    if end >= start:
        return body[start : end + len(b"%%EOF")]
    return body[start:]


def reader_decision(body: bytes, *, healthy: bool) -> str:
    """forward, text, or refuse. A text PDF is one that names a font."""
    if healthy:
        return "forward"
    pdf = document_bytes(body)
    if pdf.startswith(b"%PDF") and b"/Font" in pdf[:200_000]:
        return "text"
    return "refuse"


def text_document(text: str, filename: str = "document.pdf") -> bytes:
    payload = {
        "document": {
            "filename": filename,
            "md_content": text,
            "text_content": text,
        },
        "status": "success",
        "errors": [],
        "processing_time": 0.01,
    }
    return json.dumps(payload).encode()


def pdf_text(body: bytes) -> str:
    """Read text from a PDF. Uses pypdf when it is installed, otherwise the page strings."""
    try:
        import io

        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(body))
        text = "\n".join((page.extract_text() or "") for page in reader.pages).strip()
        if text:
            return text
    except Exception:
        pass
    return _literal_pdf_text(body)


def _pdf_unescape(token: bytes) -> str:
    inner = token[1:-1]
    out = bytearray()
    index = 0
    while index < len(inner):
        if inner[index] != 0x5C or index + 1 >= len(inner):
            out.append(inner[index])
            index += 1
            continue
        nxt = inner[index + 1]
        mapped = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("("): 40, ord(")"): 41, ord("\\"): 92}
        if nxt in mapped:
            out.append(mapped[nxt])
            index += 2
            continue
        if 48 <= nxt <= 55:
            octal = bytearray([nxt])
            index += 2
            for _ in range(2):
                if index < len(inner) and 48 <= inner[index] <= 55:
                    octal.append(inner[index])
                    index += 1
                else:
                    break
            out.append(int(octal, 8) & 0xFF)
            continue
        out.append(nxt)
        index += 2
    return out.decode("latin-1", "replace")


def _literal_pdf_text(body: bytes) -> str:
    blobs = [body]
    for raw in re.findall(rb"stream\r?\n(.*?)\r?\nendstream", body, re.S):
        try:
            blobs.append(zlib.decompress(raw))
        except zlib.error:
            blobs.append(raw)
    pieces: list[str] = []
    for blob in blobs:
        for match in re.findall(rb"\((?:\\.|[^\\)])*\)\s*Tj", blob):
            pieces.append(_pdf_unescape(match[: match.rfind(b")") + 1]))
        for array in re.findall(rb"\[(.*?)\]\s*TJ", blob, re.S):
            for match in re.findall(rb"\((?:\\.|[^\\)])*\)", array):
                pieces.append(_pdf_unescape(match))
    return " ".join(part for part in pieces if part.strip()).strip()


def fallback_response(body: bytes, *, healthy: bool) -> tuple[int, bytes] | None:
    """None means the caller should forward. Otherwise a finished HTTP response."""
    decision = reader_decision(body, healthy=healthy)
    if decision == "forward":
        return None
    if decision == "text":
        text = pdf_text(document_bytes(body))
        if text:
            return 200, text_document(text)
    return 503, json.dumps({"detail": NOT_READY}).encode()


def _load_switch() -> tuple[dict, dict, dict]:
    from lib.render_env import load_versions, parse_env
    from lib.setup import STATE, VERSIONS, normalize

    answers_path = STATE / "answers.json"
    if not answers_path.is_file():
        raise SystemExit("Wingman is not installed yet.")
    answers = normalize(json.loads(answers_path.read_text()))
    env_path = STATE / "env"
    existing = parse_env(env_path.read_text()) if env_path.is_file() else {}
    return answers, existing, load_versions(VERSIONS)


def _finish(progress, env: dict, *, services: list[str], extra_profiles: tuple[str, ...] = ()) -> None:
    progress("Starting document reading.")
    _recreate(env, *services, extra_profiles=extra_profiles)
    status = wait_docling(progress)
    if status != "healthy":
        raise SystemExit("Document reading did not become ready. Press the switch again to retry.")


def enable(progress=None) -> str:
    from lib.models import HF_DIR
    from lib.network import download_refusal
    from lib.render_env import build_env
    from lib.setup import STATE, _compose

    progress = progress or (lambda message: print(message))
    answers, existing, versions = _load_switch()
    if build_env(answers, versions, existing).get("CONTENT_EXTRACTION_ENGINE") != "docling":
        raise SystemExit("Document reading is off. Turn Docling on before enabling Granite Docling V2.")
    dest = HF_DIR() / WEIGHT_DIR
    state = fetch_weights(dest, download_refusal(STATE), _download)
    answers["docling_vlm"] = True
    proposed = build_env(answers, versions, existing)
    env, note = keep_loaded_images(proposed, existing)
    if note:
        raise SystemExit(note)
    _save(answers, env)
    override = STATE / "docling-vlm.yml"
    if shutil.which("nvidia-smi"):
        override.write_text(gpu_override(env.get("DOCLING_VLM_GPU_IMAGE") or versions["DOCLING_VLM_GPU_IMAGE"]))
    else:
        override.unlink(missing_ok=True)
    services = _services_for(existing, env, "docling", "docling-vlm", "docling-route")
    progress("Starting document reading.")
    _compose(
        env,
        print,
        "up",
        "-d",
        "--no-deps",
        "--force-recreate",
        *services,
        extra_profiles=("docling-vlm",),
    )
    health = wait_docling(progress)
    if health != "healthy":
        raise SystemExit("Document reading did not become ready. Press the switch again to retry.")
    if state == "present":
        message = "Granite Docling V2 is on. The weights were already on disk. Scanned PDFs use it."
    else:
        message = "Granite Docling V2 is on. Scanned PDFs use it. Other documents stay on the standard reader."
    print(message)
    return message


def disable(progress=None) -> str:
    from lib.render_env import build_env
    from lib.setup import STATE, _compose

    progress = progress or (lambda message: print(message))
    answers, existing, versions = _load_switch()
    answers["docling_vlm"] = False
    proposed = build_env(answers, versions, existing)
    env, note = keep_loaded_images(proposed, existing, announce={"DOCLING_IMAGE"})
    _save(answers, env)
    (STATE / "docling-vlm.yml").unlink(missing_ok=True)
    _compose(env, print, "rm", "-sf", "docling-vlm", extra_profiles=("docling-vlm",))
    services = _services_for(existing, env, "docling", "docling-route")
    progress("Starting document reading.")
    _recreate(env, *services)
    health = wait_docling(progress)
    parts = []
    if note:
        parts.append(note)
    if health != "healthy":
        parts.append(
            "Document reading is not ready. A text PDF uses the basic reader. Other files are refused instead of waiting."
        )
    else:
        parts.append("Granite Docling V2 is off. Documents use the standard reader. The weights are still on disk.")
    message = " ".join(parts)
    print(message)
    return message


def apply_ocr(progress=None) -> str:
    """Recreate the reader and the chat service that sends the OCR setting, then wait."""
    from lib.render_env import build_env

    progress = progress or (lambda message: print(message))
    answers, existing, versions = _load_switch()
    proposed = build_env(answers, versions, existing)
    env, note = keep_loaded_images(proposed, existing, announce={"DOCLING_IMAGE"})
    _save(answers, env)
    services = _services_for(existing, env, "docling", "docling-route", "open-webui")
    _finish(progress, env, services=services)
    message = note or OCR_READY
    print(message)
    return message
