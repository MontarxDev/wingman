"""Optional Granite Docling V2 for scanned PDFs. Off unless an admin enables it.

`wingman docling-v2 enable` is the only download. The compose profile is not
started otherwise, and the Docling image keeps Hugging Face offline.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path

REPO = "ibm-granite/granite-docling-v2-500m"
WEIGHT_DIR = REPO.replace("/", "--")
CONTAINER_WEIGHTS = f"/models/{WEIGHT_DIR}"
STANDARD = "http://docling:5001"
ROUTE = "http://docling-route:5001"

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
    from lib.render_env import format_env
    from lib.setup import STATE

    answers_path = STATE / "answers.json"
    answers_path.write_text(json.dumps(answers, indent=2) + "\n")
    answers_path.chmod(0o600)
    env_path = STATE / "env"
    env_path.write_text(format_env(env))
    env_path.chmod(0o600)
    write_service_envs(env, STATE / "env.d")


def enable() -> None:
    from lib.models import HF_DIR
    from lib.network import download_refusal
    from lib.render_env import build_env, load_versions, parse_env
    from lib.setup import STATE, VERSIONS, _compose, normalize

    answers_path = STATE / "answers.json"
    if not answers_path.is_file():
        raise SystemExit("Wingman is not installed yet.")
    answers = normalize(json.loads(answers_path.read_text()))
    env_path = STATE / "env"
    existing = parse_env(env_path.read_text()) if env_path.is_file() else {}
    versions = load_versions(VERSIONS)
    if build_env(answers, versions, existing).get("CONTENT_EXTRACTION_ENGINE") != "docling":
        raise SystemExit("Document reading is off. Turn Docling on before enabling Granite Docling V2.")
    dest = HF_DIR() / WEIGHT_DIR
    state = fetch_weights(dest, download_refusal(STATE), _download)
    answers["docling_vlm"] = True
    env = build_env(answers, versions, existing)
    _save(answers, env)
    override = STATE / "docling-vlm.yml"
    if shutil.which("nvidia-smi"):
        override.write_text(gpu_override(versions["DOCLING_VLM_GPU_IMAGE"]))
    else:
        override.unlink(missing_ok=True)
    _compose(
        env,
        print,
        "up",
        "-d",
        "--no-deps",
        "--force-recreate",
        "docling",
        "docling-vlm",
        "docling-route",
        "open-webui",
    )
    if state == "present":
        print("Granite Docling V2 is on. The weights were already on disk. Scanned PDFs use it.")
    else:
        print("Granite Docling V2 is on. Scanned PDFs use it. Other documents stay on the standard reader.")


def disable() -> None:
    from lib.render_env import build_env, load_versions, parse_env
    from lib.setup import STATE, VERSIONS, _compose, normalize

    answers_path = STATE / "answers.json"
    if not answers_path.is_file():
        raise SystemExit("Wingman is not installed yet.")
    answers = normalize(json.loads(answers_path.read_text()))
    answers["docling_vlm"] = False
    env_path = STATE / "env"
    existing = parse_env(env_path.read_text()) if env_path.is_file() else {}
    env = build_env(answers, load_versions(VERSIONS), existing)
    _save(answers, env)
    (STATE / "docling-vlm.yml").unlink(missing_ok=True)
    _compose(env, print, "rm", "-sf", "docling-vlm", "docling-route", extra_profiles=("docling-vlm",))
    _compose(env, print, "up", "-d", "--no-deps", "--force-recreate", "open-webui")
    print("Granite Docling V2 is off. Documents use the standard reader. The weights are still on disk.")
