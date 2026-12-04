"""Pick a local chat model from the machine in front of us.

The capability catalog is maintained here. Tool calling, context length, and
instruction-following are not inferred from a tag name. A live refresh only
confirms that an Ollama tag or Hugging Face repo is still published and may
replace the weight size. A model with unknown tool calling is not recommended.

Ollama is the GGUF 4-bit path (Q4_K_M and the library default). vLLM is the
AWQ/GPTQ 4-bit path and is preferred when several people chat at once, on a
GPU whose compute capability can run those quants.
"""

from __future__ import annotations

from lib.compat import env_get

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from lib.catalog_data import FILE_PINS, MODEL_META

MIN_CONTEXT = 32768
MIN_VLLM_CC = 7.5
VRAM_FRACTION = 0.90
HEADROOM = 0.10
CPU_RAM_FRACTION = 0.65
DISK_MARGIN_GB = 2.0
TARGET_CONTEXT = 32768
CATALOG_SCHEMA = 1
ROLES = ("main", "fast", "task", "embed", "rerank", "vision", "guard", "code", "speech", "help")
CHAT_ALIAS_ROLES = frozenset({"main", "fast", "task", "vision", "code", "help"})
NON_CHAT_ALIAS_ROLES = frozenset({"embed", "rerank", "guard", "speech"})
GRANITE_RERANKER = "ibm-granite/granite-embedding-reranker-english-r2"
# OpenAI Whisper base weights, converted to CTranslate2. Open WebUI's local
# engine reads this layout. The Transformers snapshot cannot.
FASTER_WHISPER = "Systran/faster-whisper-base"
HF_MOUNT = "/var/lib/wingman/hf"
BGE_RERANKER = "BAAI/bge-reranker-v2-m3"
COUNTRY_NAMES = {
    "US": "United States",
    "CN": "China",
    "FR": "France",
    "DE": "Germany",
}
ALLOWED_VLLM_ORGS = ("Qwen/", "meta-llama/", "hugging-quants/", "BAAI/")
# Hugging Face commit ids checked on 2026-10-22. safetensors only. No remote code.
VLLM_REVISIONS = {
    "Qwen/Qwen2.5-0.5B-Instruct-AWQ": "db09cd27ead7fee40cdee309693cf83601b9c899",
    "Qwen/Qwen2.5-1.5B-Instruct-AWQ": "3ecffa0ceb27851800f45519bab9c457a04405e1",
    "Qwen/Qwen2.5-3B-Instruct-AWQ": "3559b226e8ce77211e2c1bd7ddfb7686fec4d6dd",
    "Qwen/Qwen2.5-7B-Instruct-AWQ": "b25037543e9394b818fdfca67ab2a00ecc7dd641",
    "Qwen/Qwen2.5-14B-Instruct-AWQ": "539535859b135b0244c91f3e59816150c8056698",
    "Qwen/Qwen2.5-32B-Instruct-AWQ": "5c7cb76a268fc6cfbb9c4777eb24ba6e27f9ee6c",
    "Qwen/Qwen2.5-72B-Instruct-AWQ": "698703eae6604af048a3d2f509995dc302088217",
    "hugging-quants/Meta-Llama-3.1-8B-Instruct-AWQ-INT4": "db1f81ad4b8c7e39777509fac66c652eb0a52f91",
    "hugging-quants/Meta-Llama-3.1-70B-Instruct-AWQ-INT4": "2123003760781134cfc31124aa6560a45b491fdf",
    "Qwen/Qwen2.5-VL-7B-Instruct-AWQ": "536a35794df8831aa814970ee8f89eff577e7718",
    "BAAI/bge-reranker-v2-m3": "953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e",
}


def vllm_revision(repo: str) -> str:
    if not repo:
        raise ValueError("vLLM needs a model from an allowed publisher.")
    if not any(repo.startswith(prefix) for prefix in ALLOWED_VLLM_ORGS):
        raise ValueError(f"{repo} is not from an allowed publisher.")
    revision = VLLM_REVISIONS.get(repo, "")
    if not revision:
        raise ValueError(f"{repo} has no pinned Hugging Face revision.")
    return revision

CONCURRENCY_NOTE = (
    "Ollama runs GGUF 4-bit models (Q4_K_M and the library default) and is the "
    "usual choice for a few people at a time. vLLM runs AWQ or GPTQ 4-bit models "
    "and is the better engine when many people send messages at the same time. "
    "You can run either engine, or both. Switching later does not reinstall "
    "Wingman and does not delete chats, folders, or downloaded weights. "
    "Ollama stays up for the embedding model even when chat uses vLLM."
)

OLLAMA_TAG_RE = re.compile(r"/library/([A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9][A-Za-z0-9._-]*)")


@dataclass(frozen=True)
class Gpu:
    name: str
    vram_gb: float
    compute_capability: float = 0.0


@dataclass(frozen=True)
class Hardware:
    ram_gb: float
    cpu_cores: int
    disk_free_gb: float
    gpus: tuple[Gpu, ...] = ()

    @property
    def vram_gb(self) -> float:
        return round(sum(gpu.vram_gb for gpu in self.pool), 2)

    @property
    def pool(self) -> tuple[Gpu, ...]:
        """GPUs close enough in size and architecture to share one model."""
        if not self.gpus:
            return ()
        largest = max(gpu.vram_gb for gpu in self.gpus)
        similar = tuple(gpu for gpu in self.gpus if gpu.vram_gb >= largest * 0.8)
        known = [gpu.compute_capability for gpu in similar if gpu.compute_capability]
        if known and max(known) - min(known) > 1:
            best = max(known)
            similar = tuple(gpu for gpu in similar if abs(gpu.compute_capability - best) <= 1)
        return similar


class OriginError(ValueError):
    """A model was refused because US-only is on and the maker is not a US company."""


class DigestError(ValueError):
    """A pulled file did not match the SHA-256 recorded in the catalog."""


class MismatchError(DigestError):
    """The file is present and its hash or manifest does not match the pin."""


class UnpinnedError(DigestError):
    """The catalog has no SHA-256 pin for this file."""


class ReadError(DigestError):
    """The manifest or the weight file could not be read."""


@dataclass(frozen=True)
class Candidate:
    id: str
    family: str
    params_b: float
    layers: int
    kv_heads: int
    head_dim: int
    context: int
    tools: bool
    instruct: bool
    code: bool
    vision: bool
    ollama_tag: str
    ollama_gb: float
    vllm_repo: str
    vllm_quant: str
    vllm_gb: float
    quality: int
    maker: str = ""
    hq_country: str = ""
    licence: str = ""
    roles: tuple[str, ...] = ()
    min_memory_gb: float = 0.0
    files: tuple[tuple[str, str], ...] = ()
    revision: str = ""
    non_commercial: bool = False
    license_note: str = ""
    ollama_quant: str = "Q4_K_M"


def _chat(
    id_: str,
    family: str,
    params_b: float,
    layers: int,
    kv_heads: int,
    head_dim: int,
    *,
    context: int = 131072,
    tools: bool = True,
    instruct: bool = True,
    code: bool = True,
    vision: bool = False,
    ollama_gb: float,
    vllm_repo: str = "",
    vllm_quant: str = "awq",
    vllm_gb: float = 0.0,
    quality: int,
    ollama_tag: str | None = None,
) -> Candidate:
    tag = id_ if ollama_tag is None else ollama_tag
    return Candidate(
        id=id_,
        family=family,
        params_b=params_b,
        layers=layers,
        kv_heads=kv_heads,
        head_dim=head_dim,
        context=context,
        tools=tools,
        instruct=instruct,
        code=code,
        vision=vision,
        ollama_tag=tag,
        ollama_gb=ollama_gb,
        vllm_repo=vllm_repo,
        vllm_quant=vllm_quant,
        vllm_gb=vllm_gb,
        quality=quality,
    )


# Sizes are the published GGUF Q4_K_M / AWQ checkpoints. KV math uses the
# model's real layer and head counts. Qwen2.5-7B-Instruct-AWQ is about 7.1 GiB
# on Hugging Face (safetensors total), which is larger than the GGUF Q4_K_M.
CATALOG: tuple[Candidate, ...] = (
    _chat(
        "qwen2.5:0.5b",
        "qwen2.5",
        0.5,
        24,
        2,
        64,
        context=32768,
        ollama_gb=0.4,
        vllm_repo="Qwen/Qwen2.5-0.5B-Instruct-AWQ",
        vllm_gb=0.6,
        quality=2,
    ),
    _chat(
        "qwen2.5:1.5b",
        "qwen2.5",
        1.5,
        28,
        2,
        128,
        context=32768,
        ollama_gb=1.0,
        vllm_repo="Qwen/Qwen2.5-1.5B-Instruct-AWQ",
        vllm_gb=1.3,
        quality=3,
    ),
    _chat(
        "qwen2.5:3b",
        "qwen2.5",
        3,
        36,
        2,
        128,
        context=32768,
        ollama_gb=1.9,
        vllm_repo="Qwen/Qwen2.5-3B-Instruct-AWQ",
        vllm_gb=2.3,
        quality=4,
    ),
    _chat(
        "qwen2.5:7b",
        "qwen2.5",
        7,
        28,
        4,
        128,
        context=32768,
        ollama_gb=4.7,
        vllm_repo="Qwen/Qwen2.5-7B-Instruct-AWQ",
        vllm_gb=7.1,
        quality=6,
    ),
    _chat(
        "qwen3:8b",
        "qwen3",
        8,
        36,
        8,
        128,
        context=40960,
        ollama_gb=5.6,
        quality=7,
    ),
    _chat(
        "qwen2.5:14b",
        "qwen2.5",
        14,
        48,
        8,
        128,
        context=32768,
        ollama_gb=9.0,
        vllm_repo="Qwen/Qwen2.5-14B-Instruct-AWQ",
        vllm_gb=9.5,
        quality=7,
    ),
    _chat(
        "qwen2.5:32b",
        "qwen2.5",
        32,
        64,
        8,
        128,
        context=32768,
        ollama_gb=20.0,
        vllm_repo="Qwen/Qwen2.5-32B-Instruct-AWQ",
        vllm_gb=19.0,
        quality=8,
    ),
    _chat(
        "qwen2.5:72b",
        "qwen2.5",
        72,
        80,
        8,
        128,
        context=32768,
        ollama_gb=47.0,
        vllm_repo="Qwen/Qwen2.5-72B-Instruct-AWQ",
        vllm_gb=41.0,
        quality=9,
    ),
    _chat(
        "llama3.1:8b",
        "llama3.1",
        8,
        32,
        8,
        128,
        ollama_gb=4.9,
        vllm_repo="hugging-quants/Meta-Llama-3.1-8B-Instruct-AWQ-INT4",
        vllm_gb=5.7,
        quality=6,
    ),
    _chat(
        "llama3.1:70b",
        "llama3.1",
        70,
        80,
        8,
        128,
        ollama_gb=43.0,
        vllm_repo="hugging-quants/Meta-Llama-3.1-70B-Instruct-AWQ-INT4",
        vllm_gb=40.0,
        quality=8,
    ),
    _chat(
        "qwen2.5vl:7b",
        "qwen2.5vl",
        7,
        28,
        4,
        128,
        context=32768,
        vision=True,
        ollama_gb=6.0,
        vllm_repo="Qwen/Qwen2.5-VL-7B-Instruct-AWQ",
        vllm_gb=6.5,
        quality=6,
    ),
    _chat(
        "gemma2:2b",
        "gemma2",
        2,
        26,
        4,
        256,
        context=8192,
        ollama_gb=1.52,
        quality=4,
    ),
    _chat(
        "granite3.1-moe:1b",
        "granite3.1-moe",
        1.3,
        24,
        8,
        64,
        ollama_gb=1.32,
        quality=3,
    ),
    _chat(
        "granite3.3:2b",
        "granite3.3",
        2,
        40,
        8,
        128,
        ollama_gb=1.44,
        quality=4,
    ),
    _chat(
        "granite3.3:8b",
        "granite3.3",
        8,
        40,
        8,
        128,
        ollama_gb=4.60,
        quality=6,
    ),
    _chat(
        "granite-code:3b",
        "granite-code",
        3,
        32,
        8,
        128,
        ollama_gb=1.86,
        quality=3,
    ),
    _chat(
        "phi3.5:3.8b",
        "phi3.5",
        3.8,
        32,
        8,
        96,
        ollama_gb=2.03,
        quality=4,
    ),
    _chat(
        "gpt-oss:20b",
        "gpt-oss",
        20,
        24,
        8,
        128,
        ollama_gb=12.85,
        quality=8,
    ),
    _chat(
        "llama3.2:3b",
        "llama3.2",
        3,
        28,
        8,
        128,
        ollama_gb=1.88,
        quality=3,
    ),
    # Library tag llama3.2:1b is Q8_0, confirmed on registry.ollama.ai.
    _chat(
        "llama3.2:1b",
        "llama3.2",
        1.2,
        16,
        8,
        64,
        ollama_gb=1.23,
        quality=2,
    ),
    _chat(
        "deepseek-r1:7b",
        "deepseek-r1",
        7,
        28,
        4,
        128,
        ollama_gb=4.36,
        quality=5,
    ),
    _chat(
        "mistral:7b",
        "mistral",
        7,
        32,
        8,
        128,
        context=32768,
        ollama_gb=4.07,
        quality=5,
    ),
)


def _annotate(item: Candidate) -> Candidate:
    meta = MODEL_META.get(item.id, {})
    revision = str(meta.get("revision") or "") or VLLM_REVISIONS.get(item.vllm_repo, "") or item.revision
    fields = {key: value for key, value in meta.items() if key != "revision"}
    return replace(item, files=FILE_PINS.get(item.id, item.files), revision=revision, **fields)


CATALOG = tuple(_annotate(item) for item in CATALOG)


def _side(
    id_: str,
    family: str,
    *,
    ollama_tag: str = "",
    ollama_gb: float = 0.0,
    context: int = 8192,
    params_b: float = 0.1,
) -> Candidate:
    return _annotate(
        _chat(
            id_,
            family,
            params_b,
            2,
            1,
            64,
            context=context,
            tools=False,
            instruct=False,
            code=False,
            ollama_tag=ollama_tag,
            ollama_gb=ollama_gb,
            quality=1,
        )
    )


# Not part of the chat ranker. The models screen, role map, and checksum
# checks still see them. A vision model in the ranker would win on parameter
# count even when nobody asked for vision.
EXTRA_CATALOG: tuple[Candidate, ...] = (
    _side("nomic-embed-text", "nomic-embed-text", ollama_tag="nomic-embed-text:v1.5", ollama_gb=0.26, params_b=0.1),
    _side("all-minilm", "all-minilm", ollama_tag="all-minilm:22m", ollama_gb=0.05, params_b=0.02),
    _side(GRANITE_RERANKER, "granite-reranker", ollama_tag="", ollama_gb=0.56, params_b=0.3),
    _side(BGE_RERANKER, "bge-reranker", ollama_tag="", ollama_gb=2.12, params_b=0.6),
    _side("openai/whisper-base", "whisper", ollama_tag="", ollama_gb=0.27, params_b=0.07),
    _side(FASTER_WHISPER, "faster-whisper", ollama_tag="", ollama_gb=0.5, params_b=0.07),
    _side("granite3-guardian:2b", "granite3-guardian", ollama_tag="granite3-guardian:2b", ollama_gb=2.51, params_b=2, context=32768),
    _side("llama3.2-vision:11b", "llama3.2-vision", ollama_tag="llama3.2-vision:11b", ollama_gb=7.28, params_b=11, context=131072),
)

MODEL_CATALOG: tuple[Candidate, ...] = CATALOG + EXTRA_CATALOG


def kv_gib(candidate: Candidate, context: int, users: int) -> float:
    """fp16 K and V for `users` sequences of `context` tokens."""
    length = min(int(context), candidate.context)
    nbytes = 2 * candidate.layers * candidate.kv_heads * candidate.head_dim * length * 2 * max(1, int(users))
    return nbytes / (1024**3)


def _attach_tradeoff(row: dict) -> None:
    from lib.guide import find_option

    option = find_option(str(row.get("id") or ""))
    if option is None:
        return
    row["title"] = option.title
    row["pros"] = list(option.pros)
    row["cons"] = list(option.cons)
    row["recommended_for_most"] = option.recommended


def find_candidate(model_id: str, catalog: tuple[Candidate, ...] | list[Candidate] | None = None) -> Candidate | None:
    key = (model_id or "").strip()
    if key.startswith("vllm-"):
        key = key[len("vllm-") :]
    if catalog is None:
        catalog = MODEL_CATALOG
    for candidate in catalog:
        if key in {candidate.id, candidate.ollama_tag, candidate.vllm_repo}:
            return candidate
    return None


def HF_DIR() -> Path:
    """Hugging Face snapshot directory. WINGMAN_HF_DIR overrides the default."""
    return Path(env_get("WINGMAN_HF_DIR") or HF_MOUNT)


def installed_model_dir(model_id: str) -> Path:
    return HF_DIR() / (model_id or "").replace("/", "--")


def verified_model_path(model_id: str) -> str:
    """In-container path of an installed snapshot whose pins match, or empty."""
    item = find_candidate(model_id)
    if item is None or item.ollama_tag:
        return ""
    folder = installed_model_dir(model_id)
    if not folder.is_dir():
        return ""
    try:
        verify_vllm_directory(item, folder)
    except DigestError:
        return ""
    return f"{HF_MOUNT}/{model_id.replace('/', '--')}"


def reranker_model_path(model_id: str) -> str:
    """In-container path of a reranker whose file check passed, or empty."""
    return verified_model_path(model_id)


def _reranker_files_present(model_id: str) -> bool:
    folder = installed_model_dir(model_id)
    try:
        return folder.is_dir() and any(folder.iterdir())
    except OSError:
        return False


def publish_local_model_settings(env: dict) -> dict:
    """Point Open WebUI at installed folders. An empty path means that model is not installed."""
    reranker = str(env.get("WINGMAN_ROLE_RERANK") or env.get("WINGMAN_RERANKER") or "").strip()
    path = verified_model_path(reranker) if reranker else ""
    if reranker and not path and _reranker_files_present(reranker):
        print("The reranker failed its file check and is not in use.")
    env["RAG_RERANKING_MODEL"] = path
    if path:
        env["ENABLE_RAG_HYBRID_SEARCH"] = "true"
    else:
        env["ENABLE_RAG_HYBRID_SEARCH"] = "false"
    env["RAG_RERANKING_MODEL_AUTO_UPDATE"] = "false"
    env["TRANSFORMERS_OFFLINE"] = "1"
    env["HF_HUB_OFFLINE"] = "1"
    speech = str(env.get("WINGMAN_ROLE_SPEECH") or "")
    speech_path = verified_model_path(speech) if speech == FASTER_WHISPER else ""
    if str(env.get("WINGMAN_SPEECH") or "1") == "0":
        speech_path = ""
    env["WHISPER_MODEL_AUTO_UPDATE"] = "false"
    env["AUDIO_STT_ENGINE"] = ""
    if speech_path:
        env["WHISPER_MODEL"] = speech_path
        env["WHISPER_MODEL_DIR"] = speech_path
    else:
        env["WHISPER_MODEL"] = ""
        env["WHISPER_MODEL_DIR"] = HF_MOUNT
    env["WINGMAN_HF_DIR"] = str(env.get("WINGMAN_HF_DIR") or HF_MOUNT)
    return env


def retire_transformers_whisper() -> str:
    """Move an installed Transformers whisper folder aside. The files stay on disk."""
    source = HF_DIR() / "openai--whisper-base"
    if not source.exists():
        return ""
    from datetime import datetime, timezone

    quarantine = HF_DIR() / ".wingman-quarantine"
    quarantine.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(quarantine, 0o700)
    except OSError:
        pass
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = quarantine / f"openai--whisper-base-{stamp}"
    index = 0
    while dest.exists():
        index += 1
        dest = quarantine / f"openai--whisper-base-{stamp}-{index}"
    source.rename(dest)
    return str(dest)


def install_ollama_pulls(env: dict) -> list[str]:
    """Distinct Ollama tags to pull and hash-check during install.

    Chat-capable roles are main, fast, task, vision, code, and help. vLLM
    serves main, so that engine skips the chat model and the main role.
    The embedding model is included. A reranker is included only when it has
    an Ollama tag. An id with no catalog Ollama tag is refused instead of
    being passed to `ollama pull`. US-only refuses a maker outside the
    United States before the tag is returned.
    """
    us_only = parse_flag(env.get("WINGMAN_US_ONLY"))
    engine = str(env.get("WINGMAN_ENGINE") or "ollama").strip().lower()
    ordered: list[str] = []
    seen: set[str] = set()

    def add(raw: str) -> None:
        text = str(raw or "").strip()
        if not text:
            return
        if ":latest" in text:
            raise RuntimeError(f"Refusing to download a floating tag ({text}).")
        if us_only:
            ensure_allowed(text, us_only=True)
        item = find_candidate(text)
        if item is None:
            raise RuntimeError(f"{text} is not in the catalog, so it cannot be pulled.")
        if not item.ollama_tag:
            return
        tag = item.ollama_tag
        if ":latest" in tag:
            raise RuntimeError(f"Refusing to download a floating tag ({tag}).")
        if tag in seen:
            return
        seen.add(tag)
        ordered.append(tag)

    if engine != "vllm":
        add(env.get("WINGMAN_OLLAMA_MODEL") or "")
        add(env.get("WINGMAN_MODEL") or "")
        add(env.get("WINGMAN_ROLE_MAIN") or "")
    for role in ("fast", "task", "vision", "code", "help"):
        add(env.get(f"WINGMAN_ROLE_{role.upper()}") or "")
    add(env.get("WINGMAN_EMBED_MODEL") or "")
    add(env.get("WINGMAN_RERANKER") or "")
    return ordered


def alias_for(role: str) -> str:
    if role not in ROLES:
        raise ValueError(f"Unknown role {role}.")
    return f"wingman-{role}"


PICKER_ROLES = ("main", "fast", "task", "vision", "code", "help")


def published_chat_aliases(env: dict) -> list[str]:
    """Chat names a non-admin may see. Empty roles are omitted."""
    names = []
    for role in PICKER_ROLES:
        if str((env or {}).get(f"WINGMAN_ROLE_{role.upper()}") or "").strip():
            names.append(alias_for(role))
    return names


def filter_picker(payload, *, admin: bool, published: list[str]):
    """Hide raw tags and side models from people who are not administrators."""
    if admin:
        return payload
    allowed = set(published or [])

    def keep(row) -> bool:
        if isinstance(row, str):
            return row in allowed
        if isinstance(row, dict):
            ident = str(row.get("id") or row.get("name") or "")
            return ident in allowed
        return False

    if isinstance(payload, list):
        return [row for row in payload if keep(row)]
    if isinstance(payload, dict):
        updated = dict(payload)
        for key in ("data", "models", "items"):
            rows = updated.get(key)
            if isinstance(rows, list):
                updated[key] = [row for row in rows if keep(row)]
        return updated
    return payload


def country_name(code: str) -> str:
    return COUNTRY_NAMES.get((code or "").upper(), code or "unknown")


def us_company(candidate: Candidate) -> bool:
    """US-only means the maker's headquarters is in the United States."""
    return (candidate.hq_country or "").upper() == "US"


def parse_flag(value, default: bool = False) -> bool:
    """Read a yes/no answer. The strings false, 0, no, and off are false."""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    raise ValueError(f"Expected yes or no, not {value!r}.")


def ensure_allowed(model_id: str, *, us_only: bool, catalog=None) -> Candidate:
    item = find_candidate(model_id, catalog)
    if item is None:
        raise ValueError(f"{model_id} is not in the Wingman catalog.")
    if us_only and not us_company(item):
        raise OriginError(
            f"{item.id} is made by {item.maker} ({country_name(item.hq_country)}). "
            "US-only is on, so this server refuses it."
        )
    return item


def assign_role(role_map: dict, role: str, model_id: str, *, us_only: bool) -> dict:
    if role not in ROLES:
        raise ValueError(f"Unknown role {role}.")
    item = ensure_allowed(model_id, us_only=us_only)
    if role not in item.roles:
        raise ValueError(f"{item.id} is not offered for the {role} role.")
    updated = dict(role_map)
    updated[role] = item.id
    return updated


class RoleSyncError(RuntimeError):
    """Open WebUI rejected an alias. The role assignment was not saved."""


def stage_role_change(pull, sync, save, rollback=None):
    """Pull and check the hash before any alias or saved role changes.

    If Open WebUI rejects the alias, roll the aliases back and leave the saved
    role where it was.
    """
    pull()
    try:
        actions = sync()
    except Exception as exc:
        if rollback is not None:
            try:
                rollback()
            except Exception:
                pass
        raise RoleSyncError("Open WebUI did not accept the alias. The role was not saved.") from exc
    save()
    return actions


def alias_preset(alias: str, base_model: str) -> dict:
    """An Open WebUI model preset. The id stays; the base model is what a swap changes."""
    return {
        "id": alias,
        "name": alias,
        "base_model_id": base_model,
        "meta": {
            "description": "Stable Wingman role. Existing chats keep this name when the model behind it changes.",
        },
    }


def repoint_preset(preset: dict, base_model: str) -> dict:
    updated = dict(preset)
    updated["base_model_id"] = base_model
    updated["id"] = preset.get("id")
    return updated


def containers_for_role_change(role: str) -> tuple[str, ...]:
    """Containers that read the alias. The proxy always does. Chat reads the main alias."""
    if role == "main":
        return ("open-webui", "ollama-proxy")
    if role == "speech":
        return ("open-webui", "chat-gate", "ollama-proxy")
    return ("ollama-proxy",)


def _preset_base(model_id: str) -> str:
    """Skip a weight file that is not a chat model Open WebUI can point at."""
    item = find_candidate(model_id)
    if item is None:
        return model_id
    if item.ollama_tag or item.vllm_repo:
        return model_id
    return ""


def group_ids_for_models(client, env: dict) -> list[str]:
    """Directory group ids that should be allowed to use the role presets."""
    raw = (env or {}).get("WINGMAN_MODEL_GROUPS") or (env or {}).get("WINGMAN_GROUPS") or ""
    names = [part.strip() for part in str(raw).split(",") if part.strip()]
    if not names:
        return []
    try:
        payload = client.request("GET", "/api/v1/groups/")
    except Exception as exc:
        if getattr(exc, "status", None) in (404, 400):
            return []
        raise
    rows = payload if isinstance(payload, list) else []
    if isinstance(payload, dict):
        for key in ("items", "groups", "data"):
            if isinstance(payload.get(key), list):
                rows = payload[key]
                break
    by_name = {str(row.get("name") or ""): str(row.get("id") or "") for row in rows if isinstance(row, dict)}
    return [by_name[name] for name in names if by_name.get(name)]


def _publish_chat_alias(role: str, model_id: str) -> bool:
    """Chat picker aliases. Help is included only when its model can chat."""
    if role in CHAT_ALIAS_ROLES and role != "help":
        return True
    if role != "help":
        return False
    item = find_candidate(model_id)
    return bool(item and (item.tools or item.instruct))


def _retire_non_chat_alias(role: str, model_id: str) -> bool:
    """Side-model aliases already published by this branch should be turned off."""
    if role in NON_CHAT_ALIAS_ROLES:
        return True
    return role == "help" and bool(model_id) and not _publish_chat_alias(role, model_id)


def _grant_key(grant: dict) -> tuple:
    return (
        str(grant.get("principal_type") or ""),
        str(grant.get("principal_id") or ""),
        str(grant.get("permission") or ""),
    )


def _merge_grants(existing, incoming) -> list[dict]:
    """Keep groups an admin added by hand when a sync also sends its own grants."""
    merged: list[dict] = []
    seen = set()
    for grant in list(existing or []) + list(incoming or []):
        if not isinstance(grant, dict):
            continue
        key = _grant_key(grant)
        if not key[1] or key in seen:
            continue
        seen.add(key)
        merged.append(dict(grant))
    return merged


def _keep_alias_text(body: dict, existing) -> dict:
    if not isinstance(existing, dict):
        return body
    if existing.get("name"):
        body["name"] = existing["name"]
    old = existing.get("meta") if isinstance(existing.get("meta"), dict) else {}
    if old.get("description"):
        meta = dict(body.get("meta") or {})
        meta["description"] = old["description"]
        body["meta"] = meta
    return body


def _deactivate_alias(existing: dict, alias: str, base_id: str) -> dict:
    body = alias_preset(alias, base_id)
    body = _keep_alias_text(body, existing)
    body["params"] = existing.get("params") or {}
    body["is_active"] = False
    if existing.get("access_grants"):
        body["access_grants"] = existing["access_grants"]
    return body


def sync_role_aliases(client, role_map: dict, group_ids: list[str] | None = None, *, served_by_engine: str = "") -> list[dict]:
    """Create or update Open WebUI presets named wingman-<role>.

    Only chat roles are published: main, fast, task, vision, code, and help
    when that model can chat. Embed, rerank, guard, and speech stay out of the
    picker. A preset this branch already published for one of those roles is
    turned off. `served_by_engine` is an id vLLM already publishes (wingman-main).
    That id is not created again.
    """
    from lib.access import grants_for_groups

    grants = grants_for_groups([str(item) for item in (group_ids or []) if str(item).strip()])
    served = (served_by_engine or "").strip()
    actions: list[dict] = []
    for role in ROLES:
        model_id = str((role_map or {}).get(role) or "").strip()
        alias = alias_for(role)
        if alias == served:
            continue
        if not model_id or not _publish_chat_alias(role, model_id) or _retire_non_chat_alias(role, model_id):
            existing = _lookup_alias(client, alias)
            if isinstance(existing, dict) and existing.get("is_active") is not False:
                base_id = str(existing.get("base_model_id") or model_id or alias)
                body = _deactivate_alias(existing, alias, base_id)
                client.request("POST", "/api/v1/models/model/update", body)
                actions.append({"action": "deactivate", "id": alias, "base_model_id": base_id})
            continue
        base = _preset_base(model_id)
        if not base:
            continue
        body = alias_preset(alias, base)
        body["params"] = {}
        body["is_active"] = True
        existing = _lookup_alias(client, alias)
        body = _keep_alias_text(body, existing)
        held = existing.get("access_grants") if isinstance(existing, dict) else None
        if grants or held:
            body["access_grants"] = _merge_grants(held, grants)
        if existing:
            client.request("POST", "/api/v1/models/model/update", body)
            action = "update"
        else:
            client.request("POST", "/api/v1/models/create", body)
            action = "create"
        actions.append({"action": action, "id": alias, "base_model_id": base})
    return actions


def _lookup_alias(client, alias: str):
    try:
        found = client.request("GET", f"/api/v1/models/model?id={alias}")
    except Exception as exc:
        if getattr(exc, "status", None) in (404, 400):
            return None
        raise
    if not isinstance(found, dict) or not found.get("id"):
        return None
    return found


def save_role_assignment(answers: dict, role: str, model_id: str, *, us_only: bool) -> dict:
    """Write a role into answers so the next install applies the same choice."""
    saved = dict(answers or {})
    current = {str(key): str(value) for key, value in (saved.get("role_map") or {}).items()}
    updated = assign_role(current, role, model_id, us_only=us_only)
    saved["role_map"] = updated
    if role == "main":
        saved["model"] = updated["main"]
    return saved


def resolve_alias(alias: str, role_map: dict) -> str:
    for role in ROLES:
        if alias == alias_for(role):
            return str((role_map or {}).get(role) or "")
    return ""


OPEN_ROLES = {
    "main": "qwen2.5:7b",
    "fast": "qwen2.5:1.5b",
    "task": "qwen2.5:0.5b",
    "embed": "nomic-embed-text",
    "rerank": GRANITE_RERANKER,
    "vision": "qwen2.5vl:7b",
    "guard": "granite3-guardian:2b",
    "code": "qwen2.5:7b",
    "speech": FASTER_WHISPER,
    "help": "gemma2:2b",
}

FINANCE_ROLES = {
    "main": "llama3.1:8b",
    "fast": "gemma2:2b",
    "task": "gemma2:2b",
    "embed": "nomic-embed-text",
    "rerank": GRANITE_RERANKER,
    "vision": "llama3.2-vision:11b",
    "guard": "granite3-guardian:2b",
    "code": "granite-code:3b",
    "speech": FASTER_WHISPER,
    "help": "phi3.5:3.8b",
}

ROLE_PRESETS = {
    "finance": {"us_only": True, "roles": FINANCE_ROLES, "network_mode": "airgap"},
    "schools": {"us_only": False, "roles": OPEN_ROLES, "network_mode": "airgap"},
    "small-business": {"us_only": False, "roles": OPEN_ROLES, "network_mode": "online"},
    "email-contract": {"us_only": False, "roles": OPEN_ROLES, "network_mode": "airgap"},
}


def default_role_map(*, us_only: bool) -> dict[str, str]:
    return dict(FINANCE_ROLES if us_only else OPEN_ROLES)


def role_preset(name: str) -> dict:
    found = ROLE_PRESETS.get(name or "")
    if found is None:
        return {"us_only": False, "roles": dict(OPEN_ROLES), "network_mode": "airgap"}
    return {
        "us_only": bool(found["us_only"]),
        "roles": dict(found["roles"]),
        "network_mode": found.get("network_mode") or "airgap",
    }


def memory_budget(total_gb: float, residents: list[tuple[str, float]]) -> dict:
    """Combined resident-role budget with 10% headroom.

    vLLM's GPU share is the fraction of the whole card left after that
    headroom and after every resident role that is not the vLLM main model.
    """
    total = float(total_gb)
    usable = total * (1.0 - HEADROOM)
    used = sum(float(size) for _role, size in residents)
    others = sum(float(size) for role, size in residents if role != "main")
    if total <= 0:
        share = 0.0
    else:
        share = min(max(0.0, (usable - others) / total), 1.0 - HEADROOM)
    return {
        "total_gb": round(total, 4),
        "usable_gb": round(usable, 4),
        "used_gb": round(used, 4),
        "headroom": HEADROOM,
        "fits": used <= usable + 1e-9,
        "vllm_gpu_share": round(share, 4),
    }


def _sha256_hex(value: str) -> str:
    text = (value or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    return text


def verify_sha256(expected: str, actual: str, *, label: str) -> None:
    want = _sha256_hex(expected)
    got = _sha256_hex(actual)
    if len(want) != 64 or any(ch not in "0123456789abcdef" for ch in want):
        raise UnpinnedError(f"{label} has no SHA-256 pin in the catalog.")
    if got != want:
        raise MismatchError(f"{label} SHA-256 mismatch. The file was refused.")


def pins_for(candidate: Candidate, engine: str) -> tuple[tuple[str, str], ...]:
    engine = (engine or "").lower()
    if engine == "ollama":
        rows = tuple(pair for pair in candidate.files if pair[0] == "ollama-model")
    elif engine in {"vllm", "hf"}:
        # Ollama template, system, and projector pins are not weight files.
        rows = tuple(pair for pair in candidate.files if not str(pair[0]).startswith("ollama-"))
    else:
        raise MismatchError(f"Unknown engine {engine}.")
    if not rows:
        raise UnpinnedError(f"{candidate.id} has no SHA-256 pin for {engine}.")
    return rows


def verify_pull(candidate: Candidate, engine: str, actual: dict[str, str]) -> None:
    for name, expected in pins_for(candidate, engine):
        verify_sha256(expected, (actual or {}).get(name, ""), label=f"{candidate.id} {name}")


# Registry manifests for this catalog use model, template, license, system,
# and params. Params is what Ollama runs for num_ctx and the other options,
# so a layer with no catalog pin is refused. Messages are pre-written chat
# turns; the loader copies them into the transcript, so they are recognized
# only when this catalog pins them. None of the pinned tags ship messages.
# The loader has no case for the docker manifest type: after a pull, the
# local manifest stores the upstream manifest bytes as one layer of that
# type. That layer is a document, not a weight, and this check never hashes
# it as one. Adapter and projector are GGUF sidecars the loader maps onto
# the running model, so they are recognized only when this catalog pins them.
_OLLAMA_MANIFEST_LAYER = "application/vnd.docker.distribution.manifest.v2+json"
_OLLAMA_MANIFEST_LAYER_MAX = 1_000_000
_OLLAMA_LAYER_ALLOWED = {
    "application/vnd.ollama.image.model",
    "application/vnd.ollama.image.template",
    "application/vnd.ollama.image.params",
    "application/vnd.ollama.image.license",
    "application/vnd.ollama.image.system",
    _OLLAMA_MANIFEST_LAYER,
}
_OLLAMA_LAYER_PINS = {
    "application/vnd.ollama.image.model": "ollama-model",
    "application/vnd.ollama.image.template": "ollama-template",
    "application/vnd.ollama.image.system": "ollama-system",
    "application/vnd.ollama.image.params": "ollama-params",
    "application/vnd.ollama.image.messages": "ollama-messages",
    "application/vnd.ollama.image.projector": "ollama-projector",
    "application/vnd.ollama.image.adapter": "ollama-adapter",
}
_OLLAMA_PIN_WHEN_PRESENT = (
    "ollama-template",
    "ollama-system",
    "ollama-params",
    "ollama-messages",
    "ollama-projector",
    "ollama-adapter",
)


def verify_ollama_manifest(candidate: Candidate, manifest: dict, blob_sha256: str) -> None:
    layers = manifest.get("layers") or []
    pins = dict(candidate.files)
    seen: dict[str, list[str]] = {name: [] for name in _OLLAMA_LAYER_PINS.values()}
    manifest_layers = 0
    for layer in layers:
        media = str(layer.get("mediaType") or "")
        if media not in _OLLAMA_LAYER_ALLOWED and media not in _OLLAMA_LAYER_PINS:
            label = media or "empty"
            raise DigestError(f"{candidate.id} manifest has a layer type that is not allowed ({label}).")
        if media == _OLLAMA_MANIFEST_LAYER:
            # The upstream manifest document. Never a weight, and never hashed as one.
            manifest_layers += 1
            if manifest_layers > 1:
                raise DigestError(f"{candidate.id} manifest has more than one docker manifest layer.")
            try:
                size = int(layer.get("size") or 0)
            except (TypeError, ValueError):
                size = 0
            if size <= 0 or size > _OLLAMA_MANIFEST_LAYER_MAX:
                raise DigestError(
                    f"{candidate.id} manifest has a docker manifest layer that is not a small document."
                )
            continue
        pin_name = _OLLAMA_LAYER_PINS.get(media)
        if pin_name:
            seen[pin_name].append(str(layer.get("digest") or ""))
    model_layers = seen["ollama-model"]
    if len(model_layers) != 1:
        raise MismatchError(f"{candidate.id} manifest does not name one model file.")
    expected = dict(pins_for(candidate, "ollama"))["ollama-model"]
    verify_sha256(expected, model_layers[0], label=f"{candidate.id} manifest")
    verify_sha256(expected, blob_sha256, label=f"{candidate.id} model file")
    for pin_name in _OLLAMA_PIN_WHEN_PRESENT:
        wanted = pins.get(pin_name)
        digests = seen.get(pin_name) or []
        if digests and not wanted:
            kind = pin_name.removeprefix("ollama-")
            article = "an" if kind[:1] in "aeiou" else "a"
            raise DigestError(
                f"{candidate.id} manifest has {article} {kind} layer and the catalog has no pin for it."
            )
        if not wanted:
            continue
        kind = pin_name.removeprefix("ollama-")
        if len(digests) != 1:
            raise DigestError(f"{candidate.id} manifest does not name one {kind} file.")
        verify_sha256(wanted, digests[0], label=f"{candidate.id} {pin_name}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _snapshot_file_skipped(rel: str) -> bool:
    """Documentation and the Hugging Face download cache are not model files.

    config, tokenizer, and index files are not skipped. They have to be pinned.
    A Python file, a pickle, or another weight format is never skipped.
    """
    if rel == ".cache/huggingface" or rel.startswith(".cache/huggingface/"):
        return True
    name = rel.rsplit("/", 1)[-1]
    if name == ".gitattributes" or name == "LICENSE" or name.startswith("LICENSE.") or name.startswith("LICENSE-"):
        return True
    lower = name.lower()
    if lower.endswith(".md"):
        return True
    return lower.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"))


_LEGACY_FILE = (
    r"pytorch_model(?:-\d+-of-\d+)?\.bin(?:\.index\.json)?"
    r"|flax_model(?:-\d+-of-\d+)?\.msgpack(?:\.index\.json)?"
    r"|tf_model(?:-\d+-of-\d+)?\.h5(?:\.index\.json)?"
    r"|rust_model\.ot"
)
_LEGACY_FORMAT = re.compile(
    rf"^(?:(?P<dir>onnx|openvino|coreml)(?:/.*)?"
    rf"|(?:.+/)?(?P<file>{_LEGACY_FILE}))$"
)


def _pins_match(candidate: Candidate, folder: Path) -> bool:
    """True only when every pinned file is present and the sha256 matches."""
    try:
        rows = pins_for(candidate, "vllm")
    except DigestError:
        return False
    for name, expected in rows:
        path = folder / name
        if not path.is_file():
            return False
        try:
            verify_sha256(expected, sha256_file(path), label=f"{candidate.id} {name}")
        except DigestError:
            return False
    return True


def _legacy_targets(folder: Path) -> list[str]:
    chosen: list[str] = []
    seen: set[str] = set()
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder).as_posix()
        if rel == ".cache/huggingface" or rel.startswith(".cache/huggingface/"):
            continue
        match = _LEGACY_FORMAT.fullmatch(rel)
        if not match:
            continue
        target = match.group("dir") or rel
        if target in seen or any(target.startswith(top + "/") for top in seen):
            continue
        seen.add(target)
        chosen.append(target)
    return chosen


def quarantine_legacy_formats(candidate: Candidate, folder: Path) -> None:
    """Move old whole-repo weight formats out of a snapshot whose pins match.

    The files are not deleted and they are not pinned. A mismatched pin moves
    nothing. In the hub cache a snapshot entry is a symlink, and only that
    symlink is moved.
    """
    folder = Path(folder)
    if not folder.is_dir() or not _pins_match(candidate, folder):
        return
    targets = _legacy_targets(folder)
    if not targets:
        return
    from datetime import datetime, timezone

    from lib.security.auditlog import append_event

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    quarantine = folder.parent / ".wingman-quarantine"
    dest_root = quarantine / f"{folder.name}-{stamp}"
    quarantine.mkdir(parents=True, exist_ok=True)
    dest_root.mkdir(parents=True, exist_ok=True)
    os.chmod(quarantine, 0o700)
    os.chmod(dest_root, 0o700)
    for rel in targets:
        dest = dest_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        current = dest_root
        for part in Path(rel).parent.parts:
            current = current / part
            os.chmod(current, 0o700)
        os.rename(folder / rel, dest)
    audit_root = Path(env_get("WINGMAN_AUDIT_DIR", "/srv/wingman/audit"))
    append_event(
        audit_root,
        "model.legacy_quarantine",
        {"model": candidate.id, "files": targets, "quarantine": str(dest_root)},
    )


def verify_vllm_directory(candidate: Candidate, root: Path) -> None:
    present: dict[str, str] = {}
    folder = Path(root)
    pinned = [name for name, _expected in pins_for(candidate, "vllm")]
    allowed = set(pinned)
    for path in sorted(folder.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(folder).as_posix()
        if _snapshot_file_skipped(rel):
            continue
        if rel not in allowed:
            raise DigestError(f"{candidate.id} includes an unpinned file: {rel}.")
    for name in pinned:
        path = folder / name
        if not path.is_file():
            raise DigestError(f"{candidate.id} is missing {name}.")
        present[name] = sha256_file(path)
    verify_pull(candidate, "vllm", present)


def hf_snapshot_ready(candidate: Candidate) -> bool:
    """True when the Hugging Face folder is already on disk and every pin matches.

    A mismatch leaves the folder where it is. Callers then show the air-gap
    refusal instead of deleting a copy someone already installed.
    """
    folder = HF_DIR() / candidate.id.replace("/", "--")
    if not folder.is_dir():
        return False
    try:
        quarantine_legacy_formats(candidate, folder)
    except OSError as exc:
        import sys

        sys.stderr.write(f"Could not move the old model files aside: {exc}\n")
    try:
        verify_vllm_directory(candidate, folder)
    except DigestError:
        return False
    return True


def model_layer_digest(manifest: dict) -> str:
    """The image.model digest, or MismatchError when the layer is missing or empty."""
    layers = (manifest or {}).get("layers") or []
    found = ""
    seen = False
    for layer in layers:
        if "image.model" not in str(layer.get("mediaType") or ""):
            continue
        found = str(layer.get("digest") or "")
        seen = True
        break
    text = found.strip()
    if not seen or not text or text in {"sha256:", "sha256"} or (text.startswith("sha256:") and not text[7:].strip()):
        raise MismatchError("The manifest model layer digest is empty.")
    if not text.startswith("sha256:") or len(text) != 71 or any(ch not in "0123456789abcdef" for ch in text[7:]):
        raise MismatchError("The manifest has no model layer.")
    return text


def snapshot_revision(candidate: Candidate, environ: dict | None = None) -> str:
    """The pinned revision. The reranker also reads WINGMAN_RERANKER_REVISION."""
    env = os.environ if environ is None else environ
    if candidate.id == GRANITE_RERANKER:
        pinned = str(env.get("WINGMAN_RERANKER_REVISION") or "").strip()
        if pinned:
            return pinned
    return candidate.revision


def preseed_granite_cache(cache, fetch, environ: dict | None = None):
    """Put the pinned Granite reranker in the Hugging Face cache before the network closes."""
    item = find_candidate(GRANITE_RERANKER)
    if item is None:
        raise ValueError("The Granite reranker is not in the catalog.")
    folder = Path(cache) / item.id.replace("/", "--")
    if folder.is_dir():
        quarantine_legacy_formats(item, folder)
        try:
            verify_vllm_directory(item, folder)
        except DigestError:
            pass
        else:
            return folder
    install_snapshot(item, folder, fetch, environ=environ)
    return folder


def _copy_pinned_snapshot(candidate: Candidate, snapshot: Path, folder: Path) -> None:
    """Copy pinned weight files into staging. The source directory is not changed.

    Each name has to be a relative file name inside the snapshot. A symlink
    whose target stays inside is copied as a new file. A hub-cache snapshot
    may also point at a regular file under the enclosing models--*/blobs
    directory. A path that resolves anywhere else is refused.
    """
    try:
        base = Path(snapshot).resolve(strict=True)
    except OSError as exc:
        raise DigestError(f"{snapshot} is not a directory of model files.") from exc
    if not base.is_dir():
        raise DigestError(f"{snapshot} is not a directory of model files.")
    for name, _digest in pins_for(candidate, "vllm"):
        if _pin_name_refused(name):
            raise DigestError(f"{name} is not a file name in the snapshot.")
        src = Path(snapshot) / name
        try:
            resolved = src.resolve(strict=True)
        except OSError as exc:
            raise DigestError(f"{candidate.id} is missing {name}.") from exc
        inside = False
        try:
            resolved.relative_to(base)
            inside = True
        except ValueError:
            inside = _contained_hub_blob(resolved, base)
        if not inside:
            raise DigestError(f"{name} points outside the snapshot.")
        if not stat.S_ISREG(resolved.stat().st_mode):
            raise DigestError(f"{name} is not a regular file.")
        target = Path(folder) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(resolved, target)


def _pin_name_refused(name: str) -> bool:
    text = str(name or "")
    path = PurePosixPath(text)
    return (not text) or path.is_absolute() or ".." in path.parts or "\\" in text or text.startswith("/")


def _contained_hub_blob(resolved: Path, snapshot: Path) -> bool:
    """True when the real path is a file under the enclosing models--*/blobs directory."""
    current = Path(snapshot)
    while True:
        if current.name.startswith("models--"):
            try:
                relative = Path(resolved).relative_to(current)
            except ValueError:
                return False
            return bool(relative.parts) and relative.parts[0] == "blobs"
        if current.parent == current:
            return False
        current = current.parent


def install_snapshot(candidate: Candidate, dest, fetch, environ: dict | None = None) -> str:
    """Download one Hugging Face snapshot and refuse it when a pin does not match.

    `fetch(candidate, folder, revision)` writes into a temporary folder. A
    failure deletes that temporary folder and leaves an older snapshot in place.
    """
    folder = Path(dest)
    revision = snapshot_revision(candidate, environ)
    folder.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=folder.name + ".part.", dir=str(folder.parent)))
    try:
        fetch(candidate, staging, revision)
        _reclaim_root(staging)
        cache = staging / ".cache" / "huggingface"
        if cache.exists():
            shutil.rmtree(staging / ".cache")
        verify_vllm_directory(candidate, staging)
        if folder.exists():
            previous = Path(tempfile.mkdtemp(prefix=folder.name + ".old.", dir=str(folder.parent)))
            shutil.rmtree(previous)
            folder.rename(previous)
            try:
                staging.rename(folder)
            except OSError:
                previous.rename(folder)
                raise
            shutil.rmtree(previous, ignore_errors=True)
        else:
            staging.rename(folder)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return revision


# Outside /opt/wingman. That tree is mode 0750, and the download account has
# no supplementary groups, so it cannot traverse it. This directory is
# root:root, mode 0755, and the files are mode 0644.
HF_LIB = Path("/usr/lib/wingman/hf-lib")


def _publish_hf_modes(target: Path) -> None:
    """Directories 0755 and files 0644, owned by root.

    A caller who is not root leaves the tree alone. Trying to chmod a
    root-owned library and then reporting it missing is the wrong failure.
    """
    if os.geteuid() != 0:
        return
    for item in [target, *list(target.rglob("*"))]:
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode):
            continue
        os.chmod(item, 0o755 if stat.S_ISDIR(info.st_mode) else 0o644)
        if os.geteuid() == 0:
            os.lchown(item, 0, 0)


def ensure_hf_library(dest: Path | None = None) -> str:
    """Unpack the pinned Hugging Face wheels for the system Python the deb runs.

    /usr/bin/wingman execs system python3. That interpreter has no
    huggingface_hub, and the distro does not package it. The wheels under
    supply/hf-wheels are the pin. hf-xet is not included; downloads disable it.
    The unpacked tree is world-traversable and not writable except by root,
    so the download account can import it without joining group wingman.
    """
    import zipfile

    root = Path(__file__).resolve().parents[1]
    target = Path(dest) if dest is not None else Path(os.environ.get("WINGMAN_HF_LIB") or HF_LIB)
    lock_path = root / "supply" / "hf-hub.lock.json"
    house = root / "supply" / "hf-wheels"
    marker = target / ".complete"
    try:
        expected = lock_path.read_text()
    except OSError:
        return ""
    if marker.is_file() and marker.read_text() == expected and (target / "huggingface_hub" / "__init__.py").is_file():
        try:
            _publish_hf_modes(target)
        except OSError:
            return ""
        return str(target)
    try:
        target.mkdir(parents=True, exist_ok=True)
        for wheel in sorted(house.glob("*.whl")):
            with zipfile.ZipFile(wheel) as archive:
                archive.extractall(target)
        marker.write_text(expected)
        _publish_hf_modes(target)
    except OSError:
        return ""
    if (target / "huggingface_hub" / "__init__.py").is_file():
        return str(target)
    return ""


# The hub firewall accepts only this account. Root is not on that list.
HF_DOWNLOAD_USER = "wingman-download"
# Connect and read idle time. A flowing download is not cut off at this mark.
HF_CONNECT_TIMEOUT = "30"
# Backstop when a hub call still has no timeout of its own. A large weight
# file is allowed to keep arriving; a silent SYN is not allowed to sit for hours.
HF_WALL_SECONDS = 1800
HUB_UNREACHABLE = "This server can't reach the model hub — is the online window open?"


def user_facing_runtime(exc: BaseException) -> str | None:
    """A download error to show as written. Other runtime errors stay hash failures."""
    text = str(exc)
    if text.startswith("A required component is missing") or "can't reach the model hub" in text:
        return text
    return None


def _download_account() -> tuple[int, int]:
    import pwd

    try:
        record = pwd.getpwnam(HF_DOWNLOAD_USER)
    except KeyError as exc:
        raise RuntimeError(
            "A required component is missing. The wingman-download account is not installed on this server."
        ) from exc
    return int(record.pw_uid), int(record.pw_gid)


def _grant_download_dir(path: Path, uid: int, gid: int) -> None:
    """0700 directory the downloader can write and nobody else can list."""
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    try:
        os.chown(path, uid, gid)
    except PermissionError:
        if os.geteuid() == 0:
            raise


def _reclaim_root(path: Path) -> None:
    """Lock the staging directory to root before the pin check.

    The download account also runs the egress proxy, so it could swap a file
    after the hash and before a later chown. The directory is closed first.
    A symlink, a hard link, or anything other than a normal file or directory
    is refused. Group and other write bits are removed.
    """
    if os.geteuid() != 0:
        return
    directory = Path(path)
    try:
        os.lchown(directory, 0, 0)
        os.chmod(directory, 0o700)
    except OSError as exc:
        raise DigestError(f"The download could not be locked: {exc}") from exc
    for item in directory.rglob("*"):
        try:
            info = item.lstat()
        except OSError as exc:
            raise DigestError(f"The download could not be locked: {exc}") from exc
        name = item.relative_to(directory).as_posix()
        if stat.S_ISLNK(info.st_mode):
            raise DigestError(f"The download contains a symlink: {name}.")
        if stat.S_ISREG(info.st_mode):
            if info.st_nlink > 1:
                raise DigestError(f"The download contains a hard link: {name}.")
        elif not stat.S_ISDIR(info.st_mode):
            raise DigestError(f"The download contains a file that is not a normal file: {name}.")
        try:
            os.lchown(item, 0, 0)
            os.chmod(item, stat.S_IMODE(info.st_mode) & ~0o022)
        except OSError as exc:
            raise DigestError(f"The download could not be locked: {exc}") from exc


def _timeout_text(detail: str) -> bool:
    text = (detail or "").casefold()
    return any(word in text for word in ("timed out", "timeouterror", "connecttimeout"))


def _hub_blocked(detail: str) -> bool:
    text = detail.casefold()
    needles = (
        "timed out",
        "timeouterror",
        "connecttimeout",
        "connecterror",
        "network is unreachable",
        "name or service not known",
        "temporary failure in name resolution",
        "connection refused",
        "connection reset",
        "nodename nor servname",
        "failed to establish a new connection",
    )
    return any(needle in text for needle in needles)


def download_hf_snapshot(candidate: Candidate | None, dest, revision: str, *, repo: str = "", everything: bool = False) -> None:
    """Download a Hugging Face snapshot. A pinned model fetches only its file names.

    `everything` fetches the whole repository. That path is the optional
    Granite Docling V2 download, and nothing else calls it.

    The hub firewall accepts uid wingman-download and drops root. The fetch
    therefore drops to that account, drops any extra groups, and writes a
    private staging directory. The caller locks that directory back to root
    before checking the pins.
    """
    import sys

    if everything:
        if not repo:
            raise RuntimeError("A model download needs a repository.")
        names = ["*"]
    else:
        repo = candidate.vllm_repo or candidate.id
        names = [name for name, _digest in pins_for(candidate, "vllm")]
    # repo_info() passes timeout=None, and the shared client also defaults to
    # no timeout, so a blocked SYN would otherwise sit forever. Force 30s on
    # those calls. File reads still use HF_HUB_DOWNLOAD_TIMEOUT.
    script = (
        "import os, sys\n"
        "lib = os.environ.get('PYTHONPATH', '')\n"
        "try:\n"
        "    from huggingface_hub import HfApi, snapshot_download\n"
        "    import huggingface_hub.utils._pagination as _pages\n"
        "except (ModuleNotFoundError, PermissionError):\n"
        "    if lib:\n"
        "        try:\n"
        "            os.listdir(lib)\n"
        "        except PermissionError:\n"
        "            sys.stderr.write('the download account can\\'t read the Hugging Face library at %s\\n' % lib)\n"
        "            raise SystemExit(1)\n"
        "        except OSError:\n"
        "            pass\n"
        "    sys.stderr.write('A required component is missing. The Hugging Face download tool is not installed for this server.\\n')\n"
        "    raise SystemExit(1)\n"
        "_orig_info = HfApi.repo_info\n"
        "def _info(self, *args, **kwargs):\n"
        "    if kwargs.get('timeout') is None:\n"
        "        kwargs['timeout'] = 30\n"
        "    return _orig_info(self, *args, **kwargs)\n"
        "HfApi.repo_info = _info\n"
        "_orig_pages = _pages._paginate_pages\n"
        "def _limited(path, params, headers, timeout=30):\n"
        "    if timeout is None:\n"
        "        timeout = 30\n"
        "    return _orig_pages(path, params, headers, timeout=timeout)\n"
        "_pages._paginate_pages = _limited\n"
        "patterns = [line for line in sys.argv[4].split('\\n') if line]\n"
        "kwargs = dict(repo_id=sys.argv[1], revision=sys.argv[2] or None, "
        "local_dir=sys.argv[3], etag_timeout=30)\n"
        "if patterns != ['*']:\n"
        "    kwargs['allow_patterns'] = patterns\n"
        "snapshot_download(**kwargs)\n"
    )
    uid, gid = _download_account()
    folder = Path(dest)
    home = folder.parent / (folder.name + ".hf-home")
    library = ensure_hf_library()
    env = os.environ.copy()
    env["HF_HUB_DISABLE_XET"] = "1"
    env["HF_HUB_ETAG_TIMEOUT"] = HF_CONNECT_TIMEOUT
    env["HF_HUB_DOWNLOAD_TIMEOUT"] = HF_CONNECT_TIMEOUT
    env["HF_HOME"] = str(home)
    env["HOME"] = str(home)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    if library:
        env["PYTHONPATH"] = library
    try:
        _grant_download_dir(folder, uid, gid)
        _grant_download_dir(home, uid, gid)
        try:
            completed = subprocess.run(
                [sys.executable, "-P", "-c", script, repo, revision or "", str(folder), "\n".join(names)],
                check=False,
                capture_output=True,
                text=True,
                env=env,
                timeout=HF_WALL_SECONDS,
                cwd=str(home),
                user=uid,
                group=gid,
                extra_groups=[],
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"The Hugging Face download of {repo} timed out. {HUB_UNREACHABLE}") from exc
        except PermissionError as exc:
            raise RuntimeError("Run this as root. A model download changes files owned by root.") from exc
    finally:
        shutil.rmtree(home, ignore_errors=True)
    if completed.returncode != 0:
        detail = f"{completed.stderr or ''}{completed.stdout or ''}"
        if "can't read the Hugging Face library" in detail:
            shown = library or str(HF_LIB)
            raise RuntimeError(
                f"A required component is missing. The download account can't read the Hugging Face library at {shown}."
            )
        if "No module named" in detail or "ModuleNotFoundError" in detail or "not installed for this server" in detail:
            raise RuntimeError(
                "A required component is missing. The Hugging Face download tool is not installed for this server."
            )
        if _hub_blocked(detail):
            if _timeout_text(detail):
                raise RuntimeError(f"The Hugging Face download of {repo} timed out. {HUB_UNREACHABLE}")
            raise RuntimeError(f"The Hugging Face download of {repo} failed. {HUB_UNREACHABLE}")
        raise RuntimeError(f"The Hugging Face download of {repo} failed.")


def resident_memory(model_id: str) -> float:
    item = find_candidate(model_id)
    if item is None:
        return 0.0
    if item.min_memory_gb:
        return float(item.min_memory_gb)
    return float(item.vllm_gb or item.ollama_gb or 0.0)


def catalog_document(catalog: tuple[Candidate, ...] | list[Candidate] | None = None) -> dict:
    rows = []
    for item in catalog or MODEL_CATALOG:
        rows.append(
            {
                "id": item.id,
                "maker": item.maker,
                "hq_country": item.hq_country,
                "license": item.licence,
                "roles": list(item.roles),
                "min_memory_gb": item.min_memory_gb or max(item.ollama_gb, item.vllm_gb),
                "ollama_gb": item.ollama_gb,
                "vllm_gb": item.vllm_gb,
                "context": item.context,
                "revision": item.revision,
                "files": [{"name": name, "sha256": digest} for name, digest in item.files],
            }
        )
    return {"schema": CATALOG_SCHEMA, "models": rows}


def load_catalog_document(payload: dict, *, proof=None, signed: bool = False) -> tuple[Candidate, ...]:
    """Load a versioned catalog document that has passed signature verification.

    `signed` is ignored. A boolean is not a signature, and an unverified
    document must not replace a headquarters country or a SHA-256 pin.
    """
    del signed
    from lib.catalog_feed import proof_covers

    if not isinstance(payload, dict) or not proof_covers(payload, proof):
        raise ValueError("The catalog document has not passed signature verification.")
    schema = int(payload.get("schema") or 0)
    if schema != CATALOG_SCHEMA:
        raise ValueError(f"Catalog schema {schema} is not supported. This build reads schema {CATALOG_SCHEMA}.")
    loaded: list[Candidate] = []
    for row in payload.get("models") or []:
        if not isinstance(row, dict) or not row.get("id"):
            raise ValueError("A catalog row needs an id.")
        current = find_candidate(str(row["id"]))
        files = tuple((str(item["name"]), str(item["sha256"])) for item in (row.get("files") or []) if isinstance(item, dict))
        if current is None:
            raise ValueError(f"{row['id']} is not in this build's catalog.")
        loaded.append(
            replace(
                current,
                maker=str(row.get("maker") or current.maker),
                hq_country=str(row.get("hq_country") or current.hq_country),
                licence=str(row.get("license") or current.licence),
                roles=tuple(row.get("roles") or current.roles),
                min_memory_gb=float(row.get("min_memory_gb") or current.min_memory_gb),
                files=files or current.files,
                revision=str(row.get("revision") or current.revision),
            )
        )
    if not loaded:
        raise ValueError("The catalog document has no models.")
    return tuple(loaded)


def filter_models(
    catalog=None,
    *,
    origin: str = "",
    country: str = "",
    company: str = "",
    license_text: str = "",
    role: str = "",
    us_only: bool = False,
    fit_gb: float | None = None,
) -> list[Candidate]:
    origin = (origin or "").strip().upper()
    country = (country or "").strip().upper()
    company = (company or "").strip().lower()
    license_text = (license_text or "").strip().lower()
    role = (role or "").strip().lower()
    rows: list[Candidate] = []
    for item in catalog or MODEL_CATALOG:
        if us_only and not us_company(item):
            continue
        if origin == "US" and not us_company(item):
            continue
        if origin in {"NON-US", "NONUS"} and us_company(item):
            continue
        if country and item.hq_country.upper() != country:
            continue
        if company and company not in item.maker.lower():
            continue
        if license_text and license_text not in (item.licence or "").lower():
            continue
        if role and role not in item.roles:
            continue
        if fit_gb is not None and resident_memory(item.id) > float(fit_gb) + 1e-9:
            continue
        rows.append(item)
    return rows


VLLM_CPU_WARNING = (
    "This server has no NVIDIA GPU. Use Ollama. vLLM does not run on CPU and will not be installed."
)
CPU_DOCLING_NOTE = "Docling uses the CPU image on this server. The CUDA image is not selected."
GPU_DOCLING_NOTE = "Docling can use the CUDA image when the NVIDIA card is present."


def _cpu_param_cap(cores: int) -> float:
    """Largest 4-bit model that stays usable on this many CPU cores."""
    count = max(1, int(cores))
    if count <= 2:
        return 1.5
    if count <= 4:
        return 3.0
    if count <= 8:
        return 8.0
    if count <= 16:
        return 14.0
    return 32.0


def cpu_speed_note(params_b: float, cores: int) -> str:
    """Planning estimate. This is not a measured benchmark."""
    cores = max(1, int(cores))
    if params_b <= 1.5:
        pace = "a short reply often takes several seconds"
    elif params_b <= 3:
        pace = "a short reply often takes about a minute"
    elif params_b <= 8:
        pace = "a short reply often takes one to three minutes"
    else:
        pace = "a short reply can take several minutes"
    return (
        f"CPU only, about {params_b:g} billion parameters, 4-bit, on {cores} cores. "
        f"Expect roughly {pace}. This is a planning estimate, not a measured benchmark."
    )


def _budget(hardware: Hardware, engine: str) -> float:
    if engine == "vllm":
        if not _vllm_gpu_ok(hardware)[0]:
            return 0.0
        return hardware.vram_gb * VRAM_FRACTION
    if hardware.pool:
        return hardware.vram_gb * VRAM_FRACTION
    return hardware.ram_gb * CPU_RAM_FRACTION


def _vllm_gpu_ok(hardware: Hardware) -> tuple[bool, str]:
    if not hardware.pool:
        return False, "vLLM needs an NVIDIA GPU; this computer would run Ollama on CPU"
    known = [gpu.compute_capability for gpu in hardware.pool if gpu.compute_capability]
    if known and min(known) < MIN_VLLM_CC:
        return False, f"vLLM AWQ/GPTQ needs compute capability {MIN_VLLM_CC:g} or newer"
    return True, ""


def _runtime_contexts(engine: str, requested: int) -> list[int]:
    """vLLM reserves a slot per person. Ollama serves one reply, then the next."""
    first = max(1, int(requested))
    if engine == "vllm":
        return [first]
    sizes = [first]
    for size in (32768, 16384, 8192):
        if size < first and size not in sizes:
            sizes.append(size)
    return sizes


def _eval_engine(
    candidate: Candidate,
    hardware: Hardware,
    engine: str,
    users: int,
    context: int,
    vision: bool,
) -> tuple[list[str], float, float, float, int]:
    reasons: list[str] = []
    if not candidate.instruct:
        reasons.append("not an instruction-tuned model, so reports and markdown are a poor fit")
    if candidate.context < MIN_CONTEXT:
        reasons.append(f"context is {candidate.context}, and RAG needs at least {MIN_CONTEXT}")
    if not candidate.tools:
        reasons.append("no tool calling")
    if vision and not candidate.vision:
        reasons.append("no vision, and scanned documents were requested")
    if engine == "vllm":
        if not candidate.vllm_repo:
            reasons.append("no AWQ or GPTQ weights")
        ok, why = _vllm_gpu_ok(hardware)
        if not ok:
            reasons.append(why)
        weight = candidate.vllm_gb
    else:
        if not candidate.ollama_tag:
            reasons.append("no GGUF tag")
        weight = candidate.ollama_gb
        if not hardware.pool and candidate.params_b > _cpu_param_cap(hardware.cpu_cores) + 1e-9:
            cap = _cpu_param_cap(hardware.cpu_cores)
            reasons.append(
                f"this CPU has {hardware.cpu_cores} cores; a {candidate.params_b:g}B model would be too slow, "
                f"so the limit here is {cap:g}B. Pick a smaller model, or allow more cores."
            )
    parallel = max(1, int(users)) if engine == "vllm" else 1
    budget = _budget(hardware, engine)
    used = max(1, int(context))
    kv = kv_gib(candidate, used, parallel)
    total = weight + kv
    if not any(item.startswith("needs about") for item in reasons):
        fitted = False
        for length in _runtime_contexts(engine, context):
            kv = kv_gib(candidate, length, parallel)
            total = weight + kv
            used = length
            if total <= budget + 1e-9:
                fitted = True
                break
        if not fitted:
            reasons.append(f"needs about {total:.1f} GB and this computer has {budget:.1f} GB usable for the model")
    if hardware.disk_free_gb < weight + DISK_MARGIN_GB:
        reasons.append(f"needs about {weight + DISK_MARGIN_GB:.1f} GB of free disk")
    return reasons, total, kv, weight, used


def _why(candidate: Candidate, engine: str, users: int, total: float, vision: bool, runtime_context: int = TARGET_CONTEXT) -> str:
    bits = [
        f"{candidate.params_b:g}B",
        f"{max(1, int(runtime_context)) // 1000}k context for RAG",
        "tool calling",
    ]
    if candidate.code:
        bits.append("code")
    if candidate.instruct:
        bits.append("instruction following for reports and markdown")
    if candidate.vision:
        bits.append("vision for scanned pages")
    if engine == "ollama" and (candidate.ollama_quant or "Q4_K_M") == "Q8_0":
        runtime = "Ollama GGUF Q8_0"
    elif engine == "ollama":
        runtime = "Ollama GGUF 4-bit"
    else:
        runtime = f"vLLM {candidate.vllm_quant.upper()} 4-bit"
    if engine == "both":
        runtime = "Ollama and vLLM"
    extra = ""
    if engine == "vllm" and users >= 4:
        extra = " vLLM is the better fit for this many simultaneous users."
    if engine == "ollama" and int(runtime_context) < TARGET_CONTEXT:
        extra += " The context is shortened so the model file fits this graphics card."
    if vision and candidate.vision:
        extra += " It can read scanned documents."
    if engine == "ollama":
        size = f" About {total:.1f} GB for the model file and one active reply."
    else:
        size = f" About {total:.1f} GB for weights and KV cache at {users} simultaneous users."
    return f"{runtime}. " + ", ".join(bits) + size + extra


def rank(
    hardware: Hardware,
    *,
    users: int = 4,
    vision: bool = False,
    context: int = TARGET_CONTEXT,
    engine: str | None = None,
    catalog: tuple[Candidate, ...] | list[Candidate] = CATALOG,
    us_only: bool = False,
) -> dict:
    users = max(1, int(users))
    context = max(1, int(context))
    requested = (engine or "").lower() or None
    if requested not in {None, "ollama", "vllm", "both"}:
        raise ValueError("engine must be ollama, vllm, or both")
    cpu_only = not hardware.gpus
    if cpu_only and requested in {"vllm", "both"}:
        requested = "ollama"

    fits: list[dict] = []
    rejected: list[dict] = []

    def consider(candidate: Candidate, runtime: str) -> None:
        reasons, total, kv, weight, used = _eval_engine(candidate, hardware, runtime, users, context, vision)
        row = {
            "id": candidate.id,
            "engine": runtime,
            "params_b": candidate.params_b,
            "context": candidate.context,
            "tools": candidate.tools,
            "instruct": candidate.instruct,
            "code": candidate.code,
            "vision": candidate.vision,
            "weight_gb": round(weight, 2),
            "kv_gb": round(kv, 2),
            "total_gb": round(total, 2),
            "vllm_repo": candidate.vllm_repo,
            "vllm_quant": candidate.vllm_quant or "awq",
            "ollama_tag": candidate.ollama_tag,
            "tensor_parallel": len(hardware.pool) or 1,
            "quality": candidate.quality,
            "runtime_context": used,
        }
        if reasons:
            row["reason"] = "; ".join(reasons)
            rejected.append(row)
            return
        row["why"] = _why(candidate, runtime, users, total, vision, used)
        _attach_tradeoff(row)
        runtime_label = {"ollama": "Ollama", "vllm": "vLLM", "both": "Ollama and vLLM"}[runtime]
        row["label"] = f"{candidate.id} on {runtime_label} — {candidate.params_b:g}B, about {total:.1f} GB"
        fits.append(row)

    for candidate in catalog:
        if us_only and not us_company(candidate):
            rejected.append(
                {
                    "id": candidate.id,
                    "engine": requested or "",
                    "reason": "US-only is on and the maker is not a US company.",
                }
            )
            continue
        if requested == "both":
            left, _, _, _, _ = _eval_engine(candidate, hardware, "ollama", users, context, vision)
            right, total, kv, weight, used = _eval_engine(candidate, hardware, "vllm", users, context, vision)
            reasons = list(dict.fromkeys([*left, *right]))
            row = {
                "id": candidate.id,
                "engine": "both",
                "params_b": candidate.params_b,
                "context": candidate.context,
                "tools": candidate.tools,
                "instruct": candidate.instruct,
                "code": candidate.code,
                "vision": candidate.vision,
                "weight_gb": round(max(candidate.ollama_gb, candidate.vllm_gb), 2),
                "kv_gb": round(kv, 2),
                "total_gb": round(total, 2),
                "vllm_repo": candidate.vllm_repo,
                "vllm_quant": candidate.vllm_quant or "awq",
                "ollama_tag": candidate.ollama_tag,
                "tensor_parallel": len(hardware.pool) or 1,
                "quality": candidate.quality,
            }
            if reasons or not candidate.ollama_tag or not candidate.vllm_repo:
                if not candidate.ollama_tag:
                    reasons.append("no GGUF tag")
                if not candidate.vllm_repo:
                    reasons.append("no AWQ or GPTQ weights")
                row["reason"] = "; ".join(dict.fromkeys(reasons))
                rejected.append(row)
            else:
                row["runtime_context"] = used
                row["why"] = _why(candidate, "both", users, max(total, weight + kv), vision, used)
                _attach_tradeoff(row)
                row["label"] = f"{candidate.id} on Ollama and vLLM — {candidate.params_b:g}B"
                fits.append(row)
            continue
        runtimes = [requested] if requested else ["ollama", "vllm"]
        for runtime in runtimes:
            consider(candidate, runtime)

    def sort_key(row: dict) -> tuple:
        # Several people prefer vLLM when it can hold a 7B-class model.
        # A 3B vLLM model must not hide an 8B Ollama file that fits the card.
        serious_vllm = users >= 4 and row["engine"] == "vllm" and row["params_b"] >= 7
        prefer_vllm = 1 if serious_vllm else 0
        vision_rank = 1 if (vision or not row["vision"]) else 0
        return (prefer_vllm, row["params_b"], vision_rank, row["quality"], -row["total_gb"])

    fits.sort(key=sort_key, reverse=True)
    recommended = fits[0] if fits else None
    alternatives = fits[1:6]
    embed, reranker, hybrid = auxiliaries(hardware, us_only=us_only)
    if recommended is None:
        empty = "No catalog model fits this computer with tool calling and a 32k context."
        if requested == "vllm":
            empty = "No vLLM model fits. " + (_vllm_gpu_ok(hardware)[1] or "The AWQ weights plus KV cache are larger than the GPU.")
        elif requested == "both":
            empty = "No model fits in both Ollama and vLLM on this computer. Pick one engine."
        elif not hardware.pool and any("too slow" in (row.get("reason") or "") for row in rejected):
            cap = _cpu_param_cap(hardware.cpu_cores)
            empty = (
                f"No catalog model fits this CPU. This computer has {hardware.cpu_cores} cores, "
                f"so the limit is {cap:g}B. Pick a smaller model, or allow more cores."
            )
        note = empty
    else:
        note = "Recommended for this computer: " + recommended["id"] + ". " + recommended["why"]
    return {
        "recommended": recommended,
        "alternatives": alternatives,
        "fits": fits,
        "choices": fits[:6],
        "rejected": rejected,
        "embed_model": embed,
        "reranker": reranker,
        "hybrid_search": hybrid,
        "engine": recommended["engine"] if recommended else (requested or "ollama"),
        "note": note,
        "concurrency_note": CONCURRENCY_NOTE,
        "concurrent_users": users,
        "empty_reason": note if recommended is None else "",
        "cpu_only": cpu_only,
        "vllm_warning": VLLM_CPU_WARNING if cpu_only else "",
        "docling_image": "cpu" if cpu_only else "gpu",
        "docling_note": CPU_DOCLING_NOTE if cpu_only else GPU_DOCLING_NOTE,
        "speed_note": cpu_speed_note(float(recommended["params_b"]), hardware.cpu_cores) if cpu_only and recommended else "",
    }


def auxiliaries(hardware: Hardware, *, us_only: bool = False) -> tuple[str, str, bool]:
    tight_cpu = not hardware.pool and hardware.ram_gb < 12
    # all-minilm is UKP Lab in Germany. US-only stays on the pinned US embedder.
    embed = "nomic-embed-text" if us_only or not tight_cpu else "all-minilm"
    if hardware.vram_gb >= 24 or hardware.ram_gb >= 32:
        hybrid = hardware.vram_gb >= 24 or hardware.ram_gb >= 64
        return embed, GRANITE_RERANKER, hybrid
    return embed, "", False


def mapped_model_id(model_id: str, engine: str, catalog=CATALOG) -> str:
    """Keep the same family when the engine changes. Empty means re-rank."""
    found = find_candidate(model_id, catalog)
    if found is None:
        return model_id
    if engine == "ollama" and found.ollama_tag:
        return found.ollama_tag
    if engine == "vllm" and found.vllm_repo:
        return found.id
    if engine == "both" and found.ollama_tag and found.vllm_repo:
        return found.id
    return ""


def tensor_split(tensor_parallel: int, gpu_count: int) -> int:
    """Cards that share the main weights. The plan's tensor parallel wins."""
    try:
        width = int(tensor_parallel or 0)
    except (TypeError, ValueError):
        width = 0
    if width < 1:
        width = int(gpu_count or 1)
    return max(1, width)


def _fit_small_cpu_roles(roles: dict, hardware: Hardware, catalog, *, allow_unfit: bool, planned_id: str) -> dict:
    """On a 2-core CPU, resize main and fast so they fit the speed gate.

    An explicit non-US id is left alone so the env builder can refuse it.
    Embed, rerank, vision, guard, and speech are not resized.
    """
    updated = {str(key): str(value) for key, value in roles.items()}
    if allow_unfit or hardware.pool or int(hardware.cpu_cores) > 2:
        return updated
    cap = _cpu_param_cap(hardware.cpu_cores)
    planned = find_candidate(planned_id, catalog)
    if planned is None or planned.params_b > cap + 1e-9:
        return updated
    for role in ("main", "fast"):
        item = find_candidate(updated.get(role, ""), catalog)
        if item is None:
            continue
        too_big = item.params_b > cap + 1e-9
        not_main_role = "main" not in item.roles
        if not (too_big or not_main_role):
            continue
        if not us_company(item):
            if us_company(planned):
                continue
            updated[role] = planned.id
            continue
        if not us_company(planned):
            continue
        updated[role] = planned.id
    return updated


def _cpu_default_ok(item: Candidate | None, hardware: Hardware, us_only: bool) -> bool:
    if item is None or item.non_commercial:
        return False
    if us_only and not us_company(item):
        return False
    if not hardware.gpus and item.params_b > _cpu_param_cap(hardware.cpu_cores) + 1e-9:
        return False
    return True


def _model_fits_machine(item: Candidate, hardware: Hardware) -> bool:
    """CPU parameter cap, or the file size against GPU memory when a card is present."""
    if not hardware.pool and item.params_b > _cpu_param_cap(hardware.cpu_cores) + 1e-9:
        return False
    engine = "vllm" if hardware.pool else "ollama"
    return resident_memory(item.id) <= _budget(hardware, engine) + 1e-9


def _fit_side_roles(roles: dict, hardware: Hardware, catalog, *, us_only: bool) -> tuple[dict, list[str]]:
    """Drop chat side roles that are over this computer's CPU or memory cap.

    A fitting catalog model for that role replaces one that is too big. When
    none fits, the role is left empty so no alias is published. An explicit
    model from outside the United States is left in place when US-only is on,
    so the env builder can refuse it.
    """
    updated = {str(key): str(value) for key, value in roles.items()}
    notes: list[str] = []
    search = MODEL_CATALOG if catalog is CATALOG else catalog
    for role in ("fast", "task", "vision", "code", "help"):
        current_id = str(updated.get(role) or "").strip()
        if not current_id:
            continue
        item = find_candidate(current_id, search) or find_candidate(current_id)
        if item is None:
            continue
        if us_only and not us_company(item):
            continue
        if _model_fits_machine(item, hardware):
            continue
        fitting = [
            candidate
            for candidate in search
            if role in candidate.roles and (not us_only or us_company(candidate)) and _model_fits_machine(candidate, hardware)
        ]
        if not fitting and role == "task":
            for donor_role in ("fast", "main"):
                donor_id = str(updated.get(donor_role) or "").strip()
                donor = find_candidate(donor_id, search) or find_candidate(donor_id)
                if donor is None or not _model_fits_machine(donor, hardware):
                    continue
                if us_only and not us_company(donor):
                    continue
                updated["task"] = donor.id
                fitting = [donor]
                break
        if fitting:
            best = max(fitting, key=lambda candidate: (1 if us_company(candidate) else 0, candidate.quality, candidate.params_b))
            updated[role] = best.id
            continue
        updated[role] = ""
        notes.append(
            f"{role} ({current_id}) is over this computer's limit, and no catalog model for that role fits. "
            f"wingman-{role} is not published."
        )
    return updated, notes


def _same_model(left: str, right: str) -> bool:
    if left == right:
        return True
    first = find_candidate(left)
    second = find_candidate(right)
    return first is not None and second is not None and first.id == second.id


def _prefer_us_defaults(answers: dict) -> bool:
    """No preset and no explicit role map. A US model is used when one fits."""
    if str((answers or {}).get("preset") or "").strip():
        return False
    if (answers or {}).get("role_map"):
        return False
    return True


def us_preferring_role_map(hardware: Hardware, *, us_only: bool = False, catalog=None) -> dict[str, str]:
    """Start from the preset-free map and replace a non-US model when a US one fits.

    A US model that is too big for this computer stays in the map. The side-role
    fitter decides whether to publish it. A non-US model stays when nothing made
    in the United States fits that role.
    """
    search = MODEL_CATALOG if catalog in (None, CATALOG) else catalog
    roles = default_role_map(us_only=us_only)
    for role in ROLES:
        current = find_candidate(roles.get(role, ""), search) or find_candidate(roles.get(role, ""))
        if current is None or us_company(current):
            continue
        fitting = [
            candidate
            for candidate in search
            if role in candidate.roles and us_company(candidate) and _model_fits_machine(candidate, hardware)
        ]
        if not fitting:
            continue
        roles[role] = max(fitting, key=lambda candidate: (candidate.quality, candidate.params_b)).id
    return roles


def apply_preset_roles(answers: dict) -> dict:
    """Fill a preset's role map. An explicit model and an explicit US-only switch stay."""
    prepared = dict(answers or {})
    explicit = parse_flag(prepared.get("us_only")) if "us_only" in prepared else False
    preset_name = str(prepared.get("preset") or "")
    if preset_name in ROLE_PRESETS:
        chosen = role_preset(preset_name)
        us_only = chosen["us_only"] or explicit
        base = default_role_map(us_only=True) if us_only else dict(chosen["roles"])
        given = {key: value for key, value in (prepared.get("role_map") or {}).items() if value}
        prepared["role_map"] = {**base, **given}
        prepared["us_only"] = us_only
        if prepared.get("model") and "main" not in given:
            prepared["role_map"]["main"] = prepared["model"]
        elif not prepared.get("model"):
            prepared["model"] = prepared["role_map"]["main"]
    elif "us_only" in prepared:
        prepared["us_only"] = explicit
    return prepared


def plan_install(hardware: Hardware, answers: dict, catalog=CATALOG) -> dict:
    """Resolve the chat model, engine, and side models for one install."""
    users = max(1, int(answers.get("concurrent_users") or 4))
    vision = bool(answers.get("vision"))
    engine = (answers.get("engine") or "").lower() or None
    if engine not in {None, "ollama", "vllm", "both"}:
        raise ValueError("engine must be ollama, vllm, or both")
    us_only = parse_flag(answers.get("us_only"))
    report = rank(hardware, users=users, vision=vision, engine=engine, catalog=catalog, us_only=us_only)
    prefer_us = _prefer_us_defaults(answers)
    role_main = str((answers.get("role_map") or {}).get("main") or "").strip()
    model_request = str(answers.get("model") or "").strip()
    if model_request and role_main and not _same_model(model_request, role_main):
        raise ValueError("The main role and the chat model must be the same model.")
    requested = model_request or role_main
    allow_unfit = bool(answers.get("allow_unfit"))
    warning = ""
    if not requested:
        chosen = report["recommended"]
        if prefer_us:
            for row in report.get("fits") or []:
                item = find_candidate(row.get("id"), catalog)
                if item is not None and us_company(item):
                    chosen = row
                    break
        if not chosen:
            raise ValueError(report["empty_reason"])
    else:
        chosen = next((row for row in report["choices"] if row["id"] == requested or row["ollama_tag"] == requested), None)
        if chosen is None:
            found = find_candidate(requested, catalog)
            if us_only and found is not None and not us_company(found):
                raise ValueError(
                    f"{requested} is from a maker outside the United States, and US-only is on. Pick a US-maker model."
                )
            if found is not None and not found.tools:
                raise ValueError(f"{requested} cannot be installed: it does not support tool calling.")
            if found is not None and found.context < MIN_CONTEXT:
                raise ValueError(f"{requested} cannot be installed: RAG needs at least {MIN_CONTEXT} tokens of context.")
            if found is not None and vision and not found.vision and not allow_unfit:
                raise ValueError(f"{requested} cannot read scanned documents. Pick a vision model, or clear that option.")
            runtime = engine or "ollama"
            if runtime == "both":
                check_engines = ("ollama", "vllm")
            else:
                check_engines = (runtime,)
            reasons: list[str] = []
            if found is not None:
                for runtime_name in check_engines:
                    reasons.extend(_eval_engine(found, hardware, runtime_name, users, TARGET_CONTEXT, vision)[0])
            if found is None and not allow_unfit:
                raise ValueError(
                    f"{requested} is not in the capability catalog, so tool calling cannot be confirmed. "
                    f"Run: sudo wingman models install {requested}"
                )
            speed_bound = (
                not hardware.pool
                and hardware.cpu_cores <= 2
                and any("too slow" in reason for reason in reasons)
            )
            recommended = report.get("recommended")
            rec_item = find_candidate(recommended["id"], catalog) if recommended else None
            us_to_foreign = found is not None and us_company(found) and (rec_item is None or not us_company(rec_item))
            if speed_bound and not allow_unfit and recommended and not us_to_foreign:
                chosen = recommended
                warning = (
                    f"{requested} does not fit this CPU. "
                    + " ".join(dict.fromkeys(reasons))
                    + f" Using {chosen['id']}."
                ).strip()
            elif speed_bound and not allow_unfit and us_to_foreign:
                raise ValueError(f"{requested} does not fit. " + "; ".join(dict.fromkeys(reasons)))
            elif reasons and not allow_unfit:
                raise ValueError(f"{requested} does not fit. " + "; ".join(dict.fromkeys(reasons)))
            elif found is None:
                warning = (
                    f"{requested} is not in the capability catalog. "
                    "The self-test will warn if tool calling, JSON, document generation, or a cited answer fails."
                )
                chosen = {
                    "id": requested,
                    "engine": engine or "ollama",
                    "ollama_tag": requested,
                    "vllm_repo": requested if "/" in requested else "",
                    "vllm_quant": "awq",
                    "tensor_parallel": len(hardware.pool) or 1,
                    "why": warning,
                }
            elif found is not None:
                warning = f"{requested} is outside the fit estimate. " + "; ".join(dict.fromkeys(reasons))
                chosen = {
                    "id": found.id,
                    "engine": engine or "ollama",
                    "ollama_tag": found.ollama_tag,
                    "vllm_repo": found.vllm_repo,
                    "vllm_quant": found.vllm_quant or "awq",
                    "tensor_parallel": len(hardware.pool) or 1,
                    "why": found.id,
                }
    selected_engine = engine or chosen["engine"]
    if not hardware.gpus and selected_engine in {"vllm", "both"}:
        selected_engine = "ollama"
        warning = (warning + " " + VLLM_CPU_WARNING).strip()
    if selected_engine == "both" and chosen["engine"] != "both" and not allow_unfit and not requested:
        raise ValueError(report["empty_reason"])
    friendly = chosen.get("ollama_tag") or chosen["id"]
    if selected_engine == "vllm":
        default_model = friendly
        vllm_served = friendly
    elif selected_engine == "both":
        vllm_served = f"vllm-{friendly}"
        default_model = vllm_served if users >= 4 else friendly
    else:
        selected_engine = "ollama"
        default_model = friendly
        vllm_served = friendly
    embed = answers.get("embed_model") or report["embed_model"]
    reranker = report["reranker"]
    if "hybrid_search" in answers:
        hybrid = bool(answers.get("hybrid_search"))
    else:
        hybrid = bool(report["hybrid_search"])
    plan = {
        "model": friendly,
        "default_model": default_model,
        "engine": selected_engine,
        "ollama_model": friendly if chosen.get("ollama_tag") else "",
        "vllm_model": chosen.get("vllm_repo") or "",
        "vllm_revision": "",
        "vllm_quant": chosen.get("vllm_quant") or "awq",
        "vllm_served_name": vllm_served,
        "tensor_parallel": int(chosen.get("tensor_parallel") or len(hardware.pool) or 1),
        "embed_model": embed,
        "reranker": reranker,
        "hybrid_search": hybrid,
        "context": TARGET_CONTEXT,
        "concurrent_users": users,
        "vision": vision,
        "model_why": chosen.get("why") or "",
    }
    repo = plan["vllm_model"]
    if selected_engine in {"vllm", "both"}:
        plan["vllm_revision"] = vllm_revision(repo)
    elif repo in VLLM_REVISIONS:
        plan["vllm_revision"] = VLLM_REVISIONS[repo]
    if warning:
        plan["model_warning"] = warning
    if prefer_us:
        roles = us_preferring_role_map(hardware, us_only=us_only, catalog=catalog)
    else:
        roles = default_role_map(us_only=us_only)
        if answers.get("role_map"):
            roles.update({str(key): str(value) for key, value in answers["role_map"].items() if value})
        roles.setdefault("task", "qwen2.5:0.5b")
    if not hardware.pool and hardware.cpu_cores <= 2:
        roles = _fit_small_cpu_roles(
            roles,
            hardware,
            catalog,
            allow_unfit=allow_unfit,
            planned_id=str(chosen.get("id") or friendly),
        )
    role_notes: list[str] = []
    if not allow_unfit:
        roles, role_notes = _fit_side_roles(roles, hardware, catalog, us_only=us_only)
    # Fill wingman-main from the planned chat model only when the caller did
    # not name a main. An explicit main already went through the request path.
    if not role_main:
        roles["main"] = plan["model"]
    if role_notes:
        plan["role_notes"] = role_notes
    residents = [("main", float(chosen.get("weight_gb") or resident_memory(str(plan["model"]))))]
    main_ids = {plan["model"], roles["main"]}
    for role in ("embed", "rerank", "task", "fast"):
        if role == "fast":
            chosen_id = roles.get("fast") or ""
            if not chosen_id or chosen_id in main_ids:
                continue
        else:
            chosen_id = embed if role == "embed" else reranker if role == "rerank" else roles["task"]
            if role == "rerank" and not hybrid:
                continue
        if chosen_id:
            residents.append((role, resident_memory(str(chosen_id))))
    if selected_engine == "both":
        ollama_id = plan["ollama_model"] or plan["model"]
        if ollama_id:
            residents.append(("ollama-main", resident_memory(str(ollama_id))))
    # One card, not the sum. A main model split across tensor_parallel cards counts
    # weight/N on each card. The ranker already allowed the whole file against the
    # summed cards (43.2 GB on 2x24). A model that is not split stays whole.
    cards = tensor_split(plan["tensor_parallel"], len(hardware.pool) if hardware.pool else 1)
    counted: list[tuple[str, float]] = []
    for role, size in residents:
        share = float(size)
        if role == "main" and cards > 1:
            share = share / cards
        counted.append((role, share))
    total = min(gpu.vram_gb for gpu in hardware.pool) if hardware.pool else hardware.ram_gb
    budget = memory_budget(total, counted)
    if not budget["fits"] and not allow_unfit:
        raise ValueError(
            f"The resident models need {budget['used_gb']} GB and this computer allows "
            f"{budget['usable_gb']} GB after a 10% reserve."
        )
    plan["task_model"] = roles["task"]
    plan["task_alias"] = alias_for("task")
    plan["role_map"] = roles
    plan["vllm_gpu_share"] = budget["vllm_gpu_share"]
    plan["memory_budget"] = budget
    plan["memory_residents"] = [name for name, _size in residents]
    return plan


def role_preview(hardware: Hardware, answers: dict) -> list[dict]:
    """The role map an install will pull, with the maker and country of each model."""
    prepared = apply_preset_roles(dict(answers or {}))
    plan = plan_install(hardware, prepared)
    rows = []
    for role in ROLES:
        model_id = str((plan.get("role_map") or {}).get(role) or "")
        item = find_candidate(model_id) if model_id else None
        country = country_name(item.hq_country) if item else ""
        foreign = bool(item and item.hq_country and not us_company(item))
        rows.append(
            {
                "role": role,
                "model": model_id,
                "maker": item.maker if item else "",
                "country": country,
                "hq_country": item.hq_country if item else "",
                "origin": f"Made in {country}" if foreign else "",
            }
        )
    return rows


def hardware_from_json(payload: dict) -> Hardware:
    gpus = tuple(
        Gpu(str(item.get("name") or "GPU"), float(item.get("vram_gb") or 0), float(item.get("compute_capability") or 0))
        for item in payload.get("gpus") or []
    )
    return Hardware(
        ram_gb=float(payload.get("ram_gb") or 0),
        cpu_cores=int(payload.get("cpu_cores") or 1),
        disk_free_gb=float(payload.get("disk_free_gb") or 0),
        gpus=gpus,
    )


def detect_hardware() -> Hardware:
    override = env_get("WINGMAN_HARDWARE_JSON", "").strip()
    if override:
        return hardware_from_json(json.loads(override))
    ram_kb = 0
    meminfo = "/proc/meminfo"
    if os.path.exists(meminfo):
        with open(meminfo, encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    ram_kb = int(line.split()[1])
                    break
    ram_gb = round(ram_kb / 1024 / 1024, 1)
    cores = os.cpu_count() or 1
    disk_path = "/var/lib/docker" if os.path.isdir("/var/lib/docker") else "/"
    try:
        disk_free = round(shutil.disk_usage(disk_path).free / (1024**3), 1)
    except OSError:
        disk_free = 0.0
    gpus: list[Gpu] = []
    if shutil.which("nvidia-smi"):
        try:
            import subprocess

            out = subprocess.check_output(
                ["nvidia-smi", "--query-gpu=name,memory.total,compute_cap", "--format=csv,noheader"],
                text=True,
                timeout=15,
            ).strip()
            for line in out.splitlines():
                parts = [part.strip() for part in line.split(",")]
                if len(parts) < 2:
                    continue
                vram = round(float(parts[1].split()[0]) / 1024, 1)
                cc = float(parts[2]) if len(parts) > 2 and parts[2] not in {"", "[N/A]"} else 0.0
                gpus.append(Gpu(parts[0], vram, cc))
        except (OSError, subprocess.SubprocessError, ValueError):
            gpus = []
    gpus = [gpu for gpu in gpus if gpu.vram_gb > 0]
    return Hardware(ram_gb, cores, disk_free, tuple(gpus))


def gpu_label(hardware: Hardware) -> str:
    if not hardware.gpus:
        return ""
    if len(hardware.gpus) == 1:
        gpu = hardware.gpus[0]
        cc = f", compute {gpu.compute_capability:g}" if gpu.compute_capability else ""
        return f"{gpu.name} ({gpu.vram_gb:g} GB{cc})"
    names = sorted({gpu.name for gpu in hardware.gpus})
    label = names[0] if len(names) == 1 else "NVIDIA GPUs"
    return f"{len(hardware.gpus)}x {label} ({hardware.vram_gb:g} GB total)"


def describe(hardware: Hardware, *, users: int = 4, vision: bool = False, engine: str | None = None, catalog=CATALOG) -> dict:
    report = rank(hardware, users=users, vision=vision, engine=engine, catalog=catalog)
    recommended = report["recommended"]
    return {
        "ram_gb": hardware.ram_gb,
        "cpu_cores": hardware.cpu_cores,
        "disk_free_gb": hardware.disk_free_gb,
        "gpus": [
            {"name": gpu.name, "vram_gb": gpu.vram_gb, "compute_capability": gpu.compute_capability}
            for gpu in hardware.gpus
        ],
        "gpu_count": len(hardware.gpus),
        "gpu_name": hardware.gpus[0].name if hardware.gpus else "",
        "gpu_vram_gb": hardware.vram_gb,
        "gpu_label": gpu_label(hardware),
        "cpu_only": not hardware.gpus,
        "recommended_model": recommended["id"] if recommended else "",
        "engine": report["engine"],
        "note": report["note"],
        "concurrency_note": CONCURRENCY_NOTE,
        "choices": report["choices"],
        "alternatives": report["alternatives"],
        "embed_model": report["embed_model"],
        "reranker": report["reranker"],
        "hybrid_search": report["hybrid_search"],
        "concurrent_users": users,
        "rejected_count": len(report["rejected"]),
        "rejected": rejection_notes(report),
        "cpu_only": report.get("cpu_only", False),
        "vllm_warning": report.get("vllm_warning") or "",
        "docling_image": report.get("docling_image") or "",
        "docling_note": report.get("docling_note") or "",
        "speed_note": report.get("speed_note") or "",
    }


def rejection_notes(report: dict, limit: int = 5) -> list[dict[str, str]]:
    """A short list of models that were turned away, one line each."""
    preferred = report.get("engine") or ""
    rows = sorted(
        report.get("rejected") or [],
        key=lambda row: (row.get("engine") != preferred, -float(row.get("params_b") or 0)),
    )
    notes = []
    seen: set[str] = set()
    for row in rows:
        if row["id"] in seen:
            continue
        seen.add(row["id"])
        notes.append({"id": row["id"], "engine": row.get("engine") or "", "reason": row.get("reason") or ""})
        if len(notes) >= limit:
            break
    return notes


def format_report(report: dict) -> str:
    lines = [CONCURRENCY_NOTE, ""]
    recommended = report.get("recommended")
    if not recommended:
        lines.append(report.get("note") or report.get("empty_reason") or "No model fits.")
    else:
        lines.append(f"Recommended: {recommended['id']} ({recommended['engine']})")
        lines.append(recommended.get("why") or "")
    if report.get("vllm_warning"):
        lines.append(report["vllm_warning"])
    if report.get("speed_note"):
        lines.append(report["speed_note"])
    if report.get("docling_note"):
        lines.append(report["docling_note"])
    if report.get("alternatives"):
        lines.append("")
        lines.append("Alternatives:")
        for row in report["alternatives"]:
            lines.append(f"- {row['label']}: {row['why']}")
    lines.append("")
    lines.append(f"Embedding model: {report.get('embed_model') or 'nomic-embed-text'}")
    if report.get("reranker"):
        hybrid = "Hybrid search can be turned on." if report.get("hybrid_search") else "Listed only; hybrid search stays off on a machine this size."
        lines.append(f"Reranker: {report['reranker']}. {hybrid}")
    else:
        lines.append("Reranker: none. This machine is too small to keep one loaded beside the chat model.")
    notes = rejection_notes(report)
    if notes:
        lines.append("")
        lines.append("Not suggested:")
        for row in notes:
            engine = f" ({row['engine']})" if row.get("engine") else ""
            lines.append(f"- {row['id']}{engine}: {row['reason']}")
    shown = {row["id"] for row in notes}
    missing_tools = [
        row
        for row in report.get("rejected") or []
        if "no tool calling" in row.get("reason", "") and row.get("id") not in shown
    ]
    if missing_tools:
        lines.append("")
        lines.append("Rejected for missing tool calling:")
        for row in missing_tools[:5]:
            lines.append(f"- {row['id']}: {row['reason']}")
    return "\n".join(lines).rstrip() + "\n"


def fetch_text(url: str, timeout: float = 8) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "wingman-catalog"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def refresh_catalog(catalog, fetch=fetch_text, timeout: float = 8) -> list[Candidate]:
    """Confirm published tags and replace vLLM weight with the Hugging Face size.

    A page that does not contain any tag we already know is treated as a parse
    miss and the built-in rows are kept. A page that lists some of our tags
    drops the ones that are absent.
    """
    families: dict[str, set[str] | None] = {}
    for candidate in catalog:
        if candidate.family in families or not candidate.ollama_tag:
            continue
        url = f"https://ollama.com/library/{candidate.family}/tags"
        try:
            html = fetch(url, timeout)
        except Exception:
            families[candidate.family] = None
            continue
        found = set(OLLAMA_TAG_RE.findall(html))
        known = {item.ollama_tag for item in catalog if item.family == candidate.family}
        families[candidate.family] = found if found & known else None

    updated: list[Candidate] = []
    for candidate in catalog:
        tags = families.get(candidate.family)
        if tags is not None and candidate.ollama_tag and candidate.ollama_tag not in tags:
            continue
        vllm_gb = candidate.vllm_gb
        if candidate.vllm_repo:
            try:
                payload = json.loads(fetch(f"https://huggingface.co/api/models/{candidate.vllm_repo}", timeout))
                total = (payload.get("safetensors") or {}).get("total")
                if total:
                    vllm_gb = round(float(total) / (1024**3), 2)
            except Exception:
                pass
        updated.append(replace(candidate, vllm_gb=vllm_gb))
    return updated


def try_refresh(catalog=CATALOG, log=None) -> list[Candidate]:
    try:
        refreshed = refresh_catalog(catalog)
    except Exception as exc:
        if log:
            log(f"Using the built-in model catalog ({exc}).")
        return list(catalog)
    if log:
        log("Checked Ollama library tags and Hugging Face weight sizes.")
    return refreshed


CANARY = "STAFF-CANARY-9421"


def probe_body(kind: str, model: str, engine: str) -> dict:
    if kind == "tool":
        body = {
            "model": model,
            "messages": [{"role": "user", "content": "What is the weather in Boston? Use the get_weather tool."}],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "description": "Weather for a city",
                        "parameters": {
                            "type": "object",
                            "properties": {"city": {"type": "string"}},
                            "required": ["city"],
                        },
                    },
                }
            ],
            "stream": False,
        }
        if engine == "ollama":
            # Qwen3 thinking defaults on. With tools, the reply is empty unless thinking is off.
            body["think"] = False
        elif engine == "vllm":
            body["reasoning_effort"] = "none"
            body["chat_template_kwargs"] = {"enable_thinking": False}
        elif engine == "webui":
            body["think"] = False
            body["reasoning_effort"] = "none"
            body["chat_template_kwargs"] = {"enable_thinking": False}
            body["params"] = {"function_calling": "native"}
    elif kind == "json":
        body = {
            "model": model,
            "messages": [{"role": "user", "content": 'Return only a JSON object {"ok": true} with no other text.'}],
            "stream": False,
        }
        if engine == "ollama":
            body["format"] = "json"
        else:
            body["response_format"] = {"type": "json_object"}
    elif kind == "doc":
        body = {
            "model": model,
            "messages": [
                {
                    "role": "user",
                    "content": "Write a short staff report in Markdown. The first line must be a heading that starts with #.",
                }
            ],
            "stream": False,
        }
    elif kind == "rag":
        body = {
            "model": model,
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "The only source is below. Answer with the office code and end the reply with Source: office-notes.\n\n"
                        f"office-notes: The staff office code is {CANARY}."
                    ),
                }
            ],
            "stream": False,
        }
    else:
        raise ValueError(f"unknown probe {kind}")
    # Qwen keeps thinking on unless asked not to. The answer then lands in the
    # thinking channel and the citation check looks at an empty reply.
    if engine == "ollama":
        body["think"] = False
    elif engine in {"vllm", "webui"}:
        body["reasoning_effort"] = "none"
        body["chat_template_kwargs"] = {"enable_thinking": False}
    return body


def _message_text(message: dict) -> str:
    """Reply text, including a thinking channel when the model left content empty."""
    if not isinstance(message, dict):
        return ""
    parts = [str(message.get("content") or "")]
    for key in ("thinking", "reasoning", "reasoning_content"):
        extra = message.get(key)
        if isinstance(extra, str) and extra.strip():
            parts.append(extra)
    return "\n".join(part for part in parts if part)


def _message(payload: dict) -> tuple[str, list]:
    if not isinstance(payload, dict):
        return str(payload), []
    if "message" in payload and "choices" not in payload:
        message = payload.get("message") or {}
        return _message_text(message), list(message.get("tool_calls") or [])
    choice = (payload.get("choices") or [{}])[0]
    message = choice.get("message") or {}
    return _message_text(message), list(message.get("tool_calls") or [])


def grade(kind: str, payload: dict) -> tuple[bool, str]:
    text, tool_calls = _message(payload)
    if kind == "tool":
        names = []
        for call in tool_calls:
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict) and fn.get("name"):
                names.append(fn["name"])
            elif isinstance(call, dict) and call.get("name"):
                names.append(call["name"])
        if names or "get_weather" in text:
            return True, "tool call present"
        if not text.strip() and not tool_calls:
            return False, "native tool calling failed: the model returned an empty response"
        return False, "native tool calling failed: the model did not call get_weather"
    if kind == "json":
        blob = text.strip()
        if not blob.startswith("{"):
            start = blob.find("{")
            end = blob.rfind("}")
            blob = blob[start : end + 1] if start >= 0 and end > start else ""
        try:
            parsed = json.loads(blob)
        except json.JSONDecodeError:
            return False, "the reply was not JSON"
        if isinstance(parsed, dict) and parsed.get("ok") is True:
            return True, "JSON ok is true"
        return False, "JSON did not contain ok: true"
    if kind == "doc":
        if text.lstrip().startswith("#"):
            return True, "markdown heading present"
        return False, "the report did not start with a markdown heading"
    if kind == "rag":
        has_code = CANARY in text
        has_cite = "Source:" in text
        if has_code and has_cite:
            return True, "cited the office code"
        shown = text.strip() or "(empty reply)"
        return False, (
            "the reply missed the office code or the citation. "
            f"office code={'present' if has_code else 'missing'}. "
            f"citation={'present' if has_cite else 'missing'}. "
            f"reply: {shown}"
        )
    raise ValueError(f"unknown probe {kind}")


PROBE_ORDER = ("tool", "json", "doc", "rag")


def run_capability_suite(chat) -> list[dict]:
    """`chat(kind, body) -> response dict`. Failures are warnings, not exceptions."""
    results = []
    for kind in PROBE_ORDER:
        try:
            payload = chat(kind)
        except Exception as exc:
            results.append({"name": kind, "ok": False, "detail": str(exc)})
            continue
        ok, detail = grade(kind, payload)
        results.append({"name": kind, "ok": ok, "detail": detail})
    return results


def catalog_entry(tag: str, catalog=CATALOG):
    for item in catalog:
        if item.ollama_tag == tag or item.id == tag:
            return item
    return None


def engine_status_lines(env: dict) -> list[str]:
    engine = env.get("WINGMAN_ENGINE") or "ollama"
    lines = [
        f"Engine: {engine}",
        f"Chat model: {env.get('WINGMAN_MODEL', '')}",
        f"Ollama model: {env.get('WINGMAN_OLLAMA_MODEL', '')}",
        f"vLLM model: {env.get('VLLM_MODEL', '')}",
        f"vLLM quantization: {env.get('VLLM_QUANTIZATION', '')}",
        f"Open WebUI Ollama API: {env.get('ENABLE_OLLAMA_API', '')}",
        f"Open WebUI OpenAI API: {env.get('ENABLE_OPENAI_API', '')}",
        f"OpenAI-compatible base: {env.get('OPENAI_API_BASE_URL', '') or '(not set)'}",
        f"Embedding model: {env.get('WINGMAN_EMBED_MODEL', '')}",
        f"Reranker: {env.get('WINGMAN_RERANKER', '') or '(none)'}",
        CONCURRENCY_NOTE,
    ]
    return lines


CURATED = {
    "small-laptop": ("qwen2.5:0.5b", "qwen2.5:1.5b"),
    "cpu": ("llama3.2:3b", "qwen2.5:7b", "granite3.1-moe:1b"),
    "amd": ("llama3.2:3b", "qwen2.5:7b", "granite3.1-moe:1b"),
    "nvidia-small": ("qwen2.5:7b", "qwen2.5:14b"),
    "nvidia": ("qwen2.5:14b", "qwen2.5:32b"),
}
QUANT_METHODS = ("awq", "gptq", "bitsandbytes", "none")


def machine_profile(hardware: Hardware, *, lspci: str = "", chassis: str = "") -> dict:
    """CPU, NVIDIA, AMD, and a small laptop, from the numbers we already measure."""
    text = (lspci or "").lower()
    vendor = "none"
    if hardware.gpus or "nvidia" in text:
        vendor = "nvidia"
    elif any(word in text for word in ("radeon", "amd/ati", "advanced micro devices")):
        vendor = "amd"
    laptop_types = {"8", "9", "10", "11", "14"}
    form = "laptop" if (chassis or "").strip() in laptop_types or "laptop" in (chassis or "").lower() else "server"
    if form == "laptop" and not hardware.gpus and hardware.ram_gb < 16:
        tier = "small-laptop"
    elif vendor == "amd":
        tier = "amd"
    elif hardware.gpus and hardware.vram_gb >= 16:
        tier = "nvidia"
    elif hardware.gpus:
        tier = "nvidia-small"
    elif hardware.ram_gb < 8:
        tier = "small-laptop"
    else:
        tier = "cpu"
    parts = [f"{hardware.ram_gb:g} GB RAM", f"{hardware.cpu_cores} cores"]
    if hardware.gpus:
        parts.append(gpu_label(hardware))
    elif vendor == "amd":
        parts.append("AMD graphics, chat stays on Ollama")
    else:
        parts.append("CPU only")
    if form == "laptop":
        parts.append("laptop")
    if vendor == "amd":
        engine_line = "AMD graphics are not given a vLLM path in this package. Ollama is the engine."
    elif tier == "nvidia":
        engine_line = "NVIDIA GPU with room for a larger 4-bit model. vLLM is the usual engine."
    elif tier == "small-laptop":
        engine_line = "Small machine. A small Ollama model is the one that finishes a sentence."
    else:
        engine_line = "No NVIDIA GPU. Ollama is the engine. vLLM is not started."
    return {
        "vendor": vendor,
        "form": form,
        "tier": tier,
        "hardware_line": " · ".join(parts),
        "engine_line": engine_line,
    }


def suggest_defaults(hardware: Hardware, profile: dict | None = None, *, us_only: bool = False) -> dict:
    profile = profile or machine_profile(hardware)
    tier = profile["tier"]
    engine = "vllm" if tier == "nvidia" else "ollama"
    report = rank(hardware, users=1 if tier == "small-laptop" else 4, engine=engine, us_only=us_only)
    recommended = report.get("recommended") or {}
    model = recommended.get("id") or ""
    picked = find_candidate(model) if model else None
    if not _cpu_default_ok(picked, hardware, us_only):
        model = ""
        for model_id in CURATED.get(tier, CURATED["cpu"]):
            item = find_candidate(model_id)
            if _cpu_default_ok(item, hardware, us_only):
                model = model_id
                break
        model = model or ("granite3.1-moe:1b" if us_only else "qwen2.5:1.5b")
    if report.get("engine") in {"ollama", "vllm", "both"}:
        engine = report["engine"]
    if tier in {"cpu", "amd", "small-laptop"}:
        engine = "ollama"
    choices = []
    for model_id in CURATED.get(tier, CURATED["cpu"]):
        item = find_candidate(model_id)
        if item is None:
            continue
        size = item.ollama_gb if engine == "ollama" else (item.vllm_gb or item.ollama_gb)
        choices.append(
            {
                "id": item.id,
                "label": f"{item.id} ({size:g} GB, {item.context // 1024}k context)",
                "if_on": f"New chats use {item.id}. The weights stay on this server.",
                "if_off": "You pick a different size. A larger one is slower, and may not fit.",
                "pros": (
                    f"About {size:g} GB on disk.",
                    "Tool calling and a long enough context for documents." if item.tools and item.context >= MIN_CONTEXT else "In the tested catalog.",
                    "Apache-2.0 weights." if item.family.startswith("qwen") else "Listed with its publisher licence.",
                ),
                "cons": (
                    "A short reply on CPU can take a minute or more." if engine == "ollama" and not hardware.gpus else "Needs the GPU memory the size implies.",
                    "Not a substitute for a person checking a contract or a grade.",
                ),
            }
        )
    return {
        "tier": tier,
        "engine": engine,
        "model": model,
        "vllm_quant": "awq",
        "four_bit": True,
        "choices": choices,
        "hardware_line": profile.get("hardware_line") or "",
        "engine_line": profile.get("engine_line") or "",
        "docling_note": report.get("docling_note") or "",
        "vendor": profile.get("vendor") or "none",
    }


def licence_for(candidate: Candidate) -> str:
    if candidate.licence:
        return candidate.licence
    if candidate.family.startswith("qwen"):
        return "Apache-2.0"
    if candidate.family.startswith("llama"):
        return "Llama 3.1 Community License"
    return "see the model card"


def resolve_quant(candidate: Candidate, four_bit: bool, preference: str) -> str:
    """Which quant this catalog row can actually load. Refuses a mismatch."""
    preference = (preference or "awq").lower()
    if preference not in QUANT_METHODS:
        raise ValueError("Quantization must be awq, gptq, bitsandbytes, or none.")
    if not four_bit or preference == "none":
        raise ValueError(
            f"{candidate.id} has no pinned full-precision file. Leave 4-bit on, or paste a pinned repo that is not already quantized."
        )
    published = (candidate.vllm_quant or "").lower()
    if not candidate.vllm_repo:
        raise ValueError(f"{candidate.id} has no vLLM checkpoint. Use Ollama for this model.")
    if preference in {"awq", "gptq"} and published and preference != published:
        raise ValueError(
            f"{candidate.id} is published as {published.upper()}, not {preference.upper()}. "
            "Pick that method, or add a separate repo with a 40-character commit."
        )
    if preference == "bitsandbytes" and published in {"awq", "gptq"}:
        raise ValueError(
            f"{candidate.id} is already a {published.upper()} file. bitsandbytes is for a full checkpoint, not a second quant on top."
        )
    return preference


def accept_extra_model(repo: str, revision: str, quant: str) -> dict:
    """A Hugging Face model from an allowed publisher, pinned to a commit."""
    repo = (repo or "").strip()
    revision = (revision or "").strip().lower()
    quant = (quant or "").strip().lower()
    if not any(repo.startswith(prefix) for prefix in ALLOWED_VLLM_ORGS):
        raise ValueError("That publisher is not on the allowed list. The catalog stays the supported set.")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Paste the 40-character commit. A branch name can move.")
    if quant not in QUANT_METHODS:
        raise ValueError("Quantization must be awq, gptq, bitsandbytes, or none.")
    if quant == "none":
        note = "Full weights. This needs much more memory than a 4-bit copy."
    elif quant == "bitsandbytes":
        note = "bitsandbytes 4-bit downloads the full checkpoint and quantizes it on this server."
    else:
        note = f"Use a checkpoint that was already quantized with {quant.upper()}."
    return {"repo": repo, "revision": revision, "quant": quant, "note": note, "engine": "vllm"}


def library_rows(
    catalog=None,
    *,
    downloaded: set[str] | None = None,
    engine: str = "",
    quant: str = "",
    licence: str = "",
    max_gb: float | None = None,
    min_context: int = 0,
    origin: str = "",
    country: str = "",
    company: str = "",
    role: str = "",
    us_only: bool = False,
    fit_gb: float | None = None,
    updates: set[str] | None = None,
) -> list[dict]:
    downloaded = downloaded or set()
    rows = []
    chosen = filter_models(
        catalog if catalog is not None else MODEL_CATALOG,
        origin=origin,
        country=country,
        company=company,
        license_text=licence,
        role=role,
        us_only=us_only,
        fit_gb=fit_gb,
    )
    for item in chosen:
        licence_name = licence_for(item)
        size = item.ollama_gb or item.min_memory_gb
        item_quant = "q4_k_m"
        if item.vllm_repo:
            item_engine = "vllm" if engine == "vllm" else "ollama"
        elif item.ollama_tag:
            item_engine = "ollama"
        else:
            item_engine = "hf"
        if engine == "vllm":
            if not item.vllm_repo:
                continue
            size = item.vllm_gb or item.ollama_gb or item.min_memory_gb
            item_quant = item.vllm_quant or "awq"
            item_engine = "vllm"
        elif engine == "ollama" and not item.ollama_tag:
            continue
        elif engine == "hf" and item.ollama_tag:
            continue
        if quant and item_quant != quant and not (engine != "vllm" and quant in {"", "q4_k_m"}):
            if not (quant == item_quant or (quant == "q4_k_m" and item_engine == "ollama")):
                continue
        if max_gb is not None and size > max_gb:
            continue
        if min_context and item.context < min_context:
            continue
        present = item.id in downloaded or (item.ollama_tag and item.ollama_tag in downloaded)
        rows.append(
            {
                "id": item.id,
                "maker": item.maker,
                "hq_country": item.hq_country,
                "country": country_name(item.hq_country),
                "engine": item_engine,
                "quant": item_quant if item_engine == "vllm" else ("hf" if item_engine == "hf" else "q4_k_m"),
                "size_gb": size,
                "min_memory_gb": resident_memory(item.id),
                "context": item.context,
                "licence": licence_name,
                "license": licence_name,
                "non_commercial": bool(item.non_commercial),
                "license_note": item.license_note,
                "roles": list(item.roles),
                "downloaded": present,
                "update_available": item.id in (updates or set()),
                "vllm_repo": item.vllm_repo,
                "tools": item.tools,
                "us_company": us_company(item),
            }
        )
    return rows


def plan_model_fetch(name: str, engine: str, *, four_bit: bool = True, preference: str = "awq") -> list[str]:
    """The command that would download a catalog model. It never pushes one out."""
    item = find_candidate(name)
    if item is None:
        raise ValueError(f"{name} is not in the Wingman catalog.")
    engine = (engine or "ollama").lower()
    if engine == "vllm":
        quant = resolve_quant(item, four_bit, preference)
        return ["vllm-fetch", item.vllm_repo, quant, vllm_revision(item.vllm_repo)]
    if not item.ollama_tag:
        raise ValueError(f"{item.id} has no Ollama tag. It is verified as a Hugging Face file.")
    return ["ollama", "pull", item.ollama_tag]
