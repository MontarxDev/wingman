"""Two timed probes for the e2e install. They never decide pass or fail.

Open WebUI listens on 127.0.0.1:8090 in the guard's network namespace.
Port 8080 is the guard, so a create sent there would not skip it.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

# The wizard InstallLog does not echo. setup.py also prints these lines to stderr,
# which is what journalctl -u wingman-setup captures.
EMBED_WARM_NOTE = (
    "diag: embed-warm: lib.embed_warm runs on an e2e install. "
    "setup.py skips it only when pull_only is set, not because WINGMAN_E2E=1. "
    "The wizard InstallLog writes the lines to /etc/wingman/install.log. "
    "setup.py also prints them to stderr so the wingman-setup journal gets them."
)
_SECRET_KEY = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|DATABASE_URL|PGVECTOR_DB_URL|JWT)", re.IGNORECASE)

# Under a few minutes, and shorter than the host's hard stop.
PROBE_TIMEOUT = 140
PROBE_NAME = "diag-probe"
DIRECT_BASE = "http://127.0.0.1:8090"
EMBED_URL = "http://ollama-proxy:11434/api/embed"
# Short on purpose. A hang must show up as timeout, not hold the e2e job.
AIO_TIMEOUT = 12


def redact_env(text: str) -> str:
    """Hide secret values. Keep GLOBAL_LOG_LEVEL and the RAG, vector, and Ollama settings."""
    kept = []
    for line in (text or "").splitlines():
        raw = line[7:] if line.startswith("export ") else line
        if "=" not in raw:
            kept.append(line)
            continue
        key, _, _value = raw.partition("=")
        if _SECRET_KEY.search(key):
            prefix = "export " if line.startswith("export ") else ""
            kept.append(f"{prefix}{key}=<redacted>")
        else:
            kept.append(line)
    return "\n".join(kept)


def scrub_secrets(text: str, secrets: list[str]) -> str:
    cleaned = text or ""
    for secret in secrets:
        if secret and len(secret) >= 6:
            cleaned = cleaned.replace(secret, "<redacted>")
    return cleaned


def embed_warm_lines(text: str) -> list[str]:
    hits = []
    for line in (text or "").splitlines():
        if "embed warm" in line.lower() or "Loading the embedding model" in line:
            hits.append(line.strip())
    return hits


def descendants(root: int, children: dict[int, list[int]]) -> list[int]:
    """Host pids under a container's init, not including the init itself."""
    found: list[int] = []
    seen: set[int] = set()
    stack = [root]
    while stack:
        pid = stack.pop()
        for child in children.get(pid, []):
            if child in seen:
                continue
            seen.add(child)
            found.append(child)
            stack.append(child)
    return found


def is_python_cmdline(text: str) -> bool:
    low = (text or "").lower()
    return "python" in low or "uvicorn" in low


def _snippet(text: str) -> str:
    flat = " ".join((text or "").split())
    return flat[:200]


def timed_post(url: str, payload: dict, headers: dict, timeout: float = PROBE_TIMEOUT) -> tuple[str, str, float]:
    """Return status, a short body, and seconds. A dead peer is 'timeout' or 'error'."""
    started = time.monotonic()
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(500).decode("utf-8", "replace")
            return str(response.status), body, time.monotonic() - started
    except urllib.error.HTTPError as exc:
        body = exc.read(500).decode("utf-8", "replace")
        return str(exc.code), body, time.monotonic() - started
    except urllib.error.URLError as exc:
        kind = "timeout" if isinstance(exc.reason, TimeoutError) else "error"
        return kind, _snippet(str(exc.reason)), time.monotonic() - started
    except TimeoutError as exc:
        return "timeout", _snippet(str(exc)), time.monotonic() - started
    except OSError as exc:
        return "error", _snippet(str(exc)), time.monotonic() - started


def _delete(base: str, ident: str, headers: dict, timeout: float) -> None:
    request = urllib.request.Request(
        f"{base}/api/v1/knowledge/{ident}/delete",
        headers=headers,
        method="DELETE",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            print(f"diag: direct knowledge/create delete -> {response.status}", flush=True)
    except urllib.error.HTTPError as exc:
        print(f"diag: direct knowledge/create delete -> {exc.code}", flush=True)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"diag: direct knowledge/create delete -> error {_snippet(str(exc))}", flush=True)


def direct_create(token: str, base: str = DIRECT_BASE, timeout: float = PROBE_TIMEOUT) -> None:
    print(f"diag: direct knowledge/create url {base}/api/v1/knowledge/create", flush=True)
    if not token:
        print("diag: direct knowledge/create -> error in 0.0s missing token", flush=True)
        return
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}
    status, body, elapsed = timed_post(
        f"{base}/api/v1/knowledge/create",
        {"name": PROBE_NAME, "description": "e2e diagnostic"},
        headers,
        timeout,
    )
    print(f"diag: direct knowledge/create -> {status} in {elapsed:.1f}s", flush=True)
    print(f"diag: direct knowledge/create body {_snippet(body)}", flush=True)
    try:
        payload = json.loads(body or "{}")
    except json.JSONDecodeError:
        payload = {}
    ident = str(payload.get("id") or "") if isinstance(payload, dict) else ""
    if ident:
        _delete(base, ident, headers, min(timeout, 30))


def aio_embed(urls: list[str], model: str, timeout: float = AIO_TIMEOUT) -> None:
    """POST /api/embed the way Open WebUI does: aiohttp, trust_env, JSON input list.

    One fresh session, then one session reused for two calls. Each call has a
    hard timeout so a close-delimited chunked body cannot stall the job.
    """
    import asyncio

    try:
        import aiohttp
    except ImportError as exc:
        print(f"diag: aio-embed import failed {exc}", flush=True)
        return
    if not model or ":latest" in model:
        print("diag: aio-embed -> error in 0.0s missing model", flush=True)
        return
    if not urls:
        print("diag: aio-embed -> error in 0.0s missing url", flush=True)
        return
    payload = {"model": model, "input": ["warm"], "truncate": True}
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    key = (os.environ.get("OLLAMA_API_KEY") or os.environ.get("RAG_OLLAMA_API_KEY") or "").strip()
    if key:
        headers["Authorization"] = f"Bearer {key}"

    def _headers(response) -> str:
        kept = []
        for name, value in response.headers.items():
            if name.lower() in {"content-type", "content-length", "transfer-encoding", "connection"}:
                kept.append(f"{name}={value}")
        return ", ".join(kept)

    async def _once(session, url: str, label: str) -> None:
        started = time.monotonic()
        try:
            async with session.post(url, headers=headers, json=payload) as response:
                raw = await response.read()
                elapsed = time.monotonic() - started
                parsed = False
                try:
                    json.loads(raw)
                    parsed = True
                except json.JSONDecodeError:
                    parsed = False
                print(
                    f"diag: aio-embed {label} {url} -> {response.status} in {elapsed:.3f}s "
                    f"bytes {len(raw)} json {parsed} complete",
                    flush=True,
                )
                print(f"diag: aio-embed headers {_headers(response)}", flush=True)
                if not parsed:
                    print(f"diag: aio-embed body {_snippet(raw[:80].decode('utf-8', 'replace'))}", flush=True)
        except TimeoutError:
            elapsed = time.monotonic() - started
            print(f"diag: aio-embed {label} {url} -> timeout in {elapsed:.3f}s", flush=True)
        except Exception as exc:
            elapsed = time.monotonic() - started
            print(
                f"diag: aio-embed {label} {url} -> error in {elapsed:.3f}s {type(exc).__name__} {_snippet(str(exc))}",
                flush=True,
            )

    async def _run() -> None:
        client_timeout = aiohttp.ClientTimeout(total=timeout)
        for url in urls:
            async with aiohttp.ClientSession(trust_env=True, timeout=client_timeout) as session:
                await _once(session, url, "oneshot")
            async with aiohttp.ClientSession(trust_env=True, timeout=client_timeout) as session:
                await _once(session, url, "keepalive-1")
                await _once(session, url, "keepalive-2")

    asyncio.run(_run())


def embed_probe(model: str, url: str = EMBED_URL, timeout: float = PROBE_TIMEOUT) -> None:
    if not model or ":latest" in model:
        print("diag: embed via ollama-proxy -> error in 0.0s missing model", flush=True)
        return
    status, body, elapsed = timed_post(url, {"model": model, "input": "warm"}, {"Content-Type": "application/json"}, timeout)
    print(f"diag: embed via ollama-proxy -> {status} in {elapsed:.1f}s", flush=True)
    print(f"diag: embed via ollama-proxy body {_snippet(body)}", flush=True)


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv if argv is None else argv)
    mode = args[1] if len(args) > 1 else ""
    if mode == "direct":
        direct_create(os.environ.get("WINGMAN_DIAG_TOKEN", "").strip())
        return
    if mode == "embed":
        embed_probe(os.environ.get("RAG_EMBEDDING_MODEL", "").strip())
        return
    if mode == "aio":
        aio_embed(args[2:], os.environ.get("RAG_EMBEDDING_MODEL", "").strip())
        return
    print("diag: unknown probe", flush=True)


if __name__ == "__main__":
    main()
