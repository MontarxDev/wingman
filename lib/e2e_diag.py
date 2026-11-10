"""Two timed probes for the e2e install. They never decide pass or fail.

Open WebUI listens on 127.0.0.1:8090 in the guard's network namespace.
Port 8080 is the guard, so a create sent there would not skip it.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

# Under a few minutes, and shorter than the host's hard stop.
PROBE_TIMEOUT = 140
PROBE_NAME = "diag-probe"
DIRECT_BASE = "http://127.0.0.1:8090"
EMBED_URL = "http://ollama-proxy:11434/api/embed"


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
    print("diag: unknown probe", flush=True)


if __name__ == "__main__":
    main()
