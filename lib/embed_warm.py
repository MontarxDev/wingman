"""Load the embedding model once before the first knowledge base is created.

Open WebUI does not answer POST /api/v1/knowledge/create until this call
returns. The installer runs it directly against the proxy, twice, and prints
both durations. The second line shows whether a later create is past the load.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request

URL = os.environ.get("WINGMAN_EMBED_URL", "http://ollama-proxy:11434/api/embed")
# Under the 120s ingest client. The guard allows the create itself 100s.
TIMEOUT = 100


def warm(model: str, url: str = URL, attempts: int = 2) -> None:
    for attempt in range(1, attempts + 1):
        started = time.monotonic()
        body = json.dumps({"model": model, "input": "warm"}).encode()
        request = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                response.read(64)
                status = response.status
        except Exception as exc:
            elapsed = time.monotonic() - started
            print(f"embed warm attempt {attempt} failed after {elapsed:.1f}s: {exc}", flush=True)
            raise SystemExit(1) from None
        elapsed = time.monotonic() - started
        print(f"embed warm attempt {attempt} {status} in {elapsed:.1f}s", flush=True)


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv if argv is None else argv)
    model = args[1] if len(args) > 1 else ""
    if not model or ":latest" in model:
        print("embed warm: refusing an empty or floating model tag", flush=True)
        raise SystemExit(1)
    warm(model)


if __name__ == "__main__":
    main()
