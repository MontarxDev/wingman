"""Wait until the guard and Open WebUI both answer before the first chat.

Working hypothesis, not a proven cause: Open WebUI can be re-running migrations
after a restart, and the guard then logs "GET /health open-webui connect
failed". These probes only record that both endpoints answered 200. They do
not retry a chat POST. A 504 from that POST is still a failure.
"""

from __future__ import annotations

import os
import time


class StackNotReady(RuntimeError):
    pass


def ready_budget() -> float:
    raw = os.environ.get("WINGMAN_E2E_READY_SECONDS", "180")
    try:
        value = float(raw)
    except ValueError:
        return 180.0
    return value if value > 0 else 180.0


def wait_for_chat_ready(
    probe,
    *,
    budget: float | None = None,
    interval: float = 2.0,
    clock=time.monotonic,
    sleep=time.sleep,
    diagnose=lambda: "",
    log=print,
) -> float:
    """Poll until guard /health and Open WebUI /health are both HTTP 200.

    ``probe`` returns ``{"guard": (status, body), "webui": (status, body)}``.
    The Open WebUI URL is the one the guard dials, ``http://127.0.0.1:8090/health``.
    """
    limit = ready_budget() if budget is None else budget
    started = clock()
    last = {"guard": (0, ""), "webui": (0, "")}
    while True:
        elapsed = clock() - started
        try:
            seen = probe()
        except Exception as exc:
            seen = {"guard": (0, str(exc)), "webui": (0, str(exc))}
        if isinstance(seen, dict):
            last = seen
        if _both_ok(last):
            log(f"Chat stack ready after {elapsed:.1f}s")
            return elapsed
        if elapsed >= limit:
            detail = diagnose() or ""
            raise StackNotReady(_timeout_text(elapsed, last, detail))
        sleep(min(interval, max(0.0, limit - elapsed)))


def guard_netns_probe(run, compose: list[str], cwd: str):
    """Probe from the guard container: its /health, then Open WebUI on :8090."""

    def probe() -> dict[str, tuple[int, str]]:
        return {
            "guard": _exec_get(run, compose, cwd, "http://127.0.0.1:8080/health"),
            "webui": _exec_get(run, compose, cwd, "http://127.0.0.1:8090/health"),
        }

    return probe


def _exec_get(run, compose: list[str], cwd: str, url: str) -> tuple[int, str]:
    script = (
        "import urllib.request\n"
        f"url={url!r}\n"
        "try:\n"
        "    response = urllib.request.urlopen(url, timeout=4)\n"
        "    print(response.status)\n"
        "    print(response.read(500).decode('utf-8', 'replace'))\n"
        "except Exception as exc:\n"
        "    print(getattr(exc, 'code', 0) or 0)\n"
        "    print(str(exc)[:500])\n"
    )
    completed = run(
        [*compose, "exec", "-T", "webui-guard", "python", "-c", script],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    text = ((completed.stdout or "") + (completed.stderr or "")).strip()
    lines = text.splitlines() or ["0", ""]
    try:
        status = int(lines[0].strip())
    except ValueError:
        status = 0
    body = "\n".join(lines[1:])[:500]
    return status, body


def _both_ok(seen: dict) -> bool:
    for name in ("guard", "webui"):
        item = seen.get(name)
        if not isinstance(item, tuple) or len(item) < 2 or item[0] != 200:
            return False
    return True


def _timeout_text(elapsed: float, seen: dict, detail: str) -> str:
    lines = [f"Chat stack was not ready after {elapsed:.1f}s."]
    for name, label in (("guard", "guard /health"), ("webui", "open-webui /health")):
        status, body = seen.get(name, (0, ""))
        lines.append(f"{label}: status {status} body {body}")
    if detail:
        lines.append(detail)
    return "\n".join(lines)
