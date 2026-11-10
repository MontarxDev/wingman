"""E2E-only asyncio task dump.

Open WebUI runs under uvloop. py-spy shows the idle loop and the idle pool,
not the coroutine that is waiting. SIGUSR1 prints that coroutine. The handler
is installed only when WINGMAN_E2E_TASK_DUMP=1, which render_env sets for an
e2e install and never for a normal one.

signal.signal plus loop.call_soon_threadsafe works on uvloop: the signal runs
on the loop thread, and the dump itself runs on the next loop turn.
"""

from __future__ import annotations

import asyncio
import io
import os
import signal
import sys

INTERESTING = ("open_webui", "aiohttp", "sqlalchemy", "asyncpg", "psycopg")
_INSTALLED = False


def _chain(coro: object) -> list[str]:
    lines: list[str] = []
    seen: set[int] = set()
    current = coro
    while current is not None and len(lines) < 40:
        marker = id(current)
        if marker in seen:
            break
        seen.add(marker)
        code = getattr(current, "cr_code", None)
        frame = getattr(current, "cr_frame", None)
        if code is None:
            lines.append(type(current).__name__)
            break
        lineno = getattr(frame, "f_lineno", "?")
        lines.append(f"{code.co_filename}:{lineno}:{code.co_name}")
        current = getattr(current, "cr_await", None)
    return lines


def _interesting(text: str) -> bool:
    return any(token in text for token in INTERESTING)


def dump_tasks(loop=None, tasks=None) -> None:
    """Print pending tasks to stderr. Interesting stacks are printed in full."""
    if tasks is None:
        if loop is None:
            print("diag: tasks no loop", file=sys.stderr, flush=True)
            return
        try:
            tasks = list(asyncio.all_tasks(loop))
        except Exception as exc:
            print(f"diag: tasks all_tasks failed {exc}", file=sys.stderr, flush=True)
            return
    print(f"diag: tasks count {len(list(tasks))}", file=sys.stderr, flush=True)
    for task in tasks:
        try:
            name = task.get_name()
        except Exception:
            name = "?"
        try:
            coro = task.get_coro()
        except Exception:
            coro = None
        chain = _chain(coro)
        buf = io.StringIO()
        try:
            task.print_stack(file=buf, limit=None)
        except Exception as exc:
            buf.write(f"print_stack failed {exc}\n")
        stack = buf.getvalue()
        print(f"diag: tasks task {name}", file=sys.stderr, flush=True)
        if not chain:
            print("diag: tasks await no-coro", file=sys.stderr, flush=True)
        for line in chain:
            print(f"diag: tasks await {line}", file=sys.stderr, flush=True)
        if _interesting("\n".join(chain) + "\n" + stack):
            for line in stack.splitlines():
                print(f"diag: tasks stack {line}", file=sys.stderr, flush=True)


def install() -> None:
    """Arm SIGUSR1. No-op unless this process is an e2e Open WebUI."""
    global _INSTALLED
    if os.environ.get("WINGMAN_E2E_TASK_DUMP") != "1":
        return
    if _INSTALLED:
        return

    def _handler(signum, frame) -> None:
        del signum, frame
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            print("diag: tasks signal with no running loop", file=sys.stderr, flush=True)
            return
        loop.call_soon_threadsafe(dump_tasks, loop)

    try:
        signal.signal(signal.SIGUSR1, _handler)
    except Exception as exc:
        print(f"diag: tasks handler failed {exc}", file=sys.stderr, flush=True)
        return
    _INSTALLED = True
    print("diag: tasks handler installed", file=sys.stderr, flush=True)
