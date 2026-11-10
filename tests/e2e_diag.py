#!/usr/bin/env python3
"""Time one direct knowledge create, and dump stacks while it is stuck.

These lines are diagnostic. They do not change the later ingest assertions.
The process always exits 0.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lib.e2e_diag import (  # noqa: E402
    EMBED_WARM_NOTE,
    descendants,
    embed_warm_lines,
    is_python_cmdline,
    redact_env,
    scrub_secrets,
)
from lib.render_env import parse_env  # noqa: E402

# The create itself is killed here if Open WebUI never returns.
HARD_TIMEOUT = 150
# Stacks are taken once the direct create has already been stuck this long.
HANG_AT = 60
DUMP_GAP = 10
# Covers the 140s client timeout plus the two dumps.
PROBE_DEADLINE = 180
PYSPY = Path("/opt/wingman-e2e-venv/bin/py-spy")
ENV_PATH = Path("/etc/wingman/env")
COMPOSE = Path("/opt/wingman/compose/docker-compose.yml")
TOKEN = Path("/etc/wingman/ingest/webui-token")
INSTALL_LOG = Path("/etc/wingman/install.log")
ENV_FILE = Path("/etc/wingman/env.d/open-webui")


def _run(command: list[str], timeout: float, env: dict | None = None) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            command,
            env=env,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = ((exc.stdout or "") + (exc.stderr or "")).strip()
        return 124, (out + f"\ntimeout after {timeout:.0f}s").strip()
    except OSError as exc:
        return 127, str(exc)
    text = ((completed.stdout or "") + (completed.stderr or "")).strip()
    return completed.returncode, text


def _emit(prefix: str, text: str) -> None:
    body = text if text else "(empty)"
    print("\n".join(f"{prefix} {line}" for line in body.splitlines()), flush=True)


def _compose(*args: str, timeout: float = 20, env: dict | None = None) -> tuple[int, str]:
    return _run(
        ["docker", "compose", "--env-file", str(ENV_PATH), "-f", str(COMPOSE), *args],
        timeout,
        env,
    )


def _secrets() -> list[str]:
    secrets = []
    try:
        if TOKEN.is_file():
            secrets.append(TOKEN.read_text().strip())
    except OSError:
        pass
    try:
        if ENV_PATH.is_file():
            env = parse_env(ENV_PATH.read_text())
            for key, value in env.items():
                if any(part in key.upper() for part in ("PASSWORD", "SECRET", "TOKEN", "DATABASE_URL")):
                    secrets.append(value)
    except OSError:
        pass
    return [item for item in secrets if item]


def _container_id(service: str) -> str:
    code, text = _compose("ps", "-q", service, timeout=20)
    if code != 0:
        return ""
    for line in text.splitlines():
        if line and not line.startswith("timeout"):
            return line.strip()
    return ""


def _children() -> dict[int, list[int]]:
    children: dict[int, list[int]] = {}
    proc = Path("/proc")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text()
        except OSError:
            continue
        after = stat.rsplit(")", 1)[-1].split()
        if len(after) < 2:
            continue
        children.setdefault(int(after[1]), []).append(int(entry.name))
    return children


def _cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ""
    return raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()


def _python_pids(init_pid: int) -> list[int]:
    found = descendants(init_pid, _children())
    chosen = []
    for pid in found:
        command = _cmdline(pid)
        if "lib.e2e_diag" in command:
            continue
        if is_python_cmdline(command):
            chosen.append(pid)
    if is_python_cmdline(_cmdline(init_pid)):
        chosen.insert(0, init_pid)
    return chosen or ([init_pid] if init_pid else [])


def _py_spy() -> str:
    if PYSPY.is_file():
        return str(PYSPY)
    return "py-spy"


def dump_pyspy(label: str) -> None:
    print(f"diag: pyspy {label} begin", flush=True)
    cid = _container_id("open-webui")
    if not cid:
        print("diag: pyspy open-webui container id missing", flush=True)
        return
    code, text = _run(["docker", "inspect", "-f", "{{.State.Pid}}", cid], 15)
    if code != 0 or not text.strip().isdigit():
        _emit("diag: pyspy", f"{label} inspect failed {text}")
        return
    init_pid = int(text.strip())
    pids = _python_pids(init_pid)
    print(f"diag: pyspy {label} init {init_pid} pids {' '.join(str(pid) for pid in pids)}", flush=True)
    binary = _py_spy()
    for pid in pids:
        native_code, native = _run([binary, "dump", "--pid", str(pid), "--native"], 20)
        if native_code == 0 and native.strip():
            _emit("diag: pyspy", f"{label} pid {pid} native\n{native}")
            continue
        plain_code, plain = _run([binary, "dump", "--pid", str(pid)], 20)
        _emit(
            "diag: pyspy",
            f"{label} pid {pid} native-exit {native_code}\n{native}\nplain-exit {plain_code}\n{plain}",
        )
    _signal_tasks(label, pids)


def _signal_tasks(label: str, pids: list[int]) -> None:
    """Ask the running loop to print pending tasks. Hard-bounded log read."""
    for pid in pids:
        try:
            os.kill(pid, signal.SIGUSR1)
            print(f"diag: tasks signal {label} pid {pid}", flush=True)
        except OSError as exc:
            print(f"diag: tasks signal {label} pid {pid} failed {exc}", flush=True)
    time.sleep(1.0)
    code, text = _compose("logs", "--tail", "400", "open-webui", timeout=20)
    text = scrub_secrets(text, _secrets())
    matched = [line for line in text.splitlines() if "diag: tasks" in line]
    if matched:
        print("\n".join(matched[-80:]), flush=True)
    else:
        tail = "\n".join(text.splitlines()[-20:])
        _emit("diag: tasks", f"{label} no diag: tasks lines exit {code}\n{tail}")


def dump_pg() -> None:
    secrets = _secrets()
    user = "localdesk"
    database = "localdesk"
    password = ""
    try:
        if ENV_PATH.is_file():
            env = parse_env(ENV_PATH.read_text())
            user = env.get("POSTGRES_USER") or user
            database = env.get("POSTGRES_DB") or database
            password = env.get("POSTGRES_PASSWORD") or ""
    except OSError as exc:
        _emit("diag: pg", f"env unreadable {exc}")
        return
    child_env = dict(os.environ)
    if password:
        child_env["PGPASSWORD"] = password
    child_env["PGSSLMODE"] = "require"
    statements = (
        "select pid, state, wait_event_type, wait_event, now()-query_start as age, left(query,200) "
        "from pg_stat_activity where datname is not null",
        "select * from pg_locks where not granted",
        "select blocked.pid as blocked_pid, blocking.pid as blocking_pid, left(blocked.query,120) as blocked_query "
        "from pg_locks bl "
        "join pg_stat_activity blocked on blocked.pid = bl.pid "
        "join pg_locks gl on gl.locktype = bl.locktype and gl.granted and gl.pid <> bl.pid "
        "and gl.database is not distinct from bl.database "
        "and gl.relation is not distinct from bl.relation "
        "and gl.page is not distinct from bl.page "
        "and gl.tuple is not distinct from bl.tuple "
        "and gl.virtualxid is not distinct from bl.virtualxid "
        "and gl.transactionid is not distinct from bl.transactionid "
        "and gl.classid is not distinct from bl.classid "
        "and gl.objid is not distinct from bl.objid "
        "and gl.objsubid is not distinct from bl.objsubid "
        "join pg_stat_activity blocking on blocking.pid = gl.pid "
        "where not bl.granted",
    )
    for statement in statements:
        code, text = _compose(
            "exec",
            "-T",
            "-e",
            "PGPASSWORD",
            "-e",
            "PGSSLMODE",
            "db",
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            user,
            "-d",
            database,
            "-c",
            statement,
            timeout=20,
            env=child_env,
        )
        _emit("diag: pg", scrub_secrets(f"exit {code}\n{text}", secrets))


def _focus(text: str) -> str:
    kept = []
    for line in text.splitlines():
        raw = line[7:] if line.startswith("export ") else line
        key = raw.split("=", 1)[0]
        if key == "GLOBAL_LOG_LEVEL" or key.startswith("RAG_") or key in {"VECTOR_DB", "OLLAMA_BASE_URL"} or key.startswith("OLLAMA_"):
            kept.append(line)
    if not any(line.startswith("GLOBAL_LOG_LEVEL=") for line in kept):
        kept.append("GLOBAL_LOG_LEVEL missing")
    return "\n".join(kept)


def dump_env() -> None:
    secrets = _secrets()
    code, text = _compose("exec", "-T", "open-webui", "env", timeout=15)
    redacted = scrub_secrets(redact_env(text), secrets)
    _emit("diag: owui-env", f"process exit {code}\n{redacted}")
    _emit("diag: owui-env focus", _focus(redacted))
    if ENV_FILE.is_file():
        file_text = scrub_secrets(redact_env(ENV_FILE.read_text(errors="replace")), secrets)
        _emit("diag: owui-env file", _focus(file_text))
    else:
        print("diag: owui-env file missing", flush=True)


def dump_openwebui_logs() -> None:
    code, text = _compose("logs", "--tail", "300", "open-webui", timeout=30)
    _emit("diag: owui-logs", scrub_secrets(f"exit {code}\n{text}", _secrets()))


def embed_warm_report() -> None:
    print(EMBED_WARM_NOTE, flush=True)
    if not INSTALL_LOG.is_file():
        print("diag: embed-warm install.log missing", flush=True)
        return
    try:
        lines = embed_warm_lines(INSTALL_LOG.read_text(errors="replace"))
    except OSError as exc:
        print(f"diag: embed-warm install.log unreadable {exc}", flush=True)
        return
    if not lines:
        print("diag: embed-warm no matching lines in /etc/wingman/install.log", flush=True)
        return
    for line in lines:
        print(f"diag: embed-warm {line}", flush=True)


def journal() -> None:
    code, text = _run(["journalctl", "-u", "wingman-setup", "--no-pager"], 20)
    _emit("diag: journal", f"exit {code}\n{text}")


def failure_dump() -> None:
    embed_warm_report()
    journal()
    dump_pyspy("failure")
    dump_pg()
    dump_env()
    dump_openwebui_logs()


def _direct(token: str) -> subprocess.Popen:
    env = dict(os.environ)
    if token:
        env["WINGMAN_DIAG_TOKEN"] = token
    return subprocess.Popen(
        [
            "docker",
            "compose",
            "--env-file",
            str(ENV_PATH),
            "-f",
            str(COMPOSE),
            "exec",
            "-T",
            "-e",
            "WINGMAN_DIAG_TOKEN",
            "open-webui",
            "python3",
            "-m",
            "lib.e2e_diag",
            "direct",
        ],
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def direct_with_dumps(token: str) -> None:
    if not token:
        print("diag: direct knowledge/create -> error in 0.0s missing token", flush=True)
        dump_env()
        return
    started = time.monotonic()
    process = _direct(token)
    hung = False
    try:
        process.wait(timeout=HANG_AT)
    except subprocess.TimeoutExpired:
        hung = True
        dump_pyspy("dump 1")
        dump_pg()
        dump_env()
        time.sleep(DUMP_GAP)
        dump_pyspy("dump 2")
        remaining = max(1.0, PROBE_DEADLINE - (time.monotonic() - started))
        try:
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
            print(f"diag: direct knowledge/create -> timeout in {PROBE_DEADLINE:.1f}s", flush=True)
    output = ""
    if process.stdout is not None:
        output = process.stdout.read()
    output = scrub_secrets(output, [token])
    if output.strip():
        print(output.strip(), flush=True)
    elif not hung:
        print(f"diag: direct knowledge/create -> error in 0.0s exit {process.returncode}", flush=True)
    if not hung:
        print("diag: pyspy create returned before 60s", flush=True)
        dump_env()
    dump_openwebui_logs()


def _model() -> str:
    try:
        if ENV_PATH.is_file():
            return parse_env(ENV_PATH.read_text()).get("RAG_EMBEDDING_MODEL", "").strip()
    except OSError as exc:
        print(f"diag: aio-embed model unreadable {exc}", flush=True)
    return ""


def run_aio_embed() -> None:
    """Time aiohttp embeds from Open WebUI's netns, then straight to Ollama.

    Open WebUI shares the guard network, which can see ollama-proxy and cannot
    see the ollama container. The direct call runs in the proxy's network
    namespace, where both 127.0.0.1:11434 and ollama:11434 exist.
    """
    print("diag: aio-embed begin", flush=True)
    model = _model()
    if not model or ":latest" in model:
        print("diag: aio-embed skipped missing model", flush=True)
        return
    code, text = _compose(
        "exec",
        "-T",
        "-e",
        f"RAG_EMBEDDING_MODEL={model}",
        "open-webui",
        "python3",
        "-m",
        "lib.e2e_diag",
        "aio",
        "http://ollama-proxy:11434/api/embed",
        timeout=50,
    )
    text = scrub_secrets(text, _secrets())
    if text:
        print(text, flush=True)
    if code != 0 and "diag: aio-embed" not in text:
        print(f"diag: aio-embed proxy -> error in 0.0s exit {code}", flush=True)
    proxy_cid = _container_id("ollama-proxy")
    webui_cid = _container_id("open-webui")
    if not proxy_cid or not webui_cid:
        print("diag: aio-embed direct skipped missing container", flush=True)
        return
    image_code, image = _run(["docker", "inspect", "-f", "{{.Config.Image}}", webui_cid], 15)
    image = image.strip().splitlines()[-1].strip() if image else ""
    probe = Path("/opt/wingman/lib/e2e_diag.py")
    if image_code != 0 or not image or not probe.is_file():
        print(f"diag: aio-embed direct skipped image {image or 'missing'}", flush=True)
        return
    direct_code, direct = _run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            f"container:{proxy_cid}",
            "--entrypoint",
            "python3",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            f"RAG_EMBEDDING_MODEL={model}",
            "-v",
            f"{probe}:/probe.py:ro",
            image,
            "/probe.py",
            "aio",
            "http://ollama:11434/api/embed",
        ],
        50,
    )
    direct = scrub_secrets(direct, _secrets())
    if direct:
        print(direct, flush=True)
    if direct_code != 0 and "diag: aio-embed" not in direct:
        print(f"diag: aio-embed direct -> error in 0.0s exit {direct_code}", flush=True)


def embed_probe() -> None:
    code, text = _compose("exec", "-T", "open-webui", "python3", "-m", "lib.e2e_diag", "embed", timeout=HARD_TIMEOUT)
    text = scrub_secrets(text, _secrets())
    if text:
        print(text, flush=True)
    if code != 0 and "diag:" not in text:
        print(f"diag: embed -> error in 0.0s exit {code}", flush=True)


def main() -> None:
    embed_warm_report()
    print(
        "diag: chroma-create skipped: a second Open WebUI is outside this probe's clock "
        "and would risk the shared database. aio-embed compares the proxy with ollama directly.",
        flush=True,
    )
    run_aio_embed()
    token = ""
    try:
        if TOKEN.is_file():
            token = TOKEN.read_text().strip()
    except OSError:
        token = ""
    direct_with_dumps(token)
    embed_probe()


if __name__ == "__main__":
    try:
        if "--dump" in sys.argv:
            failure_dump()
        else:
            main()
    except Exception as exc:
        print(f"diag: probes -> error in 0.0s {exc}", flush=True)
    sys.exit(0)
