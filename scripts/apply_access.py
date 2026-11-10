#!/usr/bin/env python3
"""Grant the configured directory groups access to the local model. Nobody else."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.compat import env_get

from lib.access import access_model_ids, grants_for_groups
from lib.render_env import format_env, parse_env
from lib.webui import WebUI, WebUIError


def sign_in(client: WebUI) -> None:
    # A previous failed install can leave the break-glass admin locked. This
    # step is the installer itself, so clear that lock before trying again.
    from lib.security.lockout import note_success

    note_success(Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman")) / "runtime" / "lockouts.json", client.email)
    last = None
    for attempt in range(30):
        try:
            client.signin(force=attempt > 0)
            return
        except WebUIError as exc:
            if exc.status == 401:
                raise RuntimeError(
                    "The chat service rejected the admin password stored for this install."
                ) from None
            last = exc
            time.sleep(2)
        except (OSError, TimeoutError) as exc:
            last = exc
            time.sleep(2)
    raise RuntimeError(f"Open WebUI did not accept the admin sign-in: {last}")


def model_ids(base_url: str, token: str) -> list[str]:
    request = urllib.request.Request(
        base_url.rstrip("/") + "/api/models",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = json.loads(response.read().decode())
    items = payload.get("data", payload if isinstance(payload, list) else [])
    return [item["id"] for item in items if item.get("id")]


def as_groups(payload) -> list[dict]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("items", "groups", "data"):
            if isinstance(payload.get(key), list):
                return payload[key]
    raise RuntimeError("Open WebUI did not return a group list")


def rewrite_tool_grants(env: dict, by_name: dict[str, str]) -> bool:
    names = [name for name in env.get("WINGMAN_TOOL_GROUPS", "").split(",") if name]
    grants = grants_for_groups([by_name[name] for name in names if name in by_name])
    changed = False
    terminal = json.loads(env.get("TERMINAL_SERVER_CONNECTIONS") or "[]")
    for item in terminal:
        config = item.setdefault("config", {})
        if config.get("access_grants") != grants:
            config["access_grants"] = grants
            changed = True
    env["TERMINAL_SERVER_CONNECTIONS"] = json.dumps(terminal, separators=(",", ":"))
    tools = json.loads(env.get("TOOL_SERVER_CONNECTIONS") or "[]")
    for item in tools:
        config = item.setdefault("config", {})
        if config.get("access_grants") != grants:
            config["access_grants"] = grants
            changed = True
    env["TOOL_SERVER_CONNECTIONS"] = json.dumps(tools, separators=(",", ":"))
    return changed


def _compose(env_path: Path, *args: str) -> None:
    """Same project the installer started, including the optional override files."""
    root = Path(env_get("WINGMAN_ROOT", "/opt/wingman"))
    state = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman"))
    command = ["docker", "compose", "--env-file", str(env_path), "-f", str(root / "compose" / "docker-compose.yml")]
    for name in ("gpu.yml", "memory-mount.yml", "model-direct.yml"):
        extra = state / name
        if extra.is_file():
            command.extend(["-f", str(extra)])
    if env_path.is_file() and str(parse_env(env_path.read_text()).get("MS365_DRAFTS", "")).lower() == "true":
        command.extend(["-f", str(root / "compose" / "ms365-drafts.yml")])
    command.extend(args)
    subprocess.run(command, check=True, cwd=root / "compose")


def restart_webui(env_path: Path) -> None:
    _compose(env_path, "up", "-d", "open-webui")


def restart_ingest(env_path: Path) -> None:
    """The watcher is already running. Restart it so it reads the token file."""
    _compose(env_path, "restart", "ingest")


def main() -> None:
    env_path = Path(env_get("WINGMAN_ENV", "/etc/wingman/env"))
    env = parse_env(env_path.read_text())
    base = env_get("WINGMAN_WEBUI", "http://127.0.0.1")
    client = WebUI(
        base,
        env["WEBUI_ADMIN_EMAIL"],
        env["WEBUI_ADMIN_PASSWORD"],
        headers={"X-Wingman-Setup": "1"},
    )
    sign_in(client)
    token_path = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman")) / "ingest" / "webui-token"
    token_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(token_path.parent, 0o700)
    # Rename onto the path the watcher reads. A direct write can be observed half-empty.
    temporary = token_path.with_name(token_path.name + ".tmp")
    temporary.write_text(client.token + "\n")
    temporary.chmod(0o600)
    temporary.replace(token_path)
    if "WINGMAN_MODEL_GROUPS" in env:
        raw_groups = env.get("WINGMAN_MODEL_GROUPS", "")
    else:
        raw_groups = env.get("WINGMAN_GROUPS", "")
    wanted = [name for name in raw_groups.split(",") if name]
    tool_names = [name for name in env.get("WINGMAN_TOOL_GROUPS", "").split(",") if name]
    groups = as_groups(client.request("GET", "/api/v1/groups/"))
    by_name = {group["name"]: group["id"] for group in groups}
    for name in [item for item in wanted + tool_names if item not in by_name]:
        created = client.request(
            "POST",
            "/api/v1/groups/create",
            {"name": name, "description": f"Directory group {name}"},
        )
        by_name[name] = created["id"]
    grants = grants_for_groups([by_name[name] for name in wanted])
    targets = access_model_ids(model_ids(base, client.token), env.get("WINGMAN_MODEL", ""))
    for model_id in targets:
        client.request(
            "POST",
            "/api/v1/models/model/access/update",
            {"id": model_id, "name": model_id, "access_grants": grants},
        )
        print(f"model {model_id}: {len(wanted)} group(s)")
    if not wanted:
        print("models are admin-only (no group grants)")
    if rewrite_tool_grants(env, by_name):
        env_path.write_text(format_env(env))
        env_path.chmod(0o600)
        restart_webui(env_path)
        print(f"tool access: {len(tool_names)} group(s)")
    restart_ingest(env_path)


if __name__ == "__main__":
    main()
