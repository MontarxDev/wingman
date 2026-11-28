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
from lib.webui import WebUI, WebUIError, join_default_chat_group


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


def state_directory(env: dict) -> Path:
    """Directory Compose interpolates. The process environment is only a fallback."""
    raw = str(env.get("WINGMAN_STATE_DIR") or env_get("WINGMAN_STATE_DIR", "/etc/wingman")).strip()
    return Path(raw or "/etc/wingman")


def host_ids_from_maps(uid_map: str, gid_map: str) -> tuple[int, int]:
    """Host ids for uid 0 and gid 0 inside the container. 0 means no remap."""

    def mapped(text: str) -> int:
        for line in text.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "0":
                return int(parts[1])
        return 0

    return mapped(uid_map), mapped(gid_map)


def _compose_command(env_path: Path, *args: str) -> tuple[list[str], Path]:
    """Same project the installer started, including profiles and override files."""
    root = Path(env_get("WINGMAN_ROOT", "/opt/wingman"))
    env = parse_env(env_path.read_text()) if env_path.is_file() else {}
    state = state_directory(env)
    command = ["docker", "compose", "--env-file", str(env_path), "-f", str(root / "compose" / "docker-compose.yml")]
    for name in ("gpu.yml", "memory-mount.yml", "model-direct.yml"):
        extra = state / name
        if extra.is_file():
            command.extend(["-f", str(extra)])
    if str(env.get("MS365_DRAFTS", "")).lower() == "true":
        command.extend(["-f", str(root / "compose" / "ms365-drafts.yml")])
    from lib.setup import profiles_for

    for name in profiles_for(env):
        command.extend(["--profile", name])
    command.extend(args)
    return command, root / "compose"


def _compose(env_path: Path, *args: str) -> None:
    command, cwd = _compose_command(env_path, *args)
    subprocess.run(command, check=True, cwd=cwd)


def _compose_text(env_path: Path, *args: str) -> str:
    command, cwd = _compose_command(env_path, *args)
    completed = subprocess.run(command, cwd=cwd, text=True, capture_output=True, check=False)
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or "compose failed").strip())
    return completed.stdout


def restart_webui(env_path: Path) -> None:
    _compose(env_path, "up", "-d", "--wait", "open-webui")


def running_ingest_host_ids(env_path: Path) -> tuple[int, int]:
    """Host uid/gid that the ingest process calls 0. cap_drop removes DAC override."""
    try:
        container = _compose_text(env_path, "ps", "-q", "ingest").strip().splitlines()
    except (OSError, RuntimeError):
        return 0, 0
    if not container or not container[0]:
        return 0, 0
    inspect = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Pid}}", container[0]],
        text=True,
        capture_output=True,
        check=False,
    )
    if inspect.returncode != 0:
        return 0, 0
    pid = inspect.stdout.strip()
    if not pid or pid == "0":
        return 0, 0
    try:
        uid_map = Path(f"/proc/{pid}/uid_map").read_text()
        gid_map = Path(f"/proc/{pid}/gid_map").read_text()
    except OSError:
        return 0, 0
    return host_ids_from_maps(uid_map, gid_map)


def give_token_to_ingest(path: Path, uid: int, gid: int) -> None:
    """0600 owned by the container's root. Other host users still cannot read it."""
    os.chown(path.parent, uid, gid)
    os.chown(path, uid, gid)
    os.chmod(path.parent, 0o700)
    os.chmod(path, 0o600)


def restart_ingest(env_path: Path) -> None:
    """Recreate the watcher so it starts with the token file already in place."""
    _compose(env_path, "up", "-d", "--force-recreate", "--no-deps", "ingest")


def service_token_after_restart(before: str, after: str, *, restarted: bool) -> str:
    """Keep a token only if it was minted after the last WebUI restart."""
    if restarted and (not after or after == before):
        raise RuntimeError("The service token was minted before WebUI restarted.")
    chosen = after if restarted else before
    if not chosen:
        raise RuntimeError("The service token was empty.")
    return chosen


def wait_for_new_authenticator_step() -> None:
    """The gate rejects a second sign-in that reuses the current 30s code."""
    now = time.time()
    time.sleep(max(0.0, ((int(now) // 30) + 1) * 30 + 1 - now))


def write_token_file(path: Path, token: str) -> None:
    """Publish the service token as mode 0600. The admin password is not written."""
    if not token or any(char in token for char in "\r\n"):
        raise RuntimeError("The service token was empty.")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    temporary = path.with_name("." + path.name + ".tmp")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    fd = -1
    try:
        try:
            fd = os.open(temporary, flags, 0o600)
        except FileExistsError:
            os.unlink(temporary)
            fd = os.open(temporary, flags, 0o600)
        os.fchmod(fd, 0o600)
        os.write(fd, (token + "\n").encode())
        os.fsync(fd)
    except Exception:
        if fd >= 0:
            os.close(fd)
            fd = -1
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def verify_service_token(base: str, token: str) -> None:
    """One authenticated call. Fail the install if this token cannot be used."""
    if not token:
        raise RuntimeError("The service token was empty.")
    request = urllib.request.Request(
        base.rstrip("/") + "/api/v1/auths/",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read().decode()
            status = response.status
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"The service token was rejected by the chat service ({exc.code}).") from None
    except (OSError, TimeoutError) as exc:
        raise RuntimeError(f"The service token could not be checked: {exc}") from None
    if status != 200:
        raise RuntimeError(f"The service token was rejected by the chat service ({status}).")
    try:
        payload = json.loads(raw or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError("The service token check did not return an account.") from exc
    if not isinstance(payload, dict) or not (payload.get("id") or payload.get("email")):
        raise RuntimeError("The service token check did not return an account.")


def main() -> None:
    env_path = Path(env_get("WINGMAN_ENV", "/etc/wingman/env"))
    env = parse_env(env_path.read_text())
    base = env_get("WINGMAN_WEBUI", "http://127.0.0.1")
    client = WebUI(
        base,
        env["WEBUI_ADMIN_EMAIL"],
        env["WEBUI_ADMIN_PASSWORD"],
    )
    sign_in(client)
    minted_before_restart = client.token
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
    try:
        placed = join_default_chat_group(client, env, env.get("WEBUI_ADMIN_EMAIL", ""))
    except WebUIError as exc:
        print(f"The install admin was not placed in the default chat group. {exc}")
        placed = ""
    if placed:
        print(f"Placed {env.get('WEBUI_ADMIN_EMAIL', '')} in {placed}, which can use the default chat model.")
    grants = grants_for_groups([by_name[name] for name in wanted])
    from lib.models import ROLES, alias_for, sync_role_aliases

    role_map = {role: env.get(f"WINGMAN_ROLE_{role.upper()}", "") for role in ROLES}
    engine = str(env.get("WINGMAN_ENGINE") or "ollama").lower()
    served = ""
    if engine in {"vllm", "both"}:
        served = env.get("VLLM_SERVED_NAME") or alias_for("main")
    group_ids = [by_name[name] for name in wanted if name in by_name]
    synced = sync_role_aliases(client, role_map, group_ids, served_by_engine=served)
    for row in synced:
        print(f"alias {row['id']}: {row['action']} -> {row['base_model_id']}")
    targets = access_model_ids(model_ids(base, client.token), env.get("WINGMAN_MODEL", ""), served=served)
    for model_id in targets:
        client.request(
            "POST",
            "/api/v1/models/model/access/update",
            {"id": model_id, "name": model_id, "access_grants": grants},
        )
        print(f"model {model_id}: {len(wanted)} group(s)")
    if not wanted:
        print("models are admin-only (no group grants)")
    restarted = False
    if rewrite_tool_grants(env, by_name):
        env_path.write_text(format_env(env))
        env_path.chmod(0o600)
        restart_webui(env_path)
        restarted = True
        print(f"tool access: {len(tool_names)} group(s)")
    if restarted:
        # The restart drops the JWT minted above. Sign in again, then store that token.
        client.token = ""
        wait_for_new_authenticator_step()
        sign_in(client)
    token = service_token_after_restart(minted_before_restart, client.token, restarted=restarted)
    token_path = state_directory(env) / "ingest" / "webui-token"
    write_token_file(token_path, token)
    uid, gid = running_ingest_host_ids(env_path)
    give_token_to_ingest(token_path, uid, gid)
    verify_service_token(base, token)
    print(f"ingest token: state={state_directory(env)} path={token_path} owner={uid}:{gid}")
    restart_ingest(env_path)


if __name__ == "__main__":
    main()
