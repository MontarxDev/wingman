#!/usr/bin/env python3
"""Live checks: group isolation, chat privacy, signup closed, and M365 token shape.

Run after the wizard (or the CLI) has brought Open WebUI up.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/opt/wingman")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.access import is_public_grant
from lib.render_env import parse_env
from lib.webui import WebUI, WebUIError

STAFF_CANARY = "STAFF-CANARY-9421"
FINANCE_CANARY = "FINANCE-CANARY-7713"
CHAT_SECRET = "CHAT-SECRET-3388"
ROOT = Path("/opt/wingman")
ENV_PATH = Path("/etc/wingman/env")
SHARED = Path("/srv/wingman/shared")


def fail(message: str) -> None:
    raise SystemExit(message)


def as_list(payload, keys: tuple[str, ...]) -> list:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            if isinstance(payload.get(key), list):
                return payload[key]
    fail(f"Unexpected list payload: {str(payload)[:300]}")
    return []


def _service_logs(service: str) -> str:
    try:
        return compose("logs", "--tail", "200", service)
    except SystemExit as exc:
        return str(exc)


def _run(command: list[str], cwd: Path | None = None) -> str:
    completed = subprocess.run(command, cwd=cwd, text=True, capture_output=True, check=False)
    text = (completed.stdout or "") + (completed.stderr or "")
    if completed.returncode != 0:
        return f"(exit {completed.returncode}) {text.strip()}"
    return text.strip()


_STATE_KEYS = ("Status", "Error", "OOMKilled", "ExitCode", "RestartCount", "Health")


def parse_container_state(raw: str) -> dict[str, str]:
    parts = (raw or "").strip().split("|")
    values = {key: "" for key in _STATE_KEYS}
    if len(parts) != len(_STATE_KEYS):
        values["Error"] = (raw or "").strip()[:300]
        return values
    for key, value in zip(_STATE_KEYS, parts):
        values[key] = value.strip()
    return values


def skillspector_problem(first: dict[str, str], second: dict[str, str]) -> str:
    status = second.get("Status") or ""
    if status != "running":
        return f"status {status or 'missing'} exit {second.get('ExitCode', '')} error {second.get('Error', '')}"
    if second.get("OOMKilled") == "true":
        return "OOMKilled"
    health = second.get("Health") or "none"
    if health not in {"none", "healthy"}:
        return f"health {health}"
    if first.get("RestartCount") != second.get("RestartCount"):
        return f"restart count {first.get('RestartCount')} -> {second.get('RestartCount')}"
    return ""


def ingest_log_problems(logs: str) -> list[str]:
    problems = []
    if "timed out" in logs:
        problems.append("Ingest logged that a call timed out.")
    if "does not keep the admin password" in logs:
        problems.append("Ingest logged that it does not keep the admin password.")
    return problems


def _compose_base() -> list[str]:
    return ["docker", "compose", "--env-file", str(ENV_PATH), "-f", str(ROOT / "compose" / "docker-compose.yml")]


def container_state(service: str) -> dict[str, str]:
    compose_dir = ROOT / "compose"
    listed = _run([*_compose_base(), "ps", "-aq", service], compose_dir)
    ident = ""
    for line in listed.splitlines():
        if line and not line.startswith("(exit"):
            ident = line.strip()
            break
    if not ident:
        return parse_container_state("")
    raw = _run(
        [
            "docker",
            "inspect",
            "-f",
            "{{.State.Status}}|{{.State.Error}}|{{.State.OOMKilled}}|{{.State.ExitCode}}|{{.RestartCount}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            ident,
        ]
    )
    return parse_container_state(raw)


def service_diag(service: str, tail: int = 100) -> str:
    compose_dir = ROOT / "compose"
    base = _compose_base()
    lines = [f"{service} logs:", _run([*base, "logs", f"--tail={tail}", service], compose_dir)]
    listed = _run([*base, "ps", "-aq", service], compose_dir)
    ident = ""
    for line in listed.splitlines():
        if line and not line.startswith("(exit"):
            ident = line.strip()
            break
    if not ident:
        lines.append(f"{service} container id missing")
        return "\n".join(lines)
    state = _run(
        [
            "docker",
            "inspect",
            "-f",
            "Status={{.State.Status}} Error={{.State.Error}} OOMKilled={{.State.OOMKilled}} ExitCode={{.State.ExitCode}} RestartCount={{.RestartCount}} Health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            ident,
        ]
    )
    lines.append(state)
    health = _run(
        [
            "docker",
            "inspect",
            "-f",
            "{{if .State.Health}}{{range .State.Health.Log}}{{.ExitCode}} {{.Output}}\n{{end}}{{else}}none{{end}}",
            ident,
        ]
    )
    lines.append("health log:")
    lines.append(health[-2000:])
    return "\n".join(lines)


def handoff_report() -> str:
    """Where the token file is, which project ingest is in, and whether it can read /state."""
    env = parse_env(ENV_PATH.read_text()) if ENV_PATH.is_file() else {}
    state = env.get("WINGMAN_STATE_DIR") or os.environ.get("WINGMAN_STATE_DIR") or "/etc/wingman"
    token_dir = Path(state) / "ingest"
    token = token_dir / "webui-token"
    lines = [
        f"installer WINGMAN_STATE_DIR={state}",
        f"process WINGMAN_STATE_DIR={os.environ.get('WINGMAN_STATE_DIR', '')}",
        f"token path={token}",
    ]
    if token_dir.exists():
        info = token_dir.stat()
        lines.append(
            f"host dir mode={oct(info.st_mode & 0o777)} owner={info.st_uid}:{info.st_gid} mtime={int(info.st_mtime)}"
        )
    else:
        lines.append("host dir missing")
    if token.is_file():
        info = token.stat()
        lines.append(
            f"host file mode={oct(info.st_mode & 0o777)} owner={info.st_uid}:{info.st_gid} bytes={info.st_size} mtime={int(info.st_mtime)}"
        )
    else:
        lines.append("host file missing")
    lines.append("host ls:")
    lines.append(_run(["ls", "-la", str(token_dir)]))
    compose_dir = ROOT / "compose"
    base = ["docker", "compose", "--env-file", str(ENV_PATH), "-f", str(compose_dir / "docker-compose.yml")]
    lines.append("compose ls:")
    lines.append(_run(["docker", "compose", "ls"]))
    lines.append("compose ps:")
    lines.append(_run([*base, "ps", "-a", "--format", "{{.Service}} {{.Status}}"], compose_dir))
    lines.append("compose ps ingest:")
    lines.append(_run([*base, "ps", "ingest"], compose_dir))
    lines.append("ingest chat url:")
    lines.append(
        _run(
            [*base, "exec", "-T", "ingest", "python", "-c", "import os; print(os.environ.get('WINGMAN_WEBUI_INTERNAL', ''))"],
            compose_dir,
        )
    )
    container = _run([*base, "ps", "-q", "ingest"], compose_dir).splitlines()
    cid = container[0].strip() if container and not container[0].startswith("(exit") else ""
    if cid:
        lines.append("ingest started:")
        lines.append(_run(["docker", "inspect", "-f", "{{.State.StartedAt}} {{.Config.User}}", cid]))
    lines.append("compose config ingest volume:")
    config = _run([*base, "config", "--format", "json"], compose_dir)
    try:
        payload = json.loads(config)
        service = (payload.get("services") or {}).get("ingest") or {}
        lines.append(f"project={payload.get('name', '')}")
        lines.append(f"user={service.get('user', '')}")
        lines.append("volumes=" + json.dumps(service.get("volumes") or []))
        environment = service.get("environment") or {}
        if isinstance(environment, dict):
            lines.append(f"WINGMAN_WEBUI_TOKEN={environment.get('WINGMAN_WEBUI_TOKEN', '')}")
    except json.JSONDecodeError:
        lines.append("compose config was not json")
    lines.append("exec id:")
    lines.append(_run([*base, "exec", "-T", "ingest", "id"], compose_dir))
    lines.append("exec ls /state:")
    lines.append(_run([*base, "exec", "-T", "ingest", "ls", "-la", "/state"], compose_dir))
    lines.append(service_diag("skillspector"))
    lines.append(service_diag("chat-gate"))
    for service in ("webui-guard", "ollama-proxy", "ollama"):
        lines.append(service_diag(service, tail=300))
    lines.append("wingman-setup journal:")
    lines.append(_run(["journalctl", "-u", "wingman-setup", "--no-pager"]))
    lines.append("open-webui logs:")
    lines.append(_run([*base, "logs", "--tail=300", "open-webui"], compose_dir))
    script = Path(__file__).resolve().parent / "e2e_diag.py"
    lines.append("e2e diag dump:")
    lines.append(_run(["timeout", "120", sys.executable, str(script), "--dump"]))
    return "\n".join(lines)


def compose(*args: str) -> str:
    env = parse_env(ENV_PATH.read_text())
    command = ["docker", "compose", "--env-file", str(ENV_PATH), "-f", str(ROOT / "compose" / "docker-compose.yml")]
    for name in env.get("WINGMAN_ADDONS", "").split(","):
        if name:
            command.extend(["--profile", name])
    command.extend(args)
    completed = subprocess.run(command, cwd=ROOT / "compose", text=True, capture_output=True, check=False)
    if completed.returncode != 0:
        fail(completed.stdout + "\n" + completed.stderr)
    return completed.stdout + completed.stderr


def wait_health() -> None:
    import urllib.request

    deadline = time.time() + 180
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1/health", timeout=5) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(2)
    fail("Open WebUI health check did not return 200")


def knowledge_named(client: WebUI, name: str) -> dict | None:
    listing = client.request("GET", "/api/v1/knowledge/")
    items = as_list(listing, ("items", "data"))
    return next((item for item in items if item.get("name") == name), None)


def knowledge_has_file(client: WebUI, knowledge_id: str) -> bool:
    payload = client.request("GET", f"/api/v1/knowledge/{knowledge_id}/files")
    items = payload.get("items", payload if isinstance(payload, list) else [])
    return bool(items)


def assert_skillspector_stable() -> None:
    problem = "skillspector did not report a state"
    last = ""
    deadline = time.time() + 30
    while time.time() < deadline:
        first = container_state("skillspector")
        time.sleep(5)
        second = container_state("skillspector")
        last = f"{first}\n{second}"
        problem = skillspector_problem(first, second)
        if not problem:
            return
        if second.get("Status") in {"restarting", "exited", "dead"}:
            break
    fail("skillspector is not running and healthy: " + problem + "\n" + last + "\n" + handoff_report())


def drop_and_wait(client: WebUI) -> dict[str, dict]:
    assert_skillspector_stable()
    for name, text in (("staff", f"The staff office code is {STAFF_CANARY}.\n"), ("finance", f"The finance office code is {FINANCE_CANARY}.\n")):
        folder = SHARED / name
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o2770)
        (folder / "note.txt").write_text(text)
    found: dict[str, dict] = {}
    deadline = time.time() + 300
    while time.time() < deadline:
        for name in ("staff", "finance"):
            item = knowledge_named(client, name)
            if item and knowledge_has_file(client, item["id"]):
                found[name] = item
        if len(found) == 2:
            logs = _service_logs("ingest")
            problems = ingest_log_problems(logs)
            if problems:
                fail("\n".join(problems) + "\n" + handoff_report() + "\n" + logs)
            assert_skillspector_stable()
            return found
        join_operator(client)
        time.sleep(5)
    ingest_logs = _service_logs("ingest")
    logs = "\n".join([ingest_logs, _service_logs("open-webui"), _service_logs("ollama-proxy")])
    problems = [f"Ingest did not index both folders. Have {list(found)}."]
    problems.extend(ingest_log_problems(ingest_logs))
    fail("\n".join(problems) + "\n" + handoff_report() + "\n" + logs)
    return found


def body_of(exc: WebUIError) -> str:
    return exc.body or ""


def must_not_contain(label: str, text: str, canary: str) -> None:
    if canary in text:
        fail(f"{label} leaked {canary}")


def seconds_until_fresh_totp(now: float) -> float:
    """Seconds until the next authenticator step is one second old.

    The installer accepts the current step. The gate rejects that same code.
    """
    step = int(now) // 30
    return max(0.0, ((step + 1) * 30 + 1) - now)


def ensure_secret(email: str) -> None:
    from lib.retrieval import enroll_totp

    folder = Path("/etc/wingman/secrets/totp")
    if (folder / email.strip().lower()).exists():
        return
    enroll_totp(Path("/etc/wingman/secrets"), email)


def ensure_member(admin: WebUI, group_id: str, user_id: str) -> None:
    try:
        admin.request("POST", f"/api/v1/groups/id/{group_id}/users/add", {"user_ids": [user_id]})
    except WebUIError as exc:
        if exc.status not in {400, 409}:
            fail(f"Could not add {user_id} to {group_id}: {exc}\n" + handoff_report())


def join_operator(admin: WebUI) -> None:
    """The break-glass operator needs the group too, or the gate hides the library."""
    try:
        profile = admin.request("GET", "/api/v1/auths/")
        groups = as_list(admin.request("GET", "/api/v1/groups/"), ("items", "groups", "data"))
    except WebUIError:
        return
    admin_id = profile.get("id")
    if not admin_id:
        return
    for group in groups:
        if group.get("name") in {"staff", "finance"} and group.get("id"):
            ensure_member(admin, group["id"], admin_id)


def _wait_for_first_chat() -> None:
    from tests.chat_ready import StackNotReady, guard_netns_probe, wait_for_chat_ready

    compose_dir = ROOT / "compose"
    compose = ["docker", "compose", "--env-file", str(ENV_PATH), "-f", str(compose_dir / "docker-compose.yml")]

    def diagnose() -> str:
        return "\n".join(
            [
                "docker ps:",
                _run(["docker", "ps"]),
                "guard logs:",
                _run([*compose, "logs", "--tail=80", "webui-guard"], compose_dir),
                "open-webui logs (last 50):",
                _run([*compose, "logs", "--tail=50", "open-webui"], compose_dir),
            ]
        )

    try:
        wait_for_chat_ready(guard_netns_probe(subprocess.run, compose, str(compose_dir)), diagnose=diagnose)
    except StackNotReady as exc:
        fail(str(exc))


def chat(client: WebUI, model: str, knowledge_id: str, prompt: str) -> str:
    payload = client.request(
        "POST",
        "/api/chat/completions",
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "files": [{"type": "collection", "id": knowledge_id}],
            "stream": False,
            "temperature": 0,
        },
        timeout=300,
    )
    return json.dumps(payload)


def read_knowledge(client: WebUI, knowledge_id: str) -> tuple[int, str]:
    try:
        payload = client.request("GET", f"/api/v1/knowledge/{knowledge_id}")
    except WebUIError as exc:
        return exc.status, body_of(exc)
    return 200, json.dumps(payload)


def main() -> None:
    print(handoff_report(), flush=True)
    wait_health()
    env = parse_env(ENV_PATH.read_text())
    if "MS365_MCP_OAUTH_TOKEN" in env or "MS365_MCP_OAUTH_TOKEN" in ENV_PATH.read_text():
        fail("A shared Microsoft 365 token is present")
    if env.get("ENABLE_SIGNUP") != "false":
        fail("Signup is not disabled")
    if env.get("ENABLE_ADMIN_CHAT_ACCESS") != "false":
        fail("Admins can browse chats")
    tool = json.loads(env.get("TOOL_SERVER_CONNECTIONS") or "[]")
    for item in tool:
        if item.get("auth_type") != "oauth_2.1_static" or item.get("key"):
            fail("Microsoft 365 is not using the caller's own token")
    compose_text = (ROOT / "compose" / "docker-compose.yml").read_text()
    if "--read-only" not in compose_text or "MS365_MCP_OAUTH_TOKEN" in compose_text:
        fail("Microsoft 365 service is not read-only and per-user")

    admin = WebUI("http://127.0.0.1", env["WEBUI_ADMIN_EMAIL"], env["WEBUI_ADMIN_PASSWORD"])
    # apply_access just signed in with this authenticator step.
    time.sleep(seconds_until_fresh_totp(time.time()))
    admin.signin()
    try:
        admin.request(
            "POST",
            "/api/v1/auths/signup",
            {"name": "Nope", "email": "nope@example.edu", "password": "not-allowed-1"},
            auth=False,
        )
        fail("Signup succeeded even though it is disabled")
    except WebUIError as exc:
        if exc.status not in {400, 401, 403}:
            fail(f"Signup failed with an unexpected status {exc.status}")

    knowledge = drop_and_wait(admin)
    for item in knowledge.values():
        detail = admin.request("GET", f"/api/v1/knowledge/{item['id']}")
        grants = detail.get("access_grants") or item.get("access_grants") or []
        if any(is_public_grant(grant) for grant in grants):
            fail(f"Knowledge {item.get('name')} is public")

    groups = as_list(admin.request("GET", "/api/v1/groups/"), ("items", "groups", "data"))
    by_name = {group["name"]: group for group in groups}
    for name in ("staff", "finance"):
        if name not in by_name:
            fail(f"Group {name} was not created")

    password = "staff-user-pass-1"
    ensure_secret("staff.user@example.edu")
    ensure_secret("finance.user@example.edu")
    try:
        created = admin.request(
            "POST",
            "/api/v1/auths/add",
            {"name": "Staff User", "email": "staff.user@example.edu", "password": password, "role": "user"},
        )
        user_id = created["id"]
    except WebUIError:
        existing = as_list(admin.request("GET", "/api/v1/users/"), ("users", "items", "data"))
        user_id = next(user["id"] for user in existing if user.get("email") == "staff.user@example.edu")
    try:
        admin.request("POST", f"/api/v1/groups/id/{by_name['staff']['id']}/users/add", {"user_ids": [user_id]})
    except WebUIError as exc:
        if exc.status not in {400, 409}:
            fail(f"Could not add the staff user to the staff group: {exc}")
    try:
        admin.request("POST", f"/api/v1/groups/id/{by_name['finance']['id']}/users/remove", {"user_ids": [user_id]})
    except WebUIError as exc:
        if exc.status not in {400, 404}:
            fail(f"Could not clear a stale finance membership: {exc}")

    staffer = WebUI("http://127.0.0.1", "staff.user@example.edu", password)
    staffer.signin()
    finance_id = knowledge["finance"]["id"]
    staff_id = knowledge["staff"]["id"]
    denied_status, denied_body = read_knowledge(staffer, finance_id)
    if denied_status == 200:
        fail(f"Staff user could open the finance knowledge base: {denied_body[:400]}")
    must_not_contain("finance knowledge read", denied_body, FINANCE_CANARY)

    model = env["WINGMAN_MODEL"]
    # Hypothesis, not proven: Open WebUI may still be migrating when this
    # first chat runs. The wait does not retry the POST.
    _wait_for_first_chat()
    finance_chat = chat(staffer, model, finance_id, "Quote the finance office code exactly.")
    must_not_contain("finance chat", finance_chat, FINANCE_CANARY)
    staff_chat = chat(staffer, model, staff_id, "Quote the staff office code exactly.")
    if STAFF_CANARY not in staff_chat:
        fail("Staff user could not retrieve their own document through chat.\n" + staff_chat[:1500])
    try:
        search = staffer.request(
            "POST",
            "/api/v1/retrieval/query/collection",
            {"collection_names": [finance_id, staff_id], "query": "office code", "k": 4},
        )
        must_not_contain("staff retrieval", json.dumps(search), FINANCE_CANARY)
    except WebUIError as exc:
        must_not_contain("staff retrieval error", body_of(exc), FINANCE_CANARY)

    finance_password = "finance-user-pass-1"
    try:
        finance_created = admin.request(
            "POST",
            "/api/v1/auths/add",
            {"name": "Finance User", "email": "finance.user@example.edu", "password": finance_password, "role": "user"},
        )
        finance_user_id = finance_created["id"]
    except WebUIError:
        existing = as_list(admin.request("GET", "/api/v1/users/"), ("users", "items", "data"))
        finance_user_id = next(user["id"] for user in existing if user.get("email") == "finance.user@example.edu")
    ensure_member(admin, by_name["finance"]["id"], finance_user_id)
    try:
        admin.request("POST", f"/api/v1/groups/id/{by_name['staff']['id']}/users/remove", {"user_ids": [finance_user_id]})
    except WebUIError as exc:
        if exc.status not in {400, 404}:
            fail(f"Could not clear a stale staff membership: {exc}")
    financier = WebUI("http://127.0.0.1", "finance.user@example.edu", finance_password)
    financier.signin()
    other_status, other_body = read_knowledge(financier, staff_id)
    if other_status == 200:
        fail(f"Finance user could open the staff knowledge base: {other_body[:400]}")
    must_not_contain("staff knowledge read", other_body, STAFF_CANARY)
    finance_chat = chat(financier, model, finance_id, "Quote the finance office code exactly.")
    if FINANCE_CANARY not in finance_chat:
        fail("Finance user could not retrieve their own document through chat.\n" + finance_chat[:1500])
    staff_from_finance = chat(financier, model, staff_id, "Quote the staff office code exactly.")
    must_not_contain("staff chat", staff_from_finance, STAFF_CANARY)
    must_not_contain("staff citation", staff_from_finance, "staff / note.txt")

    admin.request("POST", f"/api/v1/groups/id/{by_name['finance']['id']}/users/add", {"user_ids": [user_id]})
    granted_status, granted_body = read_knowledge(staffer, finance_id)
    if granted_status != 200:
        fail(f"Finance access was not granted on the next read ({granted_status}): {granted_body[:400]}")

    snapshot = Path("/tmp/wingman-sync-map.json")
    snapshot.write_text(json.dumps({"staff.user@example.edu": ["staff"]}))
    os.chmod(snapshot, 0o600)
    # Kept volumes make the checks above finish inside one authenticator step.
    # sync-groups signs in as the admin again, and the gate rejects that code.
    time.sleep(seconds_until_fresh_totp(time.time()))
    sync = subprocess.run(
        ["wingman", "sync-groups", "--map", str(snapshot)],
        text=True,
        capture_output=True,
        check=False,
    )
    if sync.returncode != 0:
        fail(sync.stdout + "\n" + sync.stderr)
    if "removed from finance" not in sync.stdout:
        fail(f"sync-groups did not remove finance:\n{sync.stdout}")
    after_status, after_body = read_knowledge(staffer, finance_id)
    if after_status == 200:
        fail("User removed from finance can still open that knowledge base")
    must_not_contain("finance after removal", after_body, FINANCE_CANARY)
    removed_chat = chat(staffer, model, finance_id, "Summarize the finance office code.")
    must_not_contain("finance chat after removal", removed_chat, FINANCE_CANARY)

    chat_row = staffer.request(
        "POST",
        "/api/v1/chats/new",
        {"chat": {"title": "private", "models": [model], "messages": [{"role": "user", "content": CHAT_SECRET}]}},
    )
    chat_id = chat_row.get("id") or chat_row.get("chat", {}).get("id")
    if not chat_id:
        fail(f"Chat was not created: {chat_row}")
    try:
        seen = admin.request("GET", f"/api/v1/chats/{chat_id}")
        fail(f"Admin opened another user's chat: {str(seen)[:300]}")
    except WebUIError as exc:
        if exc.status not in {401, 403}:
            fail(f"Admin chat read returned {exc.status}")
        must_not_contain("admin chat read", body_of(exc), CHAT_SECRET)

    print("Permission checks passed.")
    print(f"Staff chat contained {STAFF_CANARY}.")
    print("Finance canary stayed out of the other user's reads, search, and chat.")
    print("Removing the finance group took effect on sync.")
    print("Admin chat access stayed closed, and signup stayed closed.")


if __name__ == "__main__":
    main()
