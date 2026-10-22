"""localdesk command. Install and settings use lib.setup; they do not repeat it."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from lib import setup, wizard
from lib.access import membership_edits
from lib.guide import render_index, render_topic
from lib.models import engine_status_lines, format_report, mapped_model_id, rank, try_refresh
from lib.models import detect_hardware
from lib.render_env import parse_env
from lib.webui import WebUI


def _tty():
    try:
        return open("/dev/tty", "r+", encoding="utf-8")
    except OSError:
        return None


def _ask(tty, prompt: str, default: str = "", secret: bool = False) -> str:
    if tty is None:
        raise SystemExit("No terminal is available. Re-run with --config answers.json")
    tty.write(f"{prompt}{f' [{default}]' if default else ''}: ")
    tty.flush()
    if secret:
        value = getpass.getpass(prompt + ": ")
        return value or default
    value = tty.readline().strip()
    return value or default


def prompt_answers() -> dict:
    tty = _tty()
    info = setup.hardware()
    print(f"Memory: {info['ram_gb']} GB. Processor: {info['cpu_cores']} cores. Disk free: {info['disk_free_gb']} GB.")
    print(f"Graphics: {info['gpu_label'] or 'CPU only'}.")
    print(info["concurrency_note"])
    print(f"Recommended: {info['recommended_model']} on {info['engine']}.")
    print(info["note"])
    answers = {
        "org_name": _ask(tty, "Organization name", "LocalDesk"),
        "admin_email": _ask(tty, "Break-glass admin email"),
        "auth": _ask(tty, "Sign-in: entra, ldap, or later", "later"),
        "engine": _ask(tty, "Engine: ollama, vllm, or both", info["engine"] or "ollama"),
        "concurrent_users": int(_ask(tty, "People chatting at once", str(info.get("concurrent_users") or 4)) or "4"),
        "model": _ask(tty, "Model", info["recommended_model"]),
        "groups": _ask(tty, "Groups, comma separated", "staff"),
        "addons": _ask(tty, "Add-ons (searxng,n8n,laya) or blank", ""),
    }
    if answers["auth"] == "entra":
        answers["entra_tenant_id"] = _ask(tty, "Entra tenant ID")
        answers["entra_client_id"] = _ask(tty, "Entra client ID")
        answers["entra_client_secret"] = _ask(tty, "Entra client secret", secret=True)
    if answers["auth"] == "ldap":
        answers["ldap_host"] = _ask(tty, "LDAP host")
        answers["ldap_port"] = "636"
        answers["ldap_use_tls"] = True
        print("Directory connections use LDAPS on port 636.")
        answers["ldap_bind_dn"] = _ask(tty, "Bind DN")
        answers["ldap_bind_password"] = _ask(tty, "Bind password", secret=True)
        answers["ldap_search_base"] = _ask(tty, "Search base")
    return answers


def cmd_install(args) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root: sudo localdesk install")
    if args.config:
        raw = json.loads(Path(args.config).read_text())
    else:
        raw = prompt_answers()
    result = setup.apply(raw)
    print(f"\nOpen {result['url']}")
    print(f"Break-glass admin: {result['admin_email']}")
    print(f"Password file (not printed): {result['credentials_file']}")
    print(result["domain_help"])


def cmd_setup(args) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root: sudo localdesk setup")
    wizard.serve("setup")


def cmd_settings(_args) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root: sudo localdesk settings")
    wizard.serve("settings")


def _compose(*args: str) -> None:
    env = setup.STATE / "env"
    if not env.exists():
        raise SystemExit("LocalDesk is not installed yet.")
    command = ["docker", "compose", "--env-file", str(env), "-f", str(setup.COMPOSE)]
    gpu = setup.STATE / "gpu.yml"
    if gpu.exists():
        command.extend(["-f", str(gpu)])
    values = parse_env(env.read_text())
    for name in setup.profiles_for(values):
        command.extend(["--profile", name])
    command.extend(args)
    subprocess.run(command, check=True, cwd=setup.ROOT / "compose")


def cmd_status(_args) -> None:
    _compose("ps")
    report = setup.STATE / "security-report.json"
    if report.exists():
        print(report.read_text())
    else:
        print("No security scan yet. Run: sudo localdesk security")


def cmd_logs(args) -> None:
    command = ["logs", "--tail", "200"]
    if args.follow:
        command.append("-f")
    if args.service:
        command.append(args.service)
    _compose(*command)


def cmd_update(args) -> None:
    from lib.supply import assert_minimums, assert_versions_match_lock, confirm_update, update_briefing, verify_live_digests

    assert_versions_match_lock()
    assert_minimums()
    print(update_briefing(), end="")
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("Refusing to update without a yes. Re-run with --yes after reading the notes.")
        answer = input("Back up and apply this pinned update? Type yes: ")
        if not confirm_update(answer):
            raise SystemExit("Update cancelled. Nothing was changed.")
    verify_live_digests()
    cmd_backup(argparse.Namespace(dest=None))
    _compose("pull")
    _compose("up", "-d")
    print("Updated to the pinned versions in VERSIONS. Containers were not floated to latest.")


def cmd_backup(args) -> None:
    from lib.supply import restic_backup

    target = Path(args.dest or "/srv/localdesk/backups") / "manual"
    target.mkdir(parents=True, exist_ok=True)
    dump = target / "postgres.sql"
    with dump.open("w") as handle:
        subprocess.run(
            ["docker", "compose", "--env-file", str(setup.STATE / "env"), "-f", str(setup.COMPOSE), "exec", "-T", "db", "pg_dump", "-U", "localdesk", "localdesk"],
            check=True,
            cwd=setup.ROOT / "compose",
            stdout=handle,
        )
    os.chmod(dump, 0o600)
    env = parse_env((setup.STATE / "env").read_text())
    repository = Path("/srv/localdesk/restic")
    restic_backup([dump, Path("/srv/localdesk/shared"), setup.STATE], repository, env.get("RESTIC_PASSWORD", ""))
    print(f"Encrypted backup stored in {repository}. The password was not printed.")


def cmd_security(_args) -> None:
    script = setup.ROOT / "scripts" / "security_scan.py"
    subprocess.run([sys.executable, str(script)], check=True)
    report = setup.STATE / "security-report.json"
    if report.exists():
        print(report.read_text())


def cmd_restore(args) -> None:
    dump = Path(args.path)
    _compose("stop", "open-webui", "ingest")
    subprocess.run(
        ["docker", "compose", "--env-file", str(setup.STATE / "env"), "-f", str(setup.COMPOSE), "exec", "-T", "db", "psql", "-U", "localdesk", "localdesk"],
        check=True,
        cwd=setup.ROOT / "compose",
        stdin=dump.open(),
    )
    _compose("up", "-d")
    print("Restore finished.")


def cmd_enable(args) -> None:
    _toggle(args.addon, True)


def cmd_disable(args) -> None:
    _toggle(args.addon, False)


def _toggle(addon: str, enabled: bool) -> None:
    path = setup.STATE / "answers.json"
    answers = json.loads(path.read_text())
    addons = set(answers.get("addons") or [])
    if enabled:
        addons.add(addon)
    else:
        addons.discard(addon)
    answers["addons"] = sorted(addons)
    if addon == "m365":
        answers["m365"] = enabled
    setup.apply(answers)


def cmd_add_user(args) -> None:
    env = parse_env((setup.STATE / "env").read_text())
    client = WebUI("http://127.0.0.1", env["WEBUI_ADMIN_EMAIL"], env["WEBUI_ADMIN_PASSWORD"])
    client.signin()
    password = os.urandom(9).hex()
    client.request(
        "POST",
        "/api/v1/auths/add",
        {"name": args.name or args.email.split("@")[0], "email": args.email, "password": password, "role": "user"},
    )
    print(f"Created {args.email}")
    print(f"One-time password (shown once): {password}")


def cmd_group(args) -> None:
    folder = setup.SHARED / args.name
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o2770)
    print(f"Folder ready: {folder}")
    print("Drop files there. Ingest adds them to that group's knowledge base.")


def cmd_grant(args) -> None:
    answers = json.loads((setup.STATE / "answers.json").read_text())
    tools = set(answers.get("tool_groups") or [])
    if args.resource in {"code", "m365", "search"}:
        tools.add(args.group)
        answers["tool_groups"] = sorted(tools)
    if args.resource == "model":
        models = set(answers.get("model_groups") or [])
        models.add(args.group)
        answers["model_groups"] = sorted(models)
    if args.resource == "search":
        addons = set(answers.get("addons") or [])
        addons.add("searxng")
        answers["addons"] = sorted(addons)
    setup.apply(answers)


def _as_list(payload, keys: tuple[str, ...]) -> list:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            if isinstance(payload.get(key), list):
                return payload[key]
    raise SystemExit("Open WebUI returned an unexpected list.")


def cmd_sync_groups(args) -> None:
    """Replace managed group membership from an identity-provider snapshot.

    The map is a JSON object of email to group names. An empty list removes
    that person from every group LocalDesk manages, including their last one.
    """
    env = parse_env((setup.STATE / "env").read_text())
    snapshot = json.loads(Path(args.map).read_text())
    managed = {name for name in env.get("LOCALDESK_GROUPS", "").split(",") if name}
    client = WebUI("http://127.0.0.1", env["WEBUI_ADMIN_EMAIL"], env["WEBUI_ADMIN_PASSWORD"])
    client.signin()
    groups = _as_list(client.request("GET", "/api/v1/groups/"), ("items", "groups", "data"))
    by_name = {group["name"]: group for group in groups}
    for name in sorted(managed):
        if name not in by_name:
            created = client.request(
                "POST",
                "/api/v1/groups/create",
                {"name": name, "description": f"Directory group {name}"},
            )
            by_name[name] = created
    users = _as_list(client.request("GET", "/api/v1/users/"), ("users", "items", "data"))
    by_email = {user.get("email", "").lower(): user for user in users}

    def member_ids(group: dict) -> set[str]:
        payload = client.request("GET", f"/api/v1/groups/id/{group['id']}/members")
        items = payload.get("items", []) if isinstance(payload, dict) else payload
        return {item["id"] for item in items if isinstance(item, dict) and item.get("id")}

    members = {name: member_ids(group) for name, group in by_name.items()}
    for email, names in snapshot.items():
        user = by_email.get(email.lower())
        if not user:
            raise SystemExit(f"No LocalDesk user for {email}")
        user_id = user["id"]
        wanted = set(names or [])
        add, remove = membership_edits(members, user_id, wanted, managed)
        for name in sorted(add):
            client.request("POST", f"/api/v1/groups/id/{by_name[name]['id']}/users/add", {"user_ids": [user_id]})
            members[name].add(user_id)
            print(f"{email}: added to {name}")
        for name in sorted(remove):
            client.request("POST", f"/api/v1/groups/id/{by_name[name]['id']}/users/remove", {"user_ids": [user_id]})
            members[name].discard(user_id)
            print(f"{email}: removed from {name}")
        if not add and not remove:
            print(f"{email}: already matches the directory")


def _require_root(command: str) -> None:
    if os.geteuid() != 0:
        raise SystemExit(f"Run as root: sudo localdesk {command}")


def _load_answers() -> dict:
    path = setup.STATE / "answers.json"
    if not path.exists():
        raise SystemExit("LocalDesk is not installed yet.")
    return json.loads(path.read_text())


def cmd_engine_set(args) -> None:
    _require_root("engine set")
    answers = _load_answers()
    answers["engine"] = args.name
    if answers.get("model"):
        mapped = mapped_model_id(answers["model"], args.name)
        if mapped:
            answers["model"] = mapped
        else:
            answers.pop("model", None)
            print(f"{args.name} has no build of the current model. LocalDesk will pick one that fits.")
    # apply() runs compose up -d. It does not delete volumes.
    result = setup.apply(answers)
    print(f"Engine is {args.name}. Open {result['url']}")


def cmd_engine_status(_args) -> None:
    path = setup.STATE / "env"
    if not path.exists():
        raise SystemExit("LocalDesk is not installed yet.")
    env = parse_env(path.read_text())
    print("\n".join(engine_status_lines(env)))


def cmd_models_recommend(args) -> None:
    hardware = detect_hardware()
    kwargs = {"users": args.users, "vision": args.vision, "engine": args.engine}
    if not args.offline:
        kwargs["catalog"] = try_refresh(log=print)
    report = rank(hardware, **kwargs)
    print(format_report(report))


def cmd_models_install(args) -> None:
    _require_root("models install")
    answers = _load_answers()
    answers["model"] = args.name
    answers["allow_unfit"] = True
    if args.engine:
        answers["engine"] = args.engine
    result = setup.apply(answers)
    print(f"Installed {args.name}. Open {result['url']}")
    print("If a capability check warned, the model is still installed. Read the lines above before pointing staff at it.")


def cmd_models_test(_args) -> None:
    _require_root("models test")
    path = setup.STATE / "env"
    if not path.exists():
        raise SystemExit("LocalDesk is not installed yet.")
    env = parse_env(path.read_text())
    setup._capability_check(env, print)


def cmd_help(args) -> None:
    if not args.topic:
        print(render_index(), end="")
        return
    text = render_topic(args.topic)
    if text is None:
        print(render_index(), end="")
        raise SystemExit(f"No explanation for {args.topic!r}. Topics are listed above.")
    print(text, end="")


def cmd_domain(args) -> None:
    result = setup.set_domain(args.name)
    print(result["url"])
    print(result["domain_help"])


def cmd_uninstall(args) -> None:
    if not args.yes:
        raise SystemExit("Refusing to uninstall without --yes")
    try:
        _compose("down")
    except SystemExit:
        pass
    if args.purge:
        subprocess.run(["docker", "volume", "ls", "-q", "--filter", "name=localdesk_"], check=False)
        print("Volumes were not deleted automatically. Remove localdesk_* volumes with docker volume rm if you are sure.")
        shutil.rmtree("/etc/localdesk", ignore_errors=True)
    print("LocalDesk services stopped.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="localdesk")
    sub = parser.add_subparsers(dest="command", required=True)
    install = sub.add_parser("install")
    install.add_argument("--config")
    install.set_defaults(func=cmd_install)
    setup_cmd = sub.add_parser("setup")
    setup_cmd.set_defaults(func=cmd_setup)
    settings = sub.add_parser("settings")
    settings.set_defaults(func=cmd_settings)
    sub.add_parser("status").set_defaults(func=cmd_status)
    logs = sub.add_parser("logs")
    logs.add_argument("service", nargs="?")
    logs.add_argument("-f", "--follow", action="store_true")
    logs.set_defaults(func=cmd_logs)
    update = sub.add_parser("update")
    update.add_argument("--yes", action="store_true")
    update.set_defaults(func=cmd_update)
    sub.add_parser("security").set_defaults(func=cmd_security)
    backup = sub.add_parser("backup")
    backup.add_argument("dest", nargs="?")
    backup.set_defaults(func=cmd_backup)
    restore = sub.add_parser("restore")
    restore.add_argument("path")
    restore.set_defaults(func=cmd_restore)
    enable = sub.add_parser("enable")
    enable.add_argument("addon")
    enable.set_defaults(func=cmd_enable)
    disable = sub.add_parser("disable")
    disable.add_argument("addon")
    disable.set_defaults(func=cmd_disable)
    add_user = sub.add_parser("add-user")
    add_user.add_argument("email")
    add_user.add_argument("name", nargs="?")
    add_user.set_defaults(func=cmd_add_user)
    invite = sub.add_parser("invite")
    invite.add_argument("email")
    invite.add_argument("name", nargs="?")
    invite.set_defaults(func=cmd_add_user)
    group = sub.add_parser("group")
    group.add_argument("name")
    group.set_defaults(func=cmd_group)
    grant = sub.add_parser("grant")
    grant.add_argument("group")
    grant.add_argument("resource", choices=["model", "code", "m365", "search"])
    grant.set_defaults(func=cmd_grant)
    sync = sub.add_parser("sync-groups")
    sync.add_argument("--map", required=True, help="JSON file of email to group names")
    sync.set_defaults(func=cmd_sync_groups)
    engine = sub.add_parser("engine")
    engine_sub = engine.add_subparsers(dest="engine_command", required=True)
    engine_set = engine_sub.add_parser("set")
    engine_set.add_argument("name", choices=["ollama", "vllm", "both"])
    engine_set.set_defaults(func=cmd_engine_set)
    engine_status = engine_sub.add_parser("status")
    engine_status.set_defaults(func=cmd_engine_status)
    models = sub.add_parser("models")
    models_sub = models.add_subparsers(dest="models_command", required=True)
    recommend = models_sub.add_parser("recommend")
    recommend.add_argument("--users", type=int, default=4)
    recommend.add_argument("--vision", action="store_true")
    recommend.add_argument("--engine", choices=["ollama", "vllm", "both"], default=None)
    recommend.add_argument("--offline", action="store_true")
    recommend.set_defaults(func=cmd_models_recommend)
    install_model = models_sub.add_parser("install")
    install_model.add_argument("name")
    install_model.add_argument("--engine", choices=["ollama", "vllm", "both"])
    install_model.set_defaults(func=cmd_models_install)
    test_model = models_sub.add_parser("test")
    test_model.set_defaults(func=cmd_models_test)
    help_cmd = sub.add_parser("help")
    help_cmd.add_argument("topic", nargs="?")
    help_cmd.set_defaults(func=cmd_help)
    domain = sub.add_parser("domain")
    domain.add_argument("name")
    domain.set_defaults(func=cmd_domain)
    uninstall = sub.add_parser("uninstall")
    uninstall.add_argument("--purge", action="store_true")
    uninstall.add_argument("--yes", action="store_true")
    uninstall.set_defaults(func=cmd_uninstall)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
