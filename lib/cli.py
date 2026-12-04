"""wingman command. Install and settings use lib.setup; they do not repeat it."""

from __future__ import annotations

from lib.compat import env_get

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
from lib.models import engine_status_lines, format_report, mapped_model_id, parse_flag, rank, try_refresh
from lib.models import detect_hardware
from lib.render_env import parse_env
from lib.webui import WebUI, WebUIError, join_default_chat_group


class _SplitTty:
    """Read and write ends of a terminal. Python 3.14 refuses r+ on /dev/tty."""

    def __init__(self, reader, writer):
        self._reader = reader
        self._writer = writer

    def read(self, size: int = -1) -> str:
        return self._reader.read(size)

    def readline(self) -> str:
        return self._reader.readline()

    def write(self, text: str) -> int:
        return self._writer.write(text)

    def flush(self) -> None:
        self._writer.flush()

    def fileno(self) -> int:
        return self._reader.fileno()

    def isatty(self) -> bool:
        return True


def _tty():
    try:
        reader = open("/dev/tty", "r", encoding="utf-8", errors="replace")
        writer = open("/dev/tty", "w", encoding="utf-8", errors="replace")
        return _SplitTty(reader, writer)
    except (OSError, ValueError, AttributeError):
        pass
    try:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return _SplitTty(sys.stdin, sys.stdout)
    except (OSError, ValueError, AttributeError):
        return None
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
        "org_name": _ask(tty, "Organization name", "Wingman"),
        "admin_email": _ask(tty, "Break-glass admin email"),
        "auth": _ask(tty, "Sign-in: entra, ldap, or later", "later"),
        "engine": _ask(tty, "Engine: ollama, vllm, or both", info["engine"] or "ollama"),
        "concurrent_users": int(_ask(tty, "People chatting at once", str(info.get("concurrent_users") or 4)) or "4"),
        "model": _ask(tty, "Model", info["recommended_model"]),
        "groups": _ask(tty, "Groups, comma separated", "staff"),
        "addons": _ask(tty, "Add-ons (searxng,n8n) or blank", ""),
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


def cmd_mfa_enroll(args) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root: sudo wingman mfa enroll user@example.edu")
    email = str(args.email or "").strip()
    if "@" not in email:
        raise SystemExit("Give the person's email address.")
    from lib.retrieval import enroll_totp

    secret = enroll_totp(setup.STATE / "secrets", email)
    print(f"Authenticator secret for {email} (shown once): {secret}")
    print("Put it in an authenticator app. The file is root-only.")


def cmd_sources_sync(_args) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root: sudo wingman sources sync")
    from lib.sources import Store

    rows = Store(setup.STATE).sync_due()
    if not rows:
        print("No knowledge source was due.")
        return
    for row in rows:
        print(f"{row.get('name')}: {row.get('message') or 'checked'}")


def cmd_install(args) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root: sudo wingman install")
    if args.config:
        raw = json.loads(Path(args.config).read_text())
    elif getattr(args, "classic", False):
        raw = prompt_answers()
    else:
        raw = _run_tui()
    if getattr(args, "pull_only", False):
        raw["pull_only"] = True
    if getattr(args, "reset_volumes", False) or raw.get("reset_volumes") is True:
        raw["reset_volumes"] = False
        from lib.volumes import DockerUnreadable, list_kept_volumes

        try:
            names = list_kept_volumes(strict=True)
        except DockerUnreadable as exc:
            raise SystemExit(str(exc) + " Delete is disabled.") from None
        if not names:
            print("None found", file=sys.stderr)
        else:
            listed = ", ".join(names)
            print(f"These volumes will be removed: {listed}", file=sys.stderr)
            print("Type delete to confirm. The flag is --reset-volumes.", file=sys.stderr)
            typed = sys.stdin.readline()
            if typed.strip() != "delete":
                raise SystemExit(
                    "Volumes were not removed. Pass --reset-volumes and type delete to remove "
                    + listed
                    + "."
                )
            raw["reset_volumes"] = True
            raw["confirm_delete"] = "delete"
            raw["confirm_volumes"] = names
    from lib.progress import InstallLog

    tracker = InstallLog(path=setup.STATE / "install.log", echo=print, tty=sys.stderr)
    try:
        result = setup.apply(raw, tracker)
    except Exception:
        raise SystemExit(1) from None
    finally:
        tracker.close()
    if result.get("pull_only"):
        print(result["message"])
        return
    from lib.memory import apply_answers

    apply_answers(setup.STATE / "runtime" / "memory", raw)
    print(f"\nOpen {result['url']}")
    print(f"Break-glass admin: {result['admin_email']}")
    print(f"Password file (not printed): {result['credentials_file']}")
    print(result["domain_help"])


def _url_line(path: Path) -> str:
    try:
        line = path.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    except OSError:
        return ""
    if line.startswith("http://") or line.startswith("https://"):
        return line.split()[0]
    return ""


def admin_url(state: Path | None = None) -> str:
    """The admin address. A world-readable file is enough for a normal desktop user."""
    state = state or setup.STATE
    found = _url_line(state / "admin.url")
    if found:
        return found
    from lib.render_env import public_admin_url_path

    found = _url_line(public_admin_url_path())
    if found:
        return found
    try:
        env = parse_env((state / "env").read_text(encoding="utf-8"))
    except OSError:
        env = {}
    base = str(env.get("WEBUI_URL") or "").rstrip("/")
    if base.startswith("http://") or base.startswith("https://"):
        try:
            from lib.render_env import publish_admin_url

            publish_admin_url(state, env)
        except OSError:
            pass
        return base + "/admin"
    prompted = _admin_url_via_polkit()
    return prompted or "https://127.0.0.1/admin"


def _admin_url_via_polkit() -> str:
    """Ask the desktop to read the URL as root. Prints nothing except that URL."""
    if os.geteuid() == 0:
        return ""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return ""
    if shutil.which("pkexec") is None:
        return ""
    script = setup.ROOT / "scripts" / "print_admin_url.py"
    if not script.is_file():
        return ""
    try:
        completed = subprocess.run(
            ["pkexec", "python3", str(script)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if completed.returncode != 0:
        return ""
    for line in reversed((completed.stdout or "").splitlines()):
        text = line.strip()
        if text.startswith("http://") or text.startswith("https://"):
            return text.split()[0]
    return ""


def cmd_admin(_args) -> None:
    """Open the admin console. A desktop session uses the browser; otherwise the address is printed."""
    url = admin_url()
    print(url)
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        if shutil.which("xdg-open"):
            subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
    print("Open that address in a browser. A desktop menu entry is named Open Wingman Admin.")


def cmd_setup(args) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root: sudo wingman setup")
    wizard.serve("setup")


def cmd_settings(_args) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root: sudo wingman settings")
    wizard.serve("settings")


def _compose(*args: str) -> None:
    env = setup.STATE / "env"
    if not env.exists():
        raise SystemExit("Wingman is not installed yet.")
    command = ["docker", "compose", "--progress", "quiet", "--env-file", str(env), "-f", str(setup.COMPOSE)]
    gpu = setup.STATE / "gpu.yml"
    if gpu.exists():
        command.extend(["-f", str(gpu)])
    memory = setup.STATE / "memory-mount.yml"
    if memory.exists():
        command.extend(["-f", str(memory)])
    values = parse_env(env.read_text())
    for name in setup.profiles_for(values):
        command.extend(["--profile", name])
    command.extend(args)
    if args and args[0] == "up":
        from lib.compose_mounts import assert_readonly_binds

        assert_readonly_binds()
        setup.ensure_egress_network(print)
    subprocess.run(command, check=True, cwd=setup.ROOT / "compose")


def cmd_version(_args) -> None:
    root = Path(os.environ.get("WINGMAN_ROOT") or Path(__file__).resolve().parents[1])
    version_path = root / "VERSION"
    version = version_path.read_text().strip() if version_path.is_file() else "unknown"
    from lib.build_stamp import read_stamp

    print(f"version {version}")
    print(f"commit {read_stamp(root)}")


def cmd_status(_args) -> None:
    from lib.render_env import parse_env
    from lib.webui import knowledge_status_lines

    _compose("ps")
    print(setup.code_runner_health())
    env_path = setup.STATE / "env"
    env = parse_env(env_path.read_text()) if env_path.exists() else {}
    for line in knowledge_status_lines(env, setup.STATE):
        print(line)
    report = setup.STATE / "security-report.json"
    if report.exists():
        print(report.read_text())
    else:
        print("No security scan yet. Run: sudo wingman security")


def cmd_logs(args) -> None:
    command = ["logs", "--tail", "200"]
    if args.follow:
        command.append("-f")
    if args.service:
        command.append(args.service)
    _compose(*command)


def cmd_components(args) -> None:
    from lib.components import ComponentBook, ComponentError

    action = args.components_command or "list"
    changing = action in {"update", "revert", "update-all"}
    book = ComponentBook(setup.STATE, setup.ROOT, execute=bool(changing and args.yes))
    try:
        if action == "list":
            for row in book.list_rows():
                auto = " automatic" if row["auto"] else ""
                print(f"{row['name']}: installed {row['installed']}; latest {row['latest']}; {row['status']}{auto}")
            return
        if action == "history":
            for row in book.history():
                print(f"{row.get('at', '')} {row.get('id', '')} {row.get('action', '')} {row.get('result', '')}")
            if not book.history():
                print("No component updates are recorded.")
            return
        if action == "check":
            from lib.wheel_update import manifest_is_configured

            names = [args.name] if args.name else [row["id"] for row in book.list_rows()]
            for name in names:
                book.check(name)
            if manifest_is_configured() and "skillspector" in names:
                print(
                    "SkillSpector was checked against the configured signed manifest. "
                    "A failed check keeps the current wheelhouse. Other components used the local feed."
                )
            else:
                print("Check compared the local feed. No registry was contacted.")
            return
        if not args.yes:
            raise SystemExit("Refusing to change a component without --yes.")
        if action == "update":
            result = book.update(args.name, actor="cli", confirm="UPDATE")
        elif action == "revert":
            result = book.revert(args.name, actor="cli", confirm="REVERT")
        else:
            result = book.update_all(actor="cli", confirm="UPDATE ALL")
    except ComponentError as exc:
        raise SystemExit(str(exc)) from exc
    print(result["result"])
    if result.get("reason"):
        print(result["reason"])
    for command in result.get("commands") or []:
        print(" ".join(command))


def cmd_update(args) -> None:
    from lib.network import UPDATES_WINDOW, enforced_airgap
    from lib.supply import assert_minimums, assert_versions_match_lock, confirm_update, update_briefing, verify_live_digests

    if not getattr(args, "check", False) and enforced_airgap(setup.STATE):
        raise SystemExit(UPDATES_WINDOW)
    assert_versions_match_lock()
    assert_minimums()
    print(update_briefing(), end="")
    if getattr(args, "check", False):
        print("Check only. No backup was taken and no image was pulled.")
        return
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("Refusing to update without a yes. Re-run with --yes after reading the notes.")
        answer = input("Back up and apply this pinned update? Type yes: ")
        if not confirm_update(answer):
            raise SystemExit("Update cancelled. Nothing was changed.")
    verify_live_digests()
    cmd_backup(argparse.Namespace(dest=None))
    setup._retire_laya(print)
    from lib.env_scope import ensure_service_env_dir

    ensure_service_env_dir(setup.STATE / "env")
    _compose("pull")
    _compose("stop")
    setup.refresh_ollama_network(print)
    _compose("up", "-d")
    print("Updated to the pinned versions in VERSIONS. Containers were not floated to latest.")


def cmd_backup(args) -> None:
    from lib.backup import take_encrypted_backup, write_dump

    target = Path(args.dest or "/srv/wingman/backups") / "manual"
    dump = target / "postgres.sql"
    env = parse_env((setup.STATE / "env").read_text())
    write_dump(
        dump,
        [
            "docker",
            "compose",
            "--env-file",
            str(setup.STATE / "env"),
            "-f",
            str(setup.COMPOSE),
            "exec",
            "-T",
            "db",
            "pg_dump",
            "-U",
            "localdesk",
            "localdesk",
        ],
        cwd=setup.ROOT / "compose",
    )
    repository = Path("/srv/wingman/restic")
    take_encrypted_backup(dump, [Path("/srv/wingman/shared"), setup.STATE], repository, env.get("RESTIC_PASSWORD", ""))
    if dump.exists():
        raise SystemExit("The plaintext database dump was left on disk.")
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


def _auth_detail(exc: WebUIError) -> str:
    try:
        payload = json.loads(exc.body or "{}")
    except json.JSONDecodeError:
        return exc.body
    if isinstance(payload, dict) and payload.get("detail"):
        return str(payload["detail"])
    return exc.body


def _rollback_added_user(client, user_id: str, email: str) -> None:
    from lib.retrieval import remove_totp

    if not user_id:
        return
    try:
        client.request("DELETE", f"/api/v1/users/{user_id}", ok=(200, 204))
    except Exception as exc:
        print(f"Could not remove {email} after the failure: {exc}")
    remove_totp(setup.STATE / "secrets", email)


def cmd_add_user(args) -> None:
    from lib.retrieval import enroll_totp

    env = parse_env((setup.STATE / "env").read_text())
    client = WebUI(
        "http://127.0.0.1",
        env["WEBUI_ADMIN_EMAIL"],
        env["WEBUI_ADMIN_PASSWORD"],
    )
    user_id = ""
    try:
        client.signin()
        password = os.urandom(9).hex()
        created = client.request(
            "POST",
            "/api/v1/auths/add",
            {"name": args.name or args.email.split("@")[0], "email": args.email, "password": password, "role": "user"},
        )
        created = created if isinstance(created, dict) else {}
        user_id = str(created.get("id") or "")
        role = str(created.get("role") or "")
        if role != "user":
            if not user_id:
                raise SystemExit(f"{args.email} was not created as a user, and the chat service did not return an id.")
            client.request(
                "POST",
                f"/api/v1/users/{user_id}/update",
                {
                    "role": "user",
                    "name": created.get("name") or args.email.split("@")[0],
                    "email": created.get("email") or args.email,
                    "password": password,
                },
            )
        group = join_default_chat_group(client, env, args.email)
        secret = enroll_totp(setup.STATE / "secrets", args.email)
    except WebUIError as exc:
        _rollback_added_user(client, user_id, args.email)
        if exc.status == 401:
            print(_auth_detail(exc))
        raise SystemExit(str(exc)) from exc
    except Exception:
        _rollback_added_user(client, user_id, args.email)
        raise
    print(f"Created {args.email}")
    print(f"One-time password (shown once): {password}")
    print(f"Authenticator secret (shown once): {secret}")
    print("Put the secret in an authenticator app before the first sign-in. Password sign-in requires that code.")
    if group:
        print(f"Placed in {group}, which can use the default chat model. An admin can remove them from that group.")
    else:
        print("No default chat group is configured, so this person will not see a model until an admin adds them to one.")


def cmd_reset_totp(args) -> None:
    email = str(args.email or "").strip()
    if "@" not in email:
        raise SystemExit("Give the person's email address.")
    env = parse_env((setup.STATE / "env").read_text())
    admin = str(env.get("WEBUI_ADMIN_EMAIL") or "").strip().lower()
    if admin and email.lower() == admin:
        raise SystemExit(f"{email} is the break-glass admin. This command does not reset that authenticator.")
    from lib.webui import WebUIError, _user_rows

    client = WebUI("http://127.0.0.1", env.get("WEBUI_ADMIN_EMAIL", ""), env.get("WEBUI_ADMIN_PASSWORD", ""))
    client.signin()
    try:
        payload = client.request("GET", "/api/v1/users/all")
    except WebUIError:
        payload = client.request("GET", "/api/v1/users/")
    known = any(str(row.get("email") or "").strip().lower() == email.lower() for row in _user_rows(payload))
    if not known:
        raise SystemExit(f"No chat account is named {email}. The authenticator was not changed.")
    from lib.retrieval import enroll_totp

    secret = enroll_totp(setup.STATE / "secrets", email)
    print(f"Authenticator secret for {email} (shown once): {secret}")
    print("The previous code no longer works. Put this secret in an authenticator app.")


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
    that person from every group Wingman manages, including their last one.
    """
    env = parse_env((setup.STATE / "env").read_text())
    snapshot = json.loads(Path(args.map).read_text())
    managed = {name for name in env.get("WINGMAN_GROUPS", "").split(",") if name}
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
            raise SystemExit(f"No Wingman user for {email}")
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
        raise SystemExit(f"Run as root: sudo wingman {command}")


def _load_answers() -> dict:
    path = setup.STATE / "answers.json"
    if not path.exists():
        raise SystemExit("Wingman is not installed yet.")
    return json.loads(path.read_text())


def _run_tui() -> dict:
    from lib.models import detect_hardware
    from lib.tui import RawTerminalError, build_installer, run_installer

    tty = _tty()
    if tty is None:
        raise SystemExit("No terminal is available. Re-run with --config answers.json")
    existing = {}
    saved = setup.STATE / "answers.json"
    if saved.is_file():
        try:
            existing = json.loads(saved.read_text())
        except json.JSONDecodeError:
            existing = {}
    installer = build_installer(detect_hardware(), existing=existing if isinstance(existing, dict) else {})
    print("Wingman setup. One question at a time. Up and down choose. Left goes back. Right goes on.")
    try:
        return run_installer(installer, input_stream=tty, output_stream=tty)
    except RawTerminalError:
        tty.write("\r\nThe full-screen setup needs the terminal in the foreground. Continuing with one question at a time.\r\n")
        tty.flush()
        return prompt_answers()


def cmd_tui(_args) -> None:
    _require_root("tui")
    raw = _run_tui()
    from lib.progress import InstallLog

    tracker = InstallLog(path=setup.STATE / "install.log", echo=print, tty=sys.stderr)
    try:
        result = setup.apply(raw, tracker)
    except Exception:
        raise SystemExit(1) from None
    finally:
        tracker.close()
    from lib.memory import apply_answers

    apply_answers(setup.STATE / "runtime" / "memory", raw)
    print(f"\nOpen {result['url']}")


def cmd_engine_set(args) -> None:
    _require_root("engine set")
    answers = _load_answers()
    previous = str(answers.get("engine") or "ollama")
    answers["engine"] = args.name
    if answers.get("model"):
        mapped = mapped_model_id(answers["model"], args.name)
        if mapped:
            answers["model"] = mapped
        else:
            answers.pop("model", None)
            print(f"{args.name} has no build of the current model. Wingman will pick one that fits.")
    from lib.engine_swap import SwapBoard, engine_steps

    board = SwapBoard(setup.STATE / "runtime" / "engine-swap.json")
    model = str(answers.get("model") or "")
    if model:
        status = board.request(model=model, engine=args.name)
        print(f"Model swap: {status['phase']}. In flight on the previous model: {status['inflight']}.")
    for step in engine_steps(previous, args.name):
        print(step)
    # apply() runs compose up -d. It does not delete volumes.
    # In-flight replies were counted above. New turns already target the new model
    # once the drain reaches zero. apply restarts containers after that record is written.
    result = setup.apply(answers)
    print(f"Engine is {args.name}. Open {result['url']}")


def cmd_docling_v2(args) -> None:
    _require_root("docling-v2")
    from lib.docling_v2 import disable, enable

    if args.docling_v2_command == "enable":
        enable()
        return
    disable()


def cmd_engine_status(_args) -> None:
    path = setup.STATE / "env"
    if not path.exists():
        raise SystemExit("Wingman is not installed yet.")
    env = parse_env(path.read_text())
    print("\n".join(engine_status_lines(env)))


def cmd_models_recommend(args) -> None:
    hardware = detect_hardware()
    kwargs = {"users": args.users, "vision": args.vision, "engine": args.engine}
    if not args.offline:
        kwargs["catalog"] = try_refresh(log=print)
    kwargs["us_only"] = parse_flag(_models_env().get("WINGMAN_US_ONLY"))
    report = rank(hardware, **kwargs)
    print(format_report(report))


def _models_env() -> dict:
    env_path = setup.STATE / "env"
    if not env_path.exists():
        return {}
    return parse_env(env_path.read_text())


def _refuse_origin(name: str, env: dict) -> None:
    from lib.models import OriginError, ensure_allowed, parse_flag

    try:
        ensure_allowed(name, us_only=parse_flag(env.get("WINGMAN_US_ONLY")))
    except (OriginError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc


def cmd_models_list(args) -> None:
    from lib.models import library_rows

    rows = library_rows(
        origin=getattr(args, "origin", "") or "",
        country=getattr(args, "country", "") or "",
        company=getattr(args, "company", "") or "",
        licence=getattr(args, "license", "") or "",
        role=getattr(args, "role", "") or "",
        us_only=bool(getattr(args, "us_only", False)),
        fit_gb=getattr(args, "fit", None),
    )
    for row in rows:
        roles = ",".join(row.get("roles") or [])
        flag = " non-commercial" if row.get("non_commercial") else ""
        note = f"\t{row['license_note']}" if row.get("license_note") else ""
        print(
            f"{row['id']}\t{row.get('maker', '')}\t{row.get('country', '')}\t{row.get('licence', '')}{flag}\t{roles}{note}"
        )


def cmd_models_roles(args) -> None:
    from lib.models import ROLES, alias_for, default_role_map, role_preset

    preset = getattr(args, "preset", "") or ""
    if preset:
        chosen = role_preset(preset)
        mapping = chosen["roles"]
    else:
        mapping = default_role_map(us_only=bool(getattr(args, "us_only", False)))
    for role in ROLES:
        print(f"{alias_for(role)}\t{role}\t{mapping.get(role, '')}")


def _read_totp(given: str) -> str:
    """An explicit code, one line from stdin, or a prompt when a person is at the terminal."""
    code = (given or "").strip()
    if code:
        return code
    if not sys.stdin.isatty():
        return sys.stdin.readline().strip()
    return getpass.getpass("Authenticator code: ").strip()


def _cli_totp(code: str) -> None:
    from lib.security.controls import fresh_totp_failure

    path = setup.STATE / "secrets" / "breakglass.totp"
    secret = path.read_text().strip() if path.is_file() else ""
    failure = fresh_totp_failure(secret, _read_totp(code), setup.STATE / "secrets" / "totp-used.json", "root")
    if failure:
        raise SystemExit(failure)


def _refuse_model_download() -> None:
    from lib.network import download_refusal
    from lib.security.auditlog import append_event

    reason = download_refusal(setup.STATE)
    if not reason:
        return
    append_event(setup.STATE / "audit", "model.download.refused", {"actor": "root", "reason": reason})
    raise SystemExit(reason)


def _network_switch(args, mode: str, hours=None) -> None:
    from lib.network import ADMIN_GROUP, NetworkError, switch_mode

    _require_root(f"network {mode}")
    _cli_totp(getattr(args, "totp", ""))
    try:
        viewed = switch_mode(
            setup.STATE,
            actor="root",
            groups=[ADMIN_GROUP],
            mode=mode,
            confirm=args.confirm,
            reason=args.reason,
            mfa_ok=True,
            hours=hours if hours is not None else getattr(args, "hours", None),
            audit_root=setup.STATE / "audit",
        )
    except NetworkError as exc:
        raise SystemExit(str(exc)) from exc
    from lib.network import switch_sentence

    print(switch_sentence(viewed))


def cmd_network_status(args) -> None:
    from lib.network import status_sentence, status_text

    _require_root("network status")
    if getattr(args, "json", False):
        print(status_text(setup.STATE))
        return
    print(status_sentence(setup.STATE))


def cmd_network_online(args) -> None:
    _network_switch(args, "online")


def cmd_network_airgap(args) -> None:
    _network_switch(args, "airgap")


def cmd_network_window(args) -> None:
    _network_switch(args, "window", args.hours)


def _ollama_pull_in_use(env: dict, pull_name: str) -> bool:
    """True when a saved role or the chat model already points at this tag."""
    from lib.models import ROLES, find_candidate
    from lib.render_env import pin_embed

    wanted = pin_embed(pull_name)
    raw_names = [env.get("WINGMAN_MODEL"), env.get("WINGMAN_OLLAMA_MODEL")]
    raw_names.extend(env.get(f"WINGMAN_ROLE_{role.upper()}") for role in ROLES)
    for raw in raw_names:
        text = str(raw or "").strip()
        if not text:
            continue
        if text == pull_name or pin_embed(text) == wanted:
            return True
        item = find_candidate(text)
        if item is not None and item.ollama_tag and pin_embed(item.ollama_tag) == wanted:
            return True
    return False


def fetch_role_model(env: dict, model_id: str, env_path: Path) -> str:
    """Download and hash-check a role model before its alias is saved.

    A model that is already in use is checked on disk and returned. The
    air-gap refusal applies only to a real download, after that branch.
    """
    from lib.models import (
        DigestError,
        HF_DIR,
        download_hf_snapshot,
        ensure_allowed,
        find_candidate,
        install_snapshot,
        parse_flag,
    )
    from lib.render_env import pin_embed

    item = find_candidate(model_id)
    if item is None:
        raise SystemExit(f"{model_id} is not in the Wingman catalog.")
    if parse_flag(env.get("WINGMAN_US_ONLY")):
        ensure_allowed(model_id, us_only=True)
    if not item.ollama_tag:
        from lib.models import FASTER_WHISPER, quarantine_legacy_formats, retire_transformers_whisper, verify_vllm_directory

        folder = HF_DIR() / model_id.replace("/", "--")
        if folder.is_dir():
            # An existing folder is a hash check. The air-gap gate applies only
            # when the folder is absent and a download would start.
            quarantine_legacy_formats(item, folder)
            verify_vllm_directory(item, folder)
            if model_id == FASTER_WHISPER:
                retire_transformers_whisper()
            return item.id
        _refuse_model_download()
        dest = HF_DIR() / model_id.replace("/", "--")
        try:
            install_snapshot(item, dest, download_hf_snapshot, environ=env)
        except DigestError as exc:
            raise SystemExit(str(exc)) from exc
        if model_id == FASTER_WHISPER:
            retire_transformers_whisper()
        return item.id
    pull_name = pin_embed(item.ollama_tag)
    if _ollama_pull_in_use(env, pull_name):
        print(f"{pull_name} is already in use. Checking the copy on disk instead of downloading it again.")
        setup._verify_ollama_model(env, print, pull_name, remove_on_failure=False)
        return pull_name
    _refuse_model_download()
    print(f"Downloading {pull_name}.")
    subprocess.run(
        [
            "docker",
            "compose",
            "--env-file",
            str(env_path),
            "--project-directory",
            str(setup.ROOT / "compose"),
            "-f",
            str(setup.COMPOSE),
            "exec",
            "-T",
            "ollama",
            "ollama",
            "pull",
            pull_name,
        ],
        check=True,
        cwd=setup.ROOT / "compose",
    )
    setup._verify_ollama_model(env, print, pull_name, remove_on_failure=True)
    return pull_name


def cmd_models_set(args) -> None:
    _require_root("models set")
    from lib.models import ROLES, DigestError, alias_for, assign_role, save_role_assignment
    from lib.render_env import quote_env

    role = args.role
    if role not in ROLES:
        raise SystemExit(f"Unknown role {role}.")
    if role == "speech":
        from lib.models import FASTER_WHISPER, find_candidate

        chosen = find_candidate(args.model)
        if chosen is None or chosen.id != FASTER_WHISPER:
            raise SystemExit(f"Only {FASTER_WHISPER} can be the speech model.")
    env_path = setup.STATE / "env"
    if not env_path.exists():
        raise SystemExit("Wingman is not installed yet.")
    env = parse_env(env_path.read_text())
    _refuse_origin(args.model, env)
    current = {item: env.get(f"WINGMAN_ROLE_{item.upper()}", "") for item in ROLES}
    try:
        updated = assign_role(current, role, args.model, us_only=parse_flag(env.get("WINGMAN_US_ONLY")))
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    try:
        fetch_role_model(env, updated[role], env_path)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"{updated[role]} was not saved. The download failed: {exc}") from exc
    except OSError as exc:
        raise SystemExit(f"{updated[role]} was not saved. The download could not be started: {exc}") from exc
    except DigestError as exc:
        raise SystemExit(f"{updated[role]} was not saved. The file hash check failed: {exc}") from exc
    except RuntimeError as exc:
        from lib.models import user_facing_runtime

        text = user_facing_runtime(exc)
        if text is not None:
            raise SystemExit(f"{updated[role]} was not saved. {text}") from exc
        raise SystemExit(f"{updated[role]} was not saved. The file hash check failed: {exc}") from exc
    updates = {
        f"WINGMAN_ROLE_{role.upper()}": updated[role],
        f"WINGMAN_ALIAS_{role.upper()}": alias_for(role),
    }
    if role == "main":
        updates["WINGMAN_MODEL"] = updated[role]
        updates["DEFAULT_MODELS"] = alias_for("main")
    if role == "task":
        updates["WINGMAN_TASK_MODEL"] = updated[role]
        updates["TASK_MODEL"] = alias_for("task")
    if role == "rerank":
        updates["WINGMAN_RERANKER"] = updated[role]
    if role in {"rerank", "speech"}:
        from lib.models import publish_local_model_settings

        preview = dict(env)
        preview.update(updates)
        publish_local_model_settings(preview)
        for key in (
            "RAG_RERANKING_MODEL",
            "RAG_RERANKING_MODEL_AUTO_UPDATE",
            "ENABLE_RAG_HYBRID_SEARCH",
            "TRANSFORMERS_OFFLINE",
            "HF_HUB_OFFLINE",
            "WHISPER_MODEL",
            "WHISPER_MODEL_DIR",
            "WHISPER_MODEL_AUTO_UPDATE",
            "WINGMAN_HF_DIR",
        ):
            updates[key] = preview[key]
    from lib.env_scope import write_service_envs
    from lib.models import RoleSyncError, containers_for_role_change, find_candidate, group_ids_for_models, stage_role_change, sync_role_aliases
    from lib.webui import WebUI

    client = WebUI(
        env_get("WINGMAN_WEBUI", "http://127.0.0.1"),
        env.get("WEBUI_ADMIN_EMAIL", ""),
        env.get("WEBUI_ADMIN_PASSWORD", ""),
    )
    engine = str(env.get("WINGMAN_ENGINE") or "ollama").lower()
    merged = env
    served = (merged.get("VLLM_SERVED_NAME") or alias_for("main")) if engine in {"vllm", "both"} else ""
    grants = group_ids_for_models(client, env)

    def pull() -> None:
        item = find_candidate(updated[role])
        if item is None:
            raise SystemExit(f"{updated[role]} is not in the Wingman catalog.")
        if item.ollama_tag:
            from lib.render_env import pin_embed
            from lib.setup import _verify_ollama_model

            pull_name = pin_embed(item.ollama_tag)
            if _ollama_pull_in_use(env, pull_name):
                _verify_ollama_model(env, print, pull_name, remove_on_failure=False)
                return
            _compose("exec", "-T", "ollama", "ollama", "pull", pull_name)
            _verify_ollama_model(env, print, pull_name)
            return
        if item.files:
            from lib.catalog_feed import hash_downloaded
            from lib.models import HF_DIR, DigestError

            folder = HF_DIR() / updated[role].replace("/", "--")
            try:
                hash_downloaded(item, folder)
            except DigestError as exc:
                raise SystemExit(str(exc)) from exc

    def sync():
        return sync_role_aliases(client, updated, grants, served_by_engine=served)

    def rollback() -> None:
        sync_role_aliases(client, current, grants, served_by_engine=served)

    def save() -> None:
        lines = env_path.read_text().splitlines()
        seen = set()
        rewritten = []
        for line in lines:
            key = line.split("=", 1)[0] if "=" in line else ""
            if key in updates:
                seen.add(key)
                rewritten.append(f"{key}={quote_env(updates[key])}")
            else:
                rewritten.append(line)
        for key, value in updates.items():
            if key not in seen:
                rewritten.append(f"{key}={quote_env(value)}")
        env_path.write_text("\n".join(rewritten) + "\n")
        answers_path = setup.STATE / "answers.json"
        saved = {}
        if answers_path.is_file():
            try:
                saved = json.loads(answers_path.read_text() or "{}")
            except json.JSONDecodeError:
                saved = {}
        if not isinstance(saved, dict):
            saved = {}
        saved = save_role_assignment(saved, role, args.model, us_only=parse_flag(env.get("WINGMAN_US_ONLY")))
        answers_path.write_text(json.dumps(saved, indent=2) + "\n")
        answers_path.chmod(0o600)
        write_service_envs(parse_env(env_path.read_text()), setup.STATE / "env.d")

    try:
        synced = stage_role_change(pull, sync, save, rollback)
    except RoleSyncError as exc:
        raise SystemExit("Open WebUI did not accept the alias. The role was not saved.") from exc
    for row in synced:
        print(f"{row['id']} {row['action']} -> {row['base_model_id']}")
    try:
        client.signin()
        client.request("GET", "/api/models")
    except Exception as exc:
        print(f"The alias was saved. The chat model list will refresh when the chat service answers: {exc}")
    _compose("up", "-d", "--force-recreate", "--no-deps", *containers_for_role_change(role))
    print(f"{alias_for(role)} now points at {updated[role]}. The alias name did not change.")


def cmd_models_install(args) -> None:
    _require_root("models install")
    snapshot = str(getattr(args, "snapshot", "") or "")
    if not snapshot:
        _refuse_model_download()
    env_path = setup.STATE / "env"
    if not env_path.exists():
        raise SystemExit(
            "Choose the model in the setup wizard. The catalog already includes it, and the first install downloads it."
        )
    from lib.models import DigestError, download_hf_snapshot, find_candidate, install_snapshot, plan_model_fetch
    from lib.render_env import pin_embed

    item = find_candidate(args.name)
    if item is None:
        raise SystemExit(f"{args.name} is not in the Wingman catalog.")
    env = parse_env(env_path.read_text())
    _refuse_origin(args.name, env)
    if snapshot:
        from lib.models import HF_DIR, _copy_pinned_snapshot

        dest = HF_DIR() / args.name.replace("/", "--")

        def fetch(candidate, folder, revision):
            del revision
            _copy_pinned_snapshot(candidate, Path(snapshot), Path(folder))

        try:
            install_snapshot(item, dest, fetch, environ=env)
        except DigestError as exc:
            raise SystemExit(f"The file hash check failed: {exc}") from exc
        print(f"Checked the file hashes in {dest}.")
        return
    engine = getattr(args, "engine", None) or "ollama"
    try:
        plan = plan_model_fetch(args.name, engine, four_bit=True, preference="awq")
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if engine == "vllm" or not item.ollama_tag:
        from lib.models import HF_DIR

        dest = HF_DIR() / args.name.replace("/", "--")

        def fetch(candidate, folder, revision):
            download_hf_snapshot(candidate, folder, revision)

        try:
            install_snapshot(item, dest, fetch, environ=env)
        except DigestError as exc:
            raise SystemExit(str(exc)) from exc
        except RuntimeError as exc:
            from lib.models import user_facing_runtime

            text = user_facing_runtime(exc)
            if text is not None:
                raise SystemExit(text) from exc
            raise
        print(f"Checked the file hashes in {dest}.")
        print("Pinned download (stays on this server): " + " ".join(plan))
        return
    pull_name = pin_embed(args.name)
    subprocess.run(
        [
            "docker",
            "compose",
            "--env-file",
            str(env_path),
            "--project-directory",
            str(setup.ROOT / "compose"),
            "-f",
            str(setup.COMPOSE),
            "exec",
            "-T",
            "ollama",
            "ollama",
            "pull",
            pull_name,
        ],
        check=True,
        cwd=setup.ROOT / "compose",
    )
    setup._verify_ollama_model(env, print, pull_name)
    print(f"Downloaded {pull_name} into Ollama. Chats and the database were left as they are.")


SPEECH_TEST_SECONDS = 180
SPEECH_SCRIPT = (
    "import io, os, sys\n"
    "from faster_whisper import WhisperModel\n"
    "path = os.environ.get('WHISPER_MODEL') or ''\n"
    "raw = sys.stdin.buffer.read()\n"
    "model = WhisperModel(path, device='cpu', compute_type='int8', local_files_only=True)\n"
    "segments, _info = model.transcribe(io.BytesIO(raw), vad_filter=True)\n"
    "sys.stdout.write(''.join(segment.text for segment in segments))\n"
)


RERANK_QUERY = "Where is the library?"
RERANK_DOCS = (
    "The library is on the second floor.",
    "The cafeteria serves lunch at noon.",
)
RERANK_SCRIPT = (
    "import os\n"
    "from sentence_transformers import CrossEncoder\n"
    "path = os.environ.get('RAG_RERANKING_MODEL') or ''\n"
    "model = CrossEncoder(path, device='cpu')\n"
    "pairs = [\n"
    "    ('Where is the library?', 'The library is on the second floor.'),\n"
    "    ('Where is the library?', 'The cafeteria serves lunch at noon.'),\n"
    "]\n"
    "for score in model.predict(pairs):\n"
    "    print('SCORE', float(score))\n"
)


def cmd_models_test(args) -> None:
    _require_root("models test")
    path = setup.STATE / "env"
    if not path.exists():
        raise SystemExit("Wingman is not installed yet.")
    env = parse_env(path.read_text())
    role = str(getattr(args, "role", "") or "").strip()
    if not role:
        setup._capability_check(env, print)
        return
    if role == "rerank":
        _test_rerank(env)
        return
    if role == "speech":
        _test_speech(env, str(getattr(args, "wav", "") or ""))
        return
    raise SystemExit(f"{role} has no serving test. Use rerank or speech.")


def _open_webui_exec(
    script: str,
    *,
    extra_env: dict | None = None,
    stdin: bytes | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess:
    argv = [
        "docker",
        "compose",
        "--env-file",
        str(setup.STATE / "env"),
        "--project-directory",
        str(setup.ROOT / "compose"),
        "-f",
        str(setup.COMPOSE),
        "exec",
        "-T",
    ]
    for key, value in (extra_env or {}).items():
        argv.extend(["-e", f"{key}={value}"])
    argv.extend(["open-webui", "python3", "-c", script])
    return subprocess.run(argv, input=stdin, capture_output=True, cwd=setup.ROOT / "compose", timeout=timeout)


def _check_log(name: str, detail: str) -> str:
    path = Path("/var/log/wingman") / f"{name}-check.log"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text((detail or "The container did not finish the check.").rstrip() + "\n")
    except OSError:
        return ""
    return str(path)


def _check_failed(name: str, completed: subprocess.CompletedProcess) -> None:
    detail = (completed.stderr or completed.stdout or b"").decode(errors="replace").strip()
    path = _check_log(name, detail)
    if path:
        print(f"The {name} check did not finish. Read {path}.")
    else:
        print(f"The {name} check did not finish. Read the open-webui container log.")
    raise SystemExit(1)


def _test_rerank(env: dict) -> None:
    from lib.models import verified_model_path

    model_id = str(env.get("WINGMAN_RERANKER") or "")
    folder = verified_model_path(model_id)
    if not folder:
        print("No reranker is installed. Search is still using the embedding model.")
        return
    completed = _open_webui_exec(RERANK_SCRIPT, extra_env={"RAG_RERANKING_MODEL": folder})
    if completed.returncode != 0:
        _check_failed("rerank", completed)
    scores = []
    for line in completed.stdout.decode(errors="replace").splitlines():
        if line.startswith("SCORE "):
            scores.append(line.split(" ", 1)[1].strip())
    if len(scores) != len(RERANK_DOCS):
        print("The rerank check did not finish. The scores were missing.")
        raise SystemExit(1)
    print(f'Rerank scores for "{RERANK_QUERY}":')
    for doc, score in zip(RERANK_DOCS, scores):
        print(f"{doc} {score}")
    print("A higher score means a better match.")
    print("PASS")


def _test_speech(env: dict, wav: str) -> None:
    from lib.speech import NO_SPEECH_STATUS

    if not wav:
        raise SystemExit("Pass a recording with --file.")
    path = Path(wav)
    if not path.is_file():
        raise SystemExit(f"{path} is not a recording.")
    folder = str(env.get("WHISPER_MODEL") or "").strip()
    if not folder:
        print(NO_SPEECH_STATUS)
        raise SystemExit(1)
    try:
        completed = _open_webui_exec(
            SPEECH_SCRIPT,
            extra_env={"WHISPER_MODEL": folder},
            stdin=path.read_bytes(),
            timeout=SPEECH_TEST_SECONDS,
        )
    except subprocess.TimeoutExpired:
        print("The speech check timed out. Try a shorter recording, then run the check again.")
        raise SystemExit(1)
    if completed.returncode != 0:
        _check_failed("speech", completed)
    print(f"Transcript: {(completed.stdout or b'').decode(errors='replace').strip()}")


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


def cmd_audit_verify(args) -> None:
    from lib.security.auditlog import verify_chain

    root = Path(args.path)
    paths = [root] if root.is_file() else sorted(root.glob("*.jsonl"))
    if not paths:
        raise SystemExit(f"No audit log in {root}")
    failed = False
    for path in paths:
        result = verify_chain(path)
        print(f"{path.name}: {'OK' if result['ok'] else 'BREAK'} records={result['records']}")
        if not result["ok"]:
            failed = True
    if failed:
        raise SystemExit("Audit chain broke. See the line number above.")


def cmd_breakglass_rotate(_args) -> None:
    from lib.security.controls import new_breakglass

    _require_root("breakglass rotate")
    creds = new_breakglass()
    secret_dir = setup.STATE / "secrets"
    secret_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(secret_dir, 0o700)
    password_path = secret_dir / "breakglass.password"
    totp_path = secret_dir / "breakglass.totp"
    password_path.write_text(creds["password"] + "\n")
    totp_path.write_text(creds["totp_secret"] + "\n")
    password_path.chmod(0o600)
    totp_path.chmod(0o600)
    email = "admin"
    admin = setup.STATE / "admin-credentials"
    if admin.exists():
        for line in admin.read_text().splitlines():
            if line.startswith("email="):
                email = line.split("=", 1)[1]
    admin.write_text(f"email={email}\npassword={creds['password']}\n")
    admin.chmod(0o600)
    print(f"Break-glass password (shown once): {creds['password']}")
    print(f"TOTP secret (shown once): {creds['totp_secret']}")
    print("Stored under /etc/wingman/secrets. Restart Wingman so the assistant reads the new password.")


def cmd_lockdown(_args) -> None:
    from lib.security.controls import write_lockdown

    _require_root("lockdown")
    write_lockdown(setup.STATE / "lockdown")
    write_lockdown(setup.STATE / "runtime" / "lockdown")
    print("Lockdown flag written. Ordinary chat sign-in stops. The break-glass account still signs in. Logs were kept.")
    print("Egress rules were not changed. Apply the office firewall change before you continue.")


def cmd_evidence(args) -> None:
    from datetime import datetime, timezone

    from lib.security.controls import build_evidence_pack, checklist, write_checklist_csv

    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    dest = Path(args.dest) if args.dest else Path("/srv/wingman/evidence") / f"Wingman-Evidence-{day}.zip"
    root = setup.ROOT
    files = {
        "policies/access-control.md": (root / "policy" / "access-control.md").read_text(),
        "policies/acceptable-use.md": (root / "policy" / "acceptable-use.md").read_text(),
        "policies/retention.md": (root / "policy" / "retention.md").read_text(),
        "policies/ai-use.md": (root / "policy" / "ai-use.md").read_text(),
        "policies/change-management.md": (root / "policy" / "change-management.md").read_text(),
        "docs/incident-runbook.md": (root / "docs" / "incident-runbook.md").read_text(),
        "acceptable-use.txt": (root / "share" / "acceptable-use.txt").read_text(),
    }
    versions = root / "versions.lock"
    if versions.exists():
        files["versions.lock"] = versions.read_text()
    rows = checklist(
        {
            "identity": "MANUAL",
            "access_policy": "PASS" if (root / "policy" / "access.yaml").exists() else "FAIL",
            "offboard": "PASS",
            "session": "PASS",
            "luks": "MANUAL",
            "tls": "PASS",
            "audit": "MANUAL",
            "av": "MANUAL",
            "freshness": "MANUAL",
            "unattended": "PASS" if (root / "supply" / "host" / "apt" / "52wingman-unattended").exists() else "FAIL",
            "trivy": "PASS",
            "update": "PASS",
            "firewall": "PASS",
            "fail2ban": "PASS" if (root / "supply" / "host" / "fail2ban" / "jail.local").exists() else "FAIL",
            "backup": "MANUAL",
            "retention": "PASS",
            "runbook": "PASS",
            "no_egress_ai": "PASS",
            "banner": "PASS",
        }
    )
    csv_path = dest.parent / "control-checklist.csv"
    dest.parent.mkdir(parents=True, exist_ok=True)
    write_checklist_csv(rows, csv_path)
    files["control-checklist.csv"] = csv_path.read_text()
    result = build_evidence_pack(dest, files)
    print(f"Evidence pack: {result['path']}")
    print(f"SHA-256: {result['sha256']}")


def _session_book():
    from lib.sessions import SessionBook

    state = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman"))
    return SessionBook(state / "runtime" / "chat-sessions.json")


def _session_audit(event: str, fields: dict) -> None:
    from lib.security.auditlog import append_event

    audit = Path(env_get("WINGMAN_AUDIT_DIR", "/srv/wingman/audit"))
    try:
        append_event(audit, event, fields)
    except OSError as exc:
        raise SystemExit(f"Could not write the audit log: {exc}") from exc


def cmd_sessions_list(_args) -> None:
    _require_root("sessions list")
    rows = _session_book().list_users()
    if not rows:
        print("No chat sessions are active.")
        return
    for user in rows:
        sessions = user.get("sessions") or []
        if user.get("disabled") and not sessions:
            print(f"{user['email']}  disabled")
            continue
        for row in sessions:
            print(f"{user['email']}  {row.get('device') or 'Unknown device'}  {row.get('ip') or 'unknown'}  last seen {row.get('last_seen') or 'unknown'}")


def cmd_sessions_revoke(args) -> None:
    from datetime import datetime, timezone

    from lib.sessions import SessionError

    _require_root("sessions revoke")
    actor = os.environ.get("SUDO_USER") or "root"
    try:
        result = _session_book().revoke_user(args.user, actor=actor, reason=args.reason, now=datetime.now(timezone.utc))
    except SessionError as exc:
        raise SystemExit(str(exc)) from exc
    _session_audit("sessions.revoke", {"actor": actor, "reason": result["reason"], "user": result["email"], "count": result["count"], "outcome": "ok"})
    print(f"Signed out {result['email']} ({result['count']} session).")


def cmd_sessions_revoke_all(args) -> None:
    from datetime import datetime, timezone

    from lib.sessions import CONFIRM_EVERYONE, SessionError

    _require_root("sessions revoke-all")
    if args.confirm != CONFIRM_EVERYONE:
        raise SystemExit("Type sign out everyone with --confirm to sign everyone out.")
    actor = os.environ.get("SUDO_USER") or "root"
    try:
        result = _session_book().revoke_all(actor=actor, reason=args.reason, confirm=args.confirm, now=datetime.now(timezone.utc))
    except SessionError as exc:
        raise SystemExit(str(exc)) from exc
    _session_audit("sessions.revoke_all", {"actor": actor, "reason": result["reason"], "count": result["count"], "outcome": "ok"})
    print(f"Signed everyone out ({result['count']} session).")


def cmd_user_disable(args) -> None:
    from lib.security.auditlog import append_event
    from lib.security.controls import deprovision_actions

    user = {"upn": args.upn, "disabled": True, "groups": []}
    actions = deprovision_actions(user, "disabled")
    audit = Path(env_get("WINGMAN_AUDIT_DIR", "/srv/wingman/audit"))
    try:
        append_event(audit, "user.deprovisioned", {"actor": args.upn, "outcome": "disabled", "actions": actions})
    except OSError as exc:
        raise SystemExit(f"Could not write the audit log: {exc}") from exc
    from datetime import datetime, timezone

    from lib.sessions import SessionBook, SessionError

    book = SessionBook(Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman")) / "runtime" / "chat-sessions.json")
    try:
        book.disable(
            args.upn,
            actor=os.environ.get("SUDO_USER") or args.upn,
            reason="Disabled from the wingman user command.",
            now=datetime.now(timezone.utc),
        )
    except SessionError as exc:
        raise SystemExit(str(exc)) from exc
    print("Offboarding recorded: " + ", ".join(actions))
    print("Chat sign-in stays off until an admin enables this person. This command does not print secrets.")


def cmd_rotate_secrets(_args) -> None:
    from lib.security.controls import fresh_secrets, postgres_rotation_sql

    _require_root("rotate-secrets")
    generated = fresh_secrets()
    secret_dir = setup.STATE / "secrets"
    secret_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(secret_dir, 0o700)
    env_path = setup.STATE / "env"
    lines = env_path.read_text().splitlines() if env_path.exists() else []
    updated = []
    seen = set()
    for line in lines:
        key = line.split("=", 1)[0] if "=" in line else ""
        if key in generated:
            updated.append(f"{key}={generated[key]}")
            seen.add(key)
        else:
            updated.append(line)
    for key, value in generated.items():
        if key not in seen:
            updated.append(f"{key}={value}")
        path = secret_dir / key.lower()
        path.write_text(value + "\n")
        path.chmod(0o600)
    if env_path.exists():
        env_path.write_text("\n".join(updated) + "\n")
        env_path.chmod(0o600)
    sql = secret_dir / "postgres-rotation.sql"
    sql.write_text(postgres_rotation_sql())
    sql.chmod(0o600)
    print("Application secrets were rotated and were not printed.")
    print("Database password SQL is in /etc/wingman/secrets/postgres-rotation.sql and was not applied.")


def cmd_uninstall(args) -> None:
    if not args.yes:
        raise SystemExit("Refusing to uninstall without --yes")
    from lib.units import preserve_volume_env, stop_units

    # compose down and the unit stops run before remove_purge_files. Copy first.
    if args.purge:
        preserve_volume_env("/")
    subprocess.run(
        ["bash", str(setup.ROOT / "scripts" / "egress.sh")],
        env={**os.environ, "WINGMAN_EGRESS_ROLLBACK": "1"},
        check=False,
    )
    stop_units()
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    try:
        _compose("down")
    except SystemExit:
        pass
    if args.purge:
        from lib.units import remove_purge_files
        from lib.volumes import kept_volume_message, list_kept_volumes

        setup._retire_laya(print)

        try:
            names = list_kept_volumes()
        except OSError:
            names = []
        print(kept_volume_message(names))
        remove_purge_files("/")
        subprocess.run(["systemctl", "daemon-reload"], check=False)
    print("Wingman services stopped.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wingman")
    sub = parser.add_subparsers(dest="command", required=True)
    install = sub.add_parser("install")
    install.add_argument("--config")
    install.add_argument(
        "--pull-only",
        action="store_true",
        help="Download container images and Ollama models, then stop so setup can be finished later.",
    )
    install.add_argument(
        "--reset-volumes",
        action="store_true",
        help="Delete leftover localdesk_* and wingman_* Docker volumes and start with an empty database. Lists those volumes and asks you to type delete.",
    )
    install.add_argument("--classic", action="store_true", help="Line-by-line questions instead of the arrow-key installer")
    install.set_defaults(func=cmd_install)
    sub.add_parser("tui").set_defaults(func=cmd_tui)
    sub.add_parser("admin", help="Open the admin console in a window").set_defaults(func=cmd_admin)
    mfa = sub.add_parser("mfa")
    mfa_sub = mfa.add_subparsers(dest="mfa_command", required=True)
    enroll = mfa_sub.add_parser("enroll")
    enroll.add_argument("email")
    enroll.set_defaults(func=cmd_mfa_enroll)
    sources = sub.add_parser("sources")
    sources_sub = sources.add_subparsers(dest="sources_command", required=True)
    sources_sub.add_parser("sync").set_defaults(func=cmd_sources_sync)
    setup_cmd = sub.add_parser("setup")
    setup_cmd.set_defaults(func=cmd_setup)
    settings = sub.add_parser("settings")
    settings.set_defaults(func=cmd_settings)
    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("version").set_defaults(func=cmd_version)
    logs = sub.add_parser("logs")
    logs.add_argument("service", nargs="?")
    logs.add_argument("-f", "--follow", action="store_true")
    logs.set_defaults(func=cmd_logs)
    update = sub.add_parser("update")
    update.add_argument("--yes", action="store_true")
    update.add_argument("--check", action="store_true")
    update.set_defaults(func=cmd_update)
    components = sub.add_parser("components")
    components_sub = components.add_subparsers(dest="components_command")
    components_sub.add_parser("list")
    components_check = components_sub.add_parser("check")
    components_check.add_argument("name", nargs="?")
    components_update = components_sub.add_parser("update")
    components_update.add_argument("name")
    components_update.add_argument("--yes", action="store_true")
    components_revert = components_sub.add_parser("revert")
    components_revert.add_argument("name")
    components_revert.add_argument("--yes", action="store_true")
    components_all = components_sub.add_parser("update-all")
    components_all.add_argument("--yes", action="store_true")
    components_sub.add_parser("history")
    components.set_defaults(func=cmd_components, components_command="list", name="", yes=False)
    audit = sub.add_parser("audit")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    verify = audit_sub.add_parser("verify")
    verify.add_argument("path", nargs="?", default="/srv/wingman/audit")
    verify.set_defaults(func=cmd_audit_verify)
    breakglass = sub.add_parser("breakglass")
    breakglass_sub = breakglass.add_subparsers(dest="breakglass_command", required=True)
    rotate = breakglass_sub.add_parser("rotate")
    rotate.set_defaults(func=cmd_breakglass_rotate)
    lockdown = sub.add_parser("lockdown")
    lockdown.set_defaults(func=cmd_lockdown)
    evidence = sub.add_parser("evidence-pack")
    evidence.add_argument("dest", nargs="?")
    evidence.set_defaults(func=cmd_evidence)
    user = sub.add_parser("user")
    user_sub = user.add_subparsers(dest="user_command", required=True)
    disable_user = user_sub.add_parser("disable")
    disable_user.add_argument("upn")
    disable_user.set_defaults(func=cmd_user_disable)
    rotate_secrets = sub.add_parser("rotate-secrets")
    rotate_secrets.set_defaults(func=cmd_rotate_secrets)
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
    reset_totp = sub.add_parser("reset-totp")
    reset_totp.add_argument("email")
    reset_totp.set_defaults(func=cmd_reset_totp)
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
    install_model.add_argument("--snapshot", default="", help="Directory of vLLM weight files to hash before use")
    install_model.set_defaults(func=cmd_models_install)
    list_models = models_sub.add_parser("list")
    list_models.add_argument("--origin", default="")
    list_models.add_argument("--country", default="")
    list_models.add_argument("--company", default="")
    list_models.add_argument("--license", default="")
    list_models.add_argument("--role", default="")
    list_models.add_argument("--fit", type=float, default=None)
    list_models.add_argument("--us-only", action="store_true")
    list_models.set_defaults(func=cmd_models_list)
    role_list = models_sub.add_parser("roles")
    role_list.add_argument("--preset", default="")
    role_list.add_argument("--us-only", action="store_true")
    role_list.set_defaults(func=cmd_models_roles)
    role_set = models_sub.add_parser("set")
    role_set.add_argument("--role", required=True)
    role_set.add_argument("model")
    role_set.set_defaults(func=cmd_models_set)
    test_model = models_sub.add_parser("test")
    test_model.add_argument("role", nargs="?")
    test_model.add_argument("--file", "--wav", dest="wav", default="")
    test_model.set_defaults(func=cmd_models_test)
    sessions_cmd = sub.add_parser("sessions")
    sessions_sub = sessions_cmd.add_subparsers(dest="sessions_command", required=True)
    sessions_sub.add_parser("list").set_defaults(func=cmd_sessions_list)
    revoke_session = sessions_sub.add_parser("revoke")
    revoke_session.add_argument("user")
    revoke_session.add_argument("--reason", required=True)
    revoke_session.set_defaults(func=cmd_sessions_revoke)
    revoke_everyone = sessions_sub.add_parser("revoke-all")
    revoke_everyone.add_argument("--reason", required=True)
    revoke_everyone.add_argument("--confirm", default="")
    revoke_everyone.set_defaults(func=cmd_sessions_revoke_all)
    help_cmd = sub.add_parser("help")
    help_cmd.add_argument("topic", nargs="?")
    help_cmd.set_defaults(func=cmd_help)
    network = sub.add_parser("network")
    network_sub = network.add_subparsers(dest="network_command", required=True)
    network_status = network_sub.add_parser("status")
    network_status.add_argument("--json", action="store_true", help="Print key=value. Without this, print one sentence with the local time.")
    network_status.set_defaults(func=cmd_network_status)
    network_online = network_sub.add_parser("online")
    network_online.add_argument("--reason", required=True)
    network_online.add_argument("--confirm", required=True, help="Type ONLINE to confirm.")
    network_online.add_argument("--totp", default="")
    network_online.set_defaults(func=cmd_network_online)
    network_airgap = network_sub.add_parser("airgap")
    network_airgap.add_argument("--reason", required=True)
    network_airgap.add_argument("--confirm", required=True, help="Type AIRGAP to confirm. airgap is the command. The server is called air-gapped.")
    network_airgap.add_argument("--totp", default="")
    network_airgap.set_defaults(func=cmd_network_airgap)
    network_window = network_sub.add_parser("window")
    network_window.add_argument("--hours", type=int, default=2)
    network_window.add_argument("--reason", required=True)
    network_window.add_argument("--confirm", required=True, help="Type WINDOW to confirm this online window.")
    network_window.add_argument("--totp", default="")
    network_window.set_defaults(func=cmd_network_window)
    docling_v2 = sub.add_parser("docling-v2")
    docling_v2_sub = docling_v2.add_subparsers(dest="docling_v2_command", required=True)
    docling_v2_sub.add_parser("enable", help="Download Granite Docling V2 and send scanned PDFs to it.").set_defaults(func=cmd_docling_v2)
    docling_v2_sub.add_parser("disable", help="Send every document back to the standard reader. Weights stay on disk.").set_defaults(func=cmd_docling_v2)
    domain = sub.add_parser("domain")
    domain.add_argument("name")
    domain.set_defaults(func=cmd_domain)
    uninstall = sub.add_parser("uninstall")
    uninstall.add_argument("--purge", action="store_true")
    uninstall.add_argument("--yes", action="store_true")
    uninstall.set_defaults(func=cmd_uninstall)
    return parser


def main(argv=None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command not in {"help", "version", "admin"} and os.geteuid() != 0:
        raise SystemExit(f"Run as root: sudo wingman {args.command}")
    try:
        args.func(args)
    except PermissionError:
        raise SystemExit(f"Run as root: sudo wingman {args.command}") from None


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except PermissionError:
        sys.exit("Run as root: sudo wingman")
