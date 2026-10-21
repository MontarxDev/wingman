"""The one LocalDesk setup path used by the CLI and the browser wizard."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from lib.render_env import build_env, format_env, load_versions, parse_env, recommend_model, render_caddy

ROOT = Path(os.environ.get("LOCALDESK_ROOT", Path(__file__).resolve().parents[1]))
STATE = Path(os.environ.get("LOCALDESK_STATE_DIR", "/etc/localdesk"))
SHARED = Path(os.environ.get("LOCALDESK_SHARED_DIR", "/srv/localdesk/shared"))
COMPOSE = ROOT / "compose" / "docker-compose.yml"
VERSIONS = ROOT / "VERSIONS"
GROUP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,80}")
DEFAULT_SETUP_PORT = 8790


def log_print(line: str) -> None:
    print(line, flush=True)


def setup_port() -> int:
    raw = os.environ.get("LOCALDESK_SETUP_PORT", "").strip() or str(DEFAULT_SETUP_PORT)
    try:
        port = int(raw)
    except ValueError:
        raise SystemExit(f"LOCALDESK_SETUP_PORT must be a TCP port from 1 to 65535, not {raw!r}.") from None
    if not 1 <= port <= 65535:
        raise SystemExit(f"LOCALDESK_SETUP_PORT must be a TCP port from 1 to 65535, not {port}.")
    return port


def normalize(raw: dict) -> dict:
    answers = dict(raw)
    if os.environ.get("LOCALDESK_E2E") == "1":
        answers["e2e"] = True
        answers["skip_docling"] = True
        answers.setdefault("model", "qwen2.5:0.5b")
        answers.setdefault("embed_model", "all-minilm")
    if os.environ.get("LOCALDESK_SKIP_FIREWALL") == "1":
        answers["skip_firewall"] = True
    if os.environ.get("LOCALDESK_SKIP_GPU") == "1":
        answers["skip_gpu"] = True
    if answers.get("auth") == "later":
        answers["auth"] = "local"
    answers.setdefault("auth", "local")
    answers.setdefault("org_name", "LocalDesk")
    groups = answers.get("groups") or ["staff"]
    if isinstance(groups, str):
        groups = [part.strip() for part in groups.replace("\n", ",").split(",") if part.strip()]
    clean = []
    for name in groups:
        if not GROUP_NAME.fullmatch(name) or "/" in name or ".." in name:
            raise ValueError(f"Group name is not safe for a folder: {name!r}")
        clean.append(name)
    if not clean:
        raise ValueError("Choose at least one group.")
    answers["groups"] = clean
    if not answers.get("admin_email") or "@" not in answers["admin_email"]:
        raise ValueError("An admin email address is required.")
    addons = answers.get("addons") or []
    if isinstance(addons, str):
        addons = [part.strip() for part in addons.split(",") if part.strip()]
    if answers.get("m365"):
        addons.append("m365")
    answers["addons"] = sorted(set(addons))
    return answers


def hardware() -> dict:
    ram_kb = 0
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            ram_kb = int(line.split()[1])
            break
    ram_gb = round(ram_kb / 1024 / 1024, 1)
    gpu_name = ""
    gpu_vram = 0.0
    if shutil.which("nvidia-smi"):
        try:
            out = subprocess.check_output(
                ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"],
                text=True,
                timeout=15,
            ).strip()
            if out:
                first = out.splitlines()[0]
                gpu_name, memory = [part.strip() for part in first.split(",", 1)]
                gpu_vram = round(float(memory.split()[0]) / 1024, 1)
        except (subprocess.SubprocessError, ValueError):
            gpu_name = "NVIDIA GPU"
    model = recommend_model(ram_gb, gpu_vram)
    return {
        "ram_gb": ram_gb,
        "gpu_name": gpu_name,
        "gpu_vram_gb": gpu_vram,
        "recommended_model": model,
        "cpu_only": gpu_vram <= 0,
    }


def lan_ip() -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("10.255.255.255", 1))
        address = sock.getsockname()[0]
        sock.close()
        if address and not address.startswith("127."):
            return address
    except OSError:
        pass
    return "127.0.0.1"


def test_entra(tenant_id: str, client_id: str) -> dict:
    tenant_id = (tenant_id or "").strip()
    client_id = (client_id or "").strip()
    guid = re.compile(r"^[0-9a-fA-F-]{36}$")
    if not guid.match(tenant_id):
        return {"ok": False, "message": "Tenant ID should be the Directory (tenant) ID from Entra."}
    if not guid.match(client_id):
        return {"ok": False, "message": "Client ID should be the Application (client) ID from the app registration."}
    url = f"https://login.microsoftonline.com/{tenant_id}/v2.0/.well-known/openid-configuration"
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            payload = json.loads(response.read().decode())
    except Exception as exc:
        return {"ok": False, "message": f"Could not reach Entra for that tenant: {exc}"}
    if "authorization_endpoint" not in payload:
        return {"ok": False, "message": "Entra answered, but the discovery document was not usable."}
    return {
        "ok": True,
        "message": "Entra published a sign-in document for this tenant. The client secret is checked when someone signs in.",
    }


def test_ldap(host: str, port: int, use_tls: bool, bind_dn: str, password: str, search_base: str) -> dict:
    host = (host or "").strip()
    if not host or not bind_dn or not search_base:
        return {"ok": False, "message": "Host, bind DN, and search base are required."}
    try:
        port = int(port)
    except (TypeError, ValueError):
        return {"ok": False, "message": "Port must be a number."}
    try:
        with socket.create_connection((host, port), timeout=8):
            pass
    except OSError as exc:
        scheme = "LDAPS" if use_tls else "LDAP"
        return {"ok": False, "message": f"Could not open {scheme} to {host}:{port}: {exc}"}
    if not shutil.which("ldapsearch"):
        return {"ok": True, "message": f"TCP connection to {host}:{port} succeeded. Install ldap-utils to test the bind."}
    with tempfile.NamedTemporaryFile("w", delete=False) as handle:
        handle.write(password or "")
        secret_path = handle.name
    os.chmod(secret_path, 0o600)
    ldap_url = f"{'ldaps' if use_tls else 'ldap'}://{host}:{port}"
    command = [
        "ldapsearch",
        "-H",
        ldap_url,
        "-D",
        bind_dn,
        "-y",
        secret_path,
        "-b",
        search_base,
        "-s",
        "base",
        "-LLL",
        "(objectClass=*)",
        "dn",
    ]
    env = os.environ.copy()
    if use_tls:
        env["LDAPTLS_REQCERT"] = "allow"
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=20, env=env, check=False)
    finally:
        Path(secret_path).unlink(missing_ok=True)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "bind failed").strip().splitlines()[-1]
        return {"ok": False, "message": detail}
    return {"ok": True, "message": "Bind succeeded and the search base is visible."}


def _run(command: list[str], log, *, cwd: Path | None = None, env: dict | None = None) -> None:
    log("$ " + " ".join(command))
    process = subprocess.Popen(
        command,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert process.stdout is not None
    for line in process.stdout:
        log(line.rstrip())
    code = process.wait()
    if code != 0:
        raise RuntimeError(f"Command failed ({code}): {' '.join(command[:4])}")


def prepare_host(answers: dict, log=log_print) -> None:
    env = os.environ.copy()
    if answers.get("skip_firewall") or answers.get("e2e"):
        env["LOCALDESK_SKIP_FIREWALL"] = "1"
    if answers.get("skip_gpu") or answers.get("e2e"):
        env["LOCALDESK_SKIP_GPU"] = "1"
    env["LOCALDESK_SETUP_PORT"] = str(setup_port())
    _run(["bash", str(ROOT / "scripts" / "host_setup.sh")], log, env=env)


def profiles_for(env: dict) -> list[str]:
    e2e = env.get("LOCALDESK_E2E") == "1" or os.environ.get("LOCALDESK_E2E") == "1"
    selected = []
    if env.get("CONTENT_EXTRACTION_ENGINE") == "docling" and not e2e:
        selected.append("docling")
    if not e2e:
        selected.append("code")
    for addon in env.get("LOCALDESK_ADDONS", "").split(","):
        if addon and not (e2e and addon in {"laya", "vllm"}):
            selected.append(addon)
    return selected


def _compose(env: dict, log, *args: str) -> None:
    command = ["docker", "compose", "--env-file", str(STATE / "env"), "-f", str(COMPOSE)]
    gpu = STATE / "gpu.yml"
    if gpu.exists():
        command.extend(["-f", str(gpu)])
    for name in profiles_for(env):
        command.extend(["--profile", name])
    command.extend(args)
    _run(command, log, cwd=ROOT / "compose")


def _write_gpu_override(info: dict) -> None:
    path = STATE / "gpu.yml"
    if info["gpu_vram_gb"] > 0 and shutil.which("nvidia-smi"):
        path.write_text("services:\n  ollama:\n    gpus: all\n")
    elif path.exists():
        path.unlink()


def assert_groups_private(answers: dict, env: dict) -> None:
    public = [name for name in answers["groups"] if name in set(env.get("LOCALDESK_PUBLIC_GROUPS", "").split(",")) and name]
    if public and not answers.get("allow_public"):
        raise ValueError("Refusing public groups without allow_public. Knowledge bases are private by default.")


def apply(raw: dict, log=log_print) -> dict:
    answers = normalize(raw)
    info = hardware()
    if not answers.get("model"):
        answers["model"] = info["recommended_model"]
    log("Preparing the server (Docker, firewall, folders).")
    prepare_host(answers, log)
    STATE.mkdir(parents=True, exist_ok=True)
    cert = STATE / "ldap-ca.crt"
    provided = answers.get("ldap_ca_cert") or ""
    if provided and Path(provided).is_file():
        cert.write_bytes(Path(provided).read_bytes())
        answers["ldap_ca_cert"] = "/etc/localdesk/ldap-ca.crt"
    elif not cert.exists():
        cert.write_text("")
    cert.chmod(0o600)
    existing = parse_env((STATE / "env").read_text()) if (STATE / "env").exists() else {}
    versions = load_versions(VERSIONS)
    if not answers.get("domain") and not answers.get("webui_url"):
        answers["webui_url"] = f"http://{lan_ip()}"
    env = build_env(answers, versions, existing)
    assert_groups_private(answers, env)
    (STATE / "answers.json").write_text(json.dumps({key: value for key, value in answers.items() if "secret" not in key and "password" not in key}, indent=2) + "\n")
    (STATE / "answers.json").chmod(0o600)
    env_path = STATE / "env"
    env_path.write_text(format_env(env))
    env_path.chmod(0o600)
    (STATE / "Caddyfile").write_text(render_caddy(env))
    (STATE / "admin-credentials").write_text(
        f"email={env['WEBUI_ADMIN_EMAIL']}\npassword={env['WEBUI_ADMIN_PASSWORD']}\n"
    )
    (STATE / "admin-credentials").chmod(0o600)
    for name in answers["groups"]:
        folder = SHARED / name
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o2770)
    _write_gpu_override(info)
    if "laya" in answers["addons"]:
        _ensure_laya(env, log)
    log("Starting containers.")
    _compose(env, log, "up", "-d", "--remove-orphans")
    log("Waiting for the assistant to answer.")
    _wait_http(f"http://127.0.0.1/health", log)
    model = env["LOCALDESK_MODEL"]
    embed = env["LOCALDESK_EMBED_MODEL"]
    embed_pull = embed if ":" in embed else f"{embed}:latest"
    log(f"Downloading the chat model ({model}) and the search model ({embed_pull}).")
    _compose(env, log, "exec", "-T", "ollama", "ollama", "pull", model)
    _compose(env, log, "exec", "-T", "ollama", "ollama", "pull", embed_pull)
    log("Restricting models to the selected groups.")
    _run(["python3", str(ROOT / "scripts" / "apply_access.py")], log, env={**os.environ, "LOCALDESK_ENV": str(env_path), "LOCALDESK_WEBUI": "http://127.0.0.1"})
    _close_setup_port()
    address = lan_ip()
    url = env["WEBUI_URL"]
    result = {
        "url": url,
        "ip": address,
        "admin_email": env["WEBUI_ADMIN_EMAIL"],
        "credentials_file": "/etc/localdesk/admin-credentials",
        "shared_dir": "/srv/localdesk/shared",
        "domain_help": domain_help(address),
    }
    log(f"LocalDesk is ready at {url}")
    return result


def domain_help(ip: str) -> str:
    return (
        f"To use a hostname later, create a DNS A record that points at {ip}. "
        "Then run: sudo localdesk domain assistant.example.edu\n"
        "Caddy requests a certificate by itself. Leave ports 80 and 443 open. "
        "In Entra, register https://assistant.example.edu/oauth/microsoft/callback "
        "as the redirect URI."
    )


def _wait_http(url: str, log, attempts: int = 90) -> None:
    import time

    for _ in range(attempts):
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(2)
    raise RuntimeError(f"Timed out waiting for {url}")


def _close_setup_port() -> None:
    if os.environ.get("LOCALDESK_SKIP_FIREWALL") == "1" or os.environ.get("LOCALDESK_E2E") == "1":
        return
    if shutil.which("ufw"):
        subprocess.run(["ufw", "delete", "allow", f"{setup_port()}/tcp"], check=False, capture_output=True)


def _ensure_laya(env: dict, log) -> None:
    dest = Path("/var/lib/localdesk/src/laya")
    if not dest.exists():
        _run(["git", "clone", env["LAYA_GIT"], str(dest)], log)
    _run(["git", "fetch", "--depth", "1", "origin", env["LAYA_REF"]], log, cwd=dest)
    _run(["git", "checkout", "--detach", env["LAYA_REF"]], log, cwd=dest)
    override = ROOT / "addons" / "laya" / "network.yml"
    _run(
        [
            "docker",
            "compose",
            "-f",
            str(dest / "compose.yaml"),
            "-f",
            str(dest / "compose.http.yaml"),
            "-f",
            str(override),
            "up",
            "-d",
            "--build",
            "laya-serve",
        ],
        log,
        cwd=dest,
        env={**os.environ, "LAYA_API_KEY": env["LAYA_API_KEY"], "LAYA_DEVICE": "cpu", "COMPOSE_PROJECT_NAME": "localdesk-laya"},
    )


def set_domain(domain: str, log=log_print) -> dict:
    answers = json.loads((STATE / "answers.json").read_text())
    answers["domain"] = domain
    answers["webui_url"] = f"https://{domain}"
    return apply(answers, log)
