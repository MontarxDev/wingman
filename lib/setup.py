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

from lib.models import CONCURRENCY_NOTE, describe, detect_hardware, plan_install, probe_body, run_capability_suite
from lib.render_env import build_env, format_env, load_versions, parse_env, render_caddy
from lib.security.controls import access_policy_text, apply_security_defaults, syslog_snippet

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
    if "vllm" in addons:
        addons = [name for name in addons if name != "vllm"]
        answers.setdefault("engine", "vllm")
    if answers.get("m365"):
        addons.append("m365")
    answers["addons"] = sorted(set(addons))
    if answers.get("auth") == "ldap":
        answers["ldap_use_tls"] = True
        answers["ldap_port"] = "636"
    if answers.get("e2e"):
        answers["engine"] = "ollama"
    elif answers.get("engine"):
        engine = str(answers["engine"]).lower()
        if engine not in {"ollama", "vllm", "both"}:
            raise ValueError("engine must be ollama, vllm, or both")
        answers["engine"] = engine
    return apply_security_defaults(answers)


def hardware(users: int = 4, vision: bool = False, engine: str | None = None) -> dict:
    hw = detect_hardware()
    if os.environ.get("LOCALDESK_E2E") == "1":
        info = describe(hw, users=1, vision=False, engine="ollama")
        info["recommended_model"] = "qwen2.5:0.5b"
        info["engine"] = "ollama"
        info["note"] = "Recommended for this computer: qwen2.5:0.5b."
        info["choices"] = [
            {
                "id": "qwen2.5:0.5b",
                "engine": "ollama",
                "label": "qwen2.5:0.5b — small CPU test model",
                "why": "Pinned for the automated install.",
                "ollama_tag": "qwen2.5:0.5b",
            }
        ]
        info["alternatives"] = []
        info["embed_model"] = "all-minilm"
        info["rejected"] = []
        info["reranker"] = ""
        info["hybrid_search"] = False
        info["concurrency_note"] = CONCURRENCY_NOTE
        return info
    return describe(hw, users=users, vision=vision, engine=engine)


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


def _run(command: list[str], log, *, cwd: Path | None = None, env: dict | None = None, check: bool = True) -> int:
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
    if code != 0 and check:
        raise RuntimeError(f"Command failed ({code}): {' '.join(command[:4])}")
    return code


def prepare_host(answers: dict, log=log_print) -> None:
    env = os.environ.copy()
    if answers.get("skip_firewall") or answers.get("e2e"):
        env["LOCALDESK_SKIP_FIREWALL"] = "1"
    if answers.get("skip_gpu") or answers.get("e2e"):
        env["LOCALDESK_SKIP_GPU"] = "1"
    env["LOCALDESK_TLS_SOURCE"] = answers.get("tls_source") or "acme"
    env["LOCALDESK_AUTO_REBOOT"] = answers.get("auto_reboot") or "off"
    env["LOCALDESK_OFFBOX"] = answers.get("offbox") or "local"
    if answers.get("e2e"):
        env["LOCALDESK_SKIP_SUPPLY"] = "1"
        env["LOCALDESK_SKIP_EGRESS"] = "1"
    env["LOCALDESK_SETUP_PORT"] = str(setup_port())
    _run(["bash", str(ROOT / "scripts" / "host_setup.sh")], log, env=env)


def profiles_for(env: dict) -> list[str]:
    e2e = env.get("LOCALDESK_E2E") == "1" or os.environ.get("LOCALDESK_E2E") == "1"
    selected = []
    if env.get("CONTENT_EXTRACTION_ENGINE") == "docling" and not e2e:
        selected.append("docling")
    if not e2e:
        selected.append("code")
        selected.append("kuma")
    for addon in env.get("LOCALDESK_ADDONS", "").split(","):
        if addon and addon != "vllm" and not (e2e and addon == "laya"):
            selected.append(addon)
    engine = env.get("LOCALDESK_ENGINE", "ollama")
    if engine in {"vllm", "both"} and not e2e:
        selected.append("vllm")
    return selected


def _compose(
    env: dict,
    log,
    *args: str,
    extra_profiles: tuple[str, ...] = (),
    extra_files: tuple[str, ...] = (),
    check: bool = True,
) -> int:
    command = ["docker", "compose", "--env-file", str(STATE / "env"), "-f", str(COMPOSE)]
    gpu = STATE / "gpu.yml"
    if gpu.exists():
        command.extend(["-f", str(gpu)])
    for extra in extra_files:
        command.extend(["-f", extra])
    profiles = profiles_for(env)
    for name in extra_profiles:
        if name not in profiles:
            profiles.append(name)
    for name in profiles:
        command.extend(["--profile", name])
    command.extend(args)
    return _run(command, log, cwd=ROOT / "compose", check=check)


def _write_gpu_override(info: dict) -> None:
    path = STATE / "gpu.yml"
    if info["gpu_vram_gb"] > 0 and shutil.which("nvidia-smi"):
        # GPU devices are reserved for the inference containers only.
        path.write_text("services:\n  ollama:\n    gpus: all\n  vllm:\n    gpus: all\n")
    elif path.exists():
        path.unlink()


def _write_htpasswd(env: dict) -> None:
    password = env.get("WEBUI_ADMIN_PASSWORD") or ""
    email = env.get("WEBUI_ADMIN_EMAIL") or "admin"
    completed = subprocess.run(
        ["openssl", "passwd", "-apr1", "-stdin"],
        input=password.encode(),
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0 or not completed.stdout.strip():
        raise RuntimeError("Could not hash the admin password for the local admin gate.")
    path = STATE / "oauth2.htpasswd"
    path.write_text(f"{email}:{completed.stdout.decode().strip()}\n")
    path.chmod(0o600)


def _write_secrets(env: dict) -> None:
    secret_dir = STATE / "secrets"
    secret_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(secret_dir, 0o700)
    for key in (
        "WEBUI_SECRET_KEY",
        "POSTGRES_PASSWORD",
        "RESTIC_PASSWORD",
        "WEBUI_ADMIN_PASSWORD",
        "OAUTH2_PROXY_COOKIE_SECRET",
    ):
        value = env.get(key)
        if not value:
            continue
        path = secret_dir / key.lower()
        path.write_text(value + "\n")
        path.chmod(0o600)


def _write_access_policy(answers: dict) -> None:
    path = STATE / "access.yaml"
    path.write_text(access_policy_text(list(answers.get("groups") or [])))
    path.chmod(0o600)
    note = STATE / "rsyslog-localdesk.conf"
    note.write_text(syslog_snippet(answers.get("offbox") or "local", answers.get("syslog_host") or ""))
    note.chmod(0o600)


def assert_groups_private(answers: dict, env: dict) -> None:
    public = [name for name in answers["groups"] if name in set(env.get("LOCALDESK_PUBLIC_GROUPS", "").split(",")) and name]
    if public and not answers.get("allow_public"):
        raise ValueError("Refusing public groups without allow_public. Knowledge bases are private by default.")


def apply(raw: dict, log=log_print) -> dict:
    answers = normalize(raw)
    info = detect_hardware()
    if answers.get("e2e"):
        answers.setdefault("model", "qwen2.5:0.5b")
        answers.setdefault("embed_model", "all-minilm")
        answers["engine"] = "ollama"
        answers["reranker"] = ""
        answers["hybrid_search"] = False
    else:
        plan = plan_install(info, answers)
        warning = plan.pop("model_warning", "")
        answers.update(plan)
        if warning:
            log("Warning: " + warning)
        elif plan.get("model_why"):
            log(plan["model_why"])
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
    saved = {
        key: value
        for key, value in answers.items()
        if "secret" not in key and "password" not in key and key not in {"allow_unfit", "model_warning"}
    }
    (STATE / "answers.json").write_text(json.dumps(saved, indent=2) + "\n")
    (STATE / "answers.json").chmod(0o600)
    env_path = STATE / "env"
    env_path.write_text(format_env(env))
    env_path.chmod(0o600)
    (STATE / "Caddyfile").write_text(render_caddy(env))
    log_dir = STATE / "caddy-log"
    log_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(log_dir, 0o755)
    _write_htpasswd(env)
    (STATE / "admin-credentials").write_text(
        f"email={env['WEBUI_ADMIN_EMAIL']}\npassword={env['WEBUI_ADMIN_PASSWORD']}\n"
    )
    (STATE / "admin-credentials").chmod(0o600)
    _write_secrets(env)
    _write_access_policy(answers)
    if answers.get("auth") == "ldap":
        log("Warning: LDAP-only sign-in has no MFA. Entra ID is recommended. LDAPS is port 636 only.")
    for name in answers["groups"]:
        folder = SHARED / name
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o2770)
    _write_gpu_override({"gpu_vram_gb": info.vram_gb})
    if "laya" in answers["addons"]:
        _ensure_laya(env, log)
    log("Starting containers. Volumes are kept, so an engine change does not delete chats or models.")
    hold_updates = not answers.get("e2e") and not answers.get("skip_firewall")
    online = STATE / "hf-online.yml"
    updates = STATE / "egress-updates-open"
    if hold_updates:
        online.write_text('services:\n  vllm:\n    environment:\n      HF_HUB_OFFLINE: "0"\n')
        updates.write_text("open\n")
        updates.chmod(0o600)
        log("Opening registry and model-host egress for this install.")
        _run(["bash", str(ROOT / "scripts" / "egress.sh")], log)
        _compose(env, log, "up", "-d", "--remove-orphans", extra_files=(str(online),))
    else:
        log("Leaving container egress unchanged for this run.")
        _compose(env, log, "up", "-d", "--remove-orphans")
    engine = env.get("LOCALDESK_ENGINE", "ollama")
    if engine == "ollama":
        # The vLLM container is stopped, not removed, and its weight cache stays.
        log("Stopping vLLM if it was running. Downloaded weights and the database stay on disk.")
        _compose(env, log, "stop", "vllm", extra_profiles=("vllm",), check=False)
    log("Waiting for the assistant to answer.")
    _wait_http("http://127.0.0.1/health", log)
    embed_pull = env["LOCALDESK_EMBED_MODEL"]
    if ":latest" in embed_pull:
        raise RuntimeError(f"Refusing to download a floating tag ({embed_pull}).")
    if engine in {"ollama", "both"}:
        model = env.get("LOCALDESK_OLLAMA_MODEL") or env["LOCALDESK_MODEL"]
        if ":latest" in model:
            raise RuntimeError(f"Refusing to download a floating tag ({model}).")
        log(f"Downloading the Ollama chat model ({model}).")
        _compose(env, log, "exec", "-T", "ollama", "ollama", "pull", model)
    else:
        log("Chat is served by vLLM. Ollama is kept for embeddings only.")
    log(f"Downloading the embedding model ({embed_pull}).")
    _compose(env, log, "exec", "-T", "ollama", "ollama", "pull", embed_pull)
    if engine in {"vllm", "both"}:
        log("Waiting for vLLM to load its AWQ or GPTQ weights.")
        _wait_vllm(env, log)
    if hold_updates:
        if updates.exists():
            updates.unlink()
        if online.exists():
            online.unlink()
        log("Closing registry egress. Signature and OS security updates stay allowed.")
        _run(["bash", str(ROOT / "scripts" / "egress.sh")], log)
        _compose(env, log, "up", "-d")
    if not answers.get("e2e"):
        _capability_check(env, log)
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


_PROBE = """
import json, os, urllib.request
body = json.loads(os.environ["LOCALDESK_PROBE"])
request = urllib.request.Request(
    os.environ["LOCALDESK_PROBE_URL"],
    data=json.dumps(body).encode(),
    headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + os.environ.get("LOCALDESK_PROBE_KEY", "localdesk"),
    },
)
with urllib.request.urlopen(request, timeout=180) as response:
    print(response.read().decode())
"""


def _probe(env: dict, url: str, body: dict) -> dict:
    command = [
        "docker",
        "compose",
        "--env-file",
        str(STATE / "env"),
        "-f",
        str(COMPOSE),
        "exec",
        "-T",
        "-e",
        "LOCALDESK_PROBE=" + json.dumps(body),
        "-e",
        "LOCALDESK_PROBE_URL=" + url,
        "-e",
        "LOCALDESK_PROBE_KEY=" + (env.get("VLLM_API_KEY") or "localdesk"),
        "open-webui",
        "python3",
        "-c",
        _PROBE,
    ]
    completed = subprocess.run(command, cwd=ROOT / "compose", text=True, capture_output=True, timeout=200, check=False)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "probe failed").strip().splitlines()
        raise RuntimeError(detail[-1] if detail else "probe failed")
    return json.loads(completed.stdout)


def _wait_vllm(env: dict, log, attempts: int = 120) -> None:
    import time

    script = (
        "import os, urllib.request\n"
        "with urllib.request.urlopen(os.environ['LOCALDESK_PROBE_URL'], timeout=10) as response:\n"
        "    raise SystemExit(0 if response.status == 200 else 1)\n"
    )
    for attempt in range(attempts):
        command = [
            "docker",
            "compose",
            "--env-file",
            str(STATE / "env"),
            "-f",
            str(COMPOSE),
            "exec",
            "-T",
            "-e",
            "LOCALDESK_PROBE_URL=http://vllm:8000/health",
            "open-webui",
            "python3",
            "-c",
            script,
        ]
        completed = subprocess.run(command, cwd=ROOT / "compose", capture_output=True, timeout=30, check=False)
        if completed.returncode == 0:
            return
        if attempt % 4 == 0:
            log("vLLM is still loading the model.")
        time.sleep(15)
    raise RuntimeError("Timed out waiting for vLLM. The weights stay cached; rerun setup when the download can finish.")


def _capability_check(env: dict, log) -> None:
    engine = env.get("LOCALDESK_ENGINE", "ollama")
    runtime = "vllm" if engine in {"vllm", "both"} else "ollama"
    model = env.get("LOCALDESK_MODEL") or env.get("LOCALDESK_OLLAMA_MODEL")
    url = "http://vllm:8000/v1/chat/completions" if runtime == "vllm" else "http://ollama:11434/api/chat"
    log("Running a short capability check: tool call, JSON, a markdown report, and a cited answer.")

    def chat(kind: str) -> dict:
        return _probe(env, url, probe_body(kind, model, runtime))

    try:
        results = run_capability_suite(chat)
    except Exception as exc:
        log(f"Warning: capability self-test did not run: {exc}")
        return
    for item in results:
        if item["ok"]:
            log(f"Check passed: {item['name']}.")
        else:
            log(f"Warning: {item['name']} failed. {item['detail']}")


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
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=dest, text=True).strip()
    if revision != env["LAYA_REF"]:
        raise RuntimeError(f"Laya checkout {revision} did not match the pinned commit {env['LAYA_REF']}.")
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
        env={
            **os.environ,
            "LAYA_API_KEY": env["LAYA_API_KEY"],
            "LAYA_DEVICE": "cpu",
            "LAYA_PYTHON_IMAGE": env.get("LAYA_PYTHON_IMAGE", ""),
            "COMPOSE_PROJECT_NAME": "localdesk-laya",
            "DO_NOT_TRACK": "1",
            "HF_HUB_DISABLE_TELEMETRY": "1",
        },
    )


def set_domain(domain: str, log=log_print) -> dict:
    answers = json.loads((STATE / "answers.json").read_text())
    answers["domain"] = domain
    answers["webui_url"] = f"https://{domain}"
    return apply(answers, log)
