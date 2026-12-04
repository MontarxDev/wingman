"""The one Wingman setup path used by the CLI and the browser wizard."""

from __future__ import annotations

from lib.compat import env_get

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

from lib.models import (
    CONCURRENCY_NOTE,
    catalog_entry,
    describe,
    detect_hardware,
    plan_install,
    probe_body,
    run_capability_suite,
)
from lib.render_env import build_env, format_env, load_versions, parse_env, publish_admin_url, render_caddy
from lib.security.controls import access_policy_text, apply_security_defaults, syslog_snippet

ROOT = Path(env_get("WINGMAN_ROOT", Path(__file__).resolve().parents[1]))
STATE = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman"))
SHARED = Path(env_get("WINGMAN_SHARED_DIR", "/srv/wingman/shared"))
COMPOSE = ROOT / "compose" / "docker-compose.yml"
VERSIONS = ROOT / "VERSIONS"
GROUP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,80}")
DEFAULT_SETUP_PORT = 8790


def log_print(line: str) -> None:
    print(line, flush=True)


def setup_port() -> int:
    raw = env_get("WINGMAN_SETUP_PORT", "").strip() or str(DEFAULT_SETUP_PORT)
    try:
        port = int(raw)
    except ValueError:
        raise SystemExit(f"WINGMAN_SETUP_PORT must be a TCP port from 1 to 65535, not {raw!r}.") from None
    if not 1 <= port <= 65535:
        raise SystemExit(f"WINGMAN_SETUP_PORT must be a TCP port from 1 to 65535, not {port}.")
    return port


def normalize(raw: dict) -> dict:
    answers = dict(raw)
    if env_get("WINGMAN_E2E") == "1":
        answers["e2e"] = True
        answers["skip_docling"] = True
        answers.setdefault("model", "qwen2.5:0.5b")
        answers.setdefault("embed_model", "all-minilm")
    if env_get("WINGMAN_SKIP_FIREWALL") == "1":
        answers["skip_firewall"] = True
    if env_get("WINGMAN_SKIP_GPU") == "1":
        answers["skip_gpu"] = True
    if answers.get("auth") == "later":
        answers["auth"] = "local"
    answers.setdefault("auth", "local")
    answers.setdefault("org_name", "Wingman")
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
    # A retired optional add-on in an old answers file is ignored.
    addons = [name for name in addons if name != "laya"]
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
    from lib.models import ROLE_PRESETS, apply_preset_roles

    # A preset fills in gaps. An explicit US-only switch and a supplied role
    # map stay. Finance does not replace a model the admin already chose.
    answers.update(apply_preset_roles(answers))
    from lib.network import mode_for_preset

    preset_name = str(answers.get("preset") or "")
    if answers.get("network_mode"):
        answers["network_mode"] = mode_for_preset(str(answers.get("network_mode")))
    else:
        answers["network_mode"] = mode_for_preset(preset_name if preset_name in ROLE_PRESETS else str(answers.get("network_mode") or ""))
    from lib.branding import BrandingError, accept_answers

    try:
        record, assets = accept_answers(answers.get("branding"), answers.get("org_name") or "Wingman")
    except BrandingError as exc:
        raise ValueError(str(exc)) from exc
    answers["branding"] = record
    answers["_brand_assets"] = assets
    return apply_security_defaults(answers)


def hardware(users: int = 4, vision: bool = False, engine: str | None = None) -> dict:
    hw = detect_hardware()
    if env_get("WINGMAN_E2E") == "1":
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


_PROGRESS_BAR = re.compile(r"[▏▎▍▌▋▊▉█━]")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def hide_progress_line(line: str) -> bool:
    """Drop docker and ollama progress bars. Keep errors and ordinary log lines."""
    if re.search(r"error|fail|fatal|denied|refused", line, re.IGNORECASE):
        return False
    visible = _ANSI.sub("", line).replace("\r", "").strip()
    if not visible:
        return True
    if _PROGRESS_BAR.search(visible):
        return True
    if re.search(r"\d+(?:\.\d+)?\s*%", visible) and re.search(r"(?:B/s|pulling\s+\S+\s+\d)", visible, re.IGNORECASE):
        return True
    # Short transfer status lines only. A sentence such as "Downloading the Ollama chat model" stays in the log.
    if "." not in visible and re.match(r"(?i)(pulling|verifying|extracting|downloading|writing manifest)\b", visible):
        return True
    return False


def _run(
    command: list[str],
    log,
    *,
    cwd: Path | None = None,
    env: dict | None = None,
    check: bool = True,
    input_text: str | None = None,
    return_output: bool = False,
) -> int | str:
    log("$ " + " ".join(command))
    process = subprocess.Popen(
        command,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdin=subprocess.PIPE if input_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if input_text is not None and process.stdin is not None:
        process.stdin.write(input_text)
        process.stdin.close()
    assert process.stdout is not None
    kept: list[str] = []
    captured: list[str] = []
    for line in process.stdout:
        raw = line.rstrip("\n")
        captured.append(raw)
        if hasattr(log, "feed"):
            log.feed(raw)
        elif not hide_progress_line(raw):
            log(raw)
        stripped = raw.strip()
        if stripped and not hide_progress_line(raw):
            kept.append(stripped)
            del kept[:-20]
            # install.log does not reach the setup journal. Embed-warm lines do.
            if "embed warm" in stripped.lower():
                print(stripped, file=sys.stderr, flush=True)
    process.stdout.close()
    code = process.wait()
    if code != 0 and check:
        shown = " ".join(command)
        if len(shown) > 240:
            shown = shown[:240] + "..."
        message = f"Command failed ({code}): {shown}"
        if kept:
            message = message + "\n" + "\n".join(kept[-20:])
        raise RuntimeError(message)
    if return_output:
        return "\n".join(captured)
    return code


def prepare_host(answers: dict, log=log_print) -> None:
    from lib.network import UPDATES_WINDOW, NetworkError, enforced_airgap, ensure_setup_packages, seed_installed_mode

    # Packages first. A failed apt must not leave network-mode.json behind.
    try:
        ensure_setup_packages(STATE)
    except NetworkError as exc:
        raise SystemExit(str(exc)) from None
    offline = _previous_install(STATE) and enforced_airgap(STATE)
    if offline:
        from lib.network import supply_rows_from_lock, supply_rows_match

        rows = supply_rows_from_lock((ROOT / "supply" / "binaries.lock").read_text())
        if not supply_rows_match(rows, Path("/usr/local/bin")):
            raise SystemExit(UPDATES_WINDOW)
    # Before any package download or unit. The boot service is for the next
    # boot, and a missing mode file must not become air-gap in the middle of setup.
    # Saved before the seed: a pacman failure must not leave a file this run created.
    had_mode = (STATE / "network-mode.json").exists()
    seed_installed_mode(STATE, str(answers.get("network_mode") or "airgap"))
    env = os.environ.copy()
    if answers.get("skip_firewall") or answers.get("e2e"):
        env["WINGMAN_SKIP_FIREWALL"] = "1"
    if answers.get("skip_gpu") or answers.get("e2e"):
        env["WINGMAN_SKIP_GPU"] = "1"
    env["WINGMAN_TLS_SOURCE"] = answers.get("tls_source") or "acme"
    env["WINGMAN_AUTO_REBOOT"] = answers.get("auto_reboot") or "off"
    env["WINGMAN_OFFBOX"] = answers.get("offbox") or "local"
    if answers.get("e2e"):
        env["WINGMAN_SKIP_SUPPLY"] = "1"
        env["WINGMAN_SKIP_EGRESS"] = "1"
    if offline:
        env["WINGMAN_OFFLINE_HOST"] = "1"
    env["WINGMAN_SETUP_PORT"] = str(setup_port())
    try:
        _run(["bash", str(ROOT / "scripts" / "host_setup.sh")], log, env=env)
    except Exception:
        if not had_mode:
            (STATE / "network-mode.json").unlink(missing_ok=True)
        raise


def pull_services(env: dict) -> list[str]:
    """Registry images only. The code runner is built on this machine and must not be pulled."""
    names = ["caddy", "admin", "db", "ollama", "ollama-proxy", "open-webui", "chat-gate", "ingest"]
    profiles = set(profiles_for(env))
    if "docling" in profiles:
        names.append("docling")
    if "searxng" in profiles:
        names.append("searxng")
    if "n8n" in profiles:
        names.extend(["n8n", "oauth2-proxy"])
    if "kuma" in profiles:
        names.extend(["kuma", "oauth2-kuma"])
    if "m365" in profiles:
        names.append("ms365")
    if "vllm" in profiles:
        names.append("vllm")
    return names


def ensure_postgres_tls(folder: Path) -> None:
    """A self-signed certificate for the database container. Clients use sslmode=require."""
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    cert = folder / "server.crt"
    key = folder / "server.key"
    if cert.is_file() and key.is_file() and cert.stat().st_size > 0 and key.stat().st_size > 0:
        os.chmod(cert, 0o644)
        os.chmod(key, 0o600)
        return
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl is required to create the database certificate.")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "825",
            "-subj",
            "/CN=db",
            "-addext",
            "subjectAltName=DNS:db,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(cert, 0o644)
    os.chmod(key, 0o600)


def profiles_for(env: dict) -> list[str]:
    e2e = env.get("WINGMAN_E2E") == "1" or env_get("WINGMAN_E2E") == "1"
    selected = []
    if env.get("CONTENT_EXTRACTION_ENGINE") == "docling" and not e2e:
        selected.append("docling")
    if env.get("WINGMAN_DOCLING_VLM") == "1" and not e2e:
        selected.append("docling-vlm")
    if not e2e:
        selected.append("code")
        selected.append("kuma")
    for addon in env.get("WINGMAN_ADDONS", "").split(","):
        if addon and addon != "vllm":
            selected.append(addon)
    engine = env.get("WINGMAN_ENGINE", "ollama")
    if engine in {"vllm", "both"} and not e2e:
        selected.append("vllm")
    return selected


def install_steps(answers: dict) -> list:
    """Plain-English install steps. Minutes are the usual time, not a promise."""
    from lib.progress import Step

    e2e = bool(answers.get("e2e"))
    engine = (answers.get("engine") or "ollama").lower()
    pull_only = bool(answers.get("pull_only"))
    hold = not e2e and not answers.get("skip_firewall")
    steps = [
        Step("prepare", "Preparing the server", 8),
        Step("settings", "Saving settings and folders", 1),
    ]
    if hold:
        steps.append(Step("egress-open", "Opening download access", 1))
    steps.append(Step("images", "Downloading container images", 20))
    if engine in {"ollama", "both"} or e2e:
        steps.append(Step("chat", "Downloading the chat model", 15))
    else:
        steps.append(Step("chat", "Leaving chat on vLLM", 1))
    steps.append(Step("embed", "Downloading the embedding model", 4))
    if pull_only:
        if hold:
            steps.append(Step("egress-close", "Closing download access", 1))
        steps.append(Step("ready", "Finishing the download", 1))
        return steps
    steps.append(Step("assistant", "Starting the assistant", 5))
    if engine in {"vllm", "both"} and not e2e:
        steps.append(Step("vllm", "Waiting for the vLLM model to load", 12))
    if hold:
        steps.append(Step("egress-close", "Closing download access", 1))
        steps.append(Step("restart", "Restarting with downloads closed", 2))
    if not e2e:
        steps.append(Step("check", "Checking that the model can answer", 4))
    steps.append(Step("access", "Restricting models to the selected groups", 2))
    steps.append(Step("ready", "Finishing setup", 1))
    return steps


def code_runner_health(compose_text: str | None = None) -> str:
    """Plain status for the code runner.

    gVisor is the default. The iptables wrapper is a regular file in the image.
    A bind mount over the iptables symlink replaces the nft binary and the
    wrapper then recurses until the process limit. Open WebUI is not on the
    sandbox network.
    """
    text = compose_text if compose_text is not None else (ROOT / "compose" / "docker-compose.yml").read_text()
    block = ""
    if "\n  code-runner:\n" in text:
        block = text.split("\n  code-runner:\n", 1)[1].split("\n  terminal-bridge:\n", 1)[0]
    webui = ""
    if "\n  open-webui:\n" in text:
        webui = text.split("\n  open-webui:\n", 1)[1].split("\n  chat-gate:\n", 1)[0]
    if "runtime: runsc" not in block:
        return "Code runner: unhealthy. gVisor (runsc) is not the runtime."
    if "iptables-legacy:/usr/sbin/iptables" in block:
        return "Code runner: unhealthy. The iptables wrapper is mounted over a symlink and will recurse."
    if "\n      - NET_ADMIN\n" in block or "\n      - NET_RAW\n" in block:
        return "Code runner: unhealthy. The container is given a capability that can change the firewall."
    webui_network = ""
    for line in webui.splitlines():
        if "networks:" in line:
            webui_network = line
            break
    if "sandbox" in webui_network:
        return "Code runner: unhealthy. Open WebUI is on the sandbox network, so the sandbox can reach port 8080."
    return (
        "Code runner: gVisor (runsc), an internal network, and no route to Open WebUI. "
        "The firewall wrapper is a regular file in the image and probes nft and legacy. "
        "The process is not given NET_ADMIN."
    )


MODEL_DIRECT = """services:
  ollama:
    environment:
      HTTP_PROXY: ""
      HTTPS_PROXY: ""
      http_proxy: ""
      https_proxy: ""
  vllm:
    environment:
      HTTP_PROXY: ""
      HTTPS_PROXY: ""
      http_proxy: ""
      https_proxy: ""
"""


def write_model_proxy_file(state: Path, use_proxy: bool) -> None:
    """Drop the model proxy env when this run is not starting the proxy."""
    path = state / "model-direct.yml"
    if use_proxy:
        path.unlink(missing_ok=True)
        return
    path.write_text(MODEL_DIRECT)
    path.chmod(0o644)


def ensure_egress_network(log=log_print, runner=None) -> None:
    """Create localdesk_egress when compose is about to use it.

    scripts/egress.sh creates the same bridge so the proxy can bind the
    gateway before containers start. Compose marks the network external and
    does not create it. An end-to-end install and an update do not always run
    that script first, so this call makes the same network. A network that
    already has the pinned subnet is left alone. A busy network on another
    subnet is left alone. A failed create stops the start.
    """
    from lib.network import CONTAINER_SUBNET

    name = "localdesk_egress"
    gateway = "172.30.80.1"

    def run(argv: list[str]):
        if runner is not None:
            return runner(argv)
        if shutil.which("docker") is None:
            return None
        return subprocess.run(argv, capture_output=True, text=True, check=False)

    def say(message: str) -> None:
        if log is not None:
            log(message)

    def create() -> None:
        created = run(
            [
                "docker",
                "network",
                "create",
                "--driver",
                "bridge",
                "--subnet",
                CONTAINER_SUBNET,
                "--gateway",
                gateway,
                name,
            ]
        )
        if _command_ok(created):
            say(f"Created {name} on {CONTAINER_SUBNET}.")
            return
        detail = ""
        if created is not None and not isinstance(created, str):
            detail = str(getattr(created, "stderr", "") or getattr(created, "stdout", "") or "").strip()
        raise RuntimeError(
            f"Could not create {name} on {CONTAINER_SUBNET}. "
            "Compose uses this network and does not create it. " + detail
        )

    try:
        inspected = run(["docker", "network", "inspect", name])
    except OSError as exc:
        say(f"Could not inspect {name}: {exc}")
        return
    if inspected is None:
        return
    if not _command_ok(inspected):
        create()
        return
    text = inspected if isinstance(inspected, str) else str(getattr(inspected, "stdout", "") or "")
    try:
        payload = json.loads(text or "[]")
    except json.JSONDecodeError:
        say(f"Could not read {name}. It was left in place.")
        return
    row = payload[0] if isinstance(payload, list) and payload else payload if isinstance(payload, dict) else {}
    configs = ((row or {}).get("IPAM") or {}).get("Config") or []
    subnet = str(configs[0].get("Subnet") or "") if configs and isinstance(configs[0], dict) else ""
    if subnet == CONTAINER_SUBNET:
        return
    containers = (row or {}).get("Containers") or {}
    if isinstance(containers, dict) and containers:
        say(f"{name} is on {subnet or 'an unknown subnet'} and has containers attached, so it was left in place.")
        return
    try:
        removed = run(["docker", "network", "rm", name])
    except OSError as exc:
        raise RuntimeError(f"Could not remove {name} before recreating it on {CONTAINER_SUBNET}: {exc}") from exc
    if not _command_ok(removed):
        raise RuntimeError(
            f"Could not remove {name}. It is still on {subnet or 'an unknown subnet'}. "
            "Compose was not started."
        )
    create()


def _compose(
    env: dict,
    log,
    *args: str,
    extra_profiles: tuple[str, ...] = (),
    extra_files: tuple[str, ...] = (),
    check: bool = True,
    progress: str = "quiet",
    input_text: str | None = None,
    return_output: bool = False,
) -> int | str:
    command = ["docker", "compose", "--progress", progress, "--env-file", str(STATE / "env"), "-f", str(COMPOSE)]
    gpu = STATE / "gpu.yml"
    if gpu.exists():
        command.extend(["-f", str(gpu)])
    # Written only by `wingman docling-v2 enable` when nvidia-smi is present.
    vlm_gpu = STATE / "docling-vlm.yml"
    if vlm_gpu.exists():
        command.extend(["-f", str(vlm_gpu)])
    params = STATE / "docling-params.yml"
    if params.exists():
        command.extend(["-f", str(params)])
    memory = STATE / "memory-mount.yml"
    if memory.exists():
        command.extend(["-f", str(memory)])
    # Present only when this run did not start the egress proxy. Ollama and
    # vLLM otherwise keep calling 172.30.80.1:15080 and the pull is refused.
    direct = STATE / "model-direct.yml"
    if direct.exists():
        command.extend(["-f", str(direct)])
    if str(env.get("MS365_DRAFTS", "")).lower() == "true":
        command.extend(["-f", str(ROOT / "compose" / "ms365-drafts.yml")])
    for extra in extra_files:
        command.extend(["-f", extra])
    profiles = profiles_for(env)
    for name in extra_profiles:
        if name not in profiles:
            profiles.append(name)
    for name in profiles:
        command.extend(["--profile", name])
    command.extend(args)
    if args and args[0] == "up":
        from lib.compose_mounts import assert_readonly_binds

        assert_readonly_binds()
        ensure_egress_network(log)
    extra = {"return_output": True} if return_output else {}
    return _run(command, log, cwd=ROOT / "compose", check=check, input_text=input_text, **extra)


def _write_gpu_override(info: dict, versions: dict | None = None) -> None:
    path = STATE / "gpu.yml"
    if info["gpu_vram_gb"] > 0 and shutil.which("nvidia-smi"):
        versions = versions or load_versions(VERSIONS)
        image = versions["DOCLING_GPU_IMAGE"]
        if "@sha256:" not in image or "latest" in image.lower():
            raise RuntimeError("DOCLING_GPU_IMAGE must be pinned by digest.")
        # Ollama, vLLM, and Docling can use the GPU. The CUDA Docling image replaces the CPU one.
        path.write_text(
            "services:\n"
            "  ollama:\n"
            "    gpus: all\n"
            "  vllm:\n"
            "    gpus: all\n"
            "  docling:\n"
            f"    image: {image}\n"
            "    gpus: all\n"
        )
    elif path.exists():
        path.unlink()


def write_memory_mount(storage_root: str) -> None:
    """Bind the NAS path into the chat gate at the same path the policy names.

    The chat gate root filesystem is read-only. Without this mount a personal
    note written to the share fails with errno 30.
    """
    path = STATE / "memory-mount.yml"
    root = (storage_root or "").strip()
    if not root:
        path.unlink(missing_ok=True)
        return
    if "\n" in root or '"' in root:
        raise ValueError("The storage path cannot contain quotes or newlines.")
    path.write_text(
        "services:\n"
        "  chat-gate:\n"
        "    volumes:\n"
        f'      - "{root}:{root}"\n'
    )


# Rounded planning figures, not registry byte counts. A real pull can differ.
_IMAGE_GB = {
    "base": 8,
    "docling-cpu": 4,
    "docling-gpu": 10,
    "vllm": 12,
    "searxng": 1,
    "n8n": 2,
    "m365": 1,
}


def _installed_pinned_tags(names: list[str]) -> set[str]:
    """Tags whose container manifest model layer matches the catalog pin.

    The manifest is read with `compose exec -T ollama cat`. Any error means
    the tag is not installed. This does not call `_verify_ollama_model`,
    because that check can delete a model.
    """
    from lib.models import find_candidate, model_layer_digest

    found: set[str] = set()
    for name in names:
        item = find_candidate(name)
        pin = str(dict(item.files).get("ollama-model") or "") if item is not None else ""
        if not pin:
            continue
        wanted = pin.removeprefix("sha256:")
        try:
            text = _compose(
                {},
                log_print,
                "exec",
                "-T",
                "ollama",
                "cat",
                _ollama_manifest_path(name),
                check=False,
                return_output=True,
            )
            manifest = json.loads(str(text or ""))
            digest = model_layer_digest(manifest).removeprefix("sha256:")
        except Exception:
            continue
        if digest == wanted:
            found.add(name)
    return found


def _download_pieces(env: dict, *, gpu: bool) -> tuple[list[tuple[str, float | None]], float, str]:
    """Image rows, the known-size total, and a pull-list error.

    Ollama sizes come from install_ollama_pulls so every tag that will be
    pulled is listed. A missing catalog tag is reported and left out of the total.
    """
    from lib.models import find_candidate, install_ollama_pulls

    parts: list[tuple[str, float | None]] = [("base container images", float(_IMAGE_GB["base"]))]
    e2e = env.get("WINGMAN_E2E") == "1"
    if env.get("CONTENT_EXTRACTION_ENGINE") == "docling" and not e2e:
        if gpu:
            parts.append(("GPU Docling image, which is larger than the CPU image", float(_IMAGE_GB["docling-gpu"])))
        else:
            parts.append(("CPU Docling image", float(_IMAGE_GB["docling-cpu"])))
    engine = env.get("WINGMAN_ENGINE") or "ollama"
    if not e2e and engine in {"vllm", "both"}:
        parts.append(("vLLM image", float(_IMAGE_GB["vllm"])))
    addons = set(filter(None, (env.get("WINGMAN_ADDONS") or "").split(",")))
    for addon, label in (("searxng", "web search image"), ("n8n", "n8n image"), ("m365", "Microsoft 365 image")):
        if addon in addons:
            parts.append((label, float(_IMAGE_GB[addon])))
    pull_error = ""
    try:
        pulls = install_ollama_pulls(env)
    except (RuntimeError, ValueError) as exc:
        pulls = []
        pull_error = str(exc)
    already = _installed_pinned_tags(pulls)
    for name in pulls:
        item = find_candidate(name)
        size = float(item.ollama_gb) if item is not None and item.ollama_gb else None
        if name in already:
            parts.append((f"{name} already installed", 0.0))
            continue
        parts.append((name, size))
    if engine in {"vllm", "both"}:
        chat = env.get("WINGMAN_MODEL") or ""
        entry = catalog_entry(chat)
        vllm_gb = float(entry.vllm_gb) if entry is not None and entry.vllm_gb else None
        parts.append((f"vLLM weights for {chat}", vllm_gb))
    known = sum(size for _, size in parts if size is not None)
    return parts, known, pull_error


def download_plan_lines(env: dict, *, gpu: bool) -> list[str]:
    parts, known, pull_error = _download_pieces(env, gpu=gpu)
    image_names = {label for label, _size in parts if "image" in label}
    image_total = sum(size or 0 for label, size in parts if label in image_names)
    lines = ["Download plan (approximate; these are rounded planning figures, not measured registry sizes):"]
    for label, size in parts:
        if label in image_names:
            lines.append(f"- {label}: about {size:g} GB")
            continue
        if size is None:
            lines.append(f"- {label}: size is not in the catalog, so it is left out of the time estimate")
        else:
            lines.append(f"- {label}: {size:g} GB from the model catalog")
    lines.append(f"- Container images together: about {image_total:g} GB")
    if pull_error:
        lines.append(f"- {pull_error}")
    minutes = max(1, round(known * 1024 * 8 / 50 / 60))
    lines.append(
        f"At about 50 megabits per second, the known pieces take roughly {minutes} minutes. A faster link finishes sooner."
    )
    lines.append("To download first and finish setup later: sudo wingman install --config <file> --pull-only")
    return lines


def require_download_space(env: dict, *, gpu: bool, free_gb: float | None = None) -> float:
    """Refuse the install when free disk cannot hold every planned pull."""
    from lib.models import DISK_MARGIN_GB

    _parts, known, pull_error = _download_pieces(env, gpu=gpu)
    if pull_error:
        raise RuntimeError(pull_error)
    if free_gb is None:
        disk_path = "/var/lib/docker" if os.path.isdir("/var/lib/docker") else "/"
        free_gb = shutil.disk_usage(disk_path).free / (1024**3)
    needed = known + DISK_MARGIN_GB
    if free_gb + 1e-9 < needed:
        raise RuntimeError(
            f"This download needs about {needed:.1f} GB of free disk and this computer has {free_gb:.1f} GB free."
        )
    return known


# quay.io/oauth2-proxy/oauth2-proxy:v7.15.5 image config User. Distroless nonroot.
# The host has no oauth2-proxy account. The container runs as this uid and gid.
OAUTH2_PROXY_UID = 65532
OAUTH2_PROXY_GID = 65532


def mounted_file_readable(mode: int, owner: int, group: int, uid: int, gid: int) -> bool:
    """True when a container uid can read a bind-mounted file.

    The mount is the file, so the host directory mode does not apply.
    Root on the host bypasses this. The container process does not.
    """
    if uid == owner and mode & 0o400:
        return True
    if gid == group and mode & 0o040:
        return True
    return bool(mode & 0o004)


def _write_htpasswd(env: dict) -> None:
    password = env.get("WEBUI_ADMIN_PASSWORD") or ""
    email = env.get("WEBUI_ADMIN_EMAIL") or "admin"
    from lib.webui import bcrypt_hash

    hashed = bcrypt_hash(password)
    if password and password in hashed:
        raise RuntimeError("Could not hash the admin password for the local admin gate.")
    path = STATE / "oauth2.htpasswd"
    path.write_text(f"{email}:{hashed}\n")
    # root and the oauth2-proxy group can read this. Other accounts cannot.
    # /etc/wingman stays mode 0750, so the directory is a second gate.
    path.chmod(0o640)
    try:
        os.chown(path, OAUTH2_PROXY_UID, OAUTH2_PROXY_GID)
    except OSError:
        pass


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
        "OAUTH2_PROXY_COOKIE_SECRET_KUMA",
    ):
        value = env.get(key)
        if not value:
            continue
        path = secret_dir / key.lower()
        path.write_text(value + "\n")
        path.chmod(0o600)
    totp_path = secret_dir / "breakglass.totp"
    if not totp_path.exists() or not totp_path.read_text().strip():
        from lib.security.controls import new_breakglass

        totp_path.write_text(new_breakglass()["totp_secret"] + "\n")
        totp_path.chmod(0o600)


def _write_access_policy(answers: dict) -> None:
    path = STATE / "access.yaml"
    path.write_text(access_policy_text(list(answers.get("groups") or [])))
    path.chmod(0o600)
    runtime = STATE / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    os.chmod(runtime, 0o700)
    catalog = runtime / "retrieval-catalog.json"
    legacy_catalog = STATE / "retrieval-catalog.json"
    if not catalog.exists() and legacy_catalog.exists():
        catalog.write_text(legacy_catalog.read_text())
    if not catalog.exists():
        catalog.write_text('{"documents":[]}\n')
    catalog.chmod(0o600)
    membership = runtime / "membership.json"
    legacy_membership = STATE / "membership.json"
    if not membership.exists() and legacy_membership.exists():
        membership.write_text(legacy_membership.read_text())
    if not membership.exists():
        membership.write_text("{}\n")
    membership.chmod(0o600)
    from lib.sessions import SessionBook

    SessionBook(STATE / "runtime" / "chat-sessions.json").save_settings(
        {
            "session_hours": answers.get("session_hours") or "8",
            "idle_minutes": answers.get("idle_minutes") or "60",
            "grace_minutes": answers.get("grace_minutes") or "15",
        }
    )
    from lib.copilot import fresh_install_policy, save_policy

    policy_path = runtime / "copilot" / "policy.json"
    if not policy_path.exists():
        save_policy(
            runtime,
            fresh_install_policy(list(answers.get("groups") or []), m365_drafts=answers.get("m365_drafts")),
        )
    note = STATE / "rsyslog-wingman.conf"
    note.write_text(syslog_snippet(answers.get("offbox") or "local", answers.get("syslog_host") or ""))
    note.chmod(0o600)


def assert_groups_private(answers: dict, env: dict) -> None:
    public = [name for name in answers["groups"] if name in set(env.get("WINGMAN_PUBLIC_GROUPS", "").split(",")) and name]
    if public and not answers.get("allow_public"):
        raise ValueError("Refusing public groups without allow_public. Knowledge bases are private by default.")


def replace_built_services(env: dict, log, prepare, start) -> None:
    """Build the local images, then swap the containers.

    The code runner is removed only after its image has been built. If the
    step that starts it then fails, the container is created again. A failed
    build never reaches the remove, so the copy that is already running stays up.
    """
    prepare()
    log("Stopping built containers so this run does not reuse an older image.")
    _compose(env, log, "rm", "-s", "-f", "code-runner", "skillspector", check=False)
    try:
        start()
    except Exception:
        log("A step failed after stopping the code runner. Starting it again.")
        _compose(env, log, "up", "-d", "--no-build", "code-runner", "skillspector", check=False)
        raise


def wheelhouse_failure(exc: BaseException, *, closed: bool = False) -> str:
    """Short wizard text. The scanner image has not been started."""
    detail = " ".join(str(exc).split())
    if closed:
        text = (
            "The bundled SkillSpector wheelhouse does not match the lock, so the scanner image was not built. "
            f"{detail} The wheels were not downloaded."
        )
    else:
        text = (
            "SkillSpector wheels are not ready, so the scanner image was not built. "
            f"{detail} "
            "Install python3-pip and stage supply/wheels with scripts/ci_populate_skillspector_wheels.sh, then run setup again."
        )
    if len(text) > 280:
        return text[:277] + "..."
    return text


def ensure_scanner_wheelhouse(base: Path, answers: dict, log, stage=None, update=None) -> None:
    """Require the locked wheels before any image build.

    An online install stages missing wheels. An end-to-end or offline run does
    not download; it stops here with a readable error instead of failing inside
    the image build.
    """
    from lib.skillspector import WheelhouseError, require_locked_wheelhouse, stage_locked_wheelhouse

    lock = json.loads((base / "supply" / "skillspector.lock.json").read_text())
    folder = base / "supply" / "wheels"
    try:
        require_locked_wheelhouse(folder, lock)
    except WheelhouseError as missing:
        if _airgap_reuses_images() and not answers.get("e2e") and not answers.get("skip_supply"):
            from lib.network import UPDATES_WINDOW

            raise RuntimeError(UPDATES_WINDOW) from missing
        if missing.closed or answers.get("e2e") or answers.get("skip_supply"):
            raise RuntimeError(wheelhouse_failure(missing, closed=missing.closed)) from missing
        log("The bundled SkillSpector wheelhouse is missing. Staging it needs python3-pip and the package index.")
        try:
            if stage is not None:
                stage()
            elif base.resolve() == ROOT.resolve():
                stage_locked_wheelhouse()
            else:
                stage_locked_wheelhouse(base)
        except WheelhouseError as exc:
            raise RuntimeError(wheelhouse_failure(exc, closed=exc.closed)) from exc
        except (OSError, subprocess.CalledProcessError) as exc:
            raise RuntimeError(wheelhouse_failure(exc)) from exc
        require_locked_wheelhouse(folder, lock)
        log("SkillSpector wheels were downloaded because the bundled wheelhouse was missing.")
        return
    log("Using the bundled SkillSpector wheelhouse. Wheels were not downloaded.")
    if update is not None:
        update()
        return
    if answers.get("e2e") or answers.get("skip_supply") or _airgap_reuses_images():
        return
    from lib.wheel_update import INSTALL_BUDGET_SECONDS, refresh_signed_wheelhouse

    refresh_signed_wheelhouse(base, log, budget=INSTALL_BUDGET_SECONDS)


def install_skillspector(answers: dict, log, run=None) -> bool:
    """Install the pinned SkillSpector wheel. End-to-end and offline runs skip the download."""
    if answers.get("e2e") or answers.get("skip_supply"):
        log("SkillSpector download skipped for this run.")
        return False
    script = ROOT / "scripts" / "install_skillspector.sh"
    if run is None and _airgap_reuses_images():
        from lib.network import UPDATES_WINDOW
        from lib.skillspector import WheelhouseError, require_locked_wheelhouse

        lock = json.loads((ROOT / "supply" / "skillspector.lock.json").read_text())
        try:
            require_locked_wheelhouse(ROOT / "supply" / "wheels", lock)
        except WheelhouseError as exc:
            raise RuntimeError(UPDATES_WINDOW) from exc
        log("Air-gap is on. SkillSpector uses the wheelhouse already on this server.")
        env = os.environ.copy()
        env["WINGMAN_SKILLSPECTOR_WHEELHOUSE"] = str(ROOT / "supply" / "wheels")
        _run(["bash", str(script)], log, env=env)
        return True
    if run is None:
        from lib.skillspector import stage_locked_wheelhouse

        house = stage_locked_wheelhouse()
        env = os.environ.copy()
        env["WINGMAN_SKILLSPECTOR_WHEELHOUSE"] = str(house)
        _run(["bash", str(script)], log, env=env)
    else:
        run(["bash", str(script)], log)
    return True


def _previous_install(state: Path) -> bool:
    """True when an earlier install already wrote its settings."""
    return (state / "env").is_file() or (state / "answers.json").is_file()


def snapshot_previous_egress() -> None:
    """Save EGRESS and PUBLISH before this run replaces them.

    egress.sh takes its own snapshot later. The held file tells that call to
    keep this copy, which is the rules the running install is using.
    """
    script = ROOT / "scripts" / "egress.sh"
    subprocess.run(
        [
            "bash",
            "-c",
            'set -euo pipefail\n'
            'source "$1"\n'
            'snapshot_wingman_egress\n'
            'dir="${WINGMAN_EGRESS_SNAPSHOT_DIR:-/run/wingman-egress-snapshot}"\n'
            'touch "${dir}/held"\n',
            "bash",
            str(script),
        ],
        env={**os.environ, "WINGMAN_EGRESS_LIB": "1", "WINGMAN_EGRESS_SNAPSHOT_REFRESH": "1"},
        check=False,
    )


def rollback_failed_egress(previous: bool) -> None:
    """Put the previous rules back, or remove rules from a failed first install.

    WINGMAN_EGRESS_ROLLBACK only deletes. A reinstall that dies on a later step
    must restore the saved EGRESS and PUBLISH chains or the old containers can
    reach the internet.
    """
    flag = "WINGMAN_EGRESS_RESTORE" if previous else "WINGMAN_EGRESS_ROLLBACK"
    subprocess.run(
        ["bash", str(ROOT / "scripts" / "egress.sh")],
        env={**os.environ, flag: "1"},
        check=False,
    )


def apply(raw: dict, log=log_print) -> dict:
    from lib.progress import InstallLog

    tracker = log if isinstance(log, InstallLog) else InstallLog(echo=log, path=STATE / "install.log")
    owns = tracker is not log
    previous = _previous_install(STATE)
    if previous:
        snapshot_previous_egress()
    try:
        return _apply(raw, tracker)
    except Exception as exc:
        # A failed install must not leave WINGMAN-EGRESS in default deny.
        rollback_failed_egress(previous)
        if tracker.failure is None:
            tracker.fail(exc)
        tracker.write_failure()
        raise
    finally:
        if owns:
            tracker.close()


def _apply(raw: dict, log=log_print) -> dict:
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
        for note in plan.get("role_notes") or []:
            log(note)
    from lib.volumes import (
        _wants_reset,
        confirmed_volume_names,
        database_volumes,
        list_kept_volumes,
        load_kept_env,
        recheck_kept_volumes,
        reconcile_database,
        require_typed_delete,
    )

    existing = load_kept_env(STATE)
    confirmed = confirmed_volume_names(answers.get("confirm_volumes"))
    try:
        volumes = list_kept_volumes()
    except OSError:
        volumes = []
    require_typed_delete(answers.get("reset_volumes"), answers.get("confirm_delete"), volumes)
    existing = reconcile_database(
        existing,
        volumes,
        answers.get("reset_volumes"),
        restore_password=answers.get("restore_postgres_password") or "",
        restore_admin=answers.get("restore_admin_password") or "",
        confirm_volumes=confirmed,
        apply_delete=False,
    )
    kept_database = bool(database_volumes(volumes)) and not _wants_reset(answers.get("reset_volumes"))
    if hasattr(log, "set_steps"):
        log.set_steps(install_steps(answers))
        log.pull_only = bool(answers.get("pull_only"))
        log.begin("prepare")
    else:
        log("Preparing the server (Docker, firewall, folders).")
    prepare_host(answers, log)
    # Docker may have been stopped or not installed at the check above.
    # List again now, before a new password is written or images are pulled.
    existing, volumes = recheck_kept_volumes(
        existing,
        answers.get("reset_volumes"),
        restore_password=answers.get("restore_postgres_password") or "",
        restore_admin=answers.get("restore_admin_password") or "",
        confirm_volumes=confirmed,
    )
    kept_database = bool(database_volumes(volumes)) and not _wants_reset(answers.get("reset_volumes"))
    log("Installing the pinned SkillSpector scanner.")
    install_skillspector(answers, log)
    STATE.mkdir(parents=True, exist_ok=True)
    cert = STATE / "ldap-ca.crt"
    provided = answers.get("ldap_ca_cert") or ""
    if provided and Path(provided).is_file():
        cert.write_bytes(Path(provided).read_bytes())
        answers["ldap_ca_cert"] = "/etc/wingman/ldap-ca.crt"
    elif not cert.exists():
        cert.write_text("")
    cert.chmod(0o600)
    versions = load_versions(VERSIONS)
    if not answers.get("domain") and not answers.get("webui_url"):
        answers["webui_url"] = f"http://{lan_ip()}"
    brand_assets = answers.pop("_brand_assets", None) or {}
    env = build_env(answers, versions, existing)
    assert_groups_private(answers, env)
    pull_only = bool(answers.pop("pull_only", False))
    if hasattr(log, "begin"):
        log.begin("settings")
    saved = {
        key: value
        for key, value in answers.items()
        if "secret" not in key and "password" not in key and key not in {"allow_unfit", "model_warning"}
    }
    from lib.branding import commit as commit_brand
    from lib.network import seed_installed_mode

    # Before answers.json exists, so a first install is not mistaken for a re-run.
    seed_installed_mode(STATE, str(answers.get("network_mode") or "airgap"))
    if answers.get("branding") or brand_assets:
        commit_brand(STATE / "runtime", dict(answers.get("branding") or {}), brand_assets)
    (STATE / "answers.json").write_text(json.dumps(saved, indent=2) + "\n")
    (STATE / "answers.json").chmod(0o600)
    if hasattr(log, "answers_saved"):
        log.answers_saved = True
    env_path = STATE / "env"
    env_path.write_text(format_env(env))
    env_path.chmod(0o600)
    publish_admin_url(STATE, env)
    from lib.env_scope import write_service_envs

    write_service_envs(env, env_path.parent / "env.d")
    from lib.security.mail import write_alert_config

    write_alert_config(STATE, answers)
    write_localhost_cert(STATE / "tls")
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
        log("LDAP sign-in uses LDAPS on port 636 and an authenticator code. Entra ID uses Microsoft MFA instead.")
    for name in answers["groups"]:
        folder = SHARED / name
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o2770)
    gpu_present = info.vram_gb > 0 and bool(shutil.which("nvidia-smi"))
    _write_gpu_override({"gpu_vram_gb": info.vram_gb}, versions)
    write_memory_mount(str(answers.get("storage_root") or ""))
    for line in download_plan_lines(env, gpu=gpu_present):
        log(line)
    if downloads_need_free_space(env):
        require_download_space(env, gpu=gpu_present)
    if pull_only:
        log("This run only downloads images and models. Setup is not finished until you install again without --pull-only.")
    hold_updates = not answers.get("e2e") and not answers.get("skip_firewall")
    # The compose file always names the proxy. Skip that name when this run
    # does not start it, so the model download uses the container network.
    write_model_proxy_file(STATE, use_proxy=hold_updates)
    online = STATE / "hf-online.yml"
    updates = STATE / "egress-updates-open"
    updates_lock = None
    if hold_updates:
        from lib.network import hold_updates_download

        online.write_text('services:\n  vllm:\n    environment:\n      HF_HUB_OFFLINE: "0"\n')
        updates.write_text("open\n")
        _group_readable(updates)
        # Held until this process closes the downloads. A concurrent
        # `network online` must not delete the flag while the lock is held.
        updates_lock = hold_updates_download(STATE)
        _group_readable(STATE / "egress-extra.txt")
        if hasattr(log, "begin"):
            log.begin("egress-open")
        log("Opening registry and model-host egress for this install.")
        _run(["bash", str(ROOT / "scripts" / "egress.sh")], log)
    else:
        log("Leaving container egress unchanged for this run.")
    ensure_postgres_tls(STATE / "secrets" / "postgres")

    _retire_laya(log)

    def _download_images() -> None:
        if hasattr(log, "begin"):
            log.begin("images")
        ensure_scanner_wheelhouse(ROOT, answers, log)
        services = pull_services(env)
        if _airgap_reuses_images():
            log("Air-gap is on. Container images already on this server are reused.")
        else:
            log("Downloading container images. The log keeps errors only. The status line shows the download.")
            _compose(env, log, "pull", *services, progress="json")
        built = ["skillspector"]
        if "code" in profiles_for(env):
            built.insert(0, "code-runner")
        if not answers.get("e2e") and not answers.get("skip_supply"):
            from lib.image_wheels import CODE_RUNNER_REQUIREMENTS, ensure_wheels, wheel_platforms

            if "code-runner" in built:
                runner_wheels = ROOT / "sandbox" / "wheels"
                stamp = " ".join(CODE_RUNNER_REQUIREMENTS) + " " + ",".join(wheel_platforms())
                ensure_wheels(runner_wheels, list(CODE_RUNNER_REQUIREMENTS), stamp)
                log("Code runner wheels are in the build. The image build does not use the network.")
        # plain keeps the build's own error text. quiet swallows it, and the
        # installer would only say that a command stopped. network: host is
        # not set: Docker 29 bake rejects it without --allow=network.host.
        _build_local_images(env, log, built)

    def _start_stack() -> None:
        reuse = _airgap_reuses_images()
        if pull_only:
            _compose(env, log, *up_arguments(reuse, "--build", "--force-recreate", "ollama"))
            return
        if hasattr(log, "begin"):
            log.begin("assistant")
        log("Starting containers. Volumes are kept, so an engine change does not delete chats or models.")
        if hold_updates:
            _compose(env, log, *up_arguments(reuse, "--build", "--force-recreate", "--remove-orphans"), extra_files=(str(online),))
        else:
            _compose(env, log, *up_arguments(reuse, "--build", "--force-recreate", "--remove-orphans"))

    if pull_only:
        _download_images()
        _start_stack()
    else:
        replace_built_services(env, log, _download_images, _start_stack)
    engine = env.get("WINGMAN_ENGINE", "ollama")
    if not pull_only and engine == "ollama":
        # The vLLM container is stopped, not removed, and its weight cache stays.
        log("Stopping vLLM if it was running. Downloaded weights and the database stay on disk.")
        _compose(env, log, "stop", "vllm", extra_profiles=("vllm",), check=False)
    if not pull_only:
        log("Waiting for the assistant to answer.")
        _wait_http("http://127.0.0.1/health", log)
    embed_pull = env["WINGMAN_EMBED_MODEL"]
    if ":latest" in embed_pull:
        raise RuntimeError(f"Refusing to download a floating tag ({embed_pull}).")
    if hasattr(log, "begin"):
        log.begin("chat")
    if engine not in {"ollama", "both"}:
        log("Chat is served by vLLM. Ollama still downloads the other role models and embeddings.")
    download_installed_models(env, log)
    if hasattr(log, "begin"):
        log.begin("embed")
    _pull_or_keep_model(env, log, embed_pull)
    if not answers.get("e2e"):
        _preseed_reranker(env, log)
        _preseed_speech(env, log)
        _publish_installed_models(env, log)
    if not pull_only:
        # Direct to the proxy, not through the guard. The first call loads the
        # model. The second shows whether a later knowledge create is past that.
        loading = f"Loading the embedding model ({embed_pull}) before the first knowledge base."
        log(loading)
        print(loading, file=sys.stderr, flush=True)
        _compose(env, log, "exec", "-T", "open-webui", "python3", "-m", "lib.embed_warm", embed_pull)
    if pull_only:
        if hold_updates:
            from lib.network import release_updates_download

            if updates.exists():
                updates.unlink()
            release_updates_download(updates_lock)
            updates_lock = None
            if online.exists():
                online.unlink()
            if hasattr(log, "begin"):
                log.begin("egress-close")
            log("Closing registry egress. Signature and OS security updates stay allowed.")
            _run(["bash", str(ROOT / "scripts" / "egress.sh")], log)
        if hasattr(log, "begin"):
            log.begin("ready")
        message = (
            "Images and models are on disk. "
            "Run sudo wingman install again without --pull-only to finish setup."
        )
        log(message)
        return {
            "pull_only": True,
            "message": message,
            "url": env["WEBUI_URL"],
            "ip": lan_ip(),
            "admin_email": env["WEBUI_ADMIN_EMAIL"],
            "credentials_file": "/etc/wingman/admin-credentials",
            "shared_dir": "/srv/wingman/shared",
            "domain_help": "",
        }
    if engine in {"vllm", "both"}:
        if hasattr(log, "begin"):
            log.begin("vllm")
        log("Waiting for vLLM to load its AWQ or GPTQ weights.")
        _wait_vllm(env, log)
    if hold_updates:
        from lib.network import release_updates_download

        if updates.exists():
            updates.unlink()
        release_updates_download(updates_lock)
        updates_lock = None
        if online.exists():
            online.unlink()
        if hasattr(log, "begin"):
            log.begin("egress-close")
        log("Closing registry egress. Signature and OS security updates stay allowed.")
        _run(["bash", str(ROOT / "scripts" / "egress.sh")], log)
        if hasattr(log, "begin"):
            log.begin("restart")
        _compose(env, log, *up_arguments(_airgap_reuses_images(), "--build", "--force-recreate"))
    if not answers.get("e2e"):
        if hasattr(log, "begin"):
            log.begin("check")
        _capability_check(env, log)
    if hasattr(log, "begin"):
        log.begin("access")
    if kept_database:
        log("Updating the admin password stored in the existing database.")
    from lib.webui import admin_password_update

    password_argv, password_sql = admin_password_update(env["WEBUI_ADMIN_EMAIL"], env["WEBUI_ADMIN_PASSWORD"])
    updated = _compose(env, log, "exec", "-T", "db", *password_argv, check=False, input_text=password_sql)
    if kept_database and updated != 0:
        raise RuntimeError(
            "The database still has the previous admin password, and it was not updated. "
            "Chat sign-in would fail. Enter the previous database password, or choose reset."
        )
    log("Restricting models to the selected groups.")
    _run(["python3", str(ROOT / "scripts" / "apply_access.py")], log, env={**os.environ, "WINGMAN_ENV": str(env_path), "WINGMAN_WEBUI": "http://127.0.0.1"})
    _close_setup_port()
    from lib.network import enforce_installed_mode

    enforce_installed_mode(STATE)
    if hasattr(log, "begin"):
        log.begin("ready")
    address = lan_ip()
    url = env["WEBUI_URL"]
    result = {
        "url": url,
        "ip": address,
        "admin_email": env["WEBUI_ADMIN_EMAIL"],
        "credentials_file": "/etc/wingman/admin-credentials",
        "shared_dir": "/srv/wingman/shared",
        "domain_help": domain_help(address),
    }
    log(f"Wingman is ready at {url}")
    return result


def write_localhost_cert(directory: Path) -> None:
    """Certificate for https://127.0.0.1 and https://localhost. The IP is a SAN."""
    directory.mkdir(parents=True, exist_ok=True)
    cert = directory / "localhost.crt"
    key = directory / "localhost.key"
    if cert.is_file() and key.is_file() and cert.stat().st_size > 0 and key.stat().st_size > 0:
        return
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl is required to create the localhost certificate.")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "825",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(cert, 0o644)
    os.chmod(key, 0o600)


def domain_help(ip: str) -> str:
    return (
        f"To use a hostname later, create a DNS A record that points at {ip}. "
        "Then open Wingman Admin, go to Security, and set Domain and HTTPS.\n"
        "Caddy requests a certificate by itself. Leave ports 80 and 443 open. "
        "In Entra, register https://assistant.example.edu/oauth/microsoft/callback "
        "as the redirect URI."
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Leave 301/308 in place. Following one sends the probe to https://127.0.0.1."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_without_redirect(url: str, timeout: int = 5, data: bytes | None = None, headers: dict | None = None, method: str | None = None):
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    return opener.open(request, timeout=timeout)


def _wait_http(url: str, log, attempts: int = 90) -> None:
    import time

    for _ in range(attempts):
        try:
            with open_without_redirect(url, timeout=5) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(2)
    raise RuntimeError(f"Timed out waiting for {url}")


_PROBE = """
import json, os, urllib.request

def _env(name, default=None):
    current = "WINGMAN_" + name
    previous = "LOCALDESK_" + name
    if current in os.environ:
        return os.environ[current]
    if previous in os.environ:
        return os.environ[previous]
    if default is None:
        raise KeyError(current)
    return default

body = json.loads(_env("PROBE"))
url = _env("PROBE_URL")
headers = {"Content-Type": "application/json"}
if _env("PROBE_SIGNIN") == "1":
    signin = json.dumps({
        "email": os.environ["WEBUI_ADMIN_EMAIL"],
        "password": os.environ["WEBUI_ADMIN_PASSWORD"],
    }).encode()
    base = url.split("/api/", 1)[0]
    request = urllib.request.Request(base + "/api/v1/auths/signin", data=signin, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        token = json.loads(response.read().decode())["token"]
    headers["Authorization"] = "Bearer " + token
else:
    headers["Authorization"] = "Bearer " + _env("PROBE_KEY", "localdesk")
request = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
with urllib.request.urlopen(request, timeout=180) as response:
    print(response.read().decode())
"""


def capability_targets(engine: str) -> dict[str, str]:
    """URLs that resolve from the guard network, which open-webui shares.

    `ollama` is only on the private network, so a probe inside open-webui
    fails with a temporary name-resolution error. The proxy is on webui_origin.
    Open WebUI itself listens on 127.0.0.1:8090. Port 8080 is the guard.
    """
    runtime = "vllm" if (engine or "ollama") in {"vllm", "both"} else "ollama"
    if runtime == "vllm":
        model = "http://vllm:8000/v1/chat/completions"
        model_health = "http://vllm:8000/health"
    else:
        model = "http://ollama-proxy:11434/api/chat"
        model_health = "http://ollama-proxy:11434/api/tags"
    return {
        "service": "webui-guard",
        "tool": "http://127.0.0.1:8090/api/chat/completions",
        "model": model,
        "tool_health": "http://127.0.0.1:8090/health",
        "model_health": model_health,
    }


def _wait_capability(env: dict, log, attempts: int = 40) -> bool:
    import time

    targets = capability_targets(env.get("WINGMAN_ENGINE", "ollama"))
    script = (
        "import sys, urllib.request\n"
        "for url in sys.argv[1:]:\n"
        "    with urllib.request.urlopen(url, timeout=4) as response:\n"
        "        if response.status != 200:\n"
        "            raise SystemExit(1)\n"
    )
    for attempt in range(attempts):
        command = [
            "docker",
            "compose",
            "--progress",
            "quiet",
            "--env-file",
            str(STATE / "env"),
            "-f",
            str(COMPOSE),
            "exec",
            "-T",
            targets["service"],
            "python3",
            "-c",
            script,
            targets["tool_health"],
            targets["model_health"],
        ]
        completed = subprocess.run(command, cwd=ROOT / "compose", capture_output=True, timeout=30, check=False)
        if completed.returncode == 0:
            return True
        if attempt % 4 == 0:
            log("Waiting for the chat service and the model runtime.")
        time.sleep(3)
    return False


def _probe(env: dict, url: str, body: dict, *, signin: bool = False, service: str = "webui-guard") -> dict:
    command = [
        "docker",
        "compose",
        "--progress",
        "quiet",
        "--env-file",
        str(STATE / "env"),
        "-f",
        str(COMPOSE),
        "exec",
        "-T",
        "-e",
        "WINGMAN_PROBE=" + json.dumps(body),
        "-e",
        "WINGMAN_PROBE_URL=" + url,
        "-e",
        "WINGMAN_PROBE_KEY=" + (env.get("VLLM_API_KEY") or "localdesk"),
        "-e",
        "WINGMAN_PROBE_SIGNIN=" + ("1" if signin else "0"),
        "-e",
        "WEBUI_ADMIN_EMAIL=" + (env.get("WEBUI_ADMIN_EMAIL") or ""),
        "-e",
        "WEBUI_ADMIN_PASSWORD=" + (env.get("WEBUI_ADMIN_PASSWORD") or ""),
        service,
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
        "url = os.environ.get('WINGMAN_PROBE_URL') or os.environ['LOCALDESK_PROBE_URL']\n"
        "with urllib.request.urlopen(url, timeout=10) as response:\n"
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
            "WINGMAN_PROBE_URL=http://vllm:8000/health",
            "webui-guard",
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
    engine = env.get("WINGMAN_ENGINE", "ollama")
    runtime = "vllm" if engine in {"vllm", "both"} else "ollama"
    model = env.get("WINGMAN_MODEL") or env.get("WINGMAN_OLLAMA_MODEL")
    targets = capability_targets(engine)
    if not _wait_capability(env, log):
        log("Warning: the chat service was not ready, so the capability check was skipped.")
        return
    log("Running a short capability check: native tool call, JSON, a markdown report, and a cited answer.")

    def chat(kind: str) -> dict:
        if kind == "tool":
            # Open WebUI native function-calling mode. The Ollama proxy turns thinking off when tools are present.
            return _probe(
                env,
                targets["tool"],
                probe_body(kind, model, "webui"),
                signin=True,
                service=targets["service"],
            )
        return _probe(env, targets["model"], probe_body(kind, model, runtime), service=targets["service"])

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
    if env_get("WINGMAN_SKIP_FIREWALL") == "1" or env_get("WINGMAN_E2E") == "1":
        return
    if shutil.which("ufw"):
        subprocess.run(["ufw", "delete", "allow", f"{setup_port()}/tcp"], check=False, capture_output=True)


def _ollama_manifest_path(model: str) -> str:
    if ":" in model:
        name, tag = model.rsplit(":", 1)
    else:
        name, tag = model, "latest"
    if "/" in name:
        folder = name
    else:
        folder = f"library/{name}"
    return f"/root/.ollama/models/manifests/registry.ollama.ai/{folder}/{tag}"


def _compose_project_rows(text: str) -> list:
    raw = (text or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        rows = []
        for line in raw.splitlines():
            line = line.strip()
            if line:
                rows.append(json.loads(line))
        return rows
    if isinstance(parsed, dict):
        return [parsed]
    return list(parsed)


OLLAMA_NET_SUBNET = "172.30.81.0/24"


def compose_project_name() -> str:
    """The compose project. Existing volumes stay on this name."""
    for line in COMPOSE.read_text().splitlines():
        if line.startswith("name:"):
            return line.split(":", 1)[1].strip()
    return "localdesk"


def refresh_ollama_network(log=log_print, runner=None) -> bool:
    """Drop ollama_net when an older install created it on another subnet.

    Call this after the stack is stopped. Compose recreates the network on the
    next start. A missing network and the pinned subnet are left alone. No
    other network is removed. A failed removal stops the update before the
    stack is started again.
    """
    name = f"{compose_project_name()}_ollama_net"

    def run(argv):
        if runner is not None:
            return runner(argv)
        return subprocess.run(argv, capture_output=True, text=True, check=False)

    try:
        inspected = run(["docker", "network", "inspect", name])
    except OSError as exc:
        log(f"Could not inspect {name}: {exc}")
        return False
    if not _command_ok(inspected):
        return False
    text = inspected if isinstance(inspected, str) else str(getattr(inspected, "stdout", "") or "")
    try:
        payload = json.loads(text or "[]")
    except json.JSONDecodeError:
        log(f"Could not read {name}. It was left in place.")
        return False
    if isinstance(payload, list) and payload:
        row = payload[0]
    elif isinstance(payload, dict):
        row = payload
    else:
        row = {}
    configs = ((row or {}).get("IPAM") or {}).get("Config") or []
    subnet = ""
    if configs and isinstance(configs[0], dict):
        subnet = str(configs[0].get("Subnet") or "")
    if subnet == OLLAMA_NET_SUBNET:
        return False
    try:
        removed = run(["docker", "network", "rm", name])
    except OSError as exc:
        log(f"Could not remove {name}: {exc}")
        return False
    if _command_ok(removed):
        log(f"Removed {name} so it can be recreated on {OLLAMA_NET_SUBNET}.")
        return True
    raise SystemExit(
        f"Could not remove {name}. It is still on {subnet or 'an unknown subnet'}. "
        "The update stopped before starting the stack."
    )


def _command_ok(result) -> bool:
    """A string or a zero exit is success. A failed compose down is not."""
    if result is None or isinstance(result, str):
        return True
    code = getattr(result, "returncode", None)
    if code is None and isinstance(result, (tuple, list)) and result:
        code = result[-1]
    return code in (0, None)


def _retire_laya(log, runner=None, *, env_path=None, src=None, functions_dir=None) -> list[str]:
    """Remove the old optional router from an existing install.

    Each step is a no-op when that piece is already gone. A second run does nothing.
    """
    done: list[str] = []

    def run(argv):
        if runner is None:
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        return runner(argv, log)

    def text_of(result) -> str:
        if isinstance(result, str):
            return result
        return str(getattr(result, "stdout", "") or "")

    try:
        listed = text_of(run(["docker", "compose", "ls", "-a", "--format", "json"]))
        projects = _compose_project_rows(listed)
    except (OSError, json.JSONDecodeError, subprocess.SubprocessError):
        projects = []
        log("Could not list compose projects. The old router project is left until a later run.")
    if any(str(row.get("Name") or row.get("name") or "") == "wingman-laya" for row in projects):
        stopped = run(["docker", "compose", "-p", "wingman-laya", "down", "--remove-orphans", "--volumes"])
        if _command_ok(stopped):
            done.append("stopped")
            log("Stopped the old wingman-laya project and removed its volumes.")
        else:
            log("The old wingman-laya project is still listed. The stop command did not succeed.")
    source = Path(src) if src is not None else Path("/var/lib/wingman/src/laya")
    if source.exists():
        shutil.rmtree(source)
        done.append("src")
        log("Removed the old router checkout.")
    path = Path(env_path) if env_path is not None else (STATE / "env")
    if path.is_file():
        keys = {"LAYA_API_KEY", "LAYA_GIT", "LAYA_REF", "LAYA_PYTHON_IMAGE"}
        lines = path.read_text().splitlines()
        kept = [line for line in lines if line.split("=", 1)[0] not in keys]
        if kept != lines:
            path.write_text(("\n".join(kept) + "\n") if kept else "")
            done.append("env")
            log("Removed the old router settings from the env file.")
    functions = Path(functions_dir) if functions_dir is not None else (STATE / "openwebui-functions")
    if functions.exists():
        removed = False
        targets = [functions] if functions.is_file() else [item for item in functions.rglob("*") if item.is_file()]
        for item in targets:
            label = item.name.lower()
            body = item.read_text(errors="replace")[:8000].lower()
            if "laya" in label or ("laya" in body and "router" in body):
                item.unlink()
                removed = True
        if removed:
            done.append("function")
            log("Removed the registered Laya Router chat function.")
    return done


def _preseed_reranker(env: dict, log) -> None:
    """Download the rerank role into the model directory Open WebUI mounts.

    Search can keep using it after the server returns to air-gap. A later
    air-gapped run keeps a snapshot that is already there.
    """
    from lib.models import (
        GRANITE_RERANKER,
        HF_DIR,
        download_hf_snapshot,
        find_candidate,
        install_snapshot,
        preseed_granite_cache,
    )
    from lib.network import download_refusal

    model = str(env.get("WINGMAN_ROLE_RERANK") or env.get("WINGMAN_RERANKER") or "").strip()
    item = find_candidate(model) if model else None
    if item is None or item.ollama_tag:
        return
    cache = HF_DIR()
    dest = cache / model.replace("/", "--")
    reason = download_refusal(STATE)
    if reason and not any(dest.glob("*")):
        log("The reranker is not installed. Search stays on the embedding model while the network is closed.")
        return
    log(f"Pre-seeding the reranker into {cache} so search works while the network is closed.")

    def fetch(candidate, folder, revision):
        if reason and not any(Path(folder).glob("*")):
            raise RuntimeError(NEED_WINDOW)
        if reason:
            return
        download_hf_snapshot(candidate, folder, revision)

    try:
        if model == GRANITE_RERANKER:
            preseed_granite_cache(cache, fetch, env)
            return
        dest = cache / model.replace("/", "--")
        if dest.is_dir():
            try:
                from lib.models import DigestError, verify_vllm_directory

                verify_vllm_directory(item, dest)
            except (DigestError, OSError):
                pass
            else:
                return
        install_snapshot(item, dest, fetch, environ=env)
    except RuntimeError as exc:
        if str(exc) == NEED_WINDOW:
            _refuse_new_download(reason)
        raise


def _preseed_speech(env: dict, log) -> None:
    """Install the CTranslate2 speech model into the same directory Open WebUI mounts."""
    from lib.models import (
        FASTER_WHISPER,
        HF_DIR,
        download_hf_snapshot,
        find_candidate,
        install_snapshot,
        retire_transformers_whisper,
    )
    from lib.network import download_refusal

    model = str(env.get("WINGMAN_ROLE_SPEECH") or "")
    if model == "openai/whisper-base":
        env["WINGMAN_ROLE_SPEECH"] = FASTER_WHISPER
        model = FASTER_WHISPER
        log("The speech role now uses Systran/faster-whisper-base. The old Transformers folder is kept.")
    if model != FASTER_WHISPER:
        return
    item = find_candidate(model)
    if item is None:
        return
    dest = HF_DIR() / model.replace("/", "--")
    log(f"Pre-seeding the speech model into {dest}.")
    reason = download_refusal(STATE)

    def fetch(candidate, folder, revision):
        if reason and not any(Path(folder).glob("*")):
            raise RuntimeError(NEED_WINDOW)
        if reason:
            return
        download_hf_snapshot(candidate, folder, revision)

    if dest.is_dir():
        try:
            from lib.models import DigestError, verify_vllm_directory

            verify_vllm_directory(item, dest)
        except (DigestError, OSError):
            pass
        else:
            moved = retire_transformers_whisper()
            if moved:
                log(f"Moved the old Transformers whisper folder to {moved}. The files were kept.")
            return
    try:
        install_snapshot(item, dest, fetch, environ=env)
    except RuntimeError as exc:
        if str(exc) == NEED_WINDOW:
            _refuse_new_download(reason)
        raise
    moved = retire_transformers_whisper()
    if moved:
        log(f"Moved the old Transformers whisper folder to {moved}. The files were kept.")


def _publish_installed_models(env: dict, log) -> None:
    """Rewrite the service env so Open WebUI reads the folders that just installed."""
    from lib.env_scope import write_service_envs
    from lib.models import publish_local_model_settings
    from lib.render_env import format_env

    publish_local_model_settings(env)
    env_path = STATE / "env"
    env_path.write_text(format_env(env))
    env_path.chmod(0o600)
    publish_admin_url(STATE, env)
    write_service_envs(env, env_path.parent / "env.d")
    if env.get("RAG_RERANKING_MODEL") or env.get("WHISPER_MODEL"):
        log("Search and speech now use the models installed on this server.")
        _compose(env, log, "up", "-d", "--no-deps", "--force-recreate", "open-webui", check=False)


NEED_WINDOW = (
    "This change needs a download. Open an online window first. "
    "Run: sudo wingman network window --hours 2 --reason \"<why>\" --confirm WINDOW"
)


def _group_readable(path: Path) -> None:
    """0640 root:wingman so the egress proxy can read the file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text("")
    os.chmod(path, 0o640)
    try:
        import grp

        os.chown(path, 0, grp.getgrnam("wingman").gr_gid)
    except (OSError, KeyError):
        pass


def _airgap_reuses_images() -> bool:
    from lib.network import enforced_airgap

    return enforced_airgap(STATE)


def downloads_need_free_space(env: dict) -> bool:
    """An air-gapped re-run keeps the images it has, so the disk check does not apply."""
    if str(env.get("WINGMAN_E2E") or "") == "1":
        return False
    return not _airgap_reuses_images()


def _local_build_image(env: dict, service: str) -> str:
    version = str(env.get("WINGMAN_VERSION") or "").strip() or "0"
    return f"wingman-{service}:{version}"


def _image_present(image: str, log) -> bool:
    try:
        return _run(["docker", "image", "inspect", image], log, check=False) == 0
    except OSError:
        return False


def _build_local_images(env: dict, log, services: list[str]) -> None:
    """Build skillspector and the code runner.

    An air-gapped re-run keeps an image that is already on disk. A missing
    image is built without pulling a base, and a failed build asks for an
    online window instead of leaving a half-written container.
    """
    if not services:
        return
    if not _airgap_reuses_images():
        log("Building the code runner and SkillSpector before replacing the copies that are running.")
        _compose(env, log, "build", *services, progress="plain")
        return
    missing: list[str] = []
    for service in services:
        image = _local_build_image(env, service)
        if _image_present(image, log):
            log(f"{image} is already on this server.")
            continue
        missing.append(service)
    if not missing:
        return
    log("Building from images already on this server. Base images are not pulled.")
    try:
        _compose(env, log, "build", "--pull=false", *missing, progress="plain")
    except (RuntimeError, OSError):
        from lib.network import download_refusal

        _refuse_new_download(download_refusal(STATE) or "The server is air-gapped.")


def up_arguments(reuse: bool, *tail: str) -> tuple[str, ...]:
    """docker compose up. An air-gapped re-run does not pull or rebuild images."""
    pull = ("--pull", "never") if reuse else ()
    args = tuple(arg for arg in tail if not (reuse and arg == "--build"))
    return ("up", "-d", *pull, *args)


def _refuse_new_download(reason: str) -> None:
    from lib.security.auditlog import append_event

    append_event(STATE / "audit", "model.download.refused", {"actor": "installer", "reason": reason})
    raise RuntimeError(NEED_WINDOW)


CHECK_FAILED = "This model failed its check. Open an online window to re-download it."


def _existing_model(env: dict, log, model: str) -> str:
    """verified, unpinned, present, or missing. The check does not delete a copy."""
    from lib.models import MismatchError, ReadError, UnpinnedError

    try:
        _verify_ollama_model(env, log, model, remove_on_failure=False)
    except UnpinnedError:
        return "unpinned"
    except MismatchError:
        return "present"
    except (ReadError, SystemExit, OSError):
        return "missing"
    return "verified"


def _roles_using_tag(env: dict, model: str) -> list[str]:
    """Roles whose saved tag is this model. The install window has no live role yet."""
    from lib.models import ROLES, find_candidate
    from lib.network import install_window_open, load_state
    from lib.render_env import pin_embed

    state = load_state(STATE)
    if state.get("applied") is False or install_window_open(state):
        return []
    try:
        wanted = pin_embed(model)
    except ValueError:
        wanted = model

    def matches(raw) -> bool:
        text = str(raw or "").strip()
        if not text:
            return False
        try:
            pinned = pin_embed(text)
        except ValueError:
            pinned = text
        if text == model or pinned == wanted:
            return True
        item = find_candidate(text)
        if item is None or not item.ollama_tag:
            return False
        try:
            return pin_embed(item.ollama_tag) == wanted
        except ValueError:
            return item.ollama_tag == wanted

    found: list[str] = []
    for role in ROLES:
        values = [env.get(f"WINGMAN_ROLE_{role.upper()}")]
        if role == "main":
            values.extend([env.get("WINGMAN_MODEL"), env.get("WINGMAN_OLLAMA_MODEL")])
        if role == "embed":
            values.append(env.get("WINGMAN_EMBED_MODEL"))
        if any(matches(value) for value in values):
            found.append(role)
    return found


def _remove_model(env: dict, log, model: str) -> None:
    _compose(env, log, "exec", "-T", "ollama", "ollama", "rm", model, check=False)


def _mark_role_broken(model: str, roles: list[str]) -> None:
    """The role stops being live. The saved assignment is left as it is."""
    from lib.security.auditlog import append_event
    from lib.security.controls import queue_alerts

    named = roles or ["model"]
    path = STATE / "broken-roles.json"
    body: dict = {}
    try:
        if path.is_file():
            loaded = json.loads(path.read_text() or "{}")
            if isinstance(loaded, dict):
                body = loaded
    except (OSError, json.JSONDecodeError):
        body = {}
    alerts = []
    for role in named:
        body[role] = {"model": model, "status": "broken", "reason": CHECK_FAILED}
        alerts.append(f"Role {role} is broken. {CHECK_FAILED}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(body, indent=2) + "\n")
    try:
        os.chmod(temporary, 0o640)
    except OSError:
        pass
    os.replace(temporary, path)
    queue_alerts(STATE / "alert-outbox.jsonl", alerts, "wingman")
    append_event(
        STATE / "audit",
        "model.check.failed",
        {"actor": "installer", "model": model, "roles": named, "reason": CHECK_FAILED},
    )


def _replace_bad_model(env: dict, log, model: str, pull, check) -> None:
    """A present tag failed its hash. A verified tag is the only one that stays.

    Online, a window, and the install window remove it and pull it again.
    A second failure removes that pull and raises. A tag a live role is
    already serving is not removed and the role is not rewritten. Air-gap
    cannot pull, so the copy is removed, the role is marked broken, and the
    run stops.
    """
    from lib.models import DigestError
    from lib.network import enforced_airgap

    roles = _roles_using_tag(env, model)
    if enforced_airgap(STATE):
        _remove_model(env, log, model)
        _mark_role_broken(model, roles)
        raise RuntimeError(CHECK_FAILED)
    if roles:
        listed = ", ".join(roles)
        raise RuntimeError(f"{model} failed its check. {listed} is using it, so the role was left unchanged.")
    _remove_model(env, log, model)
    log(f"Downloading the Ollama model ({model}).")
    pull()
    try:
        check()
    except (DigestError, RuntimeError, SystemExit, OSError):
        if not _roles_using_tag(env, model):
            _remove_model(env, log, model)
        raise


def _ensure_model(env: dict, log, model: str, pull, check) -> None:
    """Keep a tag that verifies. Pull a missing tag. Replace a bad one."""
    from lib.network import download_refusal

    found = _existing_model(env, log, model)
    if found == "verified":
        log(f"{model} is already on this server.")
        return
    if found == "unpinned":
        from lib.security.controls import queue_alerts

        log(f"{model} has no recorded hash and was left as it is.")
        queue_alerts(
            STATE / "alert-outbox.jsonl",
            [f"{model} has no recorded hash and was left as it is."],
            "wingman",
        )
        return
    if found == "present":
        _replace_bad_model(env, log, model, pull, check)
        return
    reason = download_refusal(STATE)
    if reason:
        _refuse_new_download(reason)
    log(f"Downloading the Ollama model ({model}).")
    pull()
    check()


def _pull_or_keep_model(env: dict, log, model: str) -> None:
    """Keep a tag only when its hash matches. Pull a tag that is missing."""

    def pull() -> None:
        _compose(env, log, "exec", "-T", "ollama", "ollama", "pull", model)

    def check() -> None:
        _verify_after_pull(env, log, model)

    _ensure_model(env, log, model, pull, check)


def _verify_after_pull(env: dict, log, model: str) -> None:
    """A failed check must not delete a tag a live role is already using."""
    _verify_ollama_model(env, log, model, remove_on_failure=not _roles_using_tag(env, model))


def download_installed_models(env: dict, log, *, compose=None, verify=None) -> list[str]:
    """Pull and hash-check every chat role except the embedding model.

    The embedding pull stays next to this call so the install log can warm it
    afterwards. A reranker with no Ollama tag is left for its own snapshot.
    """
    from lib.models import OriginError, find_candidate, install_ollama_pulls
    from lib.network import download_refusal

    embed_pull = str(env.get("WINGMAN_EMBED_MODEL") or "")
    embed_item = find_candidate(embed_pull)
    embed_tag = embed_item.ollama_tag if embed_item is not None and embed_item.ollama_tag else embed_pull
    try:
        names = [name for name in install_ollama_pulls(env) if name != embed_tag]
    except OriginError as exc:
        raise RuntimeError(str(exc)) from exc

    def default_compose(name: str) -> None:
        _compose(env, log, "exec", "-T", "ollama", "ollama", "pull", name)

    def default_verify(name: str) -> None:
        _verify_after_pull(env, log, name)

    pull = compose or default_compose
    check = verify or default_verify
    reason = download_refusal(STATE)
    for name in names:
        # A caller-supplied verify stands in for the pull check in tests.
        # Production keeps a tag only when it verifies.
        if reason or verify is None:
            _ensure_model(env, log, name, lambda name=name: pull(name), lambda name=name: check(name))
            continue
        log(f"Downloading the Ollama model ({name}).")
        pull(name)
        check(name)
    return names


def _verify_ollama_model(env: dict, log, model: str, *, remove_on_failure: bool = True) -> None:
    """Read the pulled manifest and the model blob, then refuse a hash mismatch.

    A failed check removes the model before the error is raised when
    remove_on_failure is set. The caller decides whether a live role may be touched.
    UnpinnedError means the catalog has no pin. MismatchError means the copy
    does not match. ReadError means the manifest or the weight could not be read.
    """
    from lib.models import DigestError, MismatchError, ReadError, UnpinnedError, find_candidate, model_layer_digest, verify_ollama_manifest

    def remove() -> None:
        if not remove_on_failure:
            return
        _compose(env, log, "exec", "-T", "ollama", "ollama", "rm", model, check=False)

    def fail(error: DigestError, cause: BaseException | None = None) -> None:
        remove()
        message = str(error)
        if not remove_on_failure:
            message = message.replace("The download was removed.", "The existing copy was kept.")
            message = message.replace("was removed because", "was kept because")
            message = message.replace("The file was refused.", "The existing copy was kept.")
            message = f"{message} The copy already in use was left on disk, and this role was not changed."
        raise type(error)(message) from (cause if cause is not None else error)

    item = find_candidate(model)
    if item is None or not dict(item.files).get("ollama-model"):
        fail(UnpinnedError(f"No recorded file hash for {model}. The download was removed."))
    try:
        manifest_text = _compose(env, log, "exec", "-T", "ollama", "cat", _ollama_manifest_path(model), return_output=True)
        manifest = json.loads(str(manifest_text))
    except (SystemExit, RuntimeError, json.JSONDecodeError, OSError) as exc:
        fail(ReadError(f"{model} was removed because its manifest could not be read."), exc)
    try:
        digest = model_layer_digest(manifest)
    except DigestError as exc:
        if "empty" in str(exc).lower():
            fail(exc)
        fail(MismatchError(f"{model} was removed because its manifest has no model layer."), exc)
    blob = "/root/.ollama/models/blobs/sha256-" + digest.removeprefix("sha256:")
    try:
        summed = str(_compose(env, log, "exec", "-T", "ollama", "sha256sum", blob, return_output=True))
    except (SystemExit, RuntimeError, OSError) as exc:
        fail(ReadError(f"{model} was removed because its weight hash could not be computed."), exc)
    blob_sha = summed.split()[0] if summed.split() else ""
    try:
        verify_ollama_manifest(item, manifest, blob_sha)
    except DigestError as exc:
        fail(exc)
    log(f"Checked the file hash for {model}.")


def set_domain(domain: str, log=log_print) -> dict:
    answers = json.loads((STATE / "answers.json").read_text())
    answers["domain"] = domain
    answers["webui_url"] = f"https://{domain}"
    return apply(answers, log)
