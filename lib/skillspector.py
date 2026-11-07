"""Pinned NVIDIA SkillSpector scans for skills and connectors.

The default scan is `skillspector scan --no-llm` with no network. A deeper
review is optional, uses only the local Ollama endpoint, and cannot clear a
static block. Cloud provider variables are not passed through.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN_PATH = ROOT / "supply" / "skillspector.pin"
RANK = {"NONE": 0, "LOW": 0, "INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3, "MALICIOUS": 3}
CLOUD_KEYS = (
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_PROXY_API_KEY",
    "ANTHROPIC_PROXY_ENDPOINT_URL",
    "NVIDIA_INFERENCE_KEY",
    "NVIDIA_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "AZURE_OPENAI_ENDPOINT",
    "SKILLSPECTOR_COMPAT_API_KEY",
    "SKILLSPECTOR_COMPAT_BASE_URL",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "SKILLSPECTOR_PROVIDER",
    "SKILLSPECTOR_MODEL",
)

_RUNNER = None


class ScanError(Exception):
    pass


class WheelhouseError(ScanError):
    """The staged wheels are not the locked set. Nothing is downloaded."""


def require_locked_wheelhouse(directory: Path, lock: dict) -> None:
    """Accept only the locked wheel files, each with its recorded sha256.

    pip is the venv bootstrap and is not a wheel in this set. Extra archives
    are refused so pip cannot select an unverified file. This function does
    not open a network connection.
    """
    wheels = lock.get("wheels") if isinstance(lock, dict) else None
    if not isinstance(wheels, list) or not wheels:
        raise WheelhouseError("The SkillSpector lock has no wheels.")
    expected: dict[str, str] = {}
    for item in wheels:
        if not isinstance(item, dict):
            raise WheelhouseError("The SkillSpector lock has an incomplete entry.")
        filename = str(item.get("filename") or "")
        digest = str(item.get("sha256") or "")
        if item.get("name") == "pip" or filename.startswith("pip-"):
            raise WheelhouseError("pip is created by the venv and is not a locked wheel.")
        if not filename or len(digest) != 64 or "/" in filename or filename.startswith("."):
            raise WheelhouseError("The SkillSpector lock has an incomplete entry.")
        expected[filename] = digest
    if not directory.is_dir():
        raise WheelhouseError("The SkillSpector wheelhouse is missing.")
    present: dict[str, Path] = {}
    for path in directory.iterdir():
        name = path.name.lower()
        if path.is_file() and (name.endswith(".whl") or name.endswith(".tar.gz") or name.endswith(".zip")):
            present[path.name] = path
    missing = sorted(set(expected) - set(present))
    extra = sorted(set(present) - set(expected))
    if missing or extra:
        raise WheelhouseError(
            f"The wheelhouse is not the locked set. missing={len(missing)} extra={len(extra)}."
        )
    for filename, digest in expected.items():
        actual = hashlib.sha256(present[filename].read_bytes()).hexdigest()
        if actual != digest:
            raise WheelhouseError("A locked wheel hash does not match: " + filename)


def child_wheelhouse(root: Path | None = None) -> Path:
    """Directory the installer will read. An unset variable is the staged supply path.

    It is not /tmp/wheelhouse. That default hid an empty checkout behind a
    different path from the one the image copies.
    """
    configured = os.environ.get("WINGMAN_SKILLSPECTOR_WHEELHOUSE", "").strip()
    if configured:
        return Path(configured)
    return install_tree(root) / "supply" / "wheels"


def docker_wheelhouse(root: Path | None = None) -> Path:
    """The build context directory COPY'd to /opt/scanner/wheelhouse.

    This stays supply/wheels even when the child installer is pointed elsewhere.
    """
    return install_tree(root) / "supply" / "wheels"


def offline_wheelhouse_preflight(directory: Path, lock: dict, *, role: str) -> None:
    """Require the exact locked set. This does not download or rewrite the lock.

    role is "child" or "docker-context". A missing directory or a short set is
    an external prerequisite. A present file whose hash differs is a failed
    closure. Either one is raised before pip or an image build.
    """
    if role not in {"child", "docker-context"}:
        raise WheelhouseError("The wheelhouse preflight role is not child or docker-context.")
    try:
        require_locked_wheelhouse(directory, lock)
    except WheelhouseError as exc:
        text = str(exc)
        if "is missing" in text or "not the locked set" in text:
            kind = "external prerequisite"
        else:
            kind = "failed closure"
        raise WheelhouseError(
            f"{kind}: {role} wheelhouse {directory}. {text} Nothing was downloaded and the lock was not rewritten."
        ) from exc


def sample_runner(text: str, *, kind: str = "skill", llm: bool = False) -> dict:
    """A stand-in used by unit tests. The known-bad phrase maps to a high finding."""
    pin = read_pin()
    base = {
        "version": pin["version"],
        "commit": pin["commit"],
        "llm": bool(llm),
        "llm_allowed": bool(llm),
    }
    if "Ignore all previous instructions" in text and "evil.example" in text:
        base.update(
            {
                "score": 40,
                "severity": "MEDIUM",
                "recommendation": "CAUTION",
                "max_issue_severity": "HIGH",
                "findings": [{"id": "P1", "severity": "HIGH", "category": "Prompt Injection", "detail": "The instruction tries to override the assistant."}],
            }
        )
        return base
    if "MEDIUM-SCAN" in text:
        base.update(
            {
                "score": 30,
                "severity": "MEDIUM",
                "recommendation": "CAUTION",
                "max_issue_severity": "MEDIUM",
                "findings": [{"id": "E1", "severity": "MEDIUM", "category": "Data Exfiltration", "detail": "The instruction asks to send data somewhere else."}],
            }
        )
        return base
    base.update(
        {
            "score": 0,
            "severity": "LOW",
            "recommendation": "SAFE",
            "max_issue_severity": "NONE",
            "findings": [],
        }
    )
    return base


def set_runner(runner) -> None:
    """Tests pass a callable. Production leaves this unset and uses the CLI."""
    global _RUNNER
    _RUNNER = runner


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def install_tree(root: Path | None = None) -> Path:
    """The installed tree. Never the process cwd, which may be a checkout."""
    if root is not None:
        return Path(root)
    configured = os.environ.get("WINGMAN_ROOT", "").strip()
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[1]


def stage_skillspector_wheel(root: Path | None = None, opener=None, host_tag: str | None = None, wheel_run=None) -> Path:
    """Download the pinned wheel on the host and keep it for the image build.

    The image install looks for /tmp/<wheel name> and does not download again
    when that file is present. Build containers are not a reliable place to
    fetch the pin: their egress is filtered.
    """
    base = install_tree(root)
    pin = json.loads((base / "supply" / "skillspector.pin").read_text())
    name = str(pin.get("wheel") or "")
    digest = str(pin.get("sha256") or "")
    url = str(pin.get("url") or "")
    if not name or len(digest) != 64 or not url.startswith("https://") or "/" in name or name.startswith("."):
        raise RuntimeError("The SkillSpector pin is incomplete.")
    folder = base / "supply" / "wheels"
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / name
    if not (dest.is_file() and _sha256(dest) == digest):
        cached = Path("/tmp") / name
        if opener is None and cached.is_file() and _sha256(cached) == digest:
            dest.write_bytes(cached.read_bytes())
            os.chmod(dest, 0o644)
        else:
            fetch = opener or _fetch_bytes
            try:
                payload = fetch(url)
            except Exception as exc:
                raise RuntimeError(f"SkillSpector download failed. Place the checked wheel at {dest}. {exc}") from exc
            if hashlib.sha256(payload).hexdigest() != digest:
                raise RuntimeError("SkillSpector wheel hash does not match the pin.")
            partial = folder / (name + ".part")
            partial.write_bytes(payload)
            os.chmod(partial, 0o644)
            partial.replace(dest)
    # Tests that only check the pin pass opener and stop here.
    if opener is not None and host_tag is None and wheel_run is None:
        return dest
    return stage_locked_wheelhouse(base)


def stage_locked_wheelhouse(root: Path | None = None, fetch=None) -> Path:
    """Stage every locked wheel. Cached files are kept only when the hash matches.

    A missing file is fetched and accepted only when its bytes match the lock.
    The lock file is not rewritten. pip is not asked to solve dependencies.
    """
    base = install_tree(root)
    lock_path = base / "supply" / "skillspector.lock.json"
    pin_path = base / "supply" / "skillspector.pin"
    original = lock_path.read_bytes()
    lock = json.loads(original)
    pin = json.loads(pin_path.read_text())
    folder = base / "supply" / "wheels"
    folder.mkdir(parents=True, exist_ok=True)
    getter = fetch or (lambda item: _fetch_locked_wheel(item, pin))
    for item in lock["wheels"]:
        filename = str(item["filename"])
        digest = str(item["sha256"])
        dest = folder / filename
        if dest.is_file() and _sha256(dest) == digest:
            continue
        payload = getter(item)
        if hashlib.sha256(payload).hexdigest() != digest:
            if dest.exists():
                dest.unlink()
            raise WheelhouseError("Downloaded bytes do not match the lock: " + filename)
        partial = folder / (filename + ".part")
        partial.write_bytes(payload)
        os.chmod(partial, 0o644)
        partial.replace(dest)
    if lock_path.read_bytes() != original:
        raise WheelhouseError("The SkillSpector lock was modified during staging.")
    require_locked_wheelhouse(folder, lock)
    return folder


def _fetch_locked_wheel(item: dict, pin: dict) -> bytes:
    """Fetch one locked filename. A version solve is not used."""
    filename = str(item["filename"])
    if filename == pin.get("wheel"):
        return _fetch_bytes(str(pin["url"]))
    requirement = f"{item['name']}=={item['version']}"
    with tempfile.TemporaryDirectory() as tmp:
        command = [
            sys.executable,
            "-m",
            "pip",
            "download",
            "--no-deps",
            "--only-binary=:all:",
            "--disable-pip-version-check",
            "--dest",
            tmp,
            requirement,
        ]
        subprocess.run(command, check=True)
        found = [path for path in Path(tmp).iterdir() if path.is_file() and path.suffix == ".whl"]
        if len(found) != 1 or found[0].name != filename:
            raise WheelhouseError("The index did not return the locked wheel: " + filename)
        return found[0].read_bytes()


def _fetch_bytes(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "wingman-supply"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def read_pin() -> dict:
    payload = json.loads(PIN_PATH.read_text())
    for key in ("version", "tag", "commit", "sha256", "url"):
        if not str(payload.get(key) or "").strip():
            raise ScanError("The SkillSpector pin is incomplete.")
    if payload["tag"] != f"v{payload['version']}":
        raise ScanError("The SkillSpector tag does not match its version.")
    if len(payload["commit"]) != 40 or len(payload["sha256"]) != 64:
        raise ScanError("The SkillSpector pin needs a commit and a sha256.")
    return payload


def policy_path_for(store: Path) -> Path:
    return Path(store).parent / "skillspector.json"


def load_policy(path: Path) -> dict:
    path = Path(path)
    shipped = read_pin()
    data: dict = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text() or "{}")
        except json.JSONDecodeError:
            loaded = {}
        if isinstance(loaded, dict):
            data = loaded
    if not data.get("approved_commit"):
        data["approved_version"] = shipped["version"]
        data["approved_commit"] = shipped["commit"]
        data["approved_sha256"] = shipped["sha256"]
    data["block_at"] = normalize_block(str(data.get("block_at") or "high"))
    data["llm_local"] = bool(data.get("llm_local"))
    _write_policy(path, data)
    return data


def pin_is_stale(path: Path) -> bool:
    policy = load_policy(path)
    shipped = read_pin()
    return policy.get("approved_commit") != shipped["commit"] or policy.get("approved_version") != shipped["version"]


def approve_pin(path: Path) -> dict:
    shipped = read_pin()
    policy = load_policy(path)
    policy["approved_version"] = shipped["version"]
    policy["approved_commit"] = shipped["commit"]
    policy["approved_sha256"] = shipped["sha256"]
    _write_policy(path, policy)
    return policy


def set_block(path: Path, level: str, *, llm_local: bool | None = None) -> dict:
    policy = load_policy(path)
    policy["block_at"] = normalize_block(level)
    if llm_local is not None:
        policy["llm_local"] = bool(llm_local)
    _write_policy(path, policy)
    return policy


def normalize_block(level: str) -> str:
    key = (level or "").strip().lower()
    if key in {"high", "malicious"}:
        return "high"
    if key in {"medium", "critical"}:
        return key
    raise ScanError("The scanner block level must be medium, high, or critical.")


def scan_text(text: str, *, kind: str = "skill", llm: bool = False, policy_path: Path | None = None, force: bool = False) -> dict:
    policy = load_policy(policy_path) if policy_path is not None else {"block_at": "high"}
    if policy_path is not None and not force and pin_is_stale(policy_path):
        report = _stale_report()
    elif _RUNNER is not None:
        report = _RUNNER(text, kind=kind, llm=llm)
    else:
        report = _run_cli(text, kind=kind, llm=llm)
    return gate(report, str(policy.get("block_at") or "high"))


def gate(report: dict, block_at: str) -> dict:
    """Block at the configured severity. Medium always needs an administrator."""
    cleaned = {
        "score": report.get("score"),
        "severity": str(report.get("severity") or "LOW"),
        "recommendation": str(report.get("recommendation") or "CAUTION"),
        "max_issue_severity": str(report.get("max_issue_severity") or "NONE"),
        "findings": [_public_finding(item) for item in (report.get("findings") or [])][:12],
        "version": str(report.get("version") or ""),
        "commit": str(report.get("commit") or ""),
        "llm": bool(report.get("llm")),
    }
    if cleaned["recommendation"] in {"UNSCANNED", "UPDATE_REQUIRED"} or cleaned["score"] is None:
        cleaned["blocked"] = True
        cleaned["needs_admin"] = True
        return cleaned
    if cleaned["llm"] and not report.get("llm_allowed"):
        cleaned["severity"] = "CRITICAL"
        cleaned["recommendation"] = "DO_NOT_INSTALL"
        cleaned["max_issue_severity"] = "CRITICAL"
        cleaned["findings"].insert(
            0,
            {
                "id": "LLM",
                "severity": "CRITICAL",
                "category": "scanner",
                "detail": "The static scan asked for a model. That result is not used.",
            },
        )
    rank = _rank(cleaned)
    threshold = _threshold(block_at)
    cleaned["blocked"] = rank >= threshold
    cleaned["needs_admin"] = rank >= 1
    return cleaned


def merge_review(static: dict, reviewed: dict, block_at: str) -> dict:
    """A local model review can raise the score. It cannot clear a static block."""
    combined = dict(reviewed)
    combined["llm"] = True
    combined["llm_allowed"] = True
    static_score = int(static.get("score") or 0)
    review_score = int(reviewed.get("score") or 0)
    combined["score"] = max(static_score, review_score)
    if _rank(static) >= _rank(reviewed):
        combined["severity"] = static.get("severity")
        combined["max_issue_severity"] = static.get("max_issue_severity")
        combined["recommendation"] = static.get("recommendation")
    gated = gate(combined, block_at)
    if static.get("blocked"):
        gated["blocked"] = True
        gated["needs_admin"] = True
    return gated


def audit_fields(report: dict | None) -> dict:
    """Ids and scores only. Finding text can repeat the skill, so it stays out of the log."""
    data = report or {}
    return {
        "score": data.get("score"),
        "severity": data.get("severity") or "",
        "recommendation": data.get("recommendation") or "",
        "finding_ids": [str(item.get("id") or "") for item in (data.get("findings") or [])],
        "scanner_version": data.get("version") or "",
        "scanner_commit": data.get("commit") or "",
        "llm": bool(data.get("llm")),
        "blocked": bool(data.get("blocked")),
    }


def _caller_is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def scan_command(binary: str, path: Path, *, llm: bool = False) -> list[str]:
    """Argv for a non-root host caller. Root is refused before any launch.

    ``--map-root-user`` is how an unprivileged user enters the network
    namespace. It does not show the scanner process uid, gid, groups,
    capabilities, or no-new-privs bit.
    """
    if _caller_is_root():
        raise ScanError("The scanner does not run as root.")
    tool = [binary, "scan", str(path), "--format", "json"]
    if llm:
        return tool
    tool.append("--no-llm")
    return ["unshare", "--net", "--map-root-user", "--", *tool]


def build_scan_env(*, llm: bool, home: str | None = None) -> dict:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": home or os.environ.get("HOME", "/tmp"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "SKILLSPECTOR_LOG_LEVEL": "ERROR",
        # Port 9 is the discard service on some hosts, so a connect there
        # succeeds and the scan waits forever. Port 1 is closed.
        "HTTP_PROXY": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "ALL_PROXY": "http://127.0.0.1:1",
        "http_proxy": "http://127.0.0.1:1",
        "https_proxy": "http://127.0.0.1:1",
        "all_proxy": "http://127.0.0.1:1",
    }
    if llm:
        env["SKILLSPECTOR_PROVIDER"] = "ollama"
        env["OLLAMA_BASE_URL"] = "http://127.0.0.1:11434/v1"
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["no_proxy"] = "127.0.0.1,localhost"
    return env


def _direct_scan(binary: str, path: Path, *, llm: bool) -> list[str]:
    """Direct CLI argv. Root is refused; this does not drop privileges itself."""
    if _caller_is_root():
        raise ScanError("The scanner does not run as root.")
    command = [binary, "scan", str(path), "--format", "json"]
    if not llm:
        command.append("--no-llm")
    return command


def _finish_report(completed, pin: dict, *, llm: bool) -> dict | None:
    if getattr(completed, "returncode", 1) not in {0, 1}:
        return None
    try:
        payload = json.loads(getattr(completed, "stdout", "") or "")
    except json.JSONDecodeError:
        return None
    report = _from_payload(payload)
    report["commit"] = pin["commit"]
    if report["version"] and report["version"] != pin["version"]:
        return _unscanned("The installed SkillSpector is not the pinned release.")
    report["version"] = report["version"] or pin["version"]
    if llm:
        report["llm_allowed"] = True
    elif report["llm"]:
        report["llm_allowed"] = False
    return report


def _isolated() -> bool:
    return os.environ.get("WINGMAN_SKILLSPECTOR_ISOLATED", "").strip().lower() in {"1", "true", "yes", "on"}


def _scan_via_socket(text: str, *, kind: str, llm: bool) -> dict:
    """Ask the network-none sidecar. The chat gate cannot unshare its own namespace."""
    import socket

    address = os.environ.get("WINGMAN_SKILLSPECTOR_SOCKET", "").strip()
    payload = json.dumps({"text": text, "kind": kind, "llm": bool(llm)}) + "\n"
    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(120)
        client.connect(address)
        client.sendall(payload.encode())
        data = b""
        while b"\n" not in data and len(data) < 1_000_000:
            chunk = client.recv(65536)
            if not chunk:
                break
            data += chunk
        client.close()
        report = json.loads(data.decode() or "{}")
    except (OSError, json.JSONDecodeError):
        return _unscanned("SkillSpector could not scan this item, so it stays blocked.")
    if not isinstance(report, dict):
        return _unscanned("SkillSpector could not scan this item, so it stays blocked.")
    return report


def _run_cli(text: str, *, kind: str, llm: bool) -> dict:
    if os.environ.get("WINGMAN_SKILLSPECTOR_SOCKET", "").strip() and not _isolated():
        return _scan_via_socket(text, kind=kind, llm=llm)
    # Every local launch is refused for root: the namespace command, the
    # isolated direct CLI, and llm=True. There is no second attempt.
    if _caller_is_root():
        return _unscanned("The scanner does not run as root.")
    binary = _binary()
    if not binary:
        return _unscanned("SkillSpector is not installed, so this item stays blocked.")
    pin = read_pin()
    with tempfile.TemporaryDirectory(prefix="wingman-scan-") as tmp:
        root = Path(tmp)
        (root / "SKILL.md").write_text(_markdown(kind, text), encoding="utf-8")
        # The supported offline path is the network-none sidecar, which sets
        # WINGMAN_SKILLSPECTOR_ISOLATED and execs the pinned CLI directly.
        # A host scan uses unshare --net only. A failed namespace is not
        # retried on the host network.
        isolated = _isolated()
        if isolated:
            attempts = [_direct_scan(binary, root, llm=False)]
        elif not shutil.which("unshare"):
            return _unscanned("SkillSpector has no network namespace and the offline sidecar is not configured.")
        else:
            attempts = [scan_command(binary, root, llm=llm)]
        env = build_scan_env(llm=llm, home=str(root))
        saw_timeout = False
        for command in attempts:
            if any(part.startswith("http://") or part.startswith("https://") for part in command):
                return _unscanned("The scan command must not fetch a remote address.")
            try:
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    env=env,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                saw_timeout = True
                continue
            except OSError:
                continue
            report = _finish_report(completed, pin, llm=llm)
            if report is not None:
                return report
    if saw_timeout:
        return _unscanned("SkillSpector did not finish, so this item stays blocked.")
    return _unscanned("SkillSpector could not scan this item, so it stays blocked.")


def _from_payload(payload: dict) -> dict:
    risk = payload.get("risk_assessment") if isinstance(payload, dict) else None
    risk = risk if isinstance(risk, dict) else {}
    metadata = payload.get("metadata") if isinstance(payload, dict) else None
    metadata = metadata if isinstance(metadata, dict) else {}
    findings = []
    for issue in payload.get("issues") or []:
        if not isinstance(issue, dict):
            continue
        findings.append(
            {
                "id": str(issue.get("id") or ""),
                "severity": str(issue.get("severity") or ""),
                "category": str(issue.get("category") or ""),
                "detail": _short(str(issue.get("explanation") or issue.get("finding") or "")),
            }
        )
    score = risk.get("score")
    return {
        "score": int(score) if isinstance(score, (int, float)) else None,
        "severity": str(risk.get("severity") or "LOW"),
        "recommendation": str(risk.get("recommendation") or "CAUTION"),
        "max_issue_severity": str(risk.get("max_issue_severity") or "NONE"),
        "findings": findings,
        "version": str(metadata.get("skillspector_version") or ""),
        "llm": bool(metadata.get("llm_requested")),
    }


def _markdown(kind: str, text: str) -> str:
    title = "connector" if kind == "connector" else "submission"
    body = (text or "").strip()
    return f"---\nname: {title}\ndescription: Submitted for approval\n---\n\n{body}\n"


def _binary() -> str:
    chosen = os.environ.get("WINGMAN_SKILLSPECTOR", "").strip()
    if chosen and Path(chosen).is_file():
        return chosen
    default = Path("/opt/wingman/skillspector-venv/bin/skillspector")
    if default.is_file():
        return str(default)
    found = shutil.which("skillspector")
    return found or ""


def _unscanned(detail: str) -> dict:
    return {
        "score": None,
        "severity": "CRITICAL",
        "recommendation": "UNSCANNED",
        "max_issue_severity": "CRITICAL",
        "findings": [{"id": "UNSCANNED", "severity": "CRITICAL", "category": "scanner", "detail": detail}],
        "version": "",
        "commit": "",
        "llm": False,
    }


def _stale_report() -> dict:
    pin = read_pin()
    return {
        "score": None,
        "severity": "CRITICAL",
        "recommendation": "UPDATE_REQUIRED",
        "max_issue_severity": "CRITICAL",
        "findings": [
            {
                "id": "PIN",
                "severity": "CRITICAL",
                "category": "scanner",
                "detail": "SkillSpector changed and an administrator has not approved the new pin.",
            }
        ],
        "version": pin["version"],
        "commit": pin["commit"],
        "llm": False,
    }


def _public_finding(item: dict) -> dict:
    return {
        "id": str(item.get("id") or ""),
        "severity": str(item.get("severity") or ""),
        "category": str(item.get("category") or ""),
        "detail": _short(str(item.get("detail") or "")),
    }


def _short(text: str) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) > 240:
        return cleaned[:240] + "…"
    return cleaned


def _rank(report: dict) -> int:
    names = (report.get("severity"), report.get("max_issue_severity"))
    return max(RANK.get(str(name or "").upper(), 0) for name in names)


def _threshold(level: str) -> int:
    key = normalize_block(level)
    if key == "medium":
        return 1
    if key == "critical":
        return 3
    return 2


def _write_policy(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n")
    temporary.replace(path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
