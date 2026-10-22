#!/usr/bin/env python3
"""Weekly image scan and advisory notes. Writes a report the admin page can show."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.compat import alias_env, env_get, env_require

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "supply" / "images.lock.json"
STATE = Path(env_get("WINGMAN_STATE_DIR", "/etc/wingman"))


def advisories(repo_url: str) -> str:
    if not repo_url or "github.com" not in repo_url:
        return ""
    api = repo_url.replace("https://github.com/", "https://api.github.com/repos/")
    if api.endswith("/security/advisories"):
        url = api + "?per_page=3&state=published"
    else:
        return ""
    request = urllib.request.Request(url, headers={"User-Agent": "wingman-security", "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            rows = json.loads(response.read().decode())
    except (OSError, ValueError, json.JSONDecodeError):
        return "advisory list unavailable"
    if not isinstance(rows, list) or not rows:
        return "none published"
    return "; ".join(str(row.get("ghsa_id") or row.get("summary") or "advisory") for row in rows[:3])


def read_env(path: Path) -> dict[str, str]:
    found = {}
    if not path.is_file():
        return found
    for line in path.read_text().splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        found[key] = value.strip().strip('"')
    return alias_env(found)


def images_for_scan(lock: dict, env: dict | None = None) -> list[dict]:
    """Skip images this install does not run. vLLM is not scanned on an Ollama server."""
    env = env or {}
    engine = (env.get("WINGMAN_ENGINE") or "ollama").strip()
    rows = []
    for row in lock.get("images") or []:
        if row.get("enabled") is False:
            continue
        if row.get("id") == "VLLM_IMAGE" and engine not in {"vllm", "both"}:
            continue
        rows.append(row)
    return rows


def image_present(reference: str) -> bool:
    if shutil.which("docker") is None:
        return False
    name = reference.split("@", 1)[0]
    try:
        completed = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", name],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def trivy_command(trivy: str, reference: str) -> list[str]:
    # Keep the @sha256 pin so the scan cannot follow a moved tag.
    # --skip-db-update stops a missing vulnerability database from hanging the command.
    return [
        trivy,
        "image",
        "--quiet",
        "--skip-db-update",
        "--timeout",
        "90s",
        "--severity",
        "HIGH,CRITICAL",
        "--ignore-unfixed",
        "--format",
        "json",
        reference,
    ]


def scan_image(reference: str) -> str:
    if not image_present(reference):
        return "not pulled"
    trivy = shutil.which("trivy")
    if not trivy:
        return "trivy is not installed"
    try:
        completed = subprocess.run(
            trivy_command(trivy, reference),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "scan timed out"
    if completed.returncode != 0:
        return "scan failed"
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return "scan failed"
    count = 0
    for result in payload.get("Results") or []:
        count += len(result.get("Vulnerabilities") or [])
    return f"{count} high or critical"


def main() -> None:
    lock = json.loads(LOCK.read_text())
    env = read_env(STATE / "env")
    images = []
    for row in images_for_scan(lock, env):
        images.append(
            {
                "id": row["id"],
                "reference": row["reference"],
                "trivy": scan_image(row["reference"]) if env_get("WINGMAN_SKIP_TRIVY") != "1" else "skipped",
                "advisories": advisories(row.get("advisory") or ""),
            }
        )
    report = {
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "images": images,
    }
    if env_get("WINGMAN_SECURITY_REPORT"):
        path = Path(env_require("WINGMAN_SECURITY_REPORT"))
    else:
        path = STATE / "security-report.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n")
        path.chmod(0o600)
    except OSError as exc:
        print(f"Could not write {path}: {exc}")
        print(json.dumps(report, indent=2))
        return
    print(f"Security report written to {path}")


if __name__ == "__main__":
    main()
