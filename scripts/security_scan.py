#!/usr/bin/env python3
"""Weekly image scan and advisory notes. Writes a report the admin page can show."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "supply" / "images.lock.json"
STATE = Path(os.environ.get("LOCALDESK_STATE_DIR", "/etc/localdesk"))


def advisories(repo_url: str) -> str:
    if not repo_url or "github.com" not in repo_url:
        return ""
    api = repo_url.replace("https://github.com/", "https://api.github.com/repos/")
    if api.endswith("/security/advisories"):
        url = api + "?per_page=3&state=published"
    else:
        return ""
    request = urllib.request.Request(url, headers={"User-Agent": "localdesk-security", "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            rows = json.loads(response.read().decode())
    except (OSError, ValueError, json.JSONDecodeError):
        return "advisory list unavailable"
    if not isinstance(rows, list) or not rows:
        return "none published"
    return "; ".join(str(row.get("ghsa_id") or row.get("summary") or "advisory") for row in rows[:3])


def trivy_command(trivy: str, reference: str) -> list[str]:
    # Keep the @sha256 pin so the scan cannot follow a moved tag.
    return [trivy, "image", "--quiet", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--format", "json", reference]


def scan_image(reference: str) -> str:
    trivy = shutil.which("trivy")
    if not trivy:
        return "trivy is not installed"
    completed = subprocess.run(
        trivy_command(trivy, reference),
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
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
    images = []
    for row in lock["images"]:
        images.append(
            {
                "id": row["id"],
                "reference": row["reference"],
                "trivy": scan_image(row["reference"]) if os.environ.get("LOCALDESK_SKIP_TRIVY") != "1" else "skipped",
                "advisories": advisories(row.get("advisory") or ""),
            }
        )
    report = {
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "images": images,
    }
    if os.environ.get("LOCALDESK_SECURITY_REPORT"):
        path = Path(os.environ["LOCALDESK_SECURITY_REPORT"])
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
