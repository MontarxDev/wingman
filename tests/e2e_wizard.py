#!/usr/bin/env python3
"""Drive the installed setup wizard in a headless browser, then compare env rendering.

The wizard and `localdesk install --config` both call lib.setup.apply. After the
wizard finishes, rendering the saved answers again must match /etc/localdesk/env.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, "/opt/localdesk")

from lib.render_env import build_env, load_versions, parse_env
from playwright.sync_api import sync_playwright

URL_FILE = Path("/etc/localdesk/setup-url")
CODE_FILE = Path("/etc/localdesk/setup-code")
SHOTS = Path("/opt/cursor/artifacts")
ENTRA_TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
ENTRA_CLIENT = "11111111-1111-1111-1111-111111111111"


def assert_same_engine() -> None:
    answers = json.loads(Path("/etc/localdesk/answers.json").read_text())
    disk = parse_env(Path("/etc/localdesk/env").read_text())
    again = build_env(answers, load_versions(Path("/opt/localdesk/VERSIONS")), disk)
    mismatched = [key for key in sorted(set(disk) | set(again)) if disk.get(key) != again.get(key)]
    if mismatched:
        raise SystemExit("Wizard environment does not match the shared installer: " + ", ".join(mismatched))
    if answers.get("auth") != "local":
        raise SystemExit(f"Expected break-glass auth after 'Not yet', found {answers.get('auth')}")
    if "staff" not in answers.get("groups", []) or "finance" not in answers.get("groups", []):
        raise SystemExit(f"Expected staff and finance groups, found {answers.get('groups')}")
    print("Shared installer check passed.")


def main() -> None:
    url = URL_FILE.read_text().strip()
    code = CODE_FILE.read_text().strip()
    SHOTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.goto(url, wait_until="domcontentloaded")
        page.fill("#code", code)
        page.click("#unlock")
        page.wait_for_selector("#step-welcome", state="visible")
        page.click("#step-welcome [data-next]")
        page.wait_for_selector("#step-hardware", state="visible")
        page.screenshot(path=str(SHOTS / "wizard-hardware.png"), full_page=True)
        note = page.locator("#model-note").inner_text()
        if "qwen2.5:0.5b" not in note and page.locator("#model").input_value() != "qwen2.5:0.5b":
            raise SystemExit(f"Expected the small CPU model on this machine, saw: {note}")
        page.click("#step-hardware [data-next]")
        page.fill("#org-name", "Example University")
        page.fill("#admin-email", "admin@example.edu")
        page.click("#step-org [data-next]")
        page.wait_for_selector("#step-branding", state="visible")
        page.click("#step-branding [data-next]")
        page.wait_for_selector("#step-auth", state="visible")
        page.fill("#entra-tenant", ENTRA_TENANT)
        page.fill("#entra-client", ENTRA_CLIENT)
        page.fill("#entra-secret", "not-used")
        page.click("#test-entra")
        page.wait_for_selector("#entra-result", state="visible")
        entra = page.locator("#entra-result").inner_text()
        if "Entra" not in entra:
            raise SystemExit(f"Entra test did not report a result: {entra}")
        page.click('input[name="auth"][value="ldap"]')
        page.fill("#ldap-host", "127.0.0.1")
        page.fill("#ldap-bind", "CN=localdesk,DC=example,DC=edu")
        page.fill("#ldap-password", "unused")
        page.fill("#ldap-base", "DC=example,DC=edu")
        page.click("#test-ldap")
        page.wait_for_selector("#ldap-result", state="visible")
        if not page.locator("#ldap-result").inner_text().strip():
            raise SystemExit("LDAP test did not report a result")
        page.click('input[name="auth"][value="later"]')
        page.click("#step-auth [data-next]")
        page.fill("#groups", "staff\nfinance")
        page.click("#step-groups [data-next]")
        page.click("#step-m365 [data-next]")
        page.click("#step-addons [data-next]")
        page.wait_for_selector("#step-security", state="visible")
        page.click("#step-security [data-next]")
        page.wait_for_selector("#review")
        if "Example University" not in page.locator("#review").inner_text():
            raise SystemExit("Review did not show the organization")
        page.click("#install")
        page.wait_for_function(
            """() => {
                const done = document.querySelector('#step-done');
                const err = document.querySelector('#progress-error');
                return (done && !done.hidden) || (err && !err.hidden && err.textContent.trim());
            }""",
            timeout=3_600_000,
        )
        error = page.locator("#progress-error")
        if error.is_visible():
            log = page.locator("#log").inner_text()
            raise SystemExit("Install failed:\n" + error.inner_text() + "\n" + log[-4000:])
        page.wait_for_selector("#step-done", state="visible")
        page.screenshot(path=str(SHOTS / "wizard-finish.png"), full_page=True)
        done_url = page.locator("#done-url").inner_text().strip()
        if not done_url.startswith("http"):
            raise SystemExit(f"Finish screen did not show a URL: {done_url}")
        print(f"Wizard finished: {done_url}")
        browser.close()
    assert_same_engine()


if __name__ == "__main__":
    main()
