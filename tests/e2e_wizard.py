#!/usr/bin/env python3
"""Drive the installed setup wizard in a headless browser, then compare env rendering.

The wizard and `wingman install --config` both call lib.setup.apply. After the
wizard finishes, rendering the saved answers again must match /etc/wingman/env.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

URL_FILE = Path("/etc/wingman/setup-url")
CODE_FILE = Path("/etc/wingman/setup-code")
SHOTS = Path("/opt/cursor/artifacts")
ENTRA_TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
ENTRA_CLIENT = "11111111-1111-1111-1111-111111111111"


def _section_button(page, kind: str):
    """The Next or Back control on the one section the wizard is showing."""
    return page.locator(f"section:not([hidden]) button[data-{kind}]")


def advance_to(page, selector: str) -> None:
    """Click the visible Next control until selector is on the current screen."""
    target = page.locator(selector).first
    for _ in range(90):
        if target.is_visible():
            return
        button = _section_button(page, "next")
        if button.count() != 1:
            break
        button.click()
    page.wait_for_selector(selector, state="visible", timeout=5000)


def retreat_to(page, selector: str) -> None:
    """Click the visible Back control until selector is on the current screen."""
    target = page.locator(selector).first
    for _ in range(90):
        if target.is_visible():
            return
        button = _section_button(page, "back")
        if button.count() != 1:
            break
        button.click()
    page.wait_for_selector(selector, state="visible", timeout=5000)


def assert_same_engine() -> None:
    sys.path.insert(0, "/opt/wingman")
    from lib.render_env import build_env, load_versions, parse_env

    answers = json.loads(Path("/etc/wingman/answers.json").read_text())
    disk = parse_env(Path("/etc/wingman/env").read_text())
    again = build_env(answers, load_versions(Path("/opt/wingman/VERSIONS")), disk)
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
        # The wizard shows one setting at a time. Hardware, preset, memory,
        # and storage come before the organization field is visible.
        advance_to(page, "#org-name")
        page.fill("#org-name", "Example University")
        advance_to(page, "#admin-email")
        page.fill("#admin-email", "admin@example.edu")
        advance_to(page, 'input[name="auth"][value="entra"]')
        advance_to(page, "#entra-tenant")
        page.fill("#entra-tenant", ENTRA_TENANT)
        advance_to(page, "#entra-client")
        page.fill("#entra-client", ENTRA_CLIENT)
        advance_to(page, "#entra-secret")
        page.fill("#entra-secret", "not-used")
        advance_to(page, "#test-entra")
        page.click("#test-entra")
        page.wait_for_selector("#entra-result", state="visible")
        entra = page.locator("#entra-result").inner_text()
        if "Entra" not in entra:
            raise SystemExit(f"Entra test did not report a result: {entra}")
        retreat_to(page, 'input[name="auth"][value="ldap"]')
        page.click('input[name="auth"][value="ldap"]')
        advance_to(page, "#ldap-host")
        page.fill("#ldap-host", "127.0.0.1")
        advance_to(page, "#ldap-bind")
        page.fill("#ldap-bind", "CN=wingman,DC=example,DC=edu")
        advance_to(page, "#ldap-password")
        page.fill("#ldap-password", "unused")
        advance_to(page, "#ldap-base")
        page.fill("#ldap-base", "DC=example,DC=edu")
        advance_to(page, "#test-ldap")
        page.click("#test-ldap")
        page.wait_for_selector("#ldap-result", state="visible")
        if not page.locator("#ldap-result").inner_text().strip():
            raise SystemExit("LDAP test did not report a result")
        retreat_to(page, 'input[name="auth"][value="later"]')
        page.click('input[name="auth"][value="later"]')
        advance_to(page, "#groups")
        page.fill("#groups", "staff\nfinance")
        advance_to(page, "#install")
        page.wait_for_selector("#review", state="visible")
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
