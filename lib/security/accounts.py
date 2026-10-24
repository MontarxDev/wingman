"""Classify a password reset and plan an LDAPS password change.

The directory password is never placed on a command line. Callers write it to
a mode-600 file and substitute ``{bind_file}`` or ``{new_file}``. Entra
passwords and Microsoft MFA are not changed here.
"""

from __future__ import annotations

import re

EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ENTRA_NOTE = (
    "This person's password and Microsoft MFA are changed in the Entra admin center. "
    "Wingman ended their chat sessions on this server and did not change Entra."
)


def require_email(email: str) -> str:
    text = (email or "").strip().lower()
    if not EMAIL.fullmatch(text):
        raise ValueError("Name the person's email address.")
    return text


def classify(email: str, auth: str, local_emails: set[str]) -> str:
    """Local break-glass stays local. Everyone else follows the configured directory."""
    cleaned = require_email(email)
    local = {item.strip().lower() for item in local_emails if item and item.strip()}
    if cleaned in local:
        return "local"
    mode = (auth or "local").strip().lower()
    if mode in {"entra", "ldap", "local"}:
        return mode
    return "local"


def ldap_password_plan(env: dict, dn: str) -> dict:
    host = str(env.get("LDAP_SERVER_HOST") or "").strip()
    argv = [
        "ldappasswd",
        "-H",
        f"ldaps://{host}:636",
        "-D",
        str(env.get("LDAP_APP_DN") or ""),
        "-y",
        "{bind_file}",
        "-T",
        "{new_file}",
        dn,
    ]
    return {"kind": "ldap", "port": 636, "argv": argv}


def interpret_ldap_reset(returncode: int, stderr: str) -> str:
    """Return changed, refused, or failed. A refusal is not a successful reset."""
    text = (stderr or "").lower()
    if any(marker in text for marker in ("insufficient access", "unwilling", "constraint")):
        return "refused"
    if returncode == 0:
        return "changed"
    return "failed"


def first_dn(text: str) -> str:
    for line in (text or "").splitlines():
        if line.lower().startswith("dn:"):
            dn = line.split(":", 1)[1].strip()
            if dn:
                return dn
    return ""
