"""Hand an alert to an SMTP relay. The password is not part of the error text."""

from __future__ import annotations

import json
import os
import smtplib
from email.message import EmailMessage
from pathlib import Path

MAILED = frozenset(
    {
        "av-detection",
        "failed-logins",
        "disk",
        "service-down",
        "cert-expiry",
        "backup-failed",
        "backup-old",
        "restore-failed",
    }
)


class SmtpError(Exception):
    pass


def write_alert_config(state: Path, answers: dict) -> None:
    channel = str(answers.get("alert_channel") or "dashboard")
    if channel not in {"dashboard", "smtp", "syslog"}:
        channel = "dashboard"
    port_text = str(answers.get("smtp_port") or "587").strip() or "587"
    port = int(port_text) if port_text.isdigit() and 1 <= int(port_text) <= 65535 else 587
    payload = {
        "channel": channel,
        "smtp_host": str(answers.get("smtp_host") or "").strip(),
        "smtp_port": port,
        "smtp_from": str(answers.get("smtp_from") or "").strip(),
        "smtp_to": str(answers.get("smtp_to") or "").strip(),
        "smtp_user": str(answers.get("smtp_user") or "").strip(),
        "syslog_host": str(answers.get("syslog_host") or "").strip(),
    }
    state.mkdir(parents=True, exist_ok=True)
    path = state / "alerts.json"
    path.write_text(json.dumps(payload, indent=2) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    password = str(answers.get("smtp_password") or "")
    if not password:
        return
    if any(char in password for char in "\r\n\x00"):
        raise ValueError("The mail password cannot contain a line break.")
    secret_dir = state / "secrets"
    secret_dir.mkdir(parents=True, exist_ok=True)
    secret = secret_dir / "smtp.password"
    secret.write_text(password + "\n")
    try:
        os.chmod(secret, 0o600)
    except OSError:
        pass


def load_password(state: Path, env: dict | None = None) -> str:
    path = state / "secrets" / "smtp.password"
    if path.is_file():
        return path.read_text().strip()
    return str((env or {}).get("WINGMAN_SMTP_PASSWORD") or "")


def deliver(settings: dict, password: str, subject: str, body: str, connect=None) -> None:
    host = str(settings.get("smtp_host") or "").strip()
    try:
        port = int(settings.get("smtp_port") or 587)
    except (TypeError, ValueError):
        port = 587
    sender = str(settings.get("smtp_from") or "").strip()
    recipient = str(settings.get("smtp_to") or "").strip()
    user = str(settings.get("smtp_user") or "").strip()
    if not host or not sender or not recipient:
        raise SmtpError("The mail relay is not fully configured.")
    secret = password or ""
    if secret:
        subject = subject.replace(secret, "[redacted]")
        body = body.replace(secret, "[redacted]")
    try:
        if connect is not None:
            client = connect(host, port, timeout=15)
        elif port == 465:
            client = smtplib.SMTP_SSL(host, port, timeout=15)
        else:
            client = smtplib.SMTP(host, port, timeout=15)
        try:
            client.ehlo()
            if port not in {25, 465}:
                client.starttls()
                client.ehlo()
            if user:
                client.login(user, secret)
            message = EmailMessage()
            message["Subject"] = subject
            message["From"] = sender
            message["To"] = recipient
            message.set_content(body)
            client.send_message(message)
        finally:
            try:
                client.quit()
            except Exception:
                pass
    except SmtpError:
        raise
    except Exception as exc:
        text = str(exc)
        if secret and secret in text:
            text = text.replace(secret, "[redacted]")
        del text
        raise SmtpError("The mail relay refused the message.") from None
