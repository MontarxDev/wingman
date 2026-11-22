"""Hand an alert to an SMTP relay. The password is not part of the error text."""

from __future__ import annotations

import json
import os
import smtplib
import ssl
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
        "network-mode",
        "catalog-mismatch",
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
        "smtp_security": smtp_mode({"smtp_security": answers.get("smtp_security")}, port),
        "smtp_from": str(answers.get("smtp_from") or "").strip(),
        "smtp_to": str(answers.get("smtp_to") or "").strip(),
        "smtp_user": str(answers.get("smtp_user") or "").strip(),
        "syslog_host": str(answers.get("syslog_host") or "").strip(),
        "smtp_tls_verify": tls_verify_enabled(answers),
        "smtp_ca_file": _ca_file(answers.get("smtp_ca_file")),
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


def tls_verify_enabled(settings: dict | None) -> bool:
    """True unless an admin explicitly turns certificate checks off.

    The string ``false`` must stay false. ``bool(\"false\")`` is true, so this
    does not use ``bool()`` on text.
    """
    raw = True if settings is None else settings.get("smtp_tls_verify", True)
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() not in {"0", "false", "no", "off"}


def _ca_file(value) -> str:
    text = str(value or "").strip()
    if any(char in text for char in "\r\n\x00") or len(text) > 400:
        raise ValueError("That certificate file is not allowed.")
    return text


def tls_context(settings: dict) -> ssl.SSLContext:
    """Verify the relay certificate unless the admin turned that off."""
    if not tls_verify_enabled(settings):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    ca_file = _ca_file(settings.get("smtp_ca_file"))
    if ca_file:
        if not Path(ca_file).is_file():
            raise SmtpError("The mail relay certificate was not trusted.")
        context = ssl.create_default_context(cafile=ca_file)
    else:
        context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def smtp_mode(settings: dict, port: int) -> str:
    """starttls, ssl, or none. An empty choice follows the port: 465, 25, otherwise STARTTLS."""
    text = str((settings or {}).get("smtp_security") or "").strip().lower()
    if text in {"starttls", "ssl", "none"}:
        return text
    if port == 465:
        return "ssl"
    if port == 25:
        return "none"
    return "starttls"


def _smtp_failure(exc: BaseException) -> str:
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    if "certificate" in text or "hostname" in text or "certificate" in name:
        return "The mail relay certificate was not trusted."
    if "starttls" in name or "starttls" in text or "encryption" in text:
        return "The mail relay did not start encryption."
    if "auth" in name or "login" in name or "auth" in text or "535" in text:
        return "The mail relay rejected the username or password."
    if "recipient" in name or "recipient" in text or "550" in text or "mailbox" in text:
        return "The mail relay refused the recipient."
    return "The mail relay refused the message."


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
    mode = smtp_mode(settings, port)
    secret = password or ""
    if secret:
        subject = subject.replace(secret, "[redacted]")
        body = body.replace(secret, "[redacted]")
    try:
        if connect is not None:
            client = connect(host, port, timeout=15)
        elif mode == "ssl":
            client = smtplib.SMTP_SSL(host, port, timeout=15, context=tls_context(settings))
        else:
            client = smtplib.SMTP(host, port, timeout=15)
    except SmtpError:
        raise
    except Exception:
        raise SmtpError("Could not connect to the mail relay.") from None
    try:
        try:
            client.ehlo()
            if mode == "starttls":
                context = tls_context(settings)
                try:
                    client.starttls(context=context)
                except TypeError:
                    client.starttls()
                client.ehlo()
            if user:
                client.login(user, secret)
            message = EmailMessage()
            message["Subject"] = subject
            message["From"] = sender
            message["To"] = recipient
            message.set_content(body)
            refused = getattr(client, "send_message", None)
            if refused is None:
                raise SmtpError("The mail relay refused the message.")
            client.send_message(message)
        except SmtpError:
            raise
        except Exception as exc:
            raise SmtpError(_smtp_failure(exc)) from None
    finally:
        try:
            client.quit()
        except Exception:
            pass
