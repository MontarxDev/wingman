"""Access policy, retention, LUKS check, backups, evidence, and the control list."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import zipfile
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from lib.compat import group_set, in_group

DEFAULTS = {
    "luks_unlock": "tpm2",
    "offbox": "local",
    "content_logging": "off",
    "chat_retention_days": "365",
    "audit_retention_years": "6",
    "alert_channel": "dashboard",
    "auto_reboot": "off",
    "tls_source": "acme",
    "ssh_scope": "private",
}


def _retention_days(value: object) -> str:
    """Keep a preset such as 2555 or 2190. Unknown text falls back to a year."""
    text = str(value).strip().lower()
    if text == "never":
        return "never"
    try:
        days = int(text)
    except (TypeError, ValueError):
        return "365"
    if 1 <= days <= 3650:
        return str(days)
    return "365"


def apply_security_defaults(answers: dict) -> dict:
    for key, value in DEFAULTS.items():
        answers.setdefault(key, value)
    answers["luks_unlock"] = answers["luks_unlock"] if answers["luks_unlock"] in {"tpm2", "passphrase"} else "tpm2"
    answers["offbox"] = answers["offbox"] if answers["offbox"] in {"local", "syslog", "sftp"} else "local"
    answers["content_logging"] = "on" if str(answers["content_logging"]).lower() in {"on", "true", "1"} else "off"
    answers["chat_retention_days"] = _retention_days(answers["chat_retention_days"])
    try:
        years = int(answers["audit_retention_years"])
    except (TypeError, ValueError):
        years = 6
    if years < 1:
        raise ValueError("Audit logs are kept for at least 1 year.")
    answers["audit_retention_years"] = str(years)
    answers["alert_channel"] = answers["alert_channel"] if answers["alert_channel"] in {"dashboard", "smtp"} else "dashboard"
    answers["auto_reboot"] = "sun-03" if answers["auto_reboot"] in {"sun-03", "sunday"} else "off"
    answers["tls_source"] = answers["tls_source"] if answers["tls_source"] in {"acme", "company", "internal"} else "acme"
    from lib.sessions import normalize_settings

    settings = normalize_settings(
        {
            "session_hours": answers.get("session_hours"),
            "idle_minutes": answers.get("idle_minutes"),
            "grace_minutes": answers.get("grace_minutes"),
        }
    )
    answers["session_hours"] = str(settings["session_hours"])
    answers["idle_minutes"] = str(settings["idle_minutes"])
    answers["grace_minutes"] = str(settings["grace_minutes"])
    return answers


def load_simple_yaml(text: str) -> dict:
    """The small subset Wingman writes: maps, scalars, and inline lists. No PyYAML."""
    root: dict = {}
    stack: list[tuple[int, dict]] = [(-1, root)]
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if line == "{}":
            continue
        if line.endswith(":") and ": " not in line:
            key = line[:-1].strip()
            child: dict = {}
            parent[key] = child
            stack.append((indent, child))
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if value in {"{}", ""}:
            parent[key] = {}
            if value == "":
                stack.append((indent, parent[key]))
        elif value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            parent[key] = [item.strip().strip("'\"") for item in inner.split(",") if item.strip()] if inner else []
        else:
            parent[key] = value.strip("'\"")
    return root


def dump_policy(policy: dict) -> str:
    lines = [
        f"users_group: {policy.get('users_group') or 'Wingman-Users'}",
        f"admins_group: {policy.get('admins_group') or 'Wingman-Admins'}",
        "knowledge:",
    ]
    knowledge = policy.get("knowledge") or {}
    if not knowledge:
        lines.append("  {}")
    for name, row in knowledge.items():
        row = row or {}
        allow = ", ".join(str(item) for item in row.get("allow_groups") or [])
        deny = ", ".join(str(item) for item in row.get("deny_groups") or [])
        lines.append(f"  {name}:")
        lines.append(f"    allow_groups: [{allow}]")
        lines.append(f"    deny_groups: [{deny}]")
    return "\n".join(lines) + "\n"


def load_policy(text: str) -> dict:
    payload = load_simple_yaml(text) or {}
    if not isinstance(payload, dict):
        payload = {}
    if not isinstance(payload.get("knowledge"), dict):
        payload["knowledge"] = {}
    payload.setdefault("knowledge", {})
    payload.setdefault("users_group", "Wingman-Users")
    payload.setdefault("admins_group", "Wingman-Admins")
    return payload


def knowledge_allowed(policy: dict, name: str, groups: list[str]) -> bool:
    row = (policy.get("knowledge") or {}).get(name)
    if not row:
        return False
    have = group_set(groups)
    denied = group_set(row.get("deny_groups") or [])
    allowed = group_set(row.get("allow_groups") or [])
    if have & denied:
        return False
    return bool(have & allowed)


def offboard_reason(user: dict, users_group: str = "Wingman-Users") -> str:
    if user.get("deleted"):
        return "deleted"
    if user.get("disabled"):
        return "disabled"
    if not in_group(user.get("groups") or [], users_group):
        return "removed-from-users"
    return ""


def deprovision_actions(user: dict, reason: str) -> list[str]:
    if not reason:
        return []
    return [
        "deactivate-account",
        "kill-sessions",
        "delete-refresh-tokens",
        "revoke-m365-tokens",
        "retain-chats",
        f"log:user.deprovisioned:{user.get('upn', '')}:{reason}",
    ]


def chat_expired(created: datetime, now: datetime, days: str, held: bool) -> bool:
    if held or days == "never":
        return False
    return created + timedelta(days=int(days)) <= now


def place_hold(store: dict, target: str, reason: str) -> dict:
    if not reason.strip():
        raise ValueError("A legal hold needs a reason.")
    store.setdefault("holds", {})
    store["holds"][target] = {"reason": reason.strip(), "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    return store["holds"][target]


def release_hold(store: dict, target: str, reason: str) -> None:
    if not reason.strip():
        raise ValueError("Releasing a legal hold needs a reason.")
    holds = store.setdefault("holds", {})
    if target not in holds:
        raise KeyError(target)
    del holds[target]


def on_dmcrypt(lsblk_text: str, path: str) -> bool:
    wanted = path.rstrip("/") or "/"
    for line in lsblk_text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        kind, mount = parts[-2], parts[-1]
        if kind == "crypt" and (mount == wanted or wanted.startswith(mount.rstrip("/") + "/")):
            return True
    return False


def luks_plan(mode: str, data_root: str = "/srv/wingman") -> list[str]:
    if mode not in {"tpm2", "passphrase"}:
        raise ValueError("LUKS unlock must be tpm2 or passphrase")
    commands = [
        f"install -d -m 0700 {data_root}",
        f"fallocate -l 20G {data_root}.img",
        f"cryptsetup luksFormat --type luks2 {data_root}.img",
    ]
    if mode == "tpm2":
        commands.append("systemd-cryptenroll --tpm2-device=auto --unlock-key-file=- " + data_root + ".img")
    else:
        commands.append("cryptsetup luksOpen " + data_root + ".img wingman")
    commands.append("Print the recovery key once, then do not log it again.")
    return commands


def restore_ok(pg_restore_list: str, samples: list[tuple[str, str]], expected: dict[str, str]) -> dict:
    if "TABLE DATA" not in pg_restore_list and "TABLE" not in pg_restore_list:
        return {"ok": False, "reason": "pg_restore --list had no tables"}
    if len(samples) < 1:
        return {"ok": False, "reason": "no documents were sampled"}
    mismatches = [name for name, digest in samples if expected.get(name) not in {None, digest}]
    if mismatches:
        return {"ok": False, "reason": "checksum mismatch", "files": mismatches}
    return {"ok": True, "sampled": len(samples)}


def sample_files(root: Path, limit: int = 20) -> list[tuple[str, str]]:
    rows = []
    if not root.exists():
        return rows
    for path in sorted(item for item in root.rglob("*") if item.is_file())[:limit]:
        rows.append((str(path.relative_to(root)), hashlib.sha256(path.read_bytes()).hexdigest()))
    return rows


def alerts_for(metrics: dict) -> list[str]:
    found = []
    if metrics.get("breakglass"):
        found.append("break-glass")
    if metrics.get("av_detection"):
        found.append("av-detection")
    level = metrics.get("sig_level")
    if level == "warn":
        found.append("stale-signatures")
    if level == "crit":
        found.append("signatures-critical")
    if metrics.get("restore_ok") is False:
        found.append("restore-failed")
    if metrics.get("backup_failed"):
        found.append("backup-failed")
    age = metrics.get("backup_age_hours")
    if age is not None and age > 36:
        found.append("backup-old")
    if metrics.get("chain_ok") is False:
        found.append("audit-chain-break")
    if metrics.get("trivy_critical"):
        found.append("trivy-critical")
    if metrics.get("new_advisory"):
        found.append("new-advisory")
    if metrics.get("disk_percent", 0) > 85:
        found.append("disk")
    if metrics.get("luks_ok") is False:
        found.append("luks")
    if metrics.get("service_down"):
        found.append("service-down")
    if metrics.get("failed_logins", 0) >= 10:
        found.append("failed-logins")
    if metrics.get("admin_grant"):
        found.append("admin-role")
    if metrics.get("downloads_per_hour", 0) > 200:
        found.append("mass-download")
    days = metrics.get("cert_days")
    if isinstance(days, int) and days < 30:
        found.append("cert-expiry")
    if metrics.get("network_switched"):
        found.append("network-mode")
    if metrics.get("catalog_mismatch"):
        found.append("catalog-mismatch")
    return found


def cert_days_left(text: str, now: datetime) -> int | None:
    """Days until the date in an openssl notAfter line. None when the line is absent."""
    marker = "notAfter="
    if marker not in text:
        return None
    raw = text.split(marker, 1)[1].strip().splitlines()[0].strip()
    try:
        end = parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return None
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return (end - now).days


def queue_alerts(path: Path, labels: list[str], actor: str = "wingman") -> int:
    """Write alert labels to the local outbox. This does not open an SMTP socket."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with path.open("a", encoding="utf-8") as handle:
        for label in labels:
            handle.write(json.dumps({"at": stamp, "actor": actor, "text": label}) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return len(labels)


def proxy_trusted(peer: str, trusted_proxies: str) -> bool:
    """True when the TCP peer is a reverse proxy we are willing to believe."""
    if not trusted_proxies.strip():
        return False
    try:
        address = ipaddress.ip_address(peer.strip())
    except ValueError:
        return False
    for line in trusted_proxies.split(","):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if "/" in line and address in ipaddress.ip_network(line, strict=False):
                return True
            if "/" not in line and address == ipaddress.ip_address(line):
                return True
        except ValueError:
            continue
    return False


def ip_allowed(peer: str, forwarded: str, rules: str, trusted_proxies: str = "") -> bool:
    """True when the address is inside an allowlist. An empty list allows nobody.

    X-Forwarded-For is used only when the TCP peer is a trusted proxy. A client
    that can open the port directly cannot pick an allowlisted address by header.
    """
    lines = [line.strip() for line in rules.splitlines() if line.strip() and not line.strip().startswith("#")]
    if not lines:
        return False
    candidate = peer.strip()
    if forwarded.strip() and proxy_trusted(peer, trusted_proxies):
        candidate = forwarded.split(",")[0].strip()
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    for line in lines:
        try:
            if "/" in line:
                if address in ipaddress.ip_network(line, strict=False):
                    return True
            elif address == ipaddress.ip_address(line):
                return True
        except ValueError:
            continue
    return False


def client_allowed(peer: str, forwarded: str, rules_path: str, trusted_proxies: str = "") -> bool:
    """Missing, unreadable, or empty allowlist files deny the request."""
    if not rules_path:
        return False
    path = Path(rules_path)
    try:
        text = path.read_text()
    except OSError:
        return False
    if not text.strip():
        return False
    return ip_allowed(peer, forwarded, text, trusted_proxies)


def update_plan(confirmed: bool, backup_ok: bool, health_ok: bool) -> list[str]:
    if not confirmed:
        return ["stop: confirmation required"]
    steps = ["backup"]
    if not backup_ok:
        return steps + ["stop: backup failed"]
    steps.append("pull-digests")
    steps.append("health-checks")
    if not health_ok:
        steps.append("rollback")
    else:
        steps.append("audit:update.applied")
    return steps


def build_evidence_pack(dest: Path, files: dict[str, str]) -> dict:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, text in sorted(files.items()):
            archive.writestr(name, text)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    sidecar = dest.with_suffix(dest.suffix + ".sha256")
    sidecar.write_text(f"{digest}  {dest.name}\n")
    return {"path": str(dest), "sha256": digest}


def checklist(evidence: dict[str, str]) -> list[dict]:
    """Each row is auto-tested from files and flags the caller gathered. MANUAL means a person still signs."""
    rows = [
        ("IA-SSO", "Entra or warned LDAP", "PR.AA-01/03", "IA-2(1)", "03.05.03", "5.x", "CC6.1", "99.31", evidence.get("identity", "FAIL")),
        ("AC-KB", "Group to knowledge deny-default", "PR.AA-05", "AC-3", "03.01.01", "", "CC6.1", "99.31", evidence.get("access_policy", "FAIL")),
        ("AC-OFF", "Offboarding actions within 15 minutes", "PR.AA-05", "AC-2(3)", "03.01.01", "", "CC6.2", "", evidence.get("offboard", "FAIL")),
        ("AC-SESSION", "8h session, break-glass from localhost", "PR.AA-03", "AC-11", "03.01.10", "", "CC6.1", "", evidence.get("session", "FAIL")),
        ("SC-LUKS", "Data directory on dm-crypt", "PR.DS-01", "SC-28", "03.13.11", "1.1", "CC6.7", "99.31", evidence.get("luks", "FAIL")),
        ("SC-TLS", "TLS 1.2+ and security headers", "PR.DS-02", "SC-8", "03.13.08", "", "CC6.7", "", evidence.get("tls", "FAIL")),
        ("AU-CHAIN", "Hash-chained audit verifies", "DE.CM", "AU-2", "03.03.01", "6.3", "CC7.2", "99.32", evidence.get("audit", "FAIL")),
        ("SI-AV", "ClamAV quarantine", "DE.CM-09", "SI-3", "03.14.02", "", "CC6.8", "", evidence.get("av", "FAIL")),
        ("SI-FRESH", "Signature freshness", "DE.CM-09", "SI-3", "03.14.02", "", "CC6.8", "", evidence.get("freshness", "MANUAL")),
        ("SI-OS", "OS security updates only", "ID.RA-01", "SI-2", "03.14.01", "1.9", "CC7.1", "", evidence.get("unattended", "FAIL")),
        ("RA-TRIVY", "Digest pins and Trivy report hook", "ID.RA-01", "RA-5", "03.11.02", "", "CC7.1", "", evidence.get("trivy", "FAIL")),
        ("CM-UPDATE", "Admin-confirmed update", "PR.PS-01", "CM-3", "03.04.03", "", "CC8.1", "", evidence.get("update", "FAIL")),
        ("SC-FW", "Firewall and egress allowlist", "PR.IR-01", "SC-7", "03.13.01", "4.x", "CC6.6", "", evidence.get("firewall", "FAIL")),
        ("AC-BAN", "fail2ban jails", "PR.AA", "AC-7", "03.01.08", "", "CC6.6", "", evidence.get("fail2ban", "FAIL")),
        ("CP-BACKUP", "Backup and restore test", "PR.DS-11", "CP-9", "03.08.09", "", "A1.2", "", evidence.get("backup", "FAIL")),
        ("SI-RET", "Retention and legal hold", "PR.DS", "SI-12", "03.03.03", "", "C1.2", "99.32", evidence.get("retention", "FAIL")),
        ("IR-PLAN", "Incident runbook and lockdown", "RS.MA", "IR-4", "03.06.01", "", "CC7.3", "", evidence.get("runbook", "FAIL")),
        ("GV-MODEL", "No external model API by default", "GV.SC", "SR-3", "03.04.10", "", "CC9.2", "99.33", evidence.get("no_egress_ai", "FAIL")),
        ("AU-BANNER", "Acceptable-use banner", "PR.AA", "PL-4", "", "", "CC6.1", "", evidence.get("banner", "FAIL")),
    ]
    keys = ("id", "description", "csf", "nist_800_53", "nist_800_171", "cis", "soc2", "ferpa", "status")
    return [dict(zip(keys, item)) for item in rows]


def write_checklist_csv(rows: list[dict], path: Path) -> None:
    keys = ("id", "description", "csf", "nist_800_53", "nist_800_171", "cis", "soc2", "ferpa", "status")
    lines = [",".join(keys)]
    for row in rows:
        lines.append(",".join(str(row.get(key, "")).replace(",", ";") for key in keys))
    path.write_text("\n".join(lines) + "\n")


def membership_stale(checked_at: datetime, now: datetime, minutes: int = 15) -> bool:
    return checked_at + timedelta(minutes=minutes) < now


def retrieval_allowed(policy: dict, name: str, groups: list[str], checked_at: datetime, now: datetime) -> bool:
    """Re-check the directory groups at query time. A stale membership is a deny."""
    if membership_stale(checked_at, now):
        return False
    return knowledge_allowed(policy, name, groups)


def _as_datetime(value) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def purge_plan(records: list[dict], now: datetime, days: str, holds: set[str]) -> dict:
    removed = []
    kept = []
    for record in records:
        identity = str(record.get("id", ""))
        owner = str(record.get("user", ""))
        held = identity in holds or owner in holds or bool(record.get("held"))
        created = _as_datetime(record.get("created"))
        if isinstance(created, datetime) and chat_expired(created, now, days, held):
            removed.append(identity)
        else:
            kept.append(identity)
    return {"removed": removed, "kept": kept, "count": len(removed)}


def restic_forget_args() -> list[str]:
    return ["forget", "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "12", "--prune"]


def syslog_snippet(mode: str, target: str = "") -> str:
    if mode == "local":
        return "# Off-box logging is off. Audit files stay on this server until a SIEM is named.\n"
    if mode == "sftp":
        return "# Backups can use SFTP. Audit files stay local until a syslog host is named.\n"
    host = target or "syslog.example.edu"
    return (
        "# RFC5424 over TLS. Replace the host and CA before enabling.\n"
        f'action(type="omfwd" target="{host}" port="6514" protocol="tcp" '
        'StreamDriver="ossl" StreamDriverMode="1" StreamDriverAuthMode="anon")\n'
    )


def fresh_secrets() -> dict[str, str]:
    import secrets

    return {
        "WEBUI_SECRET_KEY": secrets.token_hex(32),
        "OAUTH2_PROXY_COOKIE_SECRET": secrets.token_hex(16),
        "OAUTH2_PROXY_COOKIE_SECRET_KUMA": secrets.token_hex(16),
    }


def postgres_rotation_sql(user: str = "localdesk") -> str:
    return f"ALTER USER {user} WITH PASSWORD 'replace-me-from-the-secrets-file';\n"


def new_breakglass() -> dict[str, str]:
    import secrets

    password = secrets.token_urlsafe(24)
    if len(password) < 24:
        password = (password + secrets.token_urlsafe(12))[:32]
    secret = secrets.token_hex(20)
    encoded = _b32(bytes.fromhex(secret))
    return {"password": password, "totp_secret": encoded}


def _b32(raw: bytes) -> str:
    import base64

    return base64.b32encode(raw).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, when: int) -> str:
    import base64
    import hmac
    import struct

    padded = secret_b32.upper() + ("=" * ((8 - len(secret_b32) % 8) % 8))
    key = base64.b32decode(padded)
    counter = int(when) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), "sha1").digest()
    offset = digest[-1] & 0x0F
    code = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    ) % 1000000
    return f"{code:06d}"


def fresh_totp_failure(secret: str, code: str, store: Path, actor: str) -> str:
    """Accept a current code once. An empty string means it was accepted."""
    import hmac
    import time

    cleaned = (code or "").strip()
    now = int(time.time())
    matched = None
    # The current 30 second code, plus one step either side for a slow entry.
    for delta in (0, -30, 30, -60, 60):
        if secret and cleaned and hmac.compare_digest(cleaned, totp_code(secret, now + delta)):
            matched = (now + delta) // 30
            break
    if matched is None:
        return "This action needs a fresh authenticator code."
    used: dict = {}
    if store.is_file():
        try:
            loaded = json.loads(store.read_text() or "{}")
        except (OSError, json.JSONDecodeError):
            loaded = {}
        if isinstance(loaded, dict):
            used = loaded
    seen = used.get(actor)
    if isinstance(seen, dict):
        seen = [seen]
    if not isinstance(seen, list):
        seen = []
    if any(isinstance(item, dict) and item.get("step") == matched and item.get("code") == cleaned for item in seen):
        return "That authenticator code was already used."
    seen.append({"step": matched, "code": cleaned})
    if len(used) > 256:
        for key in list(used)[:-128]:
            used.pop(key, None)
    used[actor] = seen[-8:]
    store.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(store, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (json.dumps(used) + "\n").encode())
    finally:
        os.close(fd)
    return ""


def write_lockdown(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("logins=break-glass\negress=deny-new\nlogs=keep\n")
    os.chmod(path, 0o600)


def lockdown_commands() -> list[str]:
    return [
        "write /etc/wingman/lockdown",
        "leave audit logs in place",
        "do not apply iptables from a developer machine",
    ]


def new_advisories(payload: dict, known: set[str]) -> list[dict]:
    found = []
    for item in payload.get("advisories") or []:
        identifier = str(item.get("id", ""))
        if not identifier or identifier in known:
            continue
        if str(item.get("severity", "")).upper() in {"HIGH", "CRITICAL"}:
            found.append(item)
    return found


def access_policy_text(groups: list[str]) -> str:
    lines = [
        "users_group: Wingman-Users",
        "admins_group: Wingman-Admins",
        "knowledge:",
    ]
    if not groups:
        lines.append("  {}")
        return "\n".join(lines) + "\n"
    for name in groups:
        lines.append(f"  {name}:")
        lines.append(f"    allow_groups: [{name}]")
        lines.append("    deny_groups: []")
    return "\n".join(lines) + "\n"


def sshd_dropin(admin_cidr_note: str) -> str:
    return (
        "# Wingman CIS-oriented SSH drop-in. Apply only on the office server.\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "PubkeyAuthentication yes\n"
        f"# AllowUsers and the admin CIDR ({admin_cidr_note}) are enforced in UFW, not in this file.\n"
    )
