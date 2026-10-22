"""Privileged admin agent. Callers name a command. There is no shell string."""

from __future__ import annotations

import hmac
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from lib.models import CATALOG, find_candidate
from lib.security.auditlog import append_event, verify_chain
from lib.security.controls import (
    access_policy_text,
    alerts_for,
    cert_days_left,
    queue_alerts,
    apply_security_defaults,
    build_evidence_pack,
    checklist,
    deprovision_actions,
    knowledge_allowed,
    load_policy,
    new_advisories,
    offboard_reason,
    place_hold,
    release_hold,
    restic_forget_args,
    syslog_snippet,
    totp_code,
    update_plan,
    write_checklist_csv,
)
from lib.security.malware import IngestBlocked, gate, signature_status

ADMIN_GROUP = "LocalDesk-Admins"
AUDITOR_GROUP = "LocalDesk-Auditors"
HELPDESK_GROUP = "LocalDesk-Helpdesk"
ROLE_GROUPS = (ADMIN_GROUP, AUDITOR_GROUP, HELPDESK_GROUP)
READ_COMMANDS = frozenset(
    {
        "health",
        "av.status",
        "av.history",
        "av.quarantine",
        "audit.search",
        "audit.who",
        "audit.csv",
        "audit.verify",
        "sessions.list",
        "chat.sessions",
        "chat.settings",
        "evidence.build",
        "docs.list",
        "security.status",
        "backups.status",
        "updates.status",
        "alerts.get",
        "settings.get",
        "access.policy",
        "access.check",
        "privacy.export",
    }
)
HELPDESK_COMMANDS = READ_COMMANDS | frozenset(
    {
        "chat.revoke",
        "chat.disable",
        "chat.enable",
        "sessions.revoke",
        "access.disable",
        "privacy.erase",
    }
)
REAUTH = frozenset(
    {
        "av.delete",
        "av.restore",
        "sessions.revoke",
        "access.save",
        "access.disable",
        "settings.save",
        "holds.place",
        "holds.release",
        "models.install",
        "models.remove",
        "chat.revoke",
        "chat.revoke_all",
        "chat.disable",
        "chat.enable",
        "updates.apply",
        "backups.restore",
        "engine.set",
        "sources.remove",
        "alerts.save",
        "privacy.erase",
    }
)
SERVICES = ("caddy", "chat-gate", "open-webui", "db", "ollama", "vllm", "docling", "ingest", "admin")
ENGINES = ("ollama", "vllm", "both")
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
HIDDEN = {"password", "totp", "token", "secret", "client_secret", "secret_access_key", "private_key"}
_SECRET_PARTS = ("password", "totp", "token", "secret", "private_key", "credential")


class AgentError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _secret_key(key: str) -> bool:
    lowered = str(key).lower()
    return any(part in lowered for part in _SECRET_PARTS)


def _safe(value):
    if isinstance(value, dict):
        return {key: ("[redacted]" if _secret_key(key) else _safe(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [_safe(item) for item in value]
    return value


def _name(value: str) -> str:
    text = (value or "").strip()
    if not text or "/" in text or "\\" in text or text in {".", ".."} or ".." in text:
        raise AgentError("That name is not allowed.")
    return text


def _rel(value: str) -> str:
    text = (value or "").strip().replace("\\", "/")
    if not text or text.startswith("/") or ".." in text.split("/"):
        raise AgentError("That path is not allowed.")
    return text


class AdminAgent:
    def __init__(self, state: Path, data: Path, install: Path, runner=None, execute: bool = False):
        self.state = state
        self.data = data
        self.install = install
        self.runner = runner or subprocess.run
        self.execute = execute
        self.state.mkdir(parents=True, exist_ok=True)
        self.audit = data / "audit"
        self.quarantine = data / "quarantine"
        self.shared = data / "shared"
        self.evidence = data / "evidence"
        for folder in (self.audit, self.quarantine, self.shared, self.evidence, self.state / "secrets"):
            folder.mkdir(parents=True, exist_ok=True)
        self._commands = {
            "health": self.health,
            "av.status": self.av_status,
            "av.update": self.av_update,
            "av.history": self.av_history,
            "av.quarantine": self.av_quarantine,
            "av.restore": self.av_restore,
            "av.delete": self.av_delete,
            "av.eicar": self.av_eicar,
            "audit.search": self.audit_search,
            "audit.who": self.audit_who,
            "audit.csv": self.audit_csv,
            "audit.verify": self.audit_verify,
            "access.policy": self.access_policy,
            "access.save": self.access_save,
            "access.check": self.access_check,
            "access.sync": self.access_sync,
            "access.disable": self.access_disable,
            "sessions.list": self.sessions_list,
            "sessions.revoke": self.sessions_revoke,
            "chat.sessions": self.chat_sessions,
            "chat.revoke": self.chat_revoke,
            "chat.revoke_all": self.chat_revoke_all,
            "chat.disable": self.chat_disable,
            "chat.enable": self.chat_enable,
            "chat.settings": self.chat_settings,
            "chat.settings_save": self.chat_settings_save,
            "models.status": self.models_status,
            "models.recommend": self.models_recommend,
            "models.install": self.models_install,
            "models.remove": self.models_remove,
            "models.test": self.models_test,
            "engine.set": self.engine_set,
            "docs.list": self.docs_list,
            "docs.reindex": self.docs_reindex,
            "sources.list": self.sources_list,
            "sources.save": self.sources_save,
            "sources.test": self.sources_test,
            "sources.pause": self.sources_pause,
            "sources.reindex": self.sources_reindex,
            "sources.remove": self.sources_remove,
            "updates.status": self.updates_status,
            "updates.apply": self.updates_apply,
            "backups.status": self.backups_status,
            "backups.run": self.backups_run,
            "backups.restore": self.backups_restore,
            "security.status": self.security_status,
            "alerts.get": self.alerts_get,
            "alerts.save": self.alerts_save,
            "alerts.test": self.alerts_test,
            "settings.get": self.settings_get,
            "settings.save": self.settings_save,
            "holds.place": self.holds_place,
            "holds.release": self.holds_release,
            "evidence.build": self.evidence_build,
            "privacy.export": self.privacy_export,
            "privacy.erase": self.privacy_erase,
            "logs.tail": self.logs_tail,
            "auth.login": self.auth_login,
            "auth.logout": self.auth_logout,
            "auth.who": self.auth_who,
        }

    @property
    def commands(self) -> tuple[str, ...]:
        return tuple(sorted(self._commands))

    def token(self) -> str:
        path = self.state / "secrets" / "admin-agent.token"
        if not path.exists():
            path.write_text(os.urandom(32).hex() + "\n")
            os.chmod(path, 0o600)
        return path.read_text().strip()

    def handle(self, payload: dict) -> dict:
        supplied = str(payload.get("token", ""))
        if not hmac.compare_digest(supplied, self.token()):
            self._audit("admin.denied", {"command": str(payload.get("command", "")), "outcome": "bad-token"}, "agent")
            return {"ok": False, "error": "The admin agent refused the caller."}
        try:
            result = self.dispatch(
                str(payload.get("command", "")),
                dict(payload.get("args") or {}),
                payload.get("session"),
            )
            return {"ok": True, "result": result}
        except AgentError as exc:
            return {"ok": False, "error": str(exc)}

    def dispatch(self, command: str, args: dict, session: str | None) -> dict:
        if command not in self._commands:
            self._audit("admin.denied", {"command": command, "outcome": "unknown"}, "agent")
            raise AgentError("That action is not available.")
        if command == "auth.login":
            return self.auth_login(args)
        if command == "auth.logout":
            args = dict(args)
            args["id"] = session or ""
        actor = self._actor(session)
        self._allow(session, command)
        if command in REAUTH:
            self._reauth(args, actor)
        try:
            result = self._commands[command](args, actor)
        except AgentError:
            self._audit("admin.denied", {"command": command, "args": _safe(args), "outcome": "refused"}, actor)
            raise
        if command != "audit.csv":
            self._audit(f"admin.{command}", {"args": _safe(args), "outcome": "ok"}, actor)
        return result

    def serve(self, path: Path, stop: threading.Event) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        os.chmod(path, 0o660)
        server.listen(8)
        server.settimeout(0.4)
        try:
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                with conn:
                    raw = b""
                    while b"\n" not in raw and len(raw) < 2_000_000:
                        block = conn.recv(65536)
                        if not block:
                            break
                        raw += block
                    try:
                        payload = json.loads(raw.decode() or "{}")
                    except json.JSONDecodeError:
                        payload = {}
                    reply = self.handle(payload if isinstance(payload, dict) else {})
                    conn.sendall(json.dumps(reply).encode() + b"\n")
        finally:
            server.close()
            if path.exists():
                path.unlink()

    def _audit(self, event: str, fields: dict, actor: str) -> None:
        body = dict(fields)
        body["actor"] = actor
        append_event(self.audit, event, body)

    def _actor(self, session: str | None) -> str:
        record = self._sessions().get(session or "")
        if not record:
            raise AgentError("Sign in again. This admin session is missing or expired.")
        if record.get("expires", "") < _now():
            raise AgentError("Sign in again. This admin session has expired.")
        if not set(record.get("groups") or []) & set(ROLE_GROUPS):
            raise AgentError("This console is for LocalDesk admins, auditors, or helpdesk.")
        if not record.get("mfa"):
            raise AgentError("Multi-factor authentication is required.")
        return record["upn"]

    def _allow(self, session: str | None, command: str) -> None:
        groups = set((self._sessions().get(session or "") or {}).get("groups") or [])
        if ADMIN_GROUP in groups:
            return
        allowed = HELPDESK_COMMANDS if HELPDESK_GROUP in groups else READ_COMMANDS
        if command not in allowed:
            raise AgentError("That action is not available for this role.")

    def _reauth(self, args: dict, actor: str) -> None:
        code = str(args.get("totp") or "").strip()
        secret = self._totp_secret(actor)
        if not secret or not code or not hmac.compare_digest(code, totp_code(secret, int(time.time()))):
            raise AgentError("This action needs a fresh authenticator code.")

    def _totp_secret(self, actor: str) -> str:
        personal = self.state / "secrets" / "totp" / f"{actor}.totp"
        if personal.is_file():
            return personal.read_text().strip()
        if actor == self._credentials().get("email", "").strip().lower():
            shared = self.state / "secrets" / "breakglass.totp"
            if shared.is_file():
                return shared.read_text().strip()
        return ""

    def _sessions(self) -> dict:
        path = self.state / "admin-sessions.json"
        if not path.exists():
            return {}
        return json.loads(path.read_text())

    def _write_sessions(self, rows: dict) -> None:
        path = self.state / "admin-sessions.json"
        path.write_text(json.dumps(rows, indent=2) + "\n")
        os.chmod(path, 0o600)

    def _confirm(self, args: dict, expected: str) -> None:
        if args.get("confirm") != expected:
            raise AgentError(f"Type {expected} to confirm.")

    def _catalog(self, name: str) -> str:
        found = find_candidate(name)
        if found is None:
            known = ", ".join(sorted(item.id for item in CATALOG)[:8])
            raise AgentError(f"That model is not in the LocalDesk catalog. Examples: {known}")
        return found.id

    def _run(self, argv: list[str]) -> str:
        if any(not isinstance(part, str) for part in argv):
            raise AgentError("The command was refused.")
        completed = self.runner(argv, capture_output=True, text=True, check=False)
        if isinstance(completed, str):
            return completed
        return ((completed.stdout or "") + (completed.stderr or "")).strip()

    def _events(self) -> list[dict]:
        rows = []
        if not self.audit.exists():
            return rows
        for path in sorted(self.audit.glob("*.jsonl")):
            for line in path.read_text().splitlines():
                if line.strip():
                    rows.append(json.loads(line))
        return rows

    def auth_login(self, args: dict, actor: str = "") -> dict:
        del actor
        if args.get("assertion"):
            return self._login_assertion(str(args["assertion"]))
        upn = str(args.get("upn", "")).strip().lower()
        password = str(args.get("password", ""))
        code = str(args.get("totp", "")).strip()
        creds = self._credentials()
        expected_upn = creds.get("email", "").strip().lower()
        try:
            password_ok = bool(password) and hmac.compare_digest(password, creds.get("password", ""))
        except (TypeError, ValueError):
            password_ok = False
        if not expected_upn or upn != expected_upn or not password_ok:
            self._audit("auth.fail", {"actor": upn, "outcome": "denied"}, upn or "unknown")
            raise AgentError("That admin sign-in was not accepted.")
        secret_path = self.state / "secrets" / "breakglass.totp"
        if not secret_path.exists() or not code:
            self._audit("auth.fail", {"actor": upn, "outcome": "mfa-required"}, upn)
            raise AgentError("An authenticator code is required.")
        if not hmac.compare_digest(code, totp_code(secret_path.read_text().strip(), int(time.time()))):
            self._audit("auth.fail", {"actor": upn, "outcome": "mfa-failed"}, upn)
            raise AgentError("That authenticator code was not accepted.")
        return self._issue(upn, [ADMIN_GROUP], True)

    def _login_assertion(self, token: str) -> dict:
        key_path = self.state / "secrets" / "admin-oidc.key"
        if not key_path.exists():
            raise AgentError("Directory sign-in is not configured on this server.")
        payload = verify_assertion(token, key_path.read_bytes())
        groups = [str(item) for item in payload.get("groups") or []]
        amr = [str(item).lower() for item in payload.get("amr") or []]
        upn = str(payload.get("upn", "")).strip().lower()
        if not set(groups) & set(ROLE_GROUPS):
            self._audit("auth.fail", {"actor": upn, "outcome": "not-admin"}, upn or "unknown")
            raise AgentError("This console is for LocalDesk admins, auditors, or helpdesk.")
        if "mfa" not in amr:
            self._audit("auth.fail", {"actor": upn, "outcome": "mfa-required"}, upn or "unknown")
            raise AgentError("Multi-factor authentication is required.")
        if not upn:
            raise AgentError("The directory sign-in did not name a person.")
        return self._issue(upn, groups, True)

    def _issue(self, upn: str, groups: list[str], mfa: bool) -> dict:
        rows = self._sessions()
        session = os.urandom(24).hex()
        expires = datetime.now(timezone.utc).timestamp() + 8 * 3600
        rows[session] = {
            "upn": upn,
            "groups": groups,
            "mfa": mfa,
            "expires": datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        self._write_sessions(rows)
        self._audit("auth.login", {"actor": upn, "outcome": "ok", "mfa": mfa}, upn)
        return {"session": session, "upn": upn, "groups": groups}

    def auth_logout(self, args: dict, actor: str) -> dict:
        session_id = str(args.get("id", "")).strip()
        rows = self._sessions()
        if session_id in rows:
            del rows[session_id]
            self._write_sessions(rows)
        return {"upn": actor, "note": "Sign-in ended on this console."}

    def auth_who(self, args: dict, actor: str) -> dict:
        del args
        return {"upn": actor}

    def _credentials(self) -> dict:
        path = self.state / "admin-credentials"
        found = {}
        if not path.exists():
            return found
        for line in path.read_text().splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                found[key] = value
        return found

    def health(self, args: dict, actor: str) -> dict:
        del args, actor
        memory = _memory()
        disk = shutil.disk_usage(self.data if self.data.exists() else Path("/"))
        gpu = self._gpu()
        services = self._services()
        failed = len([row for row in self._events() if row.get("event") == "auth.fail"])
        sig = signature_status()
        metrics = {
            "sig_level": sig.get("level"),
            "disk_percent": round(100 * (disk.used / disk.total), 1) if disk.total else 0,
            "failed_logins": failed,
            "service_down": any(row.get("state") == "down" for row in services),
        }
        days = cert_days_left(self._cert_expiry(), datetime.now(timezone.utc))
        if days is not None:
            metrics["cert_days"] = days
        alerts = alerts_for(metrics)
        return {
            "services": services,
            "cpu_load": list(os.getloadavg()) if hasattr(os, "getloadavg") else [],
            "memory": memory,
            "disk": {"used": disk.used, "total": disk.total},
            "gpu": gpu,
            "alerts": alerts,
            "signatures": sig,
        }

    def _services(self) -> list[dict]:
        if shutil.which("docker") is None:
            return [{"name": name, "state": "unknown", "detail": "Docker is not on this server."} for name in SERVICES]
        text = self._run(["docker", "compose", "ps", "--format", "json"])
        found = {}
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            service = row.get("Service") or row.get("Name") or ""
            state = (row.get("State") or row.get("Status") or "").lower()
            found[service] = "up" if "running" in state or state == "up" else "down"
        rows = []
        for name in SERVICES:
            if name not in found:
                rows.append({"name": name, "state": "down", "detail": "Not running."})
            else:
                rows.append({"name": name, "state": found[name], "detail": ""})
        return rows

    def _gpu(self) -> dict:
        if shutil.which("nvidia-smi") is None:
            return {
                "available": False,
                "cpu_only": True,
                "note": (
                    "No NVIDIA GPU was found. Use Ollama on this CPU. vLLM will not run here. "
                    "Docling stays on the CPU image. A short reply is slower than on a graphics card."
                ),
            }
        text = self._run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.used,memory.total,utilization.gpu",
                "--format=csv,noheader",
            ]
        )
        return {"available": True, "text": text or "The graphics card did not return numbers."}

    def av_status(self, args: dict, actor: str) -> dict:
        del args, actor
        return signature_status()

    def av_update(self, args: dict, actor: str) -> dict:
        del args, actor
        argv = ["freshclam", "--quiet"]
        if not self.execute:
            return {"ran": False, "argv": argv, "note": "Signature update is armed. It runs on the office server."}
        if shutil.which("freshclam") is None:
            raise AgentError("freshclam is not installed.")
        self._run(argv)
        return {"ran": True, "status": signature_status()}

    def av_history(self, args: dict, actor: str) -> dict:
        del args, actor
        names = {"av.detected", "av.freshness", "doc.quarantined", "admin.av.eicar", "admin.av.update"}
        return {"events": [row for row in self._events() if row.get("event") in names][-100:]}

    def av_quarantine(self, args: dict, actor: str) -> dict:
        del args, actor
        rows = []
        for path in sorted(self.quarantine.iterdir() if self.quarantine.exists() else []):
            if not path.is_file() or path.name.endswith(".json"):
                continue
            meta_path = path.with_name(path.name + ".json")
            meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
            rows.append({"name": path.name, "reason": meta.get("reason", ""), "actor": meta.get("actor", ""), "at": meta.get("at", "")})
        return {"files": rows}

    def av_restore(self, args: dict, actor: str) -> dict:
        name = _name(str(args.get("name", "")))
        self._confirm(args, name)
        source = self.quarantine / name
        if not source.is_file():
            raise AgentError("That quarantined file is not here.")
        dest_dir = self.shared / "restored"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / name
        meta = source.with_name(source.name + ".json")
        shutil.move(str(source), dest)
        if meta.exists():
            meta.unlink()
        return {"restored": str(dest), "actor": actor}

    def av_delete(self, args: dict, actor: str) -> dict:
        name = _name(str(args.get("name", "")))
        self._confirm(args, name)
        source = self.quarantine / name
        if not source.is_file():
            raise AgentError("That quarantined file is not here.")
        source.unlink()
        meta = Path(str(source) + ".json")
        if meta.exists():
            meta.unlink()
        return {"deleted": name, "actor": actor}

    def av_eicar(self, args: dict, actor: str) -> dict:
        del args
        work = self.data / "eicar-self-test"
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        sample = work / "eicar.txt"
        sample.write_text(EICAR)
        keys = ("LOCALDESK_QUARANTINE", "LOCALDESK_AUDIT_DIR", "LOCALDESK_CLAMSCAN", "LOCALDESK_USE_CLAMSCAN", "CLAMD_HOST", "CLAMD_REQUIRED")
        previous = {key: os.environ.get(key) for key in keys}
        os.environ["LOCALDESK_QUARANTINE"] = str(self.quarantine)
        os.environ["LOCALDESK_AUDIT_DIR"] = str(self.audit)
        os.environ["LOCALDESK_CLAMSCAN"] = "auto"
        os.environ["LOCALDESK_USE_CLAMSCAN"] = "1"
        os.environ["CLAMD_REQUIRED"] = "0"
        os.environ.pop("CLAMD_HOST", None)
        try:
            try:
                gate(sample, actor=actor)
            except IngestBlocked as exc:
                if not exc.quarantined:
                    raise AgentError(str(exc)) from exc
                return {"blocked": True, "message": str(exc), "file": Path(exc.quarantined).name, "actor": actor}
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            shutil.rmtree(work, ignore_errors=True)
        raise AgentError("The EICAR test was not blocked. Treat the scanner as down.")

    def audit_search(self, args: dict, actor: str) -> dict:
        del actor
        rows = self._filter(args)
        return {"events": rows[-200:], "count": len(rows)}

    def audit_who(self, args: dict, actor: str) -> dict:
        del actor
        needle = str(args.get("document", "")).strip().lower()
        if not needle:
            raise AgentError("Name the document or record to look up.")
        found = []
        for row in self._events():
            blob = json.dumps(row, ensure_ascii=False).lower()
            if needle in blob and row.get("event") != "admin.audit.who":
                found.append(row)
        return {"document": needle, "events": found[-200:]}

    def audit_csv(self, args: dict, actor: str) -> dict:
        rows = self._filter(args)
        self._audit("admin.audit.csv", {"count": len(rows), "outcome": "ok"}, actor)
        lines = ["ts,event,actor,outcome,object"]
        for row in rows:
            lines.append(
                ",".join(
                    str(row.get(key, "")).replace(",", ";").replace("\n", " ")
                    for key in ("ts", "event", "actor", "outcome", "object")
                )
            )
        return {"csv": "\n".join(lines) + "\n", "count": len(rows)}

    def audit_verify(self, args: dict, actor: str) -> dict:
        del args, actor
        reports = []
        ok = True
        for path in sorted(self.audit.glob("*.jsonl")):
            result = verify_chain(path)
            result["file"] = path.name
            reports.append(result)
            ok = ok and result["ok"]
        if not reports:
            return {"ok": True, "files": [], "note": "No audit file yet."}
        return {"ok": ok, "files": reports}

    def _filter(self, args: dict) -> list[dict]:
        user = str(args.get("user", "")).strip().lower()
        document = str(args.get("document", "")).strip().lower()
        action = str(args.get("action", "")).strip().lower()
        start = str(args.get("start", "")).strip()
        end = str(args.get("end", "")).strip()
        found = []
        for row in self._events():
            if user and user not in str(row.get("actor", "")).lower():
                continue
            if action and action not in str(row.get("event", "")).lower():
                continue
            if document and document not in json.dumps(row, ensure_ascii=False).lower():
                continue
            stamp = str(row.get("ts", ""))[:10]
            if start and stamp < start:
                continue
            if end and stamp > end:
                continue
            found.append(row)
        return found

    def access_policy(self, args: dict, actor: str) -> dict:
        del args, actor
        path = self.state / "access.yaml"
        text = path.read_text() if path.exists() else access_policy_text([])
        return {"policy": load_policy(text), "yaml": text}

    def access_save(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "SAVE")
        knowledge = args.get("knowledge") or {}
        if not isinstance(knowledge, dict):
            raise AgentError("The access map was not understood.")
        mapped = {}
        for name, row in knowledge.items():
            group = _name(str(name))
            mapped[group] = {
                "allow_groups": [_name(str(item)) for item in (row or {}).get("allow_groups") or []],
                "deny_groups": [_name(str(item)) for item in (row or {}).get("deny_groups") or []],
            }
        path = self.state / "access.yaml"
        path.write_text(
            yaml.safe_dump(
                {"users_group": "LocalDesk-Users", "admins_group": "LocalDesk-Admins", "knowledge": mapped},
                sort_keys=False,
            )
        )
        os.chmod(path, 0o600)
        return {"groups": list(mapped)}

    def access_check(self, args: dict, actor: str) -> dict:
        del actor
        upn = str(args.get("upn", "")).strip().lower()
        if not upn:
            raise AgentError("Name the person to check.")
        groups = self._groups_for(upn)
        policy = load_policy((self.state / "access.yaml").read_text() if (self.state / "access.yaml").exists() else "knowledge: {}\n")
        visible = []
        hidden = []
        for name in (policy.get("knowledge") or {}):
            if knowledge_allowed(policy, name, groups):
                visible.append(name)
            else:
                hidden.append(name)
        return {"upn": upn, "groups": groups, "visible": visible, "hidden": hidden}

    def _groups_for(self, upn: str) -> list[str]:
        creds = self._credentials()
        if upn == creds.get("email", "").strip().lower():
            return [ADMIN_GROUP]
        path = self.state / "identity-snapshot.json"
        if not path.exists():
            return []
        for user in json.loads(path.read_text()):
            if str(user.get("upn", "")).lower() == upn:
                return [str(item) for item in user.get("groups") or []]
        return []

    def access_sync(self, args: dict, actor: str) -> dict:
        del args, actor
        path = self.state / "identity-snapshot.json"
        if not path.exists():
            return {"offboarded": [], "note": "No directory snapshot is on this server yet."}
        planned = []
        for user in json.loads(path.read_text()):
            reason = offboard_reason(user)
            if reason:
                planned.append({"upn": user.get("upn", ""), "reason": reason, "actions": deprovision_actions(user, reason)})
        (self.state / "offboard-plan.json").write_text(json.dumps(planned, indent=2) + "\n")
        return {"offboarded": planned}

    def access_disable(self, args: dict, actor: str) -> dict:
        upn = str(args.get("upn", "")).strip().lower()
        if "@" not in upn:
            raise AgentError("Name the person's email address.")
        self._confirm(args, upn)
        reason = str(args.get("reason") or "").strip()
        self._session_call(lambda: self._book().disable(upn, actor=actor, reason=reason, now=datetime.now(timezone.utc)))
        user = {"upn": upn, "disabled": True, "groups": []}
        actions = deprovision_actions(user, "disabled")
        disabled = self.state / "disabled-users.json"
        current = json.loads(disabled.read_text()) if disabled.exists() else []
        current.append({"upn": upn, "at": _now(), "by": actor, "reason": reason})
        disabled.write_text(json.dumps(current, indent=2) + "\n")
        os.chmod(disabled, 0o600)
        return {"upn": upn, "actions": actions}

    def sessions_list(self, args: dict, actor: str) -> dict:
        del args
        rows = []
        for key, row in self._sessions().items():
            rows.append({"id": key, "upn": row.get("upn"), "expires": row.get("expires"), "current": row.get("upn") == actor})
        return {"sessions": rows}

    def sessions_revoke(self, args: dict, actor: str) -> dict:
        del actor
        session_id = str(args.get("id", "")).strip()
        self._confirm(args, session_id)
        rows = self._sessions()
        if session_id not in rows:
            raise AgentError("That session is not active.")
        upn = rows[session_id].get("upn")
        del rows[session_id]
        self._write_sessions(rows)
        return {"revoked": session_id, "upn": upn}

    def _book(self):
        from lib.sessions import SessionBook

        return SessionBook(self.state / "runtime" / "chat-sessions.json")

    def _session_call(self, action):
        from lib.sessions import SessionError

        try:
            return action()
        except SessionError as exc:
            raise AgentError(str(exc)) from exc

    def chat_sessions(self, args: dict, actor: str) -> dict:
        del args, actor
        return {"users": self._book().list_users()}

    def chat_settings(self, args: dict, actor: str) -> dict:
        del args, actor
        return self._book().settings()

    def chat_settings_save(self, args: dict, actor: str) -> dict:
        del actor
        saved = self._session_call(lambda: self._book().save_settings(args))
        self._sync_session_env(saved)
        return saved

    def chat_revoke(self, args: dict, actor: str) -> dict:
        email = str(args.get("email") or "").strip().lower()
        reason = str(args.get("reason") or "")
        return self._session_call(lambda: self._book().revoke_user(email, actor=actor, reason=reason, now=datetime.now(timezone.utc)))

    def chat_revoke_all(self, args: dict, actor: str) -> dict:
        self._confirm(args, "sign out everyone")
        reason = str(args.get("reason") or "")
        return self._session_call(
            lambda: self._book().revoke_all(actor=actor, reason=reason, confirm="sign out everyone", now=datetime.now(timezone.utc))
        )

    def chat_disable(self, args: dict, actor: str) -> dict:
        email = str(args.get("email") or args.get("upn") or "").strip().lower()
        self._confirm(args, email)
        reason = str(args.get("reason") or "")
        return self._session_call(lambda: self._book().disable(email, actor=actor, reason=reason, now=datetime.now(timezone.utc)))

    def chat_enable(self, args: dict, actor: str) -> dict:
        email = str(args.get("email") or "").strip().lower()
        reason = str(args.get("reason") or "")
        return self._session_call(lambda: self._book().enable(email, actor=actor, reason=reason, now=datetime.now(timezone.utc)))

    def privacy_export(self, args: dict, actor: str) -> dict:
        del actor
        email = str(args.get("email") or args.get("upn") or "").strip().lower()
        if "@" not in email:
            raise AgentError("Name the person's email address.")
        book = self._book()
        rows = [user for user in book.list_users() if user.get("email") == email]
        index = self.state / "chat-index.json"
        chats = []
        if index.is_file():
            try:
                payload = json.loads(index.read_text() or "[]")
            except json.JSONDecodeError:
                payload = []
            chats = [row.get("id") for row in payload if isinstance(row, dict) and str(row.get("user", "")).lower() == email]
        return {
            "email": email,
            "sessions": rows,
            "chat_ids": chats,
            "disabled": book.disabled(email),
            "note": "This is the LocalDesk record. Message text stays in Postgres until a restore-tested database export is run on the office server.",
        }

    def privacy_erase(self, args: dict, actor: str) -> dict:
        email = str(args.get("email") or "").strip().lower()
        self._confirm(args, email)
        reason = str(args.get("reason") or "")
        holds = set()
        hold_path = self.state / "holds.json"
        if hold_path.is_file():
            try:
                holds = set((json.loads(hold_path.read_text()) or {}).get("holds") or {})
            except json.JSONDecodeError:
                holds = set()
        if email in holds:
            raise AgentError("A legal hold covers this person. Release the hold before erasing.")
        revoked = self._session_call(lambda: self._book().revoke_user(email, actor=actor, reason=reason, now=datetime.now(timezone.utc)))
        self._session_call(lambda: self._book().disable(email, actor=actor, reason=reason, now=datetime.now(timezone.utc)))
        index = self.state / "chat-index.json"
        removed = []
        if index.is_file():
            try:
                payload = json.loads(index.read_text() or "[]")
            except json.JSONDecodeError:
                payload = []
            if isinstance(payload, list):
                kept = []
                for row in payload:
                    if isinstance(row, dict) and str(row.get("user", "")).lower() == email:
                        removed.append(row.get("id"))
                    else:
                        kept.append(row)
                index.write_text(json.dumps(kept, indent=2) + "\n")
        return {"email": email, "revoked": revoked.get("count", 0), "removed": removed, "note": "Postgres message text is not deleted from this console."}

    def _sync_session_env(self, saved: dict) -> None:
        path = self.state / "env"
        if not path.exists():
            return
        replacements = {
            "JWT_EXPIRES_IN": f"{saved['session_hours']}h",
            "LOCALDESK_SESSION_HOURS": str(saved["session_hours"]),
            "LOCALDESK_IDLE_MINUTES": str(saved["idle_minutes"]),
            "LOCALDESK_GRACE_MINUTES": str(saved["grace_minutes"]),
            "LOCALDESK_REFRESH_MINUTES": "15",
        }
        mode = path.stat().st_mode
        lines = path.read_text().splitlines()
        seen = set()
        updated = []
        for line in lines:
            key = line.split("=", 1)[0] if "=" in line else ""
            if key in replacements:
                updated.append(f"{key}={replacements[key]}")
                seen.add(key)
            else:
                updated.append(line)
        for key, value in replacements.items():
            if key not in seen:
                updated.append(f"{key}={value}")
        path.write_text("\n".join(updated) + "\n")
        os.chmod(path, mode)

    def models_status(self, args: dict, actor: str) -> dict:
        del args, actor
        env = self._env()
        return {
            "engine": env.get("LOCALDESK_ENGINE", "ollama"),
            "model": env.get("LOCALDESK_MODEL", ""),
            "catalog": [item.id for item in CATALOG],
        }

    def models_recommend(self, args: dict, actor: str) -> dict:
        del args, actor
        try:
            from lib.models import detect_hardware, format_report, rank

            report = rank(detect_hardware())
            return {"text": format_report(report)}
        except Exception as exc:  # hardware probes vary; the page shows the error
            return {"text": f"The recommender could not read this computer: {exc}"}

    def models_install(self, args: dict, actor: str) -> dict:
        del actor
        name = self._catalog(str(args.get("name", "")))
        self._confirm(args, name)
        argv = ["ollama", "pull", name]
        if not self.execute:
            return {"ran": False, "argv": argv, "note": "Install is armed for the office server."}
        self._run(argv)
        return {"ran": True, "name": name}

    def models_remove(self, args: dict, actor: str) -> dict:
        del actor
        name = self._catalog(str(args.get("name", "")))
        self._confirm(args, name)
        argv = ["ollama", "rm", name]
        if not self.execute:
            return {"ran": False, "argv": argv}
        self._run(argv)
        return {"ran": True, "name": name}

    def models_test(self, args: dict, actor: str) -> dict:
        del args, actor
        return {"note": "The capability check runs from the server command localdesk models test. This console records that you asked."}

    def engine_set(self, args: dict, actor: str) -> dict:
        del actor
        engine = str(args.get("engine", "")).strip().lower()
        if engine not in ENGINES:
            raise AgentError("The engine must be Ollama, vLLM, or both.")
        self._confirm(args, engine)
        if not self.execute:
            return {"ran": False, "engine": engine, "note": "The engine change is armed. Applying it restarts containers on the office server."}
        self._run(["localdesk", "engine", "set", engine])
        return {"ran": True, "engine": engine}

    def docs_list(self, args: dict, actor: str) -> dict:
        del args, actor
        folders = []
        if self.shared.exists():
            for path in sorted(self.shared.iterdir()):
                if path.is_dir():
                    files = [item.name for item in path.rglob("*") if item.is_file()]
                    folders.append({"name": path.name, "files": files[:50], "count": len(files)})
        state_path = self.state / "ingest" / "ingested.json"
        indexed = json.loads(state_path.read_text()) if state_path.exists() else {"files": {}}
        indexed_files = indexed.get("files", {})
        from lib.webui import knowledge_counts_from_files, knowledge_status

        env_path = self.state / "env"
        env = {}
        if env_path.exists():
            from lib.render_env import parse_env

            env = parse_env(env_path.read_text())
        knowledge, source = knowledge_status(env, self.state)
        disk_counts = {row["name"]: row["indexed"] for row in knowledge_counts_from_files(indexed_files)}
        live_counts = {row["name"]: row["indexed"] for row in knowledge}
        for folder in folders:
            folder["indexed"] = live_counts.get(folder["name"], disk_counts.get(folder["name"], 0))
        failures = [row for row in self._events() if str(row.get("event", "")).endswith("failed") or row.get("outcome") == "failed"]
        return {
            "folders": folders,
            "indexed": indexed_files,
            "knowledge": knowledge,
            "knowledge_source": source,
            "failures": failures[-50:],
        }

    def docs_reindex(self, args: dict, actor: str) -> dict:
        del actor
        key = _rel(str(args.get("path", "")))
        self._confirm(args, key)
        state_path = self.state / "ingest" / "ingested.json"
        state = json.loads(state_path.read_text()) if state_path.exists() else {"files": {}}
        state.setdefault("files", {}).pop(key, None)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2) + "\n")
        return {"cleared": key}

    def _source_store(self):
        from lib.sources import Store

        return Store(self.state, runner=self.runner if self.execute else None, execute=self.execute)

    def sources_list(self, args: dict, actor: str) -> dict:
        del args, actor
        return {"sources": self._source_store().list_sources()}

    def sources_save(self, args: dict, actor: str) -> dict:
        del actor
        try:
            saved = self._source_store().save(args)
        except Exception as exc:
            from lib.sources import SourceError

            if isinstance(exc, SourceError):
                raise AgentError(str(exc)) from exc
            raise
        return saved

    def sources_test(self, args: dict, actor: str) -> dict:
        del actor
        try:
            return self._source_store().test(_name(str(args.get("id") or "")))
        except Exception as exc:
            from lib.sources import SourceError

            if isinstance(exc, SourceError):
                raise AgentError(str(exc)) from exc
            raise

    def sources_pause(self, args: dict, actor: str) -> dict:
        del actor
        try:
            return self._source_store().pause(_name(str(args.get("id") or "")), bool(args.get("paused", True)))
        except Exception as exc:
            from lib.sources import SourceError

            if isinstance(exc, SourceError):
                raise AgentError(str(exc)) from exc
            raise

    def sources_reindex(self, args: dict, actor: str) -> dict:
        del actor
        try:
            return self._source_store().reindex(_name(str(args.get("id") or "")))
        except Exception as exc:
            from lib.sources import SourceError

            if isinstance(exc, SourceError):
                raise AgentError(str(exc)) from exc
            raise

    def sources_remove(self, args: dict, actor: str) -> dict:
        del actor
        source_id = _name(str(args.get("id") or ""))
        try:
            source = self._source_store().get(source_id)
        except Exception as exc:
            from lib.sources import SourceError

            if isinstance(exc, SourceError):
                raise AgentError(str(exc)) from exc
            raise
        self._confirm(args, source["name"])
        try:
            return self._source_store().remove(source_id, str(args.get("confirm") or ""))
        except Exception as exc:
            from lib.sources import SourceError

            if isinstance(exc, SourceError):
                raise AgentError(str(exc)) from exc
            raise

    def updates_status(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.supply import update_briefing

        report_path = self.state / "security-report.json"
        report = json.loads(report_path.read_text()) if report_path.exists() else {}
        cache = self.state / "advisories.json"
        known = set()
        advisories = new_advisories(json.loads(cache.read_text()) if cache.exists() else {"advisories": []}, known)
        return {
            "briefing": update_briefing(),
            "trivy": report.get("images", report.get("trivy", [])),
            "advisories": advisories,
            "reboot_required": Path("/var/run/reboot-required").exists(),
            "plan": update_plan(True, True, True),
        }

    def updates_apply(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "APPLY")
        plan = update_plan(True, True, True)
        if not self.execute:
            return {"ran": False, "plan": plan, "note": "Apply is armed. On the office server it backs up, pulls the pinned images, and rolls back if health fails."}
        self._run(["localdesk", "update", "--yes"])
        return {"ran": True, "plan": plan}

    def backups_status(self, args: dict, actor: str) -> dict:
        del args, actor
        path = self.state / "backup-status.json"
        status = json.loads(path.read_text()) if path.exists() else {"last_success": "", "restore_tests": []}
        status["schedule"] = "nightly 02:30, keep 7 days, 4 weeks, and 12 months"
        status["forget"] = restic_forget_args()
        return status

    def backups_run(self, args: dict, actor: str) -> dict:
        del args, actor
        if not self.execute:
            return {"ran": False, "note": "The backup button is armed. It needs restic on the office server."}
        if shutil.which("restic") is None:
            raise AgentError("restic is not installed, so the backup cannot run.")
        self._run(["localdesk", "backup"])
        status = {"last_success": _now(), "restore_tests": []}
        (self.state / "backup-status.json").write_text(json.dumps(status, indent=2) + "\n")
        return {"ran": True, "at": status["last_success"]}

    def backups_restore(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "RESTORE")
        if not self.execute:
            return {"ran": False, "note": "Restore is armed. It replaces the database and asks for the snapshot you named."}
        snapshot = _name(str(args.get("snapshot", "latest")))
        self._run(["restic", "restore", snapshot, "--target", str(self.data / "restore")])
        return {"ran": True, "snapshot": snapshot}

    def security_status(self, args: dict, actor: str) -> dict:
        del args, actor
        allow = (self.install / "supply" / "egress-allowlist.txt").read_text() if (self.install / "supply" / "egress-allowlist.txt").exists() else ""
        updates = (self.install / "supply" / "egress-updates.txt").read_text() if (self.install / "supply" / "egress-updates.txt").exists() else ""
        bans = ""
        if shutil.which("fail2ban-client"):
            bans = self._run(["fail2ban-client", "status"])
        cert = self._cert_expiry()
        scap = self.state / "openscap.html"
        cis = (self.install / "scripts" / "cis-ubuntu-l1.sh").read_text() if (self.install / "scripts" / "cis-ubuntu-l1.sh").exists() else ""
        return {
            "egress": allow,
            "egress_updates": updates,
            "updates_open": (self.state / "egress-updates-open").exists(),
            "fail2ban": bans or "fail2ban did not return a ban list.",
            "certificate": cert,
            "openscap": scap.read_text()[:4000] if scap.exists() else "No OpenSCAP report is on this server yet.",
            "cis_script": "The CIS notes are printed only. SSH is not rewritten from this page.\n" + "\n".join(cis.splitlines()[:12]),
        }

    def _cert_expiry(self) -> str:
        cert = self.state / "tls" / "cert.pem"
        if not cert.exists():
            return "No company certificate file is installed. A public certificate is renewed by Caddy when a hostname is set."
        if shutil.which("openssl") is None:
            return "A certificate file is present. openssl is not installed, so the expiry was not read."
        return self._run(["openssl", "x509", "-enddate", "-noout", "-in", str(cert)])

    def alerts_get(self, args: dict, actor: str) -> dict:
        del args, actor
        path = self.state / "alerts.json"
        if path.exists():
            return json.loads(path.read_text())
        env = self._env()
        return {"channel": env.get("LOCALDESK_ALERT_CHANNEL", "dashboard"), "smtp_host": "", "syslog_host": ""}

    def alerts_save(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "SAVE")
        channel = str(args.get("channel", "dashboard"))
        if channel not in {"dashboard", "smtp", "syslog"}:
            raise AgentError("Alerts can go to the dashboard, an SMTP relay, or syslog.")
        smtp_host = _host(str(args.get("smtp_host", "")))
        syslog_host = _host(str(args.get("syslog_host", "")))
        if channel == "smtp" and not smtp_host:
            raise AgentError("Name the SMTP relay. It is not guessed.")
        if channel == "syslog" and not syslog_host:
            raise AgentError("Name the syslog host. It is not guessed.")
        payload = {"channel": channel, "smtp_host": smtp_host, "syslog_host": syslog_host}
        path = self.state / "alerts.json"
        path.write_text(json.dumps(payload, indent=2) + "\n")
        os.chmod(path, 0o600)
        (self.state / "rsyslog-localdesk.conf").write_text(syslog_snippet("syslog" if channel == "syslog" else "local", syslog_host))
        return payload

    def alerts_test(self, args: dict, actor: str) -> dict:
        del args
        outbox = self.state / "alert-outbox.jsonl"
        queue_alerts(outbox, ["test"], actor)
        return {"sent": True, "note": "The test alert is in the local outbox. No SMTP socket was opened."}

    def settings_get(self, args: dict, actor: str) -> dict:
        del args, actor
        env = self._env()
        holds = {}
        path = self.state / "holds.json"
        if path.exists():
            holds = json.loads(path.read_text()).get("holds", {})
        return {
            "chat_retention_days": env.get("LOCALDESK_CHAT_RETENTION_DAYS", "365"),
            "audit_retention_years": env.get("LOCALDESK_AUDIT_RETENTION_YEARS", "6"),
            "content_logging": env.get("LOCALDESK_CONTENT_LOGGING", "off"),
            "holds": holds,
        }

    def settings_save(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "SAVE")
        try:
            answers = apply_security_defaults(
                {
                    "chat_retention_days": str(args.get("chat_retention_days", "365")),
                    "audit_retention_years": str(args.get("audit_retention_years", "6")),
                    "content_logging": args.get("content_logging", "off"),
                }
            )
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        self._update_env(
            {
                "LOCALDESK_CHAT_RETENTION_DAYS": answers["chat_retention_days"],
                "LOCALDESK_AUDIT_RETENTION_YEARS": answers["audit_retention_years"],
                "LOCALDESK_CONTENT_LOGGING": answers["content_logging"],
            }
        )
        return {
            "chat_retention_days": answers["chat_retention_days"],
            "audit_retention_years": answers["audit_retention_years"],
            "content_logging": answers["content_logging"],
        }

    def holds_place(self, args: dict, actor: str) -> dict:
        del actor
        target = str(args.get("target", "")).strip()
        reason = str(args.get("reason", "")).strip()
        if not target:
            raise AgentError("Name the person, group, or collection to hold.")
        store = self._holds()
        try:
            place_hold(store, target, reason)
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        self._write_holds(store)
        return {"target": target, "hold": store["holds"][target]}

    def holds_release(self, args: dict, actor: str) -> dict:
        del actor
        target = str(args.get("target", "")).strip()
        reason = str(args.get("reason", "")).strip()
        self._confirm(args, target)
        store = self._holds()
        try:
            release_hold(store, target, reason)
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        except KeyError as exc:
            raise AgentError("That hold is not in place.") from exc
        self._write_holds(store)
        return {"released": target, "reason": reason}

    def _holds(self) -> dict:
        path = self.state / "holds.json"
        if not path.exists():
            return {"holds": {}}
        return json.loads(path.read_text())

    def _write_holds(self, store: dict) -> None:
        path = self.state / "holds.json"
        path.write_text(json.dumps(store, indent=2) + "\n")
        os.chmod(path, 0o600)

    def evidence_build(self, args: dict, actor: str) -> dict:
        del args
        day = datetime.now(timezone.utc).strftime("%Y%m%d")
        dest = self.evidence / f"LocalDesk-Evidence-{day}.zip"
        files = {}
        for name in ("access-control.md", "acceptable-use.md", "retention.md", "ai-use.md", "change-management.md"):
            path = self.install / "policy" / name
            if path.exists():
                files[f"policies/{name}"] = path.read_text()
        runbook = self.install / "docs" / "incident-runbook.md"
        if runbook.exists():
            files["docs/incident-runbook.md"] = runbook.read_text()
        versions = self.install / "versions.lock"
        if versions.exists():
            files["versions.lock"] = versions.read_text()
        rows = checklist({"identity": "MANUAL", "luks": "MANUAL", "audit": "PASS", "runbook": "PASS", "banner": "PASS"})
        csv_path = self.evidence / "control-checklist.csv"
        write_checklist_csv(rows, csv_path)
        files["control-checklist.csv"] = csv_path.read_text()
        files["built-by.txt"] = actor + "\n"
        return build_evidence_pack(dest, files)

    def logs_tail(self, args: dict, actor: str) -> dict:
        del actor
        service = str(args.get("service", "")).strip()
        if service not in SERVICES:
            raise AgentError("That service is not in the log list.")
        path = self.data / "logs" / f"{service}.log"
        if path.exists():
            lines = path.read_text().splitlines()[-80:]
            return {"service": service, "text": "\n".join(lines)}
        if shutil.which("docker") is None:
            return {"service": service, "text": "No log file is on disk, and Docker is not available."}
        text = self._run(["docker", "compose", "logs", "--tail", "80", service])
        return {"service": service, "text": text or "That service has no log lines yet."}

    def _env(self) -> dict:
        path = self.state / "env"
        found = {}
        if not path.exists():
            return found
        for line in path.read_text().splitlines():
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            found[key] = value.strip().strip('"')
        return found

    def _update_env(self, updates: dict) -> None:
        path = self.state / "env"
        lines = path.read_text().splitlines() if path.exists() else []
        seen = set()
        rewritten = []
        for line in lines:
            key = line.split("=", 1)[0] if "=" in line else ""
            if key in updates:
                rewritten.append(f"{key}={updates[key]}")
                seen.add(key)
            else:
                rewritten.append(line)
        for key, value in updates.items():
            if key not in seen:
                rewritten.append(f"{key}={value}")
        path.write_text("\n".join(rewritten) + "\n")
        os.chmod(path, 0o600)


def verify_assertion(token: str, key: bytes) -> dict:
    import base64
    import hashlib

    try:
        body_b64, sig = token.split(".", 1)
        body = base64.urlsafe_b64decode(body_b64.encode())
    except (ValueError, TypeError) as exc:
        raise AgentError("The directory sign-in could not be read.") from exc
    expect = hmac.new(key, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, sig):
        raise AgentError("The directory sign-in could not be checked.")
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise AgentError("The directory sign-in could not be read.") from exc
    if float(payload.get("exp", 0)) < time.time():
        raise AgentError("The directory sign-in has expired.")
    return payload


def sign_assertion(payload: dict, key: bytes) -> str:
    import base64
    import hashlib

    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    sig = hmac.new(key, body, hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(body).decode() + "." + sig


def _host(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    if len(text) > 253 or any(not (part and all(ch.isalnum() or ch == "-" for ch in part)) for part in text.split(".")):
        raise AgentError("That host name is not allowed.")
    return text


def _memory() -> dict:
    info = {}
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        return info
    for line in meminfo.read_text().splitlines():
        if line.startswith("MemTotal:") or line.startswith("MemAvailable:"):
            key, rest = line.split(":", 1)
            info[key] = int(rest.strip().split()[0]) * 1024
    return info


def exchange(path: Path, payload: dict, timeout: float = 60) -> dict:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    client.connect(str(path))
    client.sendall(json.dumps(payload).encode() + b"\n")
    raw = b""
    while b"\n" not in raw:
        block = client.recv(65536)
        if not block:
            break
        raw += block
    client.close()
    return json.loads(raw.decode() or "{}")
