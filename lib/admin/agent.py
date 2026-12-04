"""Privileged admin agent. Callers name a command. There is no shell string."""

from __future__ import annotations

import fcntl
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from lib.connections import ConnectionBook, ConnectionError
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
    dump_policy,
    load_policy as load_access_policy,
    new_advisories,
    new_breakglass,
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
from lib.compat import expand_groups
from lib.skills import SKILL_APPROVER_GROUP, SkillError, approver_groups as skill_approver_groups
from lib.skills import blocked_for as skill_blocked
from lib.skills import decide as skill_decide
from lib.skills import get_approvers as skill_get_approvers
from lib.skills import history as skill_history
from lib.skills import library as skill_library
from lib.skills import pending_for as skill_pending
from lib.skills import read_notices, reapply_threshold, record_llm_review, rescan_shared, revoke as skill_revoke
from lib.skills import set_approvers as skill_set_approvers
from lib.skills import write_notice
# The scanner helper is also named load_policy. Keep it separate from the access-policy reader.
from lib.skillspector import ScanError, approve_pin, audit_fields, load_policy as load_scanner_policy, merge_review, policy_path_for, scan_text, set_block

ADMIN_GROUP = "Wingman-Admins"
AUDITOR_GROUP = "Wingman-Auditors"
HELPDESK_GROUP = "Wingman-Helpdesk"
ROLE_GROUPS = (ADMIN_GROUP, AUDITOR_GROUP, HELPDESK_GROUP)
SKILL_REVIEW_COMMANDS = frozenset(
    {
        "skills.pending",
        "skills.library",
        "skills.preview",
        "skills.history",
        "skills.notices",
        "skills.approve",
        "skills.reject",
        "skills.changes",
        "skills.approvers.get",
        "skillspector.policy.get",
    }
)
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
        "skills.pending",
        "skills.library",
        "skills.preview",
        "skills.history",
        "skills.notices",
        "skills.approvers.get",
            "connections.catalog",
            "connections.list",
            "copilot.policy",
            "branding.get",
            "skillspector.policy.get",
            "models.library",
            "models.roles",
            "network.status",
            "features.status",
            "catalog.status",
            "memory.policy_get",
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
        "chat.settings_save",
        "memory.policy_save",
        "models.default",
        "holds.place",
        "holds.release",
        "models.install",
        "models.set_role",
        "models.remove",
        "models.update",
        "network.set",
        "network.approve",
        "catalog.refresh",
        "catalog.approve",
        "chat.revoke",
        "chat.revoke_all",
        "chat.disable",
        "chat.enable",
        "updates.apply",
        "updates.import",
        "components.update",
        "components.revert",
        "components.update_all",
        "backups.restore",
        "engine.set",
        "sources.remove",
        "alerts.save",
        "privacy.erase",
        "privacy.purge",
        "account.reset",
        "skills.revoke",
        "skills.approvers.save",
        "connections.save",
        "connections.disconnect",
        "connections.approve",
        "skillspector.policy.save",
        "skillspector.update",
        "skillspector.review",
        "copilot.save",
        "copilot.template",
        "branding.save",
        "features.set",
        "security.lockdown",
        "security.breakglass",
        "security.rotate",
        "security.domain",
        "security.uninstall",
        "security.advanced",
    }
)
SERVICES = (
    "caddy",
    "chat-gate",
    "open-webui",
    "db",
    "ollama",
    "vllm",
    "docling",
    "docling-vlm",
    "ingest",
    "admin",
    "speech",
    "whisper",
    "skillspector",
    "n8n",
)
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


# PrivateTmp hides the host /var/tmp from this process. Image tars are read here.
IMPORT_DIR = "/var/lib/wingman/imports"
_STAMP_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")


def _line_stamp(line: str) -> str:
    match = _STAMP_RE.search(line or "")
    return match.group(1) if match else ""


LONG_JOBS = {
    "models.install",
    "models.update",
    "catalog.refresh",
    "models.test",
    "components.update",
    "components.update_all",
    "components.revert",
    "backups.run",
    "backups.restore",
    "updates.apply",
    "updates.import",
    "features.set",
    "security.lockdown",
    "security.rotate",
    "security.domain",
    "security.uninstall",
}

_JOB = threading.local()


def write_job_file(path: Path, payload: dict) -> None:
    """Replace the job file in one step so a reader never sees a half-written JSON object."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    data = (json.dumps(payload) + "\n").encode()
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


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
            "jobs.get": self.jobs_get,
            "chat.sessions": self.chat_sessions,
            "chat.revoke": self.chat_revoke,
            "chat.revoke_all": self.chat_revoke_all,
            "chat.disable": self.chat_disable,
            "chat.enable": self.chat_enable,
            "chat.settings": self.chat_settings,
            "chat.settings_save": self.chat_settings_save,
            "models.status": self.models_status,
            "models.recommend": self.models_recommend,
            "models.library": self.models_library,
            "models.roles": self.models_roles,
            "models.set_role": self.models_set_role,
            "models.install": self.models_install,
            "models.remove": self.models_remove,
            "models.update": self.models_update,
            "network.status": self.network_status,
            "network.set": self.network_set,
            "network.approve": self.network_approve,
            "catalog.status": self.catalog_status,
            "catalog.refresh": self.catalog_refresh,
            "catalog.approve": self.catalog_approve,
            "models.default": self.models_default,
            "models.test": self.models_test,
            "engine.set": self.engine_set,
            "memory.policy_get": self.memory_policy_get,
            "memory.policy_save": self.memory_policy_save,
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
            "updates.import": self.updates_import,
            "components.check": self.components_check,
            "components.update": self.components_update,
            "components.revert": self.components_revert,
            "components.update_all": self.components_update_all,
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
            "privacy.purge": self.privacy_purge,
            "account.reset": self.account_reset,
            "skills.pending": self.skills_pending,
            "skills.library": self.skills_library,
            "skills.preview": self.skills_preview,
            "skills.history": self.skills_history,
            "skills.notices": self.skills_notices,
            "skills.approve": self.skills_approve,
            "skills.reject": self.skills_reject,
            "skills.changes": self.skills_changes,
            "skills.revoke": self.skills_revoke,
            "skills.approvers.get": self.skills_approvers_get,
            "skills.approvers.save": self.skills_approvers_save,
            "connections.catalog": self.connections_catalog,
            "connections.list": self.connections_list,
            "connections.save": self.connections_save,
            "connections.disconnect": self.connections_disconnect,
            "connections.plan": self.connections_plan,
            "connections.approve": self.connections_approve,
            "skillspector.policy.get": self.skillspector_policy_get,
            "skillspector.policy.save": self.skillspector_policy_save,
            "skillspector.update": self.skillspector_update,
            "skillspector.review": self.skillspector_review,
            "copilot.policy": self.copilot_policy,
            "copilot.save": self.copilot_save,
            "copilot.template": self.copilot_template,
            "branding.get": self.branding_get,
            "branding.save": self.branding_save,
            "logs.tail": self.logs_tail,
            "features.status": self.features_status,
            "features.set": self.features_set,
            "features.speech_test": self.features_speech_test,
            "network.hosts": self.network_hosts,
            "access.invite": self.access_invite,
            "access.group": self.access_group,
            "access.grant": self.access_grant,
            "access.snapshot": self.access_snapshot,
            "security.lockdown": self.security_lockdown,
            "security.breakglass": self.security_breakglass,
            "security.rotate": self.security_rotate,
            "security.domain": self.security_domain,
            "security.uninstall": self.security_uninstall,
            "security.advanced": self.security_advanced,
            "settings.advanced": self.settings_advanced,
            "updates.advanced": self.updates_advanced,
            "sources.sync": self.sources_sync,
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
        if command == "sessions.list":
            args = dict(args)
            args["session"] = session or ""
        actor = self._actor(session)
        self._allow(session, command)
        if command in REAUTH:
            self._reauth(args, actor)
        if self.execute and command in LONG_JOBS:
            return self._start_job(command, args, actor)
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
                threading.Thread(target=self._speak, args=(conn,), daemon=True).start()
        finally:
            server.close()
            if path.exists():
                path.unlink()

    def _speak(self, conn: socket.socket) -> None:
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
        groups = expand_groups(record.get("groups") or [])
        if not (groups & set(ROLE_GROUPS) or self._is_skill_approver(record.get("upn", ""))):
            raise AgentError("This console is for Wingman admins, auditors, helpdesk, or a skill approver.")
        if not record.get("mfa"):
            raise AgentError("Multi-factor authentication is required.")
        return record["upn"]

    def _allow(self, session: str | None, command: str) -> None:
        record = self._sessions().get(session or "") or {}
        groups = expand_groups(record.get("groups") or [])
        if ADMIN_GROUP in groups:
            return
        allowed: set[str] = set()
        if HELPDESK_GROUP in groups:
            allowed |= set(HELPDESK_COMMANDS)
        elif groups & set(ROLE_GROUPS):
            allowed |= set(READ_COMMANDS)
        if self._is_skill_approver(str(record.get("upn") or "")):
            allowed |= set(SKILL_REVIEW_COMMANDS)
        if command not in allowed:
            raise AgentError("That action is not available for this role.")

    def _is_skill_approver(self, email: str) -> bool:
        return bool(skill_approver_groups(self._skills_path(), email))

    def _skills_path(self) -> Path:
        return self.state / "runtime" / "skills.json"

    def _skill_call(self, action):
        try:
            return action()
        except SkillError as exc:
            raise AgentError(str(exc)) from exc

    def _reauth(self, args: dict, actor: str) -> None:
        from lib.security.controls import fresh_totp_failure

        failure = fresh_totp_failure(
            self._totp_secret(actor),
            str(args.get("totp") or ""),
            self.state / "secrets" / "totp-used.json",
            actor,
        )
        if failure:
            raise AgentError(failure)

    def _require_downloads(self, actor: str) -> None:
        from lib.network import download_refusal

        reason = download_refusal(self.state)
        if reason:
            self._audit("model.download.refused", {"reason": reason}, actor or "wingman")
            raise AgentError(reason)

    def _totp_secret(self, actor: str) -> str:
        folder = self.state / "secrets" / "totp"
        personal = folder / f"{actor}.totp"
        if personal.is_file():
            return personal.read_text().strip()
        enrolled = folder / actor.strip().lower().replace("/", "_")
        if enrolled.is_file():
            return enrolled.read_text().strip()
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
        self._update_sessions(lambda current: current.clear() or current.update(rows))

    def _update_sessions(self, change) -> None:
        path = self.state / "admin-sessions.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                handle.seek(0)
                try:
                    data = json.loads(handle.read() or "{}")
                except json.JSONDecodeError:
                    data = {}
                if not isinstance(data, dict):
                    data = {}
                change(data)
                text = json.dumps(data, indent=2) + "\n"
                handle.seek(0)
                handle.truncate()
                handle.write(text)
                handle.flush()
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _confirm(self, args: dict, expected: str) -> None:
        if args.get("confirm") != expected:
            raise AgentError(f"Type {expected} to confirm.")

    def _catalog(self, name: str) -> str:
        found = find_candidate(name)
        if found is None:
            known = ", ".join(sorted(item.id for item in CATALOG)[:8])
            raise AgentError(f"That model is not in the Wingman catalog. Examples: {known}")
        return found.id

    def _run(self, argv: list[str], **_kwargs) -> str:
        if any(not isinstance(part, str) for part in argv):
            raise AgentError("The command was refused.")
        # ComponentBook passes capture_output= to whatever runner it was given.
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
        if self._totp_replayed(upn, code):
            self._audit("auth.fail", {"actor": upn, "outcome": "mfa-replay"}, upn)
            raise AgentError("That authenticator code was not accepted.")
        return self._issue(upn, [ADMIN_GROUP], True)

    def _totp_replayed(self, upn: str, code: str) -> bool:
        step = int(time.time()) // 30
        path = self.state / "secrets" / "totp-replay.json"
        data: dict = {}
        if path.is_file():
            try:
                loaded = json.loads(path.read_text() or "{}")
                if isinstance(loaded, dict):
                    data = loaded
            except (OSError, json.JSONDecodeError):
                data = {}
        used = [str(item) for item in data.get("used") or []]
        mark = f"{upn}:{step}:{code}"
        if mark in used:
            return True
        used.append(mark)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"used": used[-64:]}) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return False

    def _login_assertion(self, token: str) -> dict:
        key_path = self.state / "secrets" / "admin-oidc.key"
        if not key_path.exists():
            raise AgentError("Directory sign-in is not configured on this server.")
        payload = verify_assertion(token, key_path.read_bytes())
        groups = expand_groups([str(item) for item in payload.get("groups") or []])
        amr = [str(item).lower() for item in payload.get("amr") or []]
        upn = str(payload.get("upn", "")).strip().lower()
        if not groups & set(ROLE_GROUPS):
            if upn and self._is_skill_approver(upn):
                groups.add(SKILL_APPROVER_GROUP)
            else:
                self._audit("auth.fail", {"actor": upn, "outcome": "not-admin"}, upn or "unknown")
                raise AgentError("This console is for Wingman admins, auditors, helpdesk, or a skill approver.")
        if "mfa" not in amr:
            self._audit("auth.fail", {"actor": upn, "outcome": "mfa-required"}, upn or "unknown")
            raise AgentError("Multi-factor authentication is required.")
        if not upn:
            raise AgentError("The directory sign-in did not name a person.")
        return self._issue(upn, sorted(groups), True)

    def _issue(self, upn: str, groups: list[str], mfa: bool) -> dict:
        session = os.urandom(24).hex()
        expires = datetime.now(timezone.utc).timestamp() + 8 * 3600
        record = {
            "upn": upn,
            "groups": groups,
            "mfa": mfa,
            "handle": os.urandom(4).hex(),
            "expires": datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

        def change(rows: dict) -> None:
            rows[session] = record

        self._update_sessions(change)
        self._audit("auth.login", {"actor": upn, "outcome": "ok", "mfa": mfa}, upn)
        return {"session": session, "upn": upn, "groups": groups}

    def auth_logout(self, args: dict, actor: str) -> dict:
        session_id = str(args.get("id", "")).strip()

        def change(rows: dict) -> None:
            rows.pop(session_id, None)

        self._update_sessions(change)
        return {"upn": actor, "note": "Sign-in ended on this console."}

    def auth_who(self, args: dict, actor: str) -> dict:
        del args
        groups: list[str] = []
        for row in self._sessions().values():
            if row.get("upn") == actor:
                groups = list(row.get("groups") or [])
        return {"upn": actor, "groups": sorted(expand_groups(groups))}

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
            "av_detection": self._recent_quarantine(),
        }
        days = cert_days_left(self._cert_expiry(), datetime.now(timezone.utc))
        if days is not None:
            metrics["cert_days"] = days
        self._backup_metrics(metrics)
        from lib.catalog_feed import catalog_age_days, catalog_banner, load_catalog_state
        from lib.network import status as network_status

        network = network_status(self.state)
        catalog_state = load_catalog_state(self.state)
        metrics["catalog_mismatch"] = any(
            isinstance(row, dict) and row.get("label") == "catalog-mismatch" for row in (catalog_state.get("alerts") or [])
        )
        metrics["blocked_outbound"] = int(network.get("blocked_count") or 0)
        alerts = alerts_for(metrics)
        self._deliver_labels(alerts)
        from lib.setup import code_runner_health

        return {
            "services": services,
            "code_runner": code_runner_health(),
            "cpu_load": list(os.getloadavg()) if hasattr(os, "getloadavg") else [],
            "memory": memory,
            "disk": {"used": disk.used, "total": disk.total},
            "gpu": gpu,
            "alerts": alerts,
            "signatures": sig,
            "network": network,
            "catalog": {
                "revision": catalog_state.get("revision") or 1,
                "refreshed": catalog_state.get("refreshed") or "",
                "age_days": catalog_age_days(self.state),
                "banner": (
                    f"Catalog refresh is off while air-gapped (revision {int(catalog_state.get('revision') or 1)})."
                    if network.get("mode") == "airgap"
                    else catalog_banner(int(catalog_state.get("revision") or 1), str(catalog_state.get("refreshed") or ""))
                ),
            },
            "blocked_outbound": list(network.get("blocked") or []),
        }

    def _compose_up(self, *args: str) -> list[str]:
        """compose up, after the external egress network exists."""
        from lib.setup import ensure_egress_network

        ensure_egress_network(lambda *_args, **_kwargs: None)
        return self._compose_argv("up", *args)

    def _compose_argv(self, *args: str) -> list[str]:
        """Talk to the installer's compose project. The agent does not run in that directory."""
        command = ["docker", "compose"]
        env = self.state / "env"
        if env.is_file():
            command.extend(["--env-file", str(env)])
        command.extend(
            [
                "--project-directory",
                str(self.install / "compose"),
                "-f",
                str(self.install / "compose" / "docker-compose.yml"),
            ]
        )
        gpu = self.state / "gpu.yml"
        if gpu.is_file():
            command.extend(["-f", str(gpu)])
        params = self.state / "docling-params.yml"
        if params.is_file():
            command.extend(["-f", str(params)])
        vlm = self.state / "docling-vlm.yml"
        if vlm.is_file():
            command.extend(["-f", str(vlm)])
        memory = self.state / "memory-mount.yml"
        if memory.is_file():
            command.extend(["-f", str(memory)])
        if str(self._env().get("MS365_DRAFTS", "")).lower() == "true":
            command.extend(["-f", str(self.install / "compose" / "ms365-drafts.yml")])
        command.extend(args)
        return command

    def _compose_rows(self, text: str) -> list[dict]:
        body = (text or "").strip()
        if not body:
            return []
        if body.startswith("["):
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                return []
            return [row for row in payload if isinstance(row, dict)] if isinstance(payload, list) else []
        rows = []
        for line in body.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                rows.append(row)
        return rows

    def _services(self) -> list[dict]:
        if shutil.which("docker") is None:
            return [{"name": name, "state": "unknown", "detail": "Docker is not on this server."} for name in SERVICES]
        text = self._run(self._compose_argv("ps", "--format", "json"))
        found = {}
        for row in self._compose_rows(text):
            service = str(row.get("Service") or "")
            if not service:
                name = str(row.get("Name") or "")
                service = name.split("-")[-2] if name.count("-") >= 2 else name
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
        keys = ("WINGMAN_QUARANTINE", "WINGMAN_AUDIT_DIR", "WINGMAN_CLAMSCAN", "WINGMAN_USE_CLAMSCAN", "CLAMD_HOST", "CLAMD_REQUIRED")
        previous = {key: os.environ.get(key) for key in keys}
        os.environ["WINGMAN_QUARANTINE"] = str(self.quarantine)
        os.environ["WINGMAN_AUDIT_DIR"] = str(self.audit)
        os.environ["WINGMAN_CLAMSCAN"] = "auto"
        os.environ["WINGMAN_USE_CLAMSCAN"] = "1"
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
        return {"policy": load_access_policy(text), "yaml": text}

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
            dump_policy(
                {"users_group": "Wingman-Users", "admins_group": "Wingman-Admins", "knowledge": mapped}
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
        policy = load_access_policy((self.state / "access.yaml").read_text() if (self.state / "access.yaml").exists() else "knowledge: {}\n")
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

    def _start_job(self, command: str, args: dict, actor: str) -> dict:
        job_id = os.urandom(8).hex()
        folder = self.state / "runtime" / "jobs"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{job_id}.json"

        def write(payload: dict) -> None:
            write_job_file(path, payload)

        write({"id": job_id, "command": command, "state": "running", "phase": "queued"})

        def work() -> None:
            _JOB.path = path
            _JOB.id = job_id
            _JOB.command = command
            try:
                result = self._commands[command](args, actor)
                write({"id": job_id, "command": command, "state": "done", "phase": "on", "result": result})
            except AgentError as exc:
                write({"id": job_id, "command": command, "state": "error", "error": str(exc)})
            except Exception as exc:
                write({"id": job_id, "command": command, "state": "error", "error": str(exc)})
            finally:
                _JOB.path = None

        threading.Thread(target=work, name=f"wingman-job-{job_id[:8]}", daemon=True).start()
        return {"job_id": job_id, "state": "running"}

    def jobs_get(self, args: dict, actor: str) -> dict:
        del actor
        job_id = str(args.get("id") or "").strip()
        if not job_id or "/" in job_id or ".." in job_id:
            raise AgentError("That job was not found.")
        path = self.state / "runtime" / "jobs" / f"{job_id}.json"
        if not path.is_file():
            raise AgentError("That job was not found.")
        try:
            payload = json.loads(path.read_text() or "{}")
        except json.JSONDecodeError as exc:
            raise AgentError("That job record is unreadable.") from exc
        return payload if isinstance(payload, dict) else {"id": job_id, "state": "error", "error": "That job record is unreadable."}

    def sessions_list(self, args: dict, actor: str) -> dict:
        del actor
        rows = []
        for key, row in self._sessions().items():
            handle = str(row.get("handle") or "")
            if not handle or handle == key:
                continue
            current_id = str(args.get("session") or "")
            rows.append({"id": handle, "upn": row.get("upn"), "expires": row.get("expires"), "current": key == current_id})
        return {"sessions": rows}

    def _session_key(self, handle: str) -> str:
        for key, row in self._sessions().items():
            if str(row.get("handle") or "") == handle:
                return key
        return ""

    def sessions_revoke(self, args: dict, actor: str) -> dict:
        del actor
        handle = str(args.get("id", "")).strip()
        self._confirm(args, handle)
        session_id = self._session_key(handle)
        if not session_id:
            raise AgentError("That session is not active.")
        upn = self._sessions()[session_id].get("upn")

        def change(rows: dict) -> None:
            rows.pop(session_id, None)

        self._update_sessions(change)
        return {"revoked": handle, "upn": upn}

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
            "note": "This is the Wingman record. Message text stays in Postgres and is not included in this export. A deletion request removes those rows when this agent is allowed to run SQL.",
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
        statement = ""
        deleted = False
        try:
            from lib.security.accounts import require_email
            from lib.security.chats import DELETE_ONE, holds_value

            require_email(email)
            variables = {"wingman_email": email, "wingman_holds": holds_value(holds)}
            statement = DELETE_ONE
            if self.execute:
                self._psql(statement, variables)
                deleted = True
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        if deleted:
            note = "Postgres chat rows for this person were deleted, including chats still inside the retention window."
        else:
            note = "Postgres chat rows for this person were not deleted because this process is not allowed to run SQL."
        return {
            "email": email,
            "revoked": revoked.get("count", 0),
            "removed": removed,
            "deleted": deleted,
            "note": note,
        }

    def privacy_purge(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "PURGE")
        days = str(self._env().get("WINGMAN_CHAT_RETENTION_DAYS", "365"))
        holds = self._hold_keys()
        if days == "never":
            return {
                "deleted": False,
                "holds": sorted(holds),
                "note": "Retention is set to never, so no chat was deleted.",
            }
        if not days.isdigit():
            raise AgentError("Chat retention is not a number of days.")
        try:
            from lib.security.chats import DELETE_OLD, holds_value

            variables = {
                "wingman_holds": holds_value(holds),
                "wingman_cutoff": str(int(time.time()) - int(days) * 86400),
            }
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        if not self.execute:
            return {
                "deleted": False,
                "holds": sorted(holds),
                "statement": DELETE_OLD,
                "cutoff": variables["wingman_cutoff"],
                "note": "The retention delete was not run.",
            }
        self._psql(DELETE_OLD, variables)
        return {
            "deleted": True,
            "holds": sorted(holds),
            "note": "Chats older than the retention window were deleted, except held people and chats.",
        }

    def account_reset(self, args: dict, actor: str) -> dict:
        from lib.security.accounts import ENTRA_NOTE, classify, require_email

        try:
            email = require_email(str(args.get("email") or ""))
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        self._confirm(args, email)
        local = {self._credentials().get("email", "").strip().lower()}
        kind = classify(email, self._auth_mode(), local)
        if kind == "entra":
            self._revoke_person(email, actor, "Password reset directed to Entra")
            return {"email": email, "kind": "entra", "changed": False, "note": ENTRA_NOTE}
        if kind == "ldap":
            return self._ldap_reset(email, actor)
        return self._local_reset(email, actor)

    def _auth_mode(self) -> str:
        env = self._env()
        if str(env.get("ENABLE_LDAP", "")).lower() == "true":
            return "ldap"
        if str(env.get("ENABLE_OAUTH_SIGNUP", "")).lower() == "true":
            return "entra"
        path = self.state / "answers.json"
        if path.is_file():
            try:
                mode = str(json.loads(path.read_text()).get("auth") or "").lower()
            except json.JSONDecodeError:
                mode = ""
            if mode in {"ldap", "entra"}:
                return mode
        return "local"

    def _hold_keys(self) -> set[str]:
        path = self.state / "holds.json"
        if not path.is_file():
            return set()
        try:
            payload = json.loads(path.read_text() or "{}")
        except json.JSONDecodeError:
            return set()
        return {str(key) for key in (payload.get("holds") or {})}

    def _completed(self, argv: list[str], *, stdin: str | None = None, env: dict | None = None):
        if any(not isinstance(part, str) for part in argv):
            raise AgentError("The command was refused.")
        kwargs = {"capture_output": True, "text": True, "check": False}
        if stdin is not None:
            kwargs["input"] = stdin
        if env is not None:
            kwargs["env"] = env
        completed = self.runner(argv, **kwargs)
        if isinstance(completed, str):
            return subprocess.CompletedProcess(argv, 0, completed, "")
        return completed

    def _psql(self, sql: str, variables: dict) -> str:
        from lib.security.chats import psql_script

        try:
            tail, script = psql_script(sql, variables)
            argv = self._compose_argv("exec", "-T", "db", *tail)
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        completed = self._completed(argv, stdin=script)
        if getattr(completed, "returncode", 0):
            raise AgentError("The database refused the chat deletion.")
        return (getattr(completed, "stdout", "") or "").strip()

    def _temp_secret(self, text: str) -> Path:
        import tempfile

        folder = self.state / "secrets"
        folder.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=folder, delete=False)
        try:
            handle.write(text)
            handle.flush()
            os.chmod(handle.name, 0o600)
        finally:
            handle.close()
        return Path(handle.name)

    def _write_user_secret(self, email: str, password: str, totp_secret: str) -> None:
        safe = email.strip().lower().replace("/", "_")
        folder = self.state / "secrets" / "totp"
        folder.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(folder, 0o700)
        except OSError:
            pass
        for name in (safe, f"{safe}.totp"):
            path = folder / name
            path.write_text(totp_secret + "\n")
            os.chmod(path, 0o600)
        passwords = self.state / "secrets" / "passwords"
        passwords.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(passwords, 0o700)
        except OSError:
            pass
        secret = passwords / safe
        secret.write_text(password + "\n")
        os.chmod(secret, 0o600)
        admin = self._credentials().get("email", "").strip().lower()
        if email == admin:
            creds = self.state / "admin-credentials"
            creds.write_text(f"email={admin}\npassword={password}\n")
            os.chmod(creds, 0o600)
            for name, value in (("breakglass.password", password), ("breakglass.totp", totp_secret)):
                path = self.state / "secrets" / name
                path.write_text(value + "\n")
                os.chmod(path, 0o600)
            if (self.state / "env").is_file():
                self._update_env({"WEBUI_ADMIN_PASSWORD": password})

    def _revoke_person(self, email: str, actor: str, reason: str) -> None:
        self._session_call(lambda: self._book().revoke_user(email, actor=actor, reason=reason, now=datetime.now(timezone.utc)))
        def change(rows: dict) -> None:
            for key in [key for key, row in rows.items() if str(row.get("upn") or "").lower() == email]:
                rows.pop(key, None)

        self._update_sessions(change)

    def _local_reset(self, email: str, actor: str) -> dict:
        creds = new_breakglass()
        if self.execute:
            self._push_chat_password(email, creds["password"])
        self._write_user_secret(email, creds["password"], creds["totp_secret"])
        self._revoke_person(email, actor, "Local password and authenticator reset")
        chat = "The chat service accepted a new local password." if self.execute else "The chat service was not called."
        admin = self._credentials().get("email", "").strip().lower()
        if email == admin:
            note = (
                "The emergency admin password and authenticator on this console were reset. "
                "Share the one-time password and authenticator secret once. " + chat
            )
        else:
            note = "A one-time password and authenticator secret were created for this local account. Share them once. " + chat
        return {
            "email": email,
            "kind": "local",
            "changed": True,
            "password": creds["password"],
            "totp_secret": creds["totp_secret"],
            "note": note,
        }

    def _push_chat_password(self, email: str, password: str) -> str:
        if not self.execute:
            return "The chat service was not called."
        hook = getattr(self, "chat_password", None)
        if hook is not None:
            try:
                return str(hook(email, password))
            except AgentError:
                raise
            except Exception:
                raise AgentError("The chat service was not updated.") from None
        try:
            from lib.webui import WebUI, push_user_password

            env = self._env()
            client = WebUI("http://127.0.0.1", env.get("WEBUI_ADMIN_EMAIL", ""), env.get("WEBUI_ADMIN_PASSWORD", ""))
            client.signin()
            return push_user_password(client, email, password, env=self._env())
        except AgentError:
            raise
        except Exception as exc:
            if password and password in str(exc):
                raise AgentError("The chat service was not updated.") from None
            raise AgentError("The chat service was not updated.") from None

    def _ldap_reset(self, email: str, actor: str) -> dict:
        from lib.security.accounts import first_dn, interpret_ldap_reset, ldap_password_plan
        from lib.security.directory import ldap_plan

        env = self._env()
        if not env.get("LDAP_SERVER_HOST") or not env.get("LDAP_APP_DN"):
            raise AgentError("LDAP is not configured.")
        if not self.execute:
            plan = ldap_password_plan(env, "DN-LOOKED-UP-WHEN-RUN")
            return {
                "email": email,
                "kind": "ldap",
                "changed": False,
                "argv": plan["argv"],
                "note": "The directory was not contacted. This agent is not allowed to change a directory password.",
            }
        bind = str(env.get("LDAP_APP_PASSWORD") or "")
        new_password = new_breakglass()["password"]
        bind_path = self._temp_secret(bind)
        new_path = self._temp_secret(new_password)
        try:
            search = ldap_plan(env, email)
            argv = [str(bind_path) if part == "{password_file}" else part for part in search["argv"]]
            self._refuse_secret_argv(argv, [bind, new_password])
            found = self._completed(argv)
            outcome = interpret_ldap_reset(getattr(found, "returncode", 1), getattr(found, "stderr", "") or "")
            if outcome == "refused":
                return self._ldap_refused(email, actor)
            if outcome != "changed":
                raise AgentError("The directory could not be reached.")
            dn = first_dn(getattr(found, "stdout", "") or "")
            if not dn:
                raise AgentError("The directory has no account for this person.")
            change = ldap_password_plan(env, dn)
            argv = [
                str(bind_path) if part == "{bind_file}" else str(new_path) if part == "{new_file}" else part
                for part in change["argv"]
            ]
            self._refuse_secret_argv(argv, [bind, new_password])
            done = self._completed(argv)
            outcome = interpret_ldap_reset(getattr(done, "returncode", 1), getattr(done, "stderr", "") or "")
            if outcome == "changed":
                totp = self._rotate_totp(email)
                self._revoke_person(email, actor, "LDAP password and Wingman authenticator reset")
                return {
                    "email": email,
                    "kind": "ldap",
                    "changed": True,
                    "password": new_password,
                    "totp_secret": totp,
                    "note": "The directory accepted the new password. The Wingman authenticator was reset. Share both once.",
                }
            if outcome == "refused":
                return self._ldap_refused(email, actor)
            raise AgentError("The directory could not be reached.")
        finally:
            bind_path.unlink(missing_ok=True)
            new_path.unlink(missing_ok=True)

    def _ldap_refused(self, email: str, actor: str) -> dict:
        totp = self._rotate_totp(email)
        self._revoke_person(email, actor, "LDAP password change was not permitted")
        return {
            "email": email,
            "kind": "ldap",
            "changed": False,
            "totp_secret": totp,
            "note": "The directory did not permit a password change. The Wingman authenticator was reset.",
        }

    def _rotate_totp(self, email: str) -> str:
        secret = new_breakglass()["totp_secret"]
        safe = email.strip().lower().replace("/", "_")
        folder = self.state / "secrets" / "totp"
        folder.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(folder, 0o700)
        except OSError:
            pass
        for name in (safe, f"{safe}.totp"):
            path = folder / name
            path.write_text(secret + "\n")
            os.chmod(path, 0o600)
        return secret

    def _refuse_secret_argv(self, argv: list[str], secrets: list[str]) -> None:
        for secret in secrets:
            if secret and secret in argv:
                raise AgentError("The password was about to be placed on the command line.")

    def _actor_groups(self, actor: str) -> set[str]:
        found: set[str] = set()
        for row in self._sessions().values():
            if row.get("upn") == actor:
                found = set(row.get("groups") or [])
        return expand_groups(found)

    def _skill_notice(self, view: dict, message: str) -> None:
        write_notice(self.state / "runtime" / "skill-notifications.jsonl", list(view.get("notify") or []), view["id"], message)

    def skills_pending(self, args: dict, actor: str) -> dict:
        del args
        groups = self._actor_groups(actor)
        sees_all = bool(groups & {ADMIN_GROUP, AUDITOR_GROUP})
        groups_for_actor = skill_approver_groups(self._skills_path(), actor)
        rows = self._skill_call(
            lambda: skill_pending(
                self._skills_path(),
                is_admin=sees_all,
                approver_groups_for_actor=groups_for_actor,
            )
        )
        blocked = self._skill_call(
            lambda: skill_blocked(
                self._skills_path(),
                is_admin=sees_all,
                approver_groups_for_actor=groups_for_actor,
            )
        )
        return {"skills": rows, "blocked": blocked}

    def skills_library(self, args: dict, actor: str) -> dict:
        del args
        groups = self._actor_groups(actor)
        sees_all = bool(groups & {ADMIN_GROUP, AUDITOR_GROUP})
        return {
            "skills": skill_library(
                self._skills_path(),
                is_admin=sees_all,
                groups=skill_approver_groups(self._skills_path(), actor),
            )
        }

    def skills_preview(self, args: dict, actor: str) -> dict:
        skill_id = str(args.get("id") or "")
        queued = self.skills_pending({}, actor)
        for row in queued["skills"] + queued["blocked"] + self.skills_library({}, actor)["skills"]:
            if row["id"] == skill_id:
                return row
        raise AgentError("That skill is not in the queue or the shared library.")

    def skills_history(self, args: dict, actor: str) -> dict:
        del actor
        return self._skill_call(lambda: skill_history(self._skills_path(), str(args.get("id") or "")))

    def skills_notices(self, args: dict, actor: str) -> dict:
        del args, actor
        return {"notices": read_notices(self.state / "runtime" / "skill-notifications.jsonl")}

    def skills_approve(self, args: dict, actor: str) -> dict:
        return self._skill_decision(args, actor, "approve")

    def skills_reject(self, args: dict, actor: str) -> dict:
        return self._skill_decision(args, actor, "reject")

    def skills_changes(self, args: dict, actor: str) -> dict:
        return self._skill_decision(args, actor, "changes")

    def _skill_decision(self, args: dict, actor: str, action: str) -> dict:
        groups = self._actor_groups(actor)
        result = self._skill_call(
            lambda: skill_decide(
                self._skills_path(),
                str(args.get("id") or ""),
                action,
                actor,
                str(args.get("reason") or ""),
                is_admin=ADMIN_GROUP in groups,
                approver_groups_for_actor=skill_approver_groups(self._skills_path(), actor),
            )
        )
        self._skill_notice(result, f"Skill {result['id']} was marked {action}.")
        return result

    def skills_revoke(self, args: dict, actor: str) -> dict:
        reason = str(args.get("reason") or "")
        result = self._skill_call(lambda: skill_revoke(self._skills_path(), str(args.get("id") or ""), actor, reason))
        self._skill_notice(result, f"Skill {result['id']} was unshared.")
        return result

    def skills_approvers_get(self, args: dict, actor: str) -> dict:
        del args, actor
        return {"approvers": skill_get_approvers(self._skills_path())}

    def skills_approvers_save(self, args: dict, actor: str) -> dict:
        del actor
        group = str(args.get("group") or "")
        self._confirm(args, group)
        emails = args.get("emails") or []
        if isinstance(emails, str):
            emails = [part.strip() for part in emails.split(",") if part.strip()]
        if not isinstance(emails, list):
            raise AgentError("Name the approver email addresses.")
        return self._skill_call(lambda: skill_set_approvers(self._skills_path(), group, [str(item) for item in emails]))

    def _sync_session_env(self, saved: dict) -> None:
        path = self.state / "env"
        if not path.exists():
            return
        replacements = {
            "JWT_EXPIRES_IN": f"{saved['session_hours']}h",
            "WINGMAN_SESSION_HOURS": str(saved["session_hours"]),
            "WINGMAN_IDLE_MINUTES": str(saved["idle_minutes"]),
            "WINGMAN_GRACE_MINUTES": str(saved["grace_minutes"]),
            "WINGMAN_REFRESH_MINUTES": "15",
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
        from lib.access import default_chat_group

        from lib.catalog_feed import catalog_banner, load_catalog_state, update_flags
        from lib.models import MODEL_CATALOG, ROLES, alias_for, us_company
        from lib.network import effective_mode, load_state

        from lib.models import detect_hardware, parse_flag

        try:
            us_only = parse_flag(env.get("WINGMAN_US_ONLY"))
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        roles = {}
        for role in ROLES:
            roles[role] = {
                "alias": env.get(f"WINGMAN_ALIAS_{role.upper()}") or alias_for(role),
                "model": env.get(f"WINGMAN_ROLE_{role.upper()}") or "",
            }
        try:
            hardware = detect_hardware()
        except Exception:
            hardware = None
        installed = self._installed_models()
        options = []
        for item in MODEL_CATALOG:
            if us_only and not us_company(item):
                continue
            if hardware is None:
                fits = True
            else:
                from lib.models import _model_fits_machine

                fits = _model_fits_machine(item, hardware)
            present = item.id in installed or bool(item.ollama_tag and item.ollama_tag in installed)
            options.append(
                {
                    "id": item.id,
                    "roles": list(item.roles),
                    "fits": fits,
                    "downloaded": present,
                    "maker": item.maker,
                    "country": item.hq_country,
                }
            )
        catalog = [row["id"] for row in options]
        feed = load_catalog_state(self.state)
        network_mode = effective_mode(load_state(self.state))
        flags = update_flags(self.state, mode=network_mode)
        return {
            "engine": env.get("WINGMAN_ENGINE", "ollama"),
            "model": env.get("WINGMAN_MODEL", ""),
            "catalog": catalog,
            "options": options,
            "quant": env.get("VLLM_QUANTIZATION", "awq"),
            "swap": self._swap_status(),
            "default_group": default_chat_group(env),
            "us_only": us_only,
            "roles": roles,
            "catalog_revision": int(feed.get("revision") or 1),
            "catalog_refreshed": str(feed.get("refreshed") or ""),
            "catalog_banner": catalog_banner(int(feed.get("revision") or 1), str(feed.get("refreshed") or "")),
            "pending": [row.get("id") for row in (feed.get("pending") or []) if isinstance(row, dict)],
            "updates": flags,
        }

    def _installed_models(self) -> set[str]:
        if not self.execute:
            return set()
        names: set[str] = set()
        text, code = self._checked(self._compose_argv("exec", "-T", "ollama", "ollama", "list"))
        if code in (0, None):
            for line in text.splitlines()[1:]:
                token = line.split()
                if token:
                    names.add(token[0])
        probe, probe_code = self._checked(self._compose_argv("exec", "-T", "vllm", "python", "-c", "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/v1/models', timeout=4).read().decode())"))
        if probe_code in (0, None) and (probe.startswith("{") or probe.startswith("[")):
            try:
                payload = json.loads(probe[probe.find("{") if "{" in probe else probe.find("[") :])
            except json.JSONDecodeError:
                payload = {}
            rows = payload.get("data", payload if isinstance(payload, list) else [])
            for row in rows if isinstance(rows, list) else []:
                if isinstance(row, dict) and row.get("id"):
                    names.add(str(row["id"]))
        return names

    def models_library(self, args: dict, actor: str) -> dict:
        del actor
        from lib.catalog_feed import update_flags
        from lib.models import library_rows
        from lib.network import effective_mode, load_state

        from lib.models import parse_flag

        downloaded = args.get("downloaded") or []
        if isinstance(downloaded, str):
            downloaded = [part.strip() for part in downloaded.split(",") if part.strip()]
        present = set(str(item) for item in downloaded) | self._installed_models()
        try:
            us_only = parse_flag(self._env().get("WINGMAN_US_ONLY")) or bool(args.get("us_only"))
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        rows = library_rows(
            downloaded=present,
            engine=str(args.get("engine") or ""),
            quant=str(args.get("quant") or ""),
            licence=str(args.get("licence") or args.get("license") or ""),
            max_gb=float(args["max_gb"]) if args.get("max_gb") not in (None, "") else None,
            min_context=int(args.get("min_context") or 0),
            origin=str(args.get("origin") or ""),
            country=str(args.get("country") or ""),
            company=str(args.get("company") or ""),
            role=str(args.get("role") or ""),
            us_only=us_only,
            fit_gb=float(args["fit"]) if args.get("fit") not in (None, "") else None,
            updates={key for key, ready in update_flags(self.state, mode=effective_mode(load_state(self.state))).items() if ready},
        )
        return {"models": rows}

    def _require_origin(self, name: str) -> None:
        from lib.models import OriginError, ensure_allowed

        try:
            from lib.models import parse_flag

            ensure_allowed(name, us_only=parse_flag(self._env().get("WINGMAN_US_ONLY")))
        except (OriginError, ValueError) as exc:
            raise AgentError(str(exc)) from exc

    def models_roles(self, args: dict, actor: str) -> dict:
        del args
        status = self.models_status({}, actor)
        return {"us_only": status["us_only"], "roles": status["roles"]}

    def models_set_role(self, args: dict, actor: str) -> dict:
        from lib.models import (
            ROLES,
            alias_for,
            assign_role,
            parse_flag,
            save_role_assignment,
        )

        role = str(args.get("role") or "")
        if role not in ROLES:
            raise AgentError("Unknown role.")
        name = self._catalog(str(args.get("name") or ""))
        self._require_origin(name)
        env = self._env()
        us_only = parse_flag(env.get("WINGMAN_US_ONLY"))
        current = {item: env.get(f"WINGMAN_ROLE_{item.upper()}", "") for item in ROLES}
        try:
            updated = assign_role(current, role, name, us_only=us_only)
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        self._confirm(args, updated[role])
        from lib.cli import _ollama_pull_in_use
        from lib.models import find_candidate, hf_snapshot_ready
        from lib.render_env import pin_embed

        chosen = find_candidate(updated[role])
        already_installed = bool(
            chosen
            and (
                (chosen.ollama_tag and _ollama_pull_in_use(env, pin_embed(chosen.ollama_tag)))
                or (not chosen.ollama_tag and hf_snapshot_ready(chosen))
            )
        )
        if not already_installed:
            self._require_downloads(actor)
        if self.execute:
            import subprocess

            from lib.cli import fetch_role_model
            from lib.models import DigestError

            print(f"Downloading {updated[role]} before saving the {role} role.")
            try:
                fetch_role_model(env, updated[role], self.state / "env")
            except SystemExit as exc:
                raise AgentError(f"{updated[role]} was not saved. {exc}") from exc
            except subprocess.CalledProcessError as exc:
                raise AgentError(f"{updated[role]} was not saved. The download failed: {exc}") from exc
            except OSError as exc:
                raise AgentError(f"{updated[role]} was not saved. The download could not be started: {exc}") from exc
            except DigestError as exc:
                raise AgentError(f"{updated[role]} was not saved. The file hash check failed: {exc}") from exc
            except RuntimeError as exc:
                from lib.models import user_facing_runtime

                text = user_facing_runtime(exc)
                if text is not None:
                    raise AgentError(f"{updated[role]} was not saved. {text}") from exc
                raise AgentError(f"{updated[role]} was not saved. The file hash check failed: {exc}") from exc
        changes = {
            f"WINGMAN_ROLE_{role.upper()}": updated[role],
            f"WINGMAN_ALIAS_{role.upper()}": alias_for(role),
        }
        if role == "main":
            changes["WINGMAN_MODEL"] = updated[role]
            changes["DEFAULT_MODELS"] = alias_for("main")
        if role == "task":
            changes["WINGMAN_TASK_MODEL"] = updated[role]
            changes["TASK_MODEL"] = alias_for("task")
        from lib.models import RoleSyncError, containers_for_role_change, stage_role_change

        holder: dict = {}

        def pull() -> None:
            if already_installed or self.execute:
                holder["pulled"] = []
                return
            holder["pulled"] = self._pull_role_model(updated[role])

        def sync():
            return self._sync_aliases(updated)

        def rollback() -> None:
            self._sync_aliases(current)

        def save() -> None:
            self._update_env(changes)
            path = self.state / "answers.json"
            try:
                saved_answers = json.loads(path.read_text() or "{}") if path.is_file() else {}
            except json.JSONDecodeError:
                saved_answers = {}
            if not isinstance(saved_answers, dict):
                saved_answers = {}
            saved_answers = save_role_assignment(saved_answers, role, updated[role], us_only=us_only)
            path.write_text(json.dumps(saved_answers, indent=2) + "\n")
            os.chmod(path, 0o600)
            self._write_alias_preset(alias_for(role), updated[role])
            self._refresh_runtime_env()

        try:
            aliases = stage_role_change(pull, sync, save, rollback)
        except RoleSyncError as exc:
            raise AgentError(str(exc)) from exc
        result = {
            "role": role,
            "model": updated[role],
            "alias": alias_for(role),
            "aliases": aliases,
        }
        if role == "main":
            result.update(self._swap_main_model(updated[role], env, checked=True))
        else:
            recreate = self._compose_up("-d", "--force-recreate", "--no-deps", *containers_for_role_change(role))
            result["commands"] = [recreate]
            if self.execute:
                self._checked(recreate)
        return result

    def _write_alias_preset(self, alias: str, base_model: str) -> None:
        from lib.models import alias_preset, repoint_preset

        path = self.state / "alias-presets.json"
        try:
            records = json.loads(path.read_text() or "[]") if path.is_file() else []
        except json.JSONDecodeError:
            records = []
        updated = []
        found = False
        for row in records if isinstance(records, list) else []:
            if isinstance(row, dict) and row.get("id") == alias:
                updated.append(repoint_preset(row, base_model))
                found = True
            else:
                updated.append(row)
        if not found:
            updated.append(alias_preset(alias, base_model))
        path.write_text(json.dumps(updated, indent=2) + "\n")
        os.chmod(path, 0o600)

    def _pull_role_model(self, name: str) -> list:
        """Download and hash-check before a role is saved. A failed check leaves the role unchanged."""
        from lib.models import find_candidate

        commands = []
        item = find_candidate(name)
        if item is None:
            raise AgentError(f"{name} is not in the Wingman catalog.")
        if not item.ollama_tag:
            if not self.execute:
                return commands
            from lib.catalog_feed import hash_downloaded
            from lib.models import DigestError

            folder = self.state / "models" / name.replace("/", "--")
            try:
                hash_downloaded(item, folder)
            except DigestError as exc:
                raise AgentError(str(exc)) from exc
            return commands
        pull = self._compose_argv("exec", "-T", "ollama", "ollama", "pull", item.ollama_tag)
        commands.append(pull)
        if self.execute:
            text, code = self._checked(pull)
            if code not in (0, None):
                raise AgentError(f"The model download failed ({code}). {text[-400:] or 'The pull did not finish.'}")
            self._verify_pulled_model(item.ollama_tag)
        return commands

    def _swap_main_model(self, name: str, env: dict, *, checked: bool = False) -> dict:
        """Record the swap and restart so chats that already use wingman-main follow the new base model.

        A role save that already checked the file passes checked=True, so this
        restart does not pull again. Other callers still download and check first.
        """
        from lib.engine_swap import SwapBoard, SwapError
        from lib.models import find_candidate

        if checked:
            commands = []
            item = find_candidate(name)
            if item and item.ollama_tag:
                commands.append(self._compose_argv("exec", "-T", "ollama", "ollama", "pull", item.ollama_tag))
        else:
            commands = self._pull_role_model(name)
        try:
            status = SwapBoard(self.state / "runtime" / "engine-swap.json").request(
                model=name,
                engine=env.get("WINGMAN_ENGINE") or "ollama",
            )
        except SwapError as exc:
            raise AgentError(str(exc)) from exc
        from lib.models import containers_for_role_change

        restart = self._compose_up("-d", "--force-recreate", "--no-deps", *containers_for_role_change("main"))
        commands.append(restart)
        if self.execute and status.get("phase") == "steady":
            self._checked(restart)
        return {"swap": status, "commands": commands}

    def models_default(self, args: dict, actor: str) -> dict:
        name = self._catalog(str(args.get("name") or ""))
        self._confirm(args, name)
        self._require_origin(name)
        engine = str(args.get("engine") or self._env().get("WINGMAN_ENGINE") or "ollama").lower()
        if engine not in ENGINES:
            raise AgentError("The engine must be Ollama, vLLM, or both.")
        from lib.engine_swap import SwapBoard, SwapError

        try:
            status = SwapBoard(self.state / "runtime" / "engine-swap.json").request(model=name, engine=engine)
        except SwapError as exc:
            raise AgentError(str(exc)) from exc
        from lib.models import alias_for, parse_flag, save_role_assignment

        role_changes = {
            "WINGMAN_ROLE_MAIN": name,
            "WINGMAN_ALIAS_MAIN": alias_for("main"),
            "DEFAULT_MODELS": alias_for("main"),
        }
        if status["phase"] == "steady":
            role_changes["WINGMAN_MODEL"] = name
            role_changes["WINGMAN_ENGINE"] = engine
        from lib.models import ROLES, RoleSyncError, stage_role_change

        previous = {item: self._env().get(f"WINGMAN_ROLE_{item.upper()}", "") for item in ROLES}
        proposed = dict(previous)
        proposed["main"] = name
        self._require_downloads(actor)
        self._pull_role_model(name)

        def sync():
            return self._sync_aliases(proposed)

        def rollback() -> None:
            self._sync_aliases(previous)

        def save() -> None:
            self._update_env(role_changes)
            self._write_alias_preset(alias_for("main"), name)
            self._refresh_runtime_env()

        try:
            aliases = stage_role_change(lambda: None, sync, save, rollback)
        except RoleSyncError as exc:
            raise AgentError(str(exc)) from exc
        from lib.models import containers_for_role_change

        recreate = self._compose_up("-d", "--force-recreate", "--no-deps", *containers_for_role_change("main"))
        if self.execute and status["phase"] == "steady":
            self._checked(recreate)
        path = self.state / "answers.json"
        try:
            saved = json.loads(path.read_text() or "{}") if path.is_file() else {}
        except json.JSONDecodeError:
            saved = {}
        if not isinstance(saved, dict):
            saved = {}
        saved = save_role_assignment(saved, "main", name, us_only=parse_flag(self._env().get("WINGMAN_US_ONLY")))
        path.write_text(json.dumps(saved, indent=2) + "\n")
        os.chmod(path, 0o600)
        return {"model": name, "engine": engine, "swap": status, "aliases": aliases, "commands": [recreate]}

    def _swap_status(self) -> dict:
        from lib.engine_swap import SwapBoard

        path = self.state / "runtime" / "engine-swap.json"
        if not path.is_file():
            return {"phase": "steady", "active_model": "", "inflight": 0}
        return SwapBoard(path).status()

    def memory_policy_get(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.memory import MemoryStore

        return MemoryStore(self.state / "runtime" / "memory").policy()

    def memory_policy_save(self, args: dict, actor: str) -> dict:
        from lib.memory import MemoryError, MemoryStore

        self._confirm(args, "SAVE")
        try:
            return MemoryStore(self.state / "runtime" / "memory").save_policy(args, actor=actor)
        except MemoryError as exc:
            raise AgentError(str(exc)) from exc

    def models_recommend(self, args: dict, actor: str) -> dict:
        del args, actor
        try:
            from lib.models import detect_hardware, format_report, parse_flag, rank

            report = rank(detect_hardware(), us_only=parse_flag(self._env().get("WINGMAN_US_ONLY")))
            return {"text": format_report(report)}
        except Exception as exc:  # hardware probes vary; the page shows the error
            return {"text": f"The recommender could not read this computer: {exc}"}

    def models_install(self, args: dict, actor: str) -> dict:
        from lib.render_env import pin_embed

        self._require_downloads(actor)
        name = self._catalog(str(args.get("name", "")))
        self._confirm(args, name)
        self._require_origin(name)
        try:
            pull_name = pin_embed(name)
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        argv = self._compose_argv("exec", "-T", "ollama", "ollama", "pull", pull_name)
        if not self.execute:
            return {"ran": False, "argv": argv, "note": "Install is armed for the office server."}
        text, code = self._checked(argv)
        if code not in (0, None):
            raise AgentError(f"The model download failed ({code}). {text[-400:] or 'The pull did not finish.'}")
        self._verify_pulled_model(pull_name)
        return {"ran": True, "name": pull_name}

    def _remove_pulled_model(self, name: str) -> None:
        self._checked(self._compose_argv("exec", "-T", "ollama", "ollama", "rm", name))

    def _verify_pulled_model(self, name: str) -> None:
        import json as _json

        from lib.models import DigestError, find_candidate, model_layer_digest, verify_ollama_manifest
        from lib.setup import _ollama_manifest_path

        item = find_candidate(name)
        if item is None or not dict(item.files).get("ollama-model"):
            self._remove_pulled_model(name)
            raise AgentError(f"No recorded file hash for {name}. The download was removed.")
        manifest_text, code = self._checked(self._compose_argv("exec", "-T", "ollama", "cat", _ollama_manifest_path(name)))
        if code not in (0, None):
            self._remove_pulled_model(name)
            raise AgentError(f"{name} was removed because its manifest could not be read.")
        try:
            manifest = _json.loads(manifest_text)
            digest = model_layer_digest(manifest)
        except (_json.JSONDecodeError, DigestError) as exc:
            self._remove_pulled_model(name)
            raise AgentError(f"{name} was removed because its manifest has no model layer.") from exc
        blob = "/root/.ollama/models/blobs/sha256-" + digest.removeprefix("sha256:")
        summed, sum_code = self._checked(self._compose_argv("exec", "-T", "ollama", "sha256sum", blob))
        if sum_code not in (0, None):
            self._remove_pulled_model(name)
            raise AgentError(f"{name} was removed because its weight hash could not be computed.")
        blob_sha = summed.split()[0] if summed.split() else ""
        try:
            verify_ollama_manifest(item, manifest, blob_sha)
        except DigestError as exc:
            self._remove_pulled_model(name)
            raise AgentError(str(exc)) from exc

    def _caller_groups(self, actor: str) -> list[str]:
        wanted = (actor or "").strip().lower()
        for record in self._sessions().values():
            if not isinstance(record, dict):
                continue
            if str(record.get("upn") or "").strip().lower() == wanted:
                return [str(item) for item in (record.get("groups") or [])]
        return []

    def network_status(self, args: dict, actor: str) -> dict:
        del args
        from lib.network import status as network_status

        return network_status(self.state, groups=self._caller_groups(actor))

    def network_set(self, args: dict, actor: str) -> dict:
        from lib.network import NetworkError, switch_mode

        try:
            result = switch_mode(
                self.state,
                actor=actor,
                groups=self._caller_groups(actor),
                mode=str(args.get("mode") or ""),
                confirm=str(args.get("confirm") or ""),
                reason=str(args.get("reason") or ""),
                mfa_ok=True,
                hours=args.get("hours"),
                audit_root=self.audit,
                catalog=str(self._env().get("WINGMAN_CATALOG_URL") or ""),
            )
        except NetworkError as exc:
            raise AgentError(str(exc)) from exc
        self._deliver_labels(["network-mode"])
        return result

    def network_approve(self, args: dict, actor: str) -> dict:
        from lib.network import NetworkError, approve_exit

        try:
            result = approve_exit(
                self.state,
                actor=actor,
                groups=self._caller_groups(actor),
                confirm=str(args.get("confirm") or ""),
                reason=str(args.get("reason") or ""),
                mfa_ok=True,
                audit_root=self.audit,
                catalog=str(self._env().get("WINGMAN_CATALOG_URL") or ""),
            )
        except NetworkError as exc:
            raise AgentError(str(exc)) from exc
        self._deliver_labels(["network-mode"])
        return result

    def catalog_status(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.catalog_feed import catalog_banner, load_catalog_state

        state = load_catalog_state(self.state)
        revision = int(state.get("revision") or 1)
        refreshed = str(state.get("refreshed") or "")
        return {
            "revision": revision,
            "refreshed": refreshed,
            "banner": catalog_banner(revision, refreshed),
            "pending": [row.get("id") for row in (state.get("pending") or []) if isinstance(row, dict)],
        }

    def catalog_refresh(self, args: dict, actor: str) -> dict:
        from lib.catalog_feed import CatalogError, ingest_feed
        from lib.network import effective_mode, load_state

        def blob(value) -> bytes:
            if isinstance(value, bytes):
                return value
            if isinstance(value, str):
                return value.encode()
            return b""

        try:
            result = ingest_feed(
                self.state,
                blob(args.get("catalog")),
                blob(args.get("signature")),
                blob(args.get("manifest")),
                us_only=self._env().get("WINGMAN_US_ONLY") == "1",
                allow_non_commercial=False,
                actor=actor,
                audit_root=self.audit,
                mode=effective_mode(load_state(self.state)),
            )
        except CatalogError as exc:
            raise AgentError(str(exc)) from exc
        return result

    def catalog_approve(self, args: dict, actor: str) -> dict:
        from lib.catalog_feed import CatalogError, approve_entry

        try:
            return approve_entry(
                self.state,
                str(args.get("model") or args.get("name") or ""),
                actor=actor,
                reason=str(args.get("reason") or ""),
                audit_root=self.audit,
                us_only=self._env().get("WINGMAN_US_ONLY") == "1",
                allow_non_commercial=False,
            )
        except CatalogError as exc:
            raise AgentError(str(exc)) from exc

    def models_update(self, args: dict, actor: str) -> dict:
        from lib.catalog_feed import (
            CatalogError,
            apply_pinned_update,
            candidate_for_update,
            keep_aliases,
            load_catalog_state,
            note_installed,
            raise_mismatch_alert,
        )
        from lib.models import ROLES, find_candidate
        from lib.models import DigestError, download_hf_snapshot
        from lib.network import download_refusal

        raw_name = str(args.get("name") or "")

        def refuse(message: str) -> None:
            self._audit("model.update.refused", {"model": raw_name, "reason": message}, actor)
            raise AgentError(message)

        builtin = find_candidate(raw_name)
        approved = (load_catalog_state(self.state).get("approved") or {}).get(raw_name)
        if builtin is None and not isinstance(approved, dict):
            refuse("That model is not approved and is not in the built-in catalog.")
        name = builtin.id if builtin is not None else str(approved.get("id") or raw_name)
        if args.get("confirm") != name:
            refuse(f"Type {name} to confirm.")
        reason = str(args.get("reason") or "").strip()
        if not reason:
            refuse("A reason is required.")
        blocked = download_refusal(self.state)
        if blocked:
            refuse(blocked)
        if builtin is not None:
            try:
                self._require_origin(name)
            except AgentError as exc:
                refuse(str(exc))
        try:
            item = candidate_for_update(
                self.state,
                name,
                us_only=self._env().get("WINGMAN_US_ONLY") == "1",
                allow_non_commercial=False,
            )
        except CatalogError as exc:
            refuse(str(exc))

        def fetch(candidate, folder, revision):
            download_hf_snapshot(candidate, folder, revision)

        dest = self.state / "models" / name.replace("/", "--")

        def alert(model_id: str) -> None:
            raise_mismatch_alert(self.state, model_id, audit_root=self.audit)
            self._deliver_labels(["catalog-mismatch"])

        try:
            revision = apply_pinned_update(item, dest, fetch, alert=alert)
        except DigestError as exc:
            refuse(str(exc))
        except Exception as exc:
            refuse(str(exc))
        note_installed(self.state, name, revision)
        env = self._env()
        role_map = {role: env.get(f"WINGMAN_ROLE_{role.upper()}", "") for role in ROLES}
        return {"model": name, "revision": revision, "aliases": keep_aliases(getattr(self, "webui", None), role_map) if getattr(self, "webui", None) else []}

    def models_remove(self, args: dict, actor: str) -> dict:
        del actor
        name = self._catalog(str(args.get("name", "")))
        self._confirm(args, name)
        argv = self._compose_argv("exec", "-T", "ollama", "ollama", "rm", name)
        if not self.execute:
            return {"ran": False, "argv": argv}
        text, code = self._checked(argv)
        if code not in (0, None):
            raise AgentError(f"The model could not be removed ({code}). {text[-400:] or 'The remove did not finish.'}")
        return {"ran": True, "name": name}

    def _checked(self, argv: list[str]) -> tuple[str, int | None]:
        if any(not isinstance(part, str) for part in argv):
            raise AgentError("The command was refused.")
        completed = self.runner(argv, capture_output=True, text=True, check=False)
        if isinstance(completed, str):
            return completed, 0
        text = ((completed.stdout or "") + (completed.stderr or "")).strip()
        return text, getattr(completed, "returncode", 0)

    def models_test(self, args: dict, actor: str) -> dict:
        del args, actor
        if not self.execute:
            return {"ok": False, "note": "The capability test did not run. It needs the office server, where it asks the installed model for a short reply."}
        text, code = self._checked(self._compose_argv("exec", "-T", "ollama", "ollama", "run", self._env().get("WINGMAN_MODEL", "qwen2.5:0.5b"), "Reply with the single word ready."))
        ok = code in (0, None) and "ready" in text.lower()
        return {"ok": ok, "note": text[-400:] or ("The model answered." if ok else "The model did not answer.")}

    def engine_set(self, args: dict, actor: str) -> dict:
        del actor
        engine = str(args.get("engine", "")).strip().lower()
        if engine not in ENGINES:
            raise AgentError("The engine must be Ollama, vLLM, or both.")
        self._confirm(args, engine)
        if not self.execute:
            return {"ran": False, "engine": engine, "note": "The engine change is armed. Applying it restarts containers on the office server."}
        self._run(["wingman", "engine", "set", engine])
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
        book = self._components()
        return {
            "briefing": update_briefing(),
            "trivy": report.get("images", report.get("trivy", [])),
            "advisories": advisories,
            "reboot_required": Path("/var/run/reboot-required").exists(),
            "plan": update_plan(True, True, True),
            "components": book.list_rows(),
            "history": book.history(),
            "automatic": ["clamav-signatures"],
            "product": book.product_identity(),
            "snapshots": book.snapshots(),
        }

    def updates_apply(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "APPLY")
        plan = update_plan(True, True, True)
        if not self.execute:
            return {"ran": False, "plan": plan, "note": "Apply is armed. On the office server it backs up, pulls the pinned images, and rolls back if health fails."}
        self._run(["wingman", "update", "--yes"])
        return {"ran": True, "plan": plan}

    def _import_dir(self) -> Path:
        override = getattr(self, "import_dir", None)
        return Path(override) if override else Path(IMPORT_DIR)

    def _import_notice(self) -> str:
        return (
            f"Copy the image tar to {IMPORT_DIR}. "
            "The admin service cannot see /var/tmp or a home directory."
        )

    def _accepted_import(self, raw: str) -> Path:
        if not raw or "\x00" in raw or raw.startswith("-"):
            raise AgentError("Type the path of the image tar on this server.")
        folder = self._import_dir()
        candidate = Path(raw)
        try:
            if not candidate.is_absolute():
                candidate = folder / candidate
            folder.mkdir(parents=True, exist_ok=True)
            resolved = candidate.resolve()
            root = folder.resolve()
        except OSError as exc:
            raise AgentError(self._import_notice()) from exc
        if resolved.parent != root:
            raise AgentError(self._import_notice())
        name = resolved.name.lower()
        if not (name.endswith(".tar.gz") or name.endswith(".tgz") or name.endswith(".tar")):
            raise AgentError("Import update file loads an image tar. The file name should end in .tar or .tar.gz.")
        if not resolved.is_file():
            raise AgentError(self._import_notice())
        return resolved

    def _image_pins(self) -> list[str]:
        from lib.docling_v2 import pinned_images
        from lib.render_env import load_versions

        versions: dict[str, str] = {}
        path = self.install / "VERSIONS"
        if path.is_file():
            try:
                versions = load_versions(path)
            except OSError:
                versions = {}
        return pinned_images(self._env(), versions)

    def updates_import(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "IMPORT")
        path = self._accepted_import(str(args.get("path") or "").strip())
        self._phase("starting")
        if not self.execute:
            return {
                "imported": False,
                "note": "The image tar is ready. On the office server, Import update file loads it into Docker.",
            }
        if shutil.which("docker") is None:
            raise AgentError("Docker is not available, so the image tar was not loaded.")
        text = self._run(["docker", "load", "-i", str(path)])
        lowered = text.lower()
        if "no such file" in lowered or lowered.startswith("error") or "permission denied" in lowered:
            raise AgentError(self._import_notice())
        from lib.docling_v2 import tag_loaded_image

        note = tag_loaded_image(text, self._image_pins(), self.runner)
        imported = note.startswith("Imported and tagged ")
        resolves = "The pin resolves." in note
        tagged = ""
        if imported:
            tagged = note.split("Imported and tagged ", 1)[1].split(". The pin resolves", 1)[0].strip()
        return {"imported": imported, "pin_resolves": resolves, "tagged": tagged, "note": note}

    def _components(self):
        from lib.components import ComponentBook

        return ComponentBook(self.state, self.install, runner=self._run, execute=self.execute)

    def _component_call(self, action):
        from lib.components import ComponentError

        try:
            return action()
        except ComponentError as exc:
            raise AgentError(str(exc)) from exc

    def _audit_component(self, action: str, result: dict, actor: str) -> None:
        self._audit(
            "components." + action,
            {
                "id": result.get("id") or "",
                "result": result.get("result") or "",
                "installed": result.get("installed") or "",
                "target": result.get("target") or "",
            },
            actor,
        )

    def components_check(self, args: dict, actor: str) -> dict:
        del actor
        component_id = str(args.get("id") or "").strip()
        book = self._components()
        if component_id:
            return self._component_call(lambda: book.check(component_id))
        rows = []
        for item in book.list_rows():
            rows.append(self._component_call(lambda ident=item["id"]: book.check(ident)))
        return {"components": rows}

    def components_update(self, args: dict, actor: str) -> dict:
        self._confirm(args, "UPDATE")
        result = self._component_call(
            lambda: self._components().update(str(args.get("id") or ""), actor=actor, confirm="UPDATE")
        )
        self._audit_component("update", result, actor)
        return result

    def components_revert(self, args: dict, actor: str) -> dict:
        self._confirm(args, "REVERT")
        result = self._component_call(
            lambda: self._components().revert(str(args.get("id") or ""), actor=actor, confirm="REVERT")
        )
        self._audit_component("revert", result, actor)
        return result

    def components_update_all(self, args: dict, actor: str) -> dict:
        self._confirm(args, "UPDATE ALL")
        result = self._component_call(lambda: self._components().update_all(actor=actor, confirm="UPDATE ALL"))
        self._audit_component("update_all", result, actor)
        return result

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
            self._mark_backup_failed()
            raise AgentError("restic is not installed, so the backup cannot run.")
        completed = self._completed(["wingman", "backup"])
        text = ((getattr(completed, "stdout", "") or "") + (getattr(completed, "stderr", "") or "")).strip()
        if getattr(completed, "returncode", 1) or "Encrypted backup stored" not in text:
            self._mark_backup_failed()
            raise AgentError("The backup did not finish.")
        status = {"last_success": _now(), "last_failure": "", "restore_tests": []}
        (self.state / "backup-status.json").write_text(json.dumps(status, indent=2) + "\n")
        return {"ran": True, "at": status["last_success"]}

    def _mark_backup_failed(self) -> None:
        path = self.state / "backup-status.json"
        status = {"last_success": "", "restore_tests": []}
        if path.is_file():
            try:
                status = json.loads(path.read_text() or "{}")
            except json.JSONDecodeError:
                status = {"last_success": "", "restore_tests": []}
        status["last_failure"] = _now()
        path.write_text(json.dumps(status, indent=2) + "\n")
        self._deliver_labels(["backup-failed"], replace=False)

    def backups_restore(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "RESTORE")
        if not self.execute:
            return {
                "ran": False,
                "note": "Restore is armed. It stops the assistant, replaces the database and files from the snapshot, and starts the assistant again.",
            }
        snapshot = _name(str(args.get("snapshot", "latest")))
        values = self._env()
        password = str(values.get("RESTIC_PASSWORD") or "")
        repository = Path(str(values.get("RESTIC_REPOSITORY") or "/srv/wingman/restic"))
        if not password:
            raise AgentError("The restore did not finish.")
        from lib.backup import apply_backup_restore
        from lib.security.chats import psql_argv

        psql = self._compose_argv("exec", "-T", "db", *psql_argv("SELECT 1", {}))
        verify = self._compose_argv(
            "exec",
            "-T",
            "db",
            "psql",
            "-U",
            "localdesk",
            "-d",
            "localdesk",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "SELECT 1",
        )
        try:
            done = apply_backup_restore(
                snapshot=snapshot,
                repository=repository,
                password=password,
                staging=self.data / "restore",
                stop_command=self._compose_argv("stop", "open-webui", "ingest", "chat-gate"),
                start_command=self._compose_up("-d", "open-webui", "ingest", "chat-gate"),
                psql_command=psql,
                verify_command=verify,
                run=self.runner,
            )
        except Exception:
            raise AgentError("The restore did not finish.") from None
        return {"ran": True, "snapshot": snapshot, "files": done.get("files", 0)}

    def _recent_quarantine(self) -> bool:
        if not self.quarantine.exists():
            return False
        cutoff = time.time() - 86400
        for path in self.quarantine.iterdir():
            try:
                if path.is_file() and path.stat().st_mtime >= cutoff:
                    return True
            except OSError:
                continue
        return False

    def _backup_metrics(self, metrics: dict) -> None:
        path = self.state / "backup-status.json"
        if not path.is_file():
            return
        try:
            status = json.loads(path.read_text() or "{}")
        except json.JSONDecodeError:
            return
        failure = str(status.get("last_failure") or "")
        success = str(status.get("last_success") or "")
        if failure and failure > success:
            metrics["backup_failed"] = True
        if success:
            try:
                when = datetime.fromisoformat(success.replace("Z", "+00:00"))
                metrics["backup_age_hours"] = (datetime.now(timezone.utc) - when).total_seconds() / 3600
            except ValueError:
                pass
        tests = status.get("restore_tests") or []
        if tests and isinstance(tests[-1], dict) and tests[-1].get("ok") is False:
            metrics["restore_ok"] = False

    def _alert_settings(self) -> dict:
        path = self.state / "alerts.json"
        payload = {}
        if path.is_file():
            try:
                payload = json.loads(path.read_text() or "{}")
            except json.JSONDecodeError:
                payload = {}
        if not isinstance(payload, dict):
            payload = {}
        env = self._env()
        payload.setdefault("channel", env.get("WINGMAN_ALERT_CHANNEL", "dashboard"))
        payload.setdefault("smtp_host", env.get("WINGMAN_SMTP_HOST", ""))
        payload.setdefault("smtp_port", int(env.get("WINGMAN_SMTP_PORT") or 587))
        payload.setdefault("smtp_security", env.get("WINGMAN_SMTP_SECURITY", ""))
        payload.setdefault("smtp_from", env.get("WINGMAN_SMTP_FROM", ""))
        payload.setdefault("smtp_to", env.get("WINGMAN_SMTP_TO", ""))
        payload.setdefault("smtp_user", env.get("WINGMAN_SMTP_USER", ""))
        payload.setdefault("syslog_host", env.get("WINGMAN_SYSLOG_HOST", ""))
        from lib.security.mail import tls_verify_enabled

        payload["smtp_tls_verify"] = tls_verify_enabled(
            {"smtp_tls_verify": payload.get("smtp_tls_verify", env.get("WINGMAN_SMTP_TLS_VERIFY", True))}
        )
        payload["smtp_ca_file"] = str(payload.get("smtp_ca_file") or env.get("WINGMAN_SMTP_CA_FILE") or "")
        payload.pop("smtp_password", None)
        payload.pop("password", None)
        return payload

    def _deliver_labels(self, labels: list[str], replace: bool = True) -> None:
        from lib.branding import alert_text, load as load_brand
        from lib.security.mail import MAILED, SmtpError, deliver, load_password

        wanted = [label for label in labels if label in MAILED]
        path = self.state / "alert-sent.json"
        previous: list[str] = []
        if path.is_file():
            try:
                previous = [str(item) for item in (json.loads(path.read_text() or "{}").get("labels") or [])]
            except json.JSONDecodeError:
                previous = []
        fresh = [label for label in wanted if label not in previous]
        stored = wanted if replace else list(dict.fromkeys(previous + wanted))
        path.write_text(json.dumps({"labels": stored}) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if not fresh:
            return
        queue_alerts(self.state / "alert-outbox.jsonl", fresh, "wingman")
        settings = self._alert_settings()
        if settings.get("channel") != "smtp" or not self.execute:
            return
        record = load_brand(self.state / "runtime")
        body = "\n".join(alert_text(record, label) for label in fresh)
        try:
            deliver(
                settings,
                load_password(self.state, self._env()),
                alert_text(record, fresh[0]).splitlines()[0],
                body,
                connect=getattr(self, "mail_connect", None),
            )
        except SmtpError:
            return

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
        payload = self._alert_settings()
        payload.pop("smtp_password", None)
        payload.pop("password", None)
        secret = self.state / "secrets" / "smtp.password"
        payload["smtp_password_set"] = secret.is_file() and bool(secret.read_text().strip())
        return payload

    def alerts_save(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "SAVE")
        channel = str(args.get("channel", "dashboard"))
        if channel not in {"dashboard", "smtp", "syslog"}:
            raise AgentError("Alerts can go to the dashboard, an email relay, or syslog.")
        smtp_host = _host(str(args.get("smtp_host", "")))
        syslog_host = _host(str(args.get("syslog_host", "")))
        smtp_from = _mail_address(str(args.get("smtp_from", "")))
        smtp_to = _mail_address(str(args.get("smtp_to", "")))
        smtp_user = _plain(str(args.get("smtp_user", "")), "That username is not allowed.")
        smtp_port = _port(args.get("smtp_port", "587"))
        from lib.security.mail import _ca_file, smtp_mode, tls_verify_enabled

        smtp_security = smtp_mode({"smtp_security": args.get("smtp_security", "")}, smtp_port)
        try:
            smtp_ca_file = _ca_file(args.get("smtp_ca_file", ""))
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        smtp_tls_verify = tls_verify_enabled({"smtp_tls_verify": args.get("smtp_tls_verify", True)})
        password = str(args.get("smtp_password") or "")
        if any(char in password for char in "\r\n\x00"):
            raise AgentError("That mail password is not allowed.")
        if channel == "smtp" and not (smtp_host and smtp_from and smtp_to):
            raise AgentError("Name the mail relay, the from address, and the to address.")
        if channel == "syslog" and not syslog_host:
            raise AgentError("Name the syslog host. It is not guessed.")
        payload = {
            "channel": channel,
            "smtp_host": smtp_host,
            "smtp_port": smtp_port,
            "smtp_security": smtp_security,
            "smtp_from": smtp_from,
            "smtp_to": smtp_to,
            "smtp_user": smtp_user,
            "syslog_host": syslog_host,
            "smtp_tls_verify": smtp_tls_verify,
            "smtp_ca_file": smtp_ca_file,
        }
        path = self.state / "alerts.json"
        path.write_text(json.dumps(payload, indent=2) + "\n")
        os.chmod(path, 0o600)
        if password:
            secret = self.state / "secrets" / "smtp.password"
            secret.write_text(password + "\n")
            os.chmod(secret, 0o600)
        if (self.state / "env").is_file():
            self._update_env(
                {
                    "WINGMAN_SMTP_SECURITY": smtp_security,
                    "WINGMAN_SMTP_TLS_VERIFY": "true" if smtp_tls_verify else "false",
                    "WINGMAN_SMTP_CA_FILE": smtp_ca_file,
                }
            )
        (self.state / "rsyslog-wingman.conf").write_text(syslog_snippet("syslog" if channel == "syslog" else "local", syslog_host))
        saved = dict(payload)
        saved["smtp_password_set"] = (self.state / "secrets" / "smtp.password").is_file()
        return saved

    def alerts_test(self, args: dict, actor: str) -> dict:
        del args
        outbox = self.state / "alert-outbox.jsonl"
        from lib.branding import alert_text, load as load_brand
        from lib.security.mail import SmtpError, deliver, load_password

        text = alert_text(load_brand(self.state / "runtime"), "test")
        queue_alerts(outbox, [text], actor)
        settings = self._alert_settings()
        if settings.get("channel") == "smtp" and self.execute:
            try:
                deliver(
                    settings,
                    load_password(self.state, self._env()),
                    text.splitlines()[0],
                    text,
                    connect=getattr(self, "mail_connect", None),
                )
            except SmtpError as exc:
                return {"sent": False, "note": str(exc) + " A copy is in the local outbox."}
            return {"sent": True, "note": "The test alert was handed to the mail relay. A copy is in the local outbox."}
        return {"sent": True, "note": "The test alert is in the local outbox. No mail connection was opened."}

    def settings_get(self, args: dict, actor: str) -> dict:
        del args, actor
        env = self._env()
        holds = {}
        path = self.state / "holds.json"
        if path.exists():
            holds = json.loads(path.read_text()).get("holds", {})
        return {
            "chat_retention_days": env.get("WINGMAN_CHAT_RETENTION_DAYS", "365"),
            "audit_retention_years": env.get("WINGMAN_AUDIT_RETENTION_YEARS", "6"),
            "content_logging": env.get("WINGMAN_CONTENT_LOGGING", "off"),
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
                "WINGMAN_CHAT_RETENTION_DAYS": answers["chat_retention_days"],
                "WINGMAN_AUDIT_RETENTION_YEARS": answers["audit_retention_years"],
                "WINGMAN_CONTENT_LOGGING": answers["content_logging"],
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
        dest = self.evidence / f"Wingman-Evidence-{day}.zip"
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
            raise AgentError("That service is not in the log list. Pick one from the menu.")
        query = str(args.get("q") or "").strip().lower()
        cursor = str(args.get("cursor") or "")
        try:
            offset = int(args.get("offset") or 0)
        except (TypeError, ValueError):
            offset = 0
        if offset < 0:
            offset = 0
        lines, next_cursor, total = self._follow(service, cursor)
        if query:
            lines = [line for line in lines if query in line.lower()]
        if not lines and not cursor:
            return {
                "service": service,
                "text": "No lines yet. The service may still be starting, or it is not installed.",
                "offset": 0,
                "cursor": next_cursor or "",
                "waiting": True,
            }
        if cursor:
            shown = lines
            waiting = not shown
            position = total
        elif offset:
            shown = lines[offset:] if offset < len(lines) else []
            waiting = not shown
            position = total or len(lines)
        else:
            shown = lines[-80:]
            waiting = False
            position = total or len(lines)
        return {
            "service": service,
            "text": "\n".join(shown),
            "offset": position,
            "cursor": next_cursor or "",
            "waiting": waiting,
        }

    def _follow(self, service: str, cursor: str) -> tuple[list[str], str, int]:
        path = self.data / "logs" / f"{service}.log"
        if path.exists():
            return self._file_follow(path, cursor)
        if cursor.startswith("journal:"):
            lines, next_cursor = self._journal_lines(service, cursor)
            return lines, next_cursor, len(lines)
        lines, next_cursor = self._docker_logs(service, cursor)
        if lines or next_cursor:
            return lines, next_cursor, len(lines)
        lines, next_cursor = self._journal_lines(service, cursor)
        return lines, next_cursor, len(lines)

    def _file_follow(self, path: Path, cursor: str) -> tuple[list[str], str, int]:
        data = path.read_bytes()
        if cursor.startswith("lines:"):
            try:
                index = int(cursor.split(":", 1)[1] or "0")
            except ValueError:
                index = 0
            lines = data.decode("utf-8", "replace").splitlines()
            if index < 0:
                index = 0
            return lines[index:], f"byte:{len(data)}", len(data)
        start = 0
        if cursor.startswith("byte:"):
            try:
                start = int(cursor.split(":", 1)[1] or "0")
            except ValueError:
                start = 0
        if start < 0:
            start = 0
        if start > len(data):
            start = len(data)
        if cursor.startswith("byte:"):
            lines = data[start:].decode("utf-8", "replace").splitlines()
            return lines, f"byte:{len(data)}", len(data)
        lines = data.decode("utf-8", "replace").splitlines()
        return lines, f"byte:{len(data)}", len(data)

    def _docker_logs(self, service: str, cursor: str) -> tuple[list[str], str]:
        if shutil.which("docker") is None:
            return [], ""
        since = cursor.split(":", 1)[1] if cursor.startswith("since:") else ""
        argv = ["logs", "--timestamps"]
        if since:
            argv.extend(["--since", since])
        else:
            argv.extend(["--tail", "200"])
        argv.append(service)
        text = self._run(self._compose_argv(*argv))
        if not text or text.startswith("No log") or "no such service" in text.lower():
            return [], ""
        kept, last = self._after_stamp(text.splitlines(), since)
        return kept, f"since:{last}" if last else ""

    def _journal_lines(self, service: str, cursor: str) -> tuple[list[str], str]:
        if shutil.which("journalctl") is None:
            return [], ""
        token = cursor.split(":", 1)[1] if cursor.startswith("journal:") else ""
        argv = ["journalctl", "-u", f"wingman-{service}", "--no-pager", "-o", "short-iso", "--show-cursor"]
        if token:
            argv.extend(["--after-cursor", token])
        else:
            argv.extend(["-n", "200"])
        text = self._run(argv)
        lowered = (text or "").lower()
        if not text or "no entries" in lowered or "failed" in lowered or "not found" in lowered or "cannot" in lowered:
            return [], f"journal:{token}" if token else ""
        lines = []
        for line in text.splitlines():
            if line.startswith("-- cursor:"):
                token = line[len("-- cursor:") :].strip()
                continue
            lines.append(line)
        return lines, f"journal:{token}" if token else ""

    def _after_stamp(self, lines: list[str], since: str) -> tuple[list[str], str]:
        kept: list[str] = []
        last = ""
        for line in lines:
            stamp = _line_stamp(line)
            if since and stamp and stamp <= since:
                continue
            kept.append(line)
            if stamp:
                last = stamp
        return kept, last

    def _phase(self, phase: str) -> None:
        path = getattr(_JOB, "path", None)
        if path is None:
            return
        write_job_file(
            path,
            {"id": _JOB.id, "command": _JOB.command, "state": "running", "phase": phase},
        )

    def _office_server(self) -> bool:
        return self.execute and self.state == Path("/etc/wingman")

    def features_status(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.gui_actions import GuiError, feature_rows

        try:
            rows = feature_rows(self.state)
        except GuiError as exc:
            raise AgentError(str(exc)) from exc
        return {"features": rows}

    def features_set(self, args: dict, actor: str) -> dict:
        del actor
        from lib.gui_actions import GuiError, feature_rows, set_feature

        module = str(args.get("id") or "")
        turning_on = bool(args.get("on"))
        self._confirm(args, "ON" if turning_on else "OFF")
        self._phase("queued")
        if module == "docling-v2" and turning_on:
            self._phase("downloading")
        answers_path = self.state / "answers.json"
        env_path = self.state / "env"
        before_answers = answers_path.read_text() if answers_path.is_file() else None
        before_env = env_path.read_text() if env_path.is_file() else None
        try:
            row = set_feature(self.state, module, turning_on)
            if module in {"ocr", "docling-v2"}:
                self._phase("starting")
                note = self._apply_reader(module, turning_on)
                if note:
                    row["note"] = note
                fresh = next(item for item in feature_rows(self.state) if item["id"] == module)
                row["on"] = fresh["on"]
                row["status"] = fresh["status"]
                row["phase"] = "on" if row["on"] else "off"
            elif self._office_server() and module in {"searxng", "n8n", "m365"}:
                self._phase("starting")
                from lib.cli import _toggle

                _toggle(module, turning_on)
        except (AgentError, GuiError) as exc:
            self._restore_text(answers_path, before_answers)
            self._restore_text(env_path, before_env)
            if isinstance(exc, GuiError):
                raise AgentError(str(exc)) from exc
            raise
        return row

    def _restore_text(self, path: Path, text: str | None) -> None:
        if text is None:
            if path.exists():
                path.unlink()
            return
        path.write_text(text)

    def _apply_reader(self, module: str, on: bool) -> str:
        if module not in {"ocr", "docling-v2"} or not self._office_server():
            return ""
        from lib.docling_v2 import apply_ocr, disable, enable

        def progress(message: str) -> None:
            self._phase("waiting" if str(message).startswith("Waiting") else "starting")

        try:
            if module == "ocr":
                return apply_ocr(progress)
            return enable(progress) if on else disable(progress)
        except SystemExit as exc:
            raise AgentError(str(exc) or "Document reading did not finish. Press the switch again to retry.") from exc

    def features_speech_test(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.admin.helptext import _speech_model_installed
        from lib.gate_http import BUSY_MARKER

        if not _speech_model_installed():
            raise AgentError("model.bin is not on disk yet. Transcription cannot run until that file is here.")
        return {
            "ok": True,
            "note": "model.bin is on this server. If a recording is already running, the page says: " + BUSY_MARKER + ".",
        }

    def network_hosts(self, args: dict, actor: str) -> dict:
        from lib.gui_actions import GuiError, read_extra_hosts, save_extra_hosts

        path = self.state / "egress-extra.txt"
        if "hosts" not in args:
            return {"hosts": read_extra_hosts(path)}
        self._confirm(args, "HOSTS")
        self._reauth(args, actor)
        try:
            saved = save_extra_hosts(path, str(args.get("hosts") or ""))
        except GuiError as exc:
            raise AgentError(str(exc)) from exc
        return {
            "hosts": "\n".join(saved),
            "note": "Saved. These names are read the next time the allowlist is applied.",
        }

    def _row_is_service(self, row: dict, service: str) -> bool:
        if str(row.get("Service") or "") == service:
            return True
        labels = row.get("Labels") or row.get("labels") or ""
        if isinstance(labels, dict):
            return str(labels.get("com.docker.compose.service") or "") == service
        return f"com.docker.compose.service={service}" in str(labels)

    def _chat_service_up(self) -> bool:
        """Chat is the compose service open-webui.

        The container name is localdesk-open-webui-1. A container literally
        named open-webui is not that service.
        """
        text = self._run(self._compose_argv("ps", "--format", "json", "open-webui"))
        for row in self._compose_rows(text):
            if not self._row_is_service(row, "open-webui"):
                continue
            health = str(row.get("Health") or "").lower()
            state = str(row.get("State") or row.get("Status") or "").lower()
            if "unhealthy" in health or "exited" in state or "dead" in state:
                return False
            if health == "healthy" or "running" in state or state == "up":
                return True
        return False

    def _chat_client(self):
        client = getattr(self, "webui", None)
        if client is not None:
            return client
        if not self._chat_service_up():
            return None
        from lib.webui import WebUI

        env = self._env()
        # Invite runs on this computer. The public WEBUI_URL is what a browser
        # uses, and Caddy answers that name with a 301 to https. http://127.0.0.1
        # is the local site and is not redirected. The container name
        # open-webui does not resolve here, and port 8080 is the guard.
        return WebUI("http://127.0.0.1", env.get("WEBUI_ADMIN_EMAIL", ""), env.get("WEBUI_ADMIN_PASSWORD", ""))

    def access_invite(self, args: dict, actor: str) -> dict:
        del actor
        email = str(args.get("email") or "").strip()
        if "@" not in email or " " in email:
            raise AgentError("Type a work email.")
        name = str(args.get("name") or "").strip() or email.split("@")[0]
        client = self._chat_client()
        if client is None:
            raise AgentError("Chat is not answering yet. Wait until Overview shows the chat service up, then press Invite again.")
        from lib.retrieval import enroll_totp
        from lib.webui import WebUIError, join_default_chat_group

        user_id = ""
        try:
            client.signin()
            password = os.urandom(9).hex()
            created = client.request(
                "POST",
                "/api/v1/auths/add",
                {"name": name, "email": email, "password": password, "role": "user"},
            )
            created = created if isinstance(created, dict) else {}
            user_id = str(created.get("id") or "")
            if not user_id:
                raise AgentError("The chat service did not return an account id. Press Invite again.")
            if str(created.get("role") or "") != "user":
                client.request(
                    "POST",
                    f"/api/v1/users/{user_id}/update",
                    {"role": "user", "name": name, "email": email, "password": password},
                )
            group = join_default_chat_group(client, self._env(), email)
            secret = enroll_totp(self.state / "secrets", email)
        except WebUIError as exc:
            raise AgentError("The account was not created. " + str(exc)) from exc
        return {
            "email": email,
            "password": password,
            "totp_secret": secret,
            "group": group,
            "note": "Shown once on this page. It is not written to the audit log. Put the authenticator secret in an app before the first sign-in.",
        }

    def access_group(self, args: dict, actor: str) -> dict:
        del actor
        from lib.gui_actions import GuiError, group_folder

        try:
            folder = group_folder(self.shared, str(args.get("name") or ""))
        except GuiError as exc:
            raise AgentError(str(exc)) from exc
        return {"path": str(folder), "note": "Drop files in that folder. They are added to that group's documents."}

    def access_grant(self, args: dict, actor: str) -> dict:
        del actor
        from lib.gui_actions import GuiError, grant_group

        try:
            return grant_group(self.state, str(args.get("group") or ""), str(args.get("resource") or ""))
        except GuiError as exc:
            raise AgentError(str(exc)) from exc

    def access_snapshot(self, args: dict, actor: str) -> dict:
        from lib.gui_actions import GuiError, preview_snapshot

        try:
            preview = preview_snapshot(args.get("map"))
        except GuiError as exc:
            raise AgentError(str(exc)) from exc
        path = self.state / "group-map.json"
        payload = args.get("map")
        if isinstance(payload, str):
            path.write_text(payload)
        else:
            path.write_text(json.dumps(payload, indent=2) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if not args.get("apply"):
            preview["note"] = "Preview only. Press Apply after you check the names."
            return preview
        self._confirm(args, "APPLY")
        self._reauth(args, actor)
        client = self._chat_client()
        if client is None:
            raise AgentError("Chat is not answering yet. The snapshot is saved. Press Apply again when chat is up.")
        from lib.gui_actions import apply_snapshot

        try:
            apply_snapshot(client, self._env(), payload if isinstance(payload, dict) else json.loads(path.read_text()))
        except GuiError as exc:
            raise AgentError(str(exc)) from exc
        preview["applied"] = True
        preview["note"] = "Directory membership now matches this snapshot."
        return preview

    def security_lockdown(self, args: dict, actor: str) -> dict:
        del actor
        from lib.security.controls import write_lockdown

        self._confirm(args, "LOCKDOWN")
        self._phase("starting")
        write_lockdown(self.state / "lockdown")
        write_lockdown(self.state / "runtime" / "lockdown")
        return {
            "note": "Ordinary chat sign-in stops. The break-glass account still signs in. Logs were kept. The office firewall was not changed.",
        }

    def security_breakglass(self, args: dict, actor: str) -> dict:
        del actor
        from lib.security.controls import new_breakglass

        self._confirm(args, "ROTATE")
        creds = new_breakglass()
        secret_dir = self.state / "secrets"
        secret_dir.mkdir(parents=True, exist_ok=True)
        password_path = secret_dir / "breakglass.password"
        totp_path = secret_dir / "breakglass.totp"
        password_path.write_text(creds["password"] + "\n")
        totp_path.write_text(creds["totp_secret"] + "\n")
        password_path.chmod(0o600)
        totp_path.chmod(0o600)
        email = "admin"
        admin = self.state / "admin-credentials"
        if admin.exists():
            for line in admin.read_text().splitlines():
                if line.startswith("email="):
                    email = line.split("=", 1)[1]
        admin.write_text(f"email={email}\npassword={creds['password']}\n")
        admin.chmod(0o600)
        return {
            "email": email,
            "password": creds["password"],
            "totp_secret": creds["totp_secret"],
            "note": "Shown once on this page. Restart Wingman from Updates so chat reads the new password.",
        }

    def security_rotate(self, args: dict, actor: str) -> dict:
        del actor
        from lib.security.controls import fresh_secrets

        self._confirm(args, "ROTATE")
        self._phase("starting")
        generated = fresh_secrets()
        secret_dir = self.state / "secrets"
        secret_dir.mkdir(parents=True, exist_ok=True)
        from lib.gui_actions import set_env_keys

        set_env_keys(self.state, generated)
        for key, value in generated.items():
            path = secret_dir / key.lower()
            path.write_text(value + "\n")
            path.chmod(0o600)
        return {"note": "Service secrets were rotated and were not shown. Chat will restart when you apply updates."}

    def security_domain(self, args: dict, actor: str) -> dict:
        del actor
        from lib.gui_actions import GuiError, check_domain, domain_note, load_answers, save_answers

        self._confirm(args, "DOMAIN")
        try:
            host = check_domain(str(args.get("name") or ""))
        except GuiError as exc:
            raise AgentError(str(exc)) from exc
        self._phase("starting")
        answers = load_answers(self.state)
        answers["domain"] = host
        answers["webui_url"] = f"https://{host}"
        save_answers(self.state, answers)
        if self._office_server():
            from lib.setup import set_domain

            try:
                result = set_domain(host)
            except SystemExit as exc:
                raise AgentError(str(exc) or "The hostname was saved, but the certificate step did not finish. Press Set domain again.") from exc
            return {"host": host, "note": result.get("domain_help") or domain_note(host), "url": result.get("url", "")}
        return {"host": host, "note": domain_note(host)}

    def security_uninstall(self, args: dict, actor: str) -> dict:
        del actor
        purge = bool(args.get("purge"))
        self._confirm(args, "PURGE" if purge else "UNINSTALL")
        self._phase("starting")
        volumes: list[str] = []
        try:
            from lib.volumes import kept_volume_message, list_kept_volumes

            volumes = list(list_kept_volumes())
            note = kept_volume_message(volumes) if purge else "These volumes would stay: " + (", ".join(volumes) or "none listed")
        except Exception:
            note = "Docker volumes could not be listed from here."
        if not self._office_server():
            return {
                "ran": False,
                "purge": purge,
                "volumes": volumes,
                "note": note + " On the office server this stops Wingman.",
            }
        from lib.cli import cmd_uninstall

        class _Args:
            yes = True
            purge = purge

        try:
            cmd_uninstall(_Args())
        except SystemExit as exc:
            raise AgentError(str(exc) or "Uninstall did not finish.") from exc
        return {"ran": True, "purge": purge, "volumes": volumes, "note": note}

    def security_advanced(self, args: dict, actor: str) -> dict:
        del actor
        from lib.gui_actions import GuiError, save_advanced

        self._confirm(args, "ADVANCED")
        try:
            return save_advanced(
                self.state,
                {
                    "skip_firewall": args.get("skip_firewall"),
                    "skip_egress": args.get("skip_egress"),
                    "apply_cis": args.get("apply_cis"),
                },
            )
        except GuiError as exc:
            raise AgentError(str(exc)) from exc

    def settings_advanced(self, args: dict, actor: str) -> dict:
        del actor
        from lib.gui_actions import GuiError, save_advanced

        try:
            return save_advanced(
                self.state,
                {"max_upload_bytes": args.get("max_upload_bytes"), "student_id_regex": args.get("student_id_regex")},
            )
        except GuiError as exc:
            raise AgentError(str(exc)) from exc

    def updates_advanced(self, args: dict, actor: str) -> dict:
        del actor
        from lib.gui_actions import GuiError, save_advanced

        try:
            return save_advanced(self.state, {"manifest_url": args.get("manifest_url")})
        except GuiError as exc:
            raise AgentError(str(exc)) from exc

    def sources_sync(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.sources import Store

        rows = Store(self.state).sync_due()
        if not rows:
            return {"note": "No knowledge source was due.", "rows": []}
        return {"note": "Checked the sources that were due.", "rows": rows}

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

    def _refresh_runtime_env(self) -> None:
        from lib.env_scope import write_service_envs

        write_service_envs(self._env(), self.state / "env.d")

    def _sync_aliases(self, role_map: dict | None = None) -> list:
        """Push wingman-* presets when a chat client is available.

        Install and `wingman models set` call the same helper with a live client.
        The admin agent uses one when it is executing, or when a test installed a fake.
        """
        from lib.models import ROLES, alias_for, group_ids_for_models, sync_role_aliases

        client = getattr(self, "webui", None)
        if client is None and self.execute:
            from lib.webui import WebUI

            env = self._env()
            client = WebUI("http://127.0.0.1", env.get("WEBUI_ADMIN_EMAIL", ""), env.get("WEBUI_ADMIN_PASSWORD", ""))
        if client is None:
            return []
        env = self._env()
        if role_map is None:
            role_map = {role: env.get(f"WINGMAN_ROLE_{role.upper()}", "") for role in ROLES}
        else:
            role_map = {role: str((role_map or {}).get(role) or "") for role in ROLES}
        engine = str(env.get("WINGMAN_ENGINE") or "ollama").lower()
        served = (env.get("VLLM_SERVED_NAME") or alias_for("main")) if engine in {"vllm", "both"} else ""
        group_ids = list(getattr(self, "model_group_ids", None) or []) or group_ids_for_models(client, env)
        synced = sync_role_aliases(client, role_map, group_ids, served_by_engine=served)
        try:
            client.signin()
            client.request("GET", "/api/models")
        except Exception as exc:
            print(f"The alias was saved. The chat model list will refresh when the chat service answers: {exc}")
        return synced

    def _update_env(self, updates: dict) -> None:
        from lib.render_env import quote_env

        path = self.state / "env"
        lines = path.read_text().splitlines() if path.exists() else []
        seen = set()
        rewritten = []
        for line in lines:
            key = line.split("=", 1)[0] if "=" in line else ""
            if key in updates:
                seen.add(key)
                if updates[key] is None:
                    continue
                rewritten.append(f"{key}={quote_env(str(updates[key]))}")
            else:
                rewritten.append(line)
        for key, value in updates.items():
            if key not in seen and value is not None:
                rewritten.append(f"{key}={quote_env(str(value))}")
        path.write_text("\n".join(rewritten) + "\n")
        os.chmod(path, 0o600)

    def _connections(self) -> ConnectionBook:
        runtime = self.state / "runtime"
        return ConnectionBook(
            runtime / "connections.json",
            self.state / "secrets" / "connections.key",
            self.state / "secrets" / "connections",
        )

    def _connection_call(self, action):
        try:
            return action()
        except ConnectionError as exc:
            raise AgentError(str(exc)) from exc

    def _sees_every_connection(self, actor: str) -> bool:
        for row in self._sessions().values():
            if row.get("upn") == actor and expand_groups(row.get("groups") or []) & {ADMIN_GROUP, AUDITOR_GROUP}:
                return True
        return False

    def connections_catalog(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.connections import catalog

        return {"catalog": catalog()}

    def connections_list(self, args: dict, actor: str) -> dict:
        del args
        rows = self._connections().list_rows(actor, see_all=self._sees_every_connection(actor))
        return {"connections": rows}

    def connections_save(self, args: dict, actor: str) -> dict:
        book = self._connections()
        saved = self._connection_call(
            lambda: book.connect(
                actor,
                str(args.get("product") or ""),
                str(args.get("token") or ""),
                org_url=str(args.get("org_url") or ""),
                read_only=bool(args.get("read_only", True)),
                allow_groups=args.get("allow_groups") or [],
                deny_groups=args.get("deny_groups") or [],
                confirm=str(args.get("confirm") or ""),
            )
        )
        self._audit_scan("connector", str(saved.get("id") or ""), saved.get("skillspector") or {}, actor)
        return saved

    def connections_approve(self, args: dict, actor: str) -> dict:
        book = self._connections()
        saved = self._connection_call(
            lambda: book.approve(
                actor,
                str(args.get("id") or ""),
                admin=ADMIN_GROUP in self._actor_groups(actor),
                confirm=str(args.get("confirm") or ""),
            )
        )
        self._audit_scan("connector", str(saved.get("id") or ""), saved.get("skillspector") or {}, actor)
        return saved

    def connections_disconnect(self, args: dict, actor: str) -> dict:
        book = self._connections()
        admin = self._sees_every_connection(actor) and ADMIN_GROUP in self._actor_groups(actor)
        return self._connection_call(
            lambda: book.disconnect(
                actor,
                str(args.get("id") or ""),
                confirm=str(args.get("confirm") or ""),
                admin=admin,
            )
        )

    def connections_plan(self, args: dict, actor: str) -> dict:
        book = self._connections()
        return self._connection_call(
            lambda: book.plan(
                actor,
                str(args.get("id") or ""),
                write=bool(args.get("write")),
                confirm=str(args.get("confirm") or ""),
                text=str(args.get("text") or ""),
            )
        )

    def _audit_scan(self, kind: str, target: str, report: dict, actor: str) -> None:
        fields = audit_fields(report)
        fields["kind"] = kind
        fields["target"] = target
        fields["outcome"] = "blocked" if report.get("blocked") else "scanned"
        self._audit("skillspector.scan", fields, actor)

    def _scanner_policy_path(self) -> Path:
        return policy_path_for(self.state / "runtime" / "skills.json")

    def skillspector_policy_get(self, args: dict, actor: str) -> dict:
        del args, actor
        policy = load_scanner_policy(self._scanner_policy_path())
        return {
            "block_at": policy["block_at"],
            "llm_local": bool(policy.get("llm_local")),
            "approved_version": policy.get("approved_version") or "",
            "approved_commit": policy.get("approved_commit") or "",
        }

    def skillspector_policy_save(self, args: dict, actor: str) -> dict:
        del actor
        self._confirm(args, "SAVE")
        try:
            policy = set_block(
                self._scanner_policy_path(),
                str(args.get("block_at") or "high"),
                llm_local=bool(args.get("llm_local")),
            )
        except ScanError as exc:
            raise AgentError(str(exc)) from exc
        self._skill_call(lambda: reapply_threshold(self._skills_path()))
        return {"block_at": policy["block_at"], "llm_local": bool(policy.get("llm_local"))}

    def skillspector_update(self, args: dict, actor: str) -> dict:
        self._confirm(args, "UPDATE")
        try:
            policy = approve_pin(self._scanner_policy_path())
        except ScanError as exc:
            raise AgentError(str(exc)) from exc
        skills = self._skill_call(lambda: rescan_shared(self._skills_path()))
        connections = self._connection_call(lambda: self._connections().rescan())
        for row in skills:
            report = dict(row.get("skillspector") or {})
            report["version"] = report.get("version") or policy.get("approved_version")
            report["commit"] = report.get("commit") or policy.get("approved_commit")
            self._audit_scan("skill", str(row.get("id") or ""), report, actor)
        for row in connections:
            report = dict(row.get("skillspector") or {})
            report["version"] = report.get("version") or policy.get("approved_version")
            report["commit"] = report.get("commit") or policy.get("approved_commit")
            self._audit_scan("connector", str(row.get("id") or ""), report, actor)
        return {
            "skills": [row.get("id") for row in skills],
            "connections": [row.get("id") for row in connections],
            "approved_commit": policy.get("approved_commit"),
        }

    def skillspector_review(self, args: dict, actor: str) -> dict:
        self._confirm(args, "REVIEW")
        policy = load_scanner_policy(self._scanner_policy_path())
        if not policy.get("llm_local"):
            raise AgentError("Local model review is off. Turn it on before asking the server model.")
        skill_id = str(args.get("id") or "")
        queued = self.skills_pending({}, actor)
        found = next((row for row in queued["skills"] + queued["blocked"] if row["id"] == skill_id), None)
        if found is None:
            raise AgentError("That skill is not waiting for a review.")
        try:
            reviewed = scan_text(
                str(found.get("body") or ""),
                kind="skill",
                llm=True,
                policy_path=self._scanner_policy_path(),
                force=True,
            )
            merged = merge_review(found.get("skillspector") or {}, reviewed, policy["block_at"])
            stored = self._skill_call(lambda: record_llm_review(self._skills_path(), skill_id, merged))
        except ScanError as exc:
            raise AgentError(str(exc)) from exc
        self._audit_scan("skill-llm", skill_id, merged, actor)
        return {"id": skill_id, "skillspector_llm": stored.get("skillspector_llm") or merged, "llm": True, "provider": "ollama"}

    def copilot_policy(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.copilot import load_policy

        return {"policy": load_policy(self.state / "runtime")}

    def copilot_save(self, args: dict, actor: str) -> dict:
        del actor
        from lib.copilot import CopilotError, save_policy
        from lib.render_env import MS365_DRAFT_SCOPES, MS365_DRAFT_TOOLS, MS365_SCOPES

        self._confirm(args, "SAVE")
        try:
            policy = save_policy(
                self.state / "runtime",
                {"groups": args.get("groups") or {}, "m365_drafts": bool(args.get("m365_drafts"))},
            )
        except CopilotError as exc:
            raise AgentError(str(exc)) from exc
        drafts = bool(policy.get("m365_drafts"))
        self._update_env(
            {
                "MS365_DRAFTS": "true" if drafts else "false",
                "MS365_SCOPES": MS365_DRAFT_SCOPES if drafts else MS365_SCOPES,
                "MS365_ENABLED_TOOLS": MS365_DRAFT_TOOLS if drafts else "",
            }
        )
        return {
            "policy": policy,
            "sent": False,
            "note": "Draft saving is opt-in and never sends mail. The Microsoft 365 container uses it the next time the stack starts.",
        }

    def copilot_template(self, args: dict, actor: str) -> dict:
        from lib.copilot import CopilotError, save_template

        self._confirm(args, "SAVE")
        content = str(args.pop("content_b64", "") or "")
        try:
            return save_template(
                self.state / "runtime",
                str(args.get("group") or ""),
                str(args.get("kind") or ""),
                content,
                actor,
            )
        except CopilotError as exc:
            raise AgentError(str(exc)) from exc

    def branding_get(self, args: dict, actor: str) -> dict:
        del args, actor
        from lib.branding import describe, load

        return {"branding": describe(load(self.state / "runtime"), "/admin")}

    def branding_save(self, args: dict, actor: str) -> dict:
        del actor
        from lib.branding import BrandingError, commit, load

        files = {}
        for key in ("logo_light", "logo_dark", "favicon"):
            files[key] = str(args.pop(key + "_b64", "") or "")
        reference = str(args.pop("exception_reference", "") or "")
        self._confirm(args, "SAVE")
        current = load(self.state / "runtime")
        kind = str(args.get("license_exception") or "")
        if not reference and kind == (current.get("license_exception") or ""):
            reference = current.get("exception_reference") or ""
        clear = set()
        for key in ("logo_light", "logo_dark", "favicon"):
            if args.pop("clear_" + key, False):
                clear.add(key)
        fields = {
            "organization_name": args.get("organization_name", ""),
            "assistant_name": args.get("assistant_name", ""),
            "accent": args.get("accent", ""),
            "primary": args.get("primary", ""),
            "sign_in_message": args.get("sign_in_message", ""),
            "welcome": args.get("welcome", ""),
            "support_contact": args.get("support_contact", ""),
            "footer": args.get("footer", ""),
            "license_exception": kind,
            "exception_reference": reference,
        }
        try:
            record = commit(self.state / "runtime", fields, files, clear)
        except BrandingError as exc:
            raise AgentError(str(exc)) from exc
        from lib.branding import describe, webui_env

        self._update_env(webui_env(record))
        return {"branding": describe(record, "/admin")}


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


def _mail_address(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    if len(text) > 254 or text.count("@") != 1 or any(char in text for char in "\r\n\x00 "):
        raise AgentError("That email address is not allowed.")
    return text


def _plain(value: str, message: str) -> str:
    text = value.strip()
    if any(char in text for char in "\r\n\x00") or len(text) > 200:
        raise AgentError(message)
    return text


def _port(value) -> int:
    text = str(value or "587").strip() or "587"
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise AgentError("That mail port is not allowed.")
    return int(text)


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
