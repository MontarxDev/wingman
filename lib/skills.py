"""Personal skills and the approval path that shares them.

Open WebUI workspace skills and community sharing stay off. A skill here is
an instruction the person wrote. Sharing it does not add a file, a group, or
a tool the reader did not already have.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from difflib import unified_diff
from pathlib import Path

from lib.compat import in_group
from lib.skillspector import ScanError, load_policy, policy_path_for, scan_text
from urllib.parse import urlsplit

SKILL_APPROVER_GROUP = "Wingman-SkillApprovers"

_LOCK = threading.Lock()
_URL = re.compile(r"https?://[^\s)>\"]+", re.IGNORECASE)
_INJECTION = re.compile(
    r"ignore (?:all |any |the )?(?:previous|prior|above) instructions|"
    r"disregard (?:the )?(?:system|developer) prompt|"
    r"reveal (?:your )?(?:system|hidden) prompt|"
    r"you are now (?:a |an )?(?:new )?(?:assistant|system|admin)",
    re.IGNORECASE,
)
_EXFIL = re.compile(
    r"\bexfiltrat|"
    r"send (?:the |these |all )?(?:documents|files|secrets|passwords|chats|data) to|"
    r"upload (?:the |these )?(?:documents|files|chat) to|"
    r"\bwebhook\b|"
    r"\bcurl\s+https?://",
    re.IGNORECASE,
)
_CODE = re.compile(r"\bcode runner\b|\brun (?:this |the )?code\b|\bpython exec\b|\bterminal command\b", re.IGNORECASE)
_WEB = re.compile(r"\bweb search\b|\bbrowse the web\b|\bsearxng\b", re.IGNORECASE)
_CONNECTOR = re.compile(r"\bconnector\b|\bmicrosoft graph\b|\boutlook\b|\bmcp server\b", re.IGNORECASE)
_TOOL = re.compile(r"\btool call\b|\bfunction call\b|\buse the tools\b", re.IGNORECASE)


class SkillError(Exception):
    pass


def scan(text: str, flags: dict | None = None) -> dict:
    """Flag outside calls and risky instructions. A hit needs an administrator."""
    flags = flags or {}
    findings: list[dict] = []
    for url in _public_urls(text or ""):
        findings.append({"kind": "url", "detail": "The instruction contains an external URL."})
        break
    if text and _INJECTION.search(text):
        findings.append({"kind": "injection", "detail": "The instruction tries to override the assistant."})
    if text and _EXFIL.search(text):
        findings.append({"kind": "exfil", "detail": "The instruction asks to send data somewhere else."})
    if (text and _TOOL.search(text)) or flags.get("tools"):
        findings.append({"kind": "tool", "detail": "The skill uses tools."})
    if (text and _CODE.search(text)) or flags.get("code"):
        findings.append({"kind": "code", "detail": "The skill uses the code runner."})
    if (text and _WEB.search(text)) or flags.get("web"):
        findings.append({"kind": "web", "detail": "The skill uses web search."})
    if (text and _CONNECTOR.search(text)) or flags.get("connectors"):
        findings.append({"kind": "connector", "detail": "The skill uses a connector."})
    return {"findings": findings, "needs_admin": bool(findings)}


def diff_text(previous: str, current: str) -> str:
    lines = unified_diff(
        (previous or "").splitlines(),
        (current or "").splitlines(),
        fromfile="shared",
        tofile="proposed",
        lineterm="",
    )
    text = "\n".join(lines)
    if len(text) > 8000:
        return text[:8000] + "\n…"
    return text


def approver_groups(path: Path, email: str) -> list[str]:
    data = _read(path)
    address = email.strip().lower()
    found = []
    for group, people in (data.get("approvers") or {}).items():
        if address in [str(item).strip().lower() for item in people or []]:
            found.append(str(group))
    return sorted(found)


def create(path: Path, owner: str, title: str, body: str, flags: dict | None = None, now: datetime | None = None) -> dict:
    address = _email(owner)
    skill = _blank(address, _title(title), _body(body), _flags(flags), now)
    skill["status"] = "personal"
    skill["scope"] = "personal"
    _apply_scan(skill, path)

    def change(data: dict) -> dict:
        data["skills"].append(skill)
        return _owner_view(skill)

    return _update(path, change)


def update(path: Path, skill_id: str, owner: str, title: str, body: str, flags: dict | None = None, now: datetime | None = None) -> dict:
    address = _email(owner)

    def change(data: dict) -> dict:
        skill = _owned(data, skill_id, address)
        skill["title"] = _title(title)
        skill["body"] = _body(body)
        skill["flags"] = _flags(flags)
        skill["version"] = int(skill.get("version") or 1) + 1
        skill["updated_at"] = _stamp(now)
        _apply_scan(skill, path)
        if skill.get("scan_blocked") and skill["status"] in {"approved", "pending", "changes"}:
            skill["status"] = "blocked"
            _history(skill, address, "The scanner blocked this edit before approval.")
        elif skill["status"] == "approved":
            skill["status"] = "pending"
            _history(skill, address, "An edit sent this shared skill back through approval.")
        elif skill["status"] == "revoked":
            skill["status"] = "personal"
            skill["scope"] = "personal"
            skill["group"] = ""
            skill["published_title"] = ""
            skill["published_body"] = ""
            _history(skill, address, "The owner started again from a revoked skill.")
        else:
            _history(skill, address, "The owner edited this skill.")
        return _owner_view(skill)

    return _update(path, change)


def submit(
    path: Path,
    skill_id: str,
    owner: str,
    scope: str,
    group: str,
    owner_groups: list[str],
    admin_email: str = "",
    now: datetime | None = None,
) -> dict:
    address = _email(owner)
    wanted = scope.strip().lower()
    if wanted not in {"group", "org"}:
        raise SkillError("Share a skill with one of your groups, or with the whole organization.")
    target = group.strip()
    if wanted == "group":
        if not target or target not in set(owner_groups or []):
            raise SkillError("You can submit a skill only to a group you belong to.")
    else:
        target = ""

    def change(data: dict) -> dict:
        skill = _owned(data, skill_id, address)
        if skill["status"] == "pending":
            raise SkillError("This skill is already waiting for approval.")
        skill["scope"] = wanted
        skill["group"] = target
        skill["updated_at"] = _stamp(now)
        _apply_scan(skill, path)
        if skill.get("scan_blocked"):
            skill["status"] = "blocked"
            _history(skill, address, "The scanner blocked this skill before approval.")
        else:
            skill["status"] = "pending"
            _history(skill, address, "Submitted for approval.")
        view = _owner_view(skill)
        view["notify"] = _recipients(data, skill, admin_email)
        return view

    return _update(path, change)


def decide(
    path: Path,
    skill_id: str,
    action: str,
    actor: str,
    reason: str,
    *,
    is_admin: bool,
    approver_groups_for_actor: list[str],
    now: datetime | None = None,
) -> dict:
    choice = action.strip().lower()
    if choice not in {"approve", "reject", "changes"}:
        raise SkillError("Choose approve, reject, or request changes.")
    if choice in {"reject", "changes"} and len(reason.strip()) < 3:
        raise SkillError("Give a reason before you reject this skill or ask for changes.")
    address = _email(actor)

    def change(data: dict) -> dict:
        skill = _find(data, skill_id)
        if skill.get("scan_blocked") or skill["status"] == "blocked":
            raise SkillError("This skill is blocked by the scanner and cannot be approved.")
        if skill["status"] != "pending":
            raise SkillError("This skill is not waiting for approval.")
        _can_decide(skill, is_admin, approver_groups_for_actor)
        skill["updated_at"] = _stamp(now)
        skill["decided_by"] = address
        skill["decision_reason"] = reason.strip()
        if choice == "approve":
            skill["status"] = "approved"
            skill["share_suspended"] = False
            skill["published_title"] = skill["title"]
            skill["published_body"] = skill["body"]
            _history(skill, address, "Approved.")
        elif choice == "changes":
            skill["status"] = "changes"
            _history(skill, address, reason.strip())
        elif skill.get("published_body"):
            skill["status"] = "approved"
            skill["title"] = skill.get("published_title") or skill["title"]
            skill["body"] = skill["published_body"]
            _history(skill, address, "Rejected the edit. The shared copy stays.")
        else:
            skill["status"] = "rejected"
            _history(skill, address, reason.strip())
        view = review_view(skill)
        view["notify"] = [skill["owner"]]
        return view

    return _update(path, change)


def revoke(path: Path, skill_id: str, actor: str, reason: str, now: datetime | None = None) -> dict:
    if len(reason.strip()) < 3:
        raise SkillError("Give a reason before you unshare this skill.")
    address = _email(actor)

    def change(data: dict) -> dict:
        skill = _find(data, skill_id)
        skill["status"] = "revoked"
        skill["published_title"] = ""
        skill["published_body"] = ""
        skill["updated_at"] = _stamp(now)
        skill["decided_by"] = address
        skill["decision_reason"] = reason.strip()
        _history(skill, address, reason.strip())
        view = review_view(skill)
        view["notify"] = [skill["owner"]]
        return view

    return _update(path, change)


def use(path: Path, skill_id: str, email: str, groups: list[str], now: datetime | None = None) -> dict:
    address = _email(email)

    def change(data: dict) -> dict:
        skill = _find(data, skill_id)
        # Stop before any usage, grant, or saved-state change. A later blocked
        # scan wins over an older approval, including a still-present published copy.
        if skill.get("scan_blocked") or skill.get("status") == "blocked" or skill.get("share_suspended"):
            raise SkillError("This skill is blocked and cannot be used.")
        owner_copy = skill["owner"] == address and skill["status"] != "revoked"
        if owner_copy:
            shown = skill["body"]
            title = skill["title"]
        elif _reader(skill, address, groups):
            shown = skill.get("published_body") or ""
            title = skill.get("published_title") or skill["title"]
        else:
            raise SkillError("That skill is not available to you.")
        skill["usage"] = int(skill.get("usage") or 0) + 1
        skill["updated_at"] = _stamp(now)
        return {
            "id": skill["id"],
            "title": title,
            "body": shown,
            "owner": skill["owner"],
            "scope": skill["scope"],
            "group": skill["group"],
            "version": skill["version"],
            "usage": skill["usage"],
            "grants": [],
        }

    return _update(path, change)


def list_visible(path: Path, email: str, groups: list[str]) -> list[dict]:
    address = email.strip().lower()
    rows = []
    for skill in _read(path).get("skills") or []:
        if skill.get("owner") == address:
            rows.append(_owner_view(skill))
        elif _reader(skill, address, groups):
            rows.append(_shared_view(skill))
    return rows


def pending_for(path: Path, *, is_admin: bool, approver_groups_for_actor: list[str]) -> list[dict]:
    rows = []
    for skill in _read(path).get("skills") or []:
        if skill.get("status") != "pending":
            continue
        if is_admin or _covers(skill, approver_groups_for_actor):
            rows.append(review_view(skill))
    return rows


def blocked_for(path: Path, *, is_admin: bool, approver_groups_for_actor: list[str]) -> list[dict]:
    rows = []
    for skill in _read(path).get("skills") or []:
        if skill.get("status") != "blocked":
            continue
        if is_admin or _covers(skill, approver_groups_for_actor):
            rows.append(review_view(skill))
    return rows


def rescan_shared(path: Path, now: datetime | None = None) -> list[str]:
    """Scan shared and waiting skills again after an approved scanner pin."""

    def change(data: dict) -> list[str]:
        rescanned = []
        for skill in data.get("skills") or []:
            if skill.get("status") == "personal":
                continue
            text = skill.get("published_body") or skill.get("body") or ""
            if skill.get("status") == "approved":
                skill["body"] = text
            _apply_scan(skill, path, force=True)
            skill["updated_at"] = _stamp(now)
            if skill.get("scan_blocked"):
                skill["share_suspended"] = True
                skill["status"] = "blocked"
                _history(skill, "scanner", "A SkillSpector update blocked this shared skill.")
            elif skill.get("needs_admin") and skill.get("status") == "approved":
                skill["share_suspended"] = True
                skill["status"] = "pending"
                _history(skill, "scanner", "A SkillSpector update sent this skill back to an administrator.")
            elif skill.get("status") == "blocked":
                skill["status"] = "pending"
                _history(skill, "scanner", "A SkillSpector update cleared the block. It waits for approval.")
            rescanned.append({"id": skill["id"], "skillspector": dict(skill.get("skillspector") or {})})
        return rescanned

    return _update(path, change)


def record_llm_review(path: Path, skill_id: str, reviewed: dict) -> dict:
    def change(data: dict) -> dict:
        skill = _find(data, skill_id)
        skill["skillspector_llm"] = reviewed
        if reviewed.get("blocked"):
            skill["scan_blocked"] = True
            skill["needs_admin"] = True
            if skill.get("status") == "approved":
                skill["share_suspended"] = True
            if skill.get("status") in {"pending", "approved", "changes"}:
                skill["status"] = "blocked"
        return review_view(skill)

    return _update(path, change)


def reapply_threshold(path: Path) -> dict:
    """Use the saved scores under a new block level. This does not run the scanner."""

    def change(data: dict) -> dict:
        policy = load_policy(policy_path_for(path))
        for skill in data.get("skills") or []:
            saved = skill.get("skillspector")
            if not isinstance(saved, dict):
                continue
            from lib.skillspector import gate

            gated = gate(saved, policy["block_at"])
            local = scan(skill.get("body") or "", skill.get("flags") or {})
            skill["skillspector"] = gated
            skill["findings"] = local["findings"]
            skill["scan_blocked"] = bool(gated.get("blocked"))
            skill["needs_admin"] = bool(local["needs_admin"] or gated.get("needs_admin"))
            if skill["scan_blocked"] and skill.get("status") == "pending":
                skill["status"] = "blocked"
            elif not skill["scan_blocked"] and skill.get("status") == "blocked":
                skill["status"] = "pending"
        return policy

    return _update(path, change)


def library(path: Path, *, is_admin: bool = True, groups: list[str] | None = None) -> list[dict]:
    allowed = set(groups or [])
    rows = []
    for skill in _read(path).get("skills") or []:
        if skill.get("status") != "approved" or not skill.get("published_body"):
            continue
        if is_admin or skill.get("scope") == "org" or skill.get("group") in allowed:
            rows.append(review_view(skill))
    return rows


def history(path: Path, skill_id: str) -> dict:
    skill = _find(_read(path), skill_id)
    return {"id": skill["id"], "history": review_view(skill)["history"], "grants": []}


def set_approvers(path: Path, group: str, emails: list[str]) -> dict:
    name = _group(group)
    people = []
    for item in emails:
        people.append(_email(str(item)))

    def change(data: dict) -> dict:
        data.setdefault("approvers", {})
        data["approvers"][name] = sorted(set(people))
        return {"group": name, "emails": data["approvers"][name]}

    return _update(path, change)


def get_approvers(path: Path) -> dict:
    return dict(_read(path).get("approvers") or {})


def write_notice(path: Path, recipients: list[str], skill_id: str, message: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "at": _stamp(None),
        "skill_id": skill_id,
        "recipients": [item for item in recipients if item],
        "message": message,
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def read_notices(path: Path, limit: int = 20) -> list[dict]:
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows[-limit:]


def review_view(skill: dict) -> dict:
    return {
        "id": skill["id"],
        "owner": skill["owner"],
        "title": skill["title"],
        "body": skill["body"],
        "published_title": skill.get("published_title") or "",
        "published_body": skill.get("published_body") or "",
        "scope": skill["scope"],
        "group": skill["group"],
        "status": skill["status"],
        "version": skill["version"],
        "usage": skill.get("usage") or 0,
        "needs_admin": bool(skill.get("needs_admin")),
        "scan_blocked": bool(skill.get("scan_blocked")),
        "findings": list(skill.get("findings") or []),
        "skillspector": dict(skill.get("skillspector") or {}),
        "skillspector_llm": dict(skill.get("skillspector_llm") or {}),
        "diff": diff_text(skill.get("published_body") or "", skill.get("body") or ""),
        "decision_reason": skill.get("decision_reason") or "",
        "history": [
            {
                "version": row.get("version"),
                "at": row.get("at") or "",
                "status": row.get("status") or "",
                "actor": row.get("actor") or "",
                "note": row.get("note") or "",
            }
            for row in skill.get("history") or []
        ],
        "grants": [],
    }


def _reader(skill: dict, email: str, groups: list[str]) -> bool:
    if skill.get("share_suspended"):
        return False
    visible = {"approved", "pending", "changes", "blocked"}
    if skill.get("status") not in visible or not skill.get("published_body"):
        return False
    if skill.get("scope") == "org":
        return True
    if skill.get("scope") == "group" and in_group(groups, str(skill.get("group") or "")):
        return True
    return False


def _covers(skill: dict, groups: list[str]) -> bool:
    if skill.get("needs_admin") or skill.get("scope") == "org":
        return False
    return skill.get("scope") == "group" and in_group(groups, str(skill.get("group") or ""))


def _can_decide(skill: dict, is_admin: bool, groups: list[str]) -> None:
    if is_admin:
        return
    if skill.get("needs_admin") or skill.get("scope") == "org":
        raise SkillError("This skill needs an administrator.")
    if not _covers(skill, groups):
        raise SkillError("You approve skills only for a group assigned to you.")


def _recipients(data: dict, skill: dict, admin_email: str) -> list[str]:
    admin = admin_email.strip().lower()
    if skill.get("needs_admin") or skill.get("scope") == "org":
        return [admin] if admin else []
    people = [str(item).strip().lower() for item in (data.get("approvers") or {}).get(skill.get("group"), [])]
    if people:
        return people
    return [admin] if admin else []


def _owner_view(skill: dict) -> dict:
    view = review_view(skill)
    view["shared_body"] = skill.get("published_body") or ""
    return view


def _shared_view(skill: dict) -> dict:
    return {
        "id": skill["id"],
        "owner": skill["owner"],
        "title": skill.get("published_title") or skill["title"],
        "body": skill.get("published_body") or "",
        "scope": skill["scope"],
        "group": skill["group"],
        "status": "approved",
        "version": skill["version"],
        "usage": skill.get("usage") or 0,
        "grants": [],
    }


def _apply_scan(skill: dict, store: Path, *, force: bool = False) -> dict:
    try:
        external = scan_text(
            skill.get("body") or "",
            kind="skill",
            policy_path=policy_path_for(store),
            force=force,
        )
    except ScanError as exc:
        raise SkillError(str(exc)) from exc
    local = scan(skill.get("body") or "", skill.get("flags") or {})
    skill["findings"] = local["findings"]
    skill["skillspector"] = external
    skill["scan_blocked"] = bool(external.get("blocked"))
    skill["needs_admin"] = bool(local["needs_admin"] or external.get("needs_admin") or external.get("blocked"))
    return external


def _blank(owner: str, title: str, body: str, flags: dict, now: datetime | None) -> dict:
    stamp = _stamp(now)
    skill = {
        "id": "sk_" + secrets.token_hex(8),
        "owner": owner,
        "title": title,
        "body": body,
        "published_title": "",
        "published_body": "",
        "scope": "personal",
        "group": "",
        "status": "personal",
        "version": 1,
        "usage": 0,
        "findings": [],
        "skillspector": {},
        "scan_blocked": False,
        "flags": dict(flags),
        "needs_admin": False,
        "decision_reason": "",
        "decided_by": "",
        "updated_at": stamp,
        "history": [],
    }
    _history(skill, owner, "Created.")
    return skill


def _history(skill: dict, actor: str, note: str) -> None:
    skill.setdefault("history", []).append(
        {
            "version": skill["version"],
            "at": skill.get("updated_at") or _stamp(None),
            "status": skill["status"],
            "actor": actor,
            "note": note,
        }
    )
    skill["history"] = skill["history"][-20:]


def _owned(data: dict, skill_id: str, owner: str) -> dict:
    skill = _find(data, skill_id)
    if skill["owner"] != owner:
        raise SkillError("You can change only a skill you created.")
    return skill


def _find(data: dict, skill_id: str) -> dict:
    for skill in data.get("skills") or []:
        if skill.get("id") == skill_id:
            return skill
    raise SkillError("That skill was not found.")


def _email(value: str) -> str:
    text = value.strip().lower()
    if "@" not in text or len(text) > 200:
        raise SkillError("Name the person's email address.")
    return text


def _title(value: str) -> str:
    text = value.strip()
    if not text or len(text) > 80:
        raise SkillError("Give the skill a short name.")
    return text


def _body(value: str) -> str:
    text = value.strip()
    if not text:
        raise SkillError("Write the instruction this skill should follow.")
    if len(text) > 8000:
        raise SkillError("That instruction is too long.")
    return text


def _flags(flags: dict | None) -> dict:
    raw = flags or {}
    return {
        "tools": bool(raw.get("tools")),
        "code": bool(raw.get("code")),
        "web": bool(raw.get("web")),
        "connectors": bool(raw.get("connectors")),
    }


def _group(value: str) -> str:
    text = value.strip()
    if not text or len(text) > 80 or "/" in text or "\\" in text:
        raise SkillError("Name the group.")
    return text


def _stamp(now: datetime | None) -> str:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _public_urls(text: str) -> list[str]:
    found = []
    for match in _URL.finditer(text):
        raw = match.group(0).rstrip(".,);")
        host = (urlsplit(raw).hostname or "").lower().rstrip(".")
        if not host or host in {"localhost", "host.docker.internal"} or "." not in host:
            continue
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            found.append(raw)
            continue
        if address.is_private or address.is_loopback or address.is_link_local:
            continue
        found.append(raw)
    return found


def _read(path: Path) -> dict:
    if not path.is_file():
        return {"skills": [], "approvers": {}}
    try:
        payload = json.loads(path.read_text() or "{}")
    except json.JSONDecodeError:
        return {"skills": [], "approvers": {}}
    if not isinstance(payload, dict):
        return {"skills": [], "approvers": {}}
    payload.setdefault("skills", [])
    payload.setdefault("approvers", {})
    return payload


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n")
    temporary.replace(path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _update(path: Path, change):
    with _LOCK:
        data = _read(path)
        result = change(data)
        _write(path, data)
        return result
