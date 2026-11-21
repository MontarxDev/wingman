"""Online, air-gapped, and a temporary online window.

Outbound traffic is never opened to the whole internet. Online mode allows the
package mirrors, the catalog host, and ClamAV. The model hub is named only on
the host rules that Wingman's downloader uses. Air-gap drops everything else
in the DOCKER-USER and WINGMAN-EGRESS chains and on the host, except the
internal DNS, time, directory, SIEM, and backup addresses. A timed window
fails closed: the timer reverts it, and a new boot starts air-gapped.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from lib.security.auditlog import append_event

MODES = ("online", "airgap", "window")
MIN_HOURS = 1
MAX_HOURS = 24
DEFAULT_HOURS = 2
NETWORK_PERMISSION = "network.mode"
ADMIN_GROUP = "Wingman-Admins"

PACKAGE_HOSTS = (
    "archive.ubuntu.com",
    "security.ubuntu.com",
)
CLAMAV_HOSTS = (
    "database.clamav.net",
    "db.local.clamav.net",
)
MODEL_HUB_HOSTS = (
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs-us-1.huggingface.co",
    "cas-bridge.xethub.hf.co",
    "hf.co",
    "ollama.com",
    "ollama.ai",
    "registry.ollama.ai",
)

_INTERNAL_PORTS = {
    "dns": (("udp", "53"), ("tcp", "53")),
    "time": (("udp", "123"),),
    "directory": (("tcp", "636"), ("tcp", "389")),
    "siem": (("tcp", "6514"),),
    "backup": (("tcp", "443"),),
}


class NetworkError(ValueError):
    pass


def mode_for_preset(name: str) -> str:
    """Finance and schools start air-gapped. Small business starts on the allowlist."""
    key = (name or "").strip().lower().replace("_", "-")
    if key in {"online", "airgap", "window"}:
        return key
    if key == "small-business":
        return "online"
    return "airgap"


def _now(moment: datetime | None = None) -> datetime:
    if moment is None:
        return datetime.now(timezone.utc)
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _stamp(moment: datetime) -> str:
    return _now(moment).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_stamp(value: str) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc)


def _state_path(root: Path) -> Path:
    return Path(root) / "network-mode.json"


def _default_state() -> dict:
    return {
        "mode": "airgap",
        "boot_id": "",
        "until": "",
        "hours": 0,
        "actor": "",
        "reason": "",
        "at": "",
        "kind": "boot",
        "two_person": False,
        "pending": None,
        "last_switch": None,
        "transfers": [],
        "blocked": [],
    }


def load_state(root: Path) -> dict:
    path = _state_path(root)
    state = _default_state()
    if path.is_file():
        try:
            loaded = json.loads(path.read_text() or "{}")
        except (OSError, json.JSONDecodeError):
            loaded = {}
        if isinstance(loaded, dict):
            state.update(loaded)
    policy = Path(root) / "network-policy.json"
    if policy.is_file():
        try:
            body = json.loads(policy.read_text() or "{}")
        except (OSError, json.JSONDecodeError):
            body = {}
        if isinstance(body, dict) and "two_person" in body:
            state["two_person"] = bool(body.get("two_person"))
    if state.get("mode") not in MODES:
        state["mode"] = "airgap"
    return state


def _write_state(root: Path, state: dict) -> None:
    path = _state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state, indent=2) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload.encode())
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _audit(audit_root: Path | None, event: str, fields: dict) -> None:
    if audit_root is None:
        return
    append_event(Path(audit_root), event, fields)


def read_boot_id(path: Path | None = None) -> str:
    boot = path or Path("/proc/sys/kernel/random/boot_id")
    try:
        return boot.read_text().strip()
    except OSError:
        return ""


def effective_mode(state: dict, *, now: datetime | None = None, boot_id: str = "") -> str:
    """A window that has expired, or that belongs to another boot, is air-gapped."""
    mode = state.get("mode") or "airgap"
    if mode != "window":
        return mode if mode in MODES else "airgap"
    moment = _now(now)
    until = _parse_stamp(str(state.get("until") or ""))
    if until is None or moment >= until:
        return "airgap"
    stored = str(state.get("boot_id") or "")
    if boot_id and stored and boot_id != stored:
        return "airgap"
    return "window"


def offline_forced(mode: str) -> bool:
    return mode == "airgap"


def downloads_open(mode: str) -> bool:
    return mode in {"online", "window"}


def offline_flags(mode: str) -> dict[str, str]:
    if offline_forced(mode):
        return {
            "HF_HUB_OFFLINE": "1",
            "WINGMAN_OLLAMA_PULL": "0",
            "WINGMAN_CATALOG_REFRESH": "0",
            "WINGMAN_MODEL_DOWNLOADS": "0",
        }
    return {
        "HF_HUB_OFFLINE": "1",
        "WINGMAN_OLLAMA_PULL": "1",
        "WINGMAN_CATALOG_REFRESH": "1",
        "WINGMAN_MODEL_DOWNLOADS": "1",
    }


def catalog_host(url: str) -> str:
    parsed = urlparse((url or "").strip())
    return (parsed.hostname or "").lower()


def load_internal(root: Path) -> dict[str, list[str]]:
    path = Path(root) / "network-internal.json"
    found = {key: [] for key in _INTERNAL_PORTS}
    if not path.is_file():
        return found
    try:
        body = json.loads(path.read_text() or "{}")
    except (OSError, json.JSONDecodeError):
        return found
    if not isinstance(body, dict):
        return found
    for key in found:
        values = body.get(key) or []
        if isinstance(values, str):
            values = [values]
        found[key] = [str(item).strip() for item in values if str(item).strip()]
    return found


def render_rules(
    mode: str,
    *,
    internal: dict[str, list[str]] | None = None,
    catalog: str = "",
) -> list[str]:
    """iptables rules for this mode. Air-gap ends in DROP on both chains."""
    opening = mode in {"online", "window"}
    targets = internal or {key: [] for key in _INTERNAL_PORTS}
    rules = [
        "-N WINGMAN-EGRESS",
        "-I DOCKER-USER 1 -j WINGMAN-EGRESS",
        "-A WINGMAN-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
        "-A OUTPUT -o lo -j ACCEPT",
        "-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ]
    for kind, ports in _INTERNAL_PORTS.items():
        for address in targets.get(kind) or []:
            for proto, port in ports:
                rules.append(f"-A WINGMAN-EGRESS -d {address} -p {proto} --dport {port} -j RETURN")
                rules.append(f"-A OUTPUT -d {address} -p {proto} --dport {port} -j ACCEPT")
    if opening:
        allowed = list(PACKAGE_HOSTS) + list(CLAMAV_HOSTS)
        host = catalog_host(catalog)
        if host:
            allowed.append(host)
        for name in allowed:
            rules.append(f"-A WINGMAN-EGRESS -m comment --comment wingman-allow {name} -j RETURN")
            rules.append(f"-A OUTPUT -m comment --comment wingman-allow {name} -j ACCEPT")
        for name in MODEL_HUB_HOSTS:
            rules.append(f"-A OUTPUT -m comment --comment wingman-downloader {name} -j ACCEPT")
    rules.append("-A WINGMAN-EGRESS -j DROP")
    rules.append("-A OUTPUT -j DROP")
    return rules


def rules_block_outbound(rules: list[str]) -> bool:
    """True when container and host traffic hit DROP, and the chains are linked."""
    text = "\n".join(rules)
    if "-I DOCKER-USER 1 -j WINGMAN-EGRESS" not in text:
        return False
    if "-A WINGMAN-EGRESS -j DROP" not in text or "-A OUTPUT -j DROP" not in text:
        return False
    if "0.0.0.0/0 -j ACCEPT" in text or "-j ACCEPT" == text.strip():
        return False
    return True


def _hours(value) -> int:
    if value is None or value == "":
        return DEFAULT_HOURS
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise NetworkError("The online window must be from 1 to 24 hours.") from exc
    if number < MIN_HOURS or number > MAX_HOURS:
        raise NetworkError("The online window must be from 1 to 24 hours.")
    return number


def validate_switch(*, mode: str, confirm: str, reason: str, mfa_ok: bool, hours=None) -> tuple[str, str, int | None]:
    if not mfa_ok:
        raise NetworkError("This action needs a fresh authenticator code.")
    why = (reason or "").strip()
    if not why:
        raise NetworkError("A reason is required.")
    chosen = (mode or "").strip().lower()
    if chosen not in MODES:
        raise NetworkError("The network mode must be online, air-gapped, or a timed window.")
    expected = "AIRGAP" if chosen == "airgap" else "ONLINE"
    if confirm != expected:
        raise NetworkError(f"Type {expected} to confirm.")
    window_hours = _hours(hours) if chosen == "window" else None
    return chosen, why, window_hours


def can_change(groups) -> bool:
    return ADMIN_GROUP in set(groups or [])


def _require_admin(groups) -> None:
    if not can_change(groups):
        raise NetworkError("That action is not available for this role.")


def _view(state: dict, *, now: datetime | None = None, boot_id: str = "") -> dict:
    mode = effective_mode(state, now=now, boot_id=boot_id)
    until = str(state.get("until") or "")
    remaining = 0
    if mode == "window":
        end = _parse_stamp(until)
        if end is not None:
            remaining = max(0, int((end - _now(now)).total_seconds()))
    last = state.get("last_switch") if isinstance(state.get("last_switch"), dict) else None
    return {
        "mode": mode,
        "stored": state.get("mode") or "airgap",
        "until": until if mode == "window" else "",
        "remaining_seconds": remaining,
        "hours": state.get("hours") or 0,
        "actor": state.get("actor") or "",
        "reason": state.get("reason") or "",
        "at": state.get("at") or "",
        "last_switch": last,
        "pending": state.get("pending"),
        "two_person": bool(state.get("two_person")),
        "can_change": False,
        "transfers": list(state.get("transfers") or []),
        "blocked": list(state.get("blocked") or []),
        "blocked_count": len(state.get("blocked") or []),
        "offline": offline_flags(mode),
        "rules": render_rules(mode if mode != "window" else "window"),
    }


def status(root: Path, *, now: datetime | None = None, boot_id: str = "", groups=None) -> dict:
    state = load_state(root)
    viewed = _view(state, now=now, boot_id=boot_id)
    viewed["can_change"] = can_change(groups)
    viewed["permission"] = NETWORK_PERMISSION if viewed["can_change"] else ""
    return viewed


def _apply(
    root: Path,
    state: dict,
    *,
    mode: str,
    actor: str,
    reason: str,
    kind: str,
    now: datetime,
    boot_id: str,
    hours: int | None,
    audit_root: Path | None,
    catalog: str,
    internal: dict | None,
    approver: str = "",
) -> dict:
    previous = effective_mode(state, now=now, boot_id=boot_id or str(state.get("boot_id") or ""))
    state = dict(state)
    state["mode"] = mode
    state["actor"] = actor
    state["reason"] = reason
    state["at"] = _stamp(now)
    state["kind"] = kind
    state["boot_id"] = boot_id or str(state.get("boot_id") or "")
    state["pending"] = None
    if mode == "window":
        span = hours if hours is not None else DEFAULT_HOURS
        state["hours"] = span
        state["until"] = _stamp(_now(now) + timedelta(hours=span))
        state["boot_id"] = boot_id
    else:
        state["hours"] = 0
        state["until"] = ""
    state["last_switch"] = {
        "actor": actor,
        "at": state["at"],
        "reason": reason,
        "from": previous,
        "to": mode,
        "kind": kind,
    }
    targets = internal if internal is not None else load_internal(root)
    rules = render_rules(mode, internal=targets, catalog=catalog)
    state["rules"] = rules
    _write_state(root, state)
    rules_path = Path(root) / "network-rules.v4"
    text = "\n".join(rules) + "\n"
    fd = os.open(rules_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode())
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    if mode == "window":
        units = Path(root) / "systemd"
        units.mkdir(parents=True, exist_ok=True)
        (units / "wingman-network-window.timer").write_text(window_timer(state["hours"]))
        (units / "wingman-network-window.service").write_text(window_service())
    event = {
        "window.start": "network.window.start",
        "window.extend": "network.window.extend",
        "window.revert": "network.window.revert",
    }.get(kind, "network.switch")
    _audit(
        audit_root,
        event,
        {
            "actor": actor,
            "at": state["at"],
            "reason": reason,
            "from": previous,
            "to": mode,
            "kind": kind,
            "approver": approver,
        },
    )
    viewed = _view(state, now=now, boot_id=state.get("boot_id") or "")
    viewed["alert"] = "network-mode"
    return viewed


def switch_mode(
    root: Path,
    *,
    actor: str,
    groups,
    mode: str,
    confirm: str,
    reason: str,
    mfa_ok: bool,
    hours=None,
    now: datetime | None = None,
    boot_id: str = "",
    audit_root: Path | None = None,
    catalog: str = "",
    internal: dict | None = None,
    approver: str = "",
) -> dict:
    _require_admin(groups)
    chosen, why, window_hours = validate_switch(
        mode=mode, confirm=confirm, reason=reason, mfa_ok=mfa_ok, hours=hours
    )
    moment = _now(now)
    state = load_state(root)
    current = effective_mode(state, now=moment, boot_id=boot_id or str(state.get("boot_id") or ""))
    if current == "window" and chosen == "window":
        kind = "window.extend"
    elif chosen == "window":
        kind = "window.start"
    else:
        kind = "switch"
    leaving = current == "airgap" and chosen in {"online", "window"}
    if state.get("two_person") and leaving and not approver:
        pending = {
            "actor": actor,
            "mode": chosen,
            "hours": window_hours,
            "reason": why,
            "confirm": confirm,
            "at": _stamp(moment),
        }
        state["pending"] = pending
        _write_state(root, state)
        _audit(
            audit_root,
            "network.pending",
            {"actor": actor, "at": pending["at"], "reason": why, "to": chosen, "kind": "pending"},
        )
        viewed = _view(state, now=moment, boot_id=boot_id)
        viewed["pending"] = pending
        viewed["alert"] = "network-mode"
        return viewed
    if approver:
        if approver.strip().lower() == (actor or "").strip().lower():
            raise NetworkError("A second admin has to approve leaving air-gap.")
        pending = state.get("pending") if isinstance(state.get("pending"), dict) else None
        if not pending:
            raise NetworkError("There is no request to leave air-gap.")
    return _apply(
        root,
        state,
        mode=chosen,
        actor=actor,
        reason=why,
        kind=kind,
        now=moment,
        boot_id=boot_id,
        hours=window_hours,
        audit_root=audit_root,
        catalog=catalog,
        internal=internal,
        approver=approver,
    )


def approve_exit(
    root: Path,
    *,
    actor: str,
    groups,
    confirm: str,
    reason: str,
    mfa_ok: bool,
    now: datetime | None = None,
    boot_id: str = "",
    audit_root: Path | None = None,
    catalog: str = "",
    internal: dict | None = None,
) -> dict:
    """A second admin approves a request to leave air-gap."""
    _require_admin(groups)
    state = load_state(root)
    pending = state.get("pending") if isinstance(state.get("pending"), dict) else None
    if not pending:
        raise NetworkError("There is no request to leave air-gap.")
    if (pending.get("actor") or "").strip().lower() == (actor or "").strip().lower():
        raise NetworkError("A second admin has to approve leaving air-gap.")
    return switch_mode(
        root,
        actor=str(pending.get("actor") or ""),
        groups=groups,
        mode=str(pending.get("mode") or ""),
        confirm=confirm,
        reason=reason,
        mfa_ok=mfa_ok,
        hours=pending.get("hours"),
        now=now,
        boot_id=boot_id,
        audit_root=audit_root,
        catalog=catalog,
        internal=internal,
        approver=actor,
    )


def revert_window(
    root: Path,
    *,
    now: datetime | None = None,
    boot_id: str = "",
    audit_root: Path | None = None,
    reason: str = "",
    catalog: str = "",
    internal: dict | None = None,
) -> dict:
    moment = _now(now)
    state = load_state(root)
    mode = effective_mode(state, now=moment, boot_id=boot_id or str(state.get("boot_id") or ""))
    if state.get("mode") != "window" and mode != "window":
        return _view(state, now=moment, boot_id=boot_id)
    why = reason or "The online window ended."
    if boot_id and state.get("boot_id") and boot_id != state.get("boot_id"):
        why = "The server started a new boot, so the window closed."
    return _apply(
        root,
        state,
        mode="airgap",
        actor="wingman",
        reason=why,
        kind="window.revert",
        now=moment,
        boot_id=boot_id or str(state.get("boot_id") or ""),
        hours=None,
        audit_root=audit_root,
        catalog=catalog,
        internal=internal,
    )


def fail_closed_on_boot(root: Path, *, boot_id: str, now: datetime | None = None, audit_root: Path | None = None) -> dict:
    """After a reboot a temporary window is gone. Online and air-gap stay as they were."""
    state = load_state(root)
    if state.get("mode") != "window":
        return _view(state, now=now, boot_id=boot_id)
    stored = str(state.get("boot_id") or "")
    if boot_id and stored and boot_id == stored:
        return _view(state, now=now, boot_id=boot_id)
    return revert_window(root, now=now, boot_id=boot_id, audit_root=audit_root)


def reconcile(root: Path, *, now: datetime | None = None, boot_id: str = "", audit_root: Path | None = None) -> dict:
    state = load_state(root)
    if state.get("mode") != "window":
        return _view(state, now=now, boot_id=boot_id)
    if effective_mode(state, now=now, boot_id=boot_id) == "airgap":
        return revert_window(root, now=now, boot_id=boot_id, audit_root=audit_root)
    return _view(state, now=now, boot_id=boot_id)


def seed_installed_mode(root: Path, mode: str, *, actor: str = "installer") -> dict:
    chosen = mode_for_preset(mode)
    if chosen == "window":
        chosen = "airgap"
    state = load_state(root)
    moment = _now()
    return _apply(
        root,
        state,
        mode=chosen,
        actor=actor,
        reason="Preset default from setup.",
        kind="switch",
        now=moment,
        boot_id=read_boot_id(),
        hours=None,
        audit_root=None,
        catalog="",
        internal=load_internal(root),
    )


def record_transfer(root: Path, host: str, nbytes: int) -> None:
    if not host or nbytes < 0:
        return
    state = load_state(root)
    rows = list(state.get("transfers") or [])
    rows.append({"host": host, "bytes": int(nbytes), "at": _stamp(_now())})
    state["transfers"] = rows[-200:]
    _write_state(root, state)


def record_blocked(root: Path, host: str) -> None:
    state = load_state(root)
    rows = list(state.get("blocked") or [])
    rows.append({"host": host or "-", "at": _stamp(_now())})
    state["blocked"] = rows[-200:]
    _write_state(root, state)


def window_timer(hours: int) -> str:
    span = _hours(hours)
    return (
        "[Unit]\n"
        "Description=Close the Wingman online window\n"
        "\n"
        "[Timer]\n"
        f"OnActiveSec={span}h\n"
        "AccuracySec=1min\n"
        "Persistent=false\n"
        "Unit=wingman-network-window.service\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def window_service() -> str:
    return (
        "[Unit]\n"
        "Description=Return Wingman to air-gap when the online window ends\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/bin/python3 /opt/wingman/scripts/jobs.py network-revert\n"
    )


def boot_unit() -> str:
    return (
        "[Unit]\n"
        "Description=Start Wingman air-gapped when a temporary window does not belong to this boot\n"
        "DefaultDependencies=no\n"
        "Before=network-pre.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/bin/python3 /opt/wingman/scripts/jobs.py network-boot\n"
        "\n"
        "[Install]\n"
        "WantedBy=network-pre.target\n"
    )


def status_text(root: Path) -> str:
    viewed = status(root)
    line = f"mode={viewed['mode']}"
    if viewed["mode"] == "window" and viewed["until"]:
        line += f" until={viewed['until']}"
    last = viewed.get("last_switch") or {}
    if last:
        line += f" last={last.get('at', '')} by={last.get('actor', '')} reason={last.get('reason', '')}"
    line += f" blocked={viewed['blocked_count']}"
    return line
