"""Online, air-gapped, and a temporary online window.

Outbound traffic is never opened to the whole internet. Container HTTP and
HTTPS stay on the egress proxy and its name allowlist. The host allows the
package mirrors, the catalog, and ClamAV through the wingman-allow ipset, and
the model hub only for the wingman-download user through the wingman-hub
ipset. Air-gap drops container traffic on docker0, br-+, and the container
subnet, and drops the host's own new outbound traffic. A timed window fails
closed: a transient timer reverts it, and a new boot starts air-gapped.

Internal allow entries are one host each, an IPv4 address or /32, or an IPv6
address or /128. A wider prefix, including 0.0.0.0/0, is refused on purpose.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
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
CONTAINER_SUBNET = "172.30.80.0/24"
DOWNLOAD_USER = "wingman-download"
ALLOW_SET = "wingman-allow"
HUB_SET = "wingman-hub"
PENDING_LIMIT = timedelta(hours=24)
WINDOW_LIMIT = timedelta(hours=24)
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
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


def _write_text(path: Path, text: str) -> None:
    """Mode 0600, set before the write, and a symlink is refused."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def _write_state(root: Path, state: dict) -> None:
    _write_text(_state_path(root), json.dumps(state, indent=2) + "\n")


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
    """A window that has expired, or that belongs to another boot, is air-gapped.

    The console and the CLI do not pass a boot id. An empty stored id or an
    empty current id is treated as a different boot, so the window closes.
    """
    mode = state.get("mode") or "airgap"
    if mode != "window":
        return mode if mode in MODES else "airgap"
    moment = _now(now)
    until = _parse_stamp(str(state.get("until") or ""))
    if until is None or moment >= until:
        return "airgap"
    stored = str(state.get("boot_id") or "")
    current = boot_id or read_boot_id()
    if not stored or not current or stored != current:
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
    """One hostname. A catalog URL that carries extra iptables text is refused."""
    text = (url or "").strip()
    if not text:
        return ""
    parsed = urlparse(text)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"https", "http"} or not _HOST_RE.fullmatch(host):
        raise NetworkError("The catalog address is not a single hostname.")
    if host != (parsed.netloc or "").lower():
        raise NetworkError("The catalog address is not a single hostname.")
    return host


def _one_host(value: str) -> str:
    """Accept a single address. Wider than /32 or /128 is refused, including 0.0.0.0/0."""
    text = (value or "").strip()
    if not text:
        raise NetworkError("An internal address is empty.")
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            if network.prefixlen != network.max_prefixlen:
                raise NetworkError(
                    f"{text} is wider than a single address. Internal rules allow one host, not a range."
                )
            address = network.network_address
        else:
            address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise NetworkError(f"{text} is not a single address.") from exc
    if address.is_unspecified:
        raise NetworkError(f"{text} is not a single address.")
    return str(address)


def load_internal(root: Path) -> dict[str, list[str]]:
    """Named internal hosts. Each entry must be one address, never a network range."""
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
        found[key] = [_one_host(str(item)) for item in values if str(item).strip()]
    return found


def chain_jumps() -> list[str]:
    """Appended, so they sit after the egress jump. One jump each, checked before adding."""
    return [
        "-A DOCKER-USER -j WINGMAN-NETMODE",
        "-A OUTPUT -j WINGMAN-OUT",
    ]


def render_rules(
    mode: str,
    *,
    internal: dict[str, list[str]] | None = None,
    catalog: str = "",
) -> list[str]:
    """Rules for WINGMAN-NETMODE and WINGMAN-OUT. The egress chain is not touched."""
    opening = mode in {"online", "window"}
    targets = internal or {key: [] for key in _INTERNAL_PORTS}
    host = catalog_host(catalog) if catalog else ""
    del host
    rules = [
        ":WINGMAN-NETMODE - [0:0]",
        ":WINGMAN-OUT - [0:0]",
        "-F WINGMAN-NETMODE",
        "-F WINGMAN-OUT",
        "-A WINGMAN-NETMODE -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
        "-A WINGMAN-OUT -o lo -j ACCEPT",
        "-A WINGMAN-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ]
    for kind, ports in _INTERNAL_PORTS.items():
        for address in targets.get(kind) or []:
            shown = _one_host(address)
            for proto, port in ports:
                rules.append(
                    f"-A WINGMAN-NETMODE -i docker0 -s {CONTAINER_SUBNET} -d {shown} -p {proto} --dport {port} -j RETURN"
                )
                rules.append(
                    f"-A WINGMAN-NETMODE -i br-+ -s {CONTAINER_SUBNET} -d {shown} -p {proto} --dport {port} -j RETURN"
                )
                rules.append(f"-A WINGMAN-OUT -d {shown} -p {proto} --dport {port} -j ACCEPT")
    if opening:
        rules.append(f"-A WINGMAN-OUT -m set --match-set {ALLOW_SET} dst -j ACCEPT")
        rules.append(
            f"-A WINGMAN-OUT -m owner --uid-owner {DOWNLOAD_USER} -m set --match-set {HUB_SET} dst -j ACCEPT"
        )
    rules.append("-A WINGMAN-NETMODE -i docker0 -j DROP")
    rules.append("-A WINGMAN-NETMODE -i br-+ -j DROP")
    rules.append(f"-A WINGMAN-NETMODE -s {CONTAINER_SUBNET} -j DROP")
    rules.append("-A WINGMAN-OUT -j DROP")
    return rules


def render_restore(rules: list[str]) -> str:
    return "*filter\n" + "\n".join(rules) + "\nCOMMIT\n"


def allow_names(mode: str, catalog: str = "") -> list[str]:
    """Hostnames that belong in wingman-allow. The model hub is not one of them."""
    if mode not in {"online", "window"}:
        return []
    names = list(PACKAGE_HOSTS) + list(CLAMAV_HOSTS)
    host = catalog_host(catalog) if catalog else ""
    if host:
        names.append(host)
    return names


def render_ipset(mode: str, catalog: str = "") -> str:
    """The sets the host rules match. Air-gap flushes both sets and adds nothing."""
    del mode, catalog
    lines = [
        f"create {ALLOW_SET} hash:ip family inet -exist",
        f"flush {ALLOW_SET}",
        f"create {HUB_SET} hash:ip family inet -exist",
        f"flush {HUB_SET}",
    ]
    return "\n".join(lines) + "\n"


def _accept_is_scoped(line: str) -> bool:
    if "-j ACCEPT" not in line and "-j RETURN" not in line:
        return True
    markers = ("-d ", "--ctstate", "-o lo", "--match-set", "-i docker0", "-i br-+", "-s ")
    return any(marker in line for marker in markers)


def rules_block_outbound(rules: list[str]) -> bool:
    """True when container and host traffic hit a scoped DROP and every accept names a match."""
    text = "\n".join(rules)
    if ":WINGMAN-NETMODE" not in text or ":WINGMAN-OUT" not in text:
        return False
    if "-A WINGMAN-OUT -j DROP" not in text:
        return False
    if "-i docker0 -j DROP" not in text or "-i br-+ -j DROP" not in text:
        return False
    if f"-s {CONTAINER_SUBNET} -j DROP" not in text:
        return False
    if "0.0.0.0/0" in text or "WINGMAN-EGRESS" in text:
        return False
    return all(_accept_is_scoped(line) for line in rules)


def _privileged() -> bool:
    if os.environ.get("WINGMAN_IPTABLES_RESTORE") == "1":
        return True
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def _invoke(argv: list[str], text: str, runner) -> int:
    if runner is not None:
        result = runner(argv, text)
        return int(result)
    import subprocess

    completed = subprocess.run(argv, input=text, capture_output=True, text=True, check=False)
    return int(completed.returncode)


def apply_network_rules(rules: list[str], *, runner=None, ipset_text: str = "") -> None:
    """Load the two chains with iptables-restore --noflush. A second call does not duplicate jumps."""
    if runner is None and not _privileged():
        return
    if _invoke(["iptables-restore", "--noflush"], render_restore(rules), runner) != 0:
        raise NetworkError("The network rules could not be applied.")
    for chain, target in (("DOCKER-USER", "WINGMAN-NETMODE"), ("OUTPUT", "WINGMAN-OUT")):
        if _invoke(["iptables", "-C", chain, "-j", target], "", runner) == 0:
            continue
        if _invoke(["iptables", "-A", chain, "-j", target], "", runner) != 0:
            raise NetworkError("The network rules could not be applied.")
    if ipset_text and _invoke(["ipset", "restore"], ipset_text, runner) != 0:
        raise NetworkError("The network rules could not be applied.")


def download_refusal(root: Path) -> str:
    """Why a model pull is closed, or an empty string when it may proceed.

    A server with no mode file is not enforcing a mode yet. Once the mode file
    exists, the pull also has to see WINGMAN_OLLAMA_PULL=1.
    """
    root = Path(root)
    flag = None
    env_path = root / "env"
    if env_path.is_file():
        for line in env_path.read_text().splitlines():
            if line.startswith("WINGMAN_OLLAMA_PULL="):
                flag = line.split("=", 1)[1].strip().strip('"')
    if (root / "network-mode.json").is_file():
        if not downloads_open(effective_mode(load_state(root))):
            return "Model downloads are off while the server is air-gapped."
        if flag != "1":
            return "Model downloads are off. WINGMAN_OLLAMA_PULL is not 1."
    elif flag is not None and flag != "1":
        return "Model downloads are off. WINGMAN_OLLAMA_PULL is not 1."
    return ""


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


def _live_pending(pending, now: datetime | None = None):
    """A two-person request older than 24 hours is no longer waiting."""
    if not isinstance(pending, dict):
        return None
    at = _parse_stamp(str(pending.get("at") or ""))
    if at is None or _now(now) - at >= PENDING_LIMIT:
        return None
    return pending


def _traffic_path(root: Path) -> Path:
    return Path(root) / "network-traffic.json"


def load_traffic(root: Path) -> dict:
    path = _traffic_path(root)
    empty = {"transfers": [], "blocked": []}
    if not path.is_file():
        return empty
    try:
        body = json.loads(path.read_text() or "{}")
    except (OSError, json.JSONDecodeError):
        return empty
    if not isinstance(body, dict):
        return empty
    transfers = body.get("transfers") if isinstance(body.get("transfers"), list) else []
    blocked = body.get("blocked") if isinstance(body.get("blocked"), list) else []
    return {"transfers": transfers, "blocked": blocked}


def _write_traffic(root: Path, traffic: dict) -> None:
    _write_text(_traffic_path(root), json.dumps(traffic, indent=2) + "\n")


def _view(state: dict, *, now: datetime | None = None, boot_id: str = "", root: Path | None = None) -> dict:
    mode = effective_mode(state, now=now, boot_id=boot_id)
    until = str(state.get("until") or "")
    remaining = 0
    if mode == "window":
        end = _parse_stamp(until)
        if end is not None:
            remaining = max(0, int((end - _now(now)).total_seconds()))
    last = state.get("last_switch") if isinstance(state.get("last_switch"), dict) else None
    if root is not None:
        traffic = load_traffic(root)
        transfers = list(traffic["transfers"])
        blocked = list(traffic["blocked"])
    else:
        transfers = list(state.get("transfers") or [])
        blocked = list(state.get("blocked") or [])
    rules = state.get("rules") if isinstance(state.get("rules"), list) else None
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
        "pending": _live_pending(state.get("pending"), now),
        "two_person": bool(state.get("two_person")),
        "can_change": False,
        "transfers": transfers,
        "blocked": blocked,
        "blocked_count": len(blocked),
        "offline": offline_flags(mode),
        "rules": rules if rules is not None else render_rules("window" if mode == "window" else mode),
    }


def status(root: Path, *, now: datetime | None = None, boot_id: str = "", groups=None) -> dict:
    state = load_state(root)
    viewed = _view(state, now=now, boot_id=boot_id, root=root)
    viewed["can_change"] = can_change(groups)
    viewed["permission"] = NETWORK_PERMISSION if viewed["can_change"] else ""
    return viewed


def _sync_runtime_env(root: Path, mode: str) -> None:
    """Rewrite the mode flags, including WINGMAN_OLLAMA_PULL, on every switch."""
    flags = offline_flags(mode)
    flags["WINGMAN_NETWORK_MODE"] = mode
    flags["WINGMAN_NETWORK_STATE"] = str(Path(root))
    path = Path(root) / "env"
    if not path.is_file():
        return
    lines = path.read_text().splitlines()
    seen: set[str] = set()
    rewritten: list[str] = []
    for line in lines:
        key = line.split("=", 1)[0] if "=" in line else ""
        if key in flags:
            seen.add(key)
            rewritten.append(f"{key}={flags[key]}")
        else:
            rewritten.append(line)
    for key, value in flags.items():
        if key not in seen:
            rewritten.append(f"{key}={value}")
    _write_text(path, "\n".join(rewritten) + "\n")
    try:
        from lib.env_scope import write_service_envs
        from lib.render_env import parse_env

        write_service_envs(parse_env(path.read_text()), Path(root) / "env.d")
    except Exception:
        return


def window_arm_argv(hours: int) -> list[str]:
    """A transient timer. It is not enabled at install and it does not survive a reboot."""
    span = _hours(hours)
    return [
        "systemd-run",
        f"--on-active={span}h",
        "--timer-property=Persistent=false",
        "--unit=wingman-network-window",
        "--collect",
        "--",
        "/usr/bin/python3",
        "/opt/wingman/scripts/jobs.py",
        "network-revert",
    ]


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
    runner=None,
    _fallback: bool = False,
) -> dict:
    previous = effective_mode(state, now=now, boot_id=boot_id)
    state = dict(state)
    state["mode"] = mode
    state["actor"] = actor
    state["reason"] = reason
    state["at"] = _stamp(now)
    state["kind"] = kind
    state["boot_id"] = boot_id or read_boot_id()
    state["pending"] = None
    if mode == "window":
        span = hours if hours is not None else DEFAULT_HOURS
        state["hours"] = span
        state["until"] = _stamp(_now(now) + timedelta(hours=span))
        if kind == "window.start" or not state.get("window_opened"):
            state["window_opened"] = state["at"]
    else:
        state["hours"] = 0
        state["until"] = ""
        state["window_opened"] = ""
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
    ipset_text = render_ipset(mode, catalog)
    state["rules"] = rules
    try:
        if runner is not None or _privileged():
            apply_network_rules(rules, runner=runner, ipset_text=ipset_text)
    except NetworkError as exc:
        _audit(
            audit_root,
            "network.apply_failed",
            {"actor": actor, "at": state["at"], "reason": str(exc), "to": mode, "kind": kind},
        )
        if mode != "airgap" and not _fallback:
            return _apply(
                root,
                state,
                mode="airgap",
                actor=actor,
                reason="The network rules could not be applied, so the server stayed air-gapped.",
                kind="switch",
                now=now,
                boot_id=state["boot_id"],
                hours=None,
                audit_root=audit_root,
                catalog=catalog,
                internal=targets,
                approver=approver,
                runner=runner,
                _fallback=True,
            )
    _write_state(root, state)
    _write_text(Path(root) / "network-rules.v4", render_restore(rules))
    _write_text(Path(root) / "network-ipset.txt", ipset_text)
    _write_text(Path(root) / "network-allow-names.txt", "\n".join(allow_names(mode, catalog)) + "\n")
    _sync_runtime_env(root, mode)
    if mode == "window":
        units = Path(root) / "systemd"
        units.mkdir(parents=True, exist_ok=True)
        (units / "wingman-network-window.timer").write_text(window_timer(state["hours"]))
        (units / "wingman-network-window.service").write_text(window_service())
        argv = window_arm_argv(state["hours"])
        _write_text(Path(root) / "network-window.argv", " ".join(argv) + "\n")
        if runner is not None or _privileged():
            _invoke(argv, "", runner)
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
    viewed = _view(state, now=now, boot_id=state.get("boot_id") or "", root=root)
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
    runner=None,
) -> dict:
    _require_admin(groups)
    chosen, why, window_hours = validate_switch(
        mode=mode, confirm=confirm, reason=reason, mfa_ok=mfa_ok, hours=hours
    )
    moment = _now(now)
    state = load_state(root)
    current = effective_mode(state, now=moment, boot_id=boot_id)
    if current == "window" and chosen == "window":
        kind = "window.extend"
        opened = _parse_stamp(str(state.get("window_opened") or state.get("at") or "")) or moment
        requested = moment + timedelta(hours=window_hours or DEFAULT_HOURS)
        if requested > opened + WINDOW_LIMIT:
            raise NetworkError("The online window cannot run longer than 24 hours from when it opened.")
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
        viewed = _view(state, now=moment, boot_id=boot_id, root=root)
        viewed["pending"] = pending
        viewed["alert"] = "network-mode"
        return viewed
    if approver:
        if approver.strip().lower() == (actor or "").strip().lower():
            raise NetworkError("A second admin has to approve leaving air-gap.")
        pending = _live_pending(state.get("pending"), moment)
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
        runner=runner,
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
    pending = _live_pending(state.get("pending"), now)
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
    mode = effective_mode(state, now=moment, boot_id=boot_id)
    if state.get("mode") != "window" and mode != "window":
        return _view(state, now=moment, boot_id=boot_id, root=root)
    why = reason or "The online window ended."
    current_boot = boot_id or read_boot_id()
    if state.get("boot_id") and current_boot and current_boot != state.get("boot_id"):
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
        return _view(state, now=now, boot_id=boot_id, root=root)
    if effective_mode(state, now=now, boot_id=boot_id) == "window":
        return _view(state, now=now, boot_id=boot_id, root=root)
    return revert_window(root, now=now, boot_id=boot_id, audit_root=audit_root)


def reconcile(root: Path, *, now: datetime | None = None, boot_id: str = "", audit_root: Path | None = None) -> dict:
    state = load_state(root)
    if state.get("mode") != "window":
        return _view(state, now=now, boot_id=boot_id, root=root)
    if effective_mode(state, now=now, boot_id=boot_id) == "airgap":
        return revert_window(root, now=now, boot_id=boot_id, audit_root=audit_root)
    return _view(state, now=now, boot_id=boot_id, root=root)


def apply_saved_rules(root: Path, *, runner=None) -> None:
    """Apply the mode that is in effect now. Boot calls this after the window check."""
    state = load_state(root)
    mode = effective_mode(state)
    catalog = ""
    env_path = Path(root) / "env"
    if env_path.is_file():
        for line in env_path.read_text().splitlines():
            if line.startswith("WINGMAN_CATALOG_URL="):
                catalog = line.split("=", 1)[1].strip().strip('"')
    rules = render_rules(mode, internal=load_internal(root), catalog=catalog)
    apply_network_rules(rules, runner=runner, ipset_text=render_ipset(mode, catalog))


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
    """Traffic lives in its own file so a counter update cannot restore an old mode."""
    if not host or nbytes < 0:
        return
    traffic = load_traffic(root)
    rows = list(traffic["transfers"])
    rows.append({"host": host, "bytes": int(nbytes), "at": _stamp(_now())})
    traffic["transfers"] = rows[-200:]
    _write_traffic(root, traffic)


def record_blocked(root: Path, host: str) -> None:
    traffic = load_traffic(root)
    rows = list(traffic["blocked"])
    rows.append({"host": host or "-", "at": _stamp(_now())})
    traffic["blocked"] = rows[-200:]
    _write_traffic(root, traffic)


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
