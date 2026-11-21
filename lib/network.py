"""Online, air-gapped, and a temporary online window.

Outbound traffic is never opened to the whole internet. Container HTTP and
HTTPS stay on the egress proxy and its name allowlist. The host allows the
package mirrors, the catalog, and ClamAV through the wingman-allow ipset, and
the model hub only for the wingman-download user through the wingman-hub
ipset. The egress proxy runs as that user, because an Ollama pull leaves the
host through the proxy.

Traffic that stays on one bridge is returned, and the host may reach a
container on docker0 or br-+. Other container traffic to the internet is
dropped. IPv6 has no allowlist: ip6tables drops it, with the same bridge and
host-to-container exceptions. The allow and hub sets are IPv4.

A timed window fails closed: a transient timer reverts it, and a new boot
starts air-gapped. Addresses are resolved again when the catalog timer
reconciles, because CDN addresses change.

Internal allow entries are one host each, an IPv4 address or /32, or an IPv6
address or /128. A wider prefix, including 0.0.0.0/0, is refused on purpose.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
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
    """One hostname. A catalog URL that carries extra iptables text is refused.

    An explicit port is accepted only when it is 443.
    """
    text = (url or "").strip()
    if not text:
        return ""
    parsed = urlparse(text)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"https", "http"} or not _HOST_RE.fullmatch(host):
        raise NetworkError("The catalog address is not a single hostname.")
    if parsed.username or parsed.password or parsed.port not in (None, 443):
        raise NetworkError("The catalog address is not a single hostname.")
    netloc = (parsed.netloc or "").lower()
    if netloc not in {host, f"{host}:443"}:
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
    """Inserted at position 1. An appended jump is dead after ufw's OUTPUT ACCEPT or Docker's trailing RETURN."""
    return [
        "iptables -C OUTPUT -j WINGMAN-OUT || iptables -I OUTPUT 1 -j WINGMAN-OUT",
        "iptables -C DOCKER-USER -j WINGMAN-NETMODE || iptables -I DOCKER-USER 1 -j WINGMAN-NETMODE",
    ]


def render_rules(
    mode: str,
    *,
    internal: dict[str, list[str]] | None = None,
    catalog: str = "",
    resolvers: list[str] | None = None,
) -> list[str]:
    """Rules for WINGMAN-NETMODE and WINGMAN-OUT. The egress chain is not touched."""
    opening = mode in {"online", "window"}
    targets = internal or {key: [] for key in _INTERNAL_PORTS}
    if catalog:
        catalog_host(catalog)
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
        for address in resolver_addresses() if resolvers is None else resolvers:
            shown = _one_host(address)
            rules.append(f"-A WINGMAN-OUT -d {shown} -p udp --dport 53 -j ACCEPT")
            rules.append(f"-A WINGMAN-OUT -d {shown} -p tcp --dport 53 -j ACCEPT")
        rules.append(f"-A WINGMAN-OUT -m set --match-set {ALLOW_SET} dst -j ACCEPT")
        rules.append(
            f"-A WINGMAN-OUT -m owner --uid-owner {DOWNLOAD_USER} -m set --match-set {HUB_SET} dst -j ACCEPT"
        )
    # Same-bridge traffic is allowed in every mode. The subnet drop is only
    # for packets that leave the container network.
    rules.append("-A WINGMAN-NETMODE -i br-+ -o br-+ -j RETURN")
    rules.append("-A WINGMAN-NETMODE -i docker0 -o docker0 -j RETURN")
    rules.append("-A WINGMAN-NETMODE -i docker0 -j DROP")
    rules.append("-A WINGMAN-NETMODE -i br-+ -j DROP")
    rules.append(f"-A WINGMAN-NETMODE -s {CONTAINER_SUBNET} ! -d {CONTAINER_SUBNET} -j DROP")
    # docker-proxy publishes container ports on 127.0.0.1. The host has to
    # reach those before the final drop.
    rules.append("-A WINGMAN-OUT -o docker0 -j ACCEPT")
    rules.append("-A WINGMAN-OUT -o br-+ -j ACCEPT")
    rules.append("-A WINGMAN-OUT -j DROP")
    return rules


def render_ip6_rules() -> list[str]:
    """Drop IPv6. There is no IPv6 allowlist. Same-bridge and host-to-container stay open."""
    return [
        ":WINGMAN-NETMODE - [0:0]",
        ":WINGMAN-OUT - [0:0]",
        "-F WINGMAN-NETMODE",
        "-F WINGMAN-OUT",
        "-A WINGMAN-NETMODE -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
        "-A WINGMAN-NETMODE -i br-+ -o br-+ -j RETURN",
        "-A WINGMAN-NETMODE -i docker0 -o docker0 -j RETURN",
        "-A WINGMAN-NETMODE -i docker0 -j DROP",
        "-A WINGMAN-NETMODE -i br-+ -j DROP",
        "-A WINGMAN-OUT -o lo -j ACCEPT",
        "-A WINGMAN-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "-A WINGMAN-OUT -o docker0 -j ACCEPT",
        "-A WINGMAN-OUT -o br-+ -j ACCEPT",
        "-A WINGMAN-OUT -j DROP",
    ]


def resolver_addresses(path: Path | None = None) -> list[str]:
    """Nameserver addresses from systemd-resolved, one host each."""
    source = Path("/run/systemd/resolve/resolv.conf") if path is None else Path(path)
    found: list[str] = []
    if not source.is_file():
        return found
    try:
        lines = source.read_text().splitlines()
    except OSError:
        return found
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or parts[0] != "nameserver":
            continue
        try:
            shown = str(ipaddress.ip_address(parts[1]))
        except ValueError:
            continue
        if shown not in found:
            found.append(shown)
    return found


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


def resolve_host_addresses(names: list[str], *, lookup=None) -> list[str]:
    """IPv4 addresses for the ipsets. IPv6 is dropped by ip6tables, not listed here."""
    import socket

    resolve = lookup or socket.getaddrinfo
    found: list[str] = []
    seen: set[str] = set()
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(0.4)
    try:
        return _collect_addresses(names, resolve, found, seen)
    finally:
        socket.setdefaulttimeout(previous)


def _collect_addresses(names: list[str], resolve, found: list[str], seen: set[str]) -> list[str]:
    for name in names:
        if not name:
            continue
        try:
            infos = resolve(name, None)
        except OSError:
            continue
        for info in infos:
            raw = str(info[4][0]).split("%", 1)[0]
            try:
                address = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if address.version != 4:
                continue
            text = str(address)
            if text not in seen:
                seen.add(text)
                found.append(text)
    return found


def render_ipset(mode: str, catalog: str = "", *, lookup=None) -> str:
    """Both sets always exist. Online and a window add the resolved addresses."""
    lines = [
        f"create {ALLOW_SET} hash:ip family inet -exist",
        f"flush {ALLOW_SET}",
        f"create {HUB_SET} hash:ip family inet -exist",
        f"flush {HUB_SET}",
    ]
    if mode in {"online", "window"}:
        for address in resolve_host_addresses(allow_names(mode, catalog), lookup=lookup):
            lines.append(f"add {ALLOW_SET} {address} -exist")
        for address in resolve_host_addresses(list(MODEL_HUB_HOSTS), lookup=lookup):
            lines.append(f"add {HUB_SET} {address} -exist")
    return "\n".join(lines) + "\n"


def _accept_is_scoped(line: str) -> bool:
    if "-j ACCEPT" not in line and "-j RETURN" not in line:
        return True
    markers = (
        "-d ",
        "--ctstate",
        "-o lo",
        "-o docker0",
        "-o br-+",
        "--match-set",
        "-i docker0",
        "-i br-+",
        "-s ",
    )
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
    if f"-s {CONTAINER_SUBNET} ! -d {CONTAINER_SUBNET} -j DROP" not in text:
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


def _ensure_chain(tool: str, chain: str, runner) -> None:
    """Create DOCKER-USER when this boot has not started Docker yet. Docker keeps a chain that already exists."""
    if _invoke([tool, "-n", "-L", chain], "", runner) == 0:
        return
    if _invoke([tool, "-N", chain], "", runner) != 0:
        raise NetworkError("The network rules could not be applied.")


def _ensure_jump(tool: str, chain: str, target: str, runner) -> None:
    """Position 1. A jump appended after an ACCEPT or RETURN never runs."""
    if _invoke([tool, "-C", chain, "-j", target], "", runner) == 0:
        return
    if _invoke([tool, "-I", chain, "1", "-j", target], "", runner) != 0:
        raise NetworkError("The network rules could not be applied.")


def apply_network_rules(rules: list[str], *, runner=None, ipset_text: str = "") -> None:
    """Load ipsets first, then the chains. The OUTPUT jump is installed before DOCKER-USER."""
    if runner is None and not _privileged():
        print(
            "Network rules were not applied: this process is not root and no runner was given.",
            file=sys.stderr,
        )
        return
    if not ipset_text:
        raise NetworkError("The network rules could not be applied.")
    if _invoke(["ipset", "restore"], ipset_text, runner) != 0:
        raise NetworkError("The network rules could not be applied.")
    if _invoke(["iptables-restore", "--noflush"], render_restore(rules), runner) != 0:
        raise NetworkError("The network rules could not be applied.")
    _ensure_jump("iptables", "OUTPUT", "WINGMAN-OUT", runner)
    _ensure_chain("iptables", "DOCKER-USER", runner)
    _ensure_jump("iptables", "DOCKER-USER", "WINGMAN-NETMODE", runner)
    ip6 = _invoke(["ip6tables-restore", "--noflush"], render_restore(render_ip6_rules()), runner)
    if ip6 == 127:
        print("ip6tables is not installed, so IPv6 was not dropped.", file=sys.stderr)
        return
    if ip6 != 0:
        raise NetworkError("The network rules could not be applied.")
    _ensure_jump("ip6tables", "OUTPUT", "WINGMAN-OUT", runner)
    _ensure_chain("ip6tables", "DOCKER-USER", runner)
    _ensure_jump("ip6tables", "DOCKER-USER", "WINGMAN-NETMODE", runner)


def download_refusal(root: Path) -> str:
    """Why a model pull is closed, or an empty string when it may proceed.

    A server with no mode file is not enforcing a mode yet, so a pull is
    allowed. Setup writes the mode before it can download images and sets
    applied to false. The rules are loaded only after the models are verified,
    and until then a pull is still allowed. Once the mode is applied, the pull
    also has to see WINGMAN_OLLAMA_PULL=1.
    """
    root = Path(root)
    flag = None
    env_path = root / "env"
    if env_path.is_file():
        for line in env_path.read_text().splitlines():
            if line.startswith("WINGMAN_OLLAMA_PULL="):
                flag = line.split("=", 1)[1].strip().strip('"')
    if (root / "network-mode.json").is_file():
        state = load_state(root)
        if state.get("applied") is False:
            return ""
        if not downloads_open(effective_mode(state)):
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
    """Counters are not stored under /etc/wingman. That tree is read-only for the proxy."""
    override = os.environ.get("WINGMAN_TRAFFIC_PATH")
    if override:
        return Path(override)
    if Path(root) == Path("/etc/wingman"):
        return Path("/var/lib/wingman/network-traffic.json")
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
    state["applied"] = True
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
        if mode == "window":
            _arm_window(root, int(state["hours"]), runner)
        elif runner is not None or _privileged():
            _stop_window_timer(runner)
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
        state["mode"] = "airgap"
        state["alert"] = "network-apply-failed"
        state["hours"] = 0
        state["until"] = ""
        state["window_opened"] = ""
        _write_state(root, state)
        raise NetworkError("The network rules could not be applied.") from exc
    _write_state(root, state)
    _write_text(Path(root) / "network-rules.v4", render_restore(rules))
    _write_text(Path(root) / "network-ipset.txt", ipset_text)
    _write_text(Path(root) / "network-allow-names.txt", "\n".join(allow_names(mode, catalog)) + "\n")
    _sync_runtime_env(root, mode)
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
    if state.get("mode") == "window" and effective_mode(state, now=now, boot_id=boot_id) == "airgap":
        return revert_window(root, now=now, boot_id=boot_id, audit_root=audit_root)
    # CDN addresses change. Resolve them again while the mode is still open.
    mode = effective_mode(state, now=now, boot_id=boot_id)
    if mode in {"online", "window"} and state.get("applied") is not False:
        try:
            apply_saved_rules(root)
        except NetworkError:
            pass
    return _view(load_state(root), now=now, boot_id=boot_id, root=root)


def _catalog_from_env(root: Path) -> str:
    catalog = ""
    env_path = Path(root) / "env"
    if env_path.is_file():
        for line in env_path.read_text().splitlines():
            if line.startswith("WINGMAN_CATALOG_URL="):
                catalog = line.split("=", 1)[1].strip().strip('"')
    return catalog


def apply_saved_rules(root: Path, *, runner=None) -> None:
    """Apply the mode that is in effect now. A failed online apply loads the air-gap rules."""
    state = load_state(root)
    mode = effective_mode(state)
    catalog = _catalog_from_env(root)
    internal = load_internal(root)
    rules = render_rules(mode, internal=internal, catalog=catalog)
    try:
        apply_network_rules(rules, runner=runner, ipset_text=render_ipset(mode, catalog))
    except NetworkError:
        if mode == "airgap":
            raise
        airgap_rules = render_rules("airgap", internal=internal, catalog=catalog)
        apply_network_rules(airgap_rules, runner=runner, ipset_text=render_ipset("airgap", catalog))
        failed = dict(state)
        failed["mode"] = "airgap"
        failed["alert"] = "network-apply-failed"
        failed["applied"] = True
        failed["hours"] = 0
        failed["until"] = ""
        failed["window_opened"] = ""
        _write_state(root, failed)
        _sync_runtime_env(root, "airgap")
        raise NetworkError("The network rules could not be applied, so the server stayed air-gapped.")


def seed_installed_mode(root: Path, mode: str, *, actor: str = "installer") -> dict:
    """Record the mode. Setup loads the rules after the model pulls, not here."""
    chosen = mode_for_preset(mode)
    if chosen == "window":
        chosen = "airgap"
    moment = _now()
    state = dict(load_state(root))
    state["mode"] = chosen
    state["actor"] = actor
    state["reason"] = "Preset default from setup."
    state["at"] = _stamp(moment)
    state["kind"] = "switch"
    state["boot_id"] = read_boot_id()
    state["applied"] = False
    state["pending"] = None
    state["hours"] = 0
    state["until"] = ""
    state["window_opened"] = ""
    state["last_switch"] = {
        "actor": actor,
        "at": state["at"],
        "reason": state["reason"],
        "from": "airgap",
        "to": chosen,
        "kind": "switch",
    }
    _write_state(root, state)
    return _view(state, now=moment, boot_id=state["boot_id"], root=root)


def enforce_installed_mode(root: Path, *, runner=None) -> dict:
    """Load the mode recorded by setup. This is the last setup step."""
    state = load_state(root)
    chosen = state.get("mode") if state.get("mode") in MODES else "airgap"
    if chosen == "window":
        chosen = "airgap"
    return _apply(
        root,
        state,
        mode=chosen,
        actor=str(state.get("actor") or "installer"),
        reason=str(state.get("reason") or "Preset default from setup."),
        kind="switch",
        now=_now(),
        boot_id=read_boot_id(),
        hours=None,
        audit_root=Path(root) / "audit",
        catalog=_catalog_from_env(root),
        internal=load_internal(root),
        runner=runner,
    )


def _stop_window_timer(runner) -> None:
    """Ignore the return code. The timer is absent on a boot that never opened a window."""
    _invoke(
        ["systemctl", "stop", "wingman-network-window.timer", "wingman-network-window.service"],
        "",
        runner,
    )


def _arm_window(root: Path, hours: int, runner) -> None:
    units = Path(root) / "systemd"
    units.mkdir(parents=True, exist_ok=True)
    (units / "wingman-network-window.timer").write_text(window_timer(hours))
    (units / "wingman-network-window.service").write_text(window_service())
    argv = window_arm_argv(hours)
    _write_text(Path(root) / "network-window.argv", " ".join(argv) + "\n")
    if runner is None and not _privileged():
        return
    _stop_window_timer(runner)
    if _invoke(argv, "", runner) != 0:
        raise NetworkError("The online window timer could not be armed.")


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
