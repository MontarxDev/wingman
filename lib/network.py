"""Online, air-gapped, and a temporary online window.

Outbound traffic is never opened to the whole internet. Container HTTP and
HTTPS stay on the egress proxy and its name allowlist. The host allows the
package mirrors, the catalog, and ClamAV through the wingman-allow ipset, and
the model hub only for the wingman-download user through the wingman-hub
ipset. The egress proxy runs as that user, because an Ollama pull leaves the
host through the proxy. While a timed window is open, that same user may
open tcp/443 to any address. The proxy's hostname list is the only name
gate, so a CDN address that was not in the hub set is still reachable, and
no other user gains that path. Online and air-gap do not have this rule.

Traffic that stays on one bridge is returned, and the host may reach a
container on docker0 or br-+. Other container traffic to the internet is
dropped. IPv6 has no address allowlist. ip6tables rejects it, with the same
bridge and host-to-container exceptions, and the same proxy tcp/443 exception
while a window is open. The allow and hub sets are IPv4.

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
import shutil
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
ALLOW_NEW = "wingman-allow-new"
HUB_NEW = "wingman-hub-new"
_RESOLVE_WORKERS = 16
PENDING_LIMIT = timedelta(hours=24)
WINDOW_LIMIT = timedelta(hours=24)
INSTALL_WINDOW = timedelta(hours=6)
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


# ip6tables is a second binary from the iptables package on Ubuntu 24.04.
# conntrack here is an iptables match, not the conntrack command. nft is not called.
NEED_NETFILTER = "Wingman needs the ipset and iptables packages. Run: sudo apt install ipset iptables"
NETFILTER_BINARIES = ("ipset", "iptables", "iptables-restore", "ip6tables", "ip6tables-restore")


def require_netfilter() -> None:
    """Refuse before any rule is written when a required binary is not installed."""
    missing = [name for name in NETFILTER_BINARIES if shutil.which(name) is None]
    if missing:
        raise NetworkError(NEED_NETFILTER)


WINDOW_COMMAND = 'sudo wingman network window --hours 2 --reason "<why>" --confirm WINDOW'
UPDATES_WINDOW = f"This needs an online window. Run: {WINDOW_COMMAND}"


def setup_package_line(missing: list[str]) -> str:
    """One sentence naming every missing package and the apt command."""
    if list(missing) == ["ipset", "iptables"]:
        return NEED_NETFILTER
    if len(missing) == 1:
        named = f"the {missing[0]} package"
    elif len(missing) == 2:
        named = f"the {missing[0]} and {missing[1]} packages"
    else:
        named = "the " + ", ".join(missing[:-1]) + ", and " + missing[-1] + " packages"
    return f"Wingman needs {named}. Run: sudo apt install {' '.join(missing)}"


def missing_setup_packages() -> list[str]:
    """python3-pip, then ipset, then iptables. Empty means setup can continue."""
    missing = []
    if shutil.which("pip3") is None and shutil.which("pip") is None:
        missing.append("python3-pip")
    if shutil.which("ipset") is None:
        missing.append("ipset")
    if any(shutil.which(name) is None for name in NETFILTER_BINARIES if name != "ipset"):
        missing.append("iptables")
    return missing


def _apt_install(packages: list[str]) -> bool:
    import subprocess

    if shutil.which("apt-get") is None:
        return False
    completed = subprocess.run(
        ["apt-get", "install", "-y", *packages],
        check=False,
        capture_output=True,
        text=True,
    )
    return completed.returncode == 0


def supply_names_from_lock(text: str) -> tuple[str, ...]:
    """Executables a binaries.lock leaves on disk. gVisor installs runsc."""
    names = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name = line.split()[0]
        names.append("runsc" if name == "gvisor" else name)
    return tuple(names)


def supply_binaries_ready(dest: Path, names: tuple[str, ...] | list[str]) -> bool:
    """True when every named supply tool is already an executable."""
    if not names:
        return False
    folder = Path(dest)
    for name in names:
        path = folder / name
        if not path.is_file() or path.stat().st_size == 0 or not os.access(path, os.X_OK):
            return False
    return True


SUPPLY_MANIFEST = Path("/var/lib/wingman/supply-installed.json")


def supply_rows_from_lock(text: str) -> list[dict[str, str]]:
    """Lock rows as name and sha256. Comments and blank lines are skipped."""
    rows = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, digest, *_rest = line.split()
        rows.append({"name": name, "sha256": digest})
    return rows


def _earlier_network_audit(folder: Path) -> bool:
    """True when a network.* event was already written. The new migration is not counted."""
    folder = Path(folder)
    if not folder.is_dir():
        return False
    for path in sorted(folder.glob("*.jsonl")):
        try:
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.strip():
                continue
            try:
                event = str(json.loads(line).get("event") or "")
            except json.JSONDecodeError:
                continue
            if event.startswith("network."):
                return True
    return False


def read_supply_manifest(path: Path | None = None) -> dict[str, str] | None:
    """The recorded lock hashes, or None when the manifest is missing or unreadable."""
    manifest = SUPPLY_MANIFEST if path is None else Path(path)
    try:
        if not manifest.is_file():
            return None
        loaded = json.loads(manifest.read_text() or "{}")
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(loaded, dict):
        return None
    return {str(key): str(value) for key, value in loaded.items()}


def record_supply_digest(name: str, digest: str, path: Path | None = None) -> None:
    """Remember the lock sha256 of a tool that just verified. Mode is 0644."""
    manifest = SUPPLY_MANIFEST if path is None else Path(path)
    current = read_supply_manifest(manifest) or {}
    current[str(name)] = str(digest)
    manifest.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(current, indent=2, sort_keys=True) + "\n").encode()
    temporary = manifest.with_name(manifest.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temporary, flags, 0o644)
    try:
        os.fchmod(fd, 0o644)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            try:
                os.fchown(fd, 0, 0)
            except OSError:
                pass
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, manifest)
    os.chmod(manifest, 0o644)


def supply_rows_match(rows: list[dict], dest: Path, manifest: Path | None = None) -> bool:
    """True when each tool is on disk and its recorded sha256 is the lock's.

    A missing manifest does not match. An upgrade that changes one hash does
    not match either, so an air-gapped re-run cannot keep the stale binary.
    """
    names = ["runsc" if str(row.get("name")) == "gvisor" else str(row.get("name")) for row in rows]
    if not supply_binaries_ready(dest, names):
        return False
    recorded = read_supply_manifest(manifest)
    if not recorded:
        return False
    for row in rows:
        if recorded.get(str(row.get("name"))) != row.get("sha256"):
            return False
    return True


def ensure_setup_packages(root: Path | None = None, install=None) -> None:
    """Refuse before a mode file is written when a setup package is missing.

    An installed air-gapped server does not call apt. That fails on DNS in the
    middle of the command. The operator opens an online window instead.
    """
    missing = missing_setup_packages()
    if not missing:
        return
    state = Path(root) if root is not None else Path(os.environ.get("WINGMAN_STATE_DIR") or "/etc/wingman")
    if _server_installed(state) and enforced_airgap(state):
        raise NetworkError(UPDATES_WINDOW)
    # Arch installs these with pacman inside host setup. There is no apt to ask.
    if install is None and shutil.which("apt-get") is None:
        return
    installer = _apt_install if install is None else install
    if installer(list(missing)):
        missing = missing_setup_packages()
        if not missing:
            return
    raise NetworkError(setup_package_line(missing))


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


def _write_text(path: Path, text: str, *, mode: int = 0o600, group: str = "") -> None:
    """Mode is set before the write, and a symlink is refused."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, mode)
    try:
        os.fchmod(fd, mode)
        if group:
            try:
                import grp

                os.fchown(fd, 0, grp.getgrnam(group).gr_gid)
            except (OSError, KeyError):
                pass
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def _write_state(root: Path, state: dict) -> None:
    """The proxy runs as wingman-download and reads this file through group wingman."""
    _write_text(_state_path(root), json.dumps(state, indent=2) + "\n", mode=0o640, group="wingman")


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
            if not _is_ipv4(shown):
                continue
            for proto, port in ports:
                rules.append(
                    f"-A WINGMAN-NETMODE -i docker0 -s {CONTAINER_SUBNET} -d {shown} -p {proto} --dport {port} -j RETURN"
                )
                rules.append(
                    f"-A WINGMAN-NETMODE -i br-+ -s {CONTAINER_SUBNET} -d {shown} -p {proto} --dport {port} -j RETURN"
                )
                # Air-gapped DNS is only for the resolver accounts. The named
                # DNS server must not recurse, or this host ACCEPT is a tunnel.
                if kind == "dns" and mode == "airgap":
                    for user in _present_users("root", "systemd-resolve"):
                        rules.append(
                            f"-A WINGMAN-OUT -m owner --uid-owner {user} -d {shown} -p {proto} --dport {port} -j ACCEPT"
                        )
                else:
                    rules.append(f"-A WINGMAN-OUT -d {shown} -p {proto} --dport {port} -j ACCEPT")
    if opening:
        chosen_resolvers = resolver_addresses() if resolvers is None else resolvers
        for address in chosen_resolvers:
            shown = _one_host(address)
            if not _is_ipv4(shown):
                continue
            rules.append(f"-A WINGMAN-OUT -d {shown} -p udp --dport 53 -j ACCEPT")
            rules.append(f"-A WINGMAN-OUT -d {shown} -p tcp --dport 53 -j ACCEPT")
        # Package mirrors and the catalog. Only root, apt, and ClamAV, and
        # only tcp/80 and tcp/443. A missing account is skipped. Every other
        # uid and port falls through to the final DROP.
        for user in _present_users("root", "_apt", "clamav"):
            for port in (80, 443):
                rules.append(
                    f"-A WINGMAN-OUT -m owner --uid-owner {user} -p tcp --dport {port} "
                    f"-m set --match-set {ALLOW_SET} dst -j ACCEPT"
                )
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
    if mode == "window":
        rules.append(_proxy_https_rule())
    rules.append("-A WINGMAN-OUT -j DROP")
    return rules


def _present_users(*names: str) -> list[str]:
    """Account names that exist on this host. A missing name is skipped."""
    import pwd

    found = []
    for name in names:
        try:
            pwd.getpwnam(name)
        except KeyError:
            continue
        found.append(name)
    return found


def _proxy_https_rule() -> str:
    """tcp/443 for the egress proxy only. The proxy still checks the hostname.

    `render_ip6_rules` appends this same line while a window is open. That
    IPv6 copy is in use. It is the proxy user on tcp/443, not a spare rule.
    """
    return f"-A WINGMAN-OUT -m owner --uid-owner {DOWNLOAD_USER} -p tcp --dport 443 -j ACCEPT"


def render_ip6_rules(
    internal: dict[str, list[str]] | None = None,
    resolvers: list[str] | None = None,
    *,
    opening: bool = False,
    updates_window: bool = False,
) -> list[str]:
    """Drop IPv6 except named internal hosts and, while open, the resolvers.

    Host traffic is rejected, so apt and curl fall back to IPv4 at once.
    A timed window also lets the egress proxy open tcp/443. Same-bridge and
    host-to-container stay open. There is no IPv6 address allowlist.
    """
    rules = [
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
    ]
    seen: set[str] = set()

    def accept(shown: str, proto: str, port: str) -> None:
        line = f"-A WINGMAN-OUT -d {shown} -p {proto} --dport {port} -j ACCEPT"
        if line in seen:
            return
        seen.add(line)
        rules.append(line)

    targets = internal or {key: [] for key in _INTERNAL_PORTS}
    for kind, ports in _INTERNAL_PORTS.items():
        for address in targets.get(kind) or []:
            shown = _one_host(address)
            if _is_ipv4(shown):
                continue
            for proto, port in ports:
                accept(shown, proto, port)
    if opening:
        chosen = resolver_addresses() if resolvers is None else resolvers
        for address in chosen:
            shown = _one_host(address)
            if _is_ipv4(shown):
                continue
            accept(shown, "udp", "53")
            accept(shown, "tcp", "53")
    if updates_window:
        rules.append(_proxy_https_rule())
    rules.append("-A WINGMAN-OUT -j REJECT --reject-with icmp6-adm-prohibited")
    return rules


def _is_ipv4(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).version == 4
    except ValueError:
        return False


def _read_resolvers(source: Path) -> list[str]:
    found: list[str] = []
    try:
        lines = source.read_text().splitlines()
    except OSError:
        return found
    loopback4 = ipaddress.ip_network("127.0.0.0/8")
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or parts[0] != "nameserver":
            continue
        try:
            address = ipaddress.ip_address(parts[1])
        except ValueError:
            continue
        if address.version == 4 and address in loopback4:
            continue
        if address == ipaddress.ip_address("::1"):
            continue
        shown = str(address)
        if shown not in found:
            found.append(shown)
    return found


def resolver_addresses(path: Path | None = None) -> list[str]:
    """Nameserver addresses, one host each. Loopback resolvers are skipped.

    systemd-resolved is preferred. When that file is missing, /etc/resolv.conf
    is used instead.
    """
    if path is not None:
        return _read_resolvers(Path(path))
    primary = Path("/run/systemd/resolve/resolv.conf")
    if primary.is_file():
        found = _read_resolvers(primary)
        if found:
            return found
    return _read_resolvers(Path("/etc/resolv.conf"))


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
    """IPv4 addresses for the ipsets. IPv6 is dropped by ip6tables, not listed here.

    A caller-supplied lookup runs in this thread. The system resolver runs in
    daemon threads and stops after 10 seconds, because a socket timeout does
    not bound getaddrinfo.
    """
    import socket

    resolve = lookup or socket.getaddrinfo
    found: list[str] = []
    seen: set[str] = set()
    if lookup is not None:
        return _collect_addresses(names, resolve, found, seen)
    return _resolve_with_deadline(names, resolve, found, seen)


def _resolve_with_deadline(names: list[str], resolve, found: list[str], seen: set[str]) -> list[str]:
    import threading
    import time

    pending = [name for name in names if name]
    if not pending:
        return found
    results: dict[str, list] = {}
    lock = threading.Lock()
    queue = list(pending)

    def worker() -> None:
        while True:
            with lock:
                if not queue:
                    return
                name = queue.pop()
            try:
                rows = list(resolve(name, None))
            except OSError:
                rows = []
            with lock:
                results[name] = rows

    threads = []
    for _ in range(min(_RESOLVE_WORKERS, len(pending))):
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        threads.append(thread)
    deadline = time.monotonic() + 10
    for thread in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(remaining)

    def finished(name: str, _port):
        with lock:
            return list(results.get(name, []))

    return _collect_addresses(pending, finished, found, seen)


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


def _swap_set(live: str, spare: str, addresses: list[str]) -> list[str]:
    """One set, swapped only when the lookup returned an address."""
    if not addresses:
        return []
    lines = [
        f"create {spare} hash:ip family inet -exist",
        f"flush {spare}",
    ]
    for address in addresses:
        lines.append(f"add {spare} {address}")
    lines.append(f"swap {live} {spare}")
    lines.append(f"destroy {spare}")
    return lines


def render_ipset_swap(mode: str, catalog: str = "", *, lookup=None) -> str:
    """Fill spare sets and swap them in. An empty lookup leaves that set alone."""
    lines = _swap_set(ALLOW_SET, ALLOW_NEW, resolve_host_addresses(allow_names(mode, catalog), lookup=lookup))
    lines.extend(_swap_set(HUB_SET, HUB_NEW, resolve_host_addresses(list(MODEL_HUB_HOSTS), lookup=lookup)))
    return "\n".join(lines) + ("\n" if lines else "")


def _accept_is_scoped(line: str) -> bool:
    """An ACCEPT must name a match. A uid by itself is not enough.

    The one exception is the exact egress-proxy rule from `_proxy_https_rule`.
    That line is also appended to the IPv6 rules while a window is open. It is
    the proxy's tcp/443 path, not an unused copy.
    """
    if "-j ACCEPT" not in line and "-j RETURN" not in line:
        return True
    normalized = " ".join(line.split())
    if normalized == " ".join(_proxy_https_rule().split()):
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

    try:
        completed = subprocess.run(argv, input=text, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        raise NetworkError(NEED_NETFILTER) from None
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


def apply_network_rules(rules: list[str], *, runner=None, ipset_text: str = "", ip6_rules: list[str] | None = None) -> str:
    """Load ipsets first, then the chains. The OUTPUT jump is installed before DOCKER-USER.

    Returns "ipv6-missing" when ip6tables is not installed. The IPv4 rules are
    already loaded in that case.
    """
    if runner is None and not _privileged():
        print(
            "Network rules were not applied: this process is not root and no runner was given.",
            file=sys.stderr,
        )
        return ""
    if runner is None:
        require_netfilter()
    if not ipset_text:
        raise NetworkError("The network rules could not be applied.")
    if _invoke(["ipset", "restore"], ipset_text, runner) != 0:
        raise NetworkError("The network rules could not be applied.")
    if _invoke(["iptables-restore", "--noflush"], render_restore(rules), runner) != 0:
        raise NetworkError("The network rules could not be applied.")
    _ensure_jump("iptables", "OUTPUT", "WINGMAN-OUT", runner)
    _ensure_chain("iptables", "DOCKER-USER", runner)
    _ensure_jump("iptables", "DOCKER-USER", "WINGMAN-NETMODE", runner)
    ip6_body = ip6_rules if ip6_rules is not None else render_ip6_rules()
    ip6 = _invoke(["ip6tables-restore", "--noflush"], render_restore(ip6_body), runner)
    if ip6 == 127:
        print("ip6tables is not installed, so IPv6 was not dropped.", file=sys.stderr)
        return "ipv6-missing"
    if ip6 != 0:
        raise NetworkError("The network rules could not be applied.")
    _ensure_jump("ip6tables", "OUTPUT", "WINGMAN-OUT", runner)
    _ensure_chain("ip6tables", "DOCKER-USER", runner)
    _ensure_jump("ip6tables", "DOCKER-USER", "WINGMAN-NETMODE", runner)
    return ""


def _server_installed(root: Path) -> bool:
    """True once setup has written answers or the env file."""
    root = Path(root)
    return (root / "answers.json").is_file() or (root / "env").is_file()


def _mode_readable(root: Path) -> bool | None:
    """True when the mode file can be read, False when it is absent, None when it cannot be read."""
    path = Path(root) / "network-mode.json"
    try:
        if not path.is_file():
            return False
        path.read_bytes()
    except OSError:
        return None
    return True


def install_window_open(state: dict, *, now: datetime | None = None, boot_id: str = "") -> bool:
    """A fresh install may download only on this boot, and only for six hours."""
    if state.get("applied") is not False:
        return False
    moment = _now(now)
    current = boot_id or read_boot_id()
    stored = str(state.get("install_boot_id") or "")
    if not stored or not current or stored != current:
        return False
    until = _parse_stamp(str(state.get("install_until") or ""))
    if until is None or moment >= until:
        return False
    return True


def enforced_airgap(root: Path, *, now: datetime | None = None, boot_id: str = "") -> bool:
    """True when pulls must stay on disk. A fresh install window is not enforced yet."""
    root = Path(root)
    readable = _mode_readable(root)
    if readable is None:
        return True
    if readable is False:
        return _server_installed(root)
    state = load_state(root)
    if install_window_open(state, now=now, boot_id=boot_id):
        return False
    return effective_mode(state, now=now, boot_id=boot_id) == "airgap"


def download_refusal(root: Path, *, now: datetime | None = None, boot_id: str = "") -> str:
    """Why a model pull is closed, or an empty string when it may proceed.

    A server with no mode file and no install yet is not enforcing a mode, so
    a pull is allowed. Setup writes applied false with a six-hour boot-local
    window before it downloads. That window is the only time applied false
    allows a pull. Once the server is installed, a missing or unreadable mode
    file is air-gap. After the mode is applied, a pull also has to see
    WINGMAN_OLLAMA_PULL=1.
    """
    root = Path(root)
    flag = None
    env_path = root / "env"
    try:
        if env_path.is_file():
            for line in env_path.read_text().splitlines():
                if line.startswith("WINGMAN_OLLAMA_PULL="):
                    flag = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        flag = None
    readable = _mode_readable(root)
    if readable is None or (readable is False and _server_installed(root)):
        return _airgap_download_text()
    if readable:
        state = load_state(root)
        if install_window_open(state, now=now, boot_id=boot_id):
            return ""
        if not downloads_open(effective_mode(state, now=now, boot_id=boot_id)):
            return _airgap_download_text()
        if flag != "1":
            return "Model downloads are off. WINGMAN_OLLAMA_PULL is not 1."
        return ""
    if flag is not None and flag != "1":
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


def _airgap_download_text() -> str:
    return f"Model downloads are off while the server is air-gapped. Run: {WINDOW_COMMAND}"


def validate_switch(*, mode: str, confirm: str, reason: str, mfa_ok: bool, hours=None) -> tuple[str, str, int | None]:
    if not mfa_ok:
        raise NetworkError("This action needs a fresh authenticator code.")
    why = (reason or "").strip()
    if not why:
        raise NetworkError("A reason is required.")
    chosen = (mode or "").strip().lower()
    if chosen not in MODES:
        raise NetworkError("The network mode must be online, air-gapped, or a timed window.")
    if chosen == "airgap":
        expected = "AIRGAP"
    elif chosen == "window":
        expected = "WINDOW"
    else:
        expected = "ONLINE"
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


def updates_download_locked(root: Path) -> bool:
    """True while setup holds the download lock. A dead process does not."""
    path = Path(root) / "egress-updates.lock"
    if not path.exists():
        return False
    try:
        fd = os.open(path, os.O_RDWR)
    except OSError:
        return False
    try:
        import fcntl

        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def hold_updates_download(root: Path) -> int:
    """Exclusive lock for one setup download. Close the fd to release it."""
    path = Path(root) / "egress-updates.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o640)
    import fcntl

    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def release_updates_download(fd: int | None) -> None:
    if fd is None:
        return
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def _sync_updates_flag(root: Path, mode: str) -> None:
    """The proxy merges egress-updates.txt only while this file exists.

    The first install writes it for the install window and deletes it when
    that window ends. A later `network window` has to do the same, or the
    standing hosts stay open and the model registry stays denied. A setup
    download holds egress-updates.lock. Switching to online must not delete
    the flag while that lock is held. Process death releases the lock, so
    reconcile can clear a flag left by a crashed setup.
    """
    flag = Path(root) / "egress-updates-open"
    if mode == "window":
        _write_text(flag, "open\n", mode=0o640, group="wingman")
        return
    if updates_download_locked(root):
        return
    try:
        flag.unlink()
    except FileNotFoundError:
        return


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


def _ipset_filled(text: str) -> bool:
    return any(line.startswith("add ") for line in text.splitlines())


def _allowlist_loaded(state: dict, mode: str) -> bool:
    """True when online or window rules are already in effect, so DNS is open."""
    if mode not in {"online", "window"}:
        return False
    if state.get("applied") is False:
        return False
    rules = state.get("rules")
    if not isinstance(rules, list):
        return False
    return any(f"--match-set {ALLOW_SET}" in line for line in rules)


def _note_ipv6(result: str, state: dict, audit_root: Path | None, mode: str) -> None:
    if result != "ipv6-missing":
        return
    if state.get("alert") != "network-resolve-empty":
        state["alert"] = "network-ipv6-unenforced"
    _audit(
        audit_root,
        "network.ipv6_unenforced",
        {"actor": state.get("actor") or "wingman", "mode": mode, "reason": "ip6tables is not installed."},
    )


def _load_mode_rules(
    mode: str,
    internal: dict,
    catalog: str,
    *,
    runner,
    audit_root: Path | None,
    state: dict,
    already_open: bool = False,
) -> tuple[list[str], str]:
    """Load rules, then resolve, unless the allowlist is already in effect.

    A switch out of air-gap loads an empty ipset first so the resolver ACCEPT
    is live, then fills the sets. A later reconcile resolves first and swaps
    a set only when that lookup returned an address. An empty lookup keeps
    the set that is already loaded, audits it, and does not raise.
    """
    opening = mode in {"online", "window"}
    resolvers = resolver_addresses() if opening else []
    rules = render_rules(mode, internal=internal, catalog=catalog, resolvers=resolvers)
    ip6_rules = render_ip6_rules(
        internal=internal,
        resolvers=resolvers,
        opening=opening,
        updates_window=mode == "window",
    )
    if runner is None and not _privileged():
        if opening and already_open:
            return rules, render_ipset_swap(mode, catalog)
        return rules, render_ipset(mode, catalog)
    if opening and already_open:
        filled = render_ipset_swap(mode, catalog)
        missed = [
            live
            for live, spare in ((ALLOW_SET, ALLOW_NEW), (HUB_SET, HUB_NEW))
            if not any(line.startswith(f"add {spare} ") for line in filled.splitlines())
        ]
        result = ""
        if missed:
            state["alert"] = "network-resolve-empty"
            _audit(
                audit_root,
                "network.resolve_empty",
                {
                    "actor": state.get("actor") or "wingman",
                    "mode": mode,
                    "reason": "No address resolved for " + ", ".join(missed) + ". The current set was kept.",
                },
            )
        if _ipset_filled(filled):
            result = apply_network_rules(rules, runner=runner, ipset_text=filled, ip6_rules=ip6_rules)
        _note_ipv6(result, state, audit_root, mode)
        return rules, filled
    if opening:
        result = apply_network_rules(rules, runner=runner, ipset_text=render_ipset("airgap"), ip6_rules=ip6_rules)
        filled = render_ipset(mode, catalog)
        if _invoke(["ipset", "restore"], filled, runner) != 0:
            raise NetworkError("The network rules could not be applied.")
        if not _ipset_filled(filled):
            state["alert"] = "network-resolve-empty"
            _audit(
                audit_root,
                "network.resolve_empty",
                {"actor": state.get("actor") or "wingman", "mode": mode, "reason": "No allowlist address resolved."},
            )
        _note_ipv6(result, state, audit_root, mode)
        return rules, filled
    result = apply_network_rules(rules, runner=runner, ipset_text=render_ipset("airgap"), ip6_rules=ip6_rules)
    _note_ipv6(result, state, audit_root, mode)
    return rules, render_ipset("airgap")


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
    already_open = _allowlist_loaded(state, previous) and mode in {"online", "window"}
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
    rules: list[str] = []
    ipset_text = ""
    try:
        rules, ipset_text = _load_mode_rules(
            mode,
            targets,
            catalog,
            runner=runner,
            audit_root=audit_root,
            state=state,
            already_open=already_open,
        )
        state["rules"] = rules
        if mode == "window":
            _arm_window(root, int(state["hours"]), runner)
        elif runner is not None or _privileged():
            _stop_window_timer(runner)
    except NetworkError as exc:
        if str(exc) == NEED_NETFILTER:
            raise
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
        _sync_updates_flag(root, "airgap")
        raise NetworkError("The network rules could not be applied.") from exc
    _write_state(root, state)
    _write_text(Path(root) / "network-rules.v4", render_restore(rules))
    _write_text(Path(root) / "network-ipset.txt", ipset_text)
    _write_text(Path(root) / "network-allow-names.txt", "\n".join(allow_names(mode, catalog)) + "\n")
    _sync_runtime_env(root, mode)
    _sync_updates_flag(root, mode)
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
    viewed["alert"] = str(state.get("alert") or "network-mode")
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


def reconcile(
    root: Path,
    *,
    now: datetime | None = None,
    boot_id: str = "",
    audit_root: Path | None = None,
    runner=None,
) -> dict:
    migrate_installed_mode(root, now=now, audit_root=audit_root)
    state = load_state(root)
    # OnBootSec may already have passed, so enabling the timer can run this
    # during install. The window stays open and the rules stay as they are.
    if install_window_open(state, now=now, boot_id=boot_id):
        return _view(state, now=now, boot_id=boot_id, root=root)
    _sync_updates_flag(root, effective_mode(state, now=now, boot_id=boot_id))
    if state.get("applied") is False and not install_window_open(state, now=now, boot_id=boot_id):
        try:
            _finish_interrupted_install(
                root, state, runner=runner, audit_root=audit_root, now=now, boot_id=boot_id
            )
        except NetworkError:
            pass
        state = load_state(root)
    if state.get("mode") == "window" and effective_mode(state, now=now, boot_id=boot_id) == "airgap":
        viewed = revert_window(root, now=now, boot_id=boot_id, audit_root=audit_root)
        _sync_updates_flag(root, effective_mode(load_state(root), now=now, boot_id=boot_id))
        return viewed
    # CDN addresses change. Resolve them again while the mode is still open.
    mode = effective_mode(state, now=now, boot_id=boot_id)
    if mode in {"online", "window"} and state.get("applied") is not False:
        try:
            apply_saved_rules(root, runner=runner, now=now, boot_id=boot_id)
        except NetworkError:
            pass
    current = load_state(root)
    if not install_window_open(current, now=now, boot_id=boot_id):
        _sync_updates_flag(root, effective_mode(current, now=now, boot_id=boot_id))
    return _view(current, now=now, boot_id=boot_id, root=root)


def _catalog_from_env(root: Path) -> str:
    catalog = ""
    env_path = Path(root) / "env"
    if env_path.is_file():
        for line in env_path.read_text().splitlines():
            if line.startswith("WINGMAN_CATALOG_URL="):
                catalog = line.split("=", 1)[1].strip().strip('"')
    return catalog


def _recorded_mode(state: dict) -> str:
    """The mode to load after an interrupted install. A window is air-gap."""
    mode = state.get("mode") if state.get("mode") in MODES else "airgap"
    if mode == "window":
        return "airgap"
    return mode


def _finish_interrupted_install(
    root: Path,
    state: dict,
    *,
    runner,
    audit_root: Path | None,
    now: datetime | None,
    boot_id: str,
) -> None:
    """An install that died before the mode was applied must not come up online by accident.

    The recorded mode is loaded. A window is air-gap, because rendering a window
    is the online ruleset.
    """
    moment = _now(now)
    chosen = _recorded_mode(state)
    _audit(
        audit_root if audit_root is not None else Path(root) / "audit",
        "network.install_interrupted",
        {
            "actor": "wingman",
            "at": _stamp(moment),
            "mode": chosen,
            "reason": "Setup did not finish, so the recorded mode was applied.",
        },
    )
    _apply(
        root,
        state,
        mode=chosen,
        actor="wingman",
        reason="Setup did not finish, so the recorded mode was applied.",
        kind="switch",
        now=moment,
        boot_id=boot_id or read_boot_id(),
        hours=None,
        audit_root=audit_root if audit_root is not None else Path(root) / "audit",
        catalog=_catalog_from_env(root),
        internal=load_internal(root),
        runner=runner,
    )


def apply_saved_rules(root: Path, *, runner=None, now: datetime | None = None, boot_id: str = "") -> None:
    """Apply the mode that is in effect now. A failed online apply loads the air-gap rules.

    A machine with no mode file has not opened the install window yet. Loading
    air-gap here would drop DNS for the downloads that setup still has to make.
    """
    migrate_installed_mode(root, now=now)
    if _mode_readable(root) is False:
        return
    state = load_state(root)
    if state.get("applied") is False and install_window_open(state, now=now, boot_id=boot_id):
        return
    if state.get("applied") is False and not install_window_open(state, now=now, boot_id=boot_id):
        _finish_interrupted_install(
            root,
            state,
            runner=runner,
            audit_root=Path(root) / "audit",
            now=now,
            boot_id=boot_id,
        )
        return
    mode = effective_mode(state, now=now, boot_id=boot_id)
    catalog = _catalog_from_env(root)
    internal = load_internal(root)
    alert_before = state.get("alert")
    try:
        _load_mode_rules(
            mode,
            internal,
            catalog,
            runner=runner,
            audit_root=Path(root) / "audit",
            state=state,
            already_open=_allowlist_loaded(state, mode),
        )
    except NetworkError as exc:
        if str(exc) == NEED_NETFILTER or mode == "airgap":
            _sync_updates_flag(root, "airgap")
            raise
        try:
            airgap_rules = render_rules("airgap", internal=internal, catalog=catalog)
            apply_network_rules(
                airgap_rules,
                runner=runner,
                ipset_text=render_ipset("airgap", catalog),
                ip6_rules=render_ip6_rules(internal=internal, opening=False),
            )
        except NetworkError:
            pass
        failed = dict(state)
        failed["mode"] = "airgap"
        failed["alert"] = "network-apply-failed"
        failed["applied"] = True
        failed["hours"] = 0
        failed["until"] = ""
        failed["window_opened"] = ""
        _write_state(root, failed)
        _sync_runtime_env(root, "airgap")
        _sync_updates_flag(root, "airgap")
        raise NetworkError("The network rules could not be applied, so the server stayed air-gapped.")
    if state.get("alert") != alert_before:
        _write_state(root, state)


def _mode_from_answers(root: Path) -> tuple[str, bool]:
    """The saved preset's mode. The flag is false when that preset cannot be read."""
    path = Path(root) / "answers.json"
    try:
        raw = path.read_text()
    except OSError:
        return "airgap", False
    try:
        body = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return "airgap", False
    if not isinstance(body, dict):
        return "airgap", False
    if body.get("network_mode"):
        chosen = mode_for_preset(str(body.get("network_mode")))
    elif body.get("preset"):
        chosen = mode_for_preset(str(body.get("preset")))
    else:
        return "airgap", False
    if chosen == "window":
        return "airgap", True
    return chosen, True


def migrate_installed_mode(
    root: Path,
    *,
    now: datetime | None = None,
    audit_root: Path | None = None,
) -> dict:
    """An upgrade with no mode file keeps the preset that setup already saved.

    applied is true, so the install window does not open. A preset that cannot
    be read is air-gap. A later call leaves the file that this one wrote.

    Deleting the file on an installed server is the same case. This function
    recreates it when the boot program or the reconcile timer actually runs.
    The boot unit stays active after it exits, so `systemctl start` does not
    run it again. The command is `systemctl restart wingman-network-boot.service`.
    A server that was never installed does not get a file.
    """
    root = Path(root)
    moment = _now(now)
    if not _server_installed(root) or _mode_readable(root) is not False:
        return _view(load_state(root), now=moment, root=root)
    folder = audit_root if audit_root is not None else root / "audit"
    chosen, took_preset = _mode_from_answers(root)
    if _earlier_network_audit(folder):
        chosen, took_preset = "airgap", False
        reason = "The network mode was set to air-gapped because an earlier network change is on record."
    elif took_preset:
        reason = "The network mode was set from the preset."
    else:
        reason = "The network mode was set to air-gapped because the preset could not be read."
    state = dict(load_state(root))
    state["mode"] = chosen
    state["actor"] = "wingman"
    state["reason"] = reason
    state["at"] = _stamp(moment)
    state["kind"] = "switch"
    state["boot_id"] = read_boot_id()
    state["applied"] = True
    state["pending"] = None
    state["hours"] = 0
    state["until"] = ""
    state["window_opened"] = ""
    state["alert"] = "network-migrated"
    state.pop("install_boot_id", None)
    state.pop("install_until", None)
    state["last_switch"] = {
        "actor": "wingman",
        "at": state["at"],
        "reason": reason,
        "from": "airgap",
        "to": chosen,
        "kind": "switch",
    }
    _write_state(root, state)
    _sync_runtime_env(root, chosen)
    _sync_updates_flag(root, chosen)
    _audit(
        folder,
        "network.migrated",
        {"actor": "wingman", "at": state["at"], "mode": chosen, "reason": reason},
    )
    from lib.security.controls import queue_alerts

    queue_alerts(root / "alert-outbox.jsonl", [reason], "wingman")
    return _view(state, now=moment, boot_id=state["boot_id"], root=root)


def seed_installed_mode(
    root: Path,
    mode: str,
    *,
    actor: str = "installer",
    now: datetime | None = None,
    boot_id: str = "",
    audit_root: Path | None = None,
) -> dict:
    """Record a fresh install. A later setup run leaves an enforced mode alone.

    applied false is only for a server that has no mode file and no saved
    answers yet. Legacy files with no applied key count as enforced. A re-run
    audits network.seed_kept and does not open another download window.
    """
    root = Path(root)
    moment = _now(now)
    current_boot = boot_id or read_boot_id()
    state = dict(load_state(root))
    prior = (root / "answers.json").is_file() or (root / "env").is_file()
    readable = _mode_readable(root)
    if readable is None:
        prior = True
    elif readable:
        prior = True
    if prior and not install_window_open(state, now=moment, boot_id=current_boot):
        folder = audit_root if audit_root is not None else root / "audit"
        _audit(
            folder,
            "network.seed_kept",
            {
                "actor": actor,
                "at": _stamp(moment),
                "mode": state.get("mode") or "airgap",
                "reason": "Setup ran again. The network mode was left as it is.",
            },
        )
        return _view(state, now=moment, boot_id=current_boot, root=root)
    if prior and install_window_open(state, now=moment, boot_id=current_boot):
        return _view(state, now=moment, boot_id=current_boot, root=root)
    chosen = mode_for_preset(mode)
    if chosen == "window":
        chosen = "airgap"
    state["mode"] = chosen
    state["actor"] = actor
    state["reason"] = "Preset default from setup."
    state["at"] = _stamp(moment)
    state["kind"] = "switch"
    state["boot_id"] = current_boot
    state["applied"] = False
    state["install_boot_id"] = current_boot
    state["install_until"] = _stamp(moment + INSTALL_WINDOW)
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
    """Load the mode recorded by setup. This is the last setup step.

    A setup re-run that finds an open window closes it and audits that close.
    """
    state = load_state(root)
    moment = _now()
    boot = read_boot_id()
    if effective_mode(state, now=moment, boot_id=boot) == "window":
        _audit(
            Path(root) / "audit",
            "network.window.revert",
            {
                "actor": "installer",
                "at": _stamp(moment),
                "reason": "Setup ran again, so the online window closed.",
                "from": "window",
                "to": "airgap",
            },
        )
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


def _local_clock(stamp: str) -> str:
    text = str(stamp or "").strip()
    if not text:
        return ""
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    local = moment.astimezone()
    return local.strftime("%Y-%m-%d %H:%M %Z").strip()


def status_sentence(root: Path) -> str:
    """One plain line for an operator. The mode word is air-gapped, not airgap."""
    viewed = status(root)
    mode = viewed.get("mode")
    if mode == "window" and viewed.get("until"):
        when = _local_clock(str(viewed.get("until") or ""))
        return (
            f"Network mode: Online window. It closes at {when} local time. "
            "A reboot closes it and returns the server to air-gapped."
        )
    if mode == "online":
        return "Network mode: Online. Only the update list is allowed. A reboot leaves this mode in place."
    if mode == "airgap":
        return "Network mode: Air-gapped. Outbound internet stays closed. A reboot leaves this mode in place."
    return "Network mode unknown, check the server."


def switch_sentence(viewed: dict) -> str:
    mode = viewed.get("mode")
    if mode == "window":
        when = _local_clock(str(viewed.get("until") or ""))
        return (
            f"The online window is open until {when} local time. "
            "A reboot closes it and returns the server to air-gapped."
        )
    if mode == "online":
        return "The server is online. Only the update list is allowed. A reboot leaves this mode in place."
    if mode == "airgap":
        return "The server is air-gapped. Outbound internet is closed. A reboot leaves this mode in place."
    return "Network mode unknown, check the server."


def status_text(root: Path) -> str:
    """key=value for --json. People should see status_sentence instead."""
    viewed = status(root)
    line = f"mode={viewed['mode']}"
    if viewed["mode"] == "window" and viewed["until"]:
        line += f" until={viewed['until']}"
    last = viewed.get("last_switch") or {}
    if last:
        line += f" last={last.get('at', '')} by={last.get('actor', '')} reason={last.get('reason', '')}"
    line += f" blocked={viewed['blocked_count']}"
    return line
