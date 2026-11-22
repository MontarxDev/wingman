#!/usr/bin/env python3
"""Hostname filter for container web egress.

Docker redirects container TCP/80 and TCP/443 to this process. The proxy reads
the TLS server name or the HTTP Host header and dials that name. It does not
dial the address the container picked, so a GitHub CDN address that was not in
yesterday's rules still works, and a client cannot use an allowed name to reach
some other address.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
import sys
import threading
from pathlib import Path

# The unit runs this file by path. sys.path[0] is then the scripts directory,
# so this import reads lib from the install root. A broken path or a syntax
# error stops the process here, where systemctl and the journal show it.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.network import _server_installed, effective_mode, install_window_open, load_state

SO_ORIGINAL_DST = 80
WEB_PORTS = {80, 443}
PREFACE_LIMIT = 16384


def normalize_hostname(name: str) -> str:
    text = name.strip().lower().rstrip(".")
    if not text or any(ord(char) < 33 or ord(char) > 126 for char in text):
        return ""
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    if ".." in text or text.startswith(".") or text.endswith("."):
        return ""
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789.-")
    if any(char not in allowed for char in text):
        return ""
    return text


def hostname_allowed(host: str | None, allow: set[str]) -> bool:
    """True when host is an allowlist name or a subdomain of one."""
    name = normalize_hostname(host or "")
    if not name:
        return False
    permitted = {normalize_hostname(item) for item in allow}
    permitted.discard("")
    if name in permitted:
        return True
    return any(name.endswith("." + item) for item in permitted)


def read_names(path: Path) -> set[str]:
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return set()
    names: set[str] = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            names.add(line)
    return names


def configured_paths() -> tuple[Path, Path, Path, Path]:
    root = Path(__file__).resolve().parents[1]
    allow = Path(os.environ.get("WINGMAN_EGRESS_ALLOWLIST", str(root / "supply" / "egress-allowlist.txt")))
    updates = Path(os.environ.get("WINGMAN_EGRESS_UPDATES", str(root / "supply" / "egress-updates.txt")))
    flag = Path(os.environ.get("WINGMAN_EGRESS_UPDATES_FLAG", "/etc/wingman/egress-updates-open"))
    extra = Path(os.environ.get("WINGMAN_EGRESS_EXTRA", "/etc/wingman/egress-extra.txt"))
    return allow, updates, flag, extra


def load_allowlist(
    allow: Path | None = None,
    updates: Path | None = None,
    flag: Path | None = None,
    extra: Path | None = None,
) -> set[str]:
    """Standing names, the extra file, and the update list while its flag exists."""
    if allow is None or updates is None or flag is None or extra is None:
        allow, updates, flag, extra = configured_paths()
    try:
        names = read_names(allow) | read_names(extra)
        try:
            updates_open = flag.is_file()
        except OSError:
            return set()
        if updates_open:
            names |= read_names(updates)
        if _airgap_mode():
            return set()
    except OSError:
        return set()
    return names


def _airgap_mode() -> bool:
    """An installed air-gap mode closes the proxy list.

    A missing mode file allows traffic only before setup has written answers
    or the env file. After that, a missing or unreadable mode file is air-gap.
    applied false allows traffic only during the install window.
    """
    root = Path(os.environ.get("WINGMAN_STATE_DIR") or os.environ.get("WINGMAN_NETWORK_STATE") or "/etc/wingman")
    try:
        path = root / "network-mode.json"
        try:
            present = path.is_file()
        except OSError:
            return True
        if not present:
            return _server_installed(root)
        state = load_state(root)
        if install_window_open(state):
            return False
        return effective_mode(state) == "airgap"
    except Exception as exc:
        print(f"egress proxy: mode check failed, denying all: {exc!r}", file=sys.stderr, flush=True)
        return True


def sni_from_client_hello(payload: bytes) -> str | None:
    """Return the server name from a complete TLS ClientHello record."""
    if len(payload) < 5 or payload[0] != 0x16:
        return None
    record_len = int.from_bytes(payload[3:5], "big")
    if record_len < 4 or len(payload) < 5 + record_len:
        return None
    record = payload[5 : 5 + record_len]
    if record[0] != 0x01:
        return None
    hello_len = int.from_bytes(record[1:4], "big")
    if len(record) < 4 + hello_len:
        return None
    hello = record[4 : 4 + hello_len]
    if len(hello) < 35:
        return None
    pos = 34
    session_len = hello[pos]
    pos += 1 + session_len
    if pos + 2 > len(hello):
        return None
    cipher_len = int.from_bytes(hello[pos : pos + 2], "big")
    pos += 2 + cipher_len
    if pos >= len(hello):
        return None
    compression_len = hello[pos]
    pos += 1 + compression_len
    if pos + 2 > len(hello):
        return None
    extensions_len = int.from_bytes(hello[pos : pos + 2], "big")
    pos += 2
    end = pos + extensions_len
    if end > len(hello):
        return None
    while pos + 4 <= end:
        extension_type = int.from_bytes(hello[pos : pos + 2], "big")
        extension_len = int.from_bytes(hello[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + extension_len > end:
            return None
        data = hello[pos : pos + extension_len]
        pos += extension_len
        if extension_type != 0 or len(data) < 5 or data[2] != 0:
            continue
        name_len = int.from_bytes(data[3:5], "big")
        name = data[5 : 5 + name_len]
        if len(name) != name_len or not name:
            return None
        try:
            return normalize_hostname(name.decode("ascii")) or None
        except UnicodeDecodeError:
            return None
    return None


def host_from_http(payload: bytes) -> str | None:
    """Return the Host header once the header block is complete."""
    if b"\r\n\r\n" not in payload:
        return None
    head = payload.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    if not lines or b" " not in lines[0]:
        return None
    for line in lines[1:]:
        if not line.lower().startswith(b"host:"):
            continue
        value = line.split(b":", 1)[1].strip().decode("ascii", "ignore")
        if value.startswith("["):
            return None
        return normalize_hostname(value.split(":", 1)[0]) or None
    return None


def decide(payload: bytes, port: int, allow: set[str]) -> str | None:
    """The name to dial, or None when the connection is refused."""
    if port == 443:
        host = sni_from_client_hello(payload)
    elif port == 80:
        host = host_from_http(payload)
    else:
        return None
    if not hostname_allowed(host, allow):
        return None
    return host


def is_public_ipv4(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.version == 4 and bool(address.is_global)


def peer_allowed(ip: str) -> bool:
    """True when the peer is inside the egress bridge. The default is 172.30.80.0/24."""
    network = os.environ.get("WINGMAN_EGRESS_SUBNET", "172.30.80.0/24")
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False


def public_addresses(host: str, port: int) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    for info in infos:
        ip = info[4][0]
        if is_public_ipv4(ip) and (ip, port) not in found:
            found.append((ip, port))
    return found


def connect_host(host: str, port: int) -> socket.socket:
    errors: list[OSError] = []
    for address in public_addresses(host, port):
        try:
            return socket.create_connection(address, timeout=20)
        except OSError as exc:
            errors.append(exc)
    if errors:
        raise errors[-1]
    raise OSError(f"no public address for {host}")


def original_destination(client: socket.socket) -> tuple[str, int] | None:
    """The address the container connected to, before the redirect."""
    try:
        raw = client.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    except OSError:
        return None
    if len(raw) < 8:
        return None
    port, packed = struct.unpack_from("!2xH4s", raw)
    if port not in WEB_PORTS:
        return None
    return socket.inet_ntoa(packed), port


def read_preface(client: socket.socket, port: int) -> bytes:
    client.settimeout(15)
    buffer = b""
    try:
        while len(buffer) < PREFACE_LIMIT:
            if port == 443 and sni_from_client_hello(buffer):
                break
            if port == 80 and host_from_http(buffer):
                break
            try:
                chunk = client.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buffer += chunk
    finally:
        client.settimeout(None)
    return buffer


def _note_network(kind: str, host: str, nbytes: int = 0) -> None:
    """Record a host and a byte count when the admin asked for it. Otherwise do nothing."""
    root = os.environ.get("WINGMAN_NETWORK_STATE") or os.environ.get("WINGMAN_STATE_DIR")
    if not root:
        candidate = Path("/etc/wingman")
        if (candidate / "network-mode.json").is_file():
            root = str(candidate)
    if not root:
        return
    try:
        from lib.network import record_blocked, record_transfer

        if kind == "blocked":
            record_blocked(Path(root), host or "-")
        else:
            record_transfer(Path(root), host or "-", nbytes)
    except Exception as exc:
        print(f"egress proxy: activity record failed: {exc!r}", file=sys.stderr, flush=True)
        return


def splice(left: socket.socket, right: socket.socket, host: str = "") -> None:
    left.settimeout(300)
    right.settimeout(300)
    moved = [0]

    def pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                moved[0] += len(chunk)
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    threads = (
        threading.Thread(target=pump, args=(left, right), daemon=True),
        threading.Thread(target=pump, args=(right, left), daemon=True),
    )
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if host:
        _note_network("transfer", host, moved[0])


def connect_request(preface: bytes) -> tuple[str, int] | None:
    """Host and port from `CONNECT name:443 HTTP/1.1`. None when this is not CONNECT."""
    line = preface.split(b"\r\n", 1)[0].decode("ascii", "ignore").strip()
    parts = line.split(" ")
    if len(parts) < 2 or parts[0].upper() != "CONNECT":
        return None
    target = parts[1]
    if target.startswith("["):
        return None
    host, separator, port_text = target.rpartition(":")
    if not separator:
        return None
    try:
        port = int(port_text)
    except ValueError:
        return None
    return host, port


def handle_explicit_proxy(client: socket.socket, preface: bytes, allow: set[str], connect) -> bool:
    """Speak HTTP CONNECT for clients that use HTTPS_PROXY. Return False to try transparent mode."""
    if not preface.startswith((b"CONNECT ", b"GET ", b"POST ", b"HEAD ")):
        return False
    requested = connect_request(preface)
    if requested is None:
        host = host_from_http(preface)
        port = 80
    else:
        host, port = requested
    if host is None or port not in WEB_PORTS or not hostname_allowed(host, allow):
        try:
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        print(f"egress denied {host or '-'} via proxy", file=sys.stderr, flush=True)
        _note_network("blocked", host or "-")
        return True
    upstream = connect(host, port)
    try:
        upstream.settimeout(None)
        if requested is not None:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        else:
            upstream.sendall(preface)
        splice(client, upstream, host or "")
    finally:
        upstream.close()
    return True


def handle_client(client: socket.socket, original: tuple[str, int] | None, allow: set[str], connect) -> None:
    host = None
    try:
        client.settimeout(5)
        try:
            peeked = client.recv(8, socket.MSG_PEEK)
        except OSError:
            peeked = b""
        client.settimeout(None)
        if peeked.startswith((b"CONNECT ", b"GET ", b"POST ", b"HEAD ")):
            preface = read_preface(client, 80)
            if handle_explicit_proxy(client, preface, allow, connect):
                return
        if original is None or original[1] not in WEB_PORTS:
            return
        preface = read_preface(client, original[1])
        host = decide(preface, original[1], allow)
        if host is None:
            if original[1] == 443:
                seen = sni_from_client_hello(preface) or "-"
            else:
                seen = host_from_http(preface) or "-"
            print(f"egress denied {seen} -> {original[0]}:{original[1]}", file=sys.stderr, flush=True)
            _note_network("blocked", seen)
            return
        upstream = connect(host, original[1])
        try:
            upstream.settimeout(None)
            if preface:
                upstream.sendall(preface)
            splice(client, upstream, host)
        finally:
            upstream.close()
    except OSError as exc:
        print(f"egress proxy: {host or 'unknown'}: {exc}", file=sys.stderr, flush=True)
    finally:
        try:
            client.close()
        except OSError:
            pass


def listen_address() -> str:
    """The egress bridge gateway. Not 0.0.0.0, so the office LAN cannot open the proxy."""
    return os.environ.get("WINGMAN_EGRESS_PROXY_BIND", "172.30.80.1")


def listen_port() -> int:
    try:
        port = int(os.environ.get("WINGMAN_EGRESS_PROXY_PORT", "15080"))
    except ValueError as exc:
        raise SystemExit("Egress proxy port is invalid.") from exc
    if not 1 <= port <= 65535:
        raise SystemExit("Egress proxy port is invalid.")
    return port


def safe_handle(client: socket.socket) -> None:
    try:
        handle_client(client, original_destination(client), load_allowlist(), connect_host)
    except Exception as exc:
        print(f"egress proxy: {exc}", file=sys.stderr, flush=True)
        try:
            client.close()
        except OSError:
            pass


_LANES = threading.BoundedSemaphore(256)


def main() -> None:
    port = listen_port()
    address = listen_address()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((address, port))
    server.listen(128)
    print(f"Wingman egress proxy is listening on {address}:{port}", flush=True)
    while True:
        client, addr = server.accept()
        peer = addr[0] if isinstance(addr, tuple) and addr else ""
        if not peer_allowed(peer):
            try:
                client.close()
            except OSError:
                pass
            continue
        _LANES.acquire()

        def _run(sock: socket.socket = client) -> None:
            try:
                safe_handle(sock)
            finally:
                _LANES.release()

        threading.Thread(target=_run, daemon=True).start()


if __name__ == "__main__":
    main()
