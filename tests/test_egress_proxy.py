"""Hostname egress proxy. CDN addresses are not frozen when the rules are written."""

import json
import os
import shlex
import socket
import struct
import subprocess
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def client_hello(hostname: str) -> bytes:
    name = hostname.encode("ascii")
    server_name = b"\x00" + struct.pack("!H", len(name)) + name
    extension_data = struct.pack("!H", len(server_name)) + server_name
    unknown = struct.pack("!HH", 0x0017, 0)
    server_name_ext = struct.pack("!HH", 0, len(extension_data)) + extension_data
    extensions = unknown + server_name_ext
    hello_body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!H", 2)
        + b"\x00\x2f"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + struct.pack("!I", len(hello_body))[1:] + hello_body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


class AllowlistTests(unittest.TestCase):
    def test_sni_is_allowed_by_name_when_the_cdn_address_is_new(self):
        from scripts.egress_proxy import decide, hostname_allowed, is_public_ipv4

        allow = {"release-assets.githubusercontent.com", "github.com"}
        hello = client_hello("release-assets.githubusercontent.com")
        self.assertEqual(decide(hello, 443, allow), "release-assets.githubusercontent.com")
        self.assertTrue(is_public_ipv4("140.82.112.4"))
        self.assertFalse(is_public_ipv4("127.0.0.1"))
        self.assertFalse(is_public_ipv4("10.1.2.3"))
        self.assertFalse(is_public_ipv4("172.17.0.4"))
        self.assertFalse(is_public_ipv4("192.168.1.1"))
        self.assertIsNone(decide(client_hello("evil.example"), 443, allow))
        self.assertFalse(hostname_allowed("notgithub.com", {"github.com"}))
        self.assertTrue(hostname_allowed("codeload.github.com", {"github.com"}))
        self.assertFalse(hostname_allowed("github.com.evil.test", {"github.com"}))
        request = b"GET /ubuntu HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n"
        self.assertEqual(decide(request, 80, {"archive.ubuntu.com"}), "archive.ubuntu.com")
        self.assertIsNone(decide(request, 80, {"github.com"}))

    def test_update_names_wait_for_the_flag_file(self):
        from scripts.egress_proxy import load_allowlist

        standing = ROOT / "supply" / "egress-allowlist.txt"
        updates = ROOT / "supply" / "egress-updates.txt"
        with tempfile.TemporaryDirectory() as tmp:
            flag = Path(tmp) / "egress-updates-open"
            extra = Path(tmp) / "extra.txt"
            closed = load_allowlist(standing, updates, flag, extra)
            self.assertIn("database.clamav.net", closed)
            self.assertNotIn("huggingface.co", closed)
            self.assertNotIn("release-assets.githubusercontent.com", closed)
            flag.write_text("open\n")
            opened = load_allowlist(standing, updates, flag, extra)
            self.assertIn("release-assets.githubusercontent.com", opened)
            self.assertIn("huggingface.co", opened)
            self.assertNotIn("huggingface.co", (standing.read_text()))

    def test_rules_do_not_snapshot_addresses(self):
        text = (ROOT / "scripts" / "egress.sh").read_text()
        self.assertNotIn("getent", text)
        self.assertNotIn("/32", text)
        self.assertIn("egress-updates-open", text)
        self.assertIn("egress_proxy.py", text)
        self.assertIn("REDIRECT", text)
        self.assertIn("--dst-type LOCAL", text)
        self.assertIn("except OSError", text)
        self.assertNotIn("-I PREROUTING 1 -i docker0", text)
        self.assertNotIn("-I PREROUTING 1 -i 'br+'", text)
        proxy = (ROOT / "supply" / "host" / "wingman-egress-proxy.service").read_text()
        self.assertIn("egress_proxy.py", proxy)
        setup = (ROOT / "scripts" / "host_setup.sh").read_text()
        self.assertIn("wingman-egress-proxy.service", setup)
        self.assertIn("supply iptables", setup)


class SpliceTests(unittest.TestCase):
    def test_allowed_name_is_dialed_instead_of_the_rotating_address(self):
        from scripts.egress_proxy import handle_client

        upstream = socket.socket()
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        upstream_port = upstream.getsockname()[1]
        hello = client_hello("release-assets.githubusercontent.com")
        dialed = {}

        def connect(host, port):
            dialed["host"] = host
            dialed["port"] = port
            return socket.create_connection(("127.0.0.1", upstream_port), timeout=2)

        def accept_upstream():
            conn, _addr = upstream.accept()
            try:
                conn.recv(len(hello) + 32)
                conn.sendall(b"wheel-ok")
            finally:
                conn.close()

        left, right = socket.socketpair()
        threading.Thread(target=accept_upstream, daemon=True).start()
        worker = threading.Thread(
            target=handle_client,
            args=(right, ("140.82.112.4", 443), {"release-assets.githubusercontent.com"}, connect),
            daemon=True,
        )
        worker.start()
        left.sendall(hello)
        left.settimeout(3)
        try:
            reply = left.recv(16)
        finally:
            left.close()
            worker.join(3)
            upstream.close()
        self.assertEqual(reply, b"wheel-ok")
        self.assertEqual(dialed["host"], "release-assets.githubusercontent.com")
        self.assertEqual(dialed["port"], 443)
        self.assertNotEqual(dialed["host"], "140.82.112.4")

    def test_unknown_name_is_closed_even_when_the_address_was_once_allowed(self):
        from scripts.egress_proxy import handle_client

        dialed = []

        def connect(host, port):
            dialed.append((host, port))
            raise OSError("denied name was dialed")

        left, right = socket.socketpair()
        worker = threading.Thread(
            target=handle_client,
            args=(right, ("140.82.112.4", 443), {"github.com"}, connect),
            daemon=True,
        )
        worker.start()
        left.sendall(client_hello("evil.example"))
        left.settimeout(3)
        try:
            reply = left.recv(16)
        finally:
            left.close()
            worker.join(3)
        self.assertEqual(reply, b"")
        self.assertEqual(dialed, [])

    def test_connect_uses_the_allowlisted_registry_name(self):
        from scripts.egress_proxy import handle_client

        dialed = {}

        def connect(host, port):
            dialed["host"] = host
            dialed["port"] = port
            left, right = socket.socketpair()
            right.close()
            return left

        client, proxy = socket.socketpair()
        worker = threading.Thread(
            target=handle_client,
            args=(proxy, None, {"registry.ollama.ai", "huggingface.co", "cdn-lfs.huggingface.co"}, connect),
            daemon=True,
        )
        worker.start()
        client.sendall(b"CONNECT registry.ollama.ai:443 HTTP/1.1\r\nHost: registry.ollama.ai:443\r\n\r\n")
        client.settimeout(3)
        try:
            reply = client.recv(120)
        finally:
            client.close()
            worker.join(3)
        self.assertIn(b"200", reply)
        self.assertEqual(dialed, {"host": "registry.ollama.ai", "port": 443})
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertIn("HTTPS_PROXY: http://172.30.80.1:15080", compose)
        self.assertIn("NO_PROXY: 0.0.0.0,localhost,127.0.0.1", compose)
        self.assertIn("no_proxy: 0.0.0.0,localhost,127.0.0.1,::1,ollama,", compose)
        egress = compose.split("\n  egress:\n", 1)[1].split("\n  sandbox:\n", 1)[0]
        self.assertIn("external: true", egress)
        self.assertIn("name: localdesk_egress", egress)
        self.assertIn("172.30.80.0/24", (ROOT / "scripts" / "egress.sh").read_text())
        updates = (ROOT / "supply" / "egress-updates.txt").read_text()
        for name in ("registry.ollama.ai", "huggingface.co", "cdn-lfs.huggingface.co", "hf.co"):
            self.assertIn(name, updates)
        proxy_source = (ROOT / "scripts" / "egress_proxy.py").read_text()
        self.assertIn('172.30.80.1', proxy_source)
        self.assertNotIn('server.bind(("0.0.0.0"', proxy_source)
        from lib.render_env import render_caddy

        named = render_caddy({"WINGMAN_DOMAIN": "assistant.example.edu", "WEBUI_ADMIN_EMAIL": "a@b.co"})
        plain = render_caddy({})
        self.assertIn("https://127.0.0.1, https://localhost", named)
        self.assertIn("/etc/caddy/localhost.crt", named)
        self.assertIn("default_sni localhost", named.split("servers {", 1)[0])
        self.assertNotIn("default_sni", named.split("servers {", 1)[1].split("}", 1)[0])
        self.assertIn("https://127.0.0.1, https://localhost", plain)
        self.assertNotIn("auto_https off", plain)
        self.assertIn("http://:80", plain)
        self.assertIn("@not_local not remote_ip 127.0.0.1/32 ::1/128", plain)
        self.assertIn("tls internal", plain)
        self.assertIn("http://127.0.0.1, http://localhost", plain)
        self.assertIn("default_sni localhost", plain.split("servers {", 1)[0])
        self.assertNotIn("default_sni", plain.split("servers {", 1)[1].split("}", 1)[0])
        self.assertIn("/etc/caddy/localhost.crt", plain)
        localhost = plain.split("http://127.0.0.1, http://localhost", 1)[1]
        self.assertNotIn("redir", localhost)

    def test_health_and_add_user_do_not_follow_a_redirect_to_the_ip(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from lib.setup import open_without_redirect
        from lib.webui import WebUI, WebUIError

        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(308)
                self.send_header("Location", "https://127.0.0.1/health")
                self.end_headers()

            def do_POST(self):
                self.send_response(308)
                self.send_header("Location", "https://127.0.0.1/api/v1/auths/signin")
                self.end_headers()

            def log_message(self, fmt, *args):
                return

        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(
                os.environ,
                {
                    "WINGMAN_SECRETS": str(Path(tmp) / "secrets"),
                    "WINGMAN_ENV_FILE": str(Path(tmp) / "env"),
                },
            ):
                server = None
                started = False
                try:
                    server = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
                    port = server.server_address[1]
                    threading.Thread(target=server.serve_forever, daemon=True).start()
                    started = True
                    with self.assertRaises(urllib.error.HTTPError) as caught:
                        open_without_redirect(f"http://127.0.0.1:{port}/health", timeout=2)
                    self.assertEqual(caught.exception.code, 308)
                    client = WebUI(f"http://127.0.0.1:{port}", "admin@example.edu", "secret")
                    with self.assertRaises(WebUIError) as signin:
                        client.signin()
                    self.assertEqual(signin.exception.status, 308)
                    self.assertIn("/api/v1/auths/signin", signin.exception.path)

                    class Once(BaseHTTPRequestHandler):
                        def do_POST(self):
                            if self.path == "/api/v1/auths/signin":
                                self.send_response(301)
                                self.send_header("Location", "/api/v1/auths/signin/followed")
                                self.end_headers()
                                return
                            if self.path == "/api/v1/auths/signin/followed":
                                body = b'{"token":"abc"}'
                                self.send_response(200)
                                self.send_header("Content-Type", "application/json")
                                self.send_header("Content-Length", str(len(body)))
                                self.end_headers()
                                self.wfile.write(body)
                                return
                            self.send_response(301)
                            self.send_header("Location", "https://127.0.0.1/api/v1/auths/signin")
                            self.end_headers()

                        def log_message(self, fmt, *args):
                            return

                    followed = ThreadingHTTPServer(("127.0.0.1", 0), Once)
                    threading.Thread(target=followed.serve_forever, daemon=True).start()
                    try:
                        client = WebUI(
                            f"http://127.0.0.1:{followed.server_address[1]}",
                            "admin@example.edu",
                            "secret",
                        )
                        signed = client.signin()
                        self.assertEqual(signed["token"], "abc")
                        with self.assertRaises(WebUIError) as local:
                            client.request("POST", "/local", {"email": "a", "password": "b"}, auth=False)
                        self.assertEqual(local.exception.status, 301)
                    finally:
                        try:
                            followed.shutdown()
                        except Exception:
                            pass
                        try:
                            followed.server_close()
                        except Exception:
                            pass
                finally:
                    if server is not None:
                        if started:
                            try:
                                server.shutdown()
                            except Exception:
                                pass
                        try:
                            server.server_close()
                        except Exception:
                            pass
                        sock = getattr(server, "socket", None)
                        if sock is not None:
                            try:
                                sock.close()
                            except Exception:
                                pass
        self.assertIn("disable --now wingman-egress-proxy.service", (ROOT / "scripts" / "egress.sh").read_text())
        from lib.access import access_model_ids

        live = ["qwen2.5:0.5b:latest", "nomic-embed-text:latest"]
        self.assertEqual(access_model_ids(live, "qwen2.5:0.5b"), ["qwen2.5:0.5b:latest"])
        self.assertEqual(access_model_ids(["qwen2.5:0.5b"], "qwen2.5:0.5b"), ["qwen2.5:0.5b"])
        self.assertNotIn("qwen2.5:0.5b", access_model_ids(live, "qwen2.5:0.5b"))


class ForwardTests(unittest.TestCase):
    def test_a_lan_client_is_forwarded_and_a_container_is_dropped(self) -> None:
        script = r"""
set -euo pipefail
id=$$
router=wm-r-$id
client=wm-c-$id
box=wm-b-$id
cleanup() {
  ip netns del "$client" 2>/dev/null || true
  ip netns del "$box" 2>/dev/null || true
  ip netns del "$router" 2>/dev/null || true
}
trap cleanup EXIT
ip netns add "$router"
ip netns add "$client"
ip netns add "$box"
ip link add lan-r type veth peer name lan-c
ip link set lan-r netns "$router"
ip link set lan-c netns "$client"
ip link add br-wing type veth peer name box-c
ip link set br-wing netns "$router"
ip link set box-c netns "$box"
ip netns exec "$router" ip addr add 10.66.1.1/24 dev lan-r
ip netns exec "$router" ip link set lan-r up
ip netns exec "$router" ip link set lo up
ip netns exec "$router" ip addr add 10.66.2.1/24 dev br-wing
ip netns exec "$router" ip link set br-wing up
ip netns exec "$router" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$client" ip addr add 10.66.1.2/24 dev lan-c
ip netns exec "$client" ip link set lan-c up
ip netns exec "$client" ip link set lo up
ip netns exec "$client" ip route add default via 10.66.1.1
ip netns exec "$box" ip addr add 10.66.2.2/24 dev box-c
ip netns exec "$box" ip link set box-c up
ip netns exec "$box" ip link set lo up
ip netns exec "$box" ip route add default via 10.66.2.1
ip netns exec "$router" iptables -P FORWARD DROP
ip netns exec "$router" iptables -N DOCKER-USER
ip netns exec "$router" iptables -A FORWARD -j DOCKER-USER
ip netns exec "$router" iptables -A FORWARD -j ACCEPT
ip netns exec "$router" env WINGMAN_EGRESS_LIB=1 bash -c "source __EGRESS_SH__ && wingman_install_egress_filter"
ip netns exec "$box" python3 - <<'PY' &
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(5)
s.bind(("10.66.2.2", 80))
s.listen(1)
conn, _ = s.accept()
conn.sendall(b"ok")
conn.close()
PY
sleep 0.3
ip netns exec "$client" python3 - <<'PY'
import socket
s = socket.create_connection(("10.66.2.2", 80), 2)
data = s.recv(8)
raise SystemExit(0 if data == b"ok" else 2)
PY
set +e
ip netns exec "$box" python3 - <<'PY'
import socket
try:
    socket.create_connection(("10.66.1.2", 9), 2)
except socket.timeout:
    raise SystemExit(0)
except OSError as exc:
    # A refusal means the SYN was forwarded. The drop must time out.
    raise SystemExit(3)
PY
status=$?
set -e
test "$status" -eq 0
"""
        script = script.replace("__EGRESS_SH__", shlex.quote(str(ROOT / "scripts" / "egress.sh")))
        completed = subprocess.run(["sudo", "-n", "timeout", "20", "bash", "-c", script], text=True, capture_output=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_a_failed_reinstall_puts_the_previous_chain_back(self) -> None:
        folder = Path(tempfile.mkdtemp())
        state = folder / "state"
        log = folder / "log"
        iptables = folder / "iptables"
        iptables.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "from pathlib import Path\n"
            "log = Path(os.environ['LOG'])\n"
            "state = Path(os.environ['IPT_STATE'])\n"
            "args = sys.argv[1:]\n"
            "with log.open('a') as handle:\n"
            "    handle.write(' '.join(args) + '\\n')\n"
            "text = state.read_text() if state.exists() else ''\n"
            "if args[-2:] == ['-S', 'WINGMAN-EGRESS']:\n"
            "    print('-N WINGMAN-EGRESS')\n"
            "    print('-A WINGMAN-EGRESS -p tcp --dport 53 -j RETURN')\n"
            "    print('-A WINGMAN-EGRESS -s 172.30.80.0/24 -j DROP')\n"
            "    raise SystemExit(0)\n"
            "if any(flag in args for flag in ('-D', '-C', '-X', '-F', '-S')):\n"
            "    raise SystemExit(1)\n"
            "raise SystemExit(0)\n"
        )
        iptables.chmod(0o755)
        env = os.environ.copy()
        env.update({"LOG": str(log), "IPT_STATE": str(state), "WINGMAN_EGRESS_LIB": "1", "WINGMAN_IPTABLES": str(iptables), "WINGMAN_EGRESS_SNAPSHOT_DIR": str(folder / "snap")})
        completed = subprocess.run(
            ["bash", "-c", "source scripts/egress.sh; snapshot_wingman_egress; rollback_wingman_egress; restore_saved_egress"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        text = log.read_text()
        self.assertIn("-A WINGMAN-EGRESS -p tcp --dport 53 -j RETURN", text)
        self.assertIn("-A WINGMAN-EGRESS -s 172.30.80.0/24 -j DROP", text)

    def test_a_later_step_failure_restores_egress_and_publish(self) -> None:
        """Step 5 dying on a reinstall must put the previous rules back.

        The installer used to call egress.sh with WINGMAN_EGRESS_ROLLBACK=1,
        which deletes the chains and leaves DOCKER-USER empty.
        """
        from lib.setup import apply

        folder = Path(tempfile.mkdtemp())
        state_dir = folder / "state"
        state_dir.mkdir()
        (state_dir / "env").write_text("WEBUI_URL=http://wingman.example\n")
        rules = folder / "rules.json"
        log = folder / "log"
        rules.write_text(
            json.dumps(
                {
                    "filter": {
                        "DOCKER-USER": [
                            "-A DOCKER-USER -j WINGMAN-PUBLISH",
                            "-A DOCKER-USER -j WINGMAN-EGRESS",
                        ],
                        "WINGMAN-EGRESS": [
                            "-A WINGMAN-EGRESS -p tcp --dport 53 -j RETURN",
                            "-A WINGMAN-EGRESS -s 172.30.80.0/24 -j DROP",
                        ],
                        "WINGMAN-PUBLISH": [
                            "-A WINGMAN-PUBLISH -p tcp -m multiport --dports 80,443 -j DROP",
                        ],
                    }
                }
            )
        )
        iptables = folder / "iptables"
        iptables.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "log = Path(os.environ['LOG'])\n"
            "state = Path(os.environ['IPT_STATE'])\n"
            "args = sys.argv[1:]\n"
            "with log.open('a') as handle:\n"
            "    handle.write(' '.join(args) + '\\n')\n"
            "table = 'filter'\n"
            "if args[:2] == ['-t', 'nat']:\n"
            "    table = 'nat'\n"
            "    args = args[2:]\n"
            "data = json.loads(state.read_text()) if state.exists() else {}\n"
            "chains = data.setdefault(table, {})\n"
            "def save():\n"
            "    state.write_text(json.dumps(data))\n"
            "cmd = args[0] if args else ''\n"
            "if cmd == '-S' and len(args) > 1:\n"
            "    name = args[1]\n"
            "    if name not in chains:\n"
            "        raise SystemExit(1)\n"
            "    print('-N ' + name)\n"
            "    for rule in chains[name]:\n"
            "        print(rule)\n"
            "    raise SystemExit(0)\n"
            "if cmd == '-N' and len(args) > 1:\n"
            "    chains.setdefault(args[1], [])\n"
            "    save()\n"
            "    raise SystemExit(0)\n"
            "if cmd == '-F' and len(args) > 1:\n"
            "    if args[1] not in chains:\n"
            "        raise SystemExit(1)\n"
            "    chains[args[1]] = []\n"
            "    save()\n"
            "    raise SystemExit(0)\n"
            "if cmd == '-X' and len(args) > 1:\n"
            "    if args[1] not in chains:\n"
            "        raise SystemExit(1)\n"
            "    del chains[args[1]]\n"
            "    save()\n"
            "    raise SystemExit(0)\n"
            "if cmd in {'-A', '-C', '-D'} and len(args) > 1:\n"
            "    rule = '-A ' + ' '.join(args[1:])\n"
            "    rows = chains.setdefault(args[1], [])\n"
            "    if cmd == '-A':\n"
            "        rows.append(rule)\n"
            "        save()\n"
            "        raise SystemExit(0)\n"
            "    if rule in rows:\n"
            "        if cmd == '-D':\n"
            "            rows.remove(rule)\n"
            "            save()\n"
            "        raise SystemExit(0)\n"
            "    raise SystemExit(1)\n"
            "if cmd == '-I' and len(args) > 2:\n"
            "    body = args[1:]\n"
            "    if body[1].isdigit():\n"
            "        body = [body[0]] + body[2:]\n"
            "    chains.setdefault(args[1], []).insert(0, '-A ' + ' '.join(body))\n"
            "    save()\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(0)\n"
        )
        iptables.chmod(0o755)

        def fail_later(*_args, **_kwargs):
            live = json.loads(rules.read_text())
            live["filter"]["WINGMAN-EGRESS"] = []
            live["filter"]["DOCKER-USER"] = []
            live["filter"].pop("WINGMAN-PUBLISH", None)
            rules.write_text(json.dumps(live))
            raise RuntimeError("step 5 images failed")

        env = os.environ.copy()
        env.update(
            {
                "LOG": str(log),
                "IPT_STATE": str(rules),
                "WINGMAN_IPTABLES": str(iptables),
                "WINGMAN_EGRESS_SNAPSHOT_DIR": str(folder / "snap"),
            }
        )
        import lib.setup as setup

        with patch.dict(os.environ, env, clear=False), patch.object(setup, "STATE", state_dir), patch.object(setup, "_apply", side_effect=fail_later):
            with self.assertRaises(RuntimeError) as failed:
                apply({})
        self.assertIn("step 5", str(failed.exception))
        restored = json.loads(rules.read_text())["filter"]
        self.assertIn("-A WINGMAN-EGRESS -s 172.30.80.0/24 -j DROP", restored["WINGMAN-EGRESS"])
        self.assertIn("-A WINGMAN-PUBLISH -p tcp -m multiport --dports 80,443 -j DROP", restored["WINGMAN-PUBLISH"])
        jumps = restored["DOCKER-USER"]
        self.assertTrue(any(rule.endswith("-j WINGMAN-EGRESS") for rule in jumps), jumps)
        self.assertTrue(any(rule.endswith("-j WINGMAN-PUBLISH") for rule in jumps), jumps)
        self.assertLess(jumps.index(next(rule for rule in jumps if rule.endswith("-j WINGMAN-PUBLISH"))), jumps.index(next(rule for rule in jumps if rule.endswith("-j WINGMAN-EGRESS"))))
        self.assertTrue((folder / "snap" / "held").is_file())


class ModelProxyFileTests(unittest.TestCase):
    def test_a_run_without_the_proxy_clears_the_model_env(self):
        from lib.setup import write_model_proxy_file

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            write_model_proxy_file(state, use_proxy=False)
            text = (state / "model-direct.yml").read_text()
            for service in ("ollama:", "vllm:"):
                self.assertIn(service, text)
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                self.assertIn(f'{key}: ""', text)
            write_model_proxy_file(state, use_proxy=True)
            self.assertFalse((state / "model-direct.yml").exists())

    def test_compose_adds_the_direct_file_when_it_exists(self):
        import lib.setup as setup

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            setup.write_model_proxy_file(state, use_proxy=False)
            seen = []

            def capture(command, log, cwd=None, check=True, input_text=None):
                seen.append(command)
                return 0

            with patch.object(setup, "STATE", state), patch.object(setup, "_run", capture):
                setup._compose({}, None, "exec", "-T", "ollama", "ollama", "pull", "qwen2.5:0.5b")
        command = seen[0]
        path = str(state / "model-direct.yml")
        self.assertIn(path, command)
        self.assertEqual(command[command.index(path) - 1], "-f")


if __name__ == "__main__":
    unittest.main()
