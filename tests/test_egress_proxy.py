"""Hostname egress proxy. CDN addresses are not frozen when the rules are written."""

import socket
import struct
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path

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
        self.assertIn("subnet: 172.30.80.0/24", compose)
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

        server = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(urllib.error.HTTPError) as caught:
                open_without_redirect(f"http://127.0.0.1:{port}/health", timeout=2)
            self.assertEqual(caught.exception.code, 308)
            client = WebUI(f"http://127.0.0.1:{port}", "admin@example.edu", "secret")
            with self.assertRaises(WebUIError) as signin:
                client.signin()
            self.assertEqual(signin.exception.status, 308)
            self.assertIn("/api/v1/auths/signin", signin.exception.path)
        finally:
            server.shutdown()
        self.assertIn("disable --now wingman-egress-proxy.service", (ROOT / "scripts" / "egress.sh").read_text())
        from lib.access import access_model_ids

        live = ["qwen2.5:0.5b:latest", "nomic-embed-text:latest"]
        self.assertEqual(access_model_ids(live, "qwen2.5:0.5b"), ["qwen2.5:0.5b:latest"])
        self.assertEqual(access_model_ids(["qwen2.5:0.5b"], "qwen2.5:0.5b"), ["qwen2.5:0.5b"])
        self.assertNotIn("qwen2.5:0.5b", access_model_ids(live, "qwen2.5:0.5b"))


if __name__ == "__main__":
    unittest.main()
