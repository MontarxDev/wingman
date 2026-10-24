"""Forward chat's terminal connection onto the sandbox network.

Open WebUI is not on that network, so a process inside the sandbox cannot open
a connection back to port 8080. This bridge is the only path in, and it only
forwards to the code runner.
"""

from __future__ import annotations

import os
import socket
import threading

LISTEN = ("0.0.0.0", 8000)
UPSTREAM_HOST = os.environ.get("WINGMAN_TERMINAL_UPSTREAM", "code-runner")
UPSTREAM_PORT = 8000


def _pump(source: socket.socket, dest: socket.socket) -> None:
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            dest.sendall(data)
    except OSError:
        return
    finally:
        try:
            dest.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _handle(client: socket.socket) -> None:
    try:
        upstream = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=10)
    except OSError:
        client.close()
        return
    left = threading.Thread(target=_pump, args=(client, upstream), daemon=True)
    right = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
    left.start()
    right.start()
    left.join()
    right.join()
    client.close()
    upstream.close()


def main() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(LISTEN)
    server.listen(16)
    while True:
        client, _addr = server.accept()
        threading.Thread(target=_handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
