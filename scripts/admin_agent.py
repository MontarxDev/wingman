#!/usr/bin/env python3
"""Host admin agent. Commands are an allowlist. There is no shell string."""

from __future__ import annotations

import signal
import threading
from pathlib import Path

from lib.admin.agent import AdminAgent


def _finish_pending_admin_group() -> None:
    try:
        pending = Path("/etc/wingman/pending-admin-group")
        if not pending.is_file():
            return
        from lib.webui import place_install_admin_when_ready

        place_install_admin_when_ready(Path("/etc/wingman"))
    except Exception as exc:
        print(f"The install admin was not placed in the default chat group. {exc}", flush=True)


def main() -> None:
    threading.Thread(target=_finish_pending_admin_group, daemon=True).start()
    agent = AdminAgent(Path("/etc/wingman"), Path("/srv/wingman"), Path("/opt/wingman"), execute=True)
    stop = threading.Event()

    def _stop(_signum, _frame) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    agent.serve(Path("/run/wingman/admin.sock"), stop)


if __name__ == "__main__":
    main()
