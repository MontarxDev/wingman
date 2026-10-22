#!/usr/bin/env python3
"""Host admin agent. Commands are an allowlist. There is no shell string."""

from __future__ import annotations

import signal
import threading
from pathlib import Path

from lib.admin.agent import AdminAgent


def main() -> None:
    agent = AdminAgent(Path("/etc/localdesk"), Path("/srv/localdesk"), Path("/opt/localdesk"), execute=True)
    stop = threading.Event()

    def _stop(_signum, _frame) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    agent.serve(Path("/run/localdesk/admin.sock"), stop)


if __name__ == "__main__":
    main()
