#!/usr/bin/env python3
"""Print the Wingman admin URL. Safe to run under pkexec. Does not print secrets."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, "/opt/wingman")

from lib.render_env import parse_env, publish_admin_url  # noqa: E402


def main() -> None:
    state = Path("/etc/wingman")
    try:
        env = parse_env((state / "env").read_text(encoding="utf-8"))
    except OSError:
        sys.exit(1)
    publish_admin_url(state, env)
    url_file = state / "admin.url"
    try:
        line = url_file.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    except (OSError, IndexError):
        sys.exit(1)
    if not (line.startswith("http://") or line.startswith("https://")):
        sys.exit(1)
    print(line)


if __name__ == "__main__":
    main()
