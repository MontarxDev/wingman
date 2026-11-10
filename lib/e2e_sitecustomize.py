"""Mounted at /opt/wingman/sitecustomize.py so Python loads it from PYTHONPATH.

The body is a no-op unless WINGMAN_E2E_TASK_DUMP=1. A normal install still
imports this file and then returns.
"""

try:
    import lib.e2e_tasks as _e2e_tasks

    _e2e_tasks.install()
except Exception as _exc:
    import sys

    print(f"diag: tasks install failed {_exc}", file=sys.stderr, flush=True)
