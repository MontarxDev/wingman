"""SQL for deleting chat rows in Postgres.

Values travel as psql variables, not as interpolated text. The database role
and database name stay ``localdesk``. Chat text and the database password are
not arguments.
"""

from __future__ import annotations

import re

HOLD = re.compile(r"^[A-Za-z0-9_@.+-]{1,200}$")

DELETE_ONE = """
DELETE FROM chat
WHERE user_id IN (
  SELECT id FROM "user" WHERE lower(email) = lower(:'wingman_email')
)
AND lower(:'wingman_email') <> ALL (string_to_array(lower(:'wingman_holds'), ','))
AND id::text <> ALL (string_to_array(:'wingman_holds', ','));
""".strip()

DELETE_OLD = """
DELETE FROM chat
WHERE (
  CASE
    WHEN created_at > 1000000000000 THEN to_timestamp(created_at / 1000000000.0)
    ELSE to_timestamp(created_at)
  END
) < to_timestamp((:'wingman_cutoff')::double precision)
AND lower(COALESCE((SELECT email FROM "user" AS wingman_user WHERE wingman_user.id = chat.user_id), ''))
    <> ALL (string_to_array(lower(:'wingman_holds'), ','))
AND id::text <> ALL (string_to_array(:'wingman_holds', ','));
""".strip()


def holds_value(holds: set[str]) -> str:
    safe = []
    for item in sorted(holds):
        if not HOLD.fullmatch(item):
            raise ValueError("A legal hold name cannot be passed to the database safely.")
        safe.append(item)
    return ",".join(safe)


def psql_argv(sql: str, variables: dict) -> list[str]:
    """psql arguments. The statement is not one of them.

    ``psql -c`` sends the text to the server as-is, so ``:'name'`` stays a colon
    and Postgres reports ``syntax error at or near ":"``. Substitution happens
    only when psql reads a script. Callers pass the statement on stdin (``-f -``).
    """
    if not isinstance(sql, str) or not sql.strip() or "\x00" in sql:
        raise ValueError("That SQL statement is not allowed.")
    argv = ["psql", "-U", "localdesk", "-d", "localdesk", "-v", "ON_ERROR_STOP=1"]
    for name, value in variables.items():
        if not re.fullmatch(r"[A-Za-z0-9_]+", str(name)):
            raise ValueError("That SQL variable name is not allowed.")
        text = str(value)
        if any(char in text for char in "\r\n\x00"):
            raise ValueError("That SQL variable value is not allowed.")
        argv.extend(["-v", f"{name}={text}"])
    argv.extend(["-f", "-"])
    return argv


def psql_script(sql: str, variables: dict) -> tuple[list[str], str]:
    """Argv plus the script psql should read from stdin."""
    text = sql if sql.endswith("\n") else sql + "\n"
    return psql_argv(sql, variables), text
