"""Least-privilege helpers shared by the installer, ingest, and tests.

Open WebUI treats an empty grant list as private. Public read is an explicit
grant of principal_type "user" and principal_id "*". These helpers never emit
that grant unless the admin opted in for that group.
"""

from __future__ import annotations

PUBLIC_GRANT = {"principal_type": "user", "principal_id": "*", "permission": "read"}


def is_public_grant(grant: dict) -> bool:
    if not isinstance(grant, dict):
        return False
    principal = grant.get("principal_type")
    ident = grant.get("principal_id")
    if principal == "anyone":
        return True
    if principal == "user" and ident == "*":
        return True
    return False


def group_grants(group_id: str, *, write: bool = False) -> list[dict]:
    if not group_id or group_id == "*":
        raise ValueError("refusing a wildcard group id")
    grants = [
        {
            "principal_type": "group",
            "principal_id": group_id,
            "permission": "read",
        }
    ]
    if write:
        grants.append(
            {
                "principal_type": "group",
                "principal_id": group_id,
                "permission": "write",
            }
        )
    return grants


def default_chat_group(env: dict) -> str:
    """The group a new person joins so they can use the default chat model.

    That is the first group the installer granted the model to. An empty
    result means models were left admin-only, so a new person is not added
    anywhere. An admin can still remove someone from the group, or take the
    group off the model.
    """
    if "WINGMAN_MODEL_GROUPS" in env:
        raw = env.get("WINGMAN_MODEL_GROUPS", "")
    else:
        raw = env.get("WINGMAN_GROUPS", "")
    for name in str(raw or "").split(","):
        text = name.strip()
        if text and text != "*":
            return text
    return ""


def access_model_ids(live_ids: list[str], preferred: str) -> list[str]:
    """Model ids that should receive the group grant.

    Ollama often lists ``name:latest`` while the installer stores ``name``.
    Granting only the stored name creates a database row that is not the
    running model, and Open WebUI then hides the real model from every
    non-admin. Permitted users see an empty ``/api/models`` and chat returns 400.
    """
    preferred = (preferred or "").strip()
    base = preferred[: -len(":latest")] if preferred.endswith(":latest") else preferred
    chosen: list[str] = []

    def add(value: str) -> None:
        if value and value not in chosen:
            chosen.append(value)

    for item in live_ids:
        text = str(item or "").strip()
        bare = text[: -len(":latest")] if text.endswith(":latest") else text
        if text and (not base or bare == base):
            add(text)
    if base and base in live_ids:
        add(base)
    twin = f"{base}:latest" if base else ""
    if twin and twin in live_ids:
        add(twin)
    if not chosen and preferred:
        add(preferred)
    return chosen


def grants_for_groups(group_ids: list[str], *, write: bool = False) -> list[dict]:
    grants: list[dict] = []
    for group_id in group_ids:
        grants.extend(group_grants(group_id, write=write))
    return grants


def public_grants() -> list[dict]:
    return [dict(PUBLIC_GRANT)]


def assert_private(grants: list[dict]) -> None:
    for grant in grants:
        if is_public_grant(grant):
            raise ValueError("public grant is not allowed unless explicitly configured")


def membership_edits(
    member_ids_by_group: dict[str, set[str]],
    user_id: str,
    idp_groups: set[str],
    managed: set[str],
) -> tuple[set[str], set[str]]:
    """Groups to add and remove so a user matches an identity-provider snapshot.

    Only groups in ``managed`` change. An empty provider list removes the user
    from every managed group.
    """
    current = {name for name, members in member_ids_by_group.items() if user_id in members}
    desired = reconcile_membership(current, set(idp_groups), set(managed))
    return desired - current, current - desired


def reconcile_membership(current: set[str], idp: set[str], managed: set[str]) -> set[str]:
    """Directory sync result.

    Groups Wingman does not manage are left as they are. Managed groups are
    replaced by the identity-provider list. An empty provider list removes
    every managed group, which is the "removed from the last AD group" case
    Open WebUI itself skips when a login token contains no groups.
    """
    return (set(current) - set(managed)) | (set(idp) & set(managed))


def decide_route(user_groups: list[str] | None, candidate: str | None, group_kb: dict[str, list[str]]) -> str | None:
    """Return a knowledge-base id Laya may attach, or None.

    Fail closed: unknown groups, an empty allow-list, or a candidate outside
    the user's groups never becomes a retrieval target.
    """
    if not candidate or not user_groups:
        return None
    allowed: set[str] = set()
    for name in user_groups:
        allowed.update(group_kb.get(name, []))
    if candidate in allowed:
        return candidate
    return None


def filter_attachments(files: list[dict] | None, user_groups: list[str] | None, group_kb: dict[str, list[str]], laya_choice: str | None) -> list[dict]:
    """Keep the caller's attachments and add a Laya choice only when it is in-group.

    Existing attachments are not stripped here. Open WebUI enforces those
    against access grants. This function's job is to refuse to add a knowledge
    base the router's guess is not allowed to name.
    """
    kept = list(files or [])
    chosen = decide_route(user_groups, laya_choice, group_kb)
    if chosen and not any(item.get("id") == chosen for item in kept):
        kept.append({"type": "collection", "id": chosen})
    return kept
