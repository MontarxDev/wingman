"""File-level actions the admin GUI uses.

These update the same answers and env the CLI already writes. They do not
start containers. The admin agent calls the existing enable, disable, and
domain helpers when it is running on the office server.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path


class GuiError(Exception):
    pass


HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
MODULES = ("ocr", "docling-v2", "speech", "searxng", "n8n", "m365")


def load_answers(state: Path) -> dict:
    path = state / "answers.json"
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text() or "{}")
    except json.JSONDecodeError as exc:
        raise GuiError("The saved answers file is unreadable.") from exc
    if not isinstance(payload, dict):
        raise GuiError("The saved answers file is unreadable.")
    return payload


def save_answers(state: Path, answers: dict) -> None:
    path = state / "answers.json"
    path.write_text(json.dumps(answers, indent=2) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def read_env(state: Path) -> dict[str, str]:
    path = state / "env"
    found: dict[str, str] = {}
    if not path.is_file():
        return found
    for line in path.read_text().splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        found[key] = value.strip().strip('"')
    return found


def set_env_keys(state: Path, updates: dict[str, str]) -> None:
    path = state / "env"
    lines = path.read_text().splitlines() if path.is_file() else []
    seen: set[str] = set()
    updated: list[str] = []
    for line in lines:
        key = line.split("=", 1)[0] if "=" in line else ""
        if key in updates:
            updated.append(f"{key}={updates[key]}")
            seen.add(key)
        else:
            updated.append(line)
    for key, value in updates.items():
        if key not in seen:
            updated.append(f"{key}={value}")
    path.write_text("\n".join(updated) + ("\n" if updated else ""))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _on(value) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "on", "yes"}


def feature_rows(state: Path) -> list[dict]:
    answers = load_answers(state)
    env = read_env(state)
    addons = {str(name) for name in (answers.get("addons") or [])}
    addons.update(part.strip() for part in env.get("WINGMAN_ADDONS", "").split(",") if part.strip())
    ocr_on = str(answers.get("ocr", "on")).lower() not in {"0", "false", "off"}
    if "DOCLING_PARAMS" in env and '"do_ocr":false' in env["DOCLING_PARAMS"].replace(" ", ""):
        ocr_on = False
    docling_on = _on(answers.get("docling_vlm")) or env.get("WINGMAN_DOCLING_VLM") == "1"
    speech_on = str(answers.get("speech", "on")).lower() not in {"0", "false", "off"} and env.get("WINGMAN_SPEECH") != "0"
    weights = _docling_weights()
    speech_file = _speech_file()
    gpu = _gpu()
    rows = [
        {
            "id": "ocr",
            "name": "Document OCR",
            "sentence": "Tesseract reads English text in scanned pages.",
            "on": ocr_on,
            "status": "running" if ocr_on else "off",
            "note": "English stays the standard reader. Other languages can be added later.",
        },
        {
            "id": "docling-v2",
            "name": "Granite Docling V2",
            "sentence": "A second reader for scanned PDFs that have no font.",
            "on": docling_on,
            "status": _docling_status(docling_on, weights, gpu),
            "note": "Off downloads nothing. On a CPU a page can take 74 to 110 seconds, against a 600 second timeout. A GPU is recommended. Turning it off leaves the weights on disk.",
            "gpu": gpu,
            "weights": weights,
        },
        {
            "id": "speech",
            "name": "Transcription",
            "sentence": "Turns a recording into text with the speech model on this server.",
            "on": speech_on,
            "status": "running" if speech_on and speech_file else ("off" if not speech_on else "error"),
            "note": "The speech file model.bin is on disk." if speech_file else "model.bin is not on disk yet. Transcription stays off until that file is here.",
            "model_bin": speech_file,
        },
        {
            "id": "searxng",
            "name": "Web search (SearXNG)",
            "sentence": "Lets a granted group search the public web.",
            "on": "searxng" in addons,
            "status": "running" if "searxng" in addons else "off",
            "note": "Queries leave the building. A group still has to be granted search.",
        },
        {
            "id": "n8n",
            "name": "Workflows (n8n)",
            "sentence": "Runs workflows on this server, not on the public chat address.",
            "on": "n8n" in addons,
            "status": "running" if "n8n" in addons else "off",
            "note": "n8n uses the Sustainable Use License. Internal use is allowed. Reselling it is not.",
        },
        {
            "id": "m365",
            "name": "Microsoft 365",
            "sentence": "Connects drafts and mail for groups you grant.",
            "on": "m365" in addons or _on(answers.get("m365")),
            "status": "running" if ("m365" in addons or _on(answers.get("m365"))) else "off",
            "note": "Credentials are set under Connections and Office and meetings.",
        },
    ]
    return rows


def _docling_status(on: bool, weights: bool, gpu: bool) -> str:
    if not on:
        return "off"
    if not weights:
        return "downloading"
    if not gpu:
        return "needs a GPU"
    return "running"


def _docling_weights() -> bool:
    try:
        from lib.docling_v2 import WEIGHT_DIR
        from lib.models import HF_DIR

        return (HF_DIR() / WEIGHT_DIR / "config.json").is_file()
    except OSError:
        return False


def _speech_file() -> bool:
    try:
        from lib.admin.helptext import _speech_model_installed

        return bool(_speech_model_installed())
    except OSError:
        return False


def _gpu() -> bool:
    import shutil

    return shutil.which("nvidia-smi") is not None


def set_feature(state: Path, module: str, on: bool) -> dict:
    if module not in MODULES:
        raise GuiError("That feature is not in the list.")
    answers = load_answers(state)
    addons = set(answers.get("addons") or [])
    warning = ""
    if module == "ocr":
        answers["ocr"] = "on" if on else "off"
    elif module == "docling-v2":
        answers["docling_vlm"] = "on" if on else "off"
        if on and not _gpu():
            warning = (
                "No NVIDIA GPU was found. On a CPU a scanned page can take 74 to 110 seconds, "
                "and the document timeout is 600 seconds. The switch still turns it on."
            )
    elif module == "speech":
        answers["speech"] = "on" if on else "off"
    else:
        if on:
            addons.add(module)
        else:
            addons.discard(module)
        answers["addons"] = sorted(addons)
        if module == "m365":
            answers["m365"] = on
    save_answers(state, answers)
    env_updates: dict[str, str] = {}
    if module == "ocr":
        from lib.render_env import docling_params_json

        env_updates["DOCLING_PARAMS"] = docling_params_json(answers)
    elif module == "docling-v2":
        env_updates["WINGMAN_DOCLING_VLM"] = "1" if on else "0"
    elif module == "speech":
        env_updates["WINGMAN_SPEECH"] = "1" if on else "0"
        if not on:
            env_updates["WHISPER_MODEL"] = ""
    else:
        env_updates["WINGMAN_ADDONS"] = ",".join(sorted(addons))
    set_env_keys(state, env_updates)
    row = next(item for item in feature_rows(state) if item["id"] == module)
    row["warning"] = warning
    row["phase"] = "on" if on else "off"
    return row


def save_extra_hosts(path: Path, text: str) -> list[str]:
    lines: list[str] = []
    for raw in str(text or "").splitlines():
        host = raw.strip().lower()
        if not host or host.startswith("#"):
            continue
        if not HOST_RE.fullmatch(host) or ".." in host or "/" in host:
            raise GuiError(f"{host} is not a hostname. Use a name such as updates.example.edu.")
        if host not in lines:
            lines.append(host)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""))
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass
    return lines


def read_extra_hosts(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text()


def check_domain(name: str) -> str:
    host = str(name or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(host):
        raise GuiError("Type a hostname such as assistant.example.edu.")
    return host


def domain_note(host: str) -> str:
    return (
        f"The name is {host}. Leave ports 80 and 443 open so the certificate can be issued. "
        f"In Entra, set the redirect to https://{host}/oauth/microsoft/callback. "
        "Until the name points here, the plain address still works."
    )


def apply_snapshot(client, env: dict, payload: dict) -> None:
    from lib.access import membership_edits

    preview_snapshot(payload)
    managed = {name for name in str(env.get("WINGMAN_GROUPS") or "").split(",") if name}

    def rows(body, keys: tuple[str, ...]) -> list:
        if isinstance(body, list):
            return body
        if isinstance(body, dict):
            for key in keys:
                if isinstance(body.get(key), list):
                    return body[key]
        raise GuiError("The chat service returned an unexpected list.")

    try:
        client.signin()
        groups = rows(client.request("GET", "/api/v1/groups/"), ("items", "groups", "data"))
    except GuiError:
        raise
    except Exception as exc:
        raise GuiError("The directory snapshot was not applied. " + str(exc)) from exc
    by_name = {group["name"]: group for group in groups if isinstance(group, dict) and group.get("name")}
    for name in sorted(managed):
        if name not in by_name:
            created = client.request("POST", "/api/v1/groups/create", {"name": name, "description": f"Directory group {name}"})
            if isinstance(created, dict):
                by_name[name] = created
    users = rows(client.request("GET", "/api/v1/users/"), ("users", "items", "data"))
    by_email = {str(user.get("email") or "").lower(): user for user in users if isinstance(user, dict)}

    def member_ids(group: dict) -> set[str]:
        body = client.request("GET", f"/api/v1/groups/id/{group['id']}/members")
        items = body.get("items", []) if isinstance(body, dict) else body
        return {item["id"] for item in items if isinstance(item, dict) and item.get("id")}

    members = {name: member_ids(group) for name, group in by_name.items() if group.get("id")}
    for email, names in payload.items():
        user = by_email.get(str(email).lower())
        if not user or not user.get("id"):
            raise GuiError(f"No Wingman user for {email}. Invite them first, then apply the snapshot again.")
        user_id = user["id"]
        wanted = set(names or [])
        add, remove = membership_edits(members, user_id, wanted, managed)
        for name in sorted(add):
            client.request("POST", f"/api/v1/groups/id/{by_name[name]['id']}/users/add", {"user_ids": [user_id]})
            members[name].add(user_id)
        for name in sorted(remove):
            client.request("POST", f"/api/v1/groups/id/{by_name[name]['id']}/users/remove", {"user_ids": [user_id]})
            members[name].discard(user_id)


def preview_snapshot(payload) -> dict:
    if isinstance(payload, str):
        try:
            payload = json.loads(payload or "{}")
        except json.JSONDecodeError as exc:
            raise GuiError("That snapshot is not JSON. It should be an object of email to group names.") from exc
    if not isinstance(payload, dict):
        raise GuiError("That snapshot must be an object of email to group names.")
    rows = []
    for email, groups in payload.items():
        address = str(email or "").strip()
        if "@" not in address:
            raise GuiError(f"{address or 'A row'} is not an email address.")
        if not isinstance(groups, list) or any(not isinstance(name, str) for name in groups):
            raise GuiError(f"{address} must list group names.")
        rows.append({"email": address, "groups": groups})
    return {"people": len(rows), "rows": rows[:20], "applied": False}


def group_folder(shared: Path, name: str) -> Path:
    from lib.setup import GROUP_NAME

    folder_name = str(name or "").strip()
    if not GROUP_NAME.fullmatch(folder_name) or "/" in folder_name or ".." in folder_name:
        raise GuiError("Use a short group name with letters, numbers, spaces, dots, or dashes.")
    shared.mkdir(parents=True, exist_ok=True)
    folder = shared / folder_name
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o2770)
    return folder


def grant_group(state: Path, group: str, resource: str) -> dict:
    from lib.setup import GROUP_NAME

    folder_name = str(group or "").strip()
    if not GROUP_NAME.fullmatch(folder_name):
        raise GuiError("Use a short group name with letters, numbers, spaces, dots, or dashes.")
    if resource not in {"model", "code", "search", "m365"}:
        raise GuiError("Grant model, code, search, or Microsoft 365.")
    answers = load_answers(state)
    if resource in {"code", "m365", "search"}:
        tools = set(answers.get("tool_groups") or [])
        tools.add(folder_name)
        answers["tool_groups"] = sorted(tools)
    if resource == "model":
        models = set(answers.get("model_groups") or [])
        models.add(folder_name)
        answers["model_groups"] = sorted(models)
    if resource == "search":
        addons = set(answers.get("addons") or [])
        addons.add("searxng")
        answers["addons"] = sorted(addons)
        set_env_keys(state, {"WINGMAN_ADDONS": ",".join(sorted(addons))})
    save_answers(state, answers)
    return {"group": folder_name, "resource": resource, "note": f"{folder_name} can use {resource}."}


def save_advanced(state: Path, args: dict) -> dict:
    updates: dict[str, str] = {}
    if "max_upload_bytes" in args and str(args.get("max_upload_bytes") or "").strip():
        try:
            size = int(args["max_upload_bytes"])
        except (TypeError, ValueError) as exc:
            raise GuiError("The upload limit must be a number of bytes.") from exc
        if size < 1_048_576 or size > 524_288_000:
            raise GuiError("The upload limit must be between 1 MB and 500 MB.")
        updates["WINGMAN_MAX_UPLOAD_BYTES"] = str(size)
    if "student_id_regex" in args and str(args.get("student_id_regex") or "").strip():
        pattern = str(args["student_id_regex"]).strip()
        try:
            re.compile(pattern)
        except re.error as exc:
            raise GuiError("That student ID pattern is not a valid expression.") from exc
        updates["WINGMAN_STUDENT_ID_REGEX"] = pattern
    if "manifest_url" in args and str(args.get("manifest_url") or "").strip():
        url = str(args["manifest_url"]).strip()
        if not url.startswith("https://") or " " in url:
            raise GuiError("The scanner publishing address must start with https://.")
        updates["WINGMAN_SKILLSPECTOR_MANIFEST_URL"] = url
    for key, env_key in (
        ("skip_firewall", "WINGMAN_SKIP_FIREWALL"),
        ("skip_egress", "WINGMAN_SKIP_EGRESS"),
        ("apply_cis", "WINGMAN_APPLY_CIS"),
    ):
        if key in args:
            updates[env_key] = "1" if _on(args.get(key)) else "0"
    if not updates:
        raise GuiError("Nothing was changed.")
    set_env_keys(state, updates)
    return {"saved": sorted(updates)}
