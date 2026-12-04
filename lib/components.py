"""Installed components, admin-approved updates, and one-click revert.

Nothing in this module contacts a registry. A newer version is used only when
an administrator has recorded a digest (or a wheel hash) in the local feed.
ClamAV signatures are the only automatic update. The rest wait for a person.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from lib.connections import catalog as connection_catalog
from lib.models import CATALOG
from lib.reuse import PINS, meeting_notes_env
from lib.skillspector import read_pin
from lib.supply import load_lock, reference_parts

ROOT = Path(__file__).resolve().parents[1]
KEEP = 3

IMAGE_NAMES = {
    "OPEN_WEBUI_IMAGE": "Open WebUI",
    "OLLAMA_IMAGE": "Ollama",
    "VLLM_IMAGE": "vLLM",
    "DOCLING_IMAGE": "Docling",
    "DOCLING_GPU_IMAGE": "Docling GPU",
    "POSTGRES_IMAGE": "Postgres",
    "CADDY_IMAGE": "Caddy",
    "N8N_IMAGE": "n8n",
    "KUMA_IMAGE": "Uptime Kuma",
    "CLAMAV_IMAGE": "ClamAV engine",
    "MS365_IMAGE": "Microsoft 365 MCP",
    "OAUTH2_PROXY_IMAGE": "OAuth2 Proxy",
    "SEARXNG_IMAGE": "SearXNG",
    "OPEN_TERMINAL_IMAGE": "Open Terminal",
    "PYTHON_IMAGE": "Python",
}

_HASH = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64}|sha256:[0-9a-f]{64})$")


class ComponentError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(value: str) -> str:
    text = value.strip().lower().replace(":", "-").replace("/", "-").replace(" ", "-")
    cleaned = "".join(ch for ch in text if ch.isalnum() or ch == "-")
    return cleaned.strip("-") or "component"


def _seal_body(entry: dict) -> str:
    return json.dumps(
        {
            "version": entry.get("version") or "",
            "reference": entry.get("reference") or "",
            "digest": entry.get("digest") or "",
            "snapshot": entry.get("snapshot") or "",
        },
        sort_keys=True,
    )


def _seal_entry(entry: dict) -> dict:
    sealed = dict(entry)
    sealed["seal"] = hashlib.sha256(_seal_body(sealed).encode()).hexdigest()
    return sealed


def _unsealed(entry: dict) -> dict:
    seal = str(entry.get("seal") or "")
    if not seal:
        return entry
    digest = hashlib.sha256(_seal_body(entry).encode()).hexdigest()
    if not hmac.compare_digest(digest, seal):
        raise ComponentError("A saved component snapshot was modified. Restore was refused.")
    return entry


def _https(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    parts = urlsplit(text)
    if parts.scheme != "https" or not parts.netloc:
        raise ComponentError("Changelog and advisory links must use https.")
    return text


def _tag(reference: str) -> str:
    image, _digest = reference_parts(reference)
    return image.rsplit(":", 1)[-1]


def automatic_ids() -> list[str]:
    """The only update that may run without an administrator typing a confirmation."""
    return ["clamav-signatures"]


class ComponentBook:
    def __init__(self, state: Path, install: Path, runner=None, execute: bool = False, wheel_fetcher=None):
        self.state = Path(state)
        self.install = Path(install)
        self.runner = runner
        self.execute = execute
        self.wheel_fetcher = wheel_fetcher
        self.commands: list[list[str]] = []

    def list_rows(self) -> list[dict]:
        rows = [self._view(item) for item in self._shipped()]
        return rows

    def product_identity(self) -> dict:
        version = ""
        for path in (self.install / "VERSION", ROOT / "VERSION"):
            if path.is_file():
                version = path.read_text().strip()
                break
        from lib.build_stamp import read_stamp

        commit = read_stamp(self.install)
        if commit == "unknown" and self.install.resolve() != ROOT.resolve():
            commit = read_stamp(ROOT)
        return {"name": "Wingman", "version": version, "commit": commit}

    def snapshots(self) -> list[dict]:
        rows = []
        for component_id, known in self._known_store().items():
            if not isinstance(known, list):
                continue
            for entry in known:
                if not isinstance(entry, dict):
                    continue
                rows.append(
                    {
                        "id": component_id,
                        "version": entry.get("version") or "",
                        "snapshot": entry.get("snapshot") or "",
                        "at": entry.get("at") or "",
                        "sealed": bool(entry.get("seal")),
                    }
                )
        return rows[-30:]

    def history(self) -> list[dict]:
        path = self.state / "components-history.jsonl"
        if not path.is_file():
            return []
        rows = []
        for line in path.read_text().splitlines():
            if line.strip():
                rows.append(json.loads(line))
        return rows[-100:]

    def check(self, component_id: str, probe=None) -> dict:
        component = self._require(component_id)
        signed = self._signed_skillspector_candidate() if component_id == "skillspector" else None
        raw = probe(component_id) if probe else self._feed().get(component_id)
        if signed and not raw:
            raw = signed
        if not raw:
            self._mark_checked(component_id)
            self._log(component_id, "check", "current", component["version"], component["version"])
            return self._view(self._require(component_id))
        candidate = self._validate(component, raw)
        self._write_json(self.state / "components-candidates.json", {**self._candidates(), component_id: candidate})
        self._mark_checked(component_id)
        outcome = "available" if self._differs(component, candidate) else "current"
        self._log(component_id, "check", outcome, component["version"], candidate.get("version") or component["version"])
        return self._view(self._require(component_id))

    def update(self, component_id: str, *, actor: str, confirm: str, health_ok: bool = True) -> dict:
        if confirm != "UPDATE":
            raise ComponentError("Type UPDATE after you have read the changelog.")
        if component_id == "skillspector":
            from lib.wheel_update import manifest_is_configured

            if manifest_is_configured():
                return self._update_signed_skillspector(actor, health_ok=health_ok)
        component = self._require(component_id)
        if component["kind"] == "signatures":
            return self._update_signatures(component, actor)
        if not component["updatable"]:
            raise ComponentError(component["note"] or "This component is not a package Wingman can pull.")
        candidate = self._candidates().get(component_id)
        if not candidate:
            raise ComponentError("Check for updates before applying one. Nothing newer is recorded.")
        candidate = self._validate(component, candidate)
        if not self._differs(component, candidate):
            raise ComponentError("This component is already on the recorded pin.")
        return self._apply_one(component, candidate, actor, health_ok=health_ok, backup=True)

    def update_all(self, *, actor: str, confirm: str, health_for=None) -> dict:
        if confirm != "UPDATE ALL":
            raise ComponentError("Type UPDATE ALL after you have read every changelog.")
        health_for = health_for or (lambda _component_id: True)
        queued = []
        for item in self._shipped():
            if item["kind"] == "signatures" or not item["updatable"]:
                continue
            candidate = self._candidates().get(item["id"])
            if not candidate:
                continue
            candidate = self._validate(item, candidate)
            if self._differs(item, candidate):
                queued.append((item, candidate))
        if not queued:
            raise ComponentError("Nothing newer is recorded.")
        self.commands = []
        label = "component-all-" + _now().replace(":", "").replace("-", "")
        if not self._backup(label):
            self._log("all", "update-all", "backup-failed", "", "")
            return {"id": "all", "result": "backup-failed", "installed": "", "target": "", "commands": list(self.commands)}
        snapshot = {"installed": self._installed(), "env": self._env_text()}
        applied: list[str] = []
        for item, candidate in queued:
            outcome = self._apply_one(item, candidate, actor, health_ok=bool(health_for(item["id"])), backup=False)
            if outcome["result"] != "applied":
                self._write_json(self.state / "components-installed.json", snapshot["installed"])
                if snapshot["env"] is not None:
                    self._write_env(snapshot["env"])
                self._effect(["restic", "restore", label, "--target", str(self.state / "restore")])
                self._log("all", "update-all", "rolled-back", "", item["id"])
                return {
                    "id": "all",
                    "result": "rolled-back",
                    "installed": item["version"],
                    "target": candidate.get("version") or "",
                    "failed": item["id"],
                    "commands": list(self.commands),
                }
            applied.append(item["id"])
        self._log("all", "update-all", "applied", "", ",".join(applied))
        return {"id": "all", "result": "applied", "installed": "", "target": ",".join(applied), "commands": list(self.commands)}

    def revert(self, component_id: str, *, actor: str, confirm: str, health_ok: bool = True) -> dict:
        if confirm != "REVERT":
            raise ComponentError("Type REVERT to restore the previous pin.")
        component = self._require(component_id)
        if not component["updatable"] or component["kind"] == "signatures":
            raise ComponentError("There is no earlier package pin to restore.")
        earlier = self._earlier(component_id, component.get("reference") or "", component.get("digest") or "")
        if earlier is None:
            raise ComponentError("There is no earlier version to restore.")
        self.commands = []
        label = f"component-{_slug(component_id)}-revert"
        if not self._backup(label):
            self._log(component_id, "revert", "backup-failed", component["version"], earlier.get("version") or "")
            return {"id": component_id, "result": "backup-failed", "installed": component["version"], "target": earlier.get("version") or "", "commands": list(self.commands)}
        saved = self._current_record(component)
        saved_env = self._env_text()
        held = None
        snap = str(earlier.get("snapshot") or "")
        if component_id == "skillspector" and Path(snap).is_dir():
            from lib.wheel_update import hold_wheelhouse, restore_wheel_snapshot

            held = self.state / "skillspector-revert-hold"
            if held.exists():
                shutil.rmtree(held)
            hold_wheelhouse(self.install, held)
            restore_wheel_snapshot(snap, self.install)
        self._install_record(component, earlier)
        if not self._healthy(health_ok):
            self._install_record(component, saved)
            if held is not None:
                from lib.wheel_update import restore_wheel_snapshot

                restore_wheel_snapshot(str(held), self.install)
            if saved_env is not None:
                self._write_env(saved_env)
            self._effect(["restic", "restore", label, "--target", str(self.state / "restore")])
            self._log(component_id, "revert", "rolled-back", component["version"], earlier.get("version") or "")
            return {"id": component_id, "result": "rolled-back", "installed": component["version"], "target": earlier.get("version") or "", "commands": list(self.commands)}
        self._log(component_id, "revert", "applied", component["version"], earlier.get("version") or "")
        return {"id": component_id, "result": "applied", "installed": earlier.get("version") or "", "target": component["version"], "commands": list(self.commands)}

    def _signed_skillspector_candidate(self) -> dict | None:
        from lib.wheel_update import manifest_is_configured, refresh_signed_wheelhouse

        if not manifest_is_configured():
            return None
        outcome = refresh_signed_wheelhouse(
            self.install,
            lambda _line: None,
            fetcher=self.wheel_fetcher,
            apply=False,
            budget=30,
        )
        if not outcome.get("available"):
            return None
        return {"version": outcome["version"], "digest": outcome["digest"], "reference": ""}

    def _update_signed_skillspector(self, actor: str, *, health_ok: bool) -> dict:
        from lib.wheel_update import UPDATE_BUDGET_SECONDS, refresh_signed_wheelhouse

        component = self._require("skillspector")
        self.commands = []
        if not self._backup("component-skillspector"):
            self._log("skillspector", "update", "backup-failed", component["version"], "")
            return {
                "id": "skillspector",
                "result": "backup-failed",
                "installed": component["version"],
                "target": "",
                "commands": list(self.commands),
            }
        notes: list[str] = []
        outcome = refresh_signed_wheelhouse(
            self.install,
            notes.append,
            fetcher=self.wheel_fetcher,
            apply=True,
            rebuild=lambda: self._effect(["docker", "compose", "build", "skillspector"])[0],
            budget=UPDATE_BUDGET_SECONDS,
            snapshot_dir=self.state / "skillspector-snapshots" / _slug(component["version"] or "current"),
        )
        reason = outcome.get("reason") or ""
        if not outcome.get("applied"):
            self._log("skillspector", "update", "kept", component["version"], component["version"])
            return {
                "id": "skillspector",
                "result": "kept",
                "installed": component["version"],
                "target": outcome.get("version") or "",
                "reason": reason,
                "commands": list(self.commands),
            }
        previous = self._current_record(component)
        self._push_known("skillspector", previous, actor, outcome["snapshot"])
        candidate = {"version": outcome["version"], "reference": "", "digest": outcome["digest"]}
        if not self._healthy(health_ok):
            from lib.wheel_update import restore_wheel_snapshot

            restore_wheel_snapshot(outcome["snapshot"], self.install)
            self._effect(["docker", "compose", "build", "skillspector"])
            self._effect(["restic", "restore", "component-skillspector", "--target", str(self.state / "restore")])
            self._log("skillspector", "update", "rolled-back", component["version"], outcome["version"])
            return {
                "id": "skillspector",
                "result": "rolled-back",
                "installed": component["version"],
                "target": outcome["version"],
                "reason": reason,
                "commands": list(self.commands),
            }
        self._install_record(component, candidate)
        self._log("skillspector", "update", "applied", component["version"], outcome["version"])
        return {
            "id": "skillspector",
            "result": "applied",
            "installed": outcome["version"],
            "target": component["version"],
            "reason": reason,
            "commands": list(self.commands),
        }

    def _apply_one(self, component: dict, candidate: dict, actor: str, *, health_ok: bool, backup: bool) -> dict:
        component_id = component["id"]
        if backup:
            self.commands = []
        label = "component-" + _slug(component_id)
        if backup and not self._backup(label):
            self._log(component_id, "update", "backup-failed", component["version"], candidate.get("version") or "")
            return {"id": component_id, "result": "backup-failed", "installed": component["version"], "target": candidate.get("version") or "", "commands": list(self.commands)}
        previous = self._current_record(component)
        self._push_known(component_id, previous, actor, label)
        self._stage(component, candidate)
        verified = self._verify(component, candidate)
        healthy = verified and self._healthy(health_ok)
        if not verified or not healthy:
            self._install_record(component, previous)
            self._effect(["restic", "restore", label, "--target", str(self.state / "restore")])
            self._log(component_id, "update", "rolled-back", component["version"], candidate.get("version") or "")
            return {"id": component_id, "result": "rolled-back", "installed": component["version"], "target": candidate.get("version") or "", "commands": list(self.commands)}
        reference = candidate.get("reference") or ""
        key = component.get("env_key") or ""
        if component["kind"] == "image" and self.execute and reference and self._env_line(key) != f"{key}={reference}":
            from lib.docling_v2 import IMPORT_NOTE, image_loaded

            if not image_loaded(reference, runner=self.runner):
                self._log(component_id, "update", "rolled-back", component["version"], candidate.get("version") or "")
                return {
                    "id": component_id,
                    "result": "rolled-back",
                    "installed": component["version"],
                    "target": candidate.get("version") or "",
                    "reason": IMPORT_NOTE,
                    "note": IMPORT_NOTE,
                    "commands": list(self.commands),
                }
        self._install_record(component, candidate)
        self._log(component_id, "update", "applied", component["version"], candidate.get("version") or "")
        return {"id": component_id, "result": "applied", "installed": candidate.get("version") or "", "target": component["version"], "commands": list(self.commands)}

    def _update_signatures(self, component: dict, actor: str) -> dict:
        del actor
        self.commands = []
        if not self._backup("component-clamav-signatures"):
            self._log(component["id"], "update", "backup-failed", component["version"], component["version"])
            return {"id": component["id"], "result": "backup-failed", "installed": component["version"], "target": component["version"], "commands": list(self.commands)}
        ok = self._effect(["freshclam"])[0]
        result = "applied" if ok else "failed"
        self._log(component["id"], "update", result, component["version"], component["version"])
        return {"id": component["id"], "result": result, "installed": component["version"], "target": component["version"], "commands": list(self.commands)}

    def _stage(self, component: dict, candidate: dict) -> None:
        kind = component["kind"]
        if kind == "image":
            reference = candidate["reference"]
            image, digest = reference_parts(reference)
            self._effect(["docker", "pull", f"{image}@{digest}"])
            return
        if kind == "model":
            self._effect(["pin", "model", component["id"], candidate.get("digest") or ""])
            return
        if component["id"] == "skillspector":
            self._effect(["sha256sum", "-c", candidate.get("digest") or ""])
            return
        self._effect(["sha256sum", "-c", candidate.get("digest") or ""])
        version = candidate.get("version") or ""
        self._effect(["dpkg", "-i", f"wingman_{version}_amd64.deb"])

    def _verify(self, component: dict, candidate: dict) -> bool:
        if component["kind"] == "image":
            reference = candidate["reference"]
            _image, digest = reference_parts(reference)
            ok, text = self._effect(["docker", "buildx", "imagetools", "inspect", f"{_image}@{digest}"])
            if not ok:
                return False
            if self.execute and text.strip() not in {"", "ok"} and digest not in text:
                return False
            return True
        digest = candidate.get("digest") or ""
        if not _HASH.fullmatch(digest):
            return False
        ok, _text = self._effect(["verify-hash", component["id"], digest])
        return ok

    def _healthy(self, health_ok: bool) -> bool:
        status_ok = self._effect(["wingman", "status"])[0]
        test_ok = self._effect(["wingman", "models", "test"])[0]
        return bool(health_ok) and status_ok and test_ok

    def _backup(self, label: str) -> bool:
        restic_ok = self._effect(["restic", "backup", "--tag", "localdesk", "--tag", label])[0]
        if not restic_ok:
            return False
        return self._effect(["docker", "compose", "exec", "-T", "db", "pg_dump", "-U", "localdesk", "localdesk"])[0]

    def _effect(self, argv: list[str]) -> tuple[bool, str]:
        if any(not isinstance(part, str) for part in argv):
            raise ComponentError("The update command was refused.")
        if any(part == "latest" or part.endswith(":latest") for part in argv):
            raise ComponentError("A floating latest tag is refused.")
        self.commands.append(list(argv))
        if not self.execute:
            return True, "ok"
        if self.runner is None:
            import subprocess

            completed = subprocess.run(argv, capture_output=True, text=True, check=False)
            text = ((completed.stdout or "") + (completed.stderr or "")).strip()
            return completed.returncode == 0, text
        result = self.runner(argv, capture_output=True, text=True, check=False)
        if isinstance(result, str):
            return not result.lower().startswith("fail"), result
        text = ((getattr(result, "stdout", "") or "") + (getattr(result, "stderr", "") or "")).strip()
        return getattr(result, "returncode", 1) == 0, text

    def _shipped(self) -> list[dict]:
        lock_path = self.install / "supply" / "images.lock.json"
        if not lock_path.is_file():
            lock_path = ROOT / "supply" / "images.lock.json"
        lock = load_lock(lock_path)
        rows = [self._wingman(), self._skillspector(), self._whisper(), self._signatures()]
        for item in lock["images"]:
            rows.append(self._image(item))
        for name, version in PINS.items():
            if name in {"open-webui", "ms-365-mcp-server", "docling"}:
                continue
            rows.append(self._library(name, version))
        for product in connection_catalog():
            rows.append(self._connector(product))
        for candidate in CATALOG:
            rows.append(self._model(candidate))
        return rows

    def _wingman(self) -> dict:
        version = ""
        for path in (self.install / "VERSION", ROOT / "VERSION"):
            if path.is_file():
                version = path.read_text().strip()
                break
        return self._base(
            "wingman",
            "Wingman",
            "package",
            version,
            "",
            "",
            "https://github.com/MontarxDev/wingman/releases",
            "https://github.com/MontarxDev/wingman/security/advisories",
            True,
            "The package hash is checked before dpkg runs.",
        )

    def _skillspector(self) -> dict:
        pin = read_pin()
        return self._base(
            "skillspector",
            "SkillSpector",
            "package",
            pin["version"],
            "",
            pin["sha256"],
            f"https://github.com/NVIDIA/SkillSpector/releases/tag/{pin['tag']}",
            "https://github.com/NVIDIA/SkillSpector/security/advisories",
            True,
            "The wheel hash must match before the pin changes. The cloud scanner stays off.",
        )

    def _whisper(self) -> dict:
        env = meeting_notes_env()
        return self._base(
            "faster-whisper",
            "faster-whisper",
            "bundled",
            env["WHISPER_MODEL"],
            "",
            "",
            "https://github.com/SYSTRAN/faster-whisper",
            "https://github.com/SYSTRAN/faster-whisper/security/advisories",
            False,
            "Bundled with Open WebUI. Weights do not auto-update. Update Open WebUI to change the engine.",
        )

    def _signatures(self) -> dict:
        return self._base(
            "clamav-signatures",
            "ClamAV signatures",
            "signatures",
            "freshclam",
            "",
            "",
            "https://github.com/Cisco-Talos/clamav",
            "https://github.com/Cisco-Talos/clamav/security/advisories",
            True,
            "This is the only automatic update. The engine itself still waits for an administrator.",
            auto=True,
        )

    def _image(self, item: dict) -> dict:
        reference = item["reference"]
        image, digest = reference_parts(reference)
        name = IMAGE_NAMES.get(item["id"], item["id"])
        note = ""
        if item.get("enabled") is False:
            note = "The running copy is the Ubuntu package. This container pin is not started."
        if item["id"] == "DOCLING_GPU_IMAGE":
            note = "Used only when a GPU is present."
        return self._base(
            _slug(name),
            name,
            "image",
            _tag(reference),
            reference,
            digest,
            item.get("changelog") or "",
            item.get("advisory") or "",
            True,
            note,
            env_key=item["id"],
            image=image,
        )

    def _library(self, name: str, version: str) -> dict:
        return self._base(
            "library-" + _slug(name),
            name,
            "library",
            version,
            "",
            "",
            "",
            "",
            False,
            "This library ships inside Wingman. Update Wingman to change it.",
        )

    def _connector(self, product: dict) -> dict:
        return self._base(
            "connector-" + _slug(str(product.get("id") or product.get("title") or "mcp")),
            str(product.get("title") or "Connector"),
            "connector",
            str(product.get("url") or "organization address"),
            "",
            "",
            "",
            "",
            False,
            "This connector is a pinned vendor address. It is not a package to pull.",
        )

    def _model(self, candidate) -> dict:
        revision = ""
        from lib.models import VLLM_REVISIONS

        if candidate.vllm_repo:
            revision = VLLM_REVISIONS.get(candidate.vllm_repo, "")
        note = "The Ollama tag stays pinned. A vLLM change needs a recorded commit."
        if not revision:
            note = "This model tag has no digest. A newer tag is not pulled."
        return self._base(
            "model-" + _slug(candidate.id),
            candidate.id,
            "model",
            candidate.ollama_tag or candidate.id,
            "",
            revision,
            "https://github.com/ollama/ollama",
            "https://github.com/ollama/ollama/security/advisories",
            bool(revision),
            note,
        )

    def _base(self, ident, name, kind, version, reference, digest, changelog, advisory, updatable, note, auto=False, env_key="", image="") -> dict:
        return {
            "id": ident,
            "name": name,
            "kind": kind,
            "version": version,
            "reference": reference,
            "digest": digest,
            "changelog": changelog,
            "advisory": advisory,
            "updatable": updatable,
            "note": note,
            "auto": auto,
            "env_key": env_key,
            "image": image,
        }

    def _require(self, component_id: str) -> dict:
        found = next((item for item in self._shipped() if item["id"] == component_id), None)
        if found is None:
            raise ComponentError("That component is not part of this server.")
        installed = self._installed().get(component_id)
        if isinstance(installed, dict) and installed.get("version"):
            found = dict(found)
            found["version"] = installed.get("version") or found["version"]
            found["reference"] = installed.get("reference") or found["reference"]
            found["digest"] = installed.get("digest") or found["digest"]
        return found

    def _view(self, component: dict) -> dict:
        current = self._require(component["id"])
        candidate = self._candidates().get(component["id"]) or {}
        latest = current["version"]
        if candidate and self._differs(current, candidate):
            latest = candidate.get("version") or latest
        known = [row.get("version") or "" for row in self._known(component["id"])]
        status = "available" if candidate and self._differs(current, candidate) else "current"
        if not current["updatable"] and current["kind"] != "signatures":
            status = "current"
        return {
            "id": current["id"],
            "name": current["name"],
            "kind": current["kind"],
            "installed": current["version"],
            "latest": latest,
            "changelog": current["changelog"],
            "advisory": current["advisory"],
            "status": status,
            "auto": bool(current["auto"]),
            "updatable": bool(current["updatable"]),
            "note": current["note"],
            "known": [item for item in known if item and item != current["version"]],
            "checked_at": self._checked().get(current["id"], ""),
        }

    def _differs(self, component: dict, candidate: dict) -> bool:
        if component["kind"] == "image":
            return candidate.get("reference") not in {"", component.get("reference")}
        if candidate.get("digest") and candidate.get("digest") != component.get("digest"):
            return True
        return candidate.get("version") not in {"", component.get("version")}

    def _validate(self, component: dict, raw: dict) -> dict:
        if not isinstance(raw, dict):
            raise ComponentError("The update record was not understood.")
        version = str(raw.get("version") or "").strip()
        reference = str(raw.get("reference") or "").strip()
        digest = str(raw.get("digest") or raw.get("sha256") or "").strip().lower()
        if "latest" in version.lower() or ":latest" in reference or reference.endswith(":latest"):
            raise ComponentError("A floating latest tag is refused.")
        changelog = _https(str(raw.get("changelog") or component.get("changelog") or ""))
        advisory = _https(str(raw.get("advisory") or component.get("advisory") or ""))
        if component["kind"] == "image":
            image, found = reference_parts(reference)
            if image.rsplit(":", 1)[0] != str(component.get("image") or "").rsplit(":", 1)[0]:
                raise ComponentError("The update is for a different image.")
            version = version or _tag(reference)
            digest = found
        elif component["kind"] == "model":
            if not _HASH.fullmatch(digest) or len(digest) != 40:
                raise ComponentError("A model update needs a 40-character commit.")
            version = version or component["version"]
        elif component["updatable"]:
            plain = digest[7:] if digest.startswith("sha256:") else digest
            if not re.fullmatch(r"[0-9a-f]{64}", plain):
                raise ComponentError("The update needs a sha256 hash.")
            digest = plain
            if not version:
                raise ComponentError("The update needs a version.")
        else:
            raise ComponentError(component["note"] or "This component is not updated from here.")
        return {"version": version, "reference": reference, "digest": digest, "changelog": changelog, "advisory": advisory}

    def _current_record(self, component: dict) -> dict:
        return {
            "version": component["version"],
            "reference": component.get("reference") or "",
            "digest": component.get("digest") or "",
            "env_key": component.get("env_key") or "",
            "env_line": self._env_line(component.get("env_key") or ""),
        }

    def _install_record(self, component: dict, record: dict) -> None:
        installed = self._installed()
        installed[component["id"]] = {
            "version": record.get("version") or "",
            "reference": record.get("reference") or "",
            "digest": record.get("digest") or "",
        }
        self._write_json(self.state / "components-installed.json", installed)
        key = record.get("env_key") or component.get("env_key") or ""
        reference = record.get("reference") or ""
        if key and reference:
            self._set_env_key(key, reference)
        elif key and record.get("env_line"):
            text = self._env_text()
            if text is not None and record["env_line"]:
                self._set_env_key(key, record["env_line"].split("=", 1)[-1])

    def _push_known(self, component_id: str, record: dict, actor: str, snapshot: str) -> None:
        rows = self._known(component_id)
        entry = dict(record)
        entry["at"] = _now()
        entry["actor"] = actor
        entry["snapshot"] = snapshot
        entry = _seal_entry(entry)
        if rows and rows[-1].get("reference") == entry.get("reference") and rows[-1].get("version") == entry.get("version") and rows[-1].get("digest") == entry.get("digest"):
            rows[-1] = entry
        else:
            rows.append(entry)
        store = self._known_store()
        store[component_id] = rows[-KEEP:]
        self._write_json(self.state / "components-known.json", store)

    def _earlier(self, component_id: str, reference: str, digest: str) -> dict | None:
        rows = list(self._known(component_id))
        for entry in reversed(rows):
            if reference and entry.get("reference") == reference:
                continue
            if digest and entry.get("digest") == digest and not reference:
                continue
            if entry.get("version"):
                return _unsealed(entry)
        return None

    def _installed(self) -> dict:
        return self._read_json(self.state / "components-installed.json")

    def _candidates(self) -> dict:
        return self._read_json(self.state / "components-candidates.json")

    def _known_store(self) -> dict:
        return self._read_json(self.state / "components-known.json")

    def _known(self, component_id: str) -> list:
        rows = self._known_store().get(component_id) or []
        return list(rows) if isinstance(rows, list) else []

    def _checked(self) -> dict:
        return self._read_json(self.state / "components-checked.json")

    def _mark_checked(self, component_id: str) -> None:
        data = self._checked()
        data[component_id] = _now()
        self._write_json(self.state / "components-checked.json", data)

    def _feed(self) -> dict:
        data = self._read_json(self.state / "component-feed.json")
        return data if isinstance(data, dict) else {}

    def _env_text(self) -> str | None:
        path = self.state / "env"
        if not path.is_file():
            return None
        return path.read_text()

    def _env_line(self, key: str) -> str:
        if not key:
            return ""
        text = self._env_text() or ""
        for line in text.splitlines():
            if line.startswith(key + "="):
                return line
        return ""

    def _set_env_key(self, key: str, value: str) -> None:
        text = self._env_text()
        if text is None:
            return
        lines = []
        found = False
        for line in text.splitlines():
            if line.startswith(key + "="):
                lines.append(f"{key}={value}")
                found = True
            else:
                lines.append(line)
        if not found:
            lines.append(f"{key}={value}")
        self._write_env("\n".join(lines) + "\n")

    def _write_env(self, text: str) -> None:
        path = self.state / "env"
        path.write_text(text)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _read_json(self, path: Path) -> dict:
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text() or "{}")
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}

    def _write_json(self, path: Path, payload: dict) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(json.dumps(payload, indent=2) + "\n")
        temporary.replace(path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _log(self, component_id: str, action: str, result: str, before: str, after: str) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        path = self.state / "components-history.jsonl"
        row = {
            "at": _now(),
            "id": component_id,
            "action": action,
            "result": result,
            "before": before,
            "after": after,
        }
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
