"""Network mode, the signed catalog, model updates, and the batch 1 carry-forward fixes."""

import json
import os
import stat
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from lib.admin.agent import ADMIN_GROUP, AUDITOR_GROUP, HELPDESK_GROUP, AdminAgent, AgentError
from lib.catalog_feed import (
    CatalogError,
    apply_pinned_update,
    approve_entry,
    ingest_feed,
    is_selectable,
    load_catalog_document,
)
from lib.env_scope import EnvParseError, ensure_service_env_dir, write_service_envs
from lib.models import (
    DigestError,
    GRANITE_RERANKER,
    RoleSyncError,
    find_candidate,
    load_catalog_document as load_models_catalog,
    model_layer_digest,
    preseed_granite_cache,
    stage_role_change,
    sync_role_aliases,
)
from lib.network import (
    NetworkError,
    fail_closed_on_boot,
    mode_for_preset,
    reconcile,
    render_rules,
    rules_block_outbound,
    status_text,
    switch_mode,
    window_timer,
)
from lib.security.controls import totp_code
from lib.setup import _verify_ollama_model
from lib.webui import WebUIError
from tests.catalog_sign import signed_feed

ROOT = Path(__file__).resolve().parents[1]


def _audit_events(folder: Path) -> list[dict]:
    rows = []
    if not folder.exists():
        return rows
    for path in folder.glob("*.jsonl"):
        for line in path.read_text().splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _contrast(foreground: str, background: str) -> float:
    def channel(value: int) -> float:
        scaled = value / 255
        if scaled <= 0.04045:
            return scaled / 12.92
        return ((scaled + 0.055) / 1.055) ** 2.4

    def luminance(color: str) -> float:
        text = color.lstrip("#")
        red, green, blue = int(text[0:2], 16), int(text[2:4], 16), int(text[4:6], 16)
        return 0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)

    lighter = max(luminance(foreground), luminance(background))
    darker = min(luminance(foreground), luminance(background))
    return (lighter + 0.05) / (darker + 0.05)


class NetworkRuleTests(unittest.TestCase):
    def test_airgap_blocks_outbound_and_online_keeps_the_allowlist(self):
        internal = {"dns": ["10.1.0.2"], "time": ["10.1.0.3"], "directory": ["10.1.0.4"], "siem": ["10.1.0.5"], "backup": ["10.1.0.6"]}
        airgap = render_rules("airgap", internal=internal)
        text = "\n".join(airgap)
        self.assertTrue(rules_block_outbound(airgap))
        self.assertIn("-I DOCKER-USER 1 -j WINGMAN-EGRESS", text)
        self.assertIn("-A WINGMAN-EGRESS -j DROP", text)
        self.assertIn("-A OUTPUT -j DROP", text)
        self.assertIn("-d 10.1.0.2 -p udp --dport 53 -j RETURN", text)
        self.assertNotIn("huggingface.co", text)
        self.assertNotIn("wingman-allow", text)
        self.assertNotIn("0.0.0.0/0", text)
        online = "\n".join(render_rules("online", internal=internal, catalog="https://catalog.example.invalid/catalog.json"))
        self.assertIn("wingman-allow archive.ubuntu.com", online)
        self.assertIn("wingman-allow database.clamav.net", online)
        self.assertIn("wingman-allow catalog.example.invalid", online)
        self.assertIn("-A OUTPUT -m comment --comment wingman-downloader huggingface.co -j ACCEPT", online)
        self.assertNotIn("-A WINGMAN-EGRESS -m comment --comment wingman-downloader huggingface.co", online)
        self.assertNotIn("0.0.0.0/0 -j ACCEPT", online)

    def test_window_reverts_on_time_and_a_reboot_starts_airgapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit = root / "audit"
            start = datetime(2026, 1, 1, tzinfo=timezone.utc)
            opened = switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="window",
                confirm="ONLINE",
                reason="Install a model",
                mfa_ok=True,
                hours=2,
                now=start,
                boot_id="boot-a",
                audit_root=audit,
            )
            self.assertEqual(opened["mode"], "window")
            timer = (root / "systemd" / "wingman-network-window.timer").read_text()
            self.assertIn("OnActiveSec=2h", timer)
            self.assertIn("Persistent=false", timer)
            self.assertIn("OnActiveSec=2h", window_timer(2))
            later = reconcile(root, now=start + timedelta(hours=2), boot_id="boot-a", audit_root=audit)
            self.assertEqual(later["mode"], "airgap")
            events = [row["event"] for row in _audit_events(audit)]
            self.assertIn("network.window.revert", events)
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="window",
                confirm="ONLINE",
                reason="Open it again",
                mfa_ok=True,
                hours=2,
                now=start,
                boot_id="boot-a",
                audit_root=audit,
            )
            booted = fail_closed_on_boot(root, boot_id="boot-b", now=start + timedelta(minutes=5), audit_root=audit)
            self.assertEqual(booted["mode"], "airgap")
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="online",
                confirm="ONLINE",
                reason="Stay on the allowlist",
                mfa_ok=True,
                now=start,
                boot_id="boot-b",
                audit_root=audit,
            )
            stayed = fail_closed_on_boot(root, boot_id="boot-c", now=start, audit_root=audit)
            self.assertEqual(stayed["mode"], "online")

    def test_switch_requires_an_admin_mfa_confirmation_and_a_reason_and_writes_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit = root / "audit"
            with self.assertRaises(NetworkError) as denied:
                switch_mode(root, actor="aud@example.edu", groups=["Wingman-Auditors"], mode="online", confirm="ONLINE", reason="because", mfa_ok=True, audit_root=audit)
            self.assertIn("not available", str(denied.exception))
            with self.assertRaises(NetworkError) as mfa:
                switch_mode(root, actor="ada@example.edu", groups=["Wingman-Admins"], mode="online", confirm="ONLINE", reason="because", mfa_ok=False, audit_root=audit)
            self.assertIn("authenticator", str(mfa.exception))
            with self.assertRaises(NetworkError) as word:
                switch_mode(root, actor="ada@example.edu", groups=["Wingman-Admins"], mode="online", confirm="YES", reason="because", mfa_ok=True, audit_root=audit)
            self.assertIn("ONLINE", str(word.exception))
            with self.assertRaises(NetworkError) as why:
                switch_mode(root, actor="ada@example.edu", groups=["Wingman-Admins"], mode="airgap", confirm="AIRGAP", reason="  ", mfa_ok=True, audit_root=audit)
            self.assertIn("reason", str(why.exception).lower())
            switch_mode(root, actor="ada@example.edu", groups=["Wingman-Admins"], mode="online", confirm="ONLINE", reason="Patch Tuesday", mfa_ok=True, audit_root=audit)
            rows = _audit_events(audit)
            self.assertTrue(any(row["event"] == "network.switch" and row["actor"] == "ada@example.edu" and row["reason"] == "Patch Tuesday" for row in rows))
            self.assertIn("online", status_text(root).lower())
            (root / "network-policy.json").write_text('{"two_person": true}\n')
            pending = switch_mode(root, actor="ada@example.edu", groups=["Wingman-Admins"], mode="airgap", confirm="AIRGAP", reason="Close it", mfa_ok=True, audit_root=audit)
            self.assertEqual(pending["mode"], "airgap")
            held = switch_mode(root, actor="ada@example.edu", groups=["Wingman-Admins"], mode="online", confirm="ONLINE", reason="Leave air-gap", mfa_ok=True, audit_root=audit)
            self.assertEqual(held["mode"], "airgap")
            self.assertIsNotNone(held["pending"])
            with self.assertRaises(NetworkError):
                switch_mode(root, actor="ada@example.edu", groups=["Wingman-Admins"], mode="online", confirm="ONLINE", reason="Leave air-gap", mfa_ok=True, audit_root=audit, approver="ada@example.edu")
            approved = switch_mode(root, actor="ada@example.edu", groups=["Wingman-Admins"], mode="online", confirm="ONLINE", reason="Leave air-gap", mfa_ok=True, audit_root=audit, approver="sam@example.edu")
            self.assertEqual(approved["mode"], "online")

    def test_non_admins_cannot_switch_from_the_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", execute=False)
            agent._write_sessions({"s": {"upn": "aud@example.edu", "groups": [AUDITOR_GROUP], "mfa": True, "expires": "2999-01-01T00:00:00Z"}})
            with self.assertRaises(AgentError) as auditor:
                agent.dispatch("network.set", {"mode": "online", "confirm": "ONLINE", "reason": "no", "totp": "000000"}, "s")
            self.assertIn("not available", str(auditor.exception))
            agent._write_sessions({"s": {"upn": "help@example.edu", "groups": [HELPDESK_GROUP], "mfa": True, "expires": "2999-01-01T00:00:00Z"}})
            viewed = agent.dispatch("network.status", {}, "s")
            self.assertEqual(viewed["mode"], "airgap")
            self.assertFalse(viewed["can_change"])
            secret = "JBSWY3DPEHPK3PXP"
            folder = state / "secrets" / "totp"
            folder.mkdir(parents=True)
            (folder / "ada@example.edu.totp").write_text(secret + "\n")
            agent._write_sessions({"s": {"upn": "ada@example.edu", "groups": [ADMIN_GROUP], "mfa": True, "expires": "2999-01-01T00:00:00Z"}})
            with self.assertRaises(AgentError) as missing:
                agent.dispatch("network.set", {"mode": "online", "confirm": "ONLINE", "reason": "because"}, "s")
            self.assertIn("authenticator", str(missing.exception))
            code = totp_code(secret, int(datetime.now(timezone.utc).timestamp()))
            changed = agent.dispatch("network.set", {"mode": "online", "confirm": "ONLINE", "reason": "because", "totp": code}, "s")
            self.assertEqual(changed["mode"], "online")


class CatalogFeedTests(unittest.TestCase):
    def _feed(self, models, revision):
        payload, proof, raw, signature, public, fingerprint = signed_feed({"schema": 1, "revision": revision, "models": models})
        del proof
        return payload, raw, signature, public, fingerprint

    def test_tampered_unsigned_and_older_catalogs_are_rejected_and_the_loader_requires_proof(self):
        row = {"id": "new-model", "hq_country": "US", "license": "Apache-2.0", "revision": "2", "files": [{"name": "weights", "sha256": "ab" * 32}]}
        payload, raw, signature, public, fingerprint = self._feed([row], 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(CatalogError):
                ingest_feed(root, raw, b"", manifest_bytes(raw), public, fingerprint, mode="online")
            flipped = bytearray(raw)
            flipped[-2] = flipped[-2] ^ 1
            with self.assertRaises(CatalogError):
                ingest_feed(root, bytes(flipped), signature, manifest_bytes(raw), public, fingerprint, mode="online")
            with self.assertRaises(ValueError) as bare:
                load_models_catalog(payload)
            self.assertIn("signature verification", str(bare.exception))
            self.assertIn("signature verification", str(load_catalog_document.__doc__) + "loader")
            ingest_feed(root, raw, signature, manifest_bytes(raw), public, fingerprint, mode="online", audit_root=root / "audit", actor="ada@example.edu")
            self.assertIn("new-model", json.loads((root / "catalog-state.json").read_text())["pending"][0]["id"])
            self.assertFalse(is_selectable(root, "new-model"))
            approve_entry(root, "new-model", actor="ada@example.edu", reason="Reviewed the card", audit_root=root / "audit")
            self.assertTrue(is_selectable(root, "new-model"))
            older, older_raw, older_sig, older_pub, older_fp = self._feed([row], 2)
            del older
            with self.assertRaises(CatalogError) as stale:
                ingest_feed(root, older_raw, older_sig, manifest_bytes(older_raw), older_pub, older_fp, mode="online")
            self.assertIn("older", str(stale.exception).lower())
            events = [item["event"] for item in _audit_events(root / "audit")]
            self.assertIn("catalog.refresh", events)
            self.assertIn("catalog.approve", events)

    def test_a_hash_mismatch_deletes_the_download(self):
        item = find_candidate("qwen2.5:0.5b")
        alerts = []
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "snapshot"

            def fetch(candidate, folder, revision):
                del candidate, revision
                Path(folder).mkdir(parents=True, exist_ok=True)
                name = item.files[0][0]
                (Path(folder) / name).write_bytes(b"not the pinned bytes")

            with self.assertRaises(DigestError):
                apply_pinned_update(item, dest, fetch, alert=lambda model_id: alerts.append(model_id))
            self.assertFalse(dest.exists())
            self.assertEqual(alerts, [item.id])

    def test_presets_and_the_wizard_ask_once(self):
        self.assertEqual(mode_for_preset("finance"), "airgap")
        self.assertEqual(mode_for_preset("schools"), "airgap")
        self.assertEqual(mode_for_preset("small-business"), "online")
        wizard = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn('data-setting="network"', wizard)
        self.assertIn("network_mode", wizard)
        admin = (ROOT / "share" / "admin" / "index.html").read_text()
        self.assertIn("network-badge", admin)
        self.assertIn("Catalog revision", admin)
        css = (ROOT / "share" / "admin" / "app.css").read_text()
        self.assertGreaterEqual(_contrast("#064e3b", "#fffaf2"), 7)
        self.assertGreaterEqual(_contrast("#7c2d12", "#fffaf2"), 7)
        self.assertGreaterEqual(_contrast("#7f1d1d", "#fffaf2"), 7)
        self.assertGreaterEqual(_contrast("#ffffff", "#7c2d12"), 7)
        self.assertGreaterEqual(_contrast("#ffffff", "#14532d"), 7)
        self.assertIn("#page-models .note.ok { color: #064e3b; }", css)
        self.assertIn("#page-models .note.warn { color: #7c2d12; }", css)


def manifest_bytes(raw: bytes) -> bytes:
    from lib.catalog_feed import manifest_for

    return manifest_for(raw)


class CarryForwardTests(unittest.TestCase):
    def test_empty_model_layer_digest_removes_the_model(self):
        with self.assertRaises(DigestError) as empty:
            model_layer_digest({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": ""}]})
        self.assertIn("empty", str(empty.exception).lower())
        with self.assertRaises(DigestError):
            model_layer_digest({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:"}]})
        calls = []

        def compose(*args, **kwargs):
            calls.append(args)
            if kwargs.get("return_output"):
                return json.dumps({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": ""}]})
            return 0

        with patch("lib.setup._compose", side_effect=compose):
            with self.assertRaises(RuntimeError) as raised:
                _verify_ollama_model({}, print, "qwen2.5:0.5b")
        self.assertIsInstance(raised.exception.__cause__, DigestError)
        self.assertIn("empty", str(raised.exception.__cause__).lower())
        self.assertTrue(any("rm" in args for args in calls))

    def test_granite_reranker_is_preseeded_into_the_huggingface_cache(self):
        seen = {}

        def fetch(candidate, folder, revision):
            seen["id"] = candidate.id
            seen["folder"] = str(folder)
            seen["revision"] = revision
            raise RuntimeError("stop before the network")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                preseed_granite_cache(Path(tmp), fetch, {})
        self.assertEqual(seen["id"], GRANITE_RERANKER)
        self.assertIn("models--ibm-granite--granite-embedding-reranker-english-r2", seen["folder"])
        self.assertIn(find_candidate(GRANITE_RERANKER).revision, seen["folder"])
        self.assertIn("_preseed_reranker", (ROOT / "lib" / "setup.py").read_text())

    def test_clearing_a_role_deactivates_the_alias_and_keeps_hand_edits(self):
        class FakeAPI:
            def __init__(self):
                self.rows = {}

            def request(self, method, path, payload=None, **kwargs):
                del kwargs
                if method == "GET":
                    alias = path.split("id=", 1)[-1]
                    if alias not in self.rows:
                        raise WebUIError(404, "missing", path)
                    return dict(self.rows[alias])
                self.rows[payload["id"]] = dict(payload)
                return payload

        client = FakeAPI()
        client.rows["wingman-main"] = {
            "id": "wingman-main",
            "name": "Desk chat",
            "meta": {"description": "The name the admin typed"},
            "base_model_id": "llama3.1:8b",
            "is_active": True,
            "access_grants": [
                {"principal_type": "group", "principal_id": "g-staff", "permission": "read"},
                {"principal_type": "group", "principal_id": "g-extra", "permission": "read"},
            ],
        }
        updated = sync_role_aliases(client, {"main": "llama3.1:8b"}, ["g-staff"])
        self.assertEqual(updated[0]["action"], "update")
        grants = {row["principal_id"] for row in client.rows["wingman-main"]["access_grants"]}
        self.assertIn("g-extra", grants)
        self.assertIn("g-staff", grants)
        cleared = sync_role_aliases(client, {"main": ""})
        self.assertEqual(cleared[0]["action"], "deactivate")
        kept = client.rows["wingman-main"]
        self.assertFalse(kept["is_active"])
        self.assertEqual(kept["name"], "Desk chat")
        self.assertEqual(kept["meta"]["description"], "The name the admin typed")

    def test_role_is_not_saved_until_the_pull_and_the_alias_succeed(self):
        saved = {"called": False}

        def pull():
            raise DigestError("hash failed")

        def sync():
            return []

        def save():
            saved["called"] = True

        with self.assertRaises(DigestError):
            stage_role_change(pull, sync, save, lambda: None)
        self.assertFalse(saved["called"])
        rolled = {"called": False}

        def fail_sync():
            raise WebUIError(500, "rejected", "/api/v1/models/create")

        def rollback():
            rolled["called"] = True

        with self.assertRaises(RoleSyncError) as rejected:
            stage_role_change(lambda: None, fail_sync, save, rollback)
        self.assertIn("was not saved", str(rejected.exception))
        self.assertTrue(rolled["called"])
        self.assertFalse(saved["called"])
        cli = (ROOT / "lib" / "cli.py").read_text()
        self.assertNotIn("The role was saved, but Open WebUI did not accept the alias", cli)
        self.assertIn("Open WebUI did not accept the alias. The role was not saved.", cli)

    def test_env_files_stay_private_and_hand_edits_are_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = root / "env"
            env.write_text("WINGMAN_ALIAS_MAIN=wingman-main\nWINGMAN_ROLE_MAIN=llama3.1:8b\n")
            directory = root / "env.d"
            directory.mkdir()
            proxy = directory / "ollama-proxy"
            proxy.write_text("HAND=1\n")
            os.chmod(proxy, 0o600)
            notes = []
            written = ensure_service_env_dir(env, warnings=notes)
            self.assertIsNone(written)
            self.assertEqual(proxy.read_text(), "HAND=1\n")
            self.assertTrue(any("ollama-proxy" in line for line in notes))
            missing = directory / "chat-gate"
            if missing.exists():
                missing.unlink()
            write_service_envs({"WINGMAN_ALIAS_MAIN": "wingman-main"}, directory, only_missing=True)
            self.assertEqual(stat.S_IMODE(missing.stat().st_mode), 0o600)
            self.assertEqual(proxy.read_text(), "HAND=1\n")
            with self.assertRaises(EnvParseError) as bad:
                broken = root / "broken"
                broken.write_text('WINGMAN_ORG="started\n')
                ensure_service_env_dir(broken)
            self.assertIn("could not read", str(bad.exception).lower())
        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertIn("ensure_service_env_dir", postinst)
        self.assertIn("Wingman could not read /etc/wingman/env.", postinst)
        self.assertIn("sudo dpkg --configure wingman", postinst)


if __name__ == "__main__":
    unittest.main()
