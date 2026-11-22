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
    _ISSUED,
    _issue,
    apply_pinned_update,
    approve_entry,
    candidate_for_update,
    ingest_feed,
    is_selectable,
    load_catalog_document,
    load_catalog_state,
    pinned_catalog_key,
    proof_covers,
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
    allow_names,
    apply_network_rules,
    apply_saved_rules,
    catalog_host,
    chain_jumps,
    download_refusal,
    enforce_installed_mode,
    effective_mode,
    fail_closed_on_boot,
    load_internal,
    load_state,
    mode_for_preset,
    read_boot_id,
    reconcile,
    record_blocked,
    render_ipset,
    render_rules,
    seed_installed_mode,
    rules_block_outbound,
    status,
    status_text,
    switch_mode,
    window_timer,
)
from lib.security.controls import fresh_totp_failure, totp_code
from lib.wheel_update import WheelUpdateError, verify_detached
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
        self.assertIn(":WINGMAN-NETMODE - [0:0]", text)
        self.assertIn(":WINGMAN-OUT - [0:0]", text)
        self.assertIn("-A WINGMAN-NETMODE -i br-+ -o br-+ -j RETURN", text)
        self.assertIn("-A WINGMAN-NETMODE -i docker0 -o docker0 -j RETURN", text)
        self.assertIn("-A WINGMAN-NETMODE -i docker0 -j DROP", text)
        self.assertIn("-A WINGMAN-NETMODE -i br-+ -j DROP", text)
        self.assertIn("-A WINGMAN-NETMODE -s 172.30.80.0/24 ! -d 172.30.80.0/24 -j DROP", text)
        self.assertIn("-A WINGMAN-OUT -o docker0 -j ACCEPT", text)
        self.assertIn("-A WINGMAN-OUT -o br-+ -j ACCEPT", text)
        self.assertIn("-A WINGMAN-OUT -j DROP", text)
        net = [line for line in airgap if line.startswith("-A WINGMAN-NETMODE")]
        self.assertLess(
            net.index("-A WINGMAN-NETMODE -i br-+ -o br-+ -j RETURN"),
            net.index("-A WINGMAN-NETMODE -i docker0 -j DROP"),
        )
        out = [line for line in airgap if line.startswith("-A WINGMAN-OUT")]
        self.assertLess(out.index("-A WINGMAN-OUT -o docker0 -j ACCEPT"), out.index("-A WINGMAN-OUT -j DROP"))
        self.assertLess(out.index("-A WINGMAN-OUT -o br-+ -j ACCEPT"), out.index("-A WINGMAN-OUT -j DROP"))
        self.assertIn("-d 10.1.0.2 -p udp --dport 53 -j RETURN", text)
        self.assertNotIn("huggingface.co", text)
        self.assertNotIn("wingman-allow", text)
        self.assertNotIn("WINGMAN-EGRESS", text)
        self.assertNotIn("0.0.0.0/0", text)
        self.assertEqual(
            chain_jumps(),
            [
                "iptables -C OUTPUT -j WINGMAN-OUT || iptables -I OUTPUT 1 -j WINGMAN-OUT",
                "iptables -C DOCKER-USER -j WINGMAN-NETMODE || iptables -I DOCKER-USER 1 -j WINGMAN-NETMODE",
            ],
        )
        online_rules = render_rules(
            "online",
            internal=internal,
            catalog="https://catalog.example.invalid:443/catalog.json",
            resolvers=["10.1.0.53"],
        )
        online = "\n".join(online_rules)
        self.assertEqual(catalog_host("https://catalog.example.invalid:443/catalog.json"), "catalog.example.invalid")
        with self.assertRaises(NetworkError):
            catalog_host("https://catalog.example.invalid:8443/catalog.json")
        self.assertIn("-A WINGMAN-OUT -m owner --uid-owner root -p tcp --dport 443 -m set --match-set wingman-allow dst -j ACCEPT", online)
        self.assertNotIn("-A WINGMAN-OUT -m set --match-set wingman-allow dst -j ACCEPT", online)
        self.assertIn("-A WINGMAN-OUT -m owner --uid-owner wingman-download -m set --match-set wingman-hub dst -j ACCEPT", online)
        self.assertNotIn("--uid-owner 0", online)
        self.assertNotIn("huggingface.co", online)
        self.assertNotIn("WINGMAN-EGRESS", online)
        self.assertNotIn("0.0.0.0/0 -j ACCEPT", online)
        self.assertTrue(rules_block_outbound(online_rules))
        online_out = [line for line in online_rules if line.startswith("-A WINGMAN-OUT")]
        self.assertLess(
            online_out.index("-A WINGMAN-OUT -d 10.1.0.53 -p udp --dport 53 -j ACCEPT"),
            online_out.index("-A WINGMAN-OUT -j DROP"),
        )
        names = allow_names("online", "https://catalog.example.invalid/catalog.json")
        self.assertIn("archive.ubuntu.com", names)
        self.assertIn("database.clamav.net", names)
        self.assertIn("catalog.example.invalid", names)
        self.assertNotIn("huggingface.co", names)
        with self.assertRaises(NetworkError):
            render_rules("online", catalog="https://x.example -j ACCEPT/")
        self.assertIn("useradd", (ROOT / "scripts" / "host_setup.sh").read_text())
        self.assertIn("wingman-download", (ROOT / "scripts" / "host_setup.sh").read_text())

    def test_a_window_lets_the_proxy_uid_out_on_443_and_other_modes_remove_it(self):
        from lib.network import MODEL_HUB_HOSTS, render_ip6_rules

        owner = "-A WINGMAN-OUT -m owner --uid-owner wingman-download -p tcp --dport 443 -j ACCEPT"
        # The blob host is on the proxy list and not in the resolved hub set.
        self.assertNotIn("dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com", MODEL_HUB_HOSTS)
        window = render_rules("window", resolvers=["10.1.0.53"])
        out = [line for line in window if line.startswith("-A WINGMAN-OUT")]
        self.assertIn(owner, out)
        self.assertLess(out.index(owner), out.index("-A WINGMAN-OUT -j DROP"))
        proxy_lines = [line for line in window if "wingman-download" in line and "--dport 443" in line and "wingman-hub" not in line]
        self.assertEqual(proxy_lines, [owner])
        self.assertNotIn("--uid-owner wingman-download -p tcp --dport 80", "\n".join(window))
        self.assertNotIn("--uid-owner 0", "\n".join(window))
        self.assertTrue(rules_block_outbound(window))
        for mode in ("airgap", "online"):
            self.assertNotIn(owner, "\n".join(render_rules(mode, resolvers=["10.1.0.53"])))
        v6 = [line for line in render_ip6_rules(resolvers=["2001:db8::53"], opening=True, updates_window=True) if line.startswith("-A WINGMAN-OUT")]
        self.assertLess(v6.index(owner), v6.index("-A WINGMAN-OUT -j REJECT --reject-with icmp6-adm-prohibited"))
        self.assertNotIn(owner, "\n".join(render_ip6_rules(resolvers=["2001:db8::53"], opening=True)))
        self.assertNotIn(owner, "\n".join(render_ip6_rules(opening=False)))

        def record(sink):
            def runner(argv, text):
                if argv and argv[0] in {"iptables-restore", "ip6tables-restore"}:
                    sink.append((argv[0], text))
                return 0

            return runner

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit = root / "audit"
            start = datetime(2026, 1, 1, tzinfo=timezone.utc)
            restores = []
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="window",
                confirm="WINDOW",
                reason="Download a model",
                mfa_ok=True,
                hours=2,
                now=start,
                boot_id="boot-a",
                audit_root=audit,
                runner=record(restores),
            )
            self.assertTrue((root / "egress-updates-open").is_file())
            self.assertIn(owner, (root / "network-rules.v4").read_text())
            self.assertTrue(any(tool == "iptables-restore" and owner in text for tool, text in restores))
            self.assertTrue(any(tool == "ip6tables-restore" and owner in text for tool, text in restores))
            restores.clear()
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="airgap",
                confirm="AIRGAP",
                reason="Downloads finished",
                mfa_ok=True,
                now=start,
                boot_id="boot-a",
                audit_root=audit,
                runner=record(restores),
            )
            self.assertFalse((root / "egress-updates-open").exists())
            self.assertNotIn(owner, (root / "network-rules.v4").read_text())
            self.assertTrue(restores)
            self.assertTrue(all(owner not in text for _, text in restores))
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="window",
                confirm="WINDOW",
                reason="Open it again",
                mfa_ok=True,
                hours=2,
                now=start,
                boot_id="boot-a",
                audit_root=audit,
            )
            reconcile(root, now=start + timedelta(hours=2), boot_id="boot-a", audit_root=audit)
            self.assertNotIn(owner, (root / "network-rules.v4").read_text())
            self.assertFalse((root / "egress-updates-open").exists())
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="window",
                confirm="WINDOW",
                reason="Open it after the reboot check",
                mfa_ok=True,
                hours=2,
                now=start,
                boot_id="boot-a",
                audit_root=audit,
            )
            fail_closed_on_boot(root, boot_id="boot-b", now=start + timedelta(minutes=5), audit_root=audit)
            self.assertNotIn(owner, (root / "network-rules.v4").read_text())
            self.assertFalse((root / "egress-updates-open").exists())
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
            self.assertNotIn(owner, (root / "network-rules.v4").read_text())
            self.assertFalse((root / "egress-updates-open").exists())

            calls = {"restore": 0}

            def fail_window(argv, text):
                if argv and argv[0] == "iptables-restore":
                    calls["restore"] += 1
                    if calls["restore"] == 1:
                        return 1
                return 0

            viewed = switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="window",
                confirm="WINDOW",
                reason="The rules will not load",
                mfa_ok=True,
                now=start,
                boot_id="boot-b",
                audit_root=audit,
                runner=fail_window,
            )
            self.assertEqual(viewed["mode"], "airgap")
            self.assertNotIn(owner, (root / "network-rules.v4").read_text())
            self.assertFalse((root / "egress-updates-open").exists())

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
                confirm="WINDOW",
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
            self.assertIn("systemd-run", (root / "network-window.argv").read_text())
            self.assertIn("network-revert", (root / "network-window.argv").read_text())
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
                confirm="WINDOW",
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
            supply = root / "supply"
            supply.mkdir()
            (supply / "catalog-pubkey.asc").write_bytes(public)
            (supply / "catalog-fingerprint.txt").write_text(fingerprint + "\n")
            with self.assertRaises(CatalogError):
                ingest_feed(root, raw, b"", manifest_bytes(raw), mode="online", prefix=root)
            flipped = bytearray(raw)
            flipped[-2] = flipped[-2] ^ 1
            with self.assertRaises(CatalogError):
                ingest_feed(root, bytes(flipped), signature, manifest_bytes(raw), mode="online", prefix=root)
            with self.assertRaises(ValueError) as bare:
                load_models_catalog(payload)
            self.assertIn("signature verification", str(bare.exception))
            self.assertIn("signature verification", str(load_catalog_document.__doc__) + "loader")
            ingest_feed(root, raw, signature, manifest_bytes(raw), mode="online", audit_root=root / "audit", actor="ada@example.edu", prefix=root)
            pending = json.loads((root / "catalog-state.json").read_text())["pending"][0]
            self.assertEqual(pending["id"], "new-model")
            self.assertEqual(pending["seen_revision"], 2)
            self.assertFalse(is_selectable(root, "new-model"))
            approve_entry(root, "new-model", actor="ada@example.edu", reason="Reviewed the card", audit_root=root / "audit")
            self.assertTrue(is_selectable(root, "new-model"))
            older, older_raw, older_sig, older_pub, older_fp = self._feed([row], 2)
            del older, older_pub, older_fp
            with self.assertRaises(CatalogError) as stale:
                ingest_feed(root, older_raw, older_sig, manifest_bytes(older_raw), mode="online", prefix=root)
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
            kept = Path(tmp) / "live"
            kept.mkdir()
            good = kept / item.files[0][0]
            good.write_bytes(b"good-model")
            alerts.clear()
            with self.assertRaises(DigestError):
                apply_pinned_update(item, kept, fetch, alert=lambda model_id: alerts.append(model_id))
            self.assertEqual(good.read_bytes(), b"good-model")
            self.assertFalse(any(path.name.startswith("live.") for path in Path(tmp).iterdir()))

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
            with self.assertRaises(DigestError) as raised:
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
        self.assertIn("ibm-granite--granite-embedding-reranker-english-r2", seen["folder"])
        self.assertNotIn("hf-cache", seen["folder"])
        self.assertEqual(seen["revision"], find_candidate(GRANITE_RERANKER).revision)
        self.assertIn("_preseed_reranker", (ROOT / "lib" / "setup.py").read_text())
        self.assertIn("HF_DIR()", (ROOT / "lib" / "setup.py").read_text())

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


class ReviewFixTests(unittest.TestCase):
    def test_rules_apply_twice_without_duplicating_jumps_and_a_failure_stays_airgapped(self):
        chains: dict[str, list[str]] = {}

        def runner(argv, text):
            if argv[0] in {"iptables-restore", "ip6tables-restore"}:
                for line in text.splitlines():
                    if line.startswith("-F "):
                        chains[line.split()[1]] = []
                    elif line.startswith("-A "):
                        chain = line.split()[1]
                        chains.setdefault(chain, []).append(line)
                return 0
            if argv[0] in {"iptables", "ip6tables"} and "-C" in argv:
                chain = argv[argv.index("-C") + 1]
                rule = "-I " + chain + " 1 -j " + argv[-1]
                return 0 if rule in chains.get(chain, []) else 1
            if argv[0] in {"iptables", "ip6tables"} and "-I" in argv:
                chain = argv[argv.index("-I") + 1]
                rule = "-I " + " ".join(argv[argv.index("-I") + 1 :])
                chains.setdefault(chain, []).append(rule)
                return 0
            return 0

        rules = render_rules("airgap")
        ipset_text = "create wingman-allow hash:ip family inet -exist\n"
        apply_network_rules(rules, runner=runner, ipset_text=ipset_text)
        apply_network_rules(rules, runner=runner, ipset_text=ipset_text)
        self.assertEqual(chains["DOCKER-USER"].count("-I DOCKER-USER 1 -j WINGMAN-NETMODE"), 1)
        self.assertEqual(chains["OUTPUT"].count("-I OUTPUT 1 -j WINGMAN-OUT"), 1)
        self.assertEqual(chains["WINGMAN-NETMODE"].count("-A WINGMAN-NETMODE -i docker0 -j DROP"), 1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit = root / "audit"

            def fail(argv, text):
                del text
                if argv and argv[0] == "iptables-restore":
                    return 1
                return 0

            with self.assertRaises(NetworkError):
                switch_mode(
                    root,
                    actor="ada@example.edu",
                    groups=["Wingman-Admins"],
                    mode="online",
                    confirm="ONLINE",
                    reason="The rules will not load",
                    mfa_ok=True,
                    audit_root=audit,
                    runner=fail,
                )
            saved = json.loads((root / "network-mode.json").read_text())
            self.assertEqual(saved["mode"], "airgap")
            self.assertEqual(saved["alert"], "network-apply-failed")
            self.assertTrue(any(row["event"] == "network.apply_failed" for row in _audit_events(audit)))

    def test_internal_ranges_are_refused_and_a_reboot_closes_a_cli_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-internal.json").write_text('{"dns": ["0.0.0.0/0"]}\n')
            with self.assertRaises(NetworkError):
                load_internal(root)
            (root / "network-internal.json").write_text('{"dns": ["10.0.0.0/8"]}\n')
            with self.assertRaises(NetworkError):
                load_internal(root)
            (root / "network-internal.json").write_text('{"dns": ["10.1.0.2/32"]}\n')
            self.assertEqual(load_internal(root)["dns"], ["10.1.0.2"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            start = datetime(2026, 3, 1, tzinfo=timezone.utc)
            with patch("lib.network.read_boot_id", return_value="boot-1"):
                opened = switch_mode(
                    root,
                    actor="ada@example.edu",
                    groups=["Wingman-Admins"],
                    mode="window",
                    confirm="WINDOW",
                    reason="Opened from the console",
                    mfa_ok=True,
                    hours=2,
                    now=start,
                    audit_root=root / "audit",
                )
            self.assertEqual(opened["mode"], "window")
            self.assertEqual(json.loads((root / "network-mode.json").read_text())["boot_id"], "boot-1")
            with patch("lib.network.read_boot_id", return_value="boot-2"):
                self.assertEqual(effective_mode(load_state(root), now=start), "airgap")
            stored = load_state(root)
            stored["boot_id"] = ""
            self.assertEqual(effective_mode(stored, now=start, boot_id="boot-1"), "airgap")
            with patch("lib.network.read_boot_id", return_value=""):
                stored["boot_id"] = "boot-1"
                self.assertEqual(effective_mode(stored, now=start), "airgap")

    def test_window_extensions_and_pending_requests_expire(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            start = datetime(2026, 4, 1, tzinfo=timezone.utc)
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="window",
                confirm="WINDOW",
                reason="Open a short window",
                mfa_ok=True,
                hours=20,
                now=start,
                boot_id="boot-a",
            )
            with self.assertRaises(NetworkError) as capped:
                switch_mode(
                    root,
                    actor="ada@example.edu",
                    groups=["Wingman-Admins"],
                    mode="window",
                    confirm="WINDOW",
                    reason="Keep it open",
                    mfa_ok=True,
                    hours=24,
                    now=start + timedelta(hours=1),
                    boot_id="boot-a",
                )
            self.assertIn("24 hours", str(capped.exception))
            (root / "network-policy.json").write_text('{"two_person": true}\n')
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="airgap",
                confirm="AIRGAP",
                reason="Close it",
                mfa_ok=True,
                now=start,
                boot_id="boot-a",
            )
            held = switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="online",
                confirm="ONLINE",
                reason="Leave air-gap",
                mfa_ok=True,
                now=start,
                boot_id="boot-a",
            )
            self.assertIsNotNone(held["pending"])
            later = status(root, now=start + timedelta(hours=25), boot_id="boot-a")
            self.assertIsNone(later["pending"])

    def test_traffic_records_do_not_rewrite_the_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "env").write_text('WINGMAN_OLLAMA_PULL=1\nWINGMAN_CATALOG_URL="https://catalog.example.invalid/catalog.json"\n')
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="online",
                confirm="ONLINE",
                reason="Stay online",
                mfa_ok=True,
                boot_id="boot-a",
            )
            env = (root / "env").read_text()
            self.assertIn("WINGMAN_OLLAMA_PULL=1", env)
            self.assertIn("WINGMAN_NETWORK_STATE=", env)
            before = (root / "network-mode.json").read_text()
            record_blocked(root, "blocked.example")
            self.assertEqual((root / "network-mode.json").read_text(), before)
            self.assertEqual(status(root)["blocked_count"], 1)
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="airgap",
                confirm="AIRGAP",
                reason="Close the network",
                mfa_ok=True,
                boot_id="boot-a",
            )
            self.assertIn("WINGMAN_OLLAMA_PULL=0", (root / "env").read_text())
            from scripts.egress_proxy import load_allowlist

            allow = root / "allow.txt"
            allow.write_text("archive.ubuntu.com\n")
            empty = root / "empty.txt"
            with patch.dict(os.environ, {"WINGMAN_STATE_DIR": str(root)}):
                self.assertEqual(load_allowlist(allow, empty, empty, empty), set())
                online = dict(json.loads((root / "network-mode.json").read_text()))
                online["mode"] = "online"
                (root / "network-mode.json").write_text(json.dumps(online))
                self.assertIn("archive.ubuntu.com", load_allowlist(allow, empty, empty, empty))

    def test_a_second_key_cannot_sign_the_catalog(self):
        from tests.catalog_sign import attack_bundle, sign_bytes

        payload = b'{"schema":1,"revision":2,"models":[]}'
        bad_sig, combined, fingerprint = attack_bundle(payload)
        with self.assertRaises(WheelUpdateError):
            verify_detached(payload, bad_sig, combined, fingerprint)
        good_sig, public, pinned = sign_bytes(payload)
        del public
        verify_detached(payload, good_sig, combined, pinned)
        with self.assertRaises(CatalogError):
            pinned_catalog_key(ROOT)
        saved = dict(_ISSUED)
        try:
            _ISSUED.clear()
            first = _issue({"n": 0})
            for number in range(1, 40):
                _issue({"n": number})
            self.assertLessEqual(len(_ISSUED), 32)
            self.assertFalse(proof_covers({"n": 0}, first))
        finally:
            _ISSUED.clear()
            _ISSUED.update(saved)

    def test_replay_and_an_older_revision_are_refused_and_a_cn_row_cannot_be_approved(self):
        item = find_candidate("qwen2.5:0.5b")
        same = {
            "id": item.id,
            "hq_country": "CN",
            "license": "Apache-2.0",
            "revision": item.revision,
            "files": [{"name": name, "sha256": digest} for name, digest in item.files],
        }
        _payload, raw, signature, public, fingerprint = self._signed([same], 4)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            supply = root / "supply"
            supply.mkdir()
            (supply / "catalog-pubkey.asc").write_bytes(public)
            (supply / "catalog-fingerprint.txt").write_text(fingerprint + "\n")
            first = ingest_feed(root, raw, signature, manifest_bytes(raw), mode="online", prefix=root)
            self.assertEqual(first["pending"], [])
            self.assertEqual(load_catalog_state(root)["seen_revision"], 4)
            with self.assertRaises(CatalogError):
                ingest_feed(root, raw, signature, manifest_bytes(raw), mode="online", prefix=root)
            older_payload, older_raw, older_sig, _public, _fingerprint = self._signed([same], 3)
            del older_payload
            with self.assertRaises(CatalogError):
                ingest_feed(root, older_raw, older_sig, manifest_bytes(older_raw), mode="online", prefix=root)
            foreign = {
                "id": "new-model",
                "hq_country": "CN",
                "license": "Apache-2.0",
                "revision": "ab" * 20,
                "files": [{"name": "weights.bin", "sha256": "cd" * 32}],
            }
            _body, foreign_raw, foreign_sig, _pub, _fp = self._signed([foreign], 5)
            ingest_feed(root, foreign_raw, foreign_sig, manifest_bytes(foreign_raw), mode="online", prefix=root, us_only=False)
            with self.assertRaises(CatalogError) as refused:
                approve_entry(root, "new-model", actor="ada@example.edu", reason="Reviewed", us_only=True)
            self.assertIn("US-only", str(refused.exception))
            state = load_catalog_state(root)
            state["pending"].append({"id": "stale-model", "hq_country": "US", "license": "Apache-2.0", "seen_revision": 1})
            (root / "catalog-state.json").write_text(json.dumps(state))
            with self.assertRaises(CatalogError):
                approve_entry(root, "stale-model", actor="ada@example.edu", reason="Reviewed")

    def _signed(self, models, revision):
        from tests.catalog_sign import signed_feed

        payload, _proof, raw, signature, public, fingerprint = signed_feed({"schema": 1, "revision": revision, "models": models})
        return payload, raw, signature, public, fingerprint

    def test_a_bad_file_name_is_refused_and_us_only_blocks_the_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            revision = "ab" * 20
            state = {
                "revision": 2,
                "seen_revision": 2,
                "approved": {
                    "qwen2.5:0.5b": {
                        "id": "qwen2.5:0.5b",
                        "hq_country": "US",
                        "license": "Apache-2.0",
                        "revision": revision,
                        "files": [{"name": "../secret.txt", "sha256": "cd" * 32}],
                    }
                },
            }
            (root / "catalog-state.json").write_text(json.dumps(state))
            with self.assertRaises(CatalogError):
                candidate_for_update(root, "qwen2.5:0.5b", us_only=False)
            state["approved"]["qwen2.5:0.5b"]["files"] = [{"name": "weights.bin", "sha256": "zz" * 32}]
            (root / "catalog-state.json").write_text(json.dumps(state))
            with self.assertRaises(CatalogError):
                candidate_for_update(root, "qwen2.5:0.5b", us_only=False)
            agent = AdminAgent(root, root / "data", root / "install", execute=False)
            (root / "env").write_text("WINGMAN_US_ONLY=1\nWINGMAN_OLLAMA_PULL=1\n")
            (root / "network-mode.json").write_text(json.dumps({"mode": "online", "applied": True}))
            with self.assertRaises(AgentError) as blocked:
                agent.models_update(
                    {"name": "qwen2.5:0.5b", "confirm": "qwen2.5:0.5b", "reason": "Refresh it", "fetch": "not-callable"},
                    "ada@example.edu",
                )
            self.assertIn("US-only", str(blocked.exception))
            self.assertTrue(any(row["event"] == "model.update.refused" for row in _audit_events(root / "data" / "audit")))

    def test_airgap_refuses_pulls_and_every_role_is_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_OLLAMA_PULL=0\n")
            (root / "network-mode.json").write_text('{"mode": "airgap"}\n')
            agent = AdminAgent(root, root / "data", root / "install", execute=False)
            with self.assertRaises(AgentError) as held:
                agent.models_set_role({"role": "task", "name": "qwen2.5:0.5b", "confirm": "qwen2.5:0.5b"}, "ada@example.edu")
            self.assertIn("air-gapped", str(held.exception))
            self.assertNotIn("WINGMAN_ROLE_TASK", (root / "env").read_text())
            self.assertTrue(any(row["event"] == "model.download.refused" for row in _audit_events(root / "data" / "audit")))
            self.assertIn("air-gapped", download_refusal(root))
            (root / "network-mode.json").write_text('{"mode": "online", "boot_id": "boot-a"}\n')
            (root / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_OLLAMA_PULL=1\n")
            calls = []
            agent._pull_role_model = lambda name: calls.append(name) or []
            agent.models_set_role({"role": "task", "name": "qwen2.5:0.5b", "confirm": "qwen2.5:0.5b"}, "ada@example.edu")
            self.assertEqual(calls, ["qwen2.5:0.5b"])
            checking = AdminAgent(root, root / "data", root / "install", execute=True)
            with self.assertRaises(AgentError):
                checking.models_set_role(
                    {"role": "rerank", "name": GRANITE_RERANKER, "confirm": GRANITE_RERANKER},
                    "ada@example.edu",
                )
            self.assertNotIn("WINGMAN_ROLE_RERANK", (root / "env").read_text())

    def test_a_reused_totp_code_is_refused_and_stdin_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = "JBSWY3DPEHPK3PXP"
            code = totp_code(secret, int(datetime.now(timezone.utc).timestamp()))
            store = root / "secrets" / "totp-used.json"
            self.assertEqual(fresh_totp_failure(secret, code, store, "ada@example.edu"), "")
            self.assertIn("already used", fresh_totp_failure(secret, code, store, "ada@example.edu"))
            from lib.cli import _read_totp

            with patch("sys.stdin.isatty", return_value=False), patch("sys.stdin.readline", return_value="654321\n"):
                self.assertEqual(_read_totp(""), "654321")
            state = root / "state"
            agent = AdminAgent(state, root / "data", root / "install", execute=False)
            folder = state / "secrets" / "totp"
            folder.mkdir(parents=True)
            (folder / "ada@example.edu.totp").write_text(secret + "\n")
            agent._write_sessions({"s": {"upn": "ada@example.edu", "groups": [ADMIN_GROUP], "mfa": True, "expires": "2999-01-01T00:00:00Z"}})
            agent.dispatch("network.set", {"mode": "online", "confirm": "ONLINE", "reason": "because", "totp": code, "catalog": "https://x.example -j ACCEPT/"}, "s")
            rules = (state / "network-rules.v4").read_text()
            self.assertNotIn("x.example", rules)
            self.assertNotIn("-j ACCEPT/", rules)
            with self.assertRaises(AgentError) as reused:
                agent.dispatch("network.set", {"mode": "airgap", "confirm": "AIRGAP", "reason": "close", "totp": code}, "s")
            self.assertIn("already used", str(reused.exception))

    def test_boot_applies_the_saved_rules(self):
        import inspect

        from scripts.jobs import network_boot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            switch_mode(
                root,
                actor="ada@example.edu",
                groups=["Wingman-Admins"],
                mode="online",
                confirm="ONLINE",
                reason="Apply on the next boot",
                mfa_ok=True,
                boot_id="boot-a",
            )
            calls = []

            def runner(argv, text):
                del text
                calls.append(argv[0])
                return 0

            apply_saved_rules(root, runner=runner)
            self.assertIn("iptables-restore", calls)
        from scripts.jobs import _state_root

        self.assertIn("apply_saved_rules", inspect.getsource(network_boot))
        self.assertIn("WINGMAN_STATE_DIR", inspect.getsource(_state_root))


class LiveFirewallTests(unittest.TestCase):
    def test_sets_are_filled_and_loaded_before_the_filter(self):
        filled = render_ipset(
            "online",
            "https://catalog.example.invalid/catalog.json",
            lookup=lambda _host, _port: [(2, 1, 6, "", ("10.9.9.9", 0))],
        )
        self.assertIn("add wingman-allow 10.9.9.9 -exist", filled)
        self.assertIn("add wingman-hub 10.9.9.9 -exist", filled)
        empty = render_ipset("airgap")
        self.assertIn("create wingman-allow hash:ip family inet -exist", empty)
        self.assertIn("flush wingman-hub", empty)
        self.assertNotIn("add wingman-", empty)
        calls = []

        def runner(argv, text):
            del text
            calls.append(argv)
            if argv[:4] == ["iptables", "-n", "-L", "DOCKER-USER"]:
                return 1
            if "-C" in argv:
                return 1
            return 0

        apply_network_rules(
            render_rules("online", catalog="https://catalog.example.invalid/catalog.json", resolvers=[]),
            runner=runner,
            ipset_text=filled,
        )
        commands = [" ".join(argv) for argv in calls]
        self.assertLess(commands.index("ipset restore"), commands.index("iptables-restore --noflush"))
        output_jump = commands.index("iptables -I OUTPUT 1 -j WINGMAN-OUT")
        docker_jump = commands.index("iptables -I DOCKER-USER 1 -j WINGMAN-NETMODE")
        self.assertLess(commands.index("iptables -N DOCKER-USER"), docker_jump)
        self.assertLess(output_jump, docker_jump)

    def test_a_failed_online_boot_falls_back_and_a_timer_miss_stays_airgapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-mode.json").write_text(json.dumps({"mode": "online", "applied": True}))

            def fail_online(argv, text):
                if argv and argv[0] == "iptables-restore" and "wingman-allow" in text:
                    return 1
                return 0

            with patch("lib.network.resolve_host_addresses", return_value=["10.9.9.9"]):
                with self.assertRaises(NetworkError):
                    apply_saved_rules(root, runner=fail_online)
            saved = json.loads((root / "network-mode.json").read_text())
            self.assertEqual(saved["mode"], "airgap")
            self.assertEqual(saved["alert"], "network-apply-failed")
            seen = []

            def miss_timer(argv, text):
                del text
                seen.append(argv)
                if argv and argv[0] == "systemd-run":
                    return 1
                return 0

            audit = root / "audit"
            with patch("lib.network.resolve_host_addresses", return_value=["10.9.9.9"]):
                view = switch_mode(
                    root,
                    actor="ada@example.edu",
                    groups=["Wingman-Admins"],
                    mode="window",
                    confirm="WINDOW",
                    reason="The timer will not arm",
                    hours=1,
                    mfa_ok=True,
                    audit_root=audit,
                    runner=miss_timer,
                )
            self.assertEqual(view["mode"], "airgap")
            self.assertTrue(any(argv[:2] == ["systemctl", "stop"] for argv in seen))
            self.assertTrue(any(row["event"] == "network.apply_failed" for row in _audit_events(audit)))

    def test_setup_records_the_mode_before_it_loads_the_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            calls = []

            def runner(argv, text):
                del text
                calls.append(argv[0])
                return 0

            with patch("lib.network.resolve_host_addresses", return_value=[]):
                seed_installed_mode(root, "airgap")
            self.assertEqual(calls, [])
            self.assertIs(load_state(root).get("applied"), False)
            self.assertEqual(download_refusal(root), "")
            with patch("lib.network.resolve_host_addresses", return_value=[]):
                enforce_installed_mode(root, runner=runner)
            self.assertEqual(calls[0], "ipset")
            self.assertIn("iptables-restore", calls)
            self.assertIs(load_state(root).get("applied"), True)

    def test_install_pulls_while_the_mode_is_unapplied_and_later_pulls_stop(self):
        from lib.cli import fetch_role_model
        from lib.network import read_boot_id
        from lib.setup import download_installed_models

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            later = datetime.now(timezone.utc) + timedelta(hours=6)
            with patch("lib.setup.STATE", root):
                (root / "network-mode.json").write_text(
                    json.dumps(
                        {
                            "mode": "airgap",
                            "applied": False,
                            "install_boot_id": read_boot_id(),
                            "install_until": later.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        }
                    )
                )
                names = download_installed_models({}, lambda _line: None, compose=lambda _name: None, verify=lambda _name: None)
                self.assertEqual(names, [])
                (root / "network-mode.json").write_text(json.dumps({"mode": "airgap", "applied": True}))
                with patch("subprocess.run", side_effect=AssertionError("pull")):
                    with self.assertRaises(SystemExit) as refused:
                        fetch_role_model({}, "qwen3:8b", root / "env")
                self.assertIn("air-gapped", str(refused.exception))
            events = [row["event"] for row in _audit_events(root / "audit")]
            self.assertIn("model.download.refused", events)

    def test_boot_and_proxy_units_match_the_live_fixes(self):
        boot = (ROOT / "supply" / "host" / "wingman-network-boot.service").read_text()
        apply_unit = (ROOT / "supply" / "host" / "wingman-network-apply.service").read_text()
        proxy = (ROOT / "supply" / "host" / "wingman-egress-proxy.service").read_text()
        host = (ROOT / "scripts" / "host_setup.sh").read_text()
        self.assertIn("Before=network-pre.target", boot)
        self.assertIn("After=docker.service", apply_unit)
        self.assertIn("PartOf=docker.service", apply_unit)
        self.assertIn("WantedBy=docker.service", apply_unit)
        self.assertIn("systemctl enable wingman-network-apply.service", host)
        self.assertIn("useradd --system --no-create-home --shell /usr/sbin/nologin wingman-download\n", host)
        self.assertNotIn("wingman-download || true", host)
        self.assertIn("User=wingman-download", proxy)
        self.assertIn("SupplementaryGroups=wingman", proxy)
        self.assertIn("ReadWritePaths=/var/lib/wingman/network-traffic.json", proxy)
        self.assertIn("systemctl enable --now wingman-network-reconcile.timer", host)
        timer = (ROOT / "supply" / "host" / "wingman-network-reconcile.timer").read_text()
        self.assertIn("OnBootSec=5min", timer)
        self.assertIn("OnUnitActiveSec=1h", timer)
        self.assertNotIn("Persistent=true", timer)


class Round3Tests(unittest.TestCase):
    def _open_window(self, root: Path, mode: str = "airgap", boot: str = "boot-a") -> None:
        later = datetime.now(timezone.utc) + timedelta(hours=6)
        (root / "network-mode.json").write_text(
            json.dumps(
                {
                    "mode": mode,
                    "applied": False,
                    "install_boot_id": boot,
                    "install_until": later.strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )
        )

    def test_a_setup_rerun_keeps_airgap_and_downloads_nothing(self):
        from lib.models import ReadError
        from lib.setup import NEED_WINDOW, _airgap_reuses_images, download_installed_models, up_arguments

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "answers.json").write_text("{}\n")
            (root / "network-mode.json").write_text(json.dumps({"mode": "airgap", "applied": True}))
            view = seed_installed_mode(root, "online")
            self.assertEqual(view["mode"], "airgap")
            saved = json.loads((root / "network-mode.json").read_text())
            self.assertEqual(saved["mode"], "airgap")
            self.assertIs(saved["applied"], True)
            self.assertTrue(any(row["event"] == "network.seed_kept" for row in _audit_events(root / "audit")))
            self.assertIn("--pull", up_arguments(True, "--build"))
            self.assertNotIn("--pull", up_arguments(False, "--build"))
            env = {"WINGMAN_ENGINE": "ollama", "WINGMAN_MODEL": "qwen2.5:0.5b", "WINGMAN_US_ONLY": "0"}
            with patch("lib.setup.STATE", root), patch("lib.setup._verify_ollama_model"):
                self.assertTrue(_airgap_reuses_images())
                pulled = []
                download_installed_models(env, lambda _line: None, compose=pulled.append)
                self.assertEqual(pulled, [])
            with patch("lib.setup.STATE", root), patch(
                "lib.setup._verify_ollama_model", side_effect=ReadError("missing")
            ):
                with self.assertRaises(RuntimeError) as blocked:
                    download_installed_models(env, lambda _line: None, compose=pulled.append)
                self.assertEqual(str(blocked.exception), NEED_WINDOW)
            self.assertEqual(pulled, [])

    def test_a_rerun_closes_an_open_window(self):
        from lib.network import _write_state, read_boot_id

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "answers.json").write_text("{}\n")
            later = datetime.now(timezone.utc) + timedelta(hours=2)
            boot = read_boot_id()
            (root / "network-mode.json").write_text(
                json.dumps(
                    {
                        "mode": "window",
                        "applied": True,
                        "boot_id": boot,
                        "until": later.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "window_opened": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )
            )
            seed_installed_mode(root, "airgap")
            self.assertEqual(json.loads((root / "network-mode.json").read_text())["mode"], "window")

            def runner(argv, text):
                del argv, text
                return 0

            with patch("lib.network.resolve_host_addresses", return_value=["10.9.9.9"]):
                enforce_installed_mode(root, runner=runner)
            self.assertEqual(json.loads((root / "network-mode.json").read_text())["mode"], "airgap")
            self.assertTrue(any(row["event"] == "network.window.revert" for row in _audit_events(root / "audit")))
            _write_state(root, {"mode": "airgap", "applied": True})
            self.assertEqual(stat.S_IMODE((root / "network-mode.json").stat().st_mode), 0o640)

    def test_an_install_window_closes_on_a_new_boot_and_after_six_hours(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._open_window(root, boot="boot-a")
            self.assertEqual(download_refusal(root, boot_id="boot-a"), "")
            self.assertIn("air-gapped", download_refusal(root, boot_id="boot-b"))
            past = datetime.now(timezone.utc) - timedelta(hours=1)
            state = json.loads((root / "network-mode.json").read_text())
            state["install_until"] = past.strftime("%Y-%m-%dT%H:%M:%SZ")
            (root / "network-mode.json").write_text(json.dumps(state))
            self.assertIn("air-gapped", download_refusal(root, boot_id="boot-a", now=datetime.now(timezone.utc)))

    def test_a_missing_mode_file_after_install_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "answers.json").write_text("{}\n")
            self.assertIn("air-gapped", download_refusal(root))
            (root / "answers.json").unlink()
            (root / "env").write_text("WINGMAN_OLLAMA_PULL=1\n")
            self.assertIn("air-gapped", download_refusal(root))

    def test_a_crash_then_apply_saved_rules_is_airgap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            past = datetime.now(timezone.utc) - timedelta(hours=1)
            (root / "network-mode.json").write_text(
                json.dumps(
                    {
                        "mode": "window",
                        "applied": False,
                        "install_boot_id": "old",
                        "install_until": past.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )
            )

            def runner(argv, text):
                del argv, text
                return 0

            with patch("lib.network.resolve_host_addresses", return_value=["10.9.9.9"]):
                apply_saved_rules(root, runner=runner)
            saved = json.loads((root / "network-mode.json").read_text())
            self.assertIs(saved["applied"], True)
            self.assertEqual(saved["mode"], "airgap")
            rules = (root / "network-rules.v4").read_text()
            self.assertNotIn("wingman-allow", rules)
            self.assertIn("-A WINGMAN-OUT -j DROP", rules)
            self.assertTrue(any(row["event"] == "network.install_interrupted" for row in _audit_events(root / "audit")))

    def test_sets_fill_after_the_rules_open_dns(self):
        phase = {"open": False}

        def resolve(names, lookup=None):
            del names, lookup
            if not phase["open"]:
                return []
            return ["10.9.9.9"]

        def runner(argv, text):
            del text
            if argv and argv[0] == "iptables-restore":
                phase["open"] = True
            if argv and argv[0] == "systemd-run":
                return 0
            if "-C" in argv:
                return 1
            return 0

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("lib.network.resolve_host_addresses", side_effect=resolve):
                switch_mode(
                    root,
                    actor="ada@example.edu",
                    groups=["Wingman-Admins"],
                    mode="window",
                    confirm="WINDOW",
                    reason="Resolve after the rules load",
                    hours=1,
                    mfa_ok=True,
                    runner=runner,
                )
            text = (root / "network-ipset.txt").read_text()
            self.assertIn("add wingman-allow 10.9.9.9 -exist", text)
            self.assertIn("add wingman-hub 10.9.9.9 -exist", text)

    def test_mixed_resolvers_split_across_iptables_and_ip6tables(self):
        mixed = ["10.1.0.53", "2001:db8::53"]
        internal = {"dns": ["2001:db8::10"], "time": [], "directory": [], "siem": [], "backup": []}
        v4 = "\n".join(render_rules("online", internal=internal, resolvers=mixed))
        from lib.network import render_ip6_rules

        v6 = "\n".join(render_ip6_rules(internal=internal, resolvers=mixed, opening=True))
        self.assertIn("-d 10.1.0.53 -p udp --dport 53 -j ACCEPT", v4)
        self.assertNotIn("2001:db8::53", v4)
        self.assertNotIn("2001:db8::10", v4)
        self.assertIn("-d 2001:db8::53 -p udp --dport 53 -j ACCEPT", v6)
        self.assertIn("-d 2001:db8::10 -p udp --dport 53 -j ACCEPT", v6)
        self.assertIn("-j REJECT --reject-with icmp6-adm-prohibited", v6)
        self.assertNotIn("-d 10.1.0.53", v6)
        seen = []

        def runner(argv, text):
            seen.append((argv[0], text))
            if "-C" in argv:
                return 1
            return 0

        apply_network_rules(
            render_rules("online", resolvers=mixed),
            runner=runner,
            ipset_text=render_ipset("airgap"),
            ip6_rules=render_ip6_rules(resolvers=mixed, opening=True),
        )
        restored = {name: body for name, body in seen if name.endswith("tables-restore")}
        self.assertIn("10.1.0.53", restored["iptables-restore"])
        self.assertNotIn("2001:db8::53", restored["iptables-restore"])
        self.assertIn("2001:db8::53", restored["ip6tables-restore"])
        self.assertNotIn("10.1.0.53", restored["ip6tables-restore"])

    def test_the_proxy_reads_group_state_and_an_unreadable_file_is_airgap(self):
        from scripts.egress_proxy import load_allowlist

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow = root / "allow.txt"
            allow.write_text("example.com\n")
            updates = root / "updates.txt"
            updates.write_text("archive.ubuntu.com\n")
            flag = root / "flag"
            extra = root / "extra.txt"
            extra.write_text("")
            (root / "network-mode.json").write_text(json.dumps({"mode": "online", "applied": True}))
            os.chmod(root / "network-mode.json", 0o640)
            (root / "env").write_text("WINGMAN_OLLAMA_PULL=1\n")
            with patch.dict(os.environ, {"WINGMAN_STATE_DIR": str(root)}):
                names = load_allowlist(allow, updates, flag, extra)
            self.assertIn("example.com", names)
            os.chmod(root / "network-mode.json", 0)
            with patch.dict(os.environ, {"WINGMAN_STATE_DIR": str(root)}):
                self.assertEqual(load_allowlist(allow, updates, flag, extra), set())


class Round4Tests(unittest.TestCase):
    def test_the_reconcile_timer_starts_on_boot(self):
        timer = (ROOT / "supply" / "host" / "wingman-network-reconcile.timer").read_text()
        host = (ROOT / "scripts" / "host_setup.sh").read_text()
        self.assertIn("OnBootSec=5min", timer)
        self.assertIn("OnUnitActiveSec=1h", timer)
        self.assertIn("AccuracySec=1min", timer)
        self.assertNotIn("Persistent=", timer)
        self.assertIn("systemctl enable --now wingman-network-reconcile.timer", host)

    def test_an_airgap_rerun_skips_the_disk_check(self):
        from lib.setup import downloads_need_free_space

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "answers.json").write_text("{}\n")
            (root / "network-mode.json").write_text(json.dumps({"mode": "airgap", "applied": True}))
            with patch("lib.setup.STATE", root):
                self.assertFalse(downloads_need_free_space({"WINGMAN_E2E": "0"}))
            fresh = root / "fresh"
            fresh.mkdir()
            with patch("lib.setup.STATE", fresh):
                self.assertTrue(downloads_need_free_space({}))

    def test_an_upgrade_without_a_mode_file_uses_the_saved_preset(self):
        from lib.network import migrate_installed_mode

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "answers.json").write_text(json.dumps({"preset": "small-business"}) + "\n")
            (root / "env").write_text("WINGMAN_MODEL=qwen\n")

            def runner(argv, text):
                del text
                if "-C" in argv:
                    return 1
                return 0

            with patch("lib.network.resolve_host_addresses", return_value=["10.1.1.1"]):
                apply_saved_rules(root, runner=runner)
            saved = json.loads((root / "network-mode.json").read_text())
            self.assertEqual(saved["mode"], "online")
            self.assertIs(saved["applied"], True)
            self.assertIn("WINGMAN_OLLAMA_PULL=1", (root / "env").read_text())
            self.assertIn("The network mode was set from the preset.", (root / "alert-outbox.jsonl").read_text())
            self.assertTrue(any(row["event"] == "network.migrated" for row in _audit_events(root / "audit")))
            before = (root / "alert-outbox.jsonl").read_text()
            migrate_installed_mode(root)
            self.assertEqual((root / "alert-outbox.jsonl").read_text(), before)
            postinst = (ROOT / "packaging" / "postinst").read_text()
            self.assertIn("migrate_installed_mode", postinst)
            self.assertIn("could not set the network mode from the saved preset", postinst)
            self.assertIn("The upgrade will continue.", postinst)

            closed = root / "closed"
            closed.mkdir()
            (closed / "env").write_text("WINGMAN_OLLAMA_PULL=1\n")
            (closed / "answers.json").write_text("{")
            migrate_installed_mode(closed)
            failed = json.loads((closed / "network-mode.json").read_text())
            self.assertEqual(failed["mode"], "airgap")
            self.assertIs(failed["applied"], True)
            self.assertIn("air-gapped", download_refusal(closed))
            self.assertNotIn("set from the preset", (closed / "alert-outbox.jsonl").read_text())

    def test_an_online_rerun_keeps_a_verified_tag_and_pulls_only_a_missing_one(self):
        from lib.setup import download_installed_models

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-mode.json").write_text(json.dumps({"mode": "online", "applied": True}))
            (root / "env").write_text("WINGMAN_OLLAMA_PULL=1\n")
            calls = []

            def verify(env, log, model, remove_on_failure=True):
                del env, log
                calls.append((model, remove_on_failure))
                if model == "missing:1" and remove_on_failure is False:
                    from lib.models import ReadError

                    raise ReadError("missing:1 was kept because its manifest could not be read.")

            pulled = []
            with patch("lib.setup.STATE", root), patch("lib.setup._verify_ollama_model", side_effect=verify), patch(
                "lib.models.install_ollama_pulls", return_value=["present:1", "missing:1"]
            ):
                download_installed_models({}, lambda _line: None, compose=pulled.append)
            self.assertEqual(pulled, ["missing:1"])
            self.assertIn(("present:1", False), calls)
            self.assertEqual([flag for model, flag in calls if model == "missing:1"], [False, True])

    def test_a_failed_hash_online_is_removed_and_pulled_again(self):
        from lib.models import MismatchError
        from lib.setup import _pull_or_keep_model, download_installed_models

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-mode.json").write_text(json.dumps({"mode": "online", "applied": True}))
            (root / "env").write_text("WINGMAN_OLLAMA_PULL=1\n")
            removed = []
            pulled_direct = []

            def verify(env, log, model, remove_on_failure=True):
                del env, log
                from lib.models import MismatchError

                if model == "bad:1" and remove_on_failure is False:
                    raise MismatchError("bad:1 was kept because its weight hash did not match. The existing copy was kept.")
                if model == "again:1":
                    raise MismatchError("again:1 was kept because its weight hash did not match. The existing copy was kept.")

            def compose(env, log, *args, **kwargs):
                del env, log, kwargs
                if "rm" in args:
                    removed.append(args[-1])
                if "pull" in args:
                    pulled_direct.append(args[-1])
                return 0

            pulled = []
            with patch("lib.setup.STATE", root), patch("lib.setup._verify_ollama_model", side_effect=verify), patch(
                "lib.setup._compose", side_effect=compose
            ), patch("lib.models.install_ollama_pulls", return_value=["bad:1", "again:1"]):
                with self.assertRaises(MismatchError) as failed:
                    download_installed_models({}, lambda _line: None, compose=pulled.append)
            self.assertEqual(pulled, ["bad:1", "again:1"])
            self.assertEqual(removed.count("bad:1"), 1)
            self.assertEqual(removed.count("again:1"), 2)
            self.assertIn("again:1", str(failed.exception))

            removed.clear()
            with patch("lib.setup.STATE", root), patch("lib.setup._verify_ollama_model", side_effect=verify), patch(
                "lib.setup._compose", side_effect=compose
            ):
                _pull_or_keep_model({}, lambda _line: None, "bad:1")
            self.assertEqual(removed.count("bad:1"), 1)
            self.assertEqual(pulled_direct, ["bad:1"])

    def test_a_failed_hash_in_use_leaves_the_role_unchanged(self):
        from lib.models import MismatchError
        from lib.setup import download_installed_models

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_text = "WINGMAN_OLLAMA_PULL=1\nWINGMAN_ROLE_FAST=bad:1\n"
            (root / "network-mode.json").write_text(json.dumps({"mode": "online", "applied": True}))
            (root / "env").write_text(env_text)
            removed = []

            def verify(env, log, model, remove_on_failure=True):
                del env, log, remove_on_failure
                raise MismatchError(f"{model} was kept because its weight hash did not match. The existing copy was kept.")

            def compose(env, log, *args, **kwargs):
                del env, log, kwargs
                if "rm" in args:
                    removed.append(args[-1])
                return 0

            pulled = []
            with patch("lib.setup.STATE", root), patch("lib.setup._verify_ollama_model", side_effect=verify), patch(
                "lib.setup._compose", side_effect=compose
            ), patch("lib.models.install_ollama_pulls", return_value=["bad:1"]):
                with self.assertRaises(RuntimeError) as failed:
                    download_installed_models(
                        {"WINGMAN_ROLE_FAST": "bad:1"}, lambda _line: None, compose=pulled.append
                    )
            self.assertIn("left unchanged", str(failed.exception))
            self.assertIn("fast", str(failed.exception))
            self.assertEqual(pulled, [])
            self.assertEqual(removed, [])
            self.assertEqual((root / "env").read_text(), env_text)
            self.assertFalse((root / "broken-roles.json").exists())

    def test_a_failed_hash_while_airgapped_marks_the_role_broken(self):
        from lib.models import MismatchError
        from lib.setup import CHECK_FAILED, download_installed_models

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_text = "WINGMAN_OLLAMA_PULL=0\nWINGMAN_ROLE_TASK=bad:1\n"
            (root / "answers.json").write_text("{}\n")
            (root / "network-mode.json").write_text(json.dumps({"mode": "airgap", "applied": True}))
            (root / "env").write_text(env_text)
            removed = []

            def verify(env, log, model, remove_on_failure=True):
                del env, log, remove_on_failure
                raise MismatchError(f"{model} was kept because its weight hash did not match. The existing copy was kept.")

            def compose(env, log, *args, **kwargs):
                del env, log, kwargs
                if "rm" in args:
                    removed.append(args[-1])
                return 0

            pulled = []
            with patch("lib.setup.STATE", root), patch("lib.setup._verify_ollama_model", side_effect=verify), patch(
                "lib.setup._compose", side_effect=compose
            ), patch("lib.models.install_ollama_pulls", return_value=["bad:1"]):
                with self.assertRaises(RuntimeError) as failed:
                    download_installed_models(
                        {"WINGMAN_ROLE_TASK": "bad:1"}, lambda _line: None, compose=pulled.append
                    )
            self.assertEqual(str(failed.exception), CHECK_FAILED)
            self.assertEqual(pulled, [])
            self.assertEqual(removed, ["bad:1"])
            self.assertEqual((root / "env").read_text(), env_text)
            broken = json.loads((root / "broken-roles.json").read_text())
            self.assertEqual(broken["task"]["status"], "broken")
            self.assertEqual(broken["task"]["model"], "bad:1")
            self.assertFalse((root / "broken-roles.json.tmp").exists())
            self.assertIn(CHECK_FAILED, (root / "alert-outbox.jsonl").read_text())

    def test_a_bad_manifest_and_an_unknown_engine_are_mismatches(self):
        from lib.models import MismatchError, UnpinnedError, pins_for, verify_ollama_manifest, verify_sha256

        item = find_candidate("qwen2.5:0.5b")
        with self.assertRaises(MismatchError):
            verify_ollama_manifest(item, {"layers": []}, "ab" * 32)
        with self.assertRaises(MismatchError):
            pins_for(item, "nope")
        with self.assertRaises(UnpinnedError):
            verify_sha256("abc", "ab" * 32, label="plain:1")

    def test_an_unpinned_tag_survives_an_airgap_rerun(self):
        from lib.models import UnpinnedError
        from lib.setup import download_installed_models

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "answers.json").write_text("{}\n")
            (root / "network-mode.json").write_text(json.dumps({"mode": "airgap", "applied": True}))
            (root / "env").write_text("WINGMAN_OLLAMA_PULL=0\nWINGMAN_ROLE_TASK=plain:1\n")
            removed = []
            notes = []

            def verify(env, log, model, remove_on_failure=True):
                del env, log, remove_on_failure
                raise UnpinnedError(f"No recorded file hash for {model}. The download was removed.")

            def compose(env, log, *args, **kwargs):
                del env, log, kwargs
                if "rm" in args:
                    removed.append(args[-1])
                return 0

            pulled = []
            with patch("lib.setup.STATE", root), patch("lib.setup._verify_ollama_model", side_effect=verify), patch(
                "lib.setup._compose", side_effect=compose
            ), patch("lib.models.install_ollama_pulls", return_value=["plain:1"]):
                download_installed_models(
                    {"WINGMAN_ROLE_TASK": "plain:1"}, notes.append, compose=pulled.append
                )
            self.assertEqual(pulled, [])
            self.assertEqual(removed, [])
            self.assertFalse((root / "broken-roles.json").exists())
            self.assertIn("plain:1 has no recorded hash and was left as it is.", "\n".join(notes))
            self.assertIn("plain:1 has no recorded hash and was left as it is.", (root / "alert-outbox.jsonl").read_text())

    def test_a_post_pull_check_does_not_remove_a_live_role(self):
        from lib.models import ReadError
        from lib.setup import download_installed_models

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-mode.json").write_text(json.dumps({"mode": "online", "applied": True}))
            (root / "env").write_text("WINGMAN_OLLAMA_PULL=1\nWINGMAN_ROLE_FAST=missing:1\n")
            flags = []

            def verify(env, log, model, remove_on_failure=True):
                del env, log, model
                flags.append(remove_on_failure)
                if len(flags) == 1:
                    raise ReadError("missing:1 was removed because its manifest could not be read.")

            pulled = []
            with patch("lib.setup.STATE", root), patch("lib.setup._verify_ollama_model", side_effect=verify), patch(
                "lib.models.install_ollama_pulls", return_value=["missing:1"]
            ):
                download_installed_models(
                    {"WINGMAN_ROLE_FAST": "missing:1"}, lambda _line: None, compose=pulled.append
                )
            self.assertEqual(pulled, ["missing:1"])
            self.assertEqual(flags, [False, False])

    def test_reconcile_swaps_sets_that_are_already_loaded(self):
        order = []
        restores = []

        def resolve(names, lookup=None):
            del names, lookup
            order.append("resolve")
            return ["10.9.9.9"]

        def runner(argv, text):
            if argv and argv[0] == "ipset":
                order.append("ipset")
                restores.append(text)
            if argv and argv[0] == "systemd-run":
                return 0
            if "-C" in argv:
                return 1
            return 0

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("lib.network.resolve_host_addresses", side_effect=resolve):
                switch_mode(
                    root,
                    actor="ada@example.edu",
                    groups=["Wingman-Admins"],
                    mode="online",
                    confirm="ONLINE",
                    reason="Load the allowlist",
                    mfa_ok=True,
                    runner=runner,
                )
            self.assertTrue(any("flush wingman-allow\n" in text for text in restores))
            self.assertNotIn("swap wingman-allow", "\n".join(restores))
            order.clear()
            restores.clear()
            with patch("lib.network.resolve_host_addresses", side_effect=resolve):
                reconcile(root, runner=runner)
            script = "\n".join(restores)
            self.assertIn("create wingman-allow-new hash:ip family inet -exist", script)
            self.assertIn("add wingman-allow-new 10.9.9.9", script)
            self.assertIn("swap wingman-allow wingman-allow-new", script)
            self.assertIn("swap wingman-hub wingman-hub-new", script)
            self.assertIn("destroy wingman-allow-new", script)
            self.assertNotIn("flush wingman-allow\n", script)
            self.assertEqual(order[0], "resolve")
            self.assertLess(order.index("resolve"), order.index("ipset"))

    def test_an_empty_reconcile_lookup_keeps_the_loaded_set(self):
        from lib.network import HUB_SET, MODEL_HUB_HOSTS

        def runner(argv, text):
            if argv and argv[0] == "ipset":
                restores.append(text)
            if argv and argv[0] == "systemd-run":
                return 0
            if "-C" in argv:
                return 1
            return 0

        def addresses(names, lookup=None):
            del names, lookup
            return ["10.9.9.9"]

        def load(root: Path, later) -> None:
            with patch("lib.network.resolve_host_addresses", side_effect=addresses):
                switch_mode(
                    root,
                    actor="ada@example.edu",
                    groups=["Wingman-Admins"],
                    mode="online",
                    confirm="ONLINE",
                    reason="Load the allowlist",
                    mfa_ok=True,
                    runner=runner,
                )
            restores.clear()
            with patch("lib.network.resolve_host_addresses", side_effect=later):
                reconcile(root, runner=runner)

        restores: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def both_empty(names, lookup=None):
                del names, lookup
                return []

            load(root, both_empty)
            self.assertEqual(restores, [])
            saved = json.loads((root / "network-mode.json").read_text())
            self.assertEqual(saved["alert"], "network-resolve-empty")
            kept = [row for row in _audit_events(root / "audit") if row.get("event") == "network.resolve_empty"]
            self.assertTrue(kept)
            self.assertIn("wingman-allow", kept[-1]["reason"])
            self.assertIn("kept", kept[-1]["reason"])

        restores = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def hub_empty(names, lookup=None):
                del lookup
                if names and names[0] in MODEL_HUB_HOSTS:
                    return []
                return ["10.9.9.9"]

            load(root, hub_empty)
            script = "\n".join(restores)
            self.assertIn("swap wingman-allow wingman-allow-new", script)
            self.assertNotIn(f"swap {HUB_SET}", script)
            self.assertEqual(json.loads((root / "network-mode.json").read_text())["alert"], "network-resolve-empty")
            self.assertTrue(any(row["event"] == "network.resolve_empty" for row in _audit_events(root / "audit")))

    def test_a_window_revert_error_fails_the_boot_unit(self):
        from scripts.jobs import network_boot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-mode.json").write_text(
                json.dumps(
                    {
                        "mode": "window",
                        "applied": True,
                        "boot_id": "boot-a",
                        "until": "2999-01-01T00:00:00+00:00",
                    }
                )
            )
            applied = []

            def revert(*_args, **_kwargs):
                raise NetworkError("The online window could not be closed.")

            def rules(*_args, **_kwargs):
                applied.append(True)

            with patch("lib.network.revert_window", side_effect=revert), patch(
                "lib.network.apply_saved_rules", side_effect=rules
            ), patch.dict(os.environ, {"WINGMAN_STATE_DIR": str(root)}):
                self.assertEqual(network_boot(), 1)
            self.assertEqual(applied, [])
            failed = [
                row
                for row in _audit_events(root / "audit")
                if row.get("event") == "network.apply_failed"
            ]
            self.assertEqual(len(failed), 1)
            self.assertEqual(failed[0]["reason"], "The online window could not be closed.")

    def test_a_boot_with_no_mode_file_does_not_close_the_network(self):
        from scripts.jobs import network_boot, network_reconcile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            calls = []

            def fake_run(argv, **kwargs):
                del kwargs
                calls.append(list(argv))
                raise AssertionError(argv)

            with patch("subprocess.run", side_effect=fake_run), patch.dict(
                os.environ, {"WINGMAN_IPTABLES_RESTORE": "1", "WINGMAN_STATE_DIR": str(root)}
            ):
                self.assertEqual(network_boot(), 0)
                self.assertEqual(network_reconcile(), 0)
            self.assertEqual(calls, [])
            self.assertFalse((root / "network-mode.json").exists())

    def test_the_install_window_opens_before_downloads_and_closes_after_them(self):
        from lib.network import read_boot_id
        from lib.setup import prepare_host

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            seen = {}

            def run(argv, log, env=None):
                del log, env
                seen["argv"] = list(argv)
                seen["state"] = json.loads((root / "network-mode.json").read_text())

            with patch("lib.setup.STATE", root), patch("lib.network.ensure_setup_packages"), patch(
                "lib.setup._run", side_effect=run
            ):
                prepare_host({"network_mode": "airgap"}, log=lambda _line: None)
            self.assertTrue(str(seen["argv"][-1]).endswith("host_setup.sh"))
            state = seen["state"]
            self.assertIs(state["applied"], False)
            self.assertEqual(state["mode"], "airgap")
            self.assertEqual(state["install_boot_id"], read_boot_id())
            until = datetime.strptime(state["install_until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            remaining = until - datetime.now(timezone.utc)
            self.assertGreater(remaining, timedelta(hours=5))
            self.assertLess(remaining, timedelta(hours=7))
            calls = []

            def fake_run(argv, **kwargs):
                del kwargs
                calls.append(list(argv))
                raise AssertionError(argv)

            with patch("subprocess.run", side_effect=fake_run), patch.dict(
                os.environ, {"WINGMAN_IPTABLES_RESTORE": "1", "WINGMAN_STATE_DIR": str(root)}
            ):
                from scripts.jobs import network_boot, network_reconcile

                self.assertEqual(network_boot(), 0)
                self.assertEqual(network_reconcile(), 0)
            self.assertEqual(calls, [])
            self.assertIs(json.loads((root / "network-mode.json").read_text())["applied"], False)

        source = (ROOT / "lib" / "setup.py").read_text()
        body = source.split("def _apply", 1)[1].split("\ndef ", 1)[0]
        self.assertLess(body.index("download_installed_models("), body.index("enforce_installed_mode("))
        self.assertLess(body.index("_pull_or_keep_model("), body.index("enforce_installed_mode("))
        host = (ROOT / "scripts" / "host_setup.sh").read_text()
        self.assertLess(host.index("wingman-network-boot.service"), host.index("install_supply.py"))
        self.assertIn("systemctl enable wingman-network-boot.service\n", host)
        self.assertNotIn("enable --now wingman-network-boot", host)
        self.assertNotIn("systemctl start wingman-network-boot", host)

    def test_missing_netfilter_stops_install_and_writes_no_mode_file(self):
        from lib.network import apply_saved_rules
        from lib.progress import InstallLog, plain_why
        from lib.setup import install_steps
        from scripts.jobs import network_boot

        needed = "Wingman needs the ipset and iptables packages. Run: sudo apt install ipset iptables"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "network-mode.json").write_text(json.dumps({"mode": "airgap", "applied": True}))
            before = (root / "network-mode.json").read_text()
            with patch("shutil.which", return_value=None), patch.dict(
                os.environ, {"WINGMAN_IPTABLES_RESTORE": "1", "WINGMAN_STATE_DIR": str(root)}
            ):
                with self.assertRaises(NetworkError) as caught:
                    apply_saved_rules(root)
                self.assertEqual(str(caught.exception), needed)
                self.assertEqual((root / "network-mode.json").read_text(), before)
                self.assertEqual(network_boot(), 1)
                self.assertEqual((root / "network-mode.json").read_text(), before)
        from lib.network import NEED_NETFILTER

        self.assertEqual(NEED_NETFILTER, needed)

        control = (ROOT / "packaging" / "build-deb.sh").read_text()
        depends = control[control.index("Depends:") : control.index("Replaces:")]
        self.assertIn("ipset", depends)
        self.assertIn("iptables", depends)
        self.assertIn("supply ipset", (ROOT / "scripts" / "host_setup.sh").read_text())
        exc = RuntimeError(
            "Command failed (1): bash scripts/host_setup.sh\n"
            "Wingman could not start wingman-network-boot.service (systemctl enable --now failed).\n"
            + NEED_NETFILTER
        )
        self.assertEqual(plain_why(exc, "Preparing the server"), NEED_NETFILTER)
        log = InstallLog(install_steps({"engine": "ollama", "skip_firewall": True}))
        try:
            info = log.fail(exc)
        finally:
            log.close()
        self.assertEqual(info["step"], 1)
        self.assertEqual(info["step_name"], "Preparing the server")
        self.assertIn(NEED_NETFILTER, info["text"])
        self.assertNotIn("Command failed", info["why"])

    def test_an_ipv6_resolver_that_is_also_internal_is_accepted_once(self):
        from lib.network import render_ip6_rules

        internal = {"dns": ["2001:db8::53"], "time": [], "directory": [], "siem": [], "backup": []}
        text = "\n".join(render_ip6_rules(internal=internal, resolvers=["2001:db8::53", "2001:db8::53"], opening=True))
        self.assertEqual(text.count("-d 2001:db8::53 -p udp --dport 53 -j ACCEPT"), 1)
        self.assertEqual(text.count("-d 2001:db8::53 -p tcp --dport 53 -j ACCEPT"), 1)


if __name__ == "__main__":
    unittest.main()
