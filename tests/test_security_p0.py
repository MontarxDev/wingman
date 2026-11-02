"""v0.2 P0 controls that can run without encrypting this disk or calling Entra."""

import json
import os
import shutil
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.render_env import build_env, load_versions, render_caddy
from lib.security.auditlog import append_event, redact_text, seal_day, verify_chain, verify_seal
from lib.chatgate import _websocket_path
from lib.security.controls import (
    access_policy_text,
    alerts_for,
    apply_security_defaults,
    build_evidence_pack,
    chat_expired,
    checklist,
    deprovision_actions,
    knowledge_allowed,
    load_policy,
    luks_plan,
    membership_stale,
    new_advisories,
    new_breakglass,
    offboard_reason,
    on_dmcrypt,
    place_hold,
    purge_plan,
    release_hold,
    restore_ok,
    retrieval_allowed,
    syslog_snippet,
    totp_code,
    update_plan,
    write_checklist_csv,
    write_lockdown,
)
from lib.security.malware import IngestBlocked, gate
from lib.setup import normalize

ROOT = Path(__file__).resolve().parents[1]
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class PolicyTests(unittest.TestCase):
    def test_defaults_match_the_eight_decisions(self):
        answers = apply_security_defaults({})
        self.assertEqual(answers["luks_unlock"], "tpm2")
        self.assertEqual(answers["offbox"], "local")
        self.assertEqual(answers["content_logging"], "off")
        self.assertEqual(answers["chat_retention_days"], "365")
        self.assertEqual(answers["audit_retention_years"], "6")
        self.assertEqual(answers["alert_channel"], "dashboard")
        self.assertEqual(answers["auto_reboot"], "off")
        self.assertEqual(answers["tls_source"], "acme")
        with self.assertRaises(ValueError):
            apply_security_defaults({"audit_retention_years": 0})

    def test_normalize_keeps_a_wizard_choice(self):
        answers = normalize(
            {
                "admin_email": "a@example.edu",
                "groups": ["staff"],
                "auto_reboot": "sun-03",
                "tls_source": "company",
                "chat_retention_days": "90",
            }
        )
        self.assertEqual(answers["auto_reboot"], "sun-03")
        self.assertEqual(answers["tls_source"], "company")
        self.assertEqual(answers["chat_retention_days"], "90")
        self.assertEqual(apply_security_defaults({"chat_retention_days": "2555"})["chat_retention_days"], "2555")
        self.assertEqual(apply_security_defaults({"chat_retention_days": "2190"})["chat_retention_days"], "2190")
        self.assertEqual(apply_security_defaults({"chat_retention_days": "nope"})["chat_retention_days"], "365")
        self.assertEqual(answers["luks_unlock"], "tpm2")

    def test_deny_wins_and_a_missing_base_is_closed(self):
        policy = load_policy(access_policy_text(["staff"]))
        self.assertFalse(knowledge_allowed(policy, "missing", ["staff"]))
        self.assertTrue(knowledge_allowed(policy, "staff", ["staff"]))
        policy["knowledge"]["staff"]["deny_groups"] = ["blocked"]
        self.assertFalse(knowledge_allowed(policy, "staff", ["staff", "blocked"]))

    def test_offboard_and_stale_retrieval(self):
        user = {"upn": "ada@example.edu", "disabled": True, "groups": ["Wingman-Users"]}
        reason = offboard_reason(user)
        self.assertEqual(reason, "disabled")
        actions = deprovision_actions(user, reason)
        self.assertIn("kill-sessions", actions)
        self.assertIn("revoke-m365-tokens", actions)
        self.assertTrue(any(item.startswith("log:user.deprovisioned:") for item in actions))
        removed = {"upn": "bea@example.edu", "groups": ["Other"]}
        self.assertEqual(offboard_reason(removed), "removed-from-users")
        now = datetime(2026, 10, 22, tzinfo=timezone.utc)
        fresh = now - timedelta(minutes=5)
        stale = now - timedelta(minutes=16)
        policy = load_policy(access_policy_text(["staff"]))
        self.assertTrue(retrieval_allowed(policy, "staff", ["staff"], fresh, now))
        self.assertFalse(retrieval_allowed(policy, "staff", ["staff"], stale, now))
        self.assertTrue(membership_stale(stale, now))

    def test_retention_hold_and_restore_plan(self):
        now = datetime(2026, 10, 22, tzinfo=timezone.utc)
        created = now - timedelta(days=400)
        self.assertTrue(chat_expired(created, now, "365", False))
        self.assertFalse(chat_expired(created, now, "365", True))
        self.assertFalse(chat_expired(created, now, "never", False))
        store = {}
        place_hold(store, "ada@example.edu", "counsel asked")
        with self.assertRaises(ValueError):
            release_hold(store, "ada@example.edu", "  ")
        release_hold(store, "ada@example.edu", "matter closed")
        plan = purge_plan(
            [{"id": "old", "user": "ada", "created": created}, {"id": "new", "user": "bea", "created": now}],
            now,
            "365",
            set(),
        )
        self.assertEqual(plan["removed"], ["old"])
        held = purge_plan([{"id": "old", "user": "ada", "created": created}], now, "365", {"ada"})
        self.assertEqual(held["removed"], [])
        self.assertTrue(restore_ok("TABLE DATA public chats", [("a.txt", "abc")], {"a.txt": "abc"})["ok"])
        self.assertFalse(restore_ok("empty", [("a.txt", "abc")], {})["ok"])

    def test_luks_plan_is_not_executed_here(self):
        text = "sdb crypt /srv/wingman\nsda disk /\n"
        self.assertTrue(on_dmcrypt(text, "/srv/wingman/shared"))
        self.assertFalse(on_dmcrypt("sda disk /\n", "/srv/wingman"))
        commands = luks_plan("tpm2")
        self.assertTrue(any("cryptsetup" in item for item in commands))
        self.assertTrue(any("systemd-cryptenroll" in item for item in commands))
        self.assertIn("this server", syslog_snippet("local"))


class AuditAndPackTests(unittest.TestCase):
    def test_chain_seal_and_redaction(self):
        self.assertIn("[ssn]", redact_text("ssn 123-45-6789"))
        self.assertIn("[card]", redact_text("card 4111-1111-1111-1111"))
        root = Path("/tmp/wingman-audit-test")
        if root.exists():
            shutil.rmtree(root)
        first = append_event(root, "auth.login", {"actor": "ada@example.edu", "object": "123-45-6789"})
        self.assertNotIn("123-45-6789", json.dumps(first))
        append_event(root, "doc.retrieved", {"object": "policy"})
        path = next(root.glob("*.jsonl"))
        self.assertTrue(verify_chain(path)["ok"])
        tampered = path.read_text().splitlines()
        record = json.loads(tampered[0])
        record["actor"] = "someone-else"
        tampered[0] = json.dumps(record)
        broken = path.with_name("broken.jsonl")
        broken.write_text("\n".join(tampered) + "\n")
        self.assertFalse(verify_chain(broken)["ok"])
        key = root / "audit.key"
        seal_day(path, key)
        self.assertTrue(verify_seal(path, key.with_suffix(".pub")))
        creds = new_breakglass()
        self.assertGreaterEqual(len(creds["password"]), 24)
        self.assertEqual(len(totp_code(creds["totp_secret"], 1_700_000_000)), 6)
        shutil.rmtree(root)

    def test_evidence_pack_and_checklist(self):
        dest = Path("/tmp/wingman-evidence.zip")
        result = build_evidence_pack(dest, {"readme.txt": "hello"})
        self.assertEqual(len(result["sha256"]), 64)
        self.assertTrue(dest.with_suffix(".zip.sha256").exists())
        rows = checklist({"audit": "PASS", "av": "PASS", "luks": "FAIL"})
        self.assertTrue(any(row["id"] == "AU-CHAIN" and row["status"] == "PASS" for row in rows))
        self.assertTrue(any(row["id"] == "SC-LUKS" and row["status"] == "FAIL" for row in rows))
        csv_path = Path("/tmp/wingman-checklist.csv")
        write_checklist_csv(rows, csv_path)
        self.assertIn("nist_800_53", csv_path.read_text().splitlines()[0])
        flag = Path("/tmp/wingman-lockdown")
        write_lockdown(flag)
        self.assertIn("break-glass", flag.read_text())
        self.assertEqual(update_plan(False, True, True)[0], "stop: confirmation required")
        self.assertIn("rollback", update_plan(True, True, False))
        self.assertIn("av-detection", alerts_for({"av_detection": True}))
        self.assertEqual(new_advisories({"advisories": [{"id": "GHSA-1", "severity": "CRITICAL"}]}, set()), [{"id": "GHSA-1", "severity": "CRITICAL"}])
        dest.unlink(missing_ok=True)
        dest.with_suffix(".zip.sha256").unlink(missing_ok=True)

    def test_eicar_is_quarantined_and_alerted(self):
        work = Path("/tmp/wingman-eicar")
        if work.exists():
            shutil.rmtree(work)
        incoming = work / "incoming"
        quarantine = work / "quarantine"
        audit = work / "audit"
        fake = work / "bin"
        incoming.mkdir(parents=True)
        fake.mkdir()
        scanner = fake / "clamscan"
        scanner.write_text("#!/bin/sh\necho 'stream: Eicar-Test-Signature FOUND'\nexit 1\n")
        scanner.chmod(0o755)
        sample = incoming / "invoice.txt"
        sample.write_text(EICAR)
        previous = {key: os.environ.get(key) for key in ("CLAMD_HOST", "CLAMD_REQUIRED", "WINGMAN_QUARANTINE", "WINGMAN_AUDIT_DIR", "WINGMAN_CLAMSCAN", "WINGMAN_USE_CLAMSCAN", "PATH", "CLAMD_SOCKET")}
        os.environ.pop("CLAMD_HOST", None)
        os.environ["CLAMD_SOCKET"] = str(work / "missing.sock")
        os.environ["CLAMD_REQUIRED"] = "1"
        os.environ["WINGMAN_QUARANTINE"] = str(quarantine)
        os.environ["WINGMAN_AUDIT_DIR"] = str(audit)
        os.environ["WINGMAN_CLAMSCAN"] = "clamscan"
        os.environ["WINGMAN_USE_CLAMSCAN"] = "1"
        os.environ["PATH"] = str(fake)
        try:
            with self.assertRaises(IngestBlocked) as caught:
                gate(sample, actor="ada@example.edu")
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.assertIn("blocked", str(caught.exception).lower())
        self.assertFalse(sample.exists())
        moved = list(quarantine.glob("*.txt"))
        self.assertEqual(len(moved), 1)
        meta = Path(str(moved[0]) + ".json")
        self.assertIn("malware", meta.read_text())
        events = [json.loads(line) for line in next(audit.glob("*.jsonl")).read_text().splitlines()]
        self.assertTrue(any(event["event"] == "av.detected" for event in events))
        self.assertTrue(verify_chain(next(audit.glob("*.jsonl")))["ok"])
        shutil.rmtree(work)


class InstallerWireTests(unittest.TestCase):
    def test_the_socket_path_is_only_socket_io(self) -> None:
        self.assertTrue(_websocket_path("/ws/socket.io/?EIO=4"))
        self.assertFalse(_websocket_path("/ws/../socket.io/"))
        self.assertFalse(_websocket_path("/ws/socket.io/%2e%2e/secret"))
        self.assertFalse(_websocket_path("/api/v1/knowledge/staff"))
    def test_host_files_and_caddy(self):
        self.assertEqual((ROOT / "versions.lock").read_bytes(), (ROOT / "supply" / "images.lock.json").read_bytes())
        allow = (ROOT / "supply" / "egress-allowlist.txt").read_text()
        updates = (ROOT / "supply" / "egress-updates.txt").read_text()
        self.assertNotIn("huggingface.co", allow)
        self.assertIn("huggingface.co", updates)
        self.assertIn("database.clamav.net", allow)
        self.assertIn("egress-updates-open", (ROOT / "scripts" / "egress.sh").read_text())
        fresh = (ROOT / "supply" / "host" / "clamav" / "freshclam.conf").read_text()
        self.assertIn("Checks 12", fresh)
        self.assertIn("DatabaseMirror database.clamav.net", fresh)
        self.assertIn("NotifyClamd", fresh)
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertNotIn("clamav/clamav", compose)
        self.assertIn('profiles: ["docling"]', compose)
        self.assertIn("HF_HUB_OFFLINE: \"1\"", compose)
        env = build_env(
            normalize({"admin_email": "a@example.edu", "groups": ["staff"], "auth": "entra"}),
            load_versions(ROOT / "VERSIONS"),
        )
        self.assertEqual(env["HF_HUB_OFFLINE"], "1")
        self.assertEqual(env["JWT_EXPIRES_IN"], "8h")
        self.assertEqual(env["WINGMAN_LUKS_UNLOCK"], "tpm2")
        env["WINGMAN_DOMAIN"] = "assistant.example.edu"
        caddy = render_caddy(env)
        self.assertIn("tls1.2 tls1.3", caddy)
        self.assertIn("Permissions-Policy", caddy)
        self.assertIn("Content-Security-Policy", caddy)
        self.assertIn("Break-glass sign-in is only available from this server.", caddy)
        company = render_caddy({**env, "WINGMAN_TLS_SOURCE": "company", "WINGMAN_DOMAIN": "assistant.example.edu"})
        self.assertIn("/etc/wingman/tls/cert.pem", company)
        wizard = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn('name="luks" value="tpm2" checked', wizard)
        self.assertIn('name="offbox" value="local" checked', wizard)
        self.assertIn('name="content" value="off" checked', wizard)
        self.assertIn('name="chats" value="365" checked', wizard)
        self.assertIn('name="audit-years" value="6" checked', wizard)
        self.assertIn('name="alerts" value="dashboard" checked', wizard)
        self.assertIn('name="reboot" value="off" checked', wizard)
        self.assertIn('name="tls" value="acme" checked', wizard)
        self.assertIn("Recommended for most", wizard)
        self.assertTrue((ROOT / "docs" / "incident-runbook.md").exists())
        self.assertTrue((ROOT / "scripts" / "cis-ubuntu-l1.sh").exists())
        self.assertIn("PermitRootLogin no", (ROOT / "supply" / "host" / "ssh" / "99-wingman.conf").read_text())


if __name__ == "__main__":
    unittest.main()
