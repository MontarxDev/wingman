"""Knowledge sources: encrypted credentials, read-only plans, and purge."""

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from lib.admin.agent import AdminAgent
from lib.security.controls import totp_code
from lib.sources import (
    SourceError,
    Store,
    nfs_argv,
    assert_read_only,
    gdrive_assertion,
    graph_requests,
    s3_get_headers,
    smb_argv,
    validate,
)


class SourcesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        self.store = Store(self.state, scanner=lambda path: "infected" if "virus" in path.name else "clean")

    def tearDown(self):
        self.tmp.cleanup()

    def test_local_sync_filters_scans_and_remove_purges(self):
        folder = self.state / "drop"
        folder.mkdir()
        (folder / "handbook.pdf").write_bytes(b"handbook")
        (folder / "notes.tmp").write_bytes(b"skip")
        (folder / "virus.docx").write_bytes(b"bad")
        saved = self.store.save(
            {
                "name": "Handbooks",
                "type": "local",
                "interval_minutes": 60,
                "path": str(folder),
                "include": "",
                "exclude": "*.tmp",
                "file_types": "pdf, docx",
                "groups": "Staff",
            }
        )
        self.assertTrue(saved["read_only"])
        self.assertNotIn("password", json.dumps(saved).lower())
        report = self.store.reindex(saved["id"])
        self.assertEqual(report["files"], 1)
        self.assertTrue((self.state / "sources" / saved["id"] / "mirror" / "handbook.pdf").is_file())
        self.assertFalse((self.state / "sources" / saved["id"] / "mirror" / "virus.docx").exists())
        self.assertTrue((folder / "handbook.pdf").is_file())
        indexed = {"files": {f"sources/{saved['id']}/handbook.pdf": "abc", "staff/other.pdf": "def"}}
        state_path = self.state / "ingest" / "ingested.json"
        state_path.parent.mkdir()
        state_path.write_text(json.dumps(indexed))
        with self.assertRaises(SourceError):
            self.store.remove(saved["id"], "nope")
        removed = self.store.remove(saved["id"], "Handbooks")
        self.assertEqual(removed["purged"], 1)
        left = json.loads(state_path.read_text())["files"]
        self.assertIn("staff/other.pdf", left)
        self.assertFalse((self.state / "sources" / saved["id"]).exists())

    def test_remote_plans_are_read_only_and_secrets_stay_encrypted(self):
        smb = self.store.save(
            {
                "name": "Finance share",
                "type": "smb",
                "host": "files.example.edu",
                "share": "Finance",
                "username": "svc-wingman",
                "password": "s3cret-value",
                "domain": "EXAMPLE",
                "groups": "Finance",
                "interval_minutes": 15,
            }
        )
        blob = (self.state / "secrets" / "sources" / f"{smb['id']}.bin").read_bytes()
        self.assertNotIn(b"s3cret-value", blob)
        meta = (self.state / "sources" / smb["id"] / "meta.json").read_text()
        self.assertNotIn("s3cret-value", meta)
        plan = self.store.connection_plan(smb["id"])
        self.assertIn("ro", " ".join(plan["argv"]))
        self.assertNotIn("s3cret-value", " ".join(plan["argv"]))
        self.assertIn("credentials=", " ".join(plan["argv"]))
        paused = self.store.pause(smb["id"], True)
        self.assertTrue(paused["paused"])
        self.assertEqual(self.store.sync_due(), [])

        graph = self.store.save(
            {
                "name": "Policies",
                "type": "sharepoint",
                "site": "contoso.sharepoint.com:/sites/Policies",
                "library": "Documents",
                "secrets": {
                    "tenant_id": "11111111-1111-1111-1111-111111111111",
                    "client_id": "22222222-2222-2222-2222-222222222222",
                    "client_secret": "graph-secret",
                },
                "groups": "Staff",
            }
        )
        listed = self.store.reindex(graph["id"])
        methods = [item["method"] for item in listed["requests"]]
        self.assertEqual(methods, ["POST", "GET"])
        self.assertIn("login.microsoftonline.com", listed["requests"][0]["url"])
        self.assertNotIn("graph-secret", json.dumps(listed))
        assert_read_only(listed["requests"])
        with self.assertRaises(SourceError):
            validate({"name": "Bad", "type": "sharepoint", "site": "contoso.sharepoint.com:/sites/Bad", "groups": "Staff", "secrets": {"tenant_id": "t", "client_id": "c", "client_secret": "s", "scope": "Sites.ReadWrite.All"}})

        with patch(
            "lib.security.ssrf.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("203.0.113.10", 0))],
        ):
            webdav = self.store.save(
                {
                    "name": "Cloud",
                    "type": "webdav",
                    "url": "https://cloud.example.edu/remote.php/dav/files/svc/",
                    "username": "svc",
                    "password": "dav-secret",
                    "groups": "Staff",
                }
            )
        dav = self.store.connection_plan(webdav["id"])["requests"]
        self.assertEqual([item["method"] for item in dav], ["PROPFIND", "GET"])

        bucket = self.store.save(
            {
                "name": "Archive",
                "type": "s3",
                "endpoint": "https://s3.example.edu",
                "bucket": "archive",
                "prefix": "staff",
                "region": "us-east-1",
                "access_key_id": "AKIAEXAMPLE",
                "secret_access_key": "s3-secret",
                "groups": "Staff",
            }
        )
        s3_plan = self.store.connection_plan(bucket["id"])["requests"]
        self.assertTrue(all(item["method"] == "GET" for item in s3_plan))
        with self.assertRaises(SourceError):
            s3_get_headers("PUT", "https://s3.example.edu/archive", access_key="a", secret_key="b", region="us-east-1")
        headers = s3_get_headers("GET", s3_plan[0]["url"], access_key="AKIAEXAMPLE", secret_key="s3-secret", region="us-east-1")
        self.assertIn("AWS4-HMAC-SHA256", headers["Authorization"])
        self.assertNotIn("s3-secret", headers["Authorization"])

    def test_google_drive_scope_is_readonly(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        token = gdrive_assertion("svc@example.iam.gserviceaccount.com", pem, now=1_700_000_000)
        payload = token.split(".")[1]
        padded = payload + "=" * (-len(payload) % 4)
        import base64

        claims = json.loads(base64.urlsafe_b64decode(padded))
        self.assertEqual(claims["scope"], "https://www.googleapis.com/auth/drive.readonly")
        saved = self.store.save(
            {
                "name": "Drive",
                "type": "gdrive",
                "folder_id": "folder-1",
                "client_email": "svc@example.iam.gserviceaccount.com",
                "private_key": pem,
                "groups": "Staff",
            }
        )
        requests = self.store.connection_plan(saved["id"])["requests"]
        self.assertEqual(requests[0]["scope"], "https://www.googleapis.com/auth/drive.readonly")
        self.assertNotIn(pem, json.dumps(self.store.list_sources()))
        assert_read_only(requests)

    def test_agent_audits_the_change_without_the_password(self):
        agent = AdminAgent(self.state, self.state / "data", self.state / "install", execute=False)
        (self.state / "secrets").mkdir(exist_ok=True)
        secret = "JBSWY3DPEHPK3PXP"
        (self.state / "secrets" / "breakglass.totp").write_text(secret + "\n")
        (self.state / "admin-credentials").write_text("email=admin@example.edu\npassword=correct-horse\n")
        code = totp_code(secret, int(time.time()))
        session = agent.dispatch("auth.login", {"upn": "admin@example.edu", "password": "correct-horse", "totp": code}, None)["session"]
        agent.dispatch(
            "sources.save",
            {
                "name": "Payroll",
                "type": "smb",
                "host": "files",
                "share": "Payroll",
                "groups": "Payroll",
                "secrets": {"username": "svc", "password": "audit-secret", "domain": "EXAMPLE"},
            },
            session,
        )
        text = "\n".join(path.read_text() for path in (agent.audit).glob("*.jsonl"))
        self.assertIn("admin.sources.save", text)
        self.assertNotIn("audit-secret", text)
        self.assertIn("[redacted]", text)
        argv = smb_argv({"location": {"host": "files", "share": "Payroll"}}, "/mnt", "/etc/wingman/secrets/sources/payroll.cifs")
        self.assertIn("ro,nosuid,nodev", " ".join(argv))
        self.assertEqual(graph_requests({"type": "onedrive", "location": {"user": "files@contoso.com"}}, {"tenant_id": "tenant"})[1]["method"], "GET")

    def test_an_nfs_host_that_looks_like_a_flag_is_refused(self) -> None:
        with self.assertRaises(SourceError):
            nfs_argv({"location": {"host": "-o", "export": "/data"}}, "/mnt")
