"""Wingman rename: paths move, old names still work, and nothing is discarded."""

import io
import os
import stat
import subprocess
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import compat
from lib.admin.agent import ADMIN_GROUP, AdminAgent
from lib.branding import accept_answers, defaults
from lib.compat import env_get, expand_groups, in_group, migrate, rewrite_config
from lib.render_env import build_env, load_versions, parse_env
from lib.security.controls import knowledge_allowed, offboard_reason
from lib.setup import normalize

ROOT = Path(__file__).resolve().parents[1]


class MigrationTests(unittest.TestCase):
    def setUp(self):
        compat._warned.clear()

    def tearDown(self):
        compat._warned.clear()
        for key in ("WINGMAN_E2E", "LOCALDESK_E2E", "WINGMAN_SECRET_TOKEN", "LOCALDESK_SECRET_TOKEN"):
            os.environ.pop(key, None)

    def test_move_rewrites_config_and_keeps_every_byte(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "etc" / "localdesk"
            (old / "secrets").mkdir(parents=True)
            env = old / "env"
            env.write_text(
                "LOCALDESK_STATE_DIR=/etc/localdesk\n"
                "LOCALDESK_ORG_NAME=LocalDesk\n"
                "POSTGRES_USER=localdesk\n"
                "POSTGRES_DB=localdesk\n"
                "SECRET=keep-this-value\n"
            )
            env.chmod(0o600)
            token = old / "secrets" / "token"
            token.write_text("sekrit\n")
            token.chmod(0o600)
            blob = old / "logo.png"
            blob.write_bytes(b"\x89PNG\x00/etc/localdesk")
            audit = base / "srv" / "localdesk" / "audit" / "day.jsonl"
            audit.parent.mkdir(parents=True)
            original_audit = b'{"path":"/etc/localdesk","note":"LOCALDESK_TOKEN=secret"}\n'
            audit.write_bytes(original_audit)
            unit = base / "etc" / "systemd" / "system" / "localdesk-setup.service"
            unit.parent.mkdir(parents=True)
            unit.write_text(
                "ExecStart=/usr/bin/localdesk setup\n"
                "Environment=LOCALDESK_ROOT=/opt/localdesk\n"
            )

            notes = migrate(base)
            self.assertTrue(notes)
            new = base / "etc" / "wingman"
            live = (new / "env").read_text()
            self.assertIn("WINGMAN_STATE_DIR=/etc/wingman\n", live)
            self.assertIn("WINGMAN_ORG_NAME=LocalDesk\n", live)
            self.assertIn("POSTGRES_USER=localdesk\n", live)
            self.assertIn("POSTGRES_DB=localdesk\n", live)
            self.assertIn("SECRET=keep-this-value\n", live)
            self.assertNotIn("LOCALDESK_", live)
            self.assertEqual((new / "secrets" / "token").read_text(), "sekrit\n")
            self.assertEqual((new / "secrets" / "token").stat().st_mode & 0o777, 0o600)
            self.assertEqual((new / "env").stat().st_mode & 0o777, 0o600)
            self.assertEqual((new / "logo.png").read_bytes(), b"\x89PNG\x00/etc/localdesk")
            self.assertTrue((base / "etc" / "localdesk").is_symlink())
            self.assertEqual((base / "etc" / "localdesk").resolve(), new.resolve())
            moved_audit = base / "srv" / "wingman" / "audit" / "day.jsonl"
            self.assertEqual(moved_audit.read_bytes(), original_audit)
            self.assertFalse((base / "srv" / "localdesk").exists())
            self.assertFalse((base / "srv" / "localdesk").is_symlink())
            service = base / "etc" / "systemd" / "system" / "wingman-setup.service"
            self.assertIn("ExecStart=/usr/bin/wingman setup\n", service.read_text())
            self.assertIn("Environment=WINGMAN_ROOT=/opt/wingman\n", service.read_text())
            self.assertTrue(unit.is_symlink())
            before = (new / "env").read_bytes()
            again = migrate(base)
            self.assertEqual(again, [])
            self.assertEqual((new / "env").read_bytes(), before)

    def test_merge_keeps_both_copies_when_files_differ(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "etc" / "localdesk"
            new = base / "etc" / "wingman"
            old.mkdir(parents=True)
            new.mkdir(parents=True)
            (old / "only-old.txt").write_text("from-old")
            (old / "env").write_text("LOCALDESK_A=old\n")
            (new / "env").write_text("WINGMAN_A=new\n")
            (old / "same.txt").write_text("same")
            (new / "same.txt").write_text("same")
            migrate(base)
            self.assertEqual((new / "only-old.txt").read_text(), "from-old")
            self.assertEqual((new / "env").read_text(), "WINGMAN_A=new\n")
            self.assertEqual((new / "env.localdesk-migrated").read_text(), "LOCALDESK_A=old\n")
            self.assertEqual((new / "same.txt").read_text(), "same")
            self.assertFalse((new / "same.txt.localdesk-migrated").exists())
            self.assertTrue((base / "etc" / "localdesk").is_symlink())
            migrate(base)
            self.assertFalse((new / "env.localdesk-migrated.1").exists())

    def test_rewrite_leaves_postgres_and_org_values(self):
        text = rewrite_config(
            'LOCALDESK_STATE_DIR=/etc/localdesk\nPOSTGRES_USER=localdesk\nname: localdesk\n'
        )
        self.assertIn("WINGMAN_STATE_DIR=/etc/wingman\n", text)
        self.assertIn("POSTGRES_USER=localdesk\n", text)
        self.assertIn("name: localdesk\n", text)

    def test_old_env_prefix_warns_once_and_hides_the_value(self):
        os.environ.pop("WINGMAN_SECRET_TOKEN", None)
        os.environ["LOCALDESK_SECRET_TOKEN"] = "super-secret-value"
        buf = io.StringIO()
        with redirect_stderr(buf):
            self.assertEqual(env_get("WINGMAN_SECRET_TOKEN"), "super-secret-value")
            self.assertEqual(env_get("WINGMAN_SECRET_TOKEN"), "super-secret-value")
        warning = buf.getvalue()
        self.assertEqual(warning.count("warning:"), 1)
        self.assertIn("LOCALDESK_SECRET_TOKEN", warning)
        self.assertNotIn("super-secret-value", warning)
        os.environ["WINGMAN_SECRET_TOKEN"] = "current"
        buf = io.StringIO()
        with redirect_stderr(buf):
            self.assertEqual(env_get("WINGMAN_SECRET_TOKEN"), "current")
        self.assertEqual(buf.getvalue(), "")

    def test_parsed_env_file_accepts_the_old_prefix(self):
        buf = io.StringIO()
        with redirect_stderr(buf):
            parsed = parse_env("LOCALDESK_E2E=1\nPOSTGRES_USER=localdesk\n")
        self.assertEqual(parsed["WINGMAN_E2E"], "1")
        self.assertNotIn("LOCALDESK_E2E", parsed)
        self.assertEqual(parsed["POSTGRES_USER"], "localdesk")
        self.assertIn("LOCALDESK_E2E", buf.getvalue())
        self.assertNotIn("super-secret-value", buf.getvalue())

    def test_skipped_branding_defaults_to_wingman(self):
        record, files = accept_answers(None, "Library")
        self.assertEqual(files, {})
        self.assertEqual(record["organization_name"], "Library")
        self.assertEqual(record["assistant_name"], "Wingman")
        plain = defaults("")
        self.assertEqual(plain["assistant_name"], "Wingman")
        self.assertEqual(plain["organization_name"], "Wingman")

    def test_legacy_role_groups_still_authorize(self):
        self.assertIn(ADMIN_GROUP, expand_groups(["LocalDesk-Admins"]))
        self.assertTrue(in_group(["LocalDesk-Users"], "Wingman-Users"))
        self.assertTrue(
            knowledge_allowed(
                {"knowledge": {"Staff": {"allow_groups": ["Wingman-Users"], "deny_groups": []}}},
                "Staff",
                ["LocalDesk-Users"],
            )
        )
        self.assertEqual(offboard_reason({"groups": ["LocalDesk-Users"]}, "Wingman-Users"), "")
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agent = AdminAgent(root / "state", root / "data", root / "install")
            agent._write_sessions(
                {
                    "sid": {
                        "upn": "ada@example.edu",
                        "groups": ["LocalDesk-Admins"],
                        "mfa": True,
                        "expires": "2999-01-01T00:00:00Z",
                    }
                }
            )
            self.assertEqual(agent._actor("sid"), "ada@example.edu")
            agent._allow("sid", "health")
            who = agent.auth_who({}, "ada@example.edu")
            self.assertIn("Wingman-Admins", who["groups"])
            self.assertIn("LocalDesk-Admins", who["groups"])

    def test_new_install_keeps_directory_admin_role_and_postgres_name(self):
        answers = normalize(
            {"org_name": "Library", "admin_email": "admin@example.edu", "auth": "later", "groups": ["staff"]}
        )
        env = build_env(answers, load_versions(ROOT / "VERSIONS"), {})
        self.assertIn("Wingman-Admins", env["OAUTH_ADMIN_ROLES"])
        self.assertIn("LocalDesk-Admins", env["OAUTH_ADMIN_ROLES"])
        self.assertEqual(env["POSTGRES_USER"], "localdesk")
        self.assertEqual(env["POSTGRES_DB"], "localdesk")
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertTrue(compose.startswith("name: localdesk\n"))
        self.assertNotIn("--project-name", compose)

    def test_package_replaces_localdesk_and_the_alias_prints_a_notice(self):
        script = (ROOT / "packaging" / "build-deb.sh").read_text()
        self.assertIn("Package: wingman", script)
        self.assertIn("Replaces: localdesk", script)
        self.assertIn("Conflicts: localdesk", script)
        self.assertIn("Provides: localdesk", script)
        self.assertIn("wingman_${DEB_VERSION}_${ARCH}.deb", script)
        self.assertIn("+git", script)
        self.assertIn("Homepage: https://github.com/MontarxDev/wingman", script)
        self.assertIn("Vcs-Git: https://github.com/MontarxDev/wingman.git", script)
        self.assertIn("Vcs-Browser: https://github.com/MontarxDev/wingman", script)
        install = (ROOT / "install.sh").read_text()
        readme = (ROOT / "README.md").read_text()
        self.assertIn("https://github.com/MontarxDev/wingman.git", install)
        self.assertNotIn("localdesk-ai", install)
        self.assertIn(
            "https://raw.githubusercontent.com/MontarxDev/wingman/main/install.sh",
            readme,
        )
        self.assertNotIn("localdesk-ai", readme)
        decisions = (ROOT / "docs" / "reuse-decisions.md").read_text()
        matrix = (ROOT / "docs" / "control-matrix.md").read_text()
        self.assertIn("https://github.com/MontarxDev/wingman", decisions)
        self.assertIn("https://github.com/MontarxDev/wingman", matrix)
        env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/tmp")}
        alias = subprocess.run(
            ["bash", str(ROOT / "bin" / "localdesk")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertIn("the localdesk command is now wingman.", alias.stderr)
        direct = subprocess.run(
            ["bash", str(ROOT / "bin" / "wingman")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertNotIn("the localdesk command is now wingman.", direct.stderr)
        self.assertNotEqual(alias.returncode, 127)
        mode = (ROOT / "bin" / "wingman").stat().st_mode
        self.assertTrue(mode & stat.S_IXUSR)


if __name__ == "__main__":
    unittest.main()
