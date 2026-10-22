import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.render_env import SECRET_KEYS, build_env, format_env, load_versions, parse_env, quote_env
from lib.setup import assert_groups_private, normalize

ROOT = Path(__file__).resolve().parents[1]


def versions():
    return load_versions(ROOT / "VERSIONS")


class RenderEnvTests(unittest.TestCase):
    def setUp(self):
        os.environ.pop("LOCALDESK_E2E", None)
        os.environ.pop("LOCALDESK_SKIP_FIREWALL", None)

    def test_quote_roundtrip_keeps_json(self):
        payload = json.dumps({"key": 'say "hello"', "dollar": "a$b"}, separators=(",", ":"))
        self.assertEqual(parse_env(f"VALUE={quote_env(payload)}\n")["VALUE"], payload)
        rendered = format_env({"B": "two", "A": payload})
        self.assertEqual(parse_env(rendered), {"A": payload, "B": "two"})

    def test_later_and_local_keep_signup_closed(self):
        answers = normalize(
            {"org_name": "Library", "admin_email": "admin@example.edu", "auth": "later", "groups": ["staff"]}
        )
        env = build_env(answers, versions(), {})
        self.assertEqual(env["LOCALDESK_AUTH"], "local")
        self.assertEqual(env["ENABLE_SIGNUP"], "false")
        self.assertEqual(env["ENABLE_OAUTH_SIGNUP"], "false")
        self.assertEqual(env["ENABLE_LDAP"], "false")
        self.assertEqual(env["ENABLE_ADMIN_CHAT_ACCESS"], "false")
        self.assertEqual(env["USER_PERMISSIONS_CHAT_SHARE"], "false")
        self.assertEqual(env["BYPASS_RETRIEVAL_ACCESS_CONTROL"], "false")
        self.assertNotIn("MS365_MCP_OAUTH_TOKEN", env)
        self.assertEqual(json.loads(env["TOOL_SERVER_CONNECTIONS"]), [])
        terminal = json.loads(env["TERMINAL_SERVER_CONNECTIONS"])
        self.assertEqual(terminal[0]["config"]["access_grants"], [])
        self.assertEqual(terminal[0]["url"], "http://code-runner:8000")

    def test_entra_syncs_groups_and_does_not_share_by_default(self):
        tenant = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        answers = normalize(
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "entra",
                "groups": ["Admissions"],
                "entra_tenant_id": tenant,
                "entra_client_id": "11111111-1111-1111-1111-111111111111",
                "entra_client_secret": "secret-value",
                "webui_url": "https://assistant.example.edu",
            }
        )
        env = build_env(answers, versions(), {})
        self.assertEqual(env["ENABLE_SIGNUP"], "false")
        self.assertEqual(env["ENABLE_OAUTH_SIGNUP"], "true")
        self.assertEqual(env["ENABLE_OAUTH_GROUP_MANAGEMENT"], "true")
        self.assertEqual(env["ENABLE_OAUTH_GROUP_CREATION"], "true")
        self.assertEqual(env["OAUTH_GROUP_CLAIM"], "groups")
        self.assertEqual(env["OAUTH_GROUP_DEFAULT_SHARE"], "false")
        self.assertEqual(env["OAUTH_MERGE_ACCOUNTS_BY_EMAIL"], "false")
        self.assertIn(tenant, env["OPENID_PROVIDER_URL"])
        self.assertEqual(env["MICROSOFT_REDIRECT_URI"], "https://assistant.example.edu/oauth/microsoft/callback")
        self.assertEqual(env["MICROSOFT_CLIENT_SECRET"], "secret-value")

    def test_ldap_uses_ldaps_port(self):
        answers = normalize(
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "ldap",
                "groups": ["staff"],
                "ldap_host": "dc.example.edu",
                "ldap_port": "636",
                "ldap_use_tls": True,
                "ldap_bind_dn": "CN=localdesk,DC=example,DC=edu",
                "ldap_bind_password": "bind-secret",
                "ldap_search_base": "OU=Staff,DC=example,DC=edu",
                "ldap_ca_cert": "/etc/localdesk/ldap-ca.crt",
            }
        )
        env = build_env(answers, versions(), {})
        self.assertEqual(env["ENABLE_LDAP"], "true")
        self.assertEqual(env["LDAP_USE_TLS"], "true")
        self.assertEqual(env["LDAP_SERVER_PORT"], "636")
        self.assertEqual(env["LDAP_ATTRIBUTE_FOR_USERNAME"], "sAMAccountName")
        self.assertEqual(env["LDAP_ATTRIBUTE_FOR_GROUPS"], "memberOf")
        self.assertEqual(env["ENABLE_LDAP_GROUP_MANAGEMENT"], "true")
        self.assertEqual(env["LDAP_APP_PASSWORD"], "bind-secret")

    def test_m365_is_per_user_and_read_only(self):
        answers = normalize(
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "entra",
                "groups": ["staff"],
                "m365": True,
                "ms365_client_id": "22222222-2222-2222-2222-222222222222",
                "ms365_tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47",
                "ms365_client_secret": "ms-secret",
                "entra_tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47",
                "entra_client_id": "11111111-1111-1111-1111-111111111111",
                "webui_url": "https://assistant.example.edu",
            }
        )
        env = build_env(answers, versions(), {})
        self.assertNotIn("MS365_MCP_OAUTH_TOKEN", env)
        self.assertIn("Mail.Read", env["MS365_SCOPES"])
        self.assertNotIn("Mail.ReadWrite", env["MS365_SCOPES"])
        tool = json.loads(env["TOOL_SERVER_CONNECTIONS"])[0]
        self.assertEqual(tool["auth_type"], "oauth_2.1_static")
        self.assertEqual(tool["key"], "")
        self.assertEqual(tool["config"]["access_grants"], [])
        self.assertIn("work or school", tool["info"]["description"])
        self.assertIn("Personal Outlook.com is not supported", tool["info"]["description"])
        self.assertEqual(json.loads(env["DEFAULT_MODEL_PARAMS"])["function_calling"], "native")
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertIn("Personal Outlook.com is not supported", compose)
        self.assertIn("--read-only", compose)
        self.assertNotIn("MS365_MCP_OAUTH_TOKEN", compose)

    def test_stack_does_not_publish_the_wizard_or_vite_port(self):
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertNotIn("8787", compose)
        self.assertNotIn("5173", compose)
        self.assertNotIn("8790", compose)
        self.assertIn('PORT: "8080"', compose)
        self.assertIn('"80:80"', compose)
        self.assertIn('"443:443"', compose)
        self.assertIn('"127.0.0.1:5678:5678"', compose)

    def test_public_groups_need_an_explicit_opt_in(self):
        answers = normalize(
            {
                "org_name": "Library",
                "admin_email": "admin@example.edu",
                "auth": "later",
                "groups": ["staff"],
                "public_groups": ["staff"],
            }
        )
        env = build_env(answers, versions(), {})
        with self.assertRaises(ValueError):
            assert_groups_private(answers, env)
        answers["allow_public"] = True
        assert_groups_private(answers, env)

    def test_wizard_payload_and_config_file_render_the_same_settings(self):
        wizard = {
            "org_name": "Example University",
            "admin_email": "admin@example.edu",
            "auth": "later",
            "model": "qwen2.5:0.5b",
            "groups": ["staff", "finance"],
            "addons": [],
            "m365": False,
        }
        config = json.loads((ROOT / "examples" / "answers.example.json").read_text())
        config["groups"] = ["staff", "finance"]
        existing = {key: "a" * 64 for key in SECRET_KEYS}
        left = build_env(normalize(wizard), versions(), existing)
        right = build_env(normalize(config), versions(), existing)
        self.assertEqual(left, right)

    def test_unsafe_group_names_are_rejected(self):
        with self.assertRaises(ValueError):
            normalize({"admin_email": "a@b.co", "groups": ["../etc"]})
        with self.assertRaises(ValueError):
            normalize({"admin_email": "a@b.co", "groups": ["staff/secret"]})

    def test_rerun_keeps_generated_secrets(self):
        answers = normalize(
            {"org_name": "Library", "admin_email": "admin@example.edu", "auth": "later", "groups": ["staff"]}
        )
        first = build_env(answers, versions(), {})
        second = build_env(answers, versions(), first)
        for key in SECRET_KEYS:
            self.assertEqual(first[key], second[key])
            self.assertNotEqual(first[key], "")


if __name__ == "__main__":
    unittest.main()
