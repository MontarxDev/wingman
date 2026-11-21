"""Sign-in, role swap, wizard preview, and the security review of 611faa1."""

import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lib.models import (
    ROLES,
    DigestError,
    Gpu,
    Hardware,
    alias_for,
    filter_picker,
    find_candidate,
    plan_install,
    published_chat_aliases,
    role_preview,
    us_company,
    verify_ollama_manifest,
)

ROOT = Path(__file__).resolve().parents[1]


def hw(ram, cores, disk, gpus=()):
    return Hardware(ram, cores, disk, gpus)


def _proxy():
    spec = importlib.util.spec_from_file_location("ollama_proxy_live", ROOT / "compose" / "ollama_proxy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProxyAllowlistTests(unittest.TestCase):
    def test_encoded_paths_and_odd_forms_stay_closed(self):
        proxy = _proxy()
        closed = (
            "/api%2Fpull",
            "/api/%70ull",
            "/api%2fpush",
            "/api%2Fcreate",
            "/api%2Fdelete",
            "/api/pull",
            "/api/push",
            "/api/create",
            "/api/delete",
            "/api/copy",
            "/api/blobs/sha256:abc",
            "/api/../api/pull",
            "/api/foo/../../api/push",
            "/API/PULL",
            "/api\\pull",
            "/api/chat/../pull",
        )
        for path in closed:
            self.assertTrue(proxy.blocked(path), path)
        opened = (
            "/api/chat",
            "/API/CHAT",
            "/api/./chat",
            "/api//chat",
            "/api/chat/",
            "/api/generate",
            "/api/embed",
            "/api/embeddings",
            "/api/tags",
            "/api/show",
            "/api/ps",
            "/api/version",
            "/v1/chat/completions",
            "/v1/completions",
            "/v1/embeddings",
            "/v1/models",
            "/v1/models?limit=1",
        )
        for path in opened:
            self.assertFalse(proxy.blocked(path), path)

    def test_a_rewritten_env_file_changes_the_alias_without_restarting(self):
        proxy = _proxy()
        body = json.dumps({"model": "wingman-fast"}).encode()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ollama-proxy.env"
            path.write_text("WINGMAN_ALIAS_FAST=wingman-fast\nWINGMAN_ROLE_FAST=llama3.2:1b\n")
            with patch.dict(os.environ, {"WINGMAN_PROXY_ENV": str(path), "WINGMAN_ROLE_FAST": "granite3.1-moe:1b", "WINGMAN_ALIAS_FAST": "wingman-fast"}):
                moved = json.loads(proxy.adjust_body("/api/chat", body))
        self.assertEqual(moved["model"], "llama3.2:1b")


class InUsePullTests(unittest.TestCase):
    def test_a_live_tag_is_checked_and_not_pulled(self):
        from lib import cli

        calls = []

        def run(argv, **kwargs):
            del kwargs
            calls.append(list(argv))
            raise AssertionError("pull wrote a new digest")

        def verify(env, log, model, remove_on_failure=True):
            del env, log
            calls.append(("verify", model, remove_on_failure))

        env = {
            "WINGMAN_US_ONLY": "0",
            "WINGMAN_MODEL": "gemma2:2b",
            "WINGMAN_ROLE_MAIN": "gemma2:2b",
        }
        with patch.object(cli.subprocess, "run", run), patch.object(cli.setup, "_verify_ollama_model", verify):
            pulled = cli.fetch_role_model(env, "gemma2:2b", Path("/tmp/wingman-env"))
        self.assertEqual(pulled, "gemma2:2b")
        self.assertEqual(calls, [("verify", "gemma2:2b", False)])


class ManifestLayerTests(unittest.TestCase):
    def test_unknown_layers_and_an_unpinned_projector_are_refused(self):
        item = find_candidate("llama3.2-vision:11b")
        template = dict(item.files)["ollama-template"]
        model = dict(item.files)["ollama-model"]
        good = {
            "layers": [
                {"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + model},
                {"mediaType": "application/vnd.ollama.image.template", "digest": "sha256:" + template},
                {"mediaType": "application/vnd.ollama.image.license", "digest": "sha256:" + "ab" * 32},
            ]
        }
        verify_ollama_manifest(item, good, model)
        adapter = {
            "layers": good["layers"]
            + [{"mediaType": "application/vnd.ollama.image.adapter", "digest": "sha256:" + "cd" * 32}]
        }
        with self.assertRaises(DigestError) as refused:
            verify_ollama_manifest(item, adapter, model)
        self.assertIn("not allowed", str(refused.exception))
        projector = {
            "layers": good["layers"]
            + [{"mediaType": "application/vnd.ollama.image.projector", "digest": "sha256:" + "ef" * 32}]
        }
        with self.assertRaises(DigestError) as missing:
            verify_ollama_manifest(item, projector, model)
        self.assertIn("projector", str(missing.exception))


class InstallVerifyTests(unittest.TestCase):
    def test_models_install_checks_the_pulled_tag(self):
        from lib import cli

        seen = []

        def run(argv, **kwargs):
            del kwargs
            return subprocess.CompletedProcess(argv, 0)

        def verify(env, log, model, remove_on_failure=True):
            del env, log, remove_on_failure
            seen.append(model)

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WINGMAN_US_ONLY=0\n")
            original = cli.setup.STATE
            cli.setup.STATE = state
            try:
                with patch.object(cli.subprocess, "run", run), patch.object(cli.setup, "_verify_ollama_model", verify), patch.object(
                    cli.os, "geteuid", lambda: 0
                ):
                    cli.cmd_models_install(type("A", (), {"name": "nomic-embed-text", "engine": "ollama", "snapshot": ""})())
            finally:
                cli.setup.STATE = original
        self.assertEqual(seen, ["nomic-embed-text:v1.5"])


class NetworkSplitTests(unittest.TestCase):
    def test_only_the_proxy_shares_ollama_network(self):
        text = (ROOT / "compose" / "docker-compose.yml").read_text()
        ollama = text.split("image: ${OLLAMA_IMAGE}", 1)[1].split("  ollama-proxy:", 1)[0]
        proxy = text.split("  ollama-proxy:\n", 1)[1].split("  open-webui:", 1)[0]
        self.assertIn("ollama_net", ollama)
        self.assertNotIn("private", ollama.split("networks:", 1)[1].split("\n", 1)[0])
        self.assertIn("ollama_net", proxy)
        self.assertIn("private", proxy)
        for service in ("db:", "docling:", "terminal-bridge:", "ms365:", "vllm:"):
            block = text.split("  " + service + "\n", 1)[1]
            networks = block.split("networks:", 1)[1].split("\n", 1)[0]
            self.assertNotIn("ollama_net", networks, service)


class PrivateEnvWriteTests(unittest.TestCase):
    def test_service_env_is_created_mode_600(self):
        from lib.env_scope import write_service_envs

        previous = os.umask(0)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                write_service_envs({"WINGMAN_ALIAS_FAST": "wingman-fast", "WINGMAN_ROLE_FAST": "llama3.2:1b"}, Path(tmp))
                mode = (Path(tmp) / "ollama-proxy").stat().st_mode & 0o777
        finally:
            os.umask(previous)
        self.assertEqual(mode, 0o600)
        self.assertIn("O_NOFOLLOW", (ROOT / "lib" / "env_scope.py").read_text())
        self.assertEqual(stat.S_IMODE(mode), 0o600)


class RoleSwapTests(unittest.TestCase):
    def test_the_agent_downloads_before_it_saves_and_a_failure_leaves_the_role(self):
        from lib.admin.agent import AdminAgent

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_ROLE_FAST=granite3.1-moe:1b\nWINGMAN_ENGINE=ollama\n")
            def runner(argv, **kwargs):
                del kwargs
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", runner=runner, execute=True)
            agent.webui = type("C", (), {"request": lambda *args, **kwargs: {}})()
            agent.model_group_ids = ["g-staff"]

            def fail(env, model_id, env_path):
                del env, model_id, env_path
                raise RuntimeError("hash did not match")

            with patch("lib.cli.fetch_role_model", fail):
                with self.assertRaises(Exception) as caught:
                    agent.models_set_role({"role": "fast", "name": "llama3.2:1b", "confirm": "llama3.2:1b"}, "admin@example.edu")
            self.assertIn("was not saved", str(caught.exception))
            self.assertIn("granite3.1-moe:1b", (state / "env").read_text())
            self.assertNotIn("llama3.2:1b", (state / "env").read_text())

            order = []

            def fetch(env, model_id, env_path):
                del env
                order.append(("fetch", model_id, "llama3.2:1b" in env_path.read_text()))
                return model_id

            with patch("lib.cli.fetch_role_model", fetch):
                result = agent.models_set_role({"role": "fast", "name": "llama3.2:1b", "confirm": "llama3.2:1b"}, "admin@example.edu")
            self.assertEqual(order, [("fetch", "llama3.2:1b", False)])
            self.assertEqual(result["alias"], "wingman-fast")
            self.assertIn("WINGMAN_ROLE_FAST=llama3.2:1b", (state / "env").read_text())
            proxy_env = (state / "env.d" / "ollama-proxy").read_text()
            self.assertIn("WINGMAN_ROLE_FAST=llama3.2:1b", proxy_env)

    def test_a_wrong_type_is_refused_before_confirm(self):
        from lib.admin.agent import AgentError, AdminAgent

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "env").write_text("WINGMAN_US_ONLY=yes\n")
            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", execute=False)
            status = agent.models_status({}, "admin@example.edu")
            self.assertTrue(status["us_only"])
            self.assertTrue(all(row["id"] != "qwen2.5:7b" for row in status["options"]))
            fast = [row for row in status["options"] if "fast" in row["roles"] and row["fits"]]
            self.assertTrue(fast)
            self.assertTrue(any(row["id"] == "granite3.1-moe:1b" for row in fast))
            with self.assertRaises(AgentError) as caught:
                agent.models_set_role({"role": "embed", "name": "llama3.1:8b"}, "admin@example.edu")
            self.assertIn("not offered for the embed role", str(caught.exception))
            self.assertNotIn("Type ", str(caught.exception))
            library = agent.models_library({}, "admin@example.edu")
            self.assertTrue(library["models"])
            self.assertTrue(all(row["us_company"] for row in library["models"]))


class PreviewTests(unittest.TestCase):
    def test_no_preset_prefers_a_us_model_and_the_preview_matches_the_plan(self):
        boxes = (
            (hw(6, 2, 40, ()), {"engine": "ollama", "us_only": True, "concurrent_users": 1}),
            (hw(64, 16, 400, (Gpu("RTX 4090", 24, 8.9),)), {"engine": "ollama", "us_only": False, "concurrent_users": 1}),
        )
        for hardware, answers in boxes:
            plan = plan_install(hardware, answers)
            preview = role_preview(hardware, answers)
            self.assertEqual([row["model"] for row in preview], [plan["role_map"][role] for role in ROLES])
            for row in preview:
                if not row["model"]:
                    continue
                self.assertTrue(row["maker"], row)
                self.assertTrue(row["country"], row)
                item = find_candidate(row["model"])
                if item.hq_country != "US":
                    self.assertEqual(row["origin"], f"Made in {row['country']}")
                else:
                    self.assertEqual(row["origin"], "")
            main = find_candidate(plan["model"])
            self.assertTrue(us_company(main), plan["model"])
        small = plan_install(hw(32, 8, 200, ()), {"engine": "ollama", "us_only": False})
        vision = find_candidate(small["role_map"]["vision"])
        self.assertEqual(vision.hq_country, "CN")
        shown = next(row for row in role_preview(hw(32, 8, 200, ()), {"engine": "ollama", "us_only": False}) if row["role"] == "vision")
        self.assertEqual(shown["origin"], "Made in China")
        page = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn("/api/role-preview", page)
        self.assertIn("Finance turned this on", page)
        self.assertNotIn("ROLE_MAPS", page)


class PickerTests(unittest.TestCase):
    def test_a_non_admin_sees_only_the_chat_aliases_that_are_set(self):
        env = {
            "WINGMAN_ROLE_MAIN": "llama3.1:8b",
            "WINGMAN_ROLE_FAST": "granite3.1-moe:1b",
            "WINGMAN_ROLE_TASK": "",
            "WINGMAN_ROLE_EMBED": "nomic-embed-text",
        }
        published = published_chat_aliases(env)
        self.assertEqual(published, ["wingman-main", "wingman-fast"])
        payload = {
            "data": [
                {"id": "wingman-main"},
                {"id": "wingman-fast"},
                {"id": "wingman-task"},
                {"id": "llama3.1:8b"},
                {"id": "nomic-embed-text"},
                {"id": alias_for("embed")},
                {"id": alias_for("guard")},
            ]
        }
        hidden = filter_picker(payload, admin=False, published=published)
        self.assertEqual([row["id"] for row in hidden["data"]], ["wingman-main", "wingman-fast"])
        shown = filter_picker(payload, admin=True, published=published)
        self.assertEqual(len(shown["data"]), len(payload["data"]))


class AddUserTests(unittest.TestCase):
    def test_add_user_reuses_the_admin_step_and_enrolls_an_authenticator(self):
        from lib import cli

        seen = {}

        class Fake:
            def __init__(self, base_url, email, password, token_path=None, headers=None):
                del base_url, email, password, token_path
                seen["headers"] = headers

            def signin(self):
                return {}

            def request(self, method, path, payload=None):
                seen.setdefault("calls", []).append((method, path, payload))
                if path.endswith("/add"):
                    return {"id": "user-1", "role": "pending", "email": payload["email"], "name": payload["name"]}
                return {}

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WEBUI_ADMIN_EMAIL=admin@example.edu\nWEBUI_ADMIN_PASSWORD=secret\n")
            original = cli.setup.STATE
            cli.setup.STATE = state
            try:
                with patch.object(cli, "WebUI", Fake), patch.object(cli, "join_default_chat_group", lambda *args: "staff"):
                    cli.cmd_add_user(type("A", (), {"name": "Ada", "email": "ada@example.edu"})())
                self.assertEqual(seen["headers"], {"X-Wingman-Setup": "1"})
                update = [row for row in seen["calls"] if row[1].endswith("/update")]
                self.assertEqual(update[0][2]["role"], "user")
                secret = (state / "secrets" / "totp" / "ada@example.edu").read_text().strip()
                self.assertTrue(secret)
            finally:
                cli.setup.STATE = original


class SignInReasonTests(unittest.TestCase):
    def test_the_gate_names_the_reason_and_a_local_admin_may_reuse_the_code(self):
        from datetime import datetime, timezone

        from lib.chatgate import BAD_CODE, NEED_CODE, PASSWORD_REJECTED, Gate
        from lib.retrieval import enroll_totp
        from lib.security.controls import totp_code

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secrets = root / "secrets"
            secrets.mkdir()
            (root / "access.yaml").write_text("groups: [staff]\n")
            (root / "retrieval-catalog.json").write_text("{}\n")
            (root / "membership.json").write_text("{}\n")
            moment = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
            gate = Gate(
                upstream="http://127.0.0.1:9",
                policy_path=root / "access.yaml",
                catalog_path=root / "retrieval-catalog.json",
                membership_path=root / "membership.json",
                secrets_dir=secrets,
                admin_email="admin@example.edu",
                clock=lambda: moment,
            )
            missing = gate._signin(b'{"email":"ada@example.edu","password":"secret"}', {}, "10.1.1.1")
            self.assertEqual(missing[0], 401)
            self.assertIn("authenticator code is required", missing[2].decode())
            self.assertIn(NEED_CODE, missing[2].decode())
            secret = enroll_totp(secrets, "ada@example.edu")
            code = totp_code(secret, int(moment.timestamp()))
            rejected = gate._signin(
                json.dumps({"email": "ada@example.edu", "password": "secret", "totp": "000000"}).encode(),
                {},
                "10.1.1.1",
            )
            self.assertIn(BAD_CODE, rejected[2].decode())
            self.assertIn("authenticator code was rejected", rejected[2].decode())

            def proxy(method, path, headers, body, token=""):
                del method, headers, token
                self.assertNotIn(b"totp", body)
                return 401, [], b'{"detail":"pending"}'

            gate._proxy = proxy
            upstream = gate._signin(
                json.dumps({"email": "ada@example.edu", "password": "secret", "totp": code}).encode(),
                {},
                "10.1.1.1",
            )
            self.assertIn(PASSWORD_REJECTED, upstream[2].decode())
            self.assertIn("pending", upstream[2].decode())

            admin_secret = enroll_totp(secrets, "admin@example.edu")
            admin_code = totp_code(admin_secret, int(moment.timestamp()))
            body = json.dumps({"email": "admin@example.edu", "password": "secret", "totp": admin_code}).encode()

            def ok(method, path, headers, body, token=""):
                del method, path, headers, body, token
                return 200, [], b'{"token":"abc","email":"admin@example.edu","role":"admin"}'

            gate._proxy = ok
            first = gate._signin(body, {}, "127.0.0.1")
            self.assertEqual(first[0], 200, first[2])
            again = gate._signin(body, {"X-Wingman-Setup": "1"}, "127.0.0.1")
            self.assertEqual(again[0], 200, again[2])
            remote = gate._signin(body, {"X-Wingman-Setup": "1"}, "10.9.9.9")
            self.assertEqual(remote[0], 401)
