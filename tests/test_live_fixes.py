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
            "/api/./chat",
            "/api//chat",
            "/api/chat/../chat",
        )
        for path in closed:
            self.assertTrue(proxy.blocked(path), path)
        opened = (
            "/api/chat",
            "/API/CHAT",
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
        self.assertEqual(proxy.upstream_path("/API/CHAT"), "/api/chat")
        self.assertEqual(proxy.upstream_path("/api/chat/"), "/api/chat")
        self.assertEqual(proxy.upstream_path("/v1/models?limit=1"), "/v1/models?limit=1")
        self.assertIsNone(proxy.upstream_path("/api/./chat"))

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
        pins = dict(item.files)
        model = pins["ollama-model"]
        layers = [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + model}]
        for name, media in (
            ("ollama-template", "application/vnd.ollama.image.template"),
            ("ollama-system", "application/vnd.ollama.image.system"),
            ("ollama-params", "application/vnd.ollama.image.params"),
        ):
            if name in pins:
                layers.append({"mediaType": media, "digest": "sha256:" + pins[name]})
        layers.append({"mediaType": "application/vnd.ollama.image.license", "digest": "sha256:" + "ab" * 32})
        good = {"layers": layers}
        verify_ollama_manifest(item, good, model)
        adapter = {
            "layers": good["layers"]
            + [{"mediaType": "application/vnd.ollama.image.adapter", "digest": "sha256:" + "cd" * 32}]
        }
        with self.assertRaises(DigestError) as refused:
            verify_ollama_manifest(item, adapter, model)
        self.assertIn("adapter", str(refused.exception))
        self.assertIn("no pin", str(refused.exception))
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
            (state / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_OLLAMA_PULL=1\n")
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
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
        self.assertIn("ipv4_address: 172.30.81.10", ollama)
        self.assertIn("OLLAMA_HOST: 172.30.81.10:11434", ollama)
        self.assertNotIn("0.0.0.0:11434", ollama)
        self.assertIn("egress:", ollama)
        self.assertIn("<<: *model-proxy", ollama)
        self.assertIn("HTTPS_PROXY: http://172.30.80.1:15080", text)
        listen = [line for line in ollama.splitlines() if "OLLAMA_HOST:" in line][0].split(":", 1)[1].strip()
        listen = listen.rsplit(":", 1)[0]
        anchor = text.split("x-model-proxy:", 1)[1].split("x-lockdown:", 1)[0]

        def names(block, key):
            for line in block.splitlines():
                stripped = line.strip()
                if stripped.startswith(key + ":"):
                    return [part.strip() for part in stripped.split(":", 1)[1].split(",") if part.strip()]
            return None

        for key in ("NO_PROXY", "no_proxy"):
            listed = names(ollama, key)
            if listed is None and "<<: *model-proxy" in ollama:
                listed = names(anchor, key)
            self.assertIn(listen, listed or [], key)
        self.assertIn("WINGMAN_OLLAMA_UPSTREAM: http://172.30.81.10:11434", proxy)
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
            (state / "env").write_text(
                "WINGMAN_US_ONLY=0\nWINGMAN_OLLAMA_PULL=1\nWINGMAN_ROLE_FAST=granite3.1-moe:1b\nWINGMAN_ENGINE=ollama\n"
            )
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
            def runner(argv, **kwargs):
                del kwargs
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", runner=runner, execute=True)
            class Chat:
                def signin(self):
                    order.append("refresh-signin")
                    return {}

                def request(self, method, path, payload=None, **kwargs):
                    del payload, kwargs
                    order.append((method, path))
                    return {}

            agent.webui = Chat()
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
            self.assertEqual(order[0], ("fetch", "llama3.2:1b", False))
            self.assertIn(("GET", "/api/models"), order)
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
        wider = dict(env)
        wider["WINGMAN_ROLE_VISION"] = "llama3.2-vision:11b"
        wider["WINGMAN_ROLE_CODE"] = "granite-code:3b"
        wider["WINGMAN_ROLE_HELP"] = "phi3.5:3.8b"
        published = published_chat_aliases(wider)
        self.assertEqual(
            published,
            ["wingman-main", "wingman-fast", "wingman-vision", "wingman-code", "wingman-help"],
        )
        payload = {
            "data": [
                {"id": "wingman-main"},
                {"id": "wingman-fast"},
                {"id": "wingman-task"},
                {"id": "wingman-vision"},
                {"id": "wingman-code"},
                {"id": "wingman-help"},
                {"id": "llama3.1:8b"},
                {"id": "nomic-embed-text"},
                {"id": alias_for("embed")},
                {"id": alias_for("guard")},
            ]
        }
        hidden = filter_picker(payload, admin=False, published=published)
        self.assertEqual(
            [row["id"] for row in hidden["data"]],
            ["wingman-main", "wingman-fast", "wingman-vision", "wingman-code", "wingman-help"],
        )
        shown = filter_picker(payload, admin=True, published=published)
        self.assertEqual(len(shown["data"]), len(payload["data"]))


class AddUserTests(unittest.TestCase):
    def test_add_user_enrolls_an_authenticator_and_forces_the_user_role(self):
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
                    return {"id": "user-1", "role": "admin", "email": payload["email"], "name": payload["name"]}
                return {}

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WEBUI_ADMIN_EMAIL=admin@example.edu\nWEBUI_ADMIN_PASSWORD=secret\n")
            original = cli.setup.STATE
            cli.setup.STATE = state
            previous = os.umask(0)
            try:
                with patch.object(cli, "WebUI", Fake), patch.object(cli, "join_default_chat_group", lambda *args: "staff"):
                    cli.cmd_add_user(type("A", (), {"name": "Ada", "email": "ada@example.edu"})())
                self.assertFalse(seen["headers"])
                update = [row for row in seen["calls"] if str(row[1]).endswith("/update")]
                self.assertEqual(update[0][2]["role"], "user")
                secret_path = state / "secrets" / "totp" / "ada@example.edu"
                self.assertTrue(secret_path.read_text().strip())
                self.assertEqual(secret_path.stat().st_mode & 0o777, 0o600)
            finally:
                os.umask(previous)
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
            self.assertEqual(again[0], 401, again[2])
            self.assertIn(BAD_CODE, again[2].decode())
        source = (ROOT / "lib" / "chatgate.py").read_text()
        self.assertNotIn("The installer sends X-Wingman-Setup", source)


class SameStepSignInTests(unittest.TestCase):
    def test_two_sign_ins_in_the_same_step_both_succeed(self):
        from lib.webui import WebUI, WebUIError

        clock = {"now": 1_700_000_010.0}
        sent = []

        def request(self, method, path, payload=None, **kwargs):
            del method, kwargs
            sent.append((payload or {}).get("totp"))
            if len(sent) == 2:
                raise WebUIError(
                    401,
                    '{"detail":"That sign-in was not accepted. The authenticator code was rejected."}',
                    path,
                )
            return {"token": "tok-" + str(len(sent))}

        def sleep(seconds):
            clock["now"] += seconds

        def totp_for(email):
            del email
            return "step-" + str(int(clock["now"]) // 30)

        with (
            patch("lib.webui.time.time", lambda: clock["now"]),
            patch("lib.webui.time.sleep", sleep),
            patch("lib.webui._totp_for", totp_for),
            patch.object(WebUI, "request", request),
        ):
            first = WebUI("http://127.0.0.1", "admin@example.edu", "secret")
            first.signin()
            second = WebUI("http://127.0.0.1", "admin@example.edu", "secret")
            second.signin()
        self.assertEqual(sent[0], sent[1])
        self.assertNotEqual(sent[1], sent[2])
        self.assertEqual(first.token, "tok-1")
        self.assertEqual(second.token, "tok-3")

    def test_a_password_rejection_is_printed_and_not_retried(self):
        from lib import cli
        from lib.webui import WebUIError

        slept = []

        class Fake:
            def __init__(self, *args, **kwargs):
                del args, kwargs

            def signin(self):
                raise WebUIError(
                    401,
                    '{"detail":"That sign-in was not accepted. The email or password was rejected. pending"}',
                    "/api/v1/auths/signin",
                )

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WEBUI_ADMIN_EMAIL=admin@example.edu\nWEBUI_ADMIN_PASSWORD=secret\n")
            original = cli.setup.STATE
            cli.setup.STATE = state
            try:
                from contextlib import redirect_stdout
                from io import StringIO

                buffer = StringIO()
                with patch.object(cli, "WebUI", Fake), patch("lib.webui.time.sleep", lambda seconds: slept.append(seconds)):
                    with redirect_stdout(buffer):
                        with self.assertRaises(SystemExit) as caught:
                            cli.cmd_add_user(type("A", (), {"name": "Ada", "email": "ada@example.edu"})())
            finally:
                cli.setup.STATE = original
        self.assertIn("That sign-in was not accepted. The email or password was rejected. pending", buffer.getvalue())
        self.assertIn("pending", str(caught.exception))
        self.assertEqual(slept, [])


class AddUserRollbackTests(unittest.TestCase):
    def test_a_failed_enroll_removes_the_user_and_the_secret(self):
        from lib import cli
        from lib.retrieval import enroll_totp as real_enroll

        seen = []

        class Fake:
            def __init__(self, *args, **kwargs):
                del args, kwargs

            def signin(self):
                return {}

            def request(self, method, path, payload=None, **kwargs):
                del kwargs
                seen.append((method, path))
                if path.endswith("/add"):
                    return {"id": "user-9", "role": "user", "email": "ada@example.edu", "name": "Ada"}
                return {}

        def boom(secrets, email):
            real_enroll(secrets, email)
            raise OSError("disk full")

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WEBUI_ADMIN_EMAIL=admin@example.edu\nWEBUI_ADMIN_PASSWORD=secret\n")
            original = cli.setup.STATE
            cli.setup.STATE = state
            try:
                with (
                    patch.object(cli, "WebUI", Fake),
                    patch.object(cli, "join_default_chat_group", lambda *args: ""),
                    patch("lib.retrieval.enroll_totp", boom),
                ):
                    with self.assertRaises(OSError):
                        cli.cmd_add_user(type("A", (), {"name": "Ada", "email": "ada@example.edu"})())
            finally:
                cli.setup.STATE = original
            self.assertIn(("DELETE", "/api/v1/users/user-9"), seen)
            self.assertFalse((state / "secrets" / "totp" / "ada@example.edu").exists())

    def test_reset_totp_replaces_the_secret(self):
        from lib import cli
        from lib.retrieval import enroll_totp

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            original = cli.setup.STATE
            cli.setup.STATE = state
            (state / "env").write_text("WEBUI_ADMIN_EMAIL=admin@example.edu\nWEBUI_ADMIN_PASSWORD=secret\n")

            class Listed:
                def __init__(self, *args, **kwargs):
                    del args, kwargs

                def signin(self):
                    return {}

                def request(self, method, path, payload=None, **kwargs):
                    del method, path, payload, kwargs
                    return [{"email": "ada@example.edu", "id": "user-1"}]

            try:
                first = enroll_totp(state / "secrets", "ada@example.edu")
                with patch.object(cli, "WebUI", Listed):
                    cli.cmd_reset_totp(type("A", (), {"email": "ada@example.edu"})())
                second = (state / "secrets" / "totp" / "ada@example.edu").read_text().strip()
            finally:
                cli.setup.STATE = original
        self.assertNotEqual(first, second)
        self.assertTrue(second)

    def test_reset_totp_refuses_the_admin_and_a_missing_account(self):
        from lib import cli

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text(
                "WEBUI_ADMIN_EMAIL=admin@example.edu\nWEBUI_ADMIN_PASSWORD=secret\n"
            )
            original = cli.setup.STATE
            cli.setup.STATE = state
            try:
                with self.assertRaises(SystemExit) as admin_refused:
                    cli.cmd_reset_totp(type("A", (), {"email": "admin@example.edu"})())
                self.assertFalse((state / "secrets" / "totp" / "admin@example.edu").exists())
                self.assertNotEqual(getattr(admin_refused.exception, "code", 1), 0)

                class Empty:
                    def __init__(self, *args, **kwargs):
                        del args, kwargs

                    def signin(self):
                        return {}

                    def request(self, method, path, payload=None, **kwargs):
                        del method, path, payload, kwargs
                        return {"users": []}

                with patch.object(cli, "WebUI", Empty):
                    with self.assertRaises(SystemExit) as missing:
                        cli.cmd_reset_totp(type("A", (), {"email": "nobody@example.edu"})())
                self.assertFalse((state / "secrets" / "totp" / "nobody@example.edu").exists())
                self.assertNotEqual(getattr(missing.exception, "code", 1), 0)
                self.assertIn("nobody@example.edu", str(missing.exception))
            finally:
                cli.setup.STATE = original

    def test_a_rejected_existing_email_keeps_that_users_secret(self):
        from lib import cli
        from lib.retrieval import enroll_totp
        from lib.webui import WebUIError

        seen = []

        class Fake:
            def __init__(self, *args, **kwargs):
                del args, kwargs

            def signin(self):
                return {}

            def request(self, method, path, payload=None, **kwargs):
                del payload, kwargs
                seen.append((method, path))
                if path.endswith("/add"):
                    raise WebUIError(400, '{"detail":"email already taken"}', path)
                return {}

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WEBUI_ADMIN_EMAIL=admin@example.edu\nWEBUI_ADMIN_PASSWORD=secret\n")
            original = cli.setup.STATE
            cli.setup.STATE = state
            try:
                kept = enroll_totp(state / "secrets", "ada@example.edu")
                secret_path = state / "secrets" / "totp" / "ada@example.edu"
                before = secret_path.read_text()
                with patch.object(cli, "WebUI", Fake), patch.object(cli, "join_default_chat_group", lambda *args: ""):
                    with self.assertRaises(SystemExit):
                        cli.cmd_add_user(type("A", (), {"name": "Ada", "email": "ada@example.edu"})())
                self.assertTrue(secret_path.is_file())
                self.assertEqual(secret_path.read_text(), before)
                self.assertEqual(secret_path.read_text().strip(), kept)
                self.assertFalse(any(method == "DELETE" for method, _path in seen))
            finally:
                cli.setup.STATE = original


class GateRoleFileTests(unittest.TestCase):
    def test_a_role_file_changes_the_picker_without_a_restart(self):
        from lib.chatgate import Gate

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "secrets").mkdir()
            (root / "access.yaml").write_text("groups: [staff]\n")
            (root / "retrieval-catalog.json").write_text("{}\n")
            (root / "membership.json").write_text("{}\n")
            gate = Gate(
                upstream="http://127.0.0.1:9",
                policy_path=root / "access.yaml",
                catalog_path=root / "retrieval-catalog.json",
                membership_path=root / "membership.json",
                secrets_dir=root / "secrets",
            )
            gate._chat_admin = lambda email, headers: False
            body = json.dumps(
                {
                    "data": [
                        {"id": "wingman-main"},
                        {"id": "wingman-fast"},
                        {"id": "llama3.2:1b"},
                        {"id": "wingman-embed"},
                    ]
                }
            ).encode()
            env_file = root / "chat-gate.env"
            env_file.write_text("WINGMAN_ROLE_MAIN=llama3.1:8b\nWINGMAN_ROLE_FAST=llama3.2:1b\n")
            with patch.dict(os.environ, {"WINGMAN_GATE_ENV": str(env_file), "WINGMAN_ROLE_FAST": ""}, clear=False):
                shown = json.loads(gate._filter_model_list(body, "ada@example.edu", {}))
                self.assertEqual([row["id"] for row in shown["data"]], ["wingman-main", "wingman-fast"])
                env_file.write_text("WINGMAN_ROLE_MAIN=llama3.1:8b\nWINGMAN_ROLE_FAST=\n")
                cleared = json.loads(gate._filter_model_list(body, "ada@example.edu", {}))
                self.assertEqual([row["id"] for row in cleared["data"]], ["wingman-main"])

    def test_a_readable_role_file_does_not_restore_a_cleared_role(self):
        from lib.chatgate import Gate, _gate_role_env

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "secrets").mkdir()
            (root / "access.yaml").write_text("groups: [staff]\n")
            (root / "retrieval-catalog.json").write_text("{}\n")
            (root / "membership.json").write_text("{}\n")
            gate = Gate(
                upstream="http://127.0.0.1:9",
                policy_path=root / "access.yaml",
                catalog_path=root / "retrieval-catalog.json",
                membership_path=root / "membership.json",
                secrets_dir=root / "secrets",
            )
            gate._chat_admin = lambda email, headers: False
            body = json.dumps({"data": [{"id": "wingman-main"}, {"id": "wingman-fast"}, {"id": "llama3.2:1b"}]}).encode()
            env_file = root / "chat-gate.env"
            env_file.write_text("WINGMAN_ROLE_MAIN=llama3.1:8b\n")
            startup = {
                "WINGMAN_GATE_ENV": str(env_file),
                "WINGMAN_ROLE_MAIN": "old-main",
                "WINGMAN_ROLE_FAST": "llama3.2:1b",
                "WINGMAN_ALIAS_FAST": "wingman-fast",
            }
            with patch.dict(os.environ, startup, clear=False):
                merged = _gate_role_env()
                shown = json.loads(gate._filter_model_list(body, "ada@example.edu", {}))
            self.assertEqual(merged.get("WINGMAN_ROLE_MAIN"), "llama3.1:8b")
            self.assertFalse(str(merged.get("WINGMAN_ROLE_FAST") or "").strip())
            self.assertFalse(str(merged.get("WINGMAN_ALIAS_FAST") or "").strip())
            self.assertEqual([row["id"] for row in shown["data"]], ["wingman-main"])
            missing = root / "missing.env"
            with patch.dict(os.environ, {**startup, "WINGMAN_GATE_ENV": str(missing)}, clear=False):
                fallback = _gate_role_env()
            self.assertEqual(fallback.get("WINGMAN_ROLE_FAST"), "llama3.2:1b")
            broken = root / "broken.env"
            broken.write_bytes(b"\xff\xfe")
            with patch.dict(os.environ, {**startup, "WINGMAN_GATE_ENV": str(broken)}, clear=False):
                decoded = _gate_role_env()
            self.assertEqual(decoded.get("WINGMAN_ROLE_FAST"), "llama3.2:1b")

            def refuse(*args, **kwargs):
                del args, kwargs
                raise ValueError("unreadable")

            with patch.dict(os.environ, startup, clear=False), patch("builtins.open", refuse):
                valued = _gate_role_env()
            self.assertEqual(valued.get("WINGMAN_ROLE_FAST"), "llama3.2:1b")

    def test_chat_admin_cache_expires_and_skips_failures(self):
        from datetime import datetime, timedelta, timezone

        from lib.chatgate import Gate

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "secrets").mkdir()
            moment = {"when": datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)}
            gate = Gate(
                upstream="http://127.0.0.1:9",
                policy_path=root / "access.yaml",
                catalog_path=root / "catalog.json",
                membership_path=root / "membership.json",
                secrets_dir=root / "secrets",
                clock=lambda: moment["when"],
            )
            (root / "access.yaml").write_text("groups: [staff]\n")
            (root / "catalog.json").write_text("{}\n")
            (root / "membership.json").write_text("{}\n")
            calls = {"n": 0}

            def proxy(method, path, headers, body, token=""):
                del method, path, headers, body, token
                calls["n"] += 1
                if calls["n"] == 1:
                    return 500, [], b""
                if calls["n"] == 2:
                    return 200, [], b'{"role":""}'
                return 200, [], b'{"role":"admin"}'

            gate._proxy = proxy
            self.assertFalse(gate._chat_admin("ada@example.edu", {}))
            self.assertFalse(gate._chat_admin("ada@example.edu", {}))
            self.assertEqual(calls["n"], 2)
            self.assertTrue(gate._chat_admin("ada@example.edu", {}))
            self.assertEqual(calls["n"], 3)
            self.assertTrue(gate._chat_admin("ada@example.edu", {}))
            self.assertEqual(calls["n"], 3)
            moment["when"] = moment["when"] + timedelta(seconds=301)
            self.assertTrue(gate._chat_admin("ada@example.edu", {}))
            self.assertEqual(calls["n"], 4)


class ProjectorPinTests(unittest.TestCase):
    def test_a_projector_layer_requires_a_catalog_pin(self):
        from dataclasses import replace

        from lib.models import MODEL_CATALOG

        checked = 0
        for item in MODEL_CATALOG:
            pins = dict(item.files)
            if "ollama-model" not in pins or "ollama-projector" in pins:
                continue
            layers = [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + pins["ollama-model"]}]
            for name, media in (
                ("ollama-template", "application/vnd.ollama.image.template"),
                ("ollama-system", "application/vnd.ollama.image.system"),
                ("ollama-params", "application/vnd.ollama.image.params"),
            ):
                if name in pins:
                    layers.append({"mediaType": media, "digest": "sha256:" + pins[name]})
            layers.append({"mediaType": "application/vnd.ollama.image.projector", "digest": "sha256:" + "cd" * 32})
            with self.assertRaises(DigestError) as caught:
                verify_ollama_manifest(item, {"layers": layers}, pins["ollama-model"])
            self.assertIn("no pin", str(caught.exception), item.id)
            checked += 1
        self.assertGreater(checked, 0)
        sample = find_candidate("qwen2.5:0.5b")
        pins = dict(sample.files)
        digest = "ab" * 32
        layers = [
            {"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + pins["ollama-model"]},
            {"mediaType": "application/vnd.ollama.image.template", "digest": "sha256:" + pins["ollama-template"]},
            {"mediaType": "application/vnd.ollama.image.system", "digest": "sha256:" + pins["ollama-system"]},
            {"mediaType": "application/vnd.ollama.image.projector", "digest": "sha256:" + digest},
        ]
        pinned = replace(sample, files=sample.files + (("ollama-projector", digest),))
        verify_ollama_manifest(pinned, {"layers": layers}, pins["ollama-model"])


class OllamaNetUpgradeTests(unittest.TestCase):
    def _update(self, docker):
        import argparse

        from lib import cli, setup

        calls = []

        def compose(*args):
            calls.append(("compose",) + tuple(args))

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            state.mkdir(exist_ok=True)
            (state / "env").write_text("WINGMAN_ENGINE=ollama\n")
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
            with (
                patch("lib.supply.assert_versions_match_lock"),
                patch("lib.supply.assert_minimums"),
                patch("lib.supply.update_briefing", return_value=""),
                patch("lib.supply.verify_live_digests"),
                patch.object(cli, "cmd_backup"),
                patch.object(setup, "_retire_laya"),
                patch.object(cli, "_compose", side_effect=compose),
                patch.object(setup, "STATE", state),
                patch("lib.setup.subprocess.run", side_effect=docker),
            ):
                cli.cmd_update(argparse.Namespace(yes=True, check=False))
        return calls

    def test_a_wrong_ollama_subnet_is_removed_after_the_stack_stops(self):
        seen = []

        def docker(argv, **kwargs):
            del kwargs
            seen.append(tuple(argv))
            if tuple(argv[:3]) == ("docker", "network", "inspect") and str(argv[-1]).endswith("_ollama_net"):
                payload = [{"Name": argv[-1], "IPAM": {"Config": [{"Subnet": "172.18.0.0/16"}]}}]
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")
            if tuple(argv[:3]) == ("docker", "network", "inspect"):
                payload = [{"Name": argv[-1], "IPAM": {"Config": [{"Subnet": "172.30.80.0/24"}]}}]
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        calls = self._update(docker)
        inspects = [row for row in seen if row[:3] == ("docker", "network", "inspect")]
        removed = [row for row in seen if row[:3] == ("docker", "network", "rm")]
        self.assertEqual(inspects, [("docker", "network", "inspect", "localdesk_ollama_net")])
        self.assertEqual(removed, [("docker", "network", "rm", "localdesk_ollama_net")])
        stop_at = calls.index(("compose", "stop"))
        self.assertLess(stop_at, len(calls))
        self.assertIn(("compose", "pull"), calls)
        self.assertIn(("compose", "up", "-d"), calls)
        self.assertLess(calls.index(("compose", "pull")), calls.index(("compose", "stop")))
        self.assertLess(calls.index(("compose", "stop")), calls.index(("compose", "up", "-d")))

    def test_the_right_subnet_and_other_networks_stay(self):
        seen = []

        def docker(argv, **kwargs):
            del kwargs
            seen.append(tuple(argv))
            if tuple(argv[:3]) == ("docker", "network", "inspect"):
                payload = [{"Name": argv[-1], "IPAM": {"Config": [{"Subnet": "172.30.81.0/24"}]}}]
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        self._update(docker)
        self.assertEqual(
            [row for row in seen if row[:3] == ("docker", "network", "inspect")],
            [("docker", "network", "inspect", "localdesk_ollama_net")],
        )
        self.assertEqual([row for row in seen if row[:3] == ("docker", "network", "rm")], [])

    def test_update_pulls_before_it_stops_and_a_failed_pull_leaves_the_stack(self):
        import argparse

        from lib import cli, setup

        calls = []

        def compose(*args):
            calls.append(args)

        def docker(argv, **kwargs):
            del kwargs
            payload = [{"IPAM": {"Config": [{"Subnet": "172.30.81.0/24"}]}}]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WINGMAN_ENGINE=ollama\n")
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
            with (
                patch("lib.supply.assert_versions_match_lock"),
                patch("lib.supply.assert_minimums"),
                patch("lib.supply.update_briefing", return_value=""),
                patch("lib.supply.verify_live_digests"),
                patch.object(cli, "cmd_backup"),
                patch.object(setup, "_retire_laya"),
                patch.object(cli, "_compose", side_effect=compose),
                patch.object(setup, "STATE", state),
                patch("lib.setup.subprocess.run", side_effect=docker),
            ):
                cli.cmd_update(argparse.Namespace(yes=True, check=False))
        self.assertLess(calls.index(("pull",)), calls.index(("stop",)))
        self.assertLess(calls.index(("stop",)), calls.index(("up", "-d")))

        calls.clear()

        def failing(*args):
            calls.append(args)
            if args[:1] == ("pull",):
                raise subprocess.CalledProcessError(1, ["docker", "compose", "pull"])

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WINGMAN_ENGINE=ollama\n")
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
            with (
                patch("lib.supply.assert_versions_match_lock"),
                patch("lib.supply.assert_minimums"),
                patch("lib.supply.update_briefing", return_value=""),
                patch("lib.supply.verify_live_digests"),
                patch.object(cli, "cmd_backup"),
                patch.object(setup, "_retire_laya"),
                patch.object(cli, "_compose", side_effect=failing),
                patch.object(setup, "STATE", state),
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    cli.cmd_update(argparse.Namespace(yes=True, check=False))
        self.assertEqual(calls, [("pull",)])

    def test_a_failed_network_removal_exits_before_the_stack_starts(self):
        import argparse

        from lib import cli, setup

        calls = []

        def compose(*args):
            calls.append(args)

        def docker(argv, **kwargs):
            del kwargs
            if tuple(argv[:3]) == ("docker", "network", "rm"):
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="network has active endpoints")
            payload = [{"IPAM": {"Config": [{"Subnet": "172.18.0.0/16"}]}}]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "env").write_text("WINGMAN_ENGINE=ollama\n")
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
            with (
                patch("lib.supply.assert_versions_match_lock"),
                patch("lib.supply.assert_minimums"),
                patch("lib.supply.update_briefing", return_value=""),
                patch("lib.supply.verify_live_digests"),
                patch.object(cli, "cmd_backup"),
                patch.object(setup, "_retire_laya"),
                patch.object(cli, "_compose", side_effect=compose),
                patch.object(setup, "STATE", state),
                patch("lib.setup.subprocess.run", side_effect=docker),
            ):
                with self.assertRaises(SystemExit) as caught:
                    cli.cmd_update(argparse.Namespace(yes=True, check=False))
        self.assertNotEqual(getattr(caught.exception, "code", 1), 0)
        self.assertIn("localdesk_ollama_net", str(caught.exception))
        self.assertNotIn(("up", "-d"), calls)


class ReplayWindowTests(unittest.TestCase):
    def _gate(self, root, moment):
        from datetime import datetime, timezone

        from lib.chatgate import Gate

        (root / "secrets").mkdir(exist_ok=True)
        (root / "access.yaml").write_text("groups: [staff]\n")
        (root / "retrieval-catalog.json").write_text("{}\n")
        (root / "membership.json").write_text("{}\n")
        return Gate(
            upstream="http://127.0.0.1:9",
            policy_path=root / "access.yaml",
            catalog_path=root / "retrieval-catalog.json",
            membership_path=root / "membership.json",
            secrets_dir=root / "secrets",
            admin_email="admin@example.edu",
            clock=lambda: moment,
        )

    def test_other_sign_ins_in_the_same_step_do_not_allow_a_replay(self):
        from datetime import datetime, timezone

        from lib.chatgate import BAD_CODE
        from lib.retrieval import enroll_totp
        from lib.security.controls import totp_code

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            moment = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
            gate = self._gate(root, moment)
            gate._proxy = lambda *args, **kwargs: (200, [], b'{"token":"ok","role":"user"}')
            secret = enroll_totp(root / "secrets", "ada@example.edu")
            code = totp_code(secret, int(moment.timestamp()))
            body = json.dumps({"email": "ada@example.edu", "password": "secret", "totp": code}).encode()
            first = gate._signin(body, {}, "10.1.0.1")
            self.assertEqual(first[0], 200, first[2])
            for number in range(320):
                address = f"person{number}@example.edu"
                other = enroll_totp(root / "secrets", address)
                other_code = totp_code(other, int(moment.timestamp()))
                payload = json.dumps({"email": address, "password": "secret", "totp": other_code}).encode()
                client = f"10.{number // 65536}.{(number // 256) % 256}.{number % 256}"
                signed = gate._signin(payload, {}, client)
                self.assertEqual(signed[0], 200, signed[2])
            again = gate._signin(body, {}, "10.9.9.9")
            self.assertEqual(again[0], 401, again[2])
            self.assertIn(BAD_CODE, again[2].decode())

    def test_the_replay_check_and_mark_are_one_step(self):
        import threading
        import time
        from datetime import datetime, timezone

        from lib.retrieval import enroll_totp
        from lib.security.controls import totp_code

        class SlowSet(set):
            def __init__(self):
                super().__init__()
                self.depth = 0
                self.peak = 0
                self.guard = threading.Lock()

            def __contains__(self, item):
                with self.guard:
                    self.depth += 1
                    self.peak = max(self.peak, self.depth)
                time.sleep(0.05)
                try:
                    return super().__contains__(item)
                finally:
                    with self.guard:
                        self.depth -= 1

            def add(self, item):
                with self.guard:
                    self.depth += 1
                    self.peak = max(self.peak, self.depth)
                time.sleep(0.05)
                try:
                    super().add(item)
                finally:
                    with self.guard:
                        self.depth -= 1

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            moment = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
            gate = self._gate(root, moment)
            watched = SlowSet()
            gate._used_totp = watched
            secret = enroll_totp(root / "secrets", "ada@example.edu")
            code = totp_code(secret, int(moment.timestamp()))
            results = []
            start = threading.Barrier(2)

            def attempt():
                start.wait()
                results.append(gate._code_ok(secret, "ada@example.edu", code))

            threads = [threading.Thread(target=attempt) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(watched.peak, 1)
