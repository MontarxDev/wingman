"""Model roles, US-only refusal, checksums, and the memory budget."""

import argparse
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.admin.agent import AdminAgent, AgentError
from lib.cli import _refuse_origin, cmd_models_install, cmd_models_list, cmd_models_roles
from lib.models import (
    CATALOG_SCHEMA,
    FINANCE_ROLES,
    GRANITE_RERANKER,
    OPEN_ROLES,
    ROLES,
    DigestError,
    OriginError,
    alias_for,
    assign_role,
    catalog_document,
    ensure_allowed,
    find_candidate,
    load_catalog_document,
    memory_budget,
    resolve_alias,
    role_preset,
    us_company,
    verify_ollama_manifest,
    verify_pull,
    verify_vllm_directory,
)
from lib.render_env import build_env, load_versions
from lib.tui import build_installer
from tests.test_models import ROOT, Hardware


class OriginTests(unittest.TestCase):
    def test_us_only_refuses_qwen_on_the_server_and_allows_it_when_off(self):
        with self.assertRaises(OriginError):
            ensure_allowed("qwen2.5:7b", us_only=True)
        allowed = ensure_allowed("qwen2.5:7b", us_only=False)
        self.assertEqual(allowed.hq_country, "CN")
        self.assertEqual(allowed.maker, "Alibaba Cloud")
        with self.assertRaises(SystemExit):
            _refuse_origin("qwen2.5:7b", {"WINGMAN_US_ONLY": "1"})
        _refuse_origin("qwen2.5:7b", {"WINGMAN_US_ONLY": "0"})
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "env").write_text("WINGMAN_US_ONLY=1\nWINGMAN_OLLAMA_PULL=1\n")
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", execute=False)
            with self.assertRaises(AgentError) as caught:
                agent.models_install({"name": "qwen2.5:7b", "confirm": "qwen2.5:7b"}, "admin@example.edu")
            self.assertIn("refuses", str(caught.exception))
            hidden = agent.models_library({}, "admin@example.edu")["models"]
            self.assertFalse(any(row["id"] == "qwen2.5:7b" for row in hidden))
            (state / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_OLLAMA_PULL=1\n")
            shown = agent.models_library({}, "admin@example.edu")["models"]
            self.assertTrue(any(row["id"] == "qwen2.5:7b" for row in shown))
            parked = agent.models_install({"name": "qwen2.5:7b", "confirm": "qwen2.5:7b"}, "admin@example.edu")
            self.assertFalse(parked["ran"])
            self.assertIn("pull", parked["argv"])

    def test_list_filters_origin_and_role(self):
        buffer = io.StringIO()
        args = argparse.Namespace(origin="US", country="", company="", license="", role="main", us_only=False, fit=None)
        with redirect_stdout(buffer):
            cmd_models_list(args)
        text = buffer.getvalue()
        self.assertIn("llama3.1:8b", text)
        self.assertNotIn("qwen2.5:7b", text)
        self.assertIn("Meta", text)
        self.assertIn("United States", text)


class AliasTests(unittest.TestCase):
    def test_a_swap_repoints_the_alias_and_keeps_the_name(self):
        import importlib.util
        import json
        import os
        from unittest.mock import patch

        from lib.models import alias_preset, repoint_preset

        self.assertEqual(alias_for("main"), "wingman-main")
        self.assertNotIn("decider", ROLES)
        preset = alias_preset("wingman-main", "qwen2.5:7b")
        moved = repoint_preset(preset, "llama3.1:8b")
        self.assertEqual(moved["id"], "wingman-main")
        self.assertEqual(moved["base_model_id"], "llama3.1:8b")
        spec = importlib.util.spec_from_file_location("ollama_proxy_roles", ROOT / "compose" / "ollama_proxy.py")
        proxy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(proxy)
        body = json.dumps({"model": "wingman-main", "messages": [{"role": "user", "content": "hello"}]}).encode()
        with patch.dict(os.environ, {"WINGMAN_ALIAS_MAIN": "wingman-main", "WINGMAN_ROLE_MAIN": "qwen2.5:7b"}):
            first = json.loads(proxy.adjust_body("/api/chat", body))
        self.assertEqual(first["model"], "qwen2.5:7b")
        with patch.dict(os.environ, {"WINGMAN_ALIAS_MAIN": "wingman-main", "WINGMAN_ROLE_MAIN": "llama3.1:8b"}):
            second = json.loads(proxy.adjust_body("/api/chat", body))
        self.assertEqual(second["model"], "llama3.1:8b")
        self.assertEqual(moved["id"], "wingman-main")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "env").write_text(
                "WINGMAN_US_ONLY=0\nWINGMAN_OLLAMA_PULL=1\nWINGMAN_ROLE_MAIN=qwen2.5:7b\nWINGMAN_ALIAS_MAIN=wingman-main\n"
            )
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
            (state / "answers.json").write_text(json.dumps({"model": "qwen2.5:7b", "role_map": {"main": "qwen2.5:7b"}}) + "\n")
            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", execute=False)
            result = agent.models_set_role(
                {"role": "main", "name": "llama3.1:8b", "confirm": "llama3.1:8b"},
                "admin@example.edu",
            )
            self.assertEqual(result["alias"], "wingman-main")
            self.assertEqual(result["model"], "llama3.1:8b")
            saved = (state / "env").read_text()
            self.assertIn("WINGMAN_ALIAS_MAIN=wingman-main", saved)
            self.assertIn("WINGMAN_ROLE_MAIN=llama3.1:8b", saved)
            answers = json.loads((state / "answers.json").read_text())
            self.assertEqual(answers["model"], "llama3.1:8b")
            self.assertEqual(answers["role_map"]["main"], "llama3.1:8b")
            presets = json.loads((state / "alias-presets.json").read_text())
            self.assertEqual(presets[0]["id"], "wingman-main")
            self.assertEqual(presets[0]["base_model_id"], "llama3.1:8b")
            again = build_env(
                {
                    "admin_email": "a@example.edu",
                    "groups": ["staff"],
                    "auth": "local",
                    "model": answers["model"],
                    "engine": "ollama",
                    "role_map": answers["role_map"],
                    "us_only": False,
                },
                load_versions(ROOT / "VERSIONS"),
                {},
            )
            self.assertEqual(again["WINGMAN_ROLE_MAIN"], "llama3.1:8b")
            self.assertEqual(again["DEFAULT_MODELS"], "wingman-main")
            self.assertEqual(again["WINGMAN_ALIAS_MAIN"], "wingman-main")
            restart = " ".join(" ".join(command) for command in result["commands"])
            self.assertIn("open-webui", restart)
            self.assertIn("ollama-proxy", restart)
            self.assertIn("--force-recreate", restart)
            proxy_env = (state / "env.d" / "ollama-proxy").read_text()
            self.assertIn("WINGMAN_ALIAS_MAIN=wingman-main", proxy_env)
            self.assertIn("WINGMAN_ROLE_MAIN=llama3.1:8b", proxy_env)
            self.assertNotIn("WINGMAN_ROLE_MAIN=qwen2.5:7b", proxy_env)


class DigestTests(unittest.TestCase):
    def test_sha256_mismatch_is_refused_for_ollama_and_vllm(self):
        item = find_candidate("qwen2.5:0.5b")
        pin = dict(item.files)["ollama-model"]
        verify_pull(item, "ollama", {"ollama-model": pin})
        with self.assertRaises(DigestError):
            verify_pull(item, "ollama", {"ollama-model": "ab" * 32})
        pins = dict(item.files)
        manifest = {
            "layers": [
                {"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + pins["ollama-model"]},
                {"mediaType": "application/vnd.ollama.image.template", "digest": "sha256:" + pins["ollama-template"]},
                {"mediaType": "application/vnd.ollama.image.system", "digest": "sha256:" + pins["ollama-system"]},
            ]
        }
        verify_ollama_manifest(item, manifest, pin)
        with self.assertRaises(DigestError):
            verify_ollama_manifest(item, manifest, "0" * 64)
        reranker = find_candidate(GRANITE_RERANKER)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "model.safetensors").write_bytes(b"not the pinned file")
            with self.assertRaises(DigestError):
                verify_vllm_directory(reranker, Path(tmp))
            with self.assertRaises(DigestError):
                verify_vllm_directory(reranker, Path(tmp) / "missing")


class BudgetTests(unittest.TestCase):
    def test_budget_keeps_ten_percent_and_sets_the_vllm_share(self):
        alone = memory_budget(24, [("main", 5.0)])
        self.assertAlmostEqual(alone["vllm_gpu_share"], 0.90, places=4)
        self.assertTrue(alone["fits"])
        self.assertAlmostEqual(alone["usable_gb"], 21.6, places=4)
        others = 0.26 + 0.56 + 0.37
        mixed = memory_budget(24, [("main", 5.0), ("embed", 0.26), ("rerank", 0.56), ("task", 0.37)])
        self.assertAlmostEqual(mixed["vllm_gpu_share"], (21.6 - others) / 24, places=4)
        self.assertLess(mixed["vllm_gpu_share"], 0.90)
        self.assertFalse(memory_budget(8, [("main", 8.0)])["fits"])
        versions = load_versions(ROOT / "VERSIONS")
        env = build_env(
            {
                "admin_email": "a@example.edu",
                "groups": ["staff"],
                "auth": "later",
                "model": "llama3.1:8b",
                "engine": "ollama",
                "vllm_gpu_share": mixed["vllm_gpu_share"],
                "us_only": True,
                "role_map": dict(FINANCE_ROLES),
            },
            versions,
            {},
        )
        self.assertEqual(env["TASK_MODEL"], "wingman-task")
        self.assertEqual(env["WINGMAN_TASK_MODEL"], "gemma2:2b")
        self.assertEqual(env["VLLM_GPU_MEMORY_UTILIZATION"], f"{mixed['vllm_gpu_share']:.2f}")
        self.assertEqual(env["ENABLE_TITLE_GENERATION"], "false")
        with self.assertRaises(OriginError):
            build_env(
                {
                    "admin_email": "a@example.edu",
                    "groups": ["staff"],
                    "auth": "later",
                    "model": "qwen2.5:7b",
                    "us_only": True,
                    "role_map": dict(FINANCE_ROLES),
                },
                versions,
                {},
            )


class PresetTests(unittest.TestCase):
    def test_finance_is_us_only_and_other_presets_keep_qwen(self):
        finance = role_preset("finance")
        self.assertTrue(finance["us_only"])
        for model_id in finance["roles"].values():
            item = find_candidate(model_id)
            self.assertIsNotNone(item, model_id)
            self.assertTrue(us_company(item), model_id)
        schools = role_preset("schools")
        self.assertFalse(schools["us_only"])
        self.assertEqual(schools["roles"], OPEN_ROLES)
        self.assertEqual(find_candidate(schools["roles"]["main"]).hq_country, "CN")
        hardware = Hardware(ram_gb=16, cpu_cores=8, disk_free_gb=80, gpus=())
        installer = build_installer(hardware)
        installer.values["preset"] = "finance"
        installer._apply_preset("finance")
        packed = installer.answers()
        self.assertTrue(packed["us_only"])
        self.assertEqual(packed["model"], "llama3.1:8b")
        self.assertTrue(all(us_company(find_candidate(model_id)) for model_id in packed["role_map"].values()))
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            cmd_models_roles(argparse.Namespace(preset="finance", us_only=False))
        text = buffer.getvalue()
        self.assertIn("wingman-main", text)
        self.assertIn("llama3.1:8b", text)
        self.assertNotIn("qwen2.5:7b", text)


class CatalogTests(unittest.TestCase):
    def test_catalog_is_versioned_and_the_small_e2e_model_stays(self):
        document = catalog_document()
        self.assertEqual(document["schema"], CATALOG_SCHEMA)
        self.assertEqual(document["schema"], 1)
        from tests.catalog_sign import prove

        payload, proof = prove(document)
        loaded = load_catalog_document(payload, proof=proof)
        original = find_candidate("qwen2.5:0.5b")
        again = next(item for item in loaded if item.id == "qwen2.5:0.5b")
        self.assertEqual(dict(again.files)["ollama-model"], dict(original.files)["ollama-model"])
        self.assertEqual(len(dict(original.files)["ollama-model"]), 64)
        with self.assertRaises(ValueError):
            load_catalog_document({"schema": 2, "models": document["models"]})
        source = Path(cmd_models_install.__code__.co_filename).read_text()
        # The install command still pulls and does not re-run setup.
        install_source = source[source.index("def cmd_models_install"): source.index("def cmd_models_test")]
        self.assertIn('"pull"', install_source)
        self.assertNotIn("setup.apply", install_source)
        self.assertIn("_refuse_origin", install_source)
        self.assertIn("install_snapshot", install_source)
        self.assertFalse((ROOT / "addons" / "laya").exists())
        self.assertNotIn("decider", ROLES)
        cli = (ROOT / "lib" / "cli.py").read_text()
        agent = (ROOT / "lib" / "admin" / "agent.py").read_text()
        self.assertNotIn("load_catalog_document", cli)
        self.assertNotIn("load_catalog_document", agent)


class ReviewFixTests(unittest.TestCase):
    def _base(self, **extra):
        answers = {
            "admin_email": "a@example.edu",
            "groups": ["staff"],
            "auth": "local",
            "engine": "ollama",
            "model": "llama3.1:8b",
            "us_only": True,
            "role_map": dict(FINANCE_ROLES),
        }
        answers.update(extra)
        return answers

    def test_us_only_checks_embed_reranker_and_vllm(self):
        versions = load_versions(ROOT / "VERSIONS")
        for key, value in (
            ("embed_model", "all-minilm"),
            ("reranker", "BAAI/bge-reranker-v2-m3"),
            ("vllm_model", "Qwen/Qwen2.5-7B-Instruct-AWQ"),
        ):
            with self.assertRaises(OriginError):
                build_env(self._base(**{key: value}), versions, {})
        env = build_env(self._base(us_only="false", model="qwen2.5:7b", role_map=dict(OPEN_ROLES)), versions, {})
        self.assertEqual(env["WINGMAN_US_ONLY"], "0")
        with self.assertRaises(OriginError):
            build_env(self._base(us_only="yes", embed_model="all-minilm"), versions, {})

    def test_finance_preset_sets_us_only_in_normalize(self):
        from lib.setup import normalize

        answers = normalize({"preset": "finance", "admin_email": "cfo@example.edu", "groups": ["staff"]})
        self.assertIs(answers["us_only"], True)
        self.assertEqual(answers["role_map"]["main"], FINANCE_ROLES["main"])
        self.assertEqual(answers["role_map"]["vision"], "llama3.2-vision:11b")
        self.assertEqual(answers["model"], "llama3.1:8b")
        versions = load_versions(ROOT / "VERSIONS")
        for flag in (True, "true"):
            schools = normalize(
                {
                    "preset": "schools",
                    "us_only": flag,
                    "admin_email": "a@example.edu",
                    "groups": ["staff"],
                }
            )
            self.assertIs(schools["us_only"], True)
            for model_id in schools["role_map"].values():
                self.assertTrue(us_company(find_candidate(model_id)), model_id)
            built = build_env(schools, versions, {})
            self.assertEqual(built["WINGMAN_US_ONLY"], "1")
        kept = normalize(
            {
                "preset": "schools",
                "admin_email": "a@example.edu",
                "groups": ["staff"],
                "role_map": {"task": "gemma2:2b", "code": "granite-code:3b"},
            }
        )
        self.assertEqual(kept["role_map"]["task"], "gemma2:2b")
        self.assertEqual(kept["role_map"]["code"], "granite-code:3b")
        self.assertEqual(kept["role_map"]["main"], OPEN_ROLES["main"])
        self.assertIs(kept["us_only"], False)
        granite = normalize(
            {
                "preset": "finance",
                "admin_email": "cfo@example.edu",
                "groups": ["staff"],
                "model": "granite3.3:8b",
            }
        )
        self.assertEqual(granite["model"], "granite3.3:8b")
        self.assertEqual(granite["role_map"]["main"], "granite3.3:8b")
        granite_env = build_env(granite, versions, {})
        self.assertEqual(granite_env["WINGMAN_MODEL"], "granite3.3:8b")
        self.assertEqual(granite_env["WINGMAN_ROLE_MAIN"], granite_env["WINGMAN_MODEL"])
        refused = normalize(
            {
                "preset": "schools",
                "us_only": True,
                "admin_email": "a@example.edu",
                "groups": ["staff"],
                "role_map": {"vision": "qwen2.5vl:7b"},
            }
        )
        self.assertEqual(refused["role_map"]["vision"], "qwen2.5vl:7b")
        with self.assertRaises(OriginError):
            build_env(refused, versions, {})
        off = normalize(
            {
                "preset": "schools",
                "admin_email": "a@example.edu",
                "groups": ["staff"],
                "us_only": "false",
            }
        )
        self.assertIs(off["us_only"], False)
        plain = normalize({"admin_email": "a@example.edu", "groups": ["staff"], "us_only": "no"})
        self.assertIs(plain["us_only"], False)

    def test_rank_honors_us_only_including_a_large_vllm_gpu(self):
        from lib.models import Gpu, rank

        big = Hardware(256, 32, 2000, (Gpu("A", 48, 8.6), Gpu("B", 48, 8.6)))
        report = rank(big, users=4, engine="vllm", us_only=True)
        self.assertNotEqual(report["recommended"]["id"], "qwen2.5:72b")
        self.assertTrue(us_company(find_candidate(report["recommended"]["id"])))
        self.assertTrue(all(us_company(find_candidate(row["id"])) for row in report["choices"]))
        open_report = rank(big, users=4, engine="vllm", us_only=False)
        self.assertEqual(open_report["recommended"]["id"], "qwen2.5:72b")

    def test_snapshot_mismatch_removes_the_download(self):
        from lib.models import install_snapshot

        reranker = find_candidate(GRANITE_RERANKER)
        whisper = find_candidate("openai/whisper-base")
        seen = {}

        def fetch(candidate, folder, revision):
            seen["revision"] = revision
            (Path(folder) / "model.safetensors").write_bytes(b"not the pinned file")

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "weights"
            with self.assertRaises(DigestError):
                install_snapshot(reranker, dest, fetch, environ={"WINGMAN_RERANKER_REVISION": "d09d3d6971b689bf9c23839e45a470874d46e13a"})
            self.assertFalse(dest.exists())
            self.assertEqual(seen["revision"], "d09d3d6971b689bf9c23839e45a470874d46e13a")
            dest2 = Path(tmp) / "whisper"
            with self.assertRaises(DigestError):
                install_snapshot(whisper, dest2, fetch)
            self.assertFalse(dest2.exists())

    def test_unreadable_manifest_removes_the_model(self):
        from unittest.mock import patch

        from lib.setup import _verify_ollama_model

        calls = []

        def fake_compose(env, log, *args, return_output=False, check=True):
            del env, log, return_output, check
            calls.append(args)
            if "cat" in args:
                return "not-json"
            return ""

        with patch("lib.setup._compose", fake_compose):
            with self.assertRaises(DigestError):
                _verify_ollama_model({}, None, "qwen2.5:0.5b")
        self.assertTrue(any("rm" in args for args in calls))
        self.assertFalse(any("sha256sum" in args for args in calls))

        calls.clear()

        def empty_layer(env, log, *args, return_output=False, check=True):
            del env, log, return_output, check
            calls.append(args)
            if "cat" in args:
                return '{"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": ""}]}'
            return ""

        with patch("lib.setup._compose", empty_layer):
            with self.assertRaises(DigestError):
                _verify_ollama_model({}, None, "qwen2.5:0.5b")
        self.assertTrue(any("rm" in args for args in calls))
        self.assertFalse(any("sha256sum" in args for args in calls))

    def test_agent_removes_a_model_when_the_hash_cannot_be_read(self):
        class Runner:
            def __init__(self):
                self.calls = []

            def __call__(self, argv, **kwargs):
                del kwargs
                self.calls.append(list(argv))
                if "cat" in argv:
                    return '{"layers": []}'
                if "sha256sum" in argv:
                    raise AssertionError("sha256sum ran without a digest")
                return "ok"

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            runner = Runner()
            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", runner=runner, execute=True)
            with self.assertRaises(AgentError):
                agent._verify_pulled_model("qwen2.5:0.5b")
            self.assertTrue(any("rm" in call for call in runner.calls))
            self.assertFalse(any("sha256sum" in call for call in runner.calls))

    def test_budget_refuses_an_overflow_and_uses_one_card(self):
        from lib.models import Gpu, plan_install

        wide = Hardware(128, 16, 400, (Gpu("a", 24, 8.9), Gpu("b", 24, 8.9)))
        plan = plan_install(wide, {"engine": "vllm", "concurrent_users": 4, "model": "qwen2.5:14b"})
        one = memory_budget(24, [(name, 1) for name in plan["memory_residents"]])
        both = memory_budget(48, [(name, 1) for name in plan["memory_residents"]])
        self.assertEqual(plan["vllm_gpu_share"], plan["memory_budget"]["vllm_gpu_share"])
        self.assertNotEqual(round(one["vllm_gpu_share"], 4), round(both["vllm_gpu_share"], 4))
        self.assertLess(plan["memory_budget"]["total_gb"], 30)
        paired = plan_install(Hardware(32, 8, 200, (Gpu("a", 10, 8.6),)), {"engine": "both", "concurrent_users": 2})
        self.assertIn("ollama-main", paired["memory_residents"])
        versions = load_versions(ROOT / "VERSIONS")
        with self.assertRaises(ValueError) as high:
            build_env(self._base(us_only=False, model="qwen2.5:7b", role_map=dict(OPEN_ROLES), vllm_gpu_share=0.99), versions, {})
        self.assertIn("0.99", str(high.exception))
        with self.assertRaises(ValueError):
            build_env(self._base(us_only=False, model="qwen2.5:7b", role_map=dict(OPEN_ROLES), vllm_gpu_share=0.05), versions, {})
        tight = Hardware(16, 4, 40, (Gpu("tiny", 5.8, 8.6),))
        with self.assertRaises(ValueError) as overflow:
            plan_install(tight, {"model": "qwen2.5:7b", "engine": "ollama", "concurrent_users": 1, "hybrid_search": True})
        self.assertIn("10%", str(overflow.exception))

    def test_unsigned_catalog_cannot_change_country_or_hash(self):
        document = catalog_document()
        row = next(item for item in document["models"] if item["id"] == "qwen2.5:0.5b")
        original_country = row["hq_country"]
        row["hq_country"] = "US"
        with self.assertRaises(ValueError):
            load_catalog_document(document)
        row["hq_country"] = original_country
        row["files"][0]["sha256"] = "ab" * 32
        with self.assertRaises(ValueError):
            load_catalog_document(document)
        from tests.catalog_sign import prove

        fresh = catalog_document()
        payload, proof = prove(fresh)
        loaded = load_catalog_document(payload, proof=proof)
        self.assertTrue(any(item.id == "qwen2.5:0.5b" for item in loaded))

    def test_licenses_match_the_model_cards(self):
        self.assertEqual(find_candidate("qwen2.5:3b").licence, "Qwen Research License")
        self.assertTrue(find_candidate("qwen2.5:3b").non_commercial)
        self.assertEqual(find_candidate("qwen2.5:72b").licence, "Qwen License")
        self.assertEqual(find_candidate("BAAI/bge-reranker-v2-m3").licence, "Apache-2.0")
        whisper = find_candidate("openai/whisper-base")
        self.assertEqual(whisper.licence, "Apache-2.0")
        self.assertIn("MIT", whisper.license_note)
        note = find_candidate("llama3.2-vision:11b").license_note
        self.assertIn("European Union", note)
        buffer = io.StringIO()
        args = argparse.Namespace(origin="", country="", company="", license="", role="", us_only=False, fit=None)
        with redirect_stdout(buffer):
            cmd_models_list(args)
        text = buffer.getvalue()
        self.assertIn("qwen2.5:3b", text)
        self.assertIn("non-commercial", text)
        page = (ROOT / "share" / "wizard" / "index.html").read_text()
        self.assertIn('name="us-only"', page)
        self.assertIn("role-map", page)
        self.assertIn("/api/role-preview", page)

    def test_proxy_blocks_pull_and_copy(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("ollama_proxy_block", ROOT / "compose" / "ollama_proxy.py")
        proxy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(proxy)
        for path in ("/api/pull", "/api/copy", "/api/push", "/api/create", "/api/delete"):
            self.assertTrue(proxy.blocked(path), path)
        self.assertFalse(proxy.blocked("/api/chat"))

    def test_retire_laya_is_a_no_op_the_second_time(self):
        from lib.setup import _retire_laya

        calls = []

        def runner(argv, log):
            del log
            calls.append(list(argv))
            if argv[:4] == ["docker", "compose", "ls", "-a"]:
                return '[{"Name": "wingman-laya", "Status": "running(1)"}]'
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = root / "env"
            env.write_text("WINGMAN_MODEL=qwen2.5:7b\nLAYA_API_KEY=secret\nLAYA_GIT=https://example.invalid/laya\n")
            src = root / "src" / "laya"
            src.mkdir(parents=True)
            (src / "old.py").write_text("x")
            functions = root / "functions"
            functions.mkdir()
            (functions / "laya_router.py").write_text("class Laya Router:\n    pass\n")
            first = _retire_laya(lambda *_args, **_kwargs: None, runner, env_path=env, src=src, functions_dir=functions)
            self.assertIn("stopped", first)
            self.assertFalse(src.exists())
            self.assertNotIn("LAYA_API_KEY", env.read_text())
            self.assertFalse((functions / "laya_router.py").exists())
            self.assertTrue(any(argv[1:4] == ["compose", "-p", "wingman-laya"] and "down" in argv for argv in calls))
            calls.clear()

            def quiet(argv, log):
                del log
                calls.append(list(argv))
                if argv[:4] == ["docker", "compose", "ls", "-a"]:
                    return "[]"
                return ""

            second = _retire_laya(lambda *_args, **_kwargs: None, quiet, env_path=env, src=src, functions_dir=functions)
            self.assertEqual(second, [])
            self.assertFalse(any("down" in argv for argv in calls))

    def test_embed_install_uses_a_pinned_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_OLLAMA_PULL=1\n")
            (state / "network-mode.json").write_text('{"mode": "online", "applied": true}\n')
            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", execute=False)
            armed = agent.models_install({"name": "nomic-embed-text", "confirm": "nomic-embed-text"}, "admin@example.edu")
            self.assertIn("nomic-embed-text:v1.5", armed["argv"])
            self.assertNotIn("nomic-embed-text:latest", armed["argv"])
            small = agent.models_install({"name": "all-minilm", "confirm": "all-minilm"}, "admin@example.edu")
            self.assertIn("all-minilm:22m", small["argv"])

    def test_open_webui_alias_presets_are_created_and_updated(self):
        from lib.models import sync_role_aliases
        from lib.webui import WebUIError

        class FakeAPI:
            def __init__(self):
                self.rows = {}
                self.calls = []

            def request(self, method, path, payload=None, **kwargs):
                del kwargs
                self.calls.append((method, path, payload))
                if path == "/api/v1/groups/":
                    return [{"name": "staff", "id": "g-staff"}]
                if method == "GET":
                    alias = path.split("id=", 1)[-1]
                    if alias not in self.rows:
                        raise WebUIError(404, "missing", path)
                    return dict(self.rows[alias])
                if path.endswith("/create"):
                    self.rows[payload["id"]] = dict(payload)
                    return payload
                if path.endswith("/update"):
                    self.rows[payload["id"]] = dict(payload)
                    return payload
                raise AssertionError(path)

        from lib.models import group_ids_for_models

        client = FakeAPI()
        self.assertEqual(group_ids_for_models(client, {"WINGMAN_MODEL_GROUPS": "staff"}), ["g-staff"])
        mapping = {"main": "qwen2.5:7b", "task": "gemma2:2b"}
        first = sync_role_aliases(client, mapping, ["g-staff"])
        created = {row["id"]: row for row in first}
        self.assertEqual(created["wingman-main"]["action"], "create")
        self.assertEqual(created["wingman-main"]["base_model_id"], "qwen2.5:7b")
        self.assertEqual(created["wingman-task"]["action"], "create")
        self.assertEqual(client.rows["wingman-main"]["access_grants"][0]["principal_id"], "g-staff")
        mapping["main"] = "llama3.1:8b"
        second = sync_role_aliases(client, mapping, ["g-staff"])
        moved = next(row for row in second if row["id"] == "wingman-main")
        self.assertEqual(moved["action"], "update")
        self.assertEqual(moved["base_model_id"], "llama3.1:8b")
        self.assertEqual(client.rows["wingman-main"]["id"], "wingman-main")
        skipped = sync_role_aliases(client, mapping, served_by_engine="wingman-main")
        self.assertFalse(any(row["id"] == "wingman-main" for row in skipped))
        self.assertTrue(any(row["id"] == "wingman-task" for row in skipped))

    def test_vllm_access_grants_the_served_alias(self):
        from lib.access import access_model_ids

        live = ["wingman-main", "llama3.1:8b"]
        granted = access_model_ids(live, "llama3.1:8b", served="wingman-main")
        self.assertIn("wingman-main", granted)
        self.assertIn("llama3.1:8b", granted)
        ollama = access_model_ids(live, "llama3.1:8b")
        self.assertNotIn("wingman-main", ollama)
        self.assertEqual(ollama, ["llama3.1:8b"])
        hidden = access_model_ids(["wingman-main"], "llama3.1:8b", served="wingman-main")
        self.assertIn("wingman-main", hidden)

    def test_known_aliases_skip_the_us_only_check(self):
        versions = load_versions(ROOT / "VERSIONS")
        env = build_env(self._base(model="wingman-main"), versions, {})
        self.assertEqual(env["WINGMAN_MODEL"], "wingman-main")
        with self.assertRaises(ValueError):
            build_env(self._base(model="wingman-qwen"), versions, {})

    def test_cat_and_sha256sum_failures_still_remove_the_model(self):
        import json
        from unittest.mock import patch

        from lib.setup import _verify_ollama_model

        calls = []

        def cat_fails(env, log, *args, return_output=False, check=True):
            del env, log, return_output, check
            calls.append(args)
            if "cat" in args:
                raise RuntimeError("cat failed")
            return ""

        with patch("lib.setup._compose", cat_fails):
            with self.assertRaises(DigestError):
                _verify_ollama_model({}, None, "qwen2.5:0.5b")
        self.assertTrue(any("rm" in args for args in calls))

        calls.clear()
        pin = dict(find_candidate("qwen2.5:0.5b").files)["ollama-model"]

        def sum_fails(env, log, *args, return_output=False, check=True):
            del env, log, return_output, check
            calls.append(args)
            if "cat" in args:
                return json.dumps({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + pin}]})
            if "sha256sum" in args:
                raise RuntimeError("sha256sum failed")
            return ""

        with patch("lib.setup._compose", sum_fails):
            with self.assertRaises(DigestError):
                _verify_ollama_model({}, None, "qwen2.5:0.5b")
        self.assertTrue(any("rm" in args and "sha256sum" not in args for args in calls))
        self.assertTrue(any("sha256sum" in args for args in calls))

    def test_main_weights_are_split_across_two_cards(self):
        from dataclasses import replace

        from lib.models import Gpu, plan_install

        base = find_candidate("llama3.1:70b")
        wide_model = replace(base, layers=1, kv_heads=1, head_dim=1, vllm_gb=40.0, ollama_gb=40.0)
        cards = Hardware(128, 16, 400, (Gpu("a", 24, 8.9), Gpu("b", 24, 8.9)))
        plan = plan_install(
            cards,
            {
                "engine": "vllm",
                "concurrent_users": 1,
                "model": "llama3.1:70b",
                "hybrid_search": False,
                "role_map": {"main": "llama3.1:70b"},
            },
            catalog=(wide_model,),
        )
        self.assertEqual(plan["tensor_parallel"], 2)
        self.assertTrue(plan["memory_budget"]["fits"])
        self.assertLess(plan["memory_budget"]["total_gb"], 30)
        self.assertLess(plan["memory_budget"]["used_gb"], 21.6)
        self.assertGreater(plan["memory_budget"]["used_gb"], 19)
        one = Hardware(64, 8, 400, (Gpu("a", 24, 8.9),))
        with self.assertRaises(ValueError):
            plan_install(
                one,
                {
                    "engine": "vllm",
                    "concurrent_users": 1,
                    "model": "llama3.1:70b",
                    "hybrid_search": False,
                    "role_map": {"main": "llama3.1:70b"},
                },
                catalog=(wide_model,),
            )

    def test_a_failed_reinstall_keeps_the_existing_snapshot(self):
        from lib.models import install_snapshot

        item = find_candidate("openai/whisper-base")

        def fetch(candidate, folder, revision):
            del candidate, folder, revision
            raise DigestError("mismatch")

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "whisper"
            dest.mkdir()
            (dest / "model.safetensors").write_bytes(b"good")
            with self.assertRaises(DigestError):
                install_snapshot(item, dest, fetch)
            self.assertEqual((dest / "model.safetensors").read_bytes(), b"good")

    def test_retire_does_not_claim_a_stop_that_failed(self):
        from lib.setup import _retire_laya

        class Result:
            def __init__(self, code, stdout=""):
                self.returncode = code
                self.stdout = stdout

        notes = []

        def runner(argv, log):
            del log
            if argv[:4] == ["docker", "compose", "ls", "-a"]:
                return Result(0, '[{"Name": "wingman-laya"}]')
            return Result(1, "")

        done = _retire_laya(notes.append, runner)
        self.assertNotIn("stopped", done)
        self.assertFalse(any(str(line).startswith("Stopped") for line in notes))

    def test_curated_defaults_and_notes_are_permissive_and_readable(self):
        from lib.guide import MODEL_OPTIONS
        from lib.models import CURATED

        for tier in ("cpu", "amd"):
            first = find_candidate(CURATED[tier][0])
            self.assertFalse(first.non_commercial, first.id)
            self.assertNotEqual(first.id, "qwen2.5:3b")
        ids = [option.id for option in MODEL_OPTIONS]
        self.assertIn("llama3.2:3b", ids)
        self.assertIn("qwen2.5:3b", ids)
        self.assertGreater(ids.index("qwen2.5:3b"), ids.index("qwen2.5:7b"))
        research = next(option for option in MODEL_OPTIONS if option.id == "qwen2.5:3b")
        self.assertTrue(any("non-commercial" in line for line in research.cons))
        fallback = (ROOT / "lib" / "tui.py").read_text()
        self.assertNotIn('suggested or "qwen2.5:3b"', fallback)
        self.assertIn('suggested or "qwen2.5:1.5b"', fallback)
        css = (ROOT / "share" / "admin" / "app.css").read_text()
        self.assertIn("#page-models .note {\n  color: var(--ink);", css)
        note = (ROOT / "docs" / "ADMIN.md").read_text()
        self.assertIn("removes only file copies of the Laya Router", note)
        self.assertIn("Admin > Functions", note)

    def test_update_writes_the_missing_proxy_env_file(self):
        import argparse
        from unittest.mock import patch

        from lib import cli, setup
        from lib.compat import migrate

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "wingman"
            state.mkdir()
            (state / "env").write_text(
                "WINGMAN_ENGINE=ollama\n"
                "WINGMAN_ALIAS_MAIN=wingman-main\n"
                "WINGMAN_ROLE_MAIN=llama3.1:8b\n"
            )
            (state / "network-mode.json").write_text('{"mode":"online","applied":true}\n')
            proxy = state / "env.d" / "ollama-proxy"
            self.assertFalse(proxy.exists())
            calls = []

            def compose(*args):
                calls.append(args)
                if args[:2] == ("up", "-d"):
                    self.assertTrue(proxy.is_file())

            with patch("lib.supply.assert_versions_match_lock"), \
                 patch("lib.supply.assert_minimums"), \
                 patch("lib.supply.update_briefing", return_value=""), \
                 patch("lib.supply.verify_live_digests"), \
                 patch.object(cli, "cmd_backup"), \
                 patch.object(setup, "_retire_laya"), \
                 patch.object(cli, "_compose", side_effect=compose), \
                 patch.object(setup, "STATE", state):
                cli.cmd_update(argparse.Namespace(yes=True, check=False))
            text = proxy.read_text()
            self.assertIn("WINGMAN_ALIAS_MAIN=wingman-main", text)
            self.assertIn("WINGMAN_ROLE_MAIN=llama3.1:8b", text)
            self.assertEqual(calls, [("pull",), ("stop",), ("up", "-d")])

            root = Path(tmp) / "root"
            etc = root / "etc" / "wingman"
            etc.mkdir(parents=True)
            (etc / "env").write_text("WINGMAN_ALIAS_MAIN=wingman-main\nWINGMAN_ROLE_TASK=gemma2:2b\n")
            notes = migrate(root)
            upgraded = etc / "env.d" / "ollama-proxy"
            self.assertTrue(upgraded.is_file())
            self.assertIn("WINGMAN_ROLE_TASK=gemma2:2b", upgraded.read_text())
            self.assertTrue(any("ollama-proxy" in note for note in notes))
            self.assertEqual(migrate(root), [])
        postinst = (ROOT / "packaging" / "postinst").read_text()
        self.assertIn("ensure_service_env_dir", postinst)

    def test_embed_and_guard_aliases_are_not_created(self):
        from lib.models import sync_role_aliases
        from lib.webui import WebUIError

        class FakeAPI:
            def __init__(self):
                self.rows = {}
                self.calls = []

            def request(self, method, path, payload=None, **kwargs):
                del kwargs
                self.calls.append((method, path, payload))
                if method == "GET":
                    alias = path.split("id=", 1)[-1]
                    if alias not in self.rows:
                        raise WebUIError(404, "missing", path)
                    return dict(self.rows[alias])
                if path.endswith("/create"):
                    self.rows[payload["id"]] = dict(payload)
                    return payload
                if path.endswith("/update"):
                    self.rows[payload["id"]] = dict(payload)
                    return payload
                raise AssertionError(path)

        client = FakeAPI()
        client.rows["wingman-embed"] = {
            "id": "wingman-embed",
            "base_model_id": "nomic-embed-text",
            "is_active": True,
            "access_grants": [{"principal_id": "g-staff"}],
        }
        client.rows["wingman-guard"] = {
            "id": "wingman-guard",
            "base_model_id": "granite3-guardian:2b",
            "is_active": True,
        }
        mapping = {
            "main": "llama3.1:8b",
            "fast": "gemma2:2b",
            "task": "gemma2:2b",
            "embed": "nomic-embed-text",
            "rerank": "ibm-granite/granite-embedding-reranker-english-r2",
            "vision": "llama3.2-vision:11b",
            "guard": "granite3-guardian:2b",
            "code": "granite-code:3b",
            "speech": "openai/whisper-base",
            "help": "phi3.5:3.8b",
        }
        actions = sync_role_aliases(client, mapping, ["g-staff"])
        by_id = {row["id"]: row["action"] for row in actions}
        self.assertEqual(by_id["wingman-embed"], "deactivate")
        self.assertEqual(by_id["wingman-guard"], "deactivate")
        self.assertNotIn("wingman-rerank", by_id)
        self.assertNotIn("wingman-speech", by_id)
        self.assertEqual(by_id["wingman-main"], "create")
        self.assertEqual(by_id["wingman-vision"], "create")
        self.assertEqual(by_id["wingman-code"], "create")
        self.assertEqual(by_id["wingman-help"], "create")
        self.assertFalse(client.rows["wingman-embed"]["is_active"])
        self.assertEqual(client.rows["wingman-embed"]["access_grants"][0]["principal_id"], "g-staff")
        created = [payload["id"] for method, path, payload in client.calls if str(path).endswith("/create")]
        for alias in ("wingman-embed", "wingman-guard", "wingman-rerank", "wingman-speech"):
            self.assertNotIn(alias, created)
        quiet = FakeAPI()
        quiet.rows["wingman-help"] = {"id": "wingman-help", "base_model_id": "phi3.5:3.8b", "is_active": True}
        held = sync_role_aliases(quiet, {"help": "granite3-guardian:2b"})
        self.assertEqual(held[0]["action"], "deactivate")
        self.assertFalse(any(row["action"] == "create" for row in held))
        kept = FakeAPI()
        kept.rows["wingman-main"] = {"id": "wingman-main", "base_model_id": "llama3.1:8b", "is_active": True}
        cleared = sync_role_aliases(kept, {"main": ""})
        self.assertEqual(cleared[0]["action"], "deactivate")
        self.assertFalse(kept.rows["wingman-main"]["is_active"])

    def test_ollama_ignores_a_set_vllm_served_name(self):
        from lib.models import alias_for

        cli_line = '(merged.get("VLLM_SERVED_NAME") or alias_for("main")) if engine in {"vllm", "both"} else ""'
        agent_line = '(env.get("VLLM_SERVED_NAME") or alias_for("main")) if engine in {"vllm", "both"} else ""'
        self.assertIn(cli_line, (ROOT / "lib" / "cli.py").read_text())
        self.assertIn(agent_line, (ROOT / "lib" / "admin" / "agent.py").read_text())
        merged = {"VLLM_SERVED_NAME": "wingman-main"}
        engine = "ollama"
        served = (merged.get("VLLM_SERVED_NAME") or alias_for("main")) if engine in {"vllm", "both"} else ""
        self.assertEqual(served, "")
        engine = "vllm"
        served = (merged.get("VLLM_SERVED_NAME") or alias_for("main")) if engine in {"vllm", "both"} else ""
        self.assertEqual(served, "wingman-main")
        engine = "both"
        served = (None or alias_for("main")) if engine in {"vllm", "both"} else ""
        self.assertEqual(served, alias_for("main"))

    def test_split_budget_uses_tensor_parallel(self):
        from unittest.mock import patch

        from lib.models import Gpu, plan_install, tensor_split

        self.assertEqual(tensor_split(2, 4), 2)
        self.assertEqual(tensor_split(0, 4), 4)
        self.assertEqual(tensor_split(1, 2), 1)
        hardware = Hardware(128, 16, 400, tuple(Gpu(f"g{i}", 24, 8.9) for i in range(4)))
        fake = {
            "recommended": {
                "id": "qwen2.5:0.5b",
                "engine": "ollama",
                "ollama_tag": "qwen2.5:0.5b",
                "vllm_repo": "",
                "vllm_quant": "awq",
                "tensor_parallel": 2,
                "why": "test",
                "weight_gb": 40.0,
            },
            "choices": [],
            "embed_model": "",
            "reranker": "",
            "hybrid_search": False,
            "empty_reason": "",
        }
        with patch("lib.models.rank", return_value=fake):
            plan = plan_install(
                hardware,
                {"engine": "ollama", "concurrent_users": 1, "hybrid_search": False, "role_map": {"fast": "qwen2.5:1.5b"}},
            )
        self.assertEqual(plan["tensor_parallel"], 2)
        self.assertGreater(plan["memory_budget"]["used_gb"], 15)
        self.assertLess(plan["memory_budget"]["used_gb"], 25)
