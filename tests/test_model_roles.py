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

BANNED = "la" + "ya"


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
            (state / "env").write_text("WINGMAN_US_ONLY=1\n")
            agent = AdminAgent(state, Path(tmp) / "data", Path(tmp) / "install", execute=False)
            with self.assertRaises(AgentError) as caught:
                agent.models_install({"name": "qwen2.5:7b", "confirm": "qwen2.5:7b"}, "admin@example.edu")
            self.assertIn("refuses", str(caught.exception))
            hidden = agent.models_library({}, "admin@example.edu")["models"]
            self.assertFalse(any(row["id"] == "qwen2.5:7b" for row in hidden))
            (state / "env").write_text("WINGMAN_US_ONLY=0\n")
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
    def test_alias_stays_put_when_the_model_behind_it_changes(self):
        self.assertEqual(alias_for("main"), "wingman-main")
        self.assertNotIn("decider", ROLES)
        mapping = dict(OPEN_ROLES)
        before = alias_for("main")
        updated = assign_role(mapping, "main", "llama3.1:8b", us_only=False)
        self.assertEqual(alias_for("main"), before)
        self.assertEqual(updated["main"], "llama3.1:8b")
        self.assertEqual(resolve_alias("wingman-main", updated), "llama3.1:8b")
        self.assertEqual(resolve_alias("wingman-main", mapping), "qwen2.5:7b")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "env").write_text("WINGMAN_US_ONLY=0\nWINGMAN_ROLE_MAIN=qwen2.5:7b\nWINGMAN_ALIAS_MAIN=wingman-main\n")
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


class DigestTests(unittest.TestCase):
    def test_sha256_mismatch_is_refused_for_ollama_and_vllm(self):
        item = find_candidate("qwen2.5:0.5b")
        pin = dict(item.files)["ollama-model"]
        verify_pull(item, "ollama", {"ollama-model": pin})
        with self.assertRaises(DigestError):
            verify_pull(item, "ollama", {"ollama-model": "ab" * 32})
        manifest = {"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + pin}]}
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
        loaded = load_catalog_document(document)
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

    def test_removed_addon_is_absent_from_the_tree(self):
        root = Path(__file__).resolve().parents[1]
        self.assertFalse((root / "addons" / BANNED).exists())
        suffixes = {".py", ".md", ".html", ".js", ".css", ".yml", ".yaml", ".json", ".lock", ".sh", ".service", ".txt"}
        offenders = []
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if any(part in {".git", "__pycache__", ".venv"} for part in path.parts):
                continue
            if path.name != "VERSIONS" and path.suffix.lower() not in suffixes:
                continue
            text = path.read_text(errors="ignore").lower()
            if BANNED in text:
                offenders.append(str(path.relative_to(root)))
        self.assertEqual(offenders, [])
        self.assertNotIn("decider", ROLES)
