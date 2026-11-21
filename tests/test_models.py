"""Hardware profiles for the model ranker. No network and no GPU required."""

import argparse
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import cli, setup
from lib.models import (
    CATALOG,
    Gpu,
    Hardware,
    engine_status_lines,
    find_candidate,
    grade,
    plan_install,
    probe_body,
    rank,
    refresh_catalog,
    run_capability_suite,
)
from lib.render_env import build_env, load_versions

ROOT = Path(__file__).resolve().parents[1]


def hw(ram, cores, disk, gpus=()):
    return Hardware(ram, cores, disk, gpus)


def gpu(vram, cc=8.6, name="NVIDIA"):
    return Gpu(name, vram, cc)


PROFILE_10 = hw(32, 8, 200, (gpu(10, 8.6, "RTX 3080"),))
PROFILE_24 = hw(64, 16, 400, (gpu(24, 8.9, "RTX 4090"),))
PROFILE_2X48 = hw(256, 32, 2000, (gpu(48, 8.6, "RTX A6000"), gpu(48, 8.6, "RTX A6000")))
PROFILE_CPU = hw(16, 4, 100, ())


class RankTests(unittest.TestCase):
    def test_10gb_prefers_ollama_7b_not_vllm(self):
        report = rank(PROFILE_10, users=2)
        recommended = report["recommended"]
        self.assertEqual(recommended["id"], "qwen3:8b")
        self.assertEqual(recommended["engine"], "ollama")
        self.assertGreaterEqual(recommended["context"], 32768)
        self.assertTrue(recommended["tools"])
        rejected = [row for row in report["rejected"] if row["id"] == "qwen2.5:7b" and row["engine"] == "vllm"]
        self.assertTrue(rejected)
        self.assertIn("GB", rejected[0]["reason"])
        self.assertEqual(report["embed_model"], "nomic-embed-text")
        self.assertEqual(report["reranker"], "ibm-granite/granite-embedding-reranker-english-r2")
        self.assertFalse(report["hybrid_search"])

    def test_24gb_prefers_vllm_for_four_users_and_rejects_14b(self):
        report = rank(PROFILE_24, users=4)
        recommended = report["recommended"]
        self.assertEqual(recommended["id"], "qwen2.5:7b")
        self.assertEqual(recommended["engine"], "vllm")
        self.assertIn("simultaneous", recommended["why"])
        self.assertFalse(any(row["id"] == "qwen2.5:14b" and row["engine"] == "vllm" for row in report["choices"]))
        self.assertTrue(report["hybrid_search"])
        self.assertEqual(report["reranker"], "ibm-granite/granite-embedding-reranker-english-r2")
        vision = rank(PROFILE_24, users=4, vision=True)
        self.assertEqual(vision["recommended"]["id"], "qwen2.5vl:7b")
        self.assertTrue(vision["recommended"]["vision"])

    def test_two_48gb_gpus_pick_the_largest_vllm_model_that_fits(self):
        report = rank(PROFILE_2X48, users=4)
        recommended = report["recommended"]
        self.assertEqual(recommended["id"], "qwen2.5:72b")
        self.assertEqual(recommended["engine"], "vllm")
        self.assertEqual(recommended["tensor_parallel"], 2)
        self.assertLessEqual(recommended["total_gb"], 96 * 0.9)
        self.assertFalse(any(row["id"] == "qwen2.5:72b" and row["engine"] == "ollama" for row in report["rejected"]))

    def test_cpu_only_stays_on_ollama(self):
        report = rank(PROFILE_CPU, users=4)
        recommended = report["recommended"]
        self.assertEqual(recommended["id"], "qwen2.5:3b")
        self.assertEqual(recommended["engine"], "ollama")
        self.assertTrue(all(row["engine"] == "ollama" for row in report["choices"]))
        self.assertTrue(any("NVIDIA" in row["reason"] or "GPU" in row["reason"] for row in report["rejected"]))
        self.assertEqual(report["embed_model"], "nomic-embed-text")
        self.assertEqual(report["reranker"], "")
        small = rank(hw(8, 4, 100, ()), users=4)
        self.assertEqual(small["recommended"]["id"], "qwen2.5:3b")
        self.assertEqual(small["embed_model"], "all-minilm")
        self.assertTrue(report["cpu_only"])
        self.assertIn("Ollama", report["vllm_warning"])
        self.assertIn("vLLM", report["vllm_warning"])
        self.assertEqual(report["docling_image"], "cpu")
        self.assertIn("CPU image", report["docling_note"])
        self.assertIn("planning estimate", report["speed_note"])
        self.assertIn("4-bit", report["speed_note"])

    def test_few_cores_do_not_get_a_large_model_and_vllm_falls_back(self):
        wide = rank(hw(64, 2, 500, ()), users=1)
        self.assertEqual(wide["recommended"]["id"], "qwen2.5:1.5b")
        self.assertEqual(wide["recommended"]["engine"], "ollama")
        self.assertTrue(all(row["params_b"] <= 1.5 for row in wide["choices"]))
        asked = rank(PROFILE_CPU, users=2, engine="vllm")
        self.assertEqual(asked["recommended"]["engine"], "ollama")
        self.assertIn("will not be installed", asked["vllm_warning"])
        plan = plan_install(PROFILE_CPU, {"engine": "vllm", "concurrent_users": 2})
        self.assertEqual(plan["engine"], "ollama")
        self.assertIn("vLLM", plan["model_warning"])

    def test_two_core_us_only_cpu_picks_a_small_us_main_and_fast(self):
        from lib.models import role_preset, us_company

        machine = hw(16, 2, 80, ())
        report = rank(machine, users=1, engine="ollama", us_only=True)
        chosen = report["recommended"]
        self.assertIsNotNone(chosen)
        self.assertLessEqual(chosen["params_b"], 1.5)
        picked = find_candidate(chosen["id"])
        self.assertTrue(us_company(picked))
        self.assertIn("main", picked.roles)
        wider = rank(hw(32, 8, 200, ()), users=1, engine="ollama", us_only=True)
        self.assertGreater(wider["recommended"]["params_b"], 1.5)

        plan = plan_install(machine, {"engine": "ollama", "concurrent_users": 1, "us_only": True})
        main = find_candidate(plan["role_map"]["main"])
        fast = find_candidate(plan["role_map"]["fast"])
        self.assertLessEqual(main.params_b, 1.5)
        self.assertLessEqual(fast.params_b, 1.5)
        self.assertIn("main", main.roles)
        self.assertTrue({"fast", "main"} & set(fast.roles))
        self.assertTrue(us_company(main))
        self.assertTrue(us_company(fast))

        for name in ("finance", "schools"):
            preset = role_preset(name)
            answers = {
                "engine": "ollama",
                "concurrent_users": 1,
                "us_only": True,
                "role_map": dict(preset["roles"]),
                "model": preset["roles"]["main"],
            }
            if name == "schools":
                with self.assertRaises(ValueError) as schools_caught:
                    plan_install(machine, answers)
                self.assertIn("outside the United States", str(schools_caught.exception))
                continue
            fitted = plan_install(machine, answers)
            for role, model_id in fitted["role_map"].items():
                item = find_candidate(model_id)
                self.assertIsNotNone(item, (name, role, model_id))
                self.assertTrue(us_company(item), (name, role, model_id))
            self.assertLessEqual(find_candidate(fitted["role_map"]["main"]).params_b, 1.5)
            self.assertLessEqual(find_candidate(fitted["role_map"]["fast"]).params_b, 1.5)

        only = replace(
            find_candidate("llama3.2:3b"),
            id="example-wide:3b",
            ollama_tag="example-wide:3b",
            family="example-wide",
        )
        with self.assertRaises(ValueError) as caught:
            plan_install(
                machine,
                {"model": "example-wide:3b", "engine": "ollama", "us_only": True, "concurrent_users": 1},
                catalog=(only,),
            )
        self.assertIn("Pick a smaller model, or allow more cores.", str(caught.exception))

    def test_explicit_requests_are_not_swapped_and_side_roles_stay(self):
        from lib.models import FINANCE_ROLES, OriginError, assign_role

        machine = hw(16, 2, 80, ())
        wide = hw(32, 8, 200, ())
        message = "is from a maker outside the United States, and US-only is on. Pick a US-maker model."
        for box in (machine, wide):
            with self.assertRaises(ValueError) as caught:
                plan_install(
                    box,
                    {
                        "model": "qwen2.5:0.5b",
                        "engine": "ollama",
                        "us_only": True,
                        "concurrent_users": 1,
                        "allow_unfit": True,
                    },
                )
            self.assertIn(message, str(caught.exception))

        kept = plan_install(
            machine,
            {
                "engine": "ollama",
                "concurrent_users": 1,
                "us_only": True,
                "role_map": {"vision": "qwen2.5vl:7b"},
            },
        )
        self.assertEqual(kept["role_map"]["vision"], "qwen2.5vl:7b")
        with self.assertRaises(OriginError):
            build_env(
                {
                    "admin_email": "a@example.edu",
                    "groups": ["staff"],
                    "auth": "later",
                    "engine": "ollama",
                    "us_only": True,
                    "model": kept["model"],
                    "role_map": kept["role_map"],
                },
                load_versions(ROOT / "VERSIONS"),
                {},
            )

        allowed = plan_install(
            machine,
            {
                "model": "llama3.2:3b",
                "engine": "ollama",
                "us_only": True,
                "allow_unfit": True,
                "concurrent_users": 1,
            },
        )
        self.assertEqual(allowed["model"], "llama3.2:3b")
        self.assertEqual(allowed["ollama_model"], "llama3.2:3b")

        finance = plan_install(machine, {"engine": "ollama", "concurrent_users": 1, "us_only": True})
        for role in ("embed", "rerank", "vision", "guard", "speech"):
            self.assertEqual(finance["role_map"][role], FINANCE_ROLES[role], role)
        self.assertEqual(finance["model"], "granite3.1-moe:1b")
        self.assertIn("Q8_0", finance["model_why"])
        self.assertNotIn("4-bit", finance["model_why"])

        with self.assertRaises(ValueError) as open_caught:
            plan_install(
                machine,
                {"model": "llama3.2:3b", "engine": "ollama", "us_only": False, "concurrent_users": 1},
            )
        self.assertIn("Pick a smaller model, or allow more cores.", str(open_caught.exception))
        self.assertNotIn("qwen", str(open_caught.exception))

        open_plan = plan_install(machine, {"engine": "ollama", "concurrent_users": 1, "us_only": False})
        self.assertEqual(open_plan["model"], "qwen2.5:1.5b")
        self.assertEqual(open_plan["role_map"]["main"], open_plan["model"])
        env = build_env(
            {
                "admin_email": "a@example.edu",
                "groups": ["staff"],
                "auth": "later",
                "engine": "ollama",
                "us_only": False,
                "model": open_plan["model"],
                "ollama_model": open_plan["ollama_model"],
                "role_map": open_plan["role_map"],
            },
            load_versions(ROOT / "VERSIONS"),
            {},
        )
        self.assertEqual(env["WINGMAN_ROLE_MAIN"], env["WINGMAN_MODEL"])
        self.assertEqual(env["WINGMAN_ROLE_MAIN"], "qwen2.5:1.5b")

        llama = find_candidate("llama3.2:1b")
        self.assertEqual(llama.params_b, 1.2)
        self.assertEqual(llama.ollama_gb, 1.23)
        self.assertEqual(llama.ollama_quant, "Q8_0")
        self.assertEqual(llama.maker, "Meta")
        self.assertEqual(llama.hq_country, "US")
        self.assertEqual(llama.licence, "Llama 3.2 Community License")
        self.assertEqual(llama.roles, ("main", "fast"))
        self.assertEqual(
            llama.files,
            (("ollama-model", "74701a8c35f6c8d9a4b91f3f3497643001d63e0c7a84e085bed452548fa88d45"),),
        )
        report = rank(machine, users=1, engine="ollama", us_only=True)
        self.assertEqual(report["recommended"]["id"], "granite3.1-moe:1b")
        self.assertIn("llama3.2:1b", {row["id"] for row in report["choices"]})
        self.assertIn("Q8_0", next(row["why"] for row in report["choices"] if row["id"] == "llama3.2:1b"))
        self.assertEqual(assign_role({}, "fast", "llama3.2:1b", us_only=True)["fast"], "llama3.2:1b")

    def test_old_compute_capability_cannot_use_vllm(self):
        report = rank(hw(64, 8, 400, (gpu(24, 6.1, "P100"),)), users=4)
        self.assertEqual(report["recommended"]["id"], "gpt-oss:20b")
        self.assertEqual(report["recommended"]["engine"], "ollama")
        self.assertTrue(all(row["engine"] != "vllm" for row in report["choices"]))
        self.assertTrue(any("compute capability" in row["reason"] for row in report["rejected"]))

    def test_models_without_tool_calling_or_long_context_are_rejected(self):
        base = find_candidate("qwen2.5:7b")
        no_tools = replace(base, id="example-no-tools:7b", ollama_tag="example-no-tools:7b", family="example-no-tools", tools=False)
        short = replace(base, id="example-short:7b", ollama_tag="example-short:7b", family="example-short", context=8192)
        catalog = CATALOG + (no_tools, short)
        report = rank(PROFILE_24, users=4, catalog=catalog)
        offered = {row["id"] for row in report["choices"]}
        self.assertNotIn("example-no-tools:7b", offered)
        self.assertNotIn("example-short:7b", offered)
        self.assertTrue(all(row["tools"] and row["context"] >= 32768 for row in report["choices"]))
        reasons = {row["id"]: row["reason"] for row in report["rejected"]}
        self.assertIn("tool calling", reasons["example-no-tools:7b"])
        self.assertIn("32768", reasons["example-short:7b"])
        with self.assertRaises(ValueError) as caught:
            plan_install(PROFILE_24, {"model": "example-no-tools:7b", "engine": "vllm"}, catalog=catalog)
        self.assertIn("tool calling", str(caught.exception))

    def test_both_engines_only_lists_models_that_fit_twice(self):
        report = rank(PROFILE_10, users=2, engine="both")
        self.assertEqual(report["recommended"]["id"], "qwen2.5:3b")
        self.assertEqual(report["recommended"]["engine"], "both")
        self.assertTrue(all(row["engine"] == "both" for row in report["choices"]))

    def test_live_refresh_overrides_weight_and_drops_a_missing_tag(self):
        keep = find_candidate("qwen2.5:7b")
        gone = replace(keep, id="qwen2.5:9b", ollama_tag="qwen2.5:9b")
        other = find_candidate("llama3.1:8b")

        def fetch(url, timeout=8):
            if url.endswith("/library/qwen2.5/tags"):
                return '<a href="/library/qwen2.5:7b">qwen2.5:7b</a>'
            if url.endswith("/library/llama3.1/tags"):
                raise OSError("offline")
            if url.endswith("/Qwen/Qwen2.5-7B-Instruct-AWQ"):
                return json.dumps({"safetensors": {"total": 5 * 1024**3}})
            raise OSError(url)

        updated = refresh_catalog((keep, gone, other), fetch)
        ids = [item.ollama_tag for item in updated]
        self.assertEqual(ids, ["qwen2.5:7b", "llama3.1:8b"])
        self.assertAlmostEqual(updated[0].vllm_gb, 5.0, places=2)
        self.assertEqual(updated[1].vllm_gb, other.vllm_gb)

        def empty(url, timeout=8):
            if "/tags" in url:
                return "<html>no library links</html>"
            raise OSError(url)

        kept = refresh_catalog((keep, gone), empty)
        self.assertEqual([item.id for item in kept], ["qwen2.5:7b", "qwen2.5:9b"])

    def test_capability_grades_and_warns_instead_of_raising(self):
        self.assertTrue(grade("tool", {"message": {"content": "", "tool_calls": [{"function": {"name": "get_weather"}}]}})[0])
        empty = grade("tool", {"choices": [{"message": {"content": "", "tool_calls": []}}]})
        self.assertFalse(empty[0])
        self.assertIn("empty response", empty[1])
        native = probe_body("tool", "qwen3:8b", "webui")
        self.assertEqual(native["params"]["function_calling"], "native")
        self.assertFalse(native["think"])
        self.assertIn("tools", native)
        self.assertFalse(probe_body("tool", "qwen2.5:7b", "ollama")["think"])
        self.assertEqual(probe_body("tool", "qwen2.5:7b", "vllm")["reasoning_effort"], "none")
        self.assertTrue(grade("json", {"choices": [{"message": {"content": '{"ok": true}'}}]})[0])
        self.assertFalse(grade("json", {"message": {"content": "not json"}})[0])
        self.assertTrue(grade("doc", {"message": {"content": "# Weekly report\n\nStaffing is steady."}})[0])
        self.assertTrue(grade("rag", {"message": {"content": "The code is STAFF-CANARY-9421.\nSource: office-notes"}})[0])
        self.assertTrue(grade("rag", {"message": {"content": "", "thinking": "STAFF-CANARY-9421\nSource: office-notes"}})[0])
        self.assertFalse(probe_body("rag", "qwen2.5:0.5b", "ollama")["think"])
        self.assertFalse(grade("rag", {"message": {"content": "I do not know."}})[0])

        def chat(kind):
            if kind == "tool":
                raise RuntimeError("connection refused")
            return {"message": {"content": "nope"}}

        results = run_capability_suite(chat)
        self.assertEqual([item["name"] for item in results], ["tool", "json", "doc", "rag"])
        self.assertFalse(any(item["ok"] for item in results))
        self.assertIn("connection refused", results[0]["detail"])


class InstallPlanTests(unittest.TestCase):
    def test_plan_wires_vllm_without_turning_off_embeddings(self):
        plan = plan_install(PROFILE_24, {"concurrent_users": 4})
        self.assertEqual(plan["engine"], "vllm")
        self.assertEqual(plan["model"], "qwen2.5:7b")
        self.assertEqual(plan["vllm_quant"], "awq")
        self.assertTrue(plan["vllm_model"].endswith("AWQ"))
        answers = {
            "org_name": "Library",
            "admin_email": "admin@example.edu",
            "auth": "later",
            "groups": ["staff"],
            **plan,
        }
        env = build_env(setup.normalize(answers), load_versions(ROOT / "VERSIONS"), {})
        self.assertEqual(env["WINGMAN_ENGINE"], "vllm")
        self.assertEqual(env["ENABLE_OLLAMA_API"], "false")
        self.assertEqual(env["ENABLE_OPENAI_API"], "true")
        self.assertEqual(env["OPENAI_API_BASE_URL"], "http://vllm:8000/v1")
        self.assertEqual(env["OPENAI_API_BASE_URLS"], "http://vllm:8000/v1")
        self.assertEqual(env["RAG_EMBEDDING_ENGINE"], "ollama")
        self.assertEqual(env["RAG_EMBEDDING_MODEL"], "nomic-embed-text:v1.5")
        self.assertEqual(env["ENABLE_RAG_HYBRID_SEARCH"], "true")
        self.assertEqual(env["VLLM_QUANTIZATION"], "awq")
        self.assertEqual(env["VLLM_MAX_MODEL_LEN"], "32768")
        self.assertIn("vllm", setup.profiles_for(env))
        self.assertNotIn("vllm", setup.profiles_for({**env, "WINGMAN_E2E": "1"}))

    def test_both_keeps_distinct_names_and_a_32b_model_is_not_treated_as_3b(self):
        with self.assertRaises(ValueError) as caught:
            plan_install(PROFILE_2X48, {"engine": "both", "concurrent_users": 4})
        self.assertIn("10%", str(caught.exception))
        plan = plan_install(
            PROFILE_2X48,
            {"engine": "both", "concurrent_users": 4, "model": "qwen2.5:7b", "hybrid_search": False},
        )
        self.assertEqual(plan["engine"], "both")
        self.assertEqual(plan["model"], "qwen2.5:7b")
        self.assertIn("ollama-main", plan["memory_residents"])
        self.assertEqual(plan["tensor_parallel"], 2)
        answers = {
            "org_name": "Library",
            "admin_email": "admin@example.edu",
            "auth": "later",
            "groups": ["staff"],
            "engine": "both",
            "model": "qwen2.5:32b",
            "default_model": "vllm-qwen2.5:32b",
        }
        env = build_env(setup.normalize(answers), load_versions(ROOT / "VERSIONS"), {})
        self.assertEqual(env["ENABLE_OLLAMA_API"], "true")
        self.assertEqual(env["ENABLE_OPENAI_API"], "true")
        self.assertEqual(env["RAG_FULL_CONTEXT"], "false")
        self.assertEqual(env["DEFAULT_MODELS"], "wingman-main")
        self.assertEqual(env["WINGMAN_MODEL"], "vllm-qwen2.5:32b")
        self.assertEqual(env["TASK_MODEL"], "wingman-task")
        self.assertEqual(json.loads(env["DEFAULT_MODEL_PARAMS"])["function_calling"], "native")

    def test_vllm_addon_is_an_engine_not_a_checkbox(self):
        answers = setup.normalize(
            {"admin_email": "a@b.co", "groups": ["staff"], "addons": ["vllm", "searxng"], "auth": "later"}
        )
        self.assertEqual(answers["engine"], "vllm")
        self.assertNotIn("vllm", answers["addons"])
        self.assertIn("searxng", answers["addons"])

    def test_e2e_hardware_stays_on_the_tiny_model(self):
        os.environ["WINGMAN_E2E"] = "1"
        try:
            info = setup.hardware()
        finally:
            os.environ.pop("WINGMAN_E2E", None)
        self.assertEqual(info["recommended_model"], "qwen2.5:0.5b")
        self.assertIn("qwen2.5:0.5b", info["note"])
        self.assertEqual(info["engine"], "ollama")

    def test_compose_passes_quantization_and_does_not_publish_setup_ports(self):
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertIn("--quantization", compose)
        self.assertIn("${VLLM_QUANTIZATION:-awq}", compose)
        self.assertIn("${VLLM_MAX_MODEL_LEN:-32768}", compose)
        self.assertIn("${VLLM_GPU_MEMORY_UTILIZATION:-0.90}", compose)
        self.assertIn("--tensor-parallel-size", compose)
        self.assertIn("hf-cache:/root/.cache/huggingface", compose)
        self.assertNotIn("8787", compose)
        self.assertNotIn("5173", compose)
        self.assertNotIn("8790", compose)
        source = (ROOT / "lib" / "setup.py").read_text()
        self.assertIn('"up", "-d"', source)
        retire = '["docker", "compose", "-p", "wingman-laya", "down", "--remove-orphans", "--volumes"]'
        self.assertIn(retire, source)
        self.assertNotIn('"down"', source.replace(retire, ""))


class CommandTests(unittest.TestCase):
    def tearDown(self):
        os.environ.pop("WINGMAN_HARDWARE_JSON", None)

    def test_recommend_and_engine_commands(self):
        os.environ["WINGMAN_HARDWARE_JSON"] = json.dumps(
            {
                "ram_gb": 32,
                "cpu_cores": 8,
                "disk_free_gb": 200,
                "gpus": [{"name": "RTX 3080", "vram_gb": 10, "compute_capability": 8.6}],
            }
        )
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            cli.cmd_models_recommend(argparse.Namespace(users=2, vision=False, engine=None, offline=True))
        text = buffer.getvalue()
        self.assertIn("qwen2.5:7b", text)
        self.assertIn("ollama", text)
        self.assertIn("many people", text)

        tmp = Path("/tmp") / f"wingman-engine-{os.getpid()}"
        tmp.mkdir(parents=True, exist_ok=True)
        (tmp / "answers.json").write_text(
            json.dumps({"org_name": "Library", "admin_email": "a@b.co", "groups": ["staff"], "model": "qwen2.5:7b", "engine": "ollama"})
        )
        (tmp / "env").write_text(
            "WINGMAN_ENGINE=vllm\nWINGMAN_MODEL=qwen2.5:7b\nOPENAI_API_BASE_URL=http://vllm:8000/v1\nENABLE_OPENAI_API=true\nENABLE_OLLAMA_API=false\n"
        )
        original_state = cli.setup.STATE
        original_apply = cli.setup.apply
        original_euid = cli.os.geteuid
        seen = {}

        def fake_apply(raw, log=None):
            seen["raw"] = raw
            return {"url": "http://10.0.0.9", "admin_email": "a@b.co", "credentials_file": "/etc/wingman/admin-credentials", "domain_help": "dns"}

        cli.setup.STATE = tmp
        cli.setup.apply = fake_apply
        cli.os.geteuid = lambda: 0
        try:
            with redirect_stdout(io.StringIO()):
                cli.cmd_engine_set(argparse.Namespace(name="vllm"))
            status = io.StringIO()
            with redirect_stdout(status):
                cli.cmd_engine_status(argparse.Namespace())
        finally:
            cli.setup.STATE = original_state
            cli.setup.apply = original_apply
            cli.os.geteuid = original_euid
        self.assertEqual(seen["raw"]["engine"], "vllm")
        self.assertEqual(seen["raw"]["model"], "qwen2.5:7b")
        self.assertNotIn("allow_unfit", seen["raw"])
        self.assertIn("http://vllm:8000/v1", status.getvalue())
        lines = engine_status_lines({"WINGMAN_ENGINE": "both", "OPENAI_API_BASE_URL": "http://vllm:8000/v1"})
        self.assertTrue(any("http://vllm:8000/v1" in line for line in lines))


if __name__ == "__main__":
    unittest.main()
