"""Real Ollama registry manifests, not invented layers.

verify_ollama_manifest used to accept only the types the unit tests made up.
A live granite3.1-moe:1b pull stores the registry manifest as one extra
layer and was deleted. These fixtures are the registry documents, plus that
local file.
"""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from pathlib import Path

from lib.models import DigestError, MODEL_CATALOG, find_candidate, model_layer_digest, verify_ollama_manifest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "ollama-manifests"
MANIFEST_LAYER = "application/vnd.docker.distribution.manifest.v2+json"
MESSAGES = "application/vnd.ollama.image.messages"
LAYER_PINS = {
    "ollama-template": "application/vnd.ollama.image.template",
    "ollama-system": "application/vnd.ollama.image.system",
    "ollama-params": "application/vnd.ollama.image.params",
}


def _tag(path: Path) -> str:
    return path.name.removeprefix("registry-").removesuffix(".json").rsplit("-", 1)[0] + ":" + path.name.removesuffix(".json").rsplit("-", 1)[1]


def _candidate(tag: str):
    item = find_candidate(tag)
    if item is None:
        raise AssertionError(tag)
    return item


class RealManifestTests(unittest.TestCase):
    def test_the_live_granite_manifest_is_accepted(self) -> None:
        item = find_candidate("granite3.1-moe:1b")
        manifest = json.loads((FIXTURES / "granite3.1-moe-1b.json").read_text())
        model = dict(item.files)["ollama-model"]
        verify_ollama_manifest(item, manifest, model)
        self.assertEqual(
            model_layer_digest(manifest),
            "sha256:" + model,
        )
        with self.assertRaises(DigestError):
            verify_ollama_manifest(item, manifest, "0" * 64)

    def test_every_registry_manifest_matches_its_catalog_pins(self) -> None:
        paths = sorted(FIXTURES.glob("registry-*.json"))
        tags = []
        for path in paths:
            tag = _tag(path)
            tags.append(tag)
            item = _candidate(tag)
            manifest = json.loads(path.read_text())
            model = dict(item.files)["ollama-model"]
            verify_ollama_manifest(item, manifest, model)
            self.assertEqual(model_layer_digest(manifest), "sha256:" + model)
        expected = sorted(item.ollama_tag for item in MODEL_CATALOG if ":" in (item.ollama_tag or ""))
        self.assertEqual(sorted(tags), expected)
        self.assertGreaterEqual(len(tags), 26)

    def test_a_pulled_copy_may_store_the_registry_manifest_as_a_layer(self) -> None:
        for path in sorted(FIXTURES.glob("registry-*.json")):
            item = _candidate(_tag(path))
            manifest = json.loads(path.read_text())
            manifest["layers"] = list(manifest["layers"]) + [
                {"mediaType": MANIFEST_LAYER, "digest": "sha256:" + "ab" * 32, "size": 858}
            ]
            verify_ollama_manifest(item, manifest, dict(item.files)["ollama-model"])

    def test_a_docker_manifest_layer_is_not_a_weight(self) -> None:
        item = find_candidate("granite3.1-moe:1b")
        manifest = json.loads((FIXTURES / "granite3.1-moe-1b.json").read_text())
        manifest["layers"] = list(manifest["layers"])
        manifest["layers"][-1] = dict(manifest["layers"][-1], size=2_000_000)
        with self.assertRaises(DigestError) as caught:
            verify_ollama_manifest(item, manifest, dict(item.files)["ollama-model"])
        self.assertIn("small document", str(caught.exception))

    def test_an_unpinned_messages_layer_is_refused(self) -> None:
        item = find_candidate("all-minilm:22m")
        manifest = json.loads((FIXTURES / "registry-all-minilm-22m.json").read_text())
        model = dict(item.files)["ollama-model"]
        manifest["layers"] = list(manifest["layers"]) + [
            {"mediaType": MESSAGES, "digest": "sha256:" + "cd" * 32, "size": 40}
        ]
        with self.assertRaises(DigestError) as caught:
            verify_ollama_manifest(item, manifest, model)
        self.assertIn("messages", str(caught.exception))
        self.assertIn("no pin", str(caught.exception))
        self.assertTrue(model_layer_digest(manifest).endswith(model))
        digest = "cd" * 32
        pinned = replace(item, files=item.files + (("ollama-messages", digest),))
        verify_ollama_manifest(pinned, manifest, model)
        wrong = replace(item, files=item.files + (("ollama-messages", "ab" * 32),))
        with self.assertRaises(DigestError):
            verify_ollama_manifest(wrong, manifest, model)

    def test_an_unknown_type_is_refused(self) -> None:
        item = find_candidate("all-minilm:22m")
        manifest = json.loads((FIXTURES / "registry-all-minilm-22m.json").read_text())
        manifest["layers"] = list(manifest["layers"]) + [
            {"mediaType": "application/vnd.ollama.image.evil", "digest": "sha256:" + "ef" * 32}
        ]
        with self.assertRaises(DigestError) as caught:
            verify_ollama_manifest(item, manifest, dict(item.files)["ollama-model"])
        self.assertIn("not allowed", str(caught.exception))
        self.assertIn("evil", str(caught.exception))

    def test_a_second_docker_manifest_layer_is_refused(self) -> None:
        item = find_candidate("granite3.1-moe:1b")
        manifest = json.loads((FIXTURES / "granite3.1-moe-1b.json").read_text())
        manifest["layers"] = list(manifest["layers"]) + [
            {"mediaType": MANIFEST_LAYER, "digest": "sha256:" + "ab" * 32, "size": 100}
        ]
        with self.assertRaises(DigestError) as caught:
            verify_ollama_manifest(item, manifest, dict(item.files)["ollama-model"])
        self.assertIn("more than one", str(caught.exception))

    def test_an_unpinned_template_system_or_params_layer_is_refused(self) -> None:
        item = find_candidate("qwen2.5vl:7b")
        manifest = json.loads((FIXTURES / "registry-qwen2.5vl-7b.json").read_text())
        model = dict(item.files)["ollama-model"]
        for pin in ("ollama-template", "ollama-system", "ollama-params"):
            files = tuple(pair for pair in item.files if pair[0] != pin)
            stripped = replace(item, files=files)
            with self.assertRaises(DigestError) as caught:
                verify_ollama_manifest(stripped, manifest, model)
            self.assertIn(pin.removeprefix("ollama-"), str(caught.exception))
            self.assertIn("no pin", str(caught.exception))

    def test_every_ollama_model_has_a_registry_fixture_and_matching_pins(self) -> None:
        checked = 0
        for item in MODEL_CATALOG:
            pins = dict(item.files)
            if "ollama-model" not in pins:
                continue
            path = FIXTURES / f"registry-{item.ollama_tag.replace(':', '-')}.json"
            self.assertTrue(path.is_file(), item.id)
            manifest = json.loads(path.read_text())
            by_type: dict[str, list[str]] = {}
            for layer in manifest["layers"]:
                by_type.setdefault(str(layer["mediaType"]), []).append(
                    str(layer["digest"]).removeprefix("sha256:")
                )
            for pin_name, media in LAYER_PINS.items():
                digests = by_type.get(media) or []
                if pin_name in pins:
                    self.assertEqual([pins[pin_name]], digests, f"{item.id} {pin_name}")
                else:
                    self.assertEqual([], digests, f"{item.id} {pin_name} layer is not pinned")
            checked += 1
        self.assertGreaterEqual(checked, 26)

    def test_the_local_granite_digests_match_the_registry_document(self) -> None:
        local = json.loads((FIXTURES / "granite3.1-moe-1b.json").read_text())
        registry = json.loads((FIXTURES / "registry-granite3.1-moe-1b.json").read_text())

        def digests(doc: dict, media: str) -> list[str]:
            return [layer["digest"] for layer in doc["layers"] if layer["mediaType"] == media]

        for media in LAYER_PINS.values():
            self.assertEqual(digests(local, media), digests(registry, media), media)
        item = find_candidate("granite3.1-moe:1b")
        verify_ollama_manifest(item, local, dict(item.files)["ollama-model"])
