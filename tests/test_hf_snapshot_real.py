"""Hugging Face snapshots shaped from a real snapshot_download.

The file list is the Granite reranker at d09d3d6971b689bf9c23839e45a470874d46e13a
after snapshot_download(local_dir=...). Support-file hashes are the sha256 of
the files at each catalog revision on 2026-11-22. Weight hashes already matched
the LFS oid at that revision.
"""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

# Relative paths from snapshot_download of
# ibm-granite/granite-embedding-reranker-english-r2 @ d09d3d6971b689bf9c23839e45a470874d46e13a.
GRANITE_SNAPSHOT_PATHS = (
    ".cache/huggingface/.gitignore",
    ".cache/huggingface/CACHEDIR.TAG",
    ".cache/huggingface/download/.gitattributes.metadata",
    ".cache/huggingface/download/README.md.metadata",
    ".cache/huggingface/download/config.json.metadata",
    ".cache/huggingface/download/model.safetensors.metadata",
    ".cache/huggingface/download/special_tokens_map.json.metadata",
    ".cache/huggingface/download/tokenizer.json.metadata",
    ".cache/huggingface/download/tokenizer_config.json.metadata",
    ".cache/huggingface/trees/d09d3d6971b689bf9c23839e45a470874d46e13a.json",
    ".gitattributes",
    "README.md",
    "LICENSE",
    "assets/BEIR-bge-en-v1.5.png",
    "config.json",
    "model.safetensors",
    "special_tokens_map.json",
    "tokenizer.json",
    "tokenizer_config.json",
)

LOADER_FILES = (
    "config.json",
    "model.safetensors",
    "special_tokens_map.json",
    "tokenizer.json",
    "tokenizer_config.json",
)

# openai/whisper-base @ e37978b90ca9030d5170a5c07aadb050351a65bb, listed from the Hub.
WHISPER_SNAPSHOT_PATHS = (
    ".gitattributes",
    "README.md",
    "added_tokens.json",
    "config.json",
    "flax_model.msgpack",
    "generation_config.json",
    "merges.txt",
    "model.safetensors",
    "normalizer.json",
    "preprocessor_config.json",
    "pytorch_model.bin",
    "special_tokens_map.json",
    "tf_model.h5",
    "tokenizer.json",
    "tokenizer_config.json",
    "vocab.json",
)
WHISPER_LEGACY = ("pytorch_model.bin", "flax_model.msgpack", "tf_model.h5")

# sha256 of the real file at the pinned revision. Not a synthetic digest.
REAL_SUPPORT_PINS = {
    "qwen2.5:0.5b": {
        "config.json": "bd20ae34a91eb38230b870d39f56677d1cda1e8b6688ad627e6efb6ca9f44090",
        "generation_config.json": "091fc0fd8cf33ecb3ded1399ffe17cca80fefdb167ac4c241c1ca42c6bc116e5",
        "merges.txt": "599bab54075088774b1733fde865d5bd747cbcc7a547c5bc12610e874e26f5e3",
        "tokenizer.json": "c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539",
        "tokenizer_config.json": "5b5d4f65d0acd3b2d56a35b56d374a36cbc1c8fa5cf3b3febbbfabf22f359583",
        "vocab.json": "ca10d7e9fb3ed18575dd1e277a2579c16d108e32f27439684afa0e10b1440910",
    },
    "qwen2.5:7b": {
        "model.safetensors.index.json": "559b6859f37625080bf49eea80806ecc2f859a13b316b7fae2ff4432b6308e36",
    },
    "qwen2.5vl:7b": {
        "added_tokens.json": "58b54bbe36fc752f79a24a271ef66a0a0830054b4dfad94bde757d851968060b",
        "chat_template.json": "94174d7176c52a7192f96fc34eb2cf23c7c2059d63cdbfadca1586ba89731fb7",
        "preprocessor_config.json": "549c158011407dfb750d9ec578047cf76f5bfe365cd0aa069a50137d3f98d9dd",
    },
    "llama3.1:8b": {
        "special_tokens_map.json": "8482e6b67fa8244c2c5265ba4e9bc0f1fbfd150b140d6cf86722d5a37ac81e25",
    },
    "ibm-granite/granite-embedding-reranker-english-r2": {
        "config.json": "bcefb1b941a5860a41cfe83a527cf50172cc59cd2b6275b67cbd228b02a9e12f",
        "special_tokens_map.json": "ea97ecdbcc73713039d8d64dbb05e3689495c96657fbd9a18f5bed381be81049",
        "tokenizer.json": "39bc3f741c62ba10b6f412f2bfaf2ee0e3241bd3801c3a056bb4e0dbdabcf416",
        "tokenizer_config.json": "fd514e3fd112962cfd80ee86828cc970dfdfa2b8176eb5a469d200b241c656b5",
    },
    "BAAI/bge-reranker-v2-m3": {
        "config.json": "13dcd6c31d9fec9d1d8e158702072f62d7fa7d312a64b9fe057bec9a08cfe41a",
        "sentencepiece.bpe.model": "cfc8146abe2a0488e9e2a0c56de7952f7c11ab059eca145a0a727afce0db2865",
    },
    "openai/whisper-base": {
        "added_tokens.json": "9715fd2243b6f06a5858b5e32950d2853f73dd5bc201aafcf76f5082a2d8acd1",
        "config.json": "a153c53883a6799b6f056b4a8d1a515c9926d03994682ba88a7616618d7da0c1",
        "generation_config.json": "444b3f636d2fff89dd9ecf549e2a085b61f7ff0fa0246d4628bac6a3b8cc9ba4",
        "merges.txt": "2df2990a395e35e8dfbc7511e08c12d56018d8d04691e0133e5d63b21e154dc6",
        "normalizer.json": "bf1c507dc8724ca9cf9903640dacfb69dae2f00edee4f21ceba106a7392f26dd",
        "preprocessor_config.json": "9b5cd03a36fbb8a627c64d98a5b5b126ead95a77720723944487311f0110b666",
        "special_tokens_map.json": "e67ae3a0aaa99abcd9f187138e12db1f65c16a14761c50ef10eef2c174a7a691",
        "tokenizer.json": "27fc476bfe7f17299480be2273fc0608e4d5a99aba2ab5dec5374b4482d1a566",
        "tokenizer_config.json": "2a4c4281cf9f51ac6ccc406fdc711a087afe6530f671fa7b80953edc498275ce",
        "vocab.json": "8f680bba319e01a653d2e8a5dbc17a9157179e0576e6ce74ce0c06356c6e24f9",
    },
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_tree(folder: Path, paths: tuple[str, ...]) -> dict[str, bytes]:
    blobs = {}
    for rel in paths:
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        blob = f"bytes:{rel}".encode()
        path.write_bytes(blob)
        blobs[rel] = blob
    return blobs


class RealSnapshotTests(unittest.TestCase):
    def test_catalog_pins_match_the_real_support_files(self):
        from lib.models import find_candidate

        for model_id, expected in REAL_SUPPORT_PINS.items():
            item = find_candidate(model_id)
            pins = dict(item.files)
            for name, digest in expected.items():
                self.assertEqual(pins.get(name), digest, f"{model_id} {name}")

    def test_a_real_snapshot_layout_passes_and_loader_files_stay_pinned(self):
        from lib.models import DigestError, find_candidate, verify_vllm_directory

        item = find_candidate("ibm-granite/granite-embedding-reranker-english-r2")
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        folder = root / "snapshot"
        blobs = _write_tree(folder, GRANITE_SNAPSHOT_PATHS)
        pinned = tuple((name, _sha(blobs[name])) for name in LOADER_FILES)
        shaped = replace(item, files=pinned)
        verify_vllm_directory(shaped, folder)

        old = root / "old-full"
        old_paths = tuple(rel for rel in GRANITE_SNAPSHOT_PATHS if not rel.startswith(".cache/"))
        old_blobs = _write_tree(old, old_paths)
        old_pins = tuple((name, _sha(old_blobs[name])) for name in LOADER_FILES)
        verify_vllm_directory(replace(item, files=old_pins), old)

        for danger in ("extra.py", "lib.so", "weights.pkl", "model.pt", "model.pth", "pytorch_model.bin"):
            (folder / danger).write_bytes(b"nope")
            with self.assertRaises(DigestError):
                verify_vllm_directory(shaped, folder)
            (folder / danger).unlink()

        (folder / "added_tokens.json").write_text("{}\n")
        with self.assertRaises(DigestError) as caught:
            verify_vllm_directory(shaped, folder)
        self.assertIn("added_tokens.json", str(caught.exception))

    def test_a_quarantine_disk_error_is_logged_and_the_hash_check_still_runs(self):
        from lib.models import find_candidate, hf_snapshot_ready

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        item = find_candidate("openai/whisper-base")
        folder = root / item.id.replace("/", "--")
        folder.mkdir(parents=True)
        seen = []

        def boom(*_args, **_kwargs):
            raise OSError("read-only")

        def verify(*_args, **_kwargs):
            seen.append("verify")

        with patch("lib.models.HF_DIR", lambda: root), patch("lib.models.quarantine_legacy_formats", boom), patch(
            "lib.models.verify_vllm_directory", verify
        ):
            self.assertTrue(hf_snapshot_ready(item))
        self.assertEqual(seen, ["verify"])

    def test_quarantine_records_the_standard_audit_directory(self):
        source = (Path(__file__).resolve().parents[1] / "lib" / "models.py").read_text()
        self.assertNotIn('folder.parent / "audit"', source)
        self.assertIn('env_get("WINGMAN_AUDIT_DIR", "/srv/wingman/audit")', source)
        text = (Path(__file__).resolve().parents[1] / "docs" / "ADMIN.md").read_text()
        self.assertIn("relative symlink", text.lower())
        self.assertIn("moved back", text.lower())

    def test_download_patterns_include_the_pinned_support_files(self):
        from lib.models import download_hf_snapshot, find_candidate

        item = find_candidate("ibm-granite/granite-embedding-reranker-english-r2")
        seen = []

        def capture(argv, **_kwargs):
            seen.append(argv)

            class Done:
                returncode = 0

            return Done()

        class Account:
            pw_uid = 997
            pw_gid = 997

        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        with patch("lib.models.subprocess.run", capture), patch("pwd.getpwnam", return_value=Account()):
            download_hf_snapshot(item, folder / "staging", item.revision)
        patterns = seen[0][-1].split("\n")
        for name in ("config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "model.safetensors"):
            self.assertIn(name, patterns)
        self.assertNotIn("README.md", patterns)
        self.assertNotIn("pytorch_model.bin", patterns)

    def test_preseed_keeps_a_verified_reranker_when_the_window_is_closed(self):
        from lib.models import DigestError, find_candidate, preseed_granite_cache, snapshot_revision

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        item = find_candidate("ibm-granite/granite-embedding-reranker-english-r2")
        revision = snapshot_revision(item, {})
        installed = root / "hub" / ("models--" + item.id.replace("/", "--")) / "snapshots" / revision
        installed.mkdir(parents=True)
        calls = []

        def fetch(*_args):
            calls.append("fetch")
            raise DigestError("This change needs a download.")

        def ready(_candidate, folder):
            if Path(folder) != installed:
                raise DigestError("not the installed folder")

        with patch("lib.models.verify_vllm_directory", ready):
            folder = preseed_granite_cache(root, fetch, {})
        self.assertEqual(calls, [])
        self.assertEqual(folder, installed)

        def missing(_candidate, _folder):
            raise DigestError("The snapshot does not match.")

        with patch("lib.models.verify_vllm_directory", missing):
            with self.assertRaises(DigestError):
                preseed_granite_cache(root, fetch, {})
        self.assertEqual(calls, ["fetch"])


class LegacyQuarantineTests(unittest.TestCase):
    def _whisper(self, root: Path, *, mismatch: bool = False, extra: str = ""):
        from lib.models import find_candidate

        item = find_candidate("openai/whisper-base")
        folder = root / item.id.replace("/", "--")
        names = [name for name, _digest in item.files if not str(name).startswith("ollama-")]
        paths = list(dict.fromkeys((*names, *WHISPER_SNAPSHOT_PATHS)))
        if extra:
            paths.append(extra)
        blobs = _write_tree(folder, tuple(paths))
        blob = root / "blob-store" / "pytorch"
        blob.parent.mkdir(parents=True)
        blob.write_bytes(blobs["pytorch_model.bin"])
        link = folder / "pytorch_model.bin"
        link.unlink()
        link.symlink_to(blob)
        pins = []
        for name in names:
            digest = _sha(blobs[name])
            if mismatch and name == "model.safetensors":
                digest = "0" * 64
            pins.append((name, digest))
        return replace(item, files=tuple(pins)), folder, blob

    def test_an_old_whisper_folder_is_quarantined_and_a_second_call_does_nothing(self):
        from lib.models import hf_snapshot_ready

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        item, folder, blob = self._whisper(root)
        audit = root / "office-audit"
        with patch("lib.models.HF_DIR", lambda: root), patch.dict(os.environ, {"WINGMAN_AUDIT_DIR": str(audit)}):
            self.assertTrue(hf_snapshot_ready(item))
            self.assertTrue(hf_snapshot_ready(item))
        for name in WHISPER_LEGACY:
            self.assertFalse((folder / name).exists())
        kept = blob.read_bytes()
        self.assertTrue(kept)
        quarantine = root / ".wingman-quarantine"
        moved = list(quarantine.glob("openai--whisper-base-*"))
        self.assertEqual(len(moved), 1)
        self.assertEqual(stat.S_IMODE(quarantine.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(moved[0].stat().st_mode), 0o700)
        for name in WHISPER_LEGACY:
            dest = moved[0] / name
            self.assertTrue(dest.exists() or dest.is_symlink())
        self.assertTrue((moved[0] / "pytorch_model.bin").is_symlink())
        self.assertTrue(blob.is_file())
        lines = []
        for path in audit.glob("*.jsonl"):
            lines.extend(line for line in path.read_text().splitlines() if line.strip())
        self.assertFalse((root / "audit").exists())
        self.assertEqual(len(lines), 1)
        self.assertIn("quarantine", lines[0])
        for name in WHISPER_LEGACY:
            self.assertIn(name, lines[0])

    def test_a_mismatched_pin_moves_nothing_and_is_refused(self):
        from lib.models import hf_snapshot_ready

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        item, folder, _blob = self._whisper(root, mismatch=True)
        with patch("lib.models.HF_DIR", lambda: root):
            self.assertFalse(hf_snapshot_ready(item))
        for name in WHISPER_LEGACY:
            self.assertTrue((folder / name).exists() or (folder / name).is_symlink())
        self.assertFalse((root / ".wingman-quarantine").exists())

    def test_an_added_python_file_is_refused(self):
        from lib.models import hf_snapshot_ready

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        item, folder, _blob = self._whisper(root, extra="extra.py")
        (folder / "weights.bin").write_bytes(b"stray")
        with patch("lib.models.HF_DIR", lambda: root):
            self.assertFalse(hf_snapshot_ready(item))
        self.assertTrue((folder / "extra.py").is_file())
        self.assertTrue((folder / "weights.bin").is_file())
        for name in WHISPER_LEGACY:
            self.assertFalse((folder / name).exists() or (folder / name).is_symlink())


class DebVersionTests(unittest.TestCase):
    def _version(self, dev: bool) -> str:
        env = os.environ.copy()
        if dev:
            env["WINGMAN_DEV_BUILD"] = "1"
        else:
            env.pop("WINGMAN_DEV_BUILD", None)
        proc = subprocess.run(
            [
                "bash",
                "-c",
                'set -euo pipefail; source <(sed -n \'/^deb_version()/,/^}/p\' packaging/build-deb.sh); deb_version "$1"',
                "bash",
                str(ROOT),
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_plain_deb_version_and_dev_builds_sort(self):
        plain = (ROOT / "VERSION").read_text().strip()
        self.assertEqual(self._version(False), plain)
        dev = self._version(True)
        self.assertRegex(dev, rf"^{plain}\+git[0-9]+\.[0-9a-f]+$")
        stamp = dev.split("+git", 1)[1].split(".", 1)[0]
        short = dev.rsplit(".", 1)[1]
        self.assertNotEqual(short, stamp)
        older = f"{plain}+git1700000000.fff"
        newer = f"{plain}+git1700000001.000"
        self.assertEqual(subprocess.call(["dpkg", "--compare-versions", plain, "lt", older]), 0)
        self.assertEqual(subprocess.call(["dpkg", "--compare-versions", older, "lt", newer]), 0)
        # A bare sha suffix is not commit order: fff sorts after 000.
        self.assertNotEqual(subprocess.call(["dpkg", "--compare-versions", f"{plain}+gitfff", "lt", f"{plain}+git000"]), 0)
        log = subprocess.check_output(["git", "-C", str(ROOT), "log", "-2", "--format=%ct %h"], text=True).splitlines()
        newest, previous = log[0].split(), log[1].split()
        left = f"{plain}+git{previous[0]}.{previous[1]}"
        right = f"{plain}+git{newest[0]}.{newest[1]}"
        self.assertEqual(subprocess.call(["dpkg", "--compare-versions", left, "lt", right]), 0)

    def test_a_dev_build_outside_git_uses_a_plain_dev_suffix(self):
        plain = (ROOT / "VERSION").read_text().strip()
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        (root / "VERSION").write_text(plain + "\n")
        env = os.environ.copy()
        env["WINGMAN_DEV_BUILD"] = "1"
        proc = subprocess.run(
            [
                "bash",
                "-c",
                'set -euo pipefail; source <(sed -n \'/^deb_version()/,/^}/p\' packaging/build-deb.sh); deb_version "$1"',
                "bash",
                str(root),
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), f"{plain}+dev")


class CatalogJobTests(unittest.TestCase):
    def test_a_broken_catalog_state_does_not_crash_the_catalog_job(self):
        from scripts.jobs import catalog

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        (root / "env").write_text("WINGMAN_NETWORK_MODE=airgap\n")
        (root / "answers.json").write_text('{"network_mode": "airgap"}\n')
        (root / "network-mode.json").write_text(
            '{"mode": "airgap", "applied": true, "actor": "root", "reason": "saved", "at": "2026-11-01T00:00:00Z", '
            '"kind": "switch", "boot_id": "boot", "pending": null, "hours": 0, "until": ""}\n'
        )
        (root / "catalog-state.json").write_text("{")
        previous = os.environ.get("WINGMAN_STATE_DIR")
        os.environ["WINGMAN_STATE_DIR"] = str(root)
        try:
            from io import StringIO
            from contextlib import redirect_stdout

            buffer = StringIO()
            with redirect_stdout(buffer):
                code = catalog()
        finally:
            if previous is None:
                os.environ.pop("WINGMAN_STATE_DIR", None)
            else:
                os.environ["WINGMAN_STATE_DIR"] = previous
        self.assertEqual(code, 0)
        text = buffer.getvalue().lower()
        self.assertIn("catalog state", text)
        admin = (ROOT / "docs" / "ADMIN.md").read_text().lower()
        self.assertIn("expires", admin)
        self.assertIn("signed again", admin)
