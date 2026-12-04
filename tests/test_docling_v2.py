"""OCR defaults, the Docling pin, and Granite Docling V2 staying off."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.docling_v2 import (
    REPO,
    VLM_FIELDS,
    fetch_weights,
    gpu_override,
    is_scanned_pdf,
    prepare_request,
    weights_ready,
)
from lib.render_env import DOCLING_PARAMS, build_env, load_versions
from lib.setup import normalize, profiles_for

ROOT = Path(__file__).resolve().parents[1]
OCR = '{"pipeline":"standard","do_ocr":true,"ocr_lang":["eng"],"ocr_custom_config":{"kind":"tesseract_cli","lang":["eng"],"psm":1},"table_mode":"accurate"}'


def _answers() -> dict:
    return normalize(
        {"org_name": "Library", "admin_email": "admin@example.edu", "auth": "later", "groups": ["staff"]}
    )


def _multipart(fields: dict[str, str], payload: bytes) -> tuple[str, bytes]:
    boundary = "----wingman"
    chunks = []
    for name, value in fields.items():
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    chunks.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="scan.pdf"\r\n'
        f"Content-Type: application/pdf\r\n\r\n".encode()
        + payload
        + b"\r\n"
    )
    chunks.append(f"--{boundary}--\r\n".encode())
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


class DoclingDefaultTests(unittest.TestCase):
    def test_ocr_is_on_and_v2_is_off(self) -> None:
        versions = load_versions(ROOT / "VERSIONS")
        self.assertIn("docling-serve-cpu:v1.41.0@sha256:01150ae379e663bfd8667a499d056f0ec6464fc2952c5ca01f7af58216239453", versions["DOCLING_IMAGE"])
        self.assertIn("docling-serve-cu128:v1.41.0@sha256:", versions["DOCLING_VLM_GPU_IMAGE"])
        env = build_env(_answers(), versions, {})
        self.assertEqual(env["DOCLING_PARAMS"], OCR)
        self.assertEqual(DOCLING_PARAMS, OCR)
        self.assertIn('"psm":1', DOCLING_PARAMS)
        self.assertIn("tesseract_cli", DOCLING_PARAMS)
        self.assertEqual(env["DOCLING_SERVER_URL"], "http://docling-route:5001")
        self.assertEqual(env["WINGMAN_DOCLING_VLM"], "0")
        self.assertNotIn("docling-vlm", profiles_for(env))
        compose = (ROOT / "compose" / "docker-compose.yml").read_text()
        self.assertIn('profiles: ["docling-vlm"]', compose)
        route = compose.split("docling-route:", 1)[1][:500]
        self.assertIn('profiles: ["docling"]', route)
        self.assertIn("tesseract --list-langs", compose)
        self.assertIn("tesseract-langpack-eng", compose)
        self.assertNotIn("granite-docling-v2", (ROOT / "lib" / "render_env.py").read_text())
        self.assertNotIn(REPO, (ROOT / "lib" / "setup.py").read_text())

    def test_the_switch_points_scanned_pdfs_at_the_router(self) -> None:
        answers = _answers()
        answers["docling_vlm"] = True
        env = build_env(answers, load_versions(ROOT / "VERSIONS"), {})
        self.assertEqual(env["DOCLING_SERVER_URL"], "http://docling-route:5001")
        self.assertEqual(env["WINGMAN_DOCLING_VLM"], "1")
        self.assertEqual(env["DOCLING_PARAMS"], OCR)
        self.assertIn("docling-vlm", profiles_for(env))


class RouteTests(unittest.TestCase):
    def test_only_a_scanned_pdf_uses_the_vlm(self) -> None:
        scan = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n"
        text = b"%PDF-1.4\n/Font <</F1 1 0 R>>\n"
        self.assertTrue(is_scanned_pdf(scan))
        self.assertFalse(is_scanned_pdf(text))
        self.assertFalse(is_scanned_pdf(b"not a pdf"))
        kind, content_type, body = prepare_request(*_multipart({"pipeline": "standard", "to_formats": "md"}, scan))
        self.assertEqual(kind, "vlm")
        self.assertIn(b"multipart/form-data", content_type.encode())
        self.assertIn(b"\r\nvlm\r\n", body)
        self.assertNotIn(b"\r\nstandard\r\n", body)
        self.assertIn(VLM_FIELDS["vlm_pipeline_model_local"].encode(), body)
        self.assertIn(b"/models/ibm-granite--granite-docling-v2-500m", body)
        plain, _ctype, unchanged = prepare_request(*_multipart({"pipeline": "standard"}, text))
        self.assertEqual(plain, "standard")
        self.assertIn(b"\r\nstandard\r\n", unchanged)
        self.assertNotIn(b"granite-docling-v2", unchanged)

    def test_weights_download_only_when_missing_and_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "weights"
            calls = []
            with self.assertRaises(SystemExit):
                fetch_weights(folder, "This change needs a download.", calls.append)
            self.assertEqual(calls, [])
            self.assertFalse(weights_ready(folder))

            def download(dest: Path) -> None:
                calls.append(dest)
                (dest / "config.json").write_text("{}\n")

            self.assertEqual(fetch_weights(folder, "", download), "downloaded")
            self.assertEqual(len(calls), 1)
            self.assertEqual(fetch_weights(folder, "This change needs a download.", calls.append), "present")
            self.assertEqual(len(calls), 1)

    def test_gpu_override_is_the_pinned_cuda_image(self) -> None:
        image = load_versions(ROOT / "VERSIONS")["DOCLING_VLM_GPU_IMAGE"]
        text = gpu_override(image)
        self.assertIn(image, text)
        self.assertIn("gpus: all", text)
        self.assertIn("docling-vlm:", text)


class CommandTests(unittest.TestCase):
    def test_enable_and_disable_are_the_switch(self) -> None:
        from lib.cli import build_parser

        enable = build_parser().parse_args(["docling-v2", "enable"])
        disable = build_parser().parse_args(["docling-v2", "disable"])
        self.assertEqual(enable.func.__name__, "cmd_docling_v2")
        self.assertEqual(enable.docling_v2_command, "enable")
        self.assertEqual(disable.docling_v2_command, "disable")


class ImageGuardTests(unittest.TestCase):
    def test_a_missing_image_keeps_the_loaded_pin(self) -> None:
        from lib.docling_v2 import IMPORT_NOTE, keep_loaded_images, pdf_text, reader_decision

        proposed = {"DOCLING_IMAGE": "quay.io/docling-project/docling-serve-cpu:v1.41.0@sha256:01150ae379e663bfd8667a499d056f0ec6464fc2952c5ca01f7af58216239453"}
        current = {"DOCLING_IMAGE": "quay.io/docling-project/docling-serve-cpu:v1.37.0@sha256:old"}

        class Missing:
            returncode = 1

        class Present:
            returncode = 0

        kept, note = keep_loaded_images(proposed, current, runner=lambda *_args, **_kwargs: Missing())
        self.assertEqual(kept["DOCLING_IMAGE"], current["DOCLING_IMAGE"])
        self.assertIn("Import update file", note)
        self.assertIn(IMPORT_NOTE, note)
        loaded, clear = keep_loaded_images(proposed, current, runner=lambda *_args, **_kwargs: Present())
        self.assertEqual(loaded["DOCLING_IMAGE"], proposed["DOCLING_IMAGE"])
        self.assertEqual(clear, "")
        text = b"%PDF-1.4\n/Font <</F1 1 0 R>>\n(Hello) Tj\n"
        scan = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n"
        self.assertEqual(reader_decision(text, healthy=False), "text")
        self.assertEqual(reader_decision(scan, healthy=False), "refuse")
        self.assertEqual(reader_decision(text, healthy=True), "forward")
        self.assertIn("Hello", pdf_text(text))

    def test_a_tag_digest_pin_is_loaded_when_the_digest_is_on_disk(self) -> None:
        from lib.docling_v2 import IMPORT_NOTE, image_loaded, keep_loaded_images

        pin = "quay.io/docling-project/docling-serve-cpu:v1.41.0@sha256:01150ae379e663bfd8667a499d056f0ec6464fc2952c5ca01f7af58216239453"
        digest = "quay.io/docling-project/docling-serve-cpu@sha256:01150ae379e663bfd8667a499d056f0ec6464fc2952c5ca01f7af58216239453"

        class Result:
            def __init__(self, code: int) -> None:
                self.returncode = code
                self.stdout = "sha256:01150ae3\n" if code == 0 else ""
                self.stderr = "" if code == 0 else "Error: No such image"

        def runner(argv, **_kwargs):
            ref = argv[-1]
            if ref == pin:
                return Result(1)
            if ref == digest:
                return Result(0)
            return Result(1)

        self.assertTrue(image_loaded(pin, runner))
        proposed = {
            "DOCLING_IMAGE": pin,
            "DOCLING_VLM_GPU_IMAGE": "quay.io/example/vlm:v1@sha256:dead",
        }
        current = {
            "DOCLING_IMAGE": "quay.io/docling-project/docling-serve-cpu:v1.37.0@sha256:old",
            "DOCLING_VLM_GPU_IMAGE": "old-vlm",
        }
        kept, note = keep_loaded_images(proposed, current, runner=runner, announce={"DOCLING_IMAGE"})
        self.assertEqual(kept["DOCLING_IMAGE"], pin)
        self.assertEqual(kept["DOCLING_VLM_GPU_IMAGE"], "old-vlm")
        self.assertEqual(note, "")
        self.assertNotIn(IMPORT_NOTE, note)

    def test_ocr_and_disable_do_not_reuse_the_missing_image_note(self) -> None:
        from lib.docling_v2 import IMPORT_NOTE, OCR_READY, apply_ocr, disable

        pin = "quay.io/docling-project/docling-serve-cpu:v1.41.0@sha256:01150ae3"
        answers = {"ocr": "on", "docling_vlm": True}
        existing = {
            "DOCLING_IMAGE": pin,
            "DOCLING_PARAMS": "old",
            "DOCLING_SERVER_URL": "http://docling-route:5001",
        }

        def build_env(_answers, _versions, _existing):
            env = dict(existing)
            env["DOCLING_PARAMS"] = "new"
            env["DOCLING_VLM_GPU_IMAGE"] = "quay.io/example/missing:v1@sha256:dead"
            return env

        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            with (
                mock.patch("lib.render_env.build_env", build_env),
                mock.patch("lib.docling_v2._load_switch", return_value=(answers, existing, {})),
                mock.patch("lib.docling_v2._save"),
                mock.patch("lib.docling_v2._finish"),
                mock.patch("lib.docling_v2.wait_docling", return_value="healthy"),
                mock.patch("lib.setup.STATE", state),
                mock.patch("lib.setup._compose"),
                mock.patch(
                    "lib.docling_v2.image_loaded",
                    side_effect=lambda ref, runner=None: "missing" not in ref,
                ),
            ):
                message = apply_ocr(lambda _message: None)
                off = disable(lambda _message: None)
        self.assertEqual(message, "Document OCR is updated. Document reading is ready.")
        self.assertEqual(message, OCR_READY)
        self.assertNotIn(IMPORT_NOTE, message)
        self.assertNotIn(IMPORT_NOTE, off)
        self.assertIn("Granite Docling V2 is off", off)

    def test_an_untagged_load_is_tagged_only_when_the_digest_matches(self) -> None:
        from lib.docling_v2 import tag_loaded_image

        pin = "quay.io/docling-project/docling-serve-cpu:v1.41.0@sha256:01150ae3"
        tagged: list[list[str]] = []

        def runner(argv, **_kwargs):
            if argv[1] == "tag":
                tagged.append(list(argv))
                return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
            ref = argv[-1]
            if ref == "sha256:deadbeef":
                return type("R", (), {"returncode": 0, "stdout": 'sha256:deadbeef ["quay.io/docling-project/docling-serve-cpu@sha256:01150ae3"]\n', "stderr": ""})()
            if tagged:
                return type("R", (), {"returncode": 0, "stdout": "sha256:deadbeef\n", "stderr": ""})()
            return type("R", (), {"returncode": 1, "stdout": "", "stderr": "Error: No such image"})()

        note = tag_loaded_image("Loaded image ID: sha256:deadbeef\n", [pin], runner)
        self.assertEqual(tagged, [["docker", "tag", "sha256:deadbeef", "quay.io/docling-project/docling-serve-cpu:v1.41.0"]])
        self.assertIn("The pin resolves", note)

        def mismatch(argv, **_kwargs):
            if argv[1] == "tag":
                raise AssertionError("a mismatched digest was tagged")
            return type("R", (), {"returncode": 0, "stdout": 'sha256:deadbeef ["repo@sha256:ffff"]\n', "stderr": ""})()

        refused = tag_loaded_image("Loaded image ID: sha256:deadbeef\n", [pin], mismatch)
        self.assertIn("does not match a pinned image", refused)
        self.assertIn("sha256:ffff", refused)

    def test_the_loaded_image_id_matches_the_pin_when_repo_digests_are_empty(self) -> None:
        from lib.docling_v2 import tag_loaded_image

        loaded = "sha256:01150ae379e663bfd8667a499d056f0ec6464fc2952c5ca01f7af58216239453"
        pin = "quay.io/docling-project/docling-serve-cpu:v1.41.0@" + loaded
        mismatch_id = "sha256:d9b8459d4e8f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293"
        bare = loaded.split(":", 1)[1]
        tagged: list[list[str]] = []

        def runner(argv, **_kwargs):
            if argv[1] == "tag":
                tagged.append(list(argv))
                return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
            ref = argv[-1]
            # RepoDigests is empty. The image id is only on the load line.
            if ref == loaded:
                return type("R", (), {"returncode": 0, "stdout": "null\n", "stderr": ""})()
            if tagged:
                return type("R", (), {"returncode": 0, "stdout": loaded + "\n", "stderr": ""})()
            return type("R", (), {"returncode": 1, "stdout": "", "stderr": "Error: No such image"})()

        note = tag_loaded_image("Loaded image ID: " + loaded + "\n", [pin], runner)
        self.assertEqual(
            tagged,
            [["docker", "tag", loaded, "quay.io/docling-project/docling-serve-cpu:v1.41.0"]],
        )
        self.assertIn("Imported and tagged quay.io/docling-project/docling-serve-cpu:v1.41.0", note)
        self.assertIn("The pin resolves", note)

        tagged.clear()

        def named(argv, **_kwargs):
            if argv[1] == "tag":
                tagged.append(list(argv))
                return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
            ref = argv[-1]
            # The named tar's inspect id is bare hex. RepoDigests is null.
            if ref == "quay.io/docling-project/docling-serve-cpu:v1.41.0":
                return type("R", (), {"returncode": 0, "stdout": bare + " null\n", "stderr": ""})()
            if tagged:
                return type("R", (), {"returncode": 0, "stdout": loaded + "\n", "stderr": ""})()
            return type("R", (), {"returncode": 1, "stdout": "", "stderr": "Error: No such image"})()

        named_note = tag_loaded_image(
            "Loaded image: quay.io/docling-project/docling-serve-cpu:v1.41.0\n",
            [pin],
            named,
        )
        self.assertEqual(
            tagged,
            [["docker", "tag", "quay.io/docling-project/docling-serve-cpu:v1.41.0", "quay.io/docling-project/docling-serve-cpu:v1.41.0"]],
        )
        self.assertIn("The pin resolves", named_note)

        def mismatch(argv, **_kwargs):
            if argv[1] == "tag":
                raise AssertionError("a mismatched digest was tagged")
            return type("R", (), {"returncode": 0, "stdout": "null\n", "stderr": ""})()

        refused = tag_loaded_image("Loaded image ID: " + mismatch_id + "\n", [pin], mismatch)
        self.assertIn("does not match a pinned image", refused)
        self.assertIn(mismatch_id, refused)
        self.assertNotIn("Imported and tagged", refused)

    def test_a_text_pdf_in_a_form_is_read_and_a_scan_is_not(self) -> None:
        from lib.docling_v2 import NOT_READY, fallback_response

        text = b"%PDF-1.4\n/Font <</F1 1 0 R>>\n(Hello) Tj\n%%EOF\n"
        scan = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
        _ctype, text_form = _multipart({}, text)
        _ctype, scan_form = _multipart({}, scan)
        self.assertFalse(text_form.startswith(b"%PDF"))
        status, payload = fallback_response(text_form, healthy=False)
        self.assertEqual(status, 200)
        self.assertIn(b"Hello", payload)
        status, payload = fallback_response(scan_form, healthy=False)
        self.assertEqual(status, 503)
        self.assertIn(NOT_READY.encode(), payload)


class SpeechHelpTests(unittest.TestCase):
    def test_speech_help_requires_model_bin(self) -> None:
        from lib.admin.helptext import _speech_model_installed

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with mock.patch("lib.models.installed_model_dir", return_value=folder):
                (folder / "config.json").write_text("{}\n")
                self.assertFalse(_speech_model_installed())
                (folder / "model.bin").write_bytes(b"weights")
                self.assertTrue(_speech_model_installed())
