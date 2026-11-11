"""Signed SkillSpector wheel updates stay on the bundled set unless the lock verifies."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.components import ComponentBook
from lib.setup import ensure_scanner_wheelhouse
from lib.wheel_update import MANIFEST_ENV, FINGERPRINT_ENV, refresh_signed_wheelhouse

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "https://updates.example.invalid/skillspector.lock.json"
WHEEL_BASE = "https://updates.example.invalid/wheels"


def _gpg(home: Path, *args: str, text: str = "") -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["GNUPGHOME"] = str(home)
    return subprocess.run(
        ["gpg", "--batch", "--pinentry-mode", "loopback", *args],
        input=text,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _key(home: Path, email: str) -> tuple[str, bytes]:
    home.mkdir(mode=0o700)
    generated = _gpg(
        home,
        "--gen-key",
        text=(
            "%no-protection\n"
            "Key-Type: RSA\n"
            "Key-Length: 2048\n"
            "Name-Real: Wheel Update Test\n"
            f"Name-Email: {email}\n"
            "Expire-Date: 0\n"
            "%commit\n"
        ),
    )
    if generated.returncode != 0:
        raise AssertionError(generated.stderr)
    shown = _gpg(home, "--with-colons", "--list-keys", email)
    fingerprint = ""
    for line in shown.stdout.splitlines():
        if line.startswith("fpr:"):
            fingerprint = line.split(":")[9]
            break
    exported = _gpg(home, "--armor", "--export", email)
    if exported.returncode != 0 or not fingerprint:
        raise AssertionError(shown.stderr or exported.stderr)
    return fingerprint, exported.stdout.encode()


def _sign(home: Path, fingerprint: str, payload: bytes) -> bytes:
    folder = home / "sign"
    folder.mkdir(exist_ok=True)
    data = folder / "lock.json"
    data.write_bytes(payload)
    signature = folder / "lock.json.asc"
    if signature.exists():
        signature.unlink()
    signed = _gpg(home, "--detach-sign", "--armor", "--local-user", fingerprint, "--output", str(signature), str(data))
    if signed.returncode != 0:
        raise AssertionError(signed.stderr)
    return signature.read_bytes()


def _wheel(version: str, body: bytes) -> tuple[dict, bytes]:
    filename = f"skillspector-{version}-py3-none-any.whl"
    lock = {
        "version": version,
        "wheel_base": WHEEL_BASE,
        "wheels": [
            {
                "name": "skillspector",
                "version": version,
                "filename": filename,
                "sha256": hashlib.sha256(body).hexdigest(),
                "bytes": len(body),
                "tags": ["py3-none-any"],
                "requires": [],
            }
        ],
    }
    return lock, body


class Recording:
    def __call__(self, argv, capture_output=True, text=True, check=False):
        del capture_output, text, check
        return "ok"


class WheelUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.home_a = Path(cls.tmp.name) / "a"
        cls.home_b = Path(cls.tmp.name) / "b"
        cls.fingerprint, cls.public = _key(cls.home_a, "wheel-a@example.invalid")
        cls.other_fingerprint, cls.other_public = _key(cls.home_b, "wheel-b@example.invalid")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def _tree(self, body: bytes = b"bundled-wheel") -> Path:
        base = Path(tempfile.mkdtemp(dir=self.tmp.name))
        supply = base / "supply"
        wheels = supply / "wheels"
        wheels.mkdir(parents=True)
        filename = "skillspector-2.13.0-py3-none-any.whl"
        (wheels / filename).write_bytes(body)
        digest = hashlib.sha256(body).hexdigest()
        (supply / "skillspector.lock.json").write_text(
            json.dumps({"wheels": [{"name": "skillspector", "version": "2.13.0", "filename": filename, "sha256": digest}]})
        )
        (supply / "skillspector.pin").write_text(json.dumps({"version": "2.13.0", "sha256": digest}))
        (supply / "skillspector-update.pub").write_bytes(self.public)
        return base

    def _fetch(self, files: dict[str, bytes]):
        seen: list[str] = []

        def fetcher(url: str, timeout: float) -> bytes:
            del timeout
            seen.append(url)
            if url not in files:
                raise OSError(url)
            return files[url]

        fetcher.seen = seen
        return fetcher

    def _env(self, fingerprint: str | None = None) -> dict:
        return {
            MANIFEST_ENV: MANIFEST,
            FINGERPRINT_ENV: self.fingerprint if fingerprint is None else fingerprint,
        }

    def test_offline_uses_the_bundle_and_fetches_nothing(self) -> None:
        base = self._tree()
        seen: list[str] = []
        notes: list[str] = []
        outcome = refresh_signed_wheelhouse(base, notes.append, fetcher=lambda url, timeout: seen.append(url), env={})
        self.assertFalse(outcome["applied"])
        self.assertEqual(seen, [])
        self.assertIn("No SkillSpector manifest URL is set", notes[0])
        self.assertEqual(next((base / "supply" / "wheels").iterdir()).read_bytes(), b"bundled-wheel")

    def test_a_newer_signed_lock_updates_and_revert_restores_the_snapshot(self) -> None:
        base = self._tree()
        lock, body = _wheel("2.14.0", b"newer-wheel")
        payload = json.dumps(lock).encode()
        signature = _sign(self.home_a, self.fingerprint, payload)
        filename = lock["wheels"][0]["filename"]
        fetcher = self._fetch({MANIFEST: payload, MANIFEST + ".asc": signature, WHEEL_BASE + "/" + filename: body})
        state = Path(self.tmp.name) / "state-update"
        state.mkdir()
        saved = os.environ.get(MANIFEST_ENV), os.environ.get(FINGERPRINT_ENV)
        os.environ[MANIFEST_ENV] = MANIFEST
        os.environ[FINGERPRINT_ENV] = self.fingerprint
        try:
            book = ComponentBook(state, base, runner=Recording(), execute=True, wheel_fetcher=fetcher)
            result = book.update("skillspector", actor="ada@example.edu", confirm="UPDATE")
        finally:
            for key, old in ((MANIFEST_ENV, saved[0]), (FINGERPRINT_ENV, saved[1])):
                if old is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = old
        self.assertEqual(result["result"], "applied", result.get("reason"))
        self.assertEqual((base / "supply" / "wheels" / filename).read_bytes(), b"newer-wheel")
        self.assertTrue(Path(result["commands"][0][0] if False else book.snapshots()[0]["snapshot"]).is_dir())
        snapshot = book.snapshots()[0]["snapshot"]
        self.assertEqual((Path(snapshot) / "wheels" / "skillspector-2.13.0-py3-none-any.whl").read_bytes(), b"bundled-wheel")
        self.assertIn(["docker", "compose", "build", "skillspector"], book.commands)
        reverted = book.revert("skillspector", actor="ada@example.edu", confirm="REVERT")
        self.assertEqual(reverted["result"], "applied")
        self.assertEqual((base / "supply" / "wheels" / "skillspector-2.13.0-py3-none-any.whl").read_bytes(), b"bundled-wheel")
        self.assertNotIn("2.14.0", (base / "supply" / "skillspector.lock.json").read_text())

    def test_rejected_updates_keep_the_bundled_bytes(self) -> None:
        lock, body = _wheel("2.14.0", b"newer-wheel")
        payload = json.dumps(lock).encode()
        signature = _sign(self.home_a, self.fingerprint, payload)
        filename = lock["wheels"][0]["filename"]
        good = {MANIFEST: payload, MANIFEST + ".asc": signature, WHEEL_BASE + "/" + filename: body}

        def expect(files, fragment: str, fingerprint: str | None = None) -> None:
            base = self._tree()
            before = (next((base / "supply" / "wheels").iterdir())).read_bytes()
            notes: list[str] = []
            outcome = refresh_signed_wheelhouse(
                base,
                notes.append,
                fetcher=self._fetch(files),
                env=self._env(fingerprint),
                apply=True,
                rebuild=lambda: True,
            )
            self.assertFalse(outcome["applied"])
            self.assertIn(fragment, notes[0])
            self.assertEqual(next((base / "supply" / "wheels").iterdir()).read_bytes(), before)
            self.assertNotIn("https://", notes[0])

        bad_sig = bytearray(signature)
        bad_sig[len(bad_sig) // 2] ^= 1
        expect({**good, MANIFEST + ".asc": bytes(bad_sig)}, "signature was rejected")
        unsigned = dict(good)
        del unsigned[MANIFEST + ".asc"]
        expect(unsigned, "unsigned")
        expect(good, "not the pinned fingerprint", fingerprint=self.other_fingerprint)
        expect({**good, WHEEL_BASE + "/" + filename: b"tampered-wheel-bytes"}, "does not match")
        older, older_body = _wheel("2.12.0", b"older-wheel")
        older_payload = json.dumps(older).encode()
        older_name = older["wheels"][0]["filename"]
        expect(
            {MANIFEST: older_payload, MANIFEST + ".asc": _sign(self.home_a, self.fingerprint, older_payload), WHEEL_BASE + "/" + older_name: older_body},
            "older than the installed set",
        )
        short = body[:-4]
        expect({**good, WHEEL_BASE + "/" + filename: short}, "truncated")

    def test_a_hash_wrong_bundle_fails_closed_without_an_update_check(self) -> None:
        base = self._tree(b"bundled-wheel")
        wheel = next((base / "supply" / "wheels").iterdir())
        wheel.write_bytes(b"tampered")
        seen: list[str] = []
        with self.assertRaises(RuntimeError) as raised:
            ensure_scanner_wheelhouse(base, {}, lambda _line: None, update=lambda: seen.append("update"))
        self.assertEqual(seen, [])
        self.assertIn("does not match", str(raised.exception))
        self.assertIn("not downloaded", str(raised.exception))

    def test_the_installer_checks_only_when_a_manifest_url_is_configured(self) -> None:
        base = self._tree()
        notes: list[str] = []
        ensure_scanner_wheelhouse(base, {}, notes.append)
        self.assertIn("Using the bundled SkillSpector wheelhouse. Wheels were not downloaded.", notes)
        self.assertIn("No SkillSpector manifest URL is set", " ".join(notes))
        self.assertTrue((ROOT / "docs" / "ADMIN.md").read_text().count("There is no public manifest yet"))
