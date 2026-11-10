"""The file catalog entry has to exist before the first process-status poll."""

import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from lib.retrieval import Catalog, keep_item
from lib.webui import WebUIError


def _user(groups: list[str], now: datetime) -> dict:
    return {"email": "person@example.edu", "groups": groups, "checked_at": now.isoformat()}


class CatalogBeforePollTests(unittest.TestCase):
    def test_the_first_status_poll_is_allowed_by_the_folder_entry(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "note.txt"
            path.write_text("finance only\n")
            catalog_path = root / "retrieval-catalog.json"
            previous = os.environ.get("WINGMAN_CATALOG")
            os.environ["WINGMAN_CATALOG"] = str(catalog_path)
            polls = []

            class Client:
                def upload_file(self, file_path, display_name):
                    return {"id": "file-fresh"}

                def request(self, method, url, payload=None, **kwargs):
                    if str(url).endswith("/process/status"):
                        catalog = Catalog.load(catalog_path)
                        entry = catalog.get("file-fresh")
                        polls.append(
                            {
                                "allowed": keep_item(
                                    {"id": "file-fresh", "type": "file"},
                                    {},
                                    _user(["finance"], now),
                                    catalog,
                                    now,
                                ),
                                "outsider": keep_item(
                                    {"id": "file-fresh", "type": "file"},
                                    {},
                                    _user(["staff"], now),
                                    catalog,
                                    now,
                                ),
                                "groups": list(entry.get("allow_groups") or []) if entry else None,
                            }
                        )
                        return {"status": "completed"}
                    return {"ok": True}

            try:
                from ingest.ingest import _pending_uploads, ingest_file

                _pending_uploads.clear()
                with mock.patch("ingest.ingest.gate", return_value="ok"):
                    ingest_file(Client(), "kb-finance", path, "finance / note.txt", "finance", ["finance"])
            finally:
                if previous is None:
                    os.environ.pop("WINGMAN_CATALOG", None)
                else:
                    os.environ["WINGMAN_CATALOG"] = previous
            self.assertTrue(polls)
            self.assertTrue(polls[0]["allowed"])
            self.assertFalse(polls[0]["outsider"])
            self.assertEqual(polls[0]["groups"], ["finance"])

    def test_a_failed_file_stays_inside_the_folder_group(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "note.bin"
            path.write_bytes(b"not text")
            catalog_path = root / "retrieval-catalog.json"
            previous = os.environ.get("WINGMAN_CATALOG")
            os.environ["WINGMAN_CATALOG"] = str(catalog_path)

            class Client:
                def upload_file(self, file_path, display_name):
                    return {"id": "file-failed"}

                def request(self, method, url, payload=None, **kwargs):
                    if str(url).endswith("/process/status"):
                        return {"status": "failed"}
                    if url == "/api/v1/files/file-failed":
                        return {"data": {"error": "extractor failed"}}
                    return {}

            try:
                from ingest.ingest import _pending_uploads, ingest_file

                _pending_uploads.clear()
                with mock.patch("ingest.ingest.gate", return_value="ok"):
                    with self.assertRaises(RuntimeError):
                        ingest_file(Client(), "kb-finance", path, "finance / note.bin", "finance", ["finance"])
                catalog = Catalog.load(catalog_path)
                entry = catalog.get("file-failed")
                self.assertIsNotNone(entry)
                self.assertEqual(entry["allow_groups"], ["finance"])
                self.assertTrue(
                    keep_item({"id": "file-failed", "type": "file"}, {}, _user(["finance"], now), catalog, now)
                )
                self.assertFalse(
                    keep_item({"id": "file-failed", "type": "file"}, {}, _user(["staff"], now), catalog, now)
                )
            finally:
                if previous is None:
                    os.environ.pop("WINGMAN_CATALOG", None)
                else:
                    os.environ["WINGMAN_CATALOG"] = previous

    def test_a_retry_does_not_upload_the_same_file_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "note.bin"
            path.write_bytes(b"same bytes")
            uploads = []

            class Client:
                def upload_file(self, file_path, display_name):
                    uploads.append(display_name)
                    return {"id": "file-again"}

                def request(self, method, url, payload=None, **kwargs):
                    if str(url).endswith("/process/status"):
                        return {"status": "failed"}
                    if url == "/api/v1/files/file-again":
                        return {"data": {"error": "extractor failed"}}
                    return {}

            from ingest.ingest import _pending_uploads, ingest_file

            _pending_uploads.clear()
            with mock.patch("ingest.ingest.gate", return_value="ok"):
                for _ in range(2):
                    with self.assertRaises(RuntimeError):
                        ingest_file(Client(), "kb-finance", path, "finance / note.bin", "finance", ["finance"])
            self.assertEqual(uploads, ["finance / note.bin"])


class IngestBackoffTests(unittest.TestCase):
    def test_backoff_is_bounded_and_a_failing_loop_stays_under_the_rate_limit(self):
        from ingest.ingest import BACKOFF_CAP, INTERVAL, retry_delay

        previous = 0.0
        delays = []
        for _ in range(5):
            previous = retry_delay(previous, failed=True, limited=False)
            delays.append(previous)
        self.assertEqual(delays, [15.0, 30.0, 60.0, 60.0, 60.0])
        self.assertEqual(delays, sorted(delays))
        self.assertLessEqual(max(delays), BACKOFF_CAP)
        self.assertEqual(retry_delay(5, failed=True, limited=True), 60.0)
        self.assertEqual(retry_delay(60, failed=True, limited=True), 60.0)
        self.assertEqual(retry_delay(60, failed=False, limited=False), float(INTERVAL))

        def requests_per_minute(requests_per_pass: int, passes: int, limited: bool) -> float:
            delay = 0.0
            elapsed = 0.0
            total = 0
            for _ in range(passes):
                total += requests_per_pass
                delay = retry_delay(delay, failed=True, limited=limited)
                elapsed += delay
            return total / (elapsed / 60.0)

        # A whole pass of uploads, renames, group reads, and status polls.
        self.assertLess(requests_per_minute(40, 10, False), 60)
        self.assertLess(requests_per_minute(40, 10, True), 60)
        self.assertLess(requests_per_minute(40, 10, False), 120)


if __name__ == "__main__":
    unittest.main()
