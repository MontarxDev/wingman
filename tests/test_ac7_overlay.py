"""Checks that AC-7 test overlays are large enough for a live install."""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VM = ROOT / "tests" / "ac7" / "vm.sh"


class TestOverlaySize(unittest.TestCase):
    def test_the_test_overlay_is_created_at_40g(self) -> None:
        text = VM.read_text(encoding="utf-8")
        self.assertIn(
            'qemu_env "${QIMG}" create -f qcow2 -F qcow2 -b "${base}" "${overlay}" 40G',
            text,
        )
        self.assertNotIn(
            'qemu_env "${QIMG}" create -f qcow2 -F qcow2 -b "${base}" "${overlay}"\n',
            text,
        )


if __name__ == "__main__":
    unittest.main()
