"""Checks the Mint AC-7 preseed and install boot line, without booting a guest."""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRESEED = ROOT / "tests" / "ac7" / "mint" / "preseed.cfg"
VM = ROOT / "tests" / "ac7" / "vm.sh"


class MintPreseedTests(unittest.TestCase):
    def test_the_install_answers_the_write_new_label_prompt(self) -> None:
        text = PRESEED.read_text(encoding="utf-8")
        for key in (
            "d-i partman/confirm_write_new_label boolean true",
            "d-i partman-partitioning/confirm_write_new_label boolean true",
            "ubiquity partman/confirm_write_new_label boolean true",
            "ubiquity partman-partitioning/confirm_write_new_label boolean true",
            "ubiquity partman/confirm boolean true",
            "d-i debconf/priority select critical",
            "ubiquity ubiquity/frontend string noninteractive",
        ):
            self.assertIn(key, text)

    def test_the_mint_install_kernel_logs_to_the_serial_console(self) -> None:
        text = VM.read_text(encoding="utf-8")
        self.assertIn("console=ttyS0", text)
        self.assertIn("debian-installer/framebuffer=false", text)
        self.assertIn("ubiquity/frontend=noninteractive", text)
        self.assertNotIn("automatic-ubiquity noprompt quiet url=", text)


if __name__ == "__main__":
    unittest.main()
