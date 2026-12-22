"""
tests/test_cli_display_flags.py - Verifies --lock-60hz / --expand-cutout CLI flags and AXML metadata.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from apkrevive import cli
from apkrevive.core.axml import AxmlSurgeon

VECTORS_AXML_DIR = Path(__file__).resolve().parent / "vectors" / "axml"


class TestCliDisplayFlags(unittest.TestCase):
    def test_cli_passes_lock_60hz_and_expand_cutout_flags_to_run_patch(self):
        fake_report = MagicMock()
        fake_report.to_dict.return_value = {}
        with (
            patch("apkrevive.cli.run_patch", return_value=fake_report) as mock_patch,
            patch("apkrevive.cli.format_patch_report", return_value="ok"),
        ):
            self.assertEqual(cli.main(["patch", "in.apk"]), 0)
            self.assertTrue(mock_patch.call_args.kwargs["enable_60hz"])
            self.assertTrue(mock_patch.call_args.kwargs["enable_cutout"])

            self.assertEqual(cli.main(["patch", "in.apk", "--no-lock-60hz", "--no-expand-cutout"]), 0)
            self.assertFalse(mock_patch.call_args.kwargs["enable_60hz"])
            self.assertFalse(mock_patch.call_args.kwargs["enable_cutout"])

            self.assertEqual(cli.main(["patch", "in.apk", "--lock-60hz", "--expand-cutout"]), 0)
            self.assertTrue(mock_patch.call_args.kwargs["enable_60hz"])
            self.assertTrue(mock_patch.call_args.kwargs["enable_cutout"])

    def test_axml_emits_60hz_and_cutout_metadata_idempotently(self):
        raw = (VECTORS_AXML_DIR / "legacy_target22_basic.bin").read_bytes()
        patched_once = AxmlSurgeon.patch_manifest(
            raw,
            transforms=["SET_HAS_CODE_TRUE", "PAGE_SIZE_COMPAT"],
            options={"enable_60hz": True, "enable_cutout": True, "inject_shim": True},
        )
        patched_twice = AxmlSurgeon.patch_manifest(
            patched_once,
            transforms=["SET_HAS_CODE_TRUE", "PAGE_SIZE_COMPAT"],
            options={"enable_60hz": True, "enable_cutout": True, "inject_shim": True},
        )
        self.assertEqual(patched_once, patched_twice)

        app = AxmlSurgeon.parse(patched_once).find_child("application")
        self.assertIsNotNone(app)
        self.assertIsNotNone(app.find_child("meta-data", "name", "apkrevive.enable_60hz_lock"))
        self.assertIsNotNone(app.find_child("meta-data", "name", "apkrevive.enable_cutout"))

    def test_axml_omits_60hz_and_cutout_metadata_when_disabled(self):
        raw = (VECTORS_AXML_DIR / "legacy_target22_basic.bin").read_bytes()
        patched = AxmlSurgeon.patch_manifest(
            raw,
            transforms=["SET_HAS_CODE_TRUE"],
            options={"enable_60hz": False, "enable_cutout": False, "inject_shim": True},
        )
        app = AxmlSurgeon.parse(patched).find_child("application")
        self.assertIsNotNone(app)
        self.assertIsNone(app.find_child("meta-data", "name", "apkrevive.enable_60hz_lock"))
        self.assertIsNone(app.find_child("meta-data", "name", "apkrevive.enable_cutout"))


if __name__ == "__main__":
    unittest.main()
