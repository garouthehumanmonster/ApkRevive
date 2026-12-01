"""
tests/test_shim_sync.py - Verifies single-source shim.dex sync between Python CLI and Android assets.
"""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from apkrevive.shim import build_shim


class TestShimSync(unittest.TestCase):
    def test_shim_dex_and_android_asset_match_canonical_sha256(self):
        self.assertTrue(build_shim.SHIM_DEX_PATH.is_file(), f"Missing {build_shim.SHIM_DEX_PATH}")
        self.assertTrue(
            build_shim.ANDROID_SHIM_DEX_PATH.is_file(),
            f"Missing {build_shim.ANDROID_SHIM_DEX_PATH}",
        )

        shim_bytes = build_shim.SHIM_DEX_PATH.read_bytes()
        android_bytes = build_shim.ANDROID_SHIM_DEX_PATH.read_bytes()

        self.assertEqual(
            hashlib.sha256(shim_bytes).hexdigest(),
            build_shim.CANONICAL_SHIM_SHA256,
        )
        self.assertEqual(
            hashlib.sha256(android_bytes).hexdigest(),
            build_shim.CANONICAL_SHIM_SHA256,
        )
        self.assertEqual(shim_bytes, android_bytes)

    def test_verify_cli_passes_when_synced(self):
        self.assertEqual(build_shim.main(["--verify"]), 0)

    def test_verify_cli_fails_when_android_asset_missing_or_mismatched(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            good_shim = tmp / "shim.dex"
            good_shim.write_bytes(build_shim.SHIM_DEX_PATH.read_bytes())

            missing_android = tmp / "missing_assets" / "shim.dex"
            with (
                patch("apkrevive.shim.build_shim.SHIM_DEX_PATH", good_shim),
                patch("apkrevive.shim.build_shim.ANDROID_SHIM_DEX_PATH", missing_android),
            ):
                self.assertEqual(build_shim.main(["--verify"]), 1)

            mismatched_android = tmp / "bad_assets" / "shim.dex"
            mismatched_android.parent.mkdir(parents=True)
            mismatched_android.write_bytes(b"corrupted_shim_bytes")
            with (
                patch("apkrevive.shim.build_shim.SHIM_DEX_PATH", good_shim),
                patch("apkrevive.shim.build_shim.ANDROID_SHIM_DEX_PATH", mismatched_android),
            ):
                self.assertEqual(build_shim.main(["--verify"]), 1)

    def test_build_shim_syncs_android_asset_when_writing_canonical_path(self):
        canonical_bytes = build_shim.SHIM_DEX_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            plat_dir = tmp / "platforms" / "android-35"
            plat_dir.mkdir(parents=True)
            (plat_dir / "android.jar").write_bytes(b"PK\x03\x04")
            tmp_shim = tmp / "shim.dex"
            tmp_android_shim = tmp / "assets" / "shim.dex"

            def mock_run(cmd, *args, **kwargs):
                if "javac" in str(cmd[0]):
                    out_dir = Path(cmd[cmd.index("-d") + 1])
                    (out_dir / "ApkReviveInitProvider.class").write_bytes(b"\xca\xfe\xba\xbe")
                    return MagicMock(returncode=0, stderr="")
                if "d8" in str(cmd[0]):
                    dex_out = Path(cmd[cmd.index("--output") + 1])
                    (dex_out / "classes.dex").write_bytes(canonical_bytes)
                    return MagicMock(returncode=0, stderr="")
                return MagicMock(returncode=0)

            with (
                patch("apkrevive.shim.build_shim.find_sdk_root", return_value=tmp),
                patch("apkrevive.shim.build_shim.find_platform_dir", return_value=plat_dir),
                patch("apkrevive.shim.build_shim.SHIM_DEX_PATH", tmp_shim),
                patch("apkrevive.shim.build_shim.ANDROID_SHIM_DEX_PATH", tmp_android_shim),
                patch("subprocess.run", side_effect=mock_run),
            ):
                build_shim.build_shim(output_dex_path=tmp_shim)
                self.assertEqual(tmp_shim.read_bytes(), canonical_bytes)
                self.assertEqual(tmp_android_shim.read_bytes(), canonical_bytes)


if __name__ == "__main__":
    unittest.main()
