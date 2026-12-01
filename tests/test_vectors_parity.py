"""
tests/test_vectors_parity.py - Cross-language parity fixture verification for tests/vectors/.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from apkrevive.core.align import align_apk, validate_zip_archive, verify_apk_alignment
from apkrevive.core.axml import AxmlSurgeon, UnsupportedAxmlChunk
from apkrevive.core.dex_surgeon import (
    get_next_multidex_name,
    has_shim_in_apk,
    is_shim_dex,
    load_canonical_shim,
    scan_apk_dex_entries,
)
from apkrevive.core.elf import check_elf_textrel, inspect_apk_elf_details
from apkrevive.core.elf16k import check as elf16k_check, fix as elf16k_fix
from apkrevive.core.elf_surgeon import PRIVATE_BIONIC_LIBS, audit_elf_16kb, get_elf_needed, rewrite_elf_16kb
from apkrevive.core.models import ApkMetadata, DeviceProfile
from apkrevive.core.signer import verify_signing_block_padding
from apkrevive.core.triage import evaluate_triage

REPO_ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = REPO_ROOT / "tests" / "vectors"


class TestVectorsParity(unittest.TestCase):
    def test_generate_vectors_verify_succeeds_and_rejects_drift(self):
        from scripts.generate_vectors import main as generate_main, verify_vectors

        self.assertEqual(generate_main(["--verify"]), 0)

        with tempfile.TemporaryDirectory() as tmp_dir:
            copy_dir = Path(tmp_dir) / "vectors"
            shutil.copytree(VECTORS_DIR, copy_dir)
            self.assertEqual(verify_vectors(copy_dir), 0)

            (copy_dir / "dex" / "dummy_classes.dex").write_bytes(b"tampered")
            self.assertEqual(verify_vectors(copy_dir), 1)

    def test_manifest_matches_all_vector_files(self):
        manifest_path = VECTORS_DIR / "manifest.json"
        self.assertTrue(manifest_path.is_file(), f"Missing {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = manifest["files"]

        disk_files = sorted(
            p.relative_to(VECTORS_DIR).as_posix()
            for p in VECTORS_DIR.rglob("*")
            if p.is_file() and p.name != "manifest.json"
        )
        self.assertEqual(sorted(entries.keys()), disk_files)

        for rel_path, meta in entries.items():
            raw = (VECTORS_DIR / rel_path).read_bytes()
            self.assertEqual(len(raw), meta["size"], f"Size mismatch for {rel_path}")
            self.assertEqual(
                hashlib.sha256(raw).hexdigest(),
                meta["sha256"],
                f"SHA-256 mismatch for {rel_path}",
            )

    def test_triage_vectors_parity(self):
        doc = json.loads((VECTORS_DIR / "triage" / "triage_vectors.json").read_text(encoding="utf-8"))
        vectors = doc["vectors"]
        self.assertGreaterEqual(len(vectors), 22)

        for vec in vectors:
            with self.subTest(vector_id=vec["id"]):
                apk = ApkMetadata.from_dict(vec["apk"])
                device = DeviceProfile.from_dict(vec["device"])
                bump = vec.get("bump_target_sdk")
                res = evaluate_triage(apk, device, bump_target_sdk=bump)
                exp = vec["expected"]

                self.assertEqual(res["verdict"], exp["verdict"])
                self.assertEqual(res["reason"], exp["reason"])
                if exp["verdict"] == "GREEN":
                    self.assertEqual(res.get("install_method"), exp["install_method"])
                else:
                    self.assertIsNone(exp["install_method"])
                self.assertEqual(
                    sorted(res.get("required_transforms", [])),
                    sorted(exp["required_transforms"]),
                )
                actual_prefixes = sorted(
                    {w.split(":", 1)[0].split(" ", 1)[0] for w in res.get("warnings", [])}
                )
                self.assertEqual(actual_prefixes, sorted(exp["warning_prefixes"]))

    def test_elf_vectors_parity(self):
        expected = json.loads((VECTORS_DIR / "elf" / "expected_elf.json").read_text(encoding="utf-8"))
        for name, exp in expected["files"].items():
            with self.subTest(elf_file=name):
                raw = (VECTORS_DIR / "elf" / name).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), exp["sha256"])

                rep = elf16k_check(raw)
                self.assertEqual(rep.status.value, exp["status"])
                self.assertEqual(rep.min_align, exp["min_align"])
                self.assertEqual(rep.is_64bit, exp["is_64bit"])

                has_textrel = check_elf_textrel(raw)
                self.assertEqual(has_textrel, exp["has_textrel"])

                needed = get_elf_needed(raw)
                self.assertEqual(needed, exp["dt_needed"])
                private_libs = sorted(lib for lib in needed if lib in PRIVATE_BIONIC_LIBS)
                self.assertEqual(private_libs, exp["private_bionic_libs"])

                audit_ok, _ = audit_elf_16kb(raw)
                self.assertEqual(audit_ok, exp["audit_16kb_ok"])

                fixed_bytes, problems = elf16k_fix(raw)
                self.assertEqual(fixed_bytes != raw, exp["fix_modified"])
                self.assertEqual(problems, exp["fix_problems"])
                self.assertEqual(rewrite_elf_16kb(raw), raw if problems else fixed_bytes)

    def test_axml_vectors_parity_and_idempotency(self):
        expected = json.loads((VECTORS_DIR / "axml" / "expected_axml.json").read_text(encoding="utf-8"))

        raw_apache = (VECTORS_DIR / "axml" / "legacy_apache_nonresize.bin").read_bytes()
        patched_apache = (VECTORS_DIR / "axml" / "legacy_apache_nonresize_patched.bin").read_bytes()
        transforms_apache = expected["legacy_apache_nonresize_patched"]["transforms"]
        options_apache = expected["legacy_apache_nonresize_patched"]["options"]

        re_patched = AxmlSurgeon.patch_manifest(raw_apache, transforms=transforms_apache, options=options_apache)
        self.assertEqual(re_patched, patched_apache)
        self.assertEqual(
            AxmlSurgeon.patch_manifest(re_patched, transforms=transforms_apache, options=options_apache),
            re_patched,
        )

        raw_t22 = (VECTORS_DIR / "axml" / "legacy_target22_basic.bin").read_bytes()
        patched_t22 = (VECTORS_DIR / "axml" / "legacy_target22_bumped24_patched.bin").read_bytes()
        transforms_t22 = expected["legacy_target22_bumped24_patched"]["transforms"]
        options_t22 = expected["legacy_target22_bumped24_patched"]["options"]

        re_patched_t22 = AxmlSurgeon.patch_manifest(raw_t22, transforms=transforms_t22, options=options_t22)
        self.assertEqual(re_patched_t22, patched_t22)
        self.assertEqual(
            AxmlSurgeon.patch_manifest(re_patched_t22, transforms=transforms_t22, options=options_t22),
            re_patched_t22,
        )

        malformed = (VECTORS_DIR / "axml" / "malformed_utf16.bin").read_bytes()
        with self.assertRaises(UnsupportedAxmlChunk) as ctx:
            AxmlSurgeon.parse(malformed)
        self.assertIn(expected["malformed_utf16"]["expected_chunk_hex"], str(ctx.exception))

    def test_dex_vectors_parity(self):
        expected = json.loads((VECTORS_DIR / "dex" / "expected_dex.json").read_text(encoding="utf-8"))
        shim = load_canonical_shim()
        self.assertEqual(hashlib.sha256(shim).hexdigest(), expected["canonical_shim_sha256"])
        self.assertEqual(len(shim), expected["canonical_shim_size"])
        self.assertTrue(is_shim_dex(shim))

        for name in ("dummy_classes.dex", "dummy_classes3.dex"):
            raw = (VECTORS_DIR / "dex" / name).read_bytes()
            self.assertFalse(is_shim_dex(raw))
            declared_size = struct.unpack_from("<I", raw, 32)[0]
            self.assertEqual(declared_size, len(raw))

        self.assertEqual(
            get_next_multidex_name(expected["existing_dex_names"]),
            expected["expected_next_multidex_name"],
        )

    def test_apk_vectors_parity_and_security_rejection(self):
        expected = json.loads((VECTORS_DIR / "apk" / "expected_apk.json").read_text(encoding="utf-8"))

        unaligned_path = VECTORS_DIR / "apk" / "minimal_4k_unaligned.apk"
        validate_zip_archive(str(unaligned_path))
        unaligned_align_res = verify_apk_alignment(str(unaligned_path))
        normalized_unaligned_entries = {
            k: {"required_align": v["required_align"], "aligned": v["aligned"]}
            for k, v in sorted(unaligned_align_res["entries"].items())
        }
        self.assertEqual(normalized_unaligned_entries, expected["minimal_4k_unaligned"]["stored_entries"])
        self.assertFalse(verify_signing_block_padding(str(unaligned_path))["cd_aligned_4k"])
        with zipfile.ZipFile(unaligned_path, "r") as zf_u:
            self.assertEqual(
                {i.filename: i.compress_type for i in zf_u.infolist()},
                expected["minimal_4k_unaligned"]["compress_types"],
            )
        self.assertEqual(
            scan_apk_dex_entries(str(unaligned_path)),
            expected["minimal_4k_unaligned"]["dex_entries"],
        )
        self.assertFalse(has_shim_in_apk(str(unaligned_path)))
        min_align, has_invalid, status = inspect_apk_elf_details(str(unaligned_path))
        self.assertEqual(min_align, expected["minimal_4k_unaligned"]["min_align_64bit"])
        self.assertFalse(has_invalid)
        self.assertEqual(status, expected["minimal_4k_unaligned"]["elf_16kb_status"])

        revived_path = VECTORS_DIR / "apk" / "minimal_4k_revived_aligned.apk"
        validate_zip_archive(str(revived_path))
        align_res = verify_apk_alignment(str(revived_path))
        self.assertTrue(align_res["aligned"])
        pad_info = verify_signing_block_padding(str(revived_path))
        self.assertTrue(pad_info["cd_aligned_4k"])
        self.assertEqual(
            scan_apk_dex_entries(str(revived_path)),
            expected["minimal_4k_revived_aligned"]["dex_entries"],
        )
        self.assertTrue(has_shim_in_apk(str(revived_path)))
        with zipfile.ZipFile(revived_path, "r") as zf:
            self.assertIsNone(zf.testzip())
            self.assertEqual(
                zf.read("AndroidManifest.xml"),
                (VECTORS_DIR / "axml" / "legacy_apache_nonresize_patched.bin").read_bytes(),
            )

        with self.assertRaises(ValueError) as slip_ctx:
            validate_zip_archive(str(VECTORS_DIR / "apk" / "zip_slip.apk"))
        self.assertIn(expected["zip_slip"]["expected_error_substring"], str(slip_ctx.exception))

        with self.assertRaises(ValueError) as dup_ctx:
            validate_zip_archive(str(VECTORS_DIR / "apk" / "duplicate_entry.apk"))
        self.assertIn(expected["duplicate_entry"]["expected_error_substring"], str(dup_ctx.exception))

        with tempfile.TemporaryDirectory() as td:
            realigned = Path(td) / "realigned.apk"
            align_apk(str(revived_path), str(realigned), page_align_64bit=16384)
            self.assertTrue(verify_apk_alignment(str(realigned))["aligned"])


if __name__ == "__main__":
    unittest.main()
