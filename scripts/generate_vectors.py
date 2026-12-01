#!/usr/bin/env python3
"""
scripts/generate_vectors.py - Deterministic cross-language test vector generator and verifier.

Generates shared binary and JSON fixtures in tests/vectors/ for Python pytest and Kotlin :patcher-core:test.
Supports --write (default) and --verify (recomputes in memory and fails non-zero on drift).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import struct
import sys
import tempfile
import warnings
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from apkrevive.core.align import align_apk, validate_zip_archive, verify_apk_alignment  # noqa: E402
from apkrevive.core.axml import AxmlNode, AxmlSurgeon, UnsupportedAxmlChunk  # noqa: E402
from apkrevive.core.dex_surgeon import (  # noqa: E402
    fix_dex_header_checksums,
    get_next_multidex_name,
    has_shim_in_apk,
    inject_dex_shim,
    is_shim_dex,
    load_canonical_shim,
    scan_apk_dex_entries,
)
from apkrevive.core.elf import check_elf_textrel, inspect_apk_elf_details  # noqa: E402
from apkrevive.core.elf16k import check as elf16k_check, fix as elf16k_fix  # noqa: E402
from apkrevive.core.elf_surgeon import PRIVATE_BIONIC_LIBS, audit_elf_16kb, get_elf_needed  # noqa: E402
from apkrevive.core.models import ApkMetadata, DeviceProfile  # noqa: E402
from apkrevive.core.signer import verify_signing_block_padding  # noqa: E402
from apkrevive.core.triage import evaluate_triage  # noqa: E402
from apkrevive.shim.build_shim import CANONICAL_SHIM_SHA256  # noqa: E402

VECTORS_DIR = REPO_ROOT / "tests" / "vectors"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_zip_info(
    filename: str,
    compress_type: int = zipfile.ZIP_DEFLATED,
    external_attr: int = 0o644 << 16,
) -> zipfile.ZipInfo:
    zi = zipfile.ZipInfo(filename=filename, date_time=FIXED_ZIP_TIME)
    zi.compress_type = compress_type
    zi.create_system = 3
    zi.create_version = 20
    zi.extract_version = 20
    zi.external_attr = external_attr
    return zi


@contextlib.contextmanager
def _deterministic_zip_environment() -> Iterator[None]:
    orig_init = zipfile.ZipInfo.__init__
    orig_file_header = zipfile.ZipInfo.FileHeader

    def _normalize_zipinfo(zinfo: zipfile.ZipInfo) -> None:
        zinfo.create_system = 3
        zinfo.create_version = 20
        zinfo.extract_version = 20
        zinfo.date_time = FIXED_ZIP_TIME
        zinfo.flag_bits = 0
        zinfo.internal_attr = 0
        zinfo.external_attr = 0o644 << 16

    def fixed_init(
        self: zipfile.ZipInfo,
        filename: str = "NoName",
        date_time: Tuple[int, int, int, int, int, int] = FIXED_ZIP_TIME,
    ) -> None:
        orig_init(self, filename=filename, date_time=FIXED_ZIP_TIME)
        _normalize_zipinfo(self)

    def fixed_file_header(self: zipfile.ZipInfo, zip64: Optional[bool] = None) -> bytes:
        _normalize_zipinfo(self)
        return orig_file_header(self, zip64=zip64)

    zipfile.ZipInfo.__init__ = fixed_init  # type: ignore[method-assign]
    zipfile.ZipInfo.FileHeader = fixed_file_header  # type: ignore[method-assign]
    try:
        yield
    finally:
        zipfile.ZipInfo.__init__ = orig_init  # type: ignore[method-assign]
        zipfile.ZipInfo.FileHeader = orig_file_header  # type: ignore[method-assign]


def _build_elf64(
    segments: List[Tuple[int, int, int, int, int, int, int]],
    machine: int = 183,
    extra_blobs: Optional[List[Tuple[int, bytes]]] = None,
) -> bytes:
    ident = b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 8)
    e_phoff = 64
    e_phentsize = 56
    e_phnum = len(segments)
    header = struct.pack(
        "<HHIQQQIHHHHHH",
        3,
        machine,
        1,
        0x1000,
        e_phoff,
        0,
        0,
        64,
        e_phentsize,
        e_phnum,
        64,
        0,
        0,
    )
    ph_bytes = bytearray()
    max_end = e_phoff + e_phnum * e_phentsize
    for p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align in segments:
        ph_bytes.extend(
            struct.pack(
                "<IIQQQQQQ",
                p_type,
                p_flags,
                p_offset,
                p_vaddr,
                p_vaddr,
                p_filesz,
                p_memsz,
                p_align,
            )
        )
        max_end = max(max_end, p_offset + p_filesz)
    if extra_blobs:
        for off, blob in extra_blobs:
            max_end = max(max_end, off + len(blob))
    buf = bytearray(max_end)
    buf[0 : len(ident)] = ident
    buf[len(ident) : len(ident) + len(header)] = header
    buf[e_phoff : e_phoff + len(ph_bytes)] = ph_bytes
    if extra_blobs:
        for off, blob in extra_blobs:
            buf[off : off + len(blob)] = blob
    return bytes(buf)


def _build_elf32(
    segments: List[Tuple[int, int, int, int, int, int, int]],
    machine: int = 40,
    extra_blobs: Optional[List[Tuple[int, bytes]]] = None,
) -> bytes:
    ident = b"\x7fELF\x01\x01\x01\x00" + (b"\x00" * 8)
    e_phoff = 52
    e_phentsize = 32
    e_phnum = len(segments)
    header = struct.pack(
        "<HHIIIIIHHHHHH",
        3,
        machine,
        1,
        0x1000,
        e_phoff,
        0,
        0,
        52,
        e_phentsize,
        e_phnum,
        0,
        0,
        0,
    )
    ph_bytes = bytearray()
    max_end = e_phoff + e_phnum * e_phentsize
    for p_type, p_offset, p_vaddr, p_filesz, p_memsz, p_flags, p_align in segments:
        ph_bytes.extend(
            struct.pack(
                "<IIIIIIII",
                p_type,
                p_offset,
                p_vaddr,
                p_vaddr,
                p_filesz,
                p_memsz,
                p_flags,
                p_align,
            )
        )
        max_end = max(max_end, p_offset + p_filesz)
    if extra_blobs:
        for off, blob in extra_blobs:
            max_end = max(max_end, off + len(blob))
    buf = bytearray(max_end)
    buf[0 : len(ident)] = ident
    buf[len(ident) : len(ident) + len(header)] = header
    buf[e_phoff : e_phoff + len(ph_bytes)] = ph_bytes
    if extra_blobs:
        for off, blob in extra_blobs:
            buf[off : off + len(blob)] = blob
    return bytes(buf)


def _build_triage_vectors() -> Dict[str, Any]:
    raw_specs: List[Dict[str, Any]] = [
        {
            "id": "vector_01_pure_java_targetsdk28",
            "apk": {"target_sdk": 28, "abis": [], "size_bytes": 5000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "DIRECT_INSTALL"},
        },
        {
            "id": "vector_02_pure_java_targetsdk22",
            "apk": {"target_sdk": 22, "abis": [], "size_bytes": 5000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "BYPASS_LOW_TARGET_SDK_BLOCK"},
        },
        {
            "id": "vector_03_arm32_on_64bit_only",
            "apk": {"target_sdk": 22, "abis": ["armeabi-v7a"], "size_bytes": 15000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "RED", "reason": "INCOMPATIBLE_DEVICE_ABI"},
        },
        {
            "id": "vector_04_arm32_on_32bit_capable",
            "apk": {"target_sdk": 22, "abis": ["armeabi-v7a"], "size_bytes": 15000000},
            "device": {"os_api_level": 33, "install_floor": 1, "supported_abis": ["arm64-v8a", "armeabi-v7a"], "page_size_bytes": 4096},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "DIRECT_INSTALL"},
        },
        {
            "id": "vector_05_apache_http_targetsdk22_control",
            "apk": {"target_sdk": 22, "abis": [], "uses_apache_http": True, "size_bytes": 8000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "BYPASS_LOW_TARGET_SDK_BLOCK"},
        },
        {
            "id": "vector_06_apache_http_targetsdk28_failing",
            "apk": {"target_sdk": 28, "abis": [], "uses_apache_http": True, "size_bytes": 8000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "YELLOW", "reason": "MODIFICATION_REQUIRED", "required_transforms": ["INJECT_USES_LIBRARY_APACHE_HTTP"]},
        },
        {
            "id": "vector_07_elf_4kb_on_16kb_android15",
            "apk": {"target_sdk": 28, "abis": ["arm64-v8a"], "elf_load_align_64bit": 4096, "size_bytes": 25000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "RED", "reason": "INCOMPATIBLE_PAGE_SIZE"},
        },
        {
            "id": "vector_08_elf_4kb_on_16kb_android16",
            "apk": {"target_sdk": 28, "abis": ["arm64-v8a"], "elf_load_align_64bit": 4096, "size_bytes": 25000000},
            "device": {"os_api_level": 36, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "DIRECT_INSTALL"},
        },
        {
            "id": "vector_09_private_lib_greylisted_targetsdk22",
            "apk": {"target_sdk": 22, "abis": ["arm64-v8a"], "elf_load_align_64bit": 16384, "private_libs": ["libcrypto.so"], "size_bytes": 10000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "BYPASS_LOW_TARGET_SDK_BLOCK"},
        },
        {
            "id": "vector_10_private_lib_greylisted_targetsdk26",
            "apk": {"target_sdk": 26, "abis": ["arm64-v8a"], "elf_load_align_64bit": 16384, "private_libs": ["libcrypto.so"], "size_bytes": 10000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "RED", "reason": "UNRESOLVABLE_SYSTEM_LIBRARY"},
        },
        {
            "id": "vector_11_private_lib_non_greylisted",
            "apk": {"target_sdk": 22, "abis": ["arm64-v8a"], "elf_load_align_64bit": 16384, "private_libs": ["libgui.so"], "size_bytes": 10000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "RED", "reason": "UNRESOLVABLE_SYSTEM_LIBRARY"},
        },
        {
            "id": "vector_12_drm_detected_warning",
            "apk": {"target_sdk": 28, "abis": [], "has_drm": True, "size_bytes": 12000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "DIRECT_INSTALL"},
        },
        {
            "id": "vector_13_exceeds_2gb_unmodified",
            "apk": {"target_sdk": 28, "abis": [], "size_bytes": 2684354560},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "DIRECT_INSTALL"},
        },
        {
            "id": "vector_14_exceeds_2gb_modified",
            "apk": {"target_sdk": 28, "abis": [], "uses_apache_http": True, "size_bytes": 2684354560},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "RED", "reason": "EXCEEDS_2GB_LIMIT_FOR_REPACKING"},
        },
        {
            "id": "vector_15_self_signature_check_with_modification",
            "apk": {"target_sdk": 28, "abis": [], "uses_apache_http": True, "has_self_sig_check": True, "size_bytes": 15000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "NEEDS_USER_INPUT", "reason": "SIGNATURE_VERIFICATION_DETECTED"},
        },
        {
            "id": "vector_16_has_code_false_with_shim",
            "apk": {"target_sdk": 22, "abis": [], "has_code": False, "has_fixed_physics": True, "size_bytes": 10000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384, "is_high_refresh": True},
            "expected_check": {"verdict": "YELLOW", "reason": "MODIFICATION_REQUIRED", "required_transforms": ["SET_HAS_CODE_TRUE", "LOCK_60HZ_DISPLAY_MODE"]},
        },
        {
            "id": "vector_17_textrel_api23_plus",
            "apk": {"package_name": "com.example.textrel", "target_sdk": 22, "abis": ["armeabi-v7a"], "has_textrel": True, "textrel_libs": ["liblegacy_textrel.so"], "size_bytes": 10000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["armeabi-v7a", "arm64-v8a"], "page_size_bytes": 4096},
            "expected_check": {"verdict": "RED", "reason": "INCOMPATIBLE_TEXTREL"},
        },
        {
            "id": "vector_18_elf_unsafe_on_api36_red",
            "apk": {"package_name": "com.example.unsafe16k", "target_sdk": 28, "abis": ["arm64-v8a"], "elf_load_align_64bit": 16384, "has_invalid_elf_layout": True, "elf_16kb_status": "UNSAFE", "uses_cleartext_traffic": True, "size_bytes": 15000000},
            "device": {"os_api_level": 36, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "RED", "reason": "INCOMPATIBLE_PAGE_SIZE"},
        },
        {
            "id": "vector_19_force_page_size_compat_api36",
            "apk": {"package_name": "com.example.forcecompat", "target_sdk": 28, "abis": ["arm64-v8a"], "elf_load_align_64bit": 4096, "elf_16kb_status": "COMPAT_ONLY", "force_page_size_compat": True, "uses_cleartext_traffic": True, "size_bytes": 25000000},
            "device": {"os_api_level": 36, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "YELLOW", "reason": "MODIFICATION_REQUIRED", "required_transforms": ["PAGE_SIZE_COMPAT"]},
        },
        {
            "id": "vector_20_public_lib_libstdcpp_targetsdk28",
            "apk": {"package_name": "com.example.stdcpp", "target_sdk": 28, "abis": ["arm64-v8a"], "elf_load_align_64bit": 16384, "elf_16kb_status": "ALIGNED", "private_libs": ["libstdc++.so", "libc.so"], "uses_cleartext_traffic": True, "size_bytes": 10000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "DIRECT_INSTALL"},
        },
        {
            "id": "vector_21_elf_exempt_32bit_warning",
            "apk": {"package_name": "com.example.arm32", "target_sdk": 28, "abis": ["armeabi-v7a"], "elf_16kb_status": "EXEMPT", "uses_cleartext_traffic": True, "size_bytes": 10000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a", "armeabi-v7a"], "page_size_bytes": 16384},
            "expected_check": {"verdict": "GREEN", "reason": "RUNNABLE_UNMODIFIED", "install_method": "DIRECT_INSTALL"},
        },
        {
            "id": "vector_22_bump_target_sdk_24_bionic_rejection",
            "apk": {"package_name": "com.example.bionicbump", "target_sdk": 22, "abis": ["arm64-v8a"], "elf_load_align_64bit": 16384, "private_libs": ["libcrypto.so"], "size_bytes": 10000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "bump_target_sdk": 24,
            "expected_check": {"verdict": "RED", "reason": "UNRESOLVABLE_SYSTEM_LIBRARY"},
        },
        {
            "id": "vector_23_bump_target_sdk_24_runtime_perms",
            "apk": {"package_name": "com.example.bumpperms", "target_sdk": 22, "abis": [], "permissions": ["android.permission.CAMERA"], "size_bytes": 5000000},
            "device": {"os_api_level": 35, "install_floor": 24, "supported_abis": ["arm64-v8a"], "page_size_bytes": 16384},
            "bump_target_sdk": 24,
            "expected_check": {"verdict": "YELLOW", "reason": "MODIFICATION_REQUIRED", "required_transforms": ["BUMP_TARGET_SDK"]},
        },
    ]

    vectors_out: List[Dict[str, Any]] = []
    for spec in raw_specs:
        apk_dict = spec["apk"]
        device_dict = spec["device"]
        bump = spec.get("bump_target_sdk")
        res = evaluate_triage(
            ApkMetadata.from_dict(apk_dict),
            DeviceProfile.from_dict(device_dict),
            bump_target_sdk=bump,
        )
        check = spec["expected_check"]
        if res["verdict"] != check["verdict"] or res["reason"] != check["reason"]:
            raise AssertionError(f"Triage parity generator check failed for {spec['id']}: {res}")
        if "install_method" in check and res.get("install_method") != check["install_method"]:
            raise AssertionError(f"Triage install_method mismatch for {spec['id']}: {res}")
        if "required_transforms" in check and sorted(res.get("required_transforms", [])) != sorted(check["required_transforms"]):
            raise AssertionError(f"Triage required_transforms mismatch for {spec['id']}: {res}")

        warning_prefixes = sorted({w.split(":", 1)[0].split(" ", 1)[0] for w in res.get("warnings", [])})
        vectors_out.append(
            {
                "id": spec["id"],
                "apk": apk_dict,
                "device": device_dict,
                "bump_target_sdk": bump,
                "expected": {
                    "verdict": res["verdict"],
                    "reason": res["reason"],
                    "install_method": res["install_method"] if res["verdict"] == "GREEN" else None,
                    "required_transforms": sorted(res.get("required_transforms", [])),
                    "warning_prefixes": warning_prefixes,
                },
            }
        )

    return {"schema_version": "2.1.0", "vectors": vectors_out}


def _build_elf_vectors() -> Dict[str, bytes]:
    arm64_aligned = _build_elf64([
        (1, 5, 0x0000, 0x0000, 0x2000, 0x2000, 16384),
        (1, 6, 0x4000, 0x4000, 0x1000, 0x1000, 16384),
    ])
    arm64_compat = _build_elf64([
        (1, 5, 0x0000, 0x0000, 0x0800, 0x0800, 4096),
        (1, 6, 0x1000, 0x1000, 0x0400, 0x0400, 4096),
    ])
    arm64_compat_rewritten, _ = elf16k_fix(arm64_compat)
    arm64_colliding_unsafe = _build_elf64([
        (1, 5, 0x0000, 0x0000, 0x1000, 0x1000, 16384),
        (1, 6, 0x2000, 0x2000, 0x0800, 0x0800, 16384),
    ])
    arm32_exempt = _build_elf32([
        (1, 0x0000, 0x0000, 0x0800, 0x0800, 5, 4096),
        (1, 0x0800, 0x0800, 0x0400, 0x0400, 6, 4096),
    ])
    dyn_textrel = struct.pack("<IIII", 22, 0, 0, 0)
    arm32_textrel = _build_elf32(
        segments=[
            (1, 0x0000, 0x0000, 0x0400, 0x0400, 5, 4096),
            (2, 0x0100, 0x0100, len(dyn_textrel), len(dyn_textrel), 6, 4),
        ],
        extra_blobs=[(0x0100, dyn_textrel)],
    )

    strtab = b"\x00libc.so\x00libcrypto.so\x00libgui.so\x00"
    dyn_needed = b"".join(
        struct.pack("<QQ", tag, val)
        for tag, val in [(1, 1), (1, 9), (1, 22), (5, 0x300), (10, len(strtab)), (0, 0)]
    )
    filesz_needed = 0x300 + len(strtab)
    arm64_private_needed = _build_elf64(
        segments=[
            (1, 6, 0x0000, 0x0000, filesz_needed, filesz_needed, 16384),
            (2, 6, 0x0100, 0x0100, len(dyn_needed), len(dyn_needed), 8),
        ],
        extra_blobs=[(0x0100, dyn_needed), (0x0300, strtab)],
    )

    elf_bins = {
        "arm64_aligned_16k.so": arm64_aligned,
        "arm64_compat_4k.so": arm64_compat,
        "arm64_compat_4k_rewritten.so": arm64_compat_rewritten,
        "arm64_colliding_unsafe.so": arm64_colliding_unsafe,
        "arm32_exempt.so": arm32_exempt,
        "arm32_textrel.so": arm32_textrel,
        "arm64_private_needed.so": arm64_private_needed,
    }

    expected_files: Dict[str, Any] = {}
    for name, raw in elf_bins.items():
        rep = elf16k_check(raw)
        fixed_bytes, fix_problems = elf16k_fix(raw)
        needed = get_elf_needed(raw)
        audit_ok, _ = audit_elf_16kb(raw)
        expected_files[name] = {
            "sha256": _sha256_hex(raw),
            "byte_size": len(raw),
            "status": rep.status.value,
            "min_align": rep.min_align,
            "is_64bit": rep.is_64bit,
            "has_textrel": check_elf_textrel(raw),
            "dt_needed": needed,
            "private_bionic_libs": sorted(lib for lib in needed if lib in PRIVATE_BIONIC_LIBS),
            "audit_16kb_ok": audit_ok,
            "reasons": list(rep.reasons),
            "fix_modified": fixed_bytes != raw,
            "fix_problems": list(fix_problems),
        }

    out: Dict[str, bytes] = {f"elf/{k}": v for k, v in elf_bins.items()}
    out["elf/expected_elf.json"] = _json_bytes({"files": expected_files})
    return out


def _build_malformed_utf16_axml() -> bytes:
    tag_bytes = "manifest".encode("utf-16le")
    entry = struct.pack("<H", len("manifest")) + tag_bytes + b"\x00\x00"
    pad = (4 - (len(entry) % 4)) % 4
    sp_data = entry + (b"\x00" * pad)
    offset_table = struct.pack("<I", 0)
    str_start = 28 + len(offset_table)
    sp_size = str_start + len(sp_data)
    sp_chunk = (
        struct.pack("<HHI IIIII", 0x0001, 28, sp_size, 1, 0, 0x0000, str_start, 0)
        + offset_table
        + sp_data
    )
    rm_chunk = struct.pack("<HHI I", 0x0180, 8, 12, 0)
    unsupported_cdata = struct.pack("<HHI II", 0x0104, 16, 16, 1, 0xFFFFFFFF)
    elem_start = struct.pack("<HHI II II HHH HHH", 0x0102, 16, 36, 1, 0xFFFFFFFF, 0xFFFFFFFF, 0, 20, 20, 0, 0, 0, 0)
    elem_end = struct.pack("<HHI II II", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    body = unsupported_cdata + elem_start + elem_end
    total_size = 8 + len(sp_chunk) + len(rm_chunk) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total_size) + sp_chunk + rm_chunk + body


def _axml_summary(raw: bytes) -> Dict[str, Any]:
    root = AxmlSurgeon.parse(raw)
    uses_sdk = root.find_child("uses-sdk")
    app = root.find_child("application")
    pkg_attr = root.get_attr("package")

    def is_ascending(node: AxmlNode) -> bool:
        rids = [a.resource_id for a in node.attributes if a.resource_id > 0]
        if rids != sorted(rids) or len(rids) != len(set(rids)):
            return False
        return all(is_ascending(ch) for ch in node.children)

    max_aspect = None
    if app and app.get_attr("maxAspectRatio") is not None:
        max_aspect = round(float(app.get_attr("maxAspectRatio").get_value()), 4)

    page_size_compat = None
    if app and app.get_attr("pageSizeCompat") is not None:
        page_size_compat = int(app.get_attr("pageSizeCompat").data)

    return {
        "sha256": _sha256_hex(raw),
        "byte_size": len(raw),
        "package_name": str(pkg_attr.get_value()) if pkg_attr else "",
        "min_sdk": int(uses_sdk.get_attr("minSdkVersion").get_value()) if uses_sdk and uses_sdk.get_attr("minSdkVersion") else 1,
        "target_sdk": int(uses_sdk.get_attr("targetSdkVersion").get_value()) if uses_sdk and uses_sdk.get_attr("targetSdkVersion") else 1,
        "has_code": bool(app.get_attr("hasCode").get_value()) if app and app.get_attr("hasCode") else True,
        "resizeable_activity": bool(app.get_attr("resizeableActivity").get_value()) if app and app.get_attr("resizeableActivity") else None,
        "max_aspect_ratio": max_aspect,
        "page_size_compat": page_size_compat,
        "uses_apache_http_decl": bool(app and app.find_child("uses-library", "name", "org.apache.http.legacy") is not None),
        "has_shim_provider": bool(app and app.find_child("provider", "name", "com.apkrevive.shim.ApkReviveInitProvider") is not None),
        "has_60hz_meta": bool(app and app.find_child("meta-data", "name", "apkrevive.enable_60hz_lock") is not None),
        "resource_ids_ascending": is_ascending(root),
    }


def _build_axml_vectors() -> Dict[str, bytes]:
    m1 = AxmlNode(tag="manifest")
    m1.set_attr("package", "com.example.legacyapache", ns="")
    sdk1 = AxmlNode(tag="uses-sdk")
    sdk1.set_attr("minSdkVersion", 14)
    sdk1.set_attr("targetSdkVersion", 28)
    m1.children.append(sdk1)
    app1 = AxmlNode(tag="application")
    app1.set_attr("hasCode", False)
    app1.set_attr("resizeableActivity", False)
    app1.set_attr("usesCleartextTraffic", False)
    act1 = AxmlNode(tag="activity")
    act1.set_attr("name", ".MainActivity")
    act1.children.append(AxmlNode(tag="intent-filter"))
    app1.children.append(act1)
    m1.children.append(app1)
    legacy_apache_raw = AxmlSurgeon.serialize(m1)

    transforms_apache = ["SET_HAS_CODE_TRUE", "INJECT_USES_LIBRARY_APACHE_HTTP", "EXPAND_ASPECT_RATIO"]
    options_apache = {"enable_60hz": True, "enable_cutout": True}
    legacy_apache_patched = AxmlSurgeon.patch_manifest(legacy_apache_raw, transforms_apache, options_apache)
    if AxmlSurgeon.patch_manifest(legacy_apache_patched, transforms_apache, options_apache) != legacy_apache_patched:
        raise AssertionError("AXML idempotency check failed for legacy_apache_nonresize_patched")

    m2 = AxmlNode(tag="manifest")
    m2.set_attr("package", "com.example.target22", ns="")
    sdk2 = AxmlNode(tag="uses-sdk")
    sdk2.set_attr("minSdkVersion", 14)
    sdk2.set_attr("targetSdkVersion", 22)
    m2.children.append(sdk2)
    app2 = AxmlNode(tag="application")
    app2.set_attr("hasCode", True)
    m2.children.append(app2)
    legacy_t22_raw = AxmlSurgeon.serialize(m2)

    transforms_t22: List[str] = []
    options_t22: Dict[str, Any] = {"bump_target_sdk": 24}
    legacy_t22_patched = AxmlSurgeon.patch_manifest(legacy_t22_raw, transforms_t22, options_t22)
    if AxmlSurgeon.patch_manifest(legacy_t22_patched, transforms_t22, options_t22) != legacy_t22_patched:
        raise AssertionError("AXML idempotency check failed for legacy_target22_bumped24_patched")

    malformed_utf16 = _build_malformed_utf16_axml()
    try:
        AxmlSurgeon.parse(malformed_utf16)
        raise AssertionError("malformed_utf16.bin did not raise UnsupportedAxmlChunk")
    except UnsupportedAxmlChunk:
        pass

    expected_axml = {
        "legacy_apache_nonresize": _axml_summary(legacy_apache_raw),
        "legacy_apache_nonresize_patched": {
            **_axml_summary(legacy_apache_patched),
            "transforms": transforms_apache,
            "options": options_apache,
        },
        "legacy_target22_basic": _axml_summary(legacy_t22_raw),
        "legacy_target22_bumped24_patched": {
            **_axml_summary(legacy_t22_patched),
            "transforms": transforms_t22,
            "options": options_t22,
        },
        "malformed_utf16": {
            "sha256": _sha256_hex(malformed_utf16),
            "byte_size": len(malformed_utf16),
            "expected_exception": "UnsupportedAxmlChunk",
            "expected_chunk_hex": "0x0104",
        },
    }

    return {
        "axml/legacy_apache_nonresize.bin": legacy_apache_raw,
        "axml/legacy_apache_nonresize_patched.bin": legacy_apache_patched,
        "axml/legacy_target22_basic.bin": legacy_t22_raw,
        "axml/legacy_target22_bumped24_patched.bin": legacy_t22_patched,
        "axml/malformed_utf16.bin": malformed_utf16,
        "axml/expected_axml.json": _json_bytes(expected_axml),
    }


def _build_dex_vectors() -> Dict[str, bytes]:
    shim_bytes = load_canonical_shim()
    if _sha256_hex(shim_bytes) != CANONICAL_SHIM_SHA256:
        raise AssertionError("Canonical shim.dex hash mismatch")

    dummy_classes = fix_dex_header_checksums(
        bytearray(b"dex\n035\x00" + (b"\x00" * 104) + b"ApkReviveDummyPrimaryDexPayloadV1")
    )
    dummy_classes3 = fix_dex_header_checksums(
        bytearray(b"dex\n035\x00" + (b"\x00" * 104) + b"ApkReviveDummyTertiaryDexPayloadV3")
    )
    existing = ["classes.dex", "classes3.dex"]
    expected_dex = {
        "canonical_shim_sha256": CANONICAL_SHIM_SHA256,
        "canonical_shim_size": len(shim_bytes),
        "canonical_shim_is_shim": is_shim_dex(shim_bytes),
        "existing_dex_names": existing,
        "expected_next_multidex_name": get_next_multidex_name(existing),
        "dummy_classes_dex_is_shim": is_shim_dex(dummy_classes),
        "dummy_classes3_dex_is_shim": is_shim_dex(dummy_classes3),
        "files": {
            "dummy_classes.dex": {"sha256": _sha256_hex(dummy_classes), "byte_size": len(dummy_classes)},
            "dummy_classes3.dex": {"sha256": _sha256_hex(dummy_classes3), "byte_size": len(dummy_classes3)},
        },
    }
    return {
        "dex/dummy_classes.dex": dummy_classes,
        "dex/dummy_classes3.dex": dummy_classes3,
        "dex/expected_dex.json": _json_bytes(expected_dex),
    }


def _raw_deflate_stored_blocks(data: bytes) -> bytes:
    if not data:
        return b"\x01\x00\x00\xff\xff"
    out = bytearray()
    offset = 0
    total = len(data)
    while offset < total:
        chunk = data[offset : offset + 65535]
        offset += len(chunk)
        bfinal = 1 if offset >= total else 0
        out.extend(struct.pack("<BHH", bfinal, len(chunk), (~len(chunk)) & 0xFFFF))
        out.extend(chunk)
    return bytes(out)


def _build_deterministic_zip(entries: List[Tuple[str, bytes, int]]) -> bytes:
    dos_time = 0
    dos_date = ((FIXED_ZIP_TIME[0] - 1980) << 9) | (FIXED_ZIP_TIME[1] << 5) | FIXED_ZIP_TIME[2]
    ext_attr = 0o644 << 16
    ver_made = (3 << 8) | 20
    ver_needed = 20
    body = bytearray()
    central = bytearray()
    for name, raw_payload, method in entries:
        fn_bytes = name.encode("utf-8")
        crc = zlib.crc32(raw_payload) & 0xFFFFFFFF
        comp_payload = _raw_deflate_stored_blocks(raw_payload) if method == zipfile.ZIP_DEFLATED else raw_payload
        lfh_off = len(body)
        body.extend(
            struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                ver_needed,
                0,
                method,
                dos_time,
                dos_date,
                crc,
                len(comp_payload),
                len(raw_payload),
                len(fn_bytes),
                0,
            )
        )
        body.extend(fn_bytes)
        body.extend(comp_payload)
        central.extend(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                ver_made,
                ver_needed,
                0,
                method,
                dos_time,
                dos_date,
                crc,
                len(comp_payload),
                len(raw_payload),
                len(fn_bytes),
                0,
                0,
                0,
                0,
                ext_attr,
                lfh_off,
            )
        )
        central.extend(fn_bytes)
    cd_offset = len(body)
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(entries),
        len(entries),
        len(central),
        cd_offset,
        0,
    )
    return bytes(body + central + eocd)


def _build_apk_vectors(
    manifest_raw: bytes,
    manifest_patched: bytes,
    dummy_classes: bytes,
    arm64_compat_4k: bytes,
) -> Dict[str, bytes]:
    arsc_payload = b"RES_TABLE_V1" + (b"\x00\x01\x02\x03" * 256)

    minimal_unaligned = _build_deterministic_zip(
        [
            ("AndroidManifest.xml", manifest_raw, zipfile.ZIP_STORED),
            ("classes.dex", dummy_classes, zipfile.ZIP_STORED),
            ("resources.arsc", arsc_payload, zipfile.ZIP_DEFLATED),
            ("lib/arm64-v8a/libtest.so", arm64_compat_4k, zipfile.ZIP_DEFLATED),
        ]
    )

    zip_slip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_slip_buf, "w") as zf:
        zf.writestr(_make_zip_info("../../evil.so", zipfile.ZIP_STORED), b"EVIL_PAYLOAD")
    zip_slip_bytes = zip_slip_buf.getvalue()

    dup_buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(dup_buf, "w") as zf:
            zf.writestr(_make_zip_info("classes.dex", zipfile.ZIP_STORED), dummy_classes)
            zf.writestr(_make_zip_info("classes.dex", zipfile.ZIP_STORED), dummy_classes + b"2")
    dup_bytes = dup_buf.getvalue()

    with tempfile.TemporaryDirectory() as tmp_dir:
        td = Path(tmp_dir)
        unaligned_path = td / "minimal_4k_unaligned.apk"
        manifest_updated_path = td / "minimal_4k_manifest_patched.apk"
        dex_injected_path = td / "minimal_4k_dex_injected.apk"
        aligned_path = td / "minimal_4k_revived_aligned.apk"

        unaligned_path.write_bytes(minimal_unaligned)

        manifest_updated_path.write_bytes(
            _build_deterministic_zip(
                [
                    ("AndroidManifest.xml", manifest_patched, zipfile.ZIP_STORED),
                    ("classes.dex", dummy_classes, zipfile.ZIP_STORED),
                    ("resources.arsc", arsc_payload, zipfile.ZIP_DEFLATED),
                    ("lib/arm64-v8a/libtest.so", arm64_compat_4k, zipfile.ZIP_DEFLATED),
                ]
            )
        )

        with _deterministic_zip_environment():
            injected, injected_name = inject_dex_shim(str(manifest_updated_path), str(dex_injected_path))
            if not injected or injected_name != "classes2.dex":
                raise AssertionError(f"Expected classes2.dex shim injection, got {(injected, injected_name)}")

        align_apk(str(dex_injected_path), str(aligned_path), page_align_64bit=16384)
        minimal_revived_aligned = aligned_path.read_bytes()

        validate_zip_archive(str(unaligned_path))
        unaligned_align_res = verify_apk_alignment(str(unaligned_path))
        unaligned_pad_info = verify_signing_block_padding(str(unaligned_path))
        unaligned_elf_align, unaligned_invalid, unaligned_status = inspect_apk_elf_details(str(unaligned_path))
        with zipfile.ZipFile(unaligned_path, "r") as zf_u:
            unaligned_compress_types = {i.filename: i.compress_type for i in zf_u.infolist()}

        validate_zip_archive(str(aligned_path))
        aligned_res = verify_apk_alignment(str(aligned_path))
        pad_info = verify_signing_block_padding(str(aligned_path))
        aligned_elf_align, aligned_invalid, aligned_status = inspect_apk_elf_details(str(aligned_path))
        with zipfile.ZipFile(aligned_path, "r") as zf_a:
            aligned_compress_types = {i.filename: i.compress_type for i in zf_a.infolist()}

        slip_path = td / "zip_slip.apk"
        slip_path.write_bytes(zip_slip_bytes)
        try:
            validate_zip_archive(str(slip_path))
            raise AssertionError("zip_slip.apk unexpectedly passed validate_zip_archive")
        except ValueError as err:
            slip_err = str(err)

        dup_path = td / "duplicate_entry.apk"
        dup_path.write_bytes(dup_bytes)
        try:
            validate_zip_archive(str(dup_path))
            raise AssertionError("duplicate_entry.apk unexpectedly passed validate_zip_archive")
        except ValueError as err:
            dup_err = str(err)

        expected_apk = {
            "minimal_4k_unaligned": {
                "sha256": _sha256_hex(minimal_unaligned),
                "byte_size": len(minimal_unaligned),
                "validate_zip": True,
                "aligned": unaligned_align_res["aligned"],
                "cd_aligned_4k": unaligned_pad_info["cd_aligned_4k"],
                "compress_types": dict(sorted(unaligned_compress_types.items())),
                "stored_entries": {
                    k: {"required_align": v["required_align"], "aligned": v["aligned"]}
                    for k, v in sorted(unaligned_align_res["entries"].items())
                },
                "dex_entries": scan_apk_dex_entries(str(unaligned_path)),
                "has_shim": has_shim_in_apk(str(unaligned_path)),
                "elf_16kb_status": unaligned_status,
                "has_invalid_elf_layout": unaligned_invalid,
                "min_align_64bit": unaligned_elf_align,
            },
            "minimal_4k_revived_aligned": {
                "sha256": _sha256_hex(minimal_revived_aligned),
                "byte_size": len(minimal_revived_aligned),
                "validate_zip": True,
                "aligned": aligned_res["aligned"],
                "cd_aligned_4k": pad_info["cd_aligned_4k"],
                "cd_offset_mod_4096": pad_info["cd_offset"] % 4096,
                "compress_types": dict(sorted(aligned_compress_types.items())),
                "dex_entries": scan_apk_dex_entries(str(aligned_path)),
                "has_shim": has_shim_in_apk(str(aligned_path)),
                "stored_entries": {
                    k: {"required_align": v["required_align"], "aligned": v["aligned"]}
                    for k, v in sorted(aligned_res["entries"].items())
                },
                "elf_16kb_status": aligned_status,
                "has_invalid_elf_layout": aligned_invalid,
                "min_align_64bit": aligned_elf_align,
            },
            "zip_slip": {
                "sha256": _sha256_hex(zip_slip_bytes),
                "byte_size": len(zip_slip_bytes),
                "validate_zip": False,
                "expected_error_substring": "Zip-slip",
                "observed_error": slip_err,
            },
            "duplicate_entry": {
                "sha256": _sha256_hex(dup_bytes),
                "byte_size": len(dup_bytes),
                "validate_zip": False,
                "expected_error_substring": "Duplicate entry name",
                "observed_error": dup_err,
            },
        }

    return {
        "apk/minimal_4k_unaligned.apk": minimal_unaligned,
        "apk/minimal_4k_revived_aligned.apk": minimal_revived_aligned,
        "apk/zip_slip.apk": zip_slip_bytes,
        "apk/duplicate_entry.apk": dup_bytes,
        "apk/expected_apk.json": _json_bytes(expected_apk),
    }


def build_all_vectors() -> Dict[str, bytes]:
    files: Dict[str, bytes] = {}
    files["triage/triage_vectors.json"] = _json_bytes(_build_triage_vectors())
    files.update(_build_elf_vectors())
    files.update(_build_axml_vectors())
    files.update(_build_dex_vectors())
    files.update(
        _build_apk_vectors(
            manifest_raw=files["axml/legacy_apache_nonresize.bin"],
            manifest_patched=files["axml/legacy_apache_nonresize_patched.bin"],
            dummy_classes=files["dex/dummy_classes.dex"],
            arm64_compat_4k=files["elf/arm64_compat_4k.so"],
        )
    )

    manifest_entries = {
        rel_path: {"sha256": _sha256_hex(content), "size": len(content)}
        for rel_path, content in sorted(files.items())
    }
    files["manifest.json"] = _json_bytes({"schema_version": "1.0.0", "files": manifest_entries})
    return files


def write_vectors(target_dir: Path = VECTORS_DIR) -> int:
    expected_files = build_all_vectors()
    if target_dir.exists():
        for existing in sorted(target_dir.rglob("*"), reverse=True):
            if existing.is_file():
                rel = existing.relative_to(target_dir).as_posix()
                if rel not in expected_files:
                    existing.unlink()
    for rel_path, content in sorted(expected_files.items()):
        dest = target_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(content)
    print(f"[+] Wrote {len(expected_files)} deterministic vector files to {target_dir}")
    return 0


def verify_vectors(target_dir: Path = VECTORS_DIR) -> int:
    if not target_dir.is_dir():
        print(f"[-] Vectors directory missing: {target_dir}", file=sys.stderr)
        return 1

    expected_files = build_all_vectors()
    actual_rel_paths = sorted(
        p.relative_to(target_dir).as_posix()
        for p in target_dir.rglob("*")
        if p.is_file()
    )
    expected_rel_paths = sorted(expected_files.keys())

    mismatches: List[str] = []
    if actual_rel_paths != expected_rel_paths:
        missing = sorted(set(expected_rel_paths) - set(actual_rel_paths))
        extra = sorted(set(actual_rel_paths) - set(expected_rel_paths))
        if missing:
            mismatches.append(f"Missing vector files: {missing}")
        if extra:
            mismatches.append(f"Unexpected extra vector files: {extra}")

    for rel_path in expected_rel_paths:
        disk_path = target_dir / rel_path
        if not disk_path.is_file():
            continue
        actual_bytes = disk_path.read_bytes()
        expected_bytes = expected_files[rel_path]
        if actual_bytes != expected_bytes:
            mismatches.append(
                f"Drift detected in {rel_path}: "
                f"expected sha256={_sha256_hex(expected_bytes)} ({len(expected_bytes)} B), "
                f"got sha256={_sha256_hex(actual_bytes)} ({len(actual_bytes)} B)"
            )

    if mismatches:
        for msg in mismatches:
            print(f"[-] {msg}", file=sys.stderr)
        return 1

    print(f"[+] Verified {len(expected_files)} deterministic vector files in {target_dir}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify deterministic cross-language test vectors.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Generate and write vectors to tests/vectors/ (default).")
    mode.add_argument("--verify", action="store_true", help="Verify tests/vectors/ matches deterministic generator output.")
    args = parser.parse_args(argv)

    if args.verify:
        return verify_vectors()
    return write_vectors()


if __name__ == "__main__":
    sys.exit(main())
