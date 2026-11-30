# ApkRevive v0.5.1 Release & v0.6.0 On-Device App Product Spec

## 1. Problem & Strategic Choice

ApkRevive currently splits across two uneven halves. The Python CLI (`apkrevive` v0.5.1, zero runtime dependencies) performs full binary patching across `axml.py`, `dex_surgeon.py`, `elf.py` / `elf16k.py`, `align.py`, `signer.py`, and `verify.py`. The Android companion (`apkrevive-android`, Kotlin + Compose + Shizuku) only inspects APKs (`ApkInspector.kt`), evaluates triage (`TriageEvaluator.kt`), and installs unmodified APKs over Shizuku (`ShizukuPackageInstallerBridge.kt`), while exposing three disconnected UI toggles (`expandAspectRatio`, `lock60Hz`, `expandCutout`) and copy claiming `"Apply Fixes & Install"`.

Architecture selection informed by Gemini 4 Neon (High) consultation:
- **Selected (`Option A`)**. Pure on-device Android patcher in `apkrevive-android` (`:patcher-core` pure-JVM Kotlin module + `com.android.tools.build:apksig`), retaining full CLI parity via shared golden binary vectors (`tests/vectors/`) and single-source `shim.dex`.
- **Rejected (`Option B`)**. Desktop GUI wrapping Python CLI + ADB. Tethered to PC, USB debugging, and heavy per-OS installer bundles.
- **Rejected (`Option C`)**. Chaquopy (CPython inside Android). Adds ~25-45 MB per ABI, risks OOM on JNI byte copies, and still requires Java `apksig` + Kotlin Shizuku storage bridges on Android.

## 2. Release Baseline (`Slice 0`, v0.5.1)

Before starting v0.6.0 on-device patching work, stabilize and tag v0.5.1 on a clean `main` branch.

1. Reconcile the 3 inert Compose toggles (`expandAspectRatio`, `lock60Hz`, `expandCutout`) and `"Apply Fixes & Install"` copy in `apkrevive-android` if v0.5.1 ships a Companion APK so the UI never advertises unimplemented mutations.
2. Commit the 16 modified files and 2 untracked files (`Dockerfile`, `Makefile`) into focused commits (`chore(ci,packaging)` and `chore(release)`).
3. Triage open Dependabot PRs (`#16`-`#19`).
   - Close `#16` (`androidx.core:core-ktx` 1.19.1 requires `compileSdk >= 37` and AGP `>= 9.1.0`) and `#19` (`com.android.application` 9.5.0 requires Gradle 9.6.0).
   - Inspect and merge passing `#18` (GitHub Actions updates) and evaluate `#17` (Gradle wrapper 9.8.2, green in CI, verify AGP 8.6.0 compatibility).
   - Update `.github/dependabot.yml` to ignore AGP major bumps (`semver-major`) and group compatible AndroidX/Gradle updates.
4. Tag `v0.5.1` on green CI (`Python` + `android-ci`) to publish GitHub Release artifacts (no PyPI).

## 3. Core State Transitions & User Flows (v0.6.0 On-Device App)

### Primary Flow State Machine (`ReviveJobState`)

```text
Idle
  -> Inspecting (SAF URI picked -> copy/stream metadata & StatFs free-space check)
  -> ReadyForRevive (ApkMetadata + TriageResult + active patch options + delivery mode)
  -> ExecutingPipeline (Patching: AXML -> DEX shim -> Streaming ZIP/16KB Align -> apksig V1/V2/V3)
  -> AwaitingInstaller (Shizuku streaming / PackageInstaller session / user Settings prompt)
  -> InstallSuccess (with optional post-install pm grant / LEGACY_STORAGE appops & Launch button)
  -> Exported (optional SAF ACTION_CREATE_DOCUMENT export of revived APK)
  -> InstallFailed / Cancelled
```

### Delivery Mode Rules

| Host & APK State | Install / Export Behavior | Permission Handling |
|---|---|---|
| Shizuku active, original `targetSdk <= 22` preserved | Stream patched APK via `ShizukuPackageInstallerBridge` with `INSTALL_BYPASS_LOW_TARGET_SDK_BLOCK` (`0x01000000`). | Optional `pm grant` and `appops set <pkg> LEGACY_STORAGE allow` if storage permission declared. |
| Shizuku active, `targetSdk >= 23` (or user opted into `--bump-target-sdk`) | Stream patched APK over Shizuku session. | Intersect manifest `<uses-permission>` with curated legacy dangerous permission allowlist (excluding SMS/Call Log unless explicitly opted in), run `pm grant <pkg> <perm>`, swallow per-permission OS restriction failures, set `LEGACY_STORAGE allow`. |
| Shizuku absent, `targetSdk >= hostFloor` (23 on API 34, 24 on API 35+) | Standard `android.content.pm.PackageInstaller` session. | If bumped across API 23, show guided post-install card linking to `Settings.ACTION_APPLICATION_DETAILS_SETTINGS`. |
| Shizuku absent, `targetSdk < hostFloor` | Offer explicit 1-tap option to auto-bump `targetSdk` to host floor or export via SAF (`ACTION_CREATE_DOCUMENT`). | Warn user about runtime permission behavior and offer post-install Settings deep link. |

## 4. Exhaustive Edge Cases, Failure Modes & Idempotency Rules

1. **Large APK OOM Prevention (`100 MB - 2 GB` games)**.
   - Never load whole APKs or large `.so`/asset entries into `ByteArray`.
   - Only `AndroidManifest.xml` and `shim.dex` (3.2 KB) live in RAM.
   - Preflight `StatFs` check requires `>= 2.2x` source APK bytes free in `cacheDir` before copying the SAF URI to a seekable temp file.
   - Untouched compressed entries copy compressed bytes raw via 64 KB `FileChannel` buffers without decompress/recompress.
   - Deflated `.so` and `resources.arsc` entries stream-inflate directly into the output `FileChannel` past a placeholder Local File Header (LFH), track `CRC32` and byte count on the fly, and seek back to patch `crc32`, `compressedSize`, and `uncompressedSize` cleanly with `0xD935` padding (16384-byte alignment for 64-bit/all `.so` entries, 4096-byte Central Directory alignment).
   - Fail closed on Zip-Slip paths, duplicate entry names, and Zip64 structures (`UnsupportedZip64Error`).
2. **On-Device Signing (`apksig`) & Keystore Portability**.
   - Pin `com.android.tools.build:apksig` (`8.7+`) and enforce `.setAlignmentPreserved(true)` plus V1/V2/V3 signing.
   - Verify output post-sign (`ApkVerifier` passes and every `.so` data offset `% 16384 == 0`).
   - Persist a PKCS12 keystore (`apkrevive.p12`, RSA-2048 + `SHA256withRSA`) in `filesDir` (never hardware `AndroidKeyStore`), with Import/Export `.p12` so desktop CLI and mobile app produce upgrade-compatible signatures.
3. **Python CLI <-> Kotlin Parity & Single-Source `shim.dex`**.
   - Store cross-language golden binary fixtures and expected outputs in `tests/vectors/`.
   - Both `pytest` and `:patcher-core:test` (pure JVM, zero Android dependencies) validate against `tests/vectors/`.
   - CI asserts `sha256(apkrevive/shim/shim.dex) == sha256(apkrevive-android/app/src/main/assets/shim.dex)`.
4. **Runtime `shim.dex v2` (`ApkReviveInitProvider`) Edge Cases**.
   - Read `<meta-data>` flags (`apkrevive.lock_60hz`, `apkrevive.expand_cutout`, `apkrevive.crash_log`) in `attachInfo(Context, ProviderInfo)` before `onCreate()` (zero `PackageManager` IPC).
   - Safely resolve `Application` via `getContext()?.getApplicationContext()`; guard against null/non-`Application`/isolated processes and wrap hooks in `try/catch (Throwable)`.
   - `60Hz lock`. Match current `Display.Mode` exact `physicalWidth` and `physicalHeight`, pick refresh rate closest to `60.0f` inside `[58.5f, 61.5f]`, apply in both `onActivityCreated` and `onActivityResumed` (skip `setAttributes` if `preferredDisplayModeId` already matches), handle `getDisplay()` (API 30+) vs `windowManager.defaultDisplay` (API 23-29).
   - `Cutout mode`. Guard `SDK_INT >= 28`, skip null or `window.isFloating()` windows (`Theme.Dialog` / OAuth popups), apply `LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES` in `onActivityCreated`.
   - `Crash diagnostics`. Chain `Thread.getDefaultUncaughtExceptionHandler()` (never swallow fatal exceptions) and record compact crash diagnostics without masking real app failures.
5. **Idempotency & Cleanup**.
   - Re-patching an already-patched APK must stay idempotent in manifest attributes, `<provider>` injection (`android:initOrder="2147483647"`), and contiguous `classesN.dex` slot reuse without duplicating classes or breaking `ResXMLTree` sorted resource IDs.
   - Temp APK files in `cacheDir` must be cleaned up via `finally` blocks on completion, failure, or coroutine cancellation.

## 5. Out-of-Scope Boundaries (Inherited from `docs/LIMITS.md`)

- No 32-bit (`armeabi-v7a`, `x86`) to 64-bit (`arm64-v8a`, `x86_64`) native code binary translation.
- No bypassing Play Integrity, SafetyNet, Widevine DRM, self-signature tamper checks, or commercial packers.
- No restoring sunset cloud backends (Maps v1, legacy GCM, legacy Play Billing).
- No in-place Zip64 archive mutation or full AAPT2 `resources.arsc` split merging.
- No in-place relinking of 4KB-aligned 64-bit ELF binaries (`pageSizeCompat="enabled"` + byte preservation remains authoritative).
