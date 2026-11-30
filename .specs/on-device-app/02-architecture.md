# ApkRevive v0.5.1 Stabilization & v0.6.0 On-Device App Architecture

## 1. Canonical Pattern Anchors

Every new module and interface follows existing codebase conventions anchored by these files.

### Python Core Anchors
- [elf16k.py](file:///C:/Users/Divyansh/Desktop/Projects/apkrevive/apkrevive/core/elf16k.py). Immutable `@dataclass(frozen=True)` result structures (`LoadSegment`, `Elf16kReport`), string-backed `Enum` (`Elf16kStatus`), explicit refusal semantics (`fix()` preserves unsafe/4KB bytes rather than corrupting), and zero hidden globals.
- [axml.py](file:///C:/Users/Divyansh/Desktop/Projects/apkrevive/apkrevive/core/axml.py). Explicit binary chunk constants, typed domain exception (`UnsupportedAxmlChunk`), deterministic `KNOWN_RESOURCE_IDS` mapping, and strict `AXML(N) == AXML(N+1)` idempotency.

### Kotlin / Android Anchors
- [TriageEvaluator.kt](file:///C:/Users/Divyansh/Desktop/Projects/apkrevive/apkrevive-android/app/src/main/java/com/apkrevive/core/TriageEvaluator.kt) & [Models.kt](file:///C:/Users/Divyansh/Desktop/Projects/apkrevive/apkrevive-android/app/src/main/java/com/apkrevive/core/Models.kt). Pure Kotlin business logic (`com.apkrevive.core`) with zero `android.*` framework imports, allowing instant JVM execution in CI.
- [ApkInspector.kt](file:///C:/Users/Divyansh/Desktop/Projects/apkrevive/apkrevive-android/app/src/main/java/com/apkrevive/core/ApkInspector.kt). Explicit little-endian `ByteBuffer` binary parsing, bounded stream reads, `Result<T>` error propagation at I/O boundaries, and `try/finally` temp-file cleanup.
- [TriageEvaluatorTest.kt](file:///C:/Users/Divyansh/Desktop/Projects/apkrevive/apkrevive-android/app/src/test/java/com/apkrevive/TriageEvaluatorTest.kt). Table-driven vector tests validating parity across explicit scenario cases.

---

## 2. Module Boundaries & Dependency Direction

Strict acyclic dependency graph (no circular dependencies).

```text
tests/vectors/  <---- verified by ----  pytest (apkrevive/)
      ^
      | verified by
apkrevive-android/patcher-core (pure Kotlin JVM + apksig, zero android.*)
      ^
      | implementation(project(":patcher-core"))
apkrevive-android/app (Android Compose UI, SAF Uri/StatFs, filesDir keystore, Shizuku, PackageInstaller)
      ^
      | bundles asset
apkrevive/shim/ (single Java source -> build_shim.py -> shim.dex)
```

### Boundary Rules
1. **`:patcher-core` (Pure JVM Module)**.
   - Gradle plugins `java-library` + `org.jetbrains.kotlin.jvm` (JVM 17).
   - Zero `android.*` imports (`Context`, `Uri`, `PackageManager`, `AndroidKeyStore` forbidden).
   - Operates strictly on `java.io.File`, `java.nio.channels.FileChannel`, `ByteArray`, and `java.security.KeyStore` / `apksig`.
   - Owns `ElfAuditor`, `AxmlPatcher`, `DexSurgeon`, `ZipAligner`, `ApkSignerBridge`, `ApkVerifierBridge`, `KeystoreManager`, `PatchPipeline`, and migrated pure triage/model types (`Models.kt`, `TriageEvaluator.kt`).
2. **`:app` (Android UI & Platform Adapter)**.
   - Depends on `:patcher-core`.
   - Owns Jetpack Compose screens (`ApkReviveScreen`), `ApkReviveViewModel`, `StatFs` free-space preflight (`>= 2.2x` source APK bytes), SAF `Uri` copy into `cacheDir` + `finally` cleanup, PKCS12 storage path (`filesDir/apkrevive.p12`) and SAF `.p12` import/export, `ShizukuPackageInstallerBridge` (streaming `IPackageInstallerSession` + post-install `pm grant` / `appops`), standard `PackageInstaller`, and `ACTION_CREATE_DOCUMENT` APK export.
   - Reads bundled `shim.dex` from `assets/shim.dex` and passes its `ByteArray` / `InputStream` + expected SHA-256 into `:patcher-core`.
3. **Single-Source `shim.dex` & Parity Harness**.
   - [build_shim.py](file:///C:/Users/Divyansh/Desktop/Projects/apkrevive/apkrevive/shim/build_shim.py) compiles `apkrevive/shim/**/*.java` into `apkrevive/shim/shim.dex` and copies/verifies identical bytes in `apkrevive-android/app/src/main/assets/shim.dex`.
   - Both Python `pytest` and `:patcher-core:test` execute against shared fixtures under `tests/vectors/`.

---

## 3. State, Keystore & Metadata Schemas

### A. Android App Job & UI State (`ReviveJobState` + `ApkReviveUiState`)
Add explicit patching and export states without breaking existing Shizuku/installer tests:

```kotlin
sealed interface ReviveJobState {
    object Idle : ReviveJobState
    object Inspecting : ReviveJobState
    data class ReadyForRevive(val report: TriageResult, val metadata: ApkMetadata) : ReviveJobState
    data class ExecutingPipeline(
        val step: String,
        val stepIndex: Int,
        val totalSteps: Int,
        val progressFraction: Float
    ) : ReviveJobState
    data class InstallSuccess(
        val packageName: String,
        val targetSdkBumped: Boolean = false,
        val grantedPermissions: List<String> = emptyList(),
        val exportedUri: String? = null
    ) : ReviveJobState
    data class ExportSuccess(val outputUri: String, val outputName: String) : ReviveJobState
    data class InstallFailed(val errorCode: Int, val humanExplanation: String, val remediation: String) : ReviveJobState
    object Cancelled : ReviveJobState
    data class AwaitingInstaller(val reason: String, val resumeStep: String) : ReviveJobState
}
```

`ApkReviveUiState` gains explicit user controls and delivery preferences:
- `bumpTargetSdk`: `Boolean` (auto-enabled when Shizuku absent and `targetSdk < hostFloor`).
- `deliveryMode`: `DeliveryMode` (`SHIZUKU_INSTALL`, `STANDARD_INSTALL`, `EXPORT_APK`).
- `isPatching`: `Boolean`, `patchedApkFilePath`: `String?`, `permissionGrantSummary`: `List<PermissionGrantStatus>`.
- Keystore status (`keystoreFingerprintSha256: String?`, `isCustomKeystore: Boolean`).

### B. Persistent Keystore Schema (`filesDir/apkrevive.p12`)
- Format: `PKCS12` (`java.security.KeyStore.getInstance("PKCS12")`).
- Key algorithm: `RSA` 2048-bit, signature algorithm `SHA256withRSA`, self-signed X.509 v3 certificate valid 25 years.
- Default alias: `"apkrevive"`, password stored in `filesDir/apkrevive.pwd` (mode `0600` equivalent / app-private internal storage) matching Python CLI [signer.py](file:///C:/Users/Divyansh/Desktop/Projects/apkrevive/apkrevive/core/signer.py) semantics.
- Import/Export: User can export `apkrevive.p12` (with password display/copy) or import a `.p12` generated by Python CLI so desktop and mobile builds share update signatures.

### C. AXML `<meta-data>` Contract (`shim.dex v2`)
Injected inside `<provider android:name="com.apkrevive.shim.ApkReviveInitProvider" android:authorities="${pkg}.apkrevive.init" android:exported="false" android:initOrder="2147483647">`:

| `<meta-data>` `android:name` | AXML Type | Default | Semantics |
|---|---|---|---|
| `apkrevive.lock_60hz` | `TYPE_INT_BOOLEAN` (`0x12`) | `false` | Register `ActivityLifecycleCallbacks` to pin resolution-matched 60Hz `Display.Mode`. |
| `apkrevive.expand_cutout` | `TYPE_INT_BOOLEAN` (`0x12`) | `false` | Set `LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES` (`1`) on non-floating windows (API 28+). |
| `apkrevive.crash_log` | `TYPE_INT_BOOLEAN` (`0x12`) | `true` | Chain `UncaughtExceptionHandler` to persist diagnostic trace before rethrowing. |

---

## 4. Strict Interface Contracts (`:patcher-core` & Shim)

### A. Triage Parity Updates (`Models.kt` & `TriageEvaluator.kt`)
Align Kotlin models with Python `models.py` before porting patchers:
- Add `TriageSignal.INCOMPATIBLE_TEXTREL`.
- Add `hasTextrel: Boolean = false`, `textrelLibs: List<String> = emptyList()`, `forcePageSizeCompat: Boolean = false`, `elf16kbStatus: String? = null` to `ApkMetadata`.
- Enforce `INCOMPATIBLE_TEXTREL` -> `Verdict.RED` when `hasTextrel && deviceSdk >= 23`.
- Require `PAGE_SIZE_COMPAT` whenever `devicePageSize == 16384L` and 64-bit `.so` has `COMPAT_ONLY` (`minAlign < 16384L`).

### B. `:patcher-core` Public Contracts

```kotlin
package com.apkrevive.patcher

enum class Elf16kStatus { ALIGNED, COMPAT_ONLY, UNSAFE, EXEMPT }

data class ElfAuditResult(
    val status: Elf16kStatus,
    val minAlign: Long,
    val is64Bit: Boolean,
    val hasTextrel: Boolean,
    val privateLibs: List<String>,
    val reasons: List<String>
)

interface ElfAuditor {
    fun audit64Bit(headerAndPhdrs: ByteArray): ElfAuditResult
    fun auditEntry(channel: java.nio.channels.FileChannel, dataOffset: Long, size: Long): ElfAuditResult
}

data class AxmlPatchOptions(
    val bumpTargetSdk: Int? = null,
    val injectApacheHttp: Boolean = false,
    val pageSizeCompat: Boolean = true,
    val expandAspectRatio: Boolean = true,
    val requestLegacyExternalStorage: Boolean = true,
    val usesCleartextTraffic: Boolean = true,
    val forceHasCode: Boolean = true,
    val enforceExportedOnIntentFilter: Boolean = true,
    val stripSplitLocks: Boolean = true,
    val injectProviderAuthority: String? = "com.apkrevive.shim.ApkReviveInitProvider",
    val lock60Hz: Boolean = false,
    val expandCutout: Boolean = false,
    val crashLog: Boolean = true
)

interface AxmlPatcher {
    fun inspect(manifestBytes: ByteArray): AxmlManifestSummary
    fun patch(manifestBytes: ByteArray, options: AxmlPatchOptions): ByteArray
}

interface DexSurgeon {
    fun scanDexEntries(entryNames: Collection<String>): List<String>
    fun nextMultidexName(existingDexNames: Collection<String>): String
    fun isShimDex(dexHeaderOrBytes: ByteArray): Boolean
}

interface ZipAligner {
    fun rewriteAndAlign(
        inputApk: java.io.File,
        outputApk: java.io.File,
        manifestTransform: (ByteArray) -> ByteArray,
        extraEntryProvider: (existingEntries: Set<String>) -> Pair<String, ByteArray>?,
        pageAlign64Bit: Int = 16384,
        onProgress: (Float) -> Unit = {}
    )
}

data class SigningConfig(
    val keystoreFile: java.io.File,
    val keystorePassword: String,
    val keyAlias: String,
    val keyPassword: String
)

interface ApkSignerBridge {
    fun sign(alignedApk: java.io.File, signedApk: java.io.File, config: SigningConfig)
    fun verify(apk: java.io.File): ApkVerificationReport
}

data class PatchRequest(
    val inputApk: java.io.File,
    val workOutputApk: java.io.File,
    val shimDexBytes: ByteArray,
    val expectedShimSha256: String,
    val axmlOptions: AxmlPatchOptions,
    val signingConfig: SigningConfig?
)

data class PatchOutcome(
    val outputApk: java.io.File,
    val packageName: String,
    val originalTargetSdk: Int,
    val effectiveTargetSdk: Int,
    val injectedDexEntry: String?,
    val aligned16KbVerified: Boolean,
    val signatureVerified: Boolean,
    val remediations: List<String>
)
```

### C. `ZipAligner` Streaming Data Flow (`O(1)` Memory)
1. Parse EOCD and Central Directory from `inputApk` via `FileChannel`; fail closed on Zip64 (`PK\x06\x07`, `0xFFFF`, `0xFFFFFFFF`), Zip-Slip (`..`, leading `/` or `\`), symlinks, duplicate entry names, or `> 2 GiB` uncompressed bounds.
2. Skip existing signature entries (`META-INF/MANIFEST.MF`, `*.SF`, `*.RSA`, `*.DSA`, `*.EC`).
3. For `AndroidManifest.xml`, parse small XML bytes in memory, invoke `manifestTransform`, compress/write updated entry.
4. For untouched non-aligned compressed entries, copy raw compressed bytes via reusable `64 KiB` buffer (`FileChannel` -> `FileChannel`, zero decompress/recompress).
5. For `.so` and `resources.arsc`:
   - Strip stale `0xD935` extra fields.
   - Compute `0xD935` padding length from current output offset (`16384` bytes for `.so`, `4096` / `4` bytes for `resources.arsc`).
   - If input entry is `STORED`, stream copy raw payload.
   - If input entry is `DEFLATED`, write a placeholder Local File Header (`flag` bit 3 cleared), stream-inflate directly into output `FileChannel` while computing `CRC32` and uncompressed byte length, then seek back to the LFH offset to patch `crc32`, `compressedSize`, and `uncompressedSize`.
   - Run `ElfAuditor.auditEntry()` directly on the output slice if `.so` is 64-bit (`arm64-v8a` / `x86_64`).
6. Append `classesN.dex` via `extraEntryProvider` if not already present.
7. Pad Central Directory offset to a 4096-byte boundary before writing Central Directory and EOCD.
8. Run `ApkSignerBridge.sign()` using `ApkSigner.Builder` with `.setV1SigningEnabled(true)`, `.setV2SigningEnabled(true)`, `.setV3SigningEnabled(true)`, `.setAlignmentPreserved(true)`.

### D. `ApkReviveInitProvider` Runtime Architecture (`shim.dex v2`)
- Override `attachInfo(Context context, ProviderInfo info)` to extract `apkrevive.lock_60hz`, `apkrevive.expand_cutout`, and `apkrevive.crash_log` from `info.metaData` prior to `onCreate()`.
- In `onCreate()`:
  1. Keep existing `StrictMode` + `VMRuntime.setHiddenApiExemptions(new String[]{"L"})` hooks.
  2. If `mCrashLog`, wrap `Thread.getDefaultUncaughtExceptionHandler()` (chain to previous handler; never swallow fatal exceptions).
  3. Resolve `Application` via `context.getApplicationContext()`; if `instanceof Application` and (`mLock60Hz || mExpandCutout`), register `WindowCompatCallbacks : Application.ActivityLifecycleCallbacks`:
     - `onActivityCreated`. Skip `window == null || window.isFloating()`. If `mExpandCutout && Build.VERSION.SDK_INT >= 28`, set `layoutInDisplayCutoutMode = SHORT_EDGES`. If `mLock60Hz`, apply resolution-matched `preferredDisplayModeId` + `preferredRefreshRate = 60.0f`.
     - `onActivityResumed`. Re-evaluate current `Display.Mode` for active display (`activity.getDisplay()` on API 30+, `windowManager.defaultDisplay` on API 23-29) and apply `setAttributes()` only when `preferredDisplayModeId` differs.

---

## 5. Slice 0 Pre-Tag Boundary (`v0.5.1` Hygiene)

Before branching for `:patcher-core` (`v0.6.0`), Slice 0 resolves two inconsistencies on `main`:
1. In `apkrevive-android`, mark or disable the 3 unbacked display switches (`expandAspectRatio`, `lock60Hz`, `expandCutout`) with an explicit `"Coming in v0.6.0 (CLI supports patching today)"` indicator and change `btn_apply_fixes_install` copy to match actual v0.5.1 behavior (`"Install via Shizuku"`), so the v0.5.1 Companion APK is 100% honest.
2. Triage Dependabot PRs `#16`-`#19` and harden `.github/dependabot.yml` (`ignore` `semver-major` for `com.android.application`, group compatible Gradle updates) so `main` stays green.
