# ApkRevive v0.5.1 Stabilization & v0.6.0 On-Device App Program Design

## 1. Error Taxonomies (No Implementation Bodies)

### Kotlin `:patcher-core` (`package com.apkrevive.patcher`)

```kotlin
sealed class PatcherException(message: String, cause: Throwable? = null) : Exception(message, cause)

class InvalidArchiveException(message: String, cause: Throwable? = null) : PatcherException(message, cause)
class UnsupportedZip64Exception(message: String) : PatcherException(message)
class ZipSecurityException(val violation: SecurityViolation, message: String) : PatcherException(message)
class UnsupportedAxmlChunkException(val chunkType: Int, message: String) : PatcherException(message)
class InvalidManifestException(message: String, cause: Throwable? = null) : PatcherException(message, cause)
class ShimIntegrityException(val expectedSha256: String, val actualSha256: String) :
    PatcherException("Canonical shim.dex SHA-256 mismatch")
class SigningException(message: String, cause: Throwable? = null) : PatcherException(message, cause)
class KeystoreException(message: String, cause: Throwable? = null) : PatcherException(message, cause)
class InsufficientStorageException(val requiredBytes: Long, val availableBytes: Long) :
    PatcherException("Insufficient cache space for APK rewrite")

enum class SecurityViolation {
    ZIP_SLIP_PATH,
    DUPLICATE_ENTRY_NAME,
    SYMLINK_ENTRY,
    ARCHIVE_OVER_2GB,
    ZIP_BOMB_RATIO
}
```

### Android `:app` Install & Permission Taxonomies

```kotlin
enum class DeliveryMode {
    SHIZUKU_INSTALL,
    STANDARD_INSTALL,
    EXPORT_APK
}

data class PermissionGrantResult(
    val permission: String,
    val granted: Boolean,
    val errorReason: String? = null
)
```

---

## 2. Exact Function & Method Signatures (No Implementation Bodies)

### A. Triage Parity Migration (`:patcher-core`, `com.apkrevive.core`)

```kotlin
enum class Verdict { GREEN, YELLOW, RED, NEEDS_USER_INPUT }

enum class TriageSignal {
    RUNNABLE_UNMODIFIED,
    INCOMPATIBLE_DEVICE_ABI,
    INCOMPATIBLE_TEXTREL,
    UNRESOLVABLE_SYSTEM_LIBRARY,
    INCOMPATIBLE_PAGE_SIZE,
    EXCEEDS_2GB_LIMIT_FOR_REPACKING,
    MODIFICATION_REQUIRED,
    SIGNATURE_VERIFICATION_DETECTED,
    NEEDS_APACHE_HTTP_LEGACY,
    NEEDS_PILLARBOX_FIX,
    NEEDS_REFRESH_RATE_FIX,
    NEEDS_PAGE_SIZE_COMPAT,
    NEEDS_PAGE_SIZE_COMPAT_ANDROID16,
    NEEDS_HAS_CODE_FLAG,
    SPLIT_APK_UNSUPPORTED
}

object TriageEvaluator {
    fun evaluateTriage(apkMeta: ApkMetadata, deviceProfile: DeviceProfile): TriageResult
}
```

### B. ELF 16KB & Bionic Auditor (`com.apkrevive.patcher.ElfAuditor`)

```kotlin
enum class Elf16kStatus { ALIGNED, COMPAT_ONLY, UNSAFE, EXEMPT }

data class LoadSegment(
    val index: Int,
    val pOffset: Long,
    val pVaddr: Long,
    val pFilesz: Long,
    val pMemsz: Long,
    val pAlign: Long,
    val pFlags: Int
)

data class Elf16kReport(
    val status: Elf16kStatus,
    val minAlign: Long,
    val is64Bit: Boolean,
    val reasons: List<String>,
    val segments: List<LoadSegment>
)

data class ElfAuditSummary(
    val minAlign64Bit: Long?,
    val hasInvalidLayout: Boolean,
    val elf16kbStatus: Elf16kStatus?,
    val privateLibs: List<String>,
    val textrelLibs: List<String>
)

object ElfAuditor {
    fun check16kb(elfBytes: ByteArray): Elf16kReport
    fun check16kbFromChannel(channel: java.nio.channels.FileChannel, dataOffset: Long, size: Long): Elf16kReport
    fun checkTextrel(elfBytes: ByteArray): Boolean
    fun checkTextrelFromChannel(channel: java.nio.channels.FileChannel, dataOffset: Long, size: Long): Boolean
    fun parseDtNeeded(elfBytes: ByteArray): List<String>
    fun auditApk(apkFile: java.io.File): ElfAuditSummary
}
```

### C. Binary AXML Surgeon (`com.apkrevive.patcher.AxmlPatcher`)

```kotlin
data class AxmlAttribute(
    val ns: String,
    val name: String,
    val rawValue: String?,
    val dataType: Int,
    val data: Int,
    val resourceId: Int = 0
)

data class AxmlNode(
    val tag: String,
    val ns: String = "",
    val attributes: MutableList<AxmlAttribute> = mutableListOf(),
    val children: MutableList<AxmlNode> = mutableListOf()
)

data class AxmlManifestSummary(
    val packageName: String,
    val minSdk: Int,
    val targetSdk: Int,
    val versionCode: Long,
    val hasCode: Boolean,
    val usesApacheHttpDecl: Boolean,
    val isNonResizeable: Boolean,
    val hasPageSizeCompat: Boolean,
    val usesCleartextTraffic: Boolean?,
    val hasRequestLegacyExternalStorage: Boolean,
    val has60HzMetaFlag: Boolean,
    val hasCutoutMetaFlag: Boolean,
    val permissions: List<String>
)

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
    val injectShim: Boolean = true,
    val enable60Hz: Boolean = false,
    val enableCutout: Boolean = false,
    val enableCrashLog: Boolean = true,
    val allowAxmlContentLoss: Boolean = false
)

object AxmlPatcher {
    fun parse(data: ByteArray, allowContentLoss: Boolean = false): AxmlNode
    fun serialize(root: AxmlNode): ByteArray
    fun inspect(data: ByteArray): AxmlManifestSummary
    fun patchManifest(data: ByteArray, options: AxmlPatchOptions): ByteArray
}
```

### D. Streaming ZIP / 16KB Aligner & DEX Surgeon (`com.apkrevive.patcher`)

```kotlin
object DexSurgeon {
    fun scanDexEntries(entryNames: Collection<String>): List<String>
    fun nextMultidexName(existingDexNames: Collection<String>): String
    fun isShimDex(dexBytes: ByteArray): Boolean
    fun verifyShimSha256(shimBytes: ByteArray, expectedSha256: String): Boolean
}

data class AlignmentCheckResult(
    val aligned: Boolean,
    val entriesChecked: Int,
    val unalignedEntries: List<String>,
    val cd4KbAligned: Boolean
)

object ZipAligner {
    fun validateArchive(apkFile: java.io.File)
    fun rewriteAndAlign(
        inputApk: java.io.File,
        outputApk: java.io.File,
        manifestTransform: (ByteArray) -> ByteArray,
        extraDexProvider: (existingEntries: Set<String>, anyExistingDexHasShim: Boolean) -> Pair<String, ByteArray>?,
        pageAlign64Bit: Int = 16384,
        onProgress: (Float) -> Unit = {}
    )
    fun verifyAlignment(apkFile: java.io.File): AlignmentCheckResult
}
```

### E. On-Device Signing & Keystore (`com.apkrevive.patcher`)

```kotlin
data class SigningConfig(
    val keystoreFile: java.io.File,
    val keystorePassword: String,
    val keyAlias: String,
    val keyPassword: String
)

data class VerificationReport(
    val verified: Boolean,
    val v1Verified: Boolean,
    val v2Verified: Boolean,
    val v3Verified: Boolean,
    val certSha256Fingerprint: String?,
    val errors: List<String>
)

object KeystoreManager {
    fun ensurePkcs12Keystore(
        keystoreFile: java.io.File,
        passwordFile: java.io.File,
        alias: String = "apkrevive"
    ): SigningConfig
    fun validatePkcs12(keystoreFile: java.io.File, password: String, alias: String? = null): SigningConfig
    fun certSha256(config: SigningConfig): String
}

object ApkSignerBridge {
    fun sign(alignedApk: java.io.File, signedApk: java.io.File, config: SigningConfig)
    fun verify(apkFile: java.io.File): VerificationReport
}
```

### F. Unified Patch Pipeline & ViewModel / Shim Contracts

```kotlin
data class PatchRequest(
    val inputApk: java.io.File,
    val workDir: java.io.File,
    val outputApk: java.io.File,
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
    val alignmentVerified: Boolean,
    val signatureVerified: Boolean,
    val remediations: List<String>
)

object PatchPipeline {
    fun execute(
        request: PatchRequest,
        onStage: (step: String, index: Int, total: Int, fraction: Float) -> Unit = { _, _, _, _ -> }
    ): PatchOutcome
}
```

Android `:app` ViewModel additions (preserving existing default constructor `ApkReviveViewModel(ioDispatcher: CoroutineDispatcher = Dispatchers.IO)`):

```kotlin
fun onToggleBumpTargetSdk(enabled: Boolean)
fun onSelectDeliveryMode(mode: DeliveryMode)
fun patchAndDeliver(context: Context)
fun exportPatchedApk(context: Context, destinationUri: Uri)
fun grantPermissionsViaShizuku(packageName: String, permissions: List<String>)
fun importKeystore(context: Context, sourceUri: Uri, password: String, alias: String?)
fun exportKeystore(context: Context, destinationUri: Uri)
```

Java Shim (`apkrevive/shim/ApkReviveInitProvider.java`, `shim.dex v2`):

```java
@Override
public void attachInfo(Context context, ProviderInfo info);
@Override
public boolean onCreate();
```

---

## 3. Deterministic Test Plan

### A. Python Suite & Parity Vectors (`pytest`)
- Existing 224 unit/property/corpus tests remain green (`pytest tests/ -q --tb=short`), plus `ruff check .` and `mypy apkrevive --ignore-missing-imports`.
- `tests/test_vectors_parity.py`: Validates every fixture in `tests/vectors/` (AXML fixtures, ELF 4KB/16KB/`DT_TEXTREL`/private-Bionic fixtures, minimal APK container fixtures) against Python `AxmlSurgeon`, `elf16k`, `dex_surgeon`, and `align`.
- `tests/test_shim_sync.py`: Asserts `sha256(apkrevive/shim/shim.dex) == sha256(apkrevive-android/app/src/main/assets/shim.dex)` and verifies `build_shim --verify`.
- `tests/test_cli_display_flags.py`: Verifies `--lock-60hz` and `--expand-cutout` flags emit `apkrevive.enable_60hz_lock` and `apkrevive.enable_cutout` cleanly and remain idempotent.

### B. Kotlin `:patcher-core` Pure-JVM Tests (`./gradlew :patcher-core:test`)
- `VectorParityTest`: Consumes `../../tests/vectors/` directly and asserts byte-for-byte / JSON-invariant match with Python outputs.
- `ElfAuditorTest`: Tests 16KB `ALIGNED`, 4KB `COMPAT_ONLY`, page-collision `UNSAFE`, 32-bit `EXEMPT`, `DT_TEXTREL`, and `DT_NEEDED` private Bionic libs, plus `FileChannel` slice scanning.
- `AxmlPatcherTest`: Tests idempotency (`patch(patch(x)) == patch(x)`), ascending `resourceId` order, `pageSizeCompat` integer enum `32`, `maxAspectRatio` IEEE float `2.5f`, `<provider>` + `<meta-data>`, `bumpTargetSdk`, and `UnsupportedAxmlChunkException` fail-closed behavior.
- `DexSurgeonTest`: Tests contiguous slot filling (`classes.dex`, `classes3.dex` -> `classes2.dex`), shim detection across legacy/canonical provider class names, and `ShimIntegrityException`.
- `ZipAlignerTest`:
  - Rejects Zip-Slip (`../`), duplicate entries, symlinks, Zip64 records, and `> 2 GiB` headers.
  - Verifies raw-copy preservation of untouched compressed entries, streaming inflation of compressed `.so` / `resources.arsc` with exact `CRC32` and size patch-back, `0xD935` 16KB alignment, and 4KB Central Directory alignment.
  - Streaming memory test on synthetic `> 128 MB` APK fixture running under strict `-Xmx64m` JVM heap to prove `O(1)` RAM.
- `ApkSignerBridgeTest`: Signs fixture APK containing 4KB/16KB `.so` entries via `apksig` (`setAlignmentPreserved(true)`) and asserts `ApkVerifier` passes V1+V2+V3 AND every `.so` data offset `% 16384 == 0`.

### C. Android App & Device E2E Tests (`./gradlew :app:testDebugUnitTest` + Emulator)
- Preserve all existing unit tests (`TriageEvaluatorTest`, `ApkInspectorTest`, `ApkReviveViewModelTest`, `ObbValidatorTest`, `ShizukuBridgeReflectionTest`, `ShizukuConnectionStateTest`, `ReviveJobStateTest`).
- Add `ShizukuPermissionGrantTest` (curated dangerous permission allowlist filtering + `LEGACY_STORAGE` command construction) and `DeliveryModeSelectionTest` (`targetSdk < hostFloor` auto-bump prompt when Shizuku absent).
- Live Android 15/16 (16KB page-size) emulator E2E verification patching and launching legacy corpus APKs (`eu.veldsoft.politrics_1.apk`, `net.syntaxblitz.plucklock_4.apk`) with `shim.dex v2`.

---

## 4. Vertical Slice Roadmap

1. **Slice 4.0. Release Stabilization & `v0.5.1` Tag**.
   - Reconcile inert v0.5.1 Android UI copy/toggles so Companion APK is truthful before tagging.
   - Commit clean logical commits (`chore(ci,packaging)`, `chore(release)`), triage Dependabot `#16`-`#19` (`close` `#16`/`#19`, `merge` passing `#17`/`#18`, harden `.github/dependabot.yml`), verify Python + Android CI green, and tag `v0.5.1`.
2. **Slice 4.1. `:patcher-core` Module & `tests/vectors/` Parity Harness**.
   - Add `:patcher-core` JVM module in `settings.gradle.kts`, migrate pure triage/models, build shared `tests/vectors/` fixtures, and wire `:patcher-core:test` + `shim.dex` SHA-256 sync check into `ci.yml`.
3. **Slice 4.2. Streaming Kotlin Binary Patchers (`ElfAuditor`, `AxmlPatcher`, `DexSurgeon`, `ZipAligner`)**.
   - Port binary patchers in dependency order with `O(1)`-RAM streaming ZIP rewriter, passing all `tests/vectors/` and `-Xmx64m` 128 MB+ APK test.
4. **Slice 4.3. On-Device Signing (`apksig`) & Keystore Portability**.
   - Integrate `com.android.tools.build:apksig` (`8.7+`) with `setAlignmentPreserved(true)`, persistent `apkrevive.p12` generation/import/export, and post-sign `ApkVerifier` + 16KB verification test.
5. **Slice 4.4. End-to-End On-Device Patch, Install & Export UX**.
   - Wire `PatchPipeline` into `ApkReviveViewModel` with `StatFs` `>= 2.2x` preflight, cancellation cleanup, Shizuku streaming + curated `pm grant` / `LEGACY_STORAGE`, standard `PackageInstaller` auto-bump path, and SAF export.
6. **Slice 4.5. `shim.dex v2` & Live Runtime Toggles (`v0.6.0`)**.
   - Upgrade `ApkReviveInitProvider` with `attachInfo()` `<meta-data>` + `ActivityLifecycleCallbacks` (resolution-matched 60Hz, non-floating `SHORT_EDGES` cutout, chained crash trace), sync `shim.dex` across CLI/App, add CLI `--lock-60hz` / `--expand-cutout`, verify on 16KB emulator + high-refresh device, and tag `v0.6.0`.
