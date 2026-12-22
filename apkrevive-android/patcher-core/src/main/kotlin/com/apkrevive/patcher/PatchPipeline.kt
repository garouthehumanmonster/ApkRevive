package com.apkrevive.patcher

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.zip.ZipFile

data class PatchRequest(
    val inputApk: File,
    val workDir: File,
    val outputApk: File,
    val shimDexBytes: ByteArray,
    val expectedShimSha256: String,
    val axmlOptions: AxmlPatchOptions,
    val signingConfig: SigningConfig?
)

data class PatchOutcome(
    val outputApk: File,
    val packageName: String,
    val originalTargetSdk: Int,
    val effectiveTargetSdk: Int,
    val injectedDexEntry: String?,
    val alignmentVerified: Boolean,
    val signatureVerified: Boolean,
    val remediations: List<String>
)

object PatchPipeline {
    private const val TOTAL_STEPS = 5
    private const val STORAGE_MULTIPLIER = 2.2
    private const val PAGE_ALIGN_64BIT = 16384

    fun execute(
        request: PatchRequest,
        onStage: (step: String, index: Int, total: Int, fraction: Float) -> Unit = { _, _, _, _ -> }
    ): PatchOutcome {
        if (!request.inputApk.isFile) {
            throw InvalidArchiveException("Input APK not found: ${request.inputApk.name}")
        }
        if (!request.workDir.exists() && !request.workDir.mkdirs()) {
            throw InsufficientStorageException(0L, 0L)
        }
        val outputParent = request.outputApk.absoluteFile.parentFile
        if (outputParent != null && !outputParent.exists() && !outputParent.mkdirs()) {
            throw InvalidArchiveException("Failed to create output directory: ${outputParent.name}")
        }

        // 1. Validate archive, storage headroom, and canonical shim hash
        onStage("Validating Archive & Storage", 0, TOTAL_STEPS, 0.05f)
        val requiredBytes = (request.inputApk.length() * STORAGE_MULTIPLIER).toLong() + 1_048_576L
        val availableBytes = request.workDir.usableSpace
        if (availableBytes > 0L && availableBytes < requiredBytes) {
            throw InsufficientStorageException(requiredBytes, availableBytes)
        }
        ZipAligner.validateArchive(request.inputApk)

        if (request.axmlOptions.injectShim) {
            if (!DexSurgeon.verifyShimSha256(request.shimDexBytes, request.expectedShimSha256)) {
                val actualHash = KeystoreManager.sha256Hex(request.shimDexBytes).lowercase()
                throw ShimIntegrityException(request.expectedShimSha256.trim().lowercase(), actualHash)
            }
        }

        val alignedApk = File(request.workDir, "aligned_${System.nanoTime()}.apk")
        val stagedOutput = File(request.workDir, "staged_${System.nanoTime()}.apk")

        try {
            // 2. Audit ELF & manifest metadata
            onStage("Auditing ELF & Manifest", 1, TOTAL_STEPS, 0.2f)
            val elfSummary = ElfAuditor.auditApk(request.inputApk)
            val originalSummary = readManifestSummary(request.inputApk)
            val remediations = mutableListOf<String>()
            if (elfSummary.textrelLibs.isNotEmpty()) {
                remediations.add("TEXTREL detected in ${elfSummary.textrelLibs.joinToString(", ")}")
            }
            if (elfSummary.privateLibs.isNotEmpty()) {
                remediations.add("Private Bionic deps: ${elfSummary.privateLibs.joinToString(", ")}")
            }
            if (request.axmlOptions.bumpTargetSdk != null &&
                request.axmlOptions.bumpTargetSdk > originalSummary.targetSdk
            ) {
                remediations.add("Bumped targetSdk ${originalSummary.targetSdk} -> ${request.axmlOptions.bumpTargetSdk}")
            }
            if (request.axmlOptions.pageSizeCompat) {
                remediations.add("Enabled 16KB pageSizeCompat")
            }

            // 3. Patch manifest, inject shim if needed, and align ZIP to 16KB
            onStage("Patching & Aligning APK", 2, TOTAL_STEPS, 0.35f)
            var injectedDexEntry: String? = null
            ZipAligner.rewriteAndAlign(
                inputApk = request.inputApk,
                outputApk = alignedApk,
                manifestTransform = { manifestBytes ->
                    AxmlPatcher.patchManifest(manifestBytes, request.axmlOptions)
                },
                extraDexProvider = { existingEntries, anyExistingDexHasShim ->
                    if (request.axmlOptions.injectShim && !anyExistingDexHasShim) {
                        val nextName = DexSurgeon.nextMultidexName(existingEntries)
                        injectedDexEntry = nextName
                        nextName to request.shimDexBytes
                    } else {
                        null
                    }
                },
                pageAlign64Bit = PAGE_ALIGN_64BIT,
                onProgress = { zipFraction ->
                    onStage("Patching & Aligning APK", 2, TOTAL_STEPS, 0.35f + 0.35f * zipFraction.coerceIn(0f, 1f))
                }
            )
            if (injectedDexEntry != null) {
                remediations.add("Injected shim as $injectedDexEntry")
            }

            // 4. Sign APK (or copy aligned APK when signingConfig is null)
            val signatureVerified: Boolean
            if (request.signingConfig != null) {
                onStage("Signing APK", 3, TOTAL_STEPS, 0.78f)
                ApkSignerBridge.sign(alignedApk, stagedOutput, request.signingConfig)
            } else {
                onStage("Finalizing Unsigned APK", 3, TOTAL_STEPS, 0.78f)
                Files.copy(alignedApk.toPath(), stagedOutput.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }

            // 5. Verify alignment & signature before atomic publish
            onStage("Verifying Output APK", 4, TOTAL_STEPS, 0.92f)
            val alignmentVerified = ZipAligner.verifyAlignment(stagedOutput).aligned
            signatureVerified = if (request.signingConfig != null) {
                ApkSignerBridge.verify(stagedOutput).verified
            } else {
                false
            }
            val effectiveSummary = readManifestSummary(stagedOutput)

            atomicReplace(stagedOutput, request.outputApk)
            onStage("Complete", TOTAL_STEPS, TOTAL_STEPS, 1.0f)

            return PatchOutcome(
                outputApk = request.outputApk,
                packageName = effectiveSummary.packageName.ifBlank { originalSummary.packageName },
                originalTargetSdk = originalSummary.targetSdk,
                effectiveTargetSdk = effectiveSummary.targetSdk,
                injectedDexEntry = injectedDexEntry,
                alignmentVerified = alignmentVerified,
                signatureVerified = signatureVerified,
                remediations = remediations
            )
        } finally {
            alignedApk.delete()
            stagedOutput.delete()
        }
    }

    private fun readManifestSummary(apkFile: File): AxmlManifestSummary =
        ZipFile(apkFile).use { zip ->
            val entry = zip.getEntry("AndroidManifest.xml")
                ?: throw InvalidManifestException("AndroidManifest.xml missing from ${apkFile.name}")
            val bytes = zip.getInputStream(entry).use { it.readBytes() }
            AxmlPatcher.inspect(bytes)
        }

    private fun atomicReplace(source: File, destination: File) {
        try {
            Files.move(
                source.toPath(),
                destination.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE
            )
        } catch (_: Exception) {
            Files.move(
                source.toPath(),
                destination.toPath(),
                StandardCopyOption.REPLACE_EXISTING
            )
        }
    }
}
