package com.apkrevive

import com.apkrevive.patcher.AxmlPatchOptions
import com.apkrevive.patcher.DexSurgeon
import com.apkrevive.patcher.KeystoreManager
import com.apkrevive.patcher.PatchPipeline
import com.apkrevive.patcher.PatchRequest
import com.apkrevive.patcher.ShimIntegrityException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class PatchPipelineTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun resolveRepoRoot(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                if (File(dir, "tests/vectors/apk/minimal_4k_unaligned.apk").isFile) {
                    return dir!!
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate tests/vectors/apk/minimal_4k_unaligned.apk from ${File(".").absolutePath}")
    }

    @Test
    fun executePatchesAlignsSignsAndCleansTempFiles() {
        val repoRoot = resolveRepoRoot()
        val inputApk = File(repoRoot, "tests/vectors/apk/minimal_4k_unaligned.apk")
        val shimFile = File(repoRoot, "apkrevive-android/app/src/main/assets/shim.dex")
        val shimBytes = shimFile.readBytes()
        val workDir = tempFolder.newFolder("work")
        val outDir = tempFolder.newFolder("out")
        val outputApk = File(outDir, "revived.apk")
        val signingConfig = KeystoreManager.ensurePkcs12Keystore(
            File(outDir, "apkrevive.p12"),
            File(outDir, "apkrevive.pwd")
        )

        val stages = mutableListOf<String>()
        val outcome = PatchPipeline.execute(
            PatchRequest(
                inputApk = inputApk,
                workDir = workDir,
                outputApk = outputApk,
                shimDexBytes = shimBytes,
                expectedShimSha256 = DexSurgeon.CANONICAL_SHIM_SHA256,
                axmlOptions = AxmlPatchOptions(
                    bumpTargetSdk = 24,
                    pageSizeCompat = true,
                    injectShim = true
                ),
                signingConfig = signingConfig
            ),
            onStage = { step, _, _, _ -> stages.add(step) }
        )

        assertTrue(outputApk.isFile)
        assertTrue("Expected alignmentVerified=true", outcome.alignmentVerified)
        assertTrue("Expected signatureVerified=true", outcome.signatureVerified)
        assertTrue("Expected non-blank packageName", outcome.packageName.isNotBlank())
        assertEquals(24, outcome.effectiveTargetSdk)
        assertNotNull("Expected shim dex entry injected", outcome.injectedDexEntry)
        assertTrue(stages.contains("Complete"))
        assertTrue("Expected workDir cleaned of temp APKs", workDir.listFiles()?.isEmpty() == true)
    }

    @Test
    fun executeRejectsShimShaMismatch() {
        val repoRoot = resolveRepoRoot()
        val inputApk = File(repoRoot, "tests/vectors/apk/minimal_4k_unaligned.apk")
        val workDir = tempFolder.newFolder("work_bad")
        val outDir = tempFolder.newFolder("out_bad")

        assertThrows(ShimIntegrityException::class.java) {
            PatchPipeline.execute(
                PatchRequest(
                    inputApk = inputApk,
                    workDir = workDir,
                    outputApk = File(outDir, "revived.apk"),
                    shimDexBytes = byteArrayOf(1, 2, 3, 4),
                    expectedShimSha256 = DexSurgeon.CANONICAL_SHIM_SHA256,
                    axmlOptions = AxmlPatchOptions(injectShim = true),
                    signingConfig = null
                )
            )
        }
    }
}
