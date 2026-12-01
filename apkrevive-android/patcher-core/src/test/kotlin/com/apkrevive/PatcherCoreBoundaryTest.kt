package com.apkrevive

import com.apkrevive.core.ObbValidator
import com.apkrevive.patcher.InsufficientStorageException
import com.apkrevive.patcher.InvalidArchiveException
import com.apkrevive.patcher.InvalidManifestException
import com.apkrevive.patcher.KeystoreException
import com.apkrevive.patcher.PatcherException
import com.apkrevive.patcher.SecurityViolation
import com.apkrevive.patcher.ShimIntegrityException
import com.apkrevive.patcher.SigningException
import com.apkrevive.patcher.UnsupportedAxmlChunkException
import com.apkrevive.patcher.UnsupportedZip64Exception
import com.apkrevive.patcher.ZipSecurityException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class PatcherCoreBoundaryTest {

    private fun resolvePatcherCoreMainSources(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                val direct = File(dir, "src/main/kotlin")
                if (direct.isDirectory && File(dir, "build.gradle.kts").isFile && dir!!.name == "patcher-core") {
                    return direct
                }
                val nested = File(dir, "patcher-core/src/main/kotlin")
                if (nested.isDirectory) {
                    return nested
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate patcher-core/src/main/kotlin from ${File(".").absolutePath}")
    }

    @Test
    fun patcherCoreContainsZeroAndroidImports() {
        val srcRoot = resolvePatcherCoreMainSources()
        val ktFiles = srcRoot.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue("Expected Kotlin source files in :patcher-core", ktFiles.isNotEmpty())

        for (file in ktFiles) {
            val lines = file.readLines(Charsets.UTF_8)
            for ((index, line) in lines.withIndex()) {
                val trimmed = line.trim()
                assertFalse(
                    "Forbidden android import in ${file.name}:${index + 1}: $trimmed",
                    trimmed.startsWith("import android.")
                )
            }
        }
    }

    @Test
    fun patcherExceptionHierarchyCoversContractTypes() {
        val exceptions: List<PatcherException> = listOf(
            InvalidArchiveException("bad zip"),
            UnsupportedZip64Exception("zip64"),
            ZipSecurityException(SecurityViolation.ZIP_SLIP_PATH, "../evil"),
            UnsupportedAxmlChunkException(0x0104, "cdata"),
            InvalidManifestException("bad manifest"),
            ShimIntegrityException("expected", "actual"),
            SigningException("sign failed"),
            KeystoreException("ks failed"),
            InsufficientStorageException(200L, 100L)
        )

        val tags = exceptions.map { ex ->
            when (ex) {
                is InvalidArchiveException -> "ARCHIVE"
                is UnsupportedZip64Exception -> "ZIP64"
                is ZipSecurityException -> ex.violation.name
                is UnsupportedAxmlChunkException -> "0x%04x".format(ex.chunkType)
                is InvalidManifestException -> "MANIFEST"
                is ShimIntegrityException -> "${ex.expectedSha256}:${ex.actualSha256}"
                is SigningException -> "SIGN"
                is KeystoreException -> "KEYSTORE"
                is InsufficientStorageException -> "${ex.requiredBytes}:${ex.availableBytes}"
            }
        }
        assertEquals(
            listOf(
                "ARCHIVE",
                "ZIP64",
                "ZIP_SLIP_PATH",
                "0x0104",
                "MANIFEST",
                "expected:actual",
                "SIGN",
                "KEYSTORE",
                "200:100"
            ),
            tags
        )
    }

    @Test
    fun obbValidatorSanityChecks() {
        val valid = ObbValidator.validateObbDelivery("main.100.com.example.game.obb", "com.example.game", 150L)
        assertTrue(valid.isValid)
        assertEquals("/Android/obb/com.example.game/main.100.com.example.game.obb", valid.destinationPath)

        val traversal = ObbValidator.validateObbDelivery("../../evil.obb", "com.example.game", 150L)
        assertFalse(traversal.isValid)
        assertEquals("PATH_TRAVERSAL_DETECTED", traversal.reason)

        val mismatch = ObbValidator.validateObbDelivery("main.100.com.other.game.obb", "com.example.game", 150L)
        assertFalse(mismatch.isValid)
        assertEquals("PACKAGE_NAME_MISMATCH", mismatch.reason)
    }
}
