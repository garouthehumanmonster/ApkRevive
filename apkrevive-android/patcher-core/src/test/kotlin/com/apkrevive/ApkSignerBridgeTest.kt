package com.apkrevive

import com.apkrevive.patcher.ApkSignerBridge
import com.apkrevive.patcher.KeystoreException
import com.apkrevive.patcher.KeystoreManager
import com.apkrevive.patcher.SigningException
import com.apkrevive.patcher.ZipAligner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

class ApkSignerBridgeTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun resolveRepoRoot(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                if (File(dir, "tests/vectors/apk/minimal_4k_revived_aligned.apk").isFile) {
                    return dir!!
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate tests/vectors/apk/minimal_4k_revived_aligned.apk from ${File(".").absolutePath}")
    }

    @Test
    fun ensureKeystoreCreatesReusesAndValidatesPkcs12() {
        val ksDir = tempFolder.newFolder("ks")
        val ksFile = File(ksDir, "apkrevive.p12")
        val pwdFile = File(ksDir, "apkrevive.pwd")

        val created = KeystoreManager.ensurePkcs12Keystore(ksFile, pwdFile)
        assertTrue(ksFile.isFile)
        assertTrue(pwdFile.isFile)
        assertEquals("apkrevive", created.keyAlias)

        val fp1 = KeystoreManager.certSha256(created)
        assertEquals(64, fp1.length)

        val reused = KeystoreManager.ensurePkcs12Keystore(ksFile, pwdFile)
        assertEquals(created.keystorePassword, reused.keystorePassword)
        assertEquals(fp1, KeystoreManager.certSha256(reused))

        val autoAlias = KeystoreManager.validatePkcs12(ksFile, created.keystorePassword, alias = null)
        assertEquals("apkrevive", autoAlias.keyAlias)
        assertEquals(fp1, KeystoreManager.certSha256(autoAlias))

        assertThrows(KeystoreException::class.java) {
            KeystoreManager.validatePkcs12(ksFile, "wrong-password")
        }
        assertThrows(KeystoreException::class.java) {
            KeystoreManager.validatePkcs12(ksFile, created.keystorePassword, alias = "nonexistent")
        }
        assertThrows(KeystoreException::class.java) {
            KeystoreManager.validatePkcs12(File(ksDir, "missing.p12"), created.keystorePassword)
        }
    }

    @Test
    fun ensureKeystoreRejectsMissingOrEmptyPasswordFile() {
        val ksDir = tempFolder.newFolder("ks_bad")
        val ksFile = File(ksDir, "apkrevive.p12")
        val pwdFile = File(ksDir, "apkrevive.pwd")
        KeystoreManager.ensurePkcs12Keystore(ksFile, pwdFile)

        pwdFile.writeText("   \n", Charsets.UTF_8)
        assertThrows(KeystoreException::class.java) {
            KeystoreManager.ensurePkcs12Keystore(ksFile, pwdFile)
        }

        pwdFile.delete()
        assertThrows(KeystoreException::class.java) {
            KeystoreManager.ensurePkcs12Keystore(ksFile, pwdFile)
        }
    }

    @Test
    fun signAndVerifyPreserves16KbAlignmentAndPassesV1V2V3() {
        val repoRoot = resolveRepoRoot()
        val inputApk = File(repoRoot, "tests/vectors/apk/minimal_4k_revived_aligned.apk")
        val outDir = tempFolder.newFolder("signed")
        val ksFile = File(outDir, "apkrevive.p12")
        val pwdFile = File(outDir, "apkrevive.pwd")
        val signedApk = File(outDir, "revived_signed.apk")

        val config = KeystoreManager.ensurePkcs12Keystore(ksFile, pwdFile)
        val expectedFp = KeystoreManager.certSha256(config)

        ApkSignerBridge.sign(inputApk, signedApk, config)
        assertTrue(signedApk.isFile)
        assertTrue(signedApk.length() > 0L)

        val report = ApkSignerBridge.verify(signedApk)
        assertTrue("Expected signature verification to pass: ${report.errors}", report.verified)
        assertTrue("Expected V1 verified", report.v1Verified)
        assertTrue("Expected V2 verified", report.v2Verified)
        assertTrue("Expected V3 verified", report.v3Verified)
        assertEquals(expectedFp, report.certSha256Fingerprint)
        assertTrue("Expected no errors, got ${report.errors}", report.errors.isEmpty())

        val alignment = ZipAligner.verifyAlignment(signedApk)
        assertTrue(
            "Expected 16KB alignment preserved after signing, unaligned=${alignment.unalignedEntries}",
            alignment.aligned
        )
        assertSoEntries16KbAligned(signedApk)
    }

    @Test
    fun verifyDetectsTamperedApkAndSignRejectsMissingInput() {
        val repoRoot = resolveRepoRoot()
        val inputApk = File(repoRoot, "tests/vectors/apk/minimal_4k_revived_aligned.apk")
        val outDir = tempFolder.newFolder("tamper")
        val ksFile = File(outDir, "apkrevive.p12")
        val pwdFile = File(outDir, "apkrevive.pwd")
        val signedApk = File(outDir, "signed.apk")
        val config = KeystoreManager.ensurePkcs12Keystore(ksFile, pwdFile)

        assertThrows(SigningException::class.java) {
            ApkSignerBridge.sign(File(outDir, "missing.apk"), signedApk, config)
        }

        ApkSignerBridge.sign(inputApk, signedApk, config)
        val missingReport = ApkSignerBridge.verify(File(outDir, "missing.apk"))
        assertFalse(missingReport.verified)
        assertTrue(missingReport.errors.isNotEmpty())

        RandomAccessFile(signedApk, "rw").use { raf ->
            raf.seek(signedApk.length() / 2L)
            val b = raf.readUnsignedByte()
            raf.seek(signedApk.length() / 2L)
            raf.writeByte(b xor 0xFF)
        }

        val tamperedReport = ApkSignerBridge.verify(signedApk)
        assertFalse("Tampered APK must fail verification", tamperedReport.verified)
        assertTrue("Tampered APK must report errors", tamperedReport.errors.isNotEmpty())
    }

    private fun assertSoEntries16KbAligned(apkFile: File) {
        val soNames = ZipFile(apkFile).use { zip ->
            zip.entries().toList().map { it.name }.filter { it.endsWith(".so") && it.startsWith("lib/arm64-v8a/") }
        }
        assertTrue("Expected at least one arm64-v8a .so entry in fixture", soNames.isNotEmpty())

        RandomAccessFile(apkFile, "r").use { raf ->
            val bytes = ByteArray(raf.length().toInt())
            raf.readFully(bytes)
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            var pos = 0
            var foundSo = 0
            while (pos + 30 <= bytes.size && buf.getInt(pos) == 0x04034B50) {
                val method = buf.getShort(pos + 8).toInt() and 0xFFFF
                val compSize = buf.getInt(pos + 18).toLong() and 0xFFFFFFFFL
                val nameLen = buf.getShort(pos + 26).toInt() and 0xFFFF
                val extraLen = buf.getShort(pos + 28).toInt() and 0xFFFF
                val name = String(bytes, pos + 30, nameLen, Charsets.UTF_8)
                val dataOffset = pos + 30 + nameLen + extraLen
                if (name in soNames) {
                    foundSo++
                    assertEquals("Expected STORED method for $name", 0, method)
                    assertEquals("Expected 16KB alignment for $name at offset $dataOffset", 0, dataOffset % 16384)
                }
                pos = dataOffset + compSize.toInt()
            }
            assertNotNull(foundSo)
            assertEquals(soNames.size, foundSo)
        }
    }
}
