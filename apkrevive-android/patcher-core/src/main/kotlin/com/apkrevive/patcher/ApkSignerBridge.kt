package com.apkrevive.patcher

import com.android.apksig.ApkSigner
import com.android.apksig.ApkVerifier
import com.android.apksig.KeyConfig
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

object ApkSignerBridge {
    private const val PAGE_ALIGN_BYTES = 16384

    fun sign(alignedApk: File, signedApk: File, config: SigningConfig) {
        if (!alignedApk.isFile) {
            throw SigningException("Aligned input APK not found: ${alignedApk.name}")
        }
        val parent = signedApk.absoluteFile.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw SigningException("Failed to create output directory: ${parent.name}")
        }

        val (privateKey, certChain) = try {
            KeystoreManager.loadKeyAndChain(config)
        } catch (ex: KeystoreException) {
            throw SigningException("Failed to load signing credentials", ex)
        }

        val tempOut = File(parent, ".${signedApk.name}.${System.nanoTime()}.tmp")
        try {
            val signerConfig = ApkSigner.SignerConfig.Builder(
                config.keyAlias,
                KeyConfig.Jca(privateKey),
                certChain
            ).build()

            ApkSigner.Builder(listOf(signerConfig))
                .setInputApk(alignedApk)
                .setOutputApk(tempOut)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .setAlignmentPreserved(true)
                .setLibraryPageAlignmentBytes(PAGE_ALIGN_BYTES)
                .setDebuggableApkPermitted(true)
                .setCreatedBy("ApkRevive")
                .build()
                .sign()

            try {
                Files.move(
                    tempOut.toPath(),
                    signedApk.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE
                )
            } catch (_: Exception) {
                Files.move(
                    tempOut.toPath(),
                    signedApk.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
            }
        } catch (ex: Exception) {
            tempOut.delete()
            if (ex is SigningException) throw ex
            throw SigningException("APK signing failed: ${ex.message ?: ex.javaClass.simpleName}", ex)
        }
    }

    fun verify(apkFile: File): VerificationReport {
        if (!apkFile.isFile) {
            return VerificationReport(
                verified = false,
                v1Verified = false,
                v2Verified = false,
                v3Verified = false,
                certSha256Fingerprint = null,
                errors = listOf("APK file not found: ${apkFile.name}")
            )
        }
        return try {
            val result = ApkVerifier.Builder(apkFile).build().verify()
            val fingerprint = result.signerCertificates.firstOrNull()?.let {
                KeystoreManager.sha256Hex(it.encoded)
            }
            VerificationReport(
                verified = result.isVerified,
                v1Verified = result.isVerifiedUsingV1Scheme,
                v2Verified = result.isVerifiedUsingV2Scheme,
                v3Verified = result.isVerifiedUsingV3Scheme,
                certSha256Fingerprint = fingerprint,
                errors = result.allErrors.map { it.toString() }
            )
        } catch (ex: Exception) {
            VerificationReport(
                verified = false,
                v1Verified = false,
                v2Verified = false,
                v3Verified = false,
                certSha256Fingerprint = null,
                errors = listOf(ex.message ?: ex.javaClass.simpleName)
            )
        }
    }
}
