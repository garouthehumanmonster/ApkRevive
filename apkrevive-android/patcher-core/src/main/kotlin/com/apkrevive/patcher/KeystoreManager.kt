package com.apkrevive.patcher

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date

data class SigningConfig(
    val keystoreFile: File,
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
    private const val STORE_TYPE = "PKCS12"
    private const val RSA_KEY_BITS = 2048
    private const val SIGNATURE_ALGORITHM = "SHA256withRSA"
    private const val VALIDITY_MILLIS = 25L * 365L * 24L * 60L * 60L * 1000L

    fun ensurePkcs12Keystore(
        keystoreFile: File,
        passwordFile: File,
        alias: String = "apkrevive"
    ): SigningConfig {
        if (keystoreFile.isFile && passwordFile.isFile) {
            val password = passwordFile.readText(Charsets.UTF_8).trim()
            if (password.isEmpty()) {
                throw KeystoreException("Password file is empty: ${passwordFile.name}")
            }
            return validatePkcs12(keystoreFile, password, alias)
        }
        if (keystoreFile.isFile && !passwordFile.isFile) {
            throw KeystoreException("Keystore exists without matching password file: ${keystoreFile.name}")
        }

        val parent = keystoreFile.absoluteFile.parentFile
        val pwdParent = passwordFile.absoluteFile.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw KeystoreException("Failed to create keystore directory: ${parent.name}")
        }
        if (pwdParent != null && !pwdParent.exists() && !pwdParent.mkdirs()) {
            throw KeystoreException("Failed to create password directory: ${pwdParent.name}")
        }

        val password = generatePassword()
        val keyStore = createSelfSignedStore(alias, password)

        val tempKs = File(parent, ".${keystoreFile.name}.${System.nanoTime()}.tmp")
        val tempPwd = File(pwdParent, ".${passwordFile.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tempKs).use { out ->
                keyStore.store(out, password.toCharArray())
            }
            tempPwd.writeText(password, Charsets.UTF_8)
            restrictOwnerOnly(tempKs)
            restrictOwnerOnly(tempPwd)
            atomicReplace(tempKs, keystoreFile)
            atomicReplace(tempPwd, passwordFile)
        } catch (ex: Exception) {
            tempKs.delete()
            tempPwd.delete()
            if (ex is KeystoreException) throw ex
            throw KeystoreException("Failed to persist PKCS12 keystore", ex)
        }

        return SigningConfig(
            keystoreFile = keystoreFile,
            keystorePassword = password,
            keyAlias = alias,
            keyPassword = password
        )
    }

    fun validatePkcs12(keystoreFile: File, password: String, alias: String? = null): SigningConfig {
        if (!keystoreFile.isFile) {
            throw KeystoreException("Keystore file not found: ${keystoreFile.name}")
        }
        val chars = password.toCharArray()
        val ks = loadKeyStore(keystoreFile, chars)

        val resolvedAlias = if (alias != null) {
            if (!ks.containsAlias(alias) || !ks.isKeyEntry(alias)) {
                throw KeystoreException("Key alias '$alias' not found in keystore")
            }
            alias
        } else {
            val aliases = ks.aliases()
            var found: String? = null
            while (aliases.hasMoreElements()) {
                val candidate = aliases.nextElement()
                if (ks.isKeyEntry(candidate)) {
                    found = candidate
                    break
                }
            }
            found ?: throw KeystoreException("No private key entry found in keystore")
        }

        val key = try {
            ks.getKey(resolvedAlias, chars)
        } catch (ex: Exception) {
            throw KeystoreException("Failed to unlock key alias '$resolvedAlias'", ex)
        }
        if (key !is PrivateKey) {
            throw KeystoreException("Entry '$resolvedAlias' does not contain a private key")
        }
        val cert = ks.getCertificate(resolvedAlias)
        if (cert !is X509Certificate) {
            throw KeystoreException("Entry '$resolvedAlias' does not contain an X.509 certificate")
        }

        return SigningConfig(
            keystoreFile = keystoreFile,
            keystorePassword = password,
            keyAlias = resolvedAlias,
            keyPassword = password
        )
    }

    fun certSha256(config: SigningConfig): String {
        val (_, chain) = loadKeyAndChain(config)
        return sha256Hex(chain.first().encoded)
    }

    internal fun loadKeyAndChain(config: SigningConfig): Pair<PrivateKey, List<X509Certificate>> {
        val ks = loadKeyStore(config.keystoreFile, config.keystorePassword.toCharArray())
        val key = try {
            ks.getKey(config.keyAlias, config.keyPassword.toCharArray())
        } catch (ex: Exception) {
            throw KeystoreException("Failed to load private key for alias '${config.keyAlias}'", ex)
        }
        if (key !is PrivateKey) {
            throw KeystoreException("Alias '${config.keyAlias}' does not contain a private key")
        }
        val chain = ks.getCertificateChain(config.keyAlias)
            ?.mapNotNull { it as? X509Certificate }
            ?.takeIf { it.isNotEmpty() }
            ?: listOfNotNull(ks.getCertificate(config.keyAlias) as? X509Certificate)
        if (chain.isEmpty()) {
            throw KeystoreException("Alias '${config.keyAlias}' has no X.509 certificate chain")
        }
        return key to chain
    }

    internal fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            hex.append("%02X".format(b.toInt() and 0xFF))
        }
        return hex.toString()
    }

    private fun loadKeyStore(file: File, password: CharArray): KeyStore {
        val ks = try {
            KeyStore.getInstance(STORE_TYPE)
        } catch (ex: Exception) {
            throw KeystoreException("PKCS12 KeyStore provider unavailable", ex)
        }
        return try {
            FileInputStream(file).use { input ->
                ks.load(input, password)
            }
            ks
        } catch (ex: Exception) {
            throw KeystoreException("Failed to open PKCS12 keystore (invalid file or password)", ex)
        }
    }

    private fun createSelfSignedStore(alias: String, password: String): KeyStore {
        try {
            val kpg = KeyPairGenerator.getInstance("RSA")
            kpg.initialize(RSA_KEY_BITS, SecureRandom())
            val keyPair = kpg.generateKeyPair()

            val now = System.currentTimeMillis()
            val notBefore = Date(now - 60_000L)
            val notAfter = Date(now + VALIDITY_MILLIS)
            val serial = BigInteger(128, SecureRandom()).abs().add(BigInteger.ONE)
            val subject = X500Name("CN=ApkRevive On-Device, O=ApkRevive")

            val certHolder = JcaX509v3CertificateBuilder(
                subject,
                serial,
                notBefore,
                notAfter,
                subject,
                keyPair.public
            ).build(JcaContentSignerBuilder(SIGNATURE_ALGORITHM).build(keyPair.private))

            val cert = JcaX509CertificateConverter().getCertificate(certHolder)
            val ks = KeyStore.getInstance(STORE_TYPE)
            ks.load(null, null)
            ks.setKeyEntry(alias, keyPair.private, password.toCharArray(), arrayOf(cert))
            return ks
        } catch (ex: Exception) {
            throw KeystoreException("Failed to generate self-signed PKCS12 certificate", ex)
        }
    }

    private fun generatePassword(): String {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun restrictOwnerOnly(file: File) {
        try {
            Files.setPosixFilePermissions(
                file.toPath(),
                setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)
            )
        } catch (_: UnsupportedOperationException) {
            file.setReadable(false, false)
            file.setWritable(false, false)
            file.setReadable(true, true)
            file.setWritable(true, true)
        }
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
