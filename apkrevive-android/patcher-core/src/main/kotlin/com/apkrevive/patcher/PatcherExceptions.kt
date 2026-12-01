package com.apkrevive.patcher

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
