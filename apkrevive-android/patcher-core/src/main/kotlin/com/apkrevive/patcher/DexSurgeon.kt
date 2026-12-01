package com.apkrevive.patcher

import java.security.MessageDigest
import java.util.Locale

object DexSurgeon {

    const val CANONICAL_SHIM_SHA256 =
        "29502fbaebc7c96457792a13cbfb2bcb6bde667195235638aaf83da74b54a265"

    private const val MIN_DEX_HEADER_BYTES = 40
    private const val HEX_DIGITS = "0123456789abcdef"

    private val DEX_MAGIC = byteArrayOf(
        'd'.code.toByte(),
        'e'.code.toByte(),
        'x'.code.toByte(),
        '\n'.code.toByte()
    )

    // Explicit ASCII range avoids matching Unicode digits under Java regex \d.
    private val DEX_CLASS_REGEX = Regex("^classes([0-9]*)\\.dex$")

    private val SHIM_MARKERS = listOf(
        "Lcom/apkrevive/shim/ApkReviveInitProvider;".toByteArray(Charsets.US_ASCII),
        "Lcom/apkrevive/runtime/ApkReviveInitProvider;".toByteArray(Charsets.US_ASCII),
        "Lapkrevive/shim/ApkReviveInitProvider;".toByteArray(Charsets.US_ASCII),
        "ApkReviveInitProvider".toByteArray(Charsets.US_ASCII)
    )

    fun scanDexEntries(entryNames: Collection<String>): List<String> =
        entryNames
            .mapNotNull { name -> dexIndex(name)?.let { idx -> name to idx } }
            .sortedBy { it.second }
            .map { it.first }

    fun nextMultidexName(existingDexNames: Collection<String>): String {
        val indices = existingDexNames.mapNotNull(::dexIndex).toSet()
        if (1 !in indices) {
            return "classes.dex"
        }
        var idx = 2
        while (idx in indices) {
            idx++
        }
        return "classes$idx.dex"
    }

    fun isShimDex(dexBytes: ByteArray): Boolean {
        if (dexBytes.size < MIN_DEX_HEADER_BYTES) {
            return false
        }
        for (i in DEX_MAGIC.indices) {
            if (dexBytes[i] != DEX_MAGIC[i]) {
                return false
            }
        }
        return SHIM_MARKERS.any { marker -> containsBytes(dexBytes, marker) }
    }

    fun verifyShimSha256(shimBytes: ByteArray, expectedSha256: String): Boolean {
        val normalizedExpected = expectedSha256.trim().lowercase(Locale.ROOT)
        if (normalizedExpected.length != 64) {
            return false
        }
        val actualHex = sha256Hex(shimBytes)
        return MessageDigest.isEqual(
            actualHex.toByteArray(Charsets.US_ASCII),
            normalizedExpected.toByteArray(Charsets.US_ASCII)
        )
    }

    private fun dexIndex(entryName: String): Int? {
        val match = DEX_CLASS_REGEX.matchEntire(entryName) ?: return null
        val suffix = match.groupValues[1]
        return if (suffix.isEmpty()) 1 else suffix.toIntOrNull()
    }

    // Raw byte scan avoids allocating multi-megabyte DEX files as Strings.
    private fun containsBytes(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        if (haystack.size < needle.size) return false
        val first = needle[0]
        val maxStart = haystack.size - needle.size
        var i = 0
        while (i <= maxStart) {
            if (haystack[i] == first) {
                var j = 1
                while (j < needle.size && haystack[i + j] == needle[j]) {
                    j++
                }
                if (j == needle.size) return true
            }
            i++
        }
        return false
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val chars = CharArray(digest.size * 2)
        for (i in digest.indices) {
            val value = digest[i].toInt() and 0xFF
            chars[i * 2] = HEX_DIGITS[value ushr 4]
            chars[i * 2 + 1] = HEX_DIGITS[value and 0x0F]
        }
        return String(chars)
    }
}
