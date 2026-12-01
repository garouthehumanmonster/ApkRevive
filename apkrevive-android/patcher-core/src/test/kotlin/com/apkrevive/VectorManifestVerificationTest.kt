package com.apkrevive

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

class VectorManifestVerificationTest {

    private fun resolveVectorsDir(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                val candidate = File(dir, "tests/vectors")
                if (File(candidate, "manifest.json").isFile) {
                    return candidate
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate tests/vectors/manifest.json from ${File(".").absolutePath}")
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    @Test
    fun manifestMatchesAllFixtureDigestsAndSizes() {
        val vectorsDir = resolveVectorsDir()
        val manifest = JSONObject(File(vectorsDir, "manifest.json").readText(Charsets.UTF_8))
        val files = manifest.getJSONObject("files")

        val listedPaths = files.keys().asSequence().toList().sorted()
        assertTrue("Manifest must list at least 20 fixtures", listedPaths.size >= 20)

        val diskPaths = vectorsDir.walkTopDown()
            .filter { it.isFile && it.name != "manifest.json" }
            .map { it.relativeTo(vectorsDir).invariantSeparatorsPath }
            .toList()
            .sorted()

        assertEquals("Disk fixtures must match manifest entries", listedPaths, diskPaths)

        for (relPath in listedPaths) {
            val meta = files.getJSONObject(relPath)
            val file = File(vectorsDir, relPath)
            assertTrue("Missing fixture $relPath", file.isFile)
            val bytes = file.readBytes()
            assertEquals("Byte size mismatch for $relPath", meta.getLong("size"), bytes.size.toLong())
            assertEquals("SHA-256 mismatch for $relPath", meta.getString("sha256"), sha256Hex(bytes))
        }
    }
}
