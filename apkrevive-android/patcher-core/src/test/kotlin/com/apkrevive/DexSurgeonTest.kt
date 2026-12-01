package com.apkrevive

import com.apkrevive.patcher.DexSurgeon
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class DexSurgeonTest {

    private fun resolveRepoRoot(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                if (File(dir, "tests/vectors/dex/expected_dex.json").isFile) {
                    return dir!!
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate tests/vectors/dex/expected_dex.json from ${File(".").absolutePath}")
    }

    private fun dexBufferWithDescriptor(descriptor: String): ByteArray {
        val header = "dex\n035\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(104)
        return header + descriptor.toByteArray(Charsets.US_ASCII)
    }

    @Test
    fun canonicalShimMatchesExpectedSha256AndDetection() {
        val repoRoot = resolveRepoRoot()
        val expected = JSONObject(
            File(repoRoot, "tests/vectors/dex/expected_dex.json").readText(Charsets.UTF_8)
        )
        val shimBytes = File(repoRoot, "apkrevive-android/app/src/main/assets/shim.dex").readBytes()
        val expectedSha256 = expected.getString("canonical_shim_sha256")

        assertEquals(expected.getInt("canonical_shim_size"), shimBytes.size)
        assertTrue(
            "Canonical shim.dex SHA-256 must match expected_dex.json",
            DexSurgeon.verifyShimSha256(shimBytes, expectedSha256)
        )

        val tampered = shimBytes.copyOf().also {
            it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x01).toByte()
        }
        assertFalse(
            "Tampered shim.dex bytes must fail SHA-256 verification",
            DexSurgeon.verifyShimSha256(tampered, expectedSha256)
        )
        assertFalse(
            "Mismatched expected SHA-256 must fail verification",
            DexSurgeon.verifyShimSha256(shimBytes, "0".repeat(64))
        )

        assertEquals(
            expected.getBoolean("canonical_shim_is_shim"),
            DexSurgeon.isShimDex(shimBytes)
        )
        assertTrue(
            "Canonical shim.dex must be detected as a shim DEX",
            DexSurgeon.isShimDex(shimBytes)
        )
    }

    @Test
    fun dummyDexFixturesAreNotDetectedAsShim() {
        val repoRoot = resolveRepoRoot()
        val expected = JSONObject(
            File(repoRoot, "tests/vectors/dex/expected_dex.json").readText(Charsets.UTF_8)
        )
        val dummyClasses = File(repoRoot, "tests/vectors/dex/dummy_classes.dex").readBytes()
        val dummyClasses3 = File(repoRoot, "tests/vectors/dex/dummy_classes3.dex").readBytes()

        assertFalse(
            "dummy_classes.dex must not be detected as shim",
            DexSurgeon.isShimDex(dummyClasses)
        )
        assertEquals(
            expected.getBoolean("dummy_classes_dex_is_shim"),
            DexSurgeon.isShimDex(dummyClasses)
        )
        assertFalse(
            "dummy_classes3.dex must not be detected as shim",
            DexSurgeon.isShimDex(dummyClasses3)
        )
        assertEquals(
            expected.getBoolean("dummy_classes3_dex_is_shim"),
            DexSurgeon.isShimDex(dummyClasses3)
        )

        assertFalse(
            "Empty byte array must not be detected as shim",
            DexSurgeon.isShimDex(ByteArray(0))
        )
        assertFalse(
            "Non-DEX PK magic must return false",
            DexSurgeon.isShimDex(byteArrayOf(0x50, 0x4B, 0x03, 0x04))
        )
        val nonDexWithDescriptor = byteArrayOf(0x50, 0x4B, 0x03, 0x04) +
            ByteArray(64) +
            "Lcom/apkrevive/shim/ApkReviveInitProvider;".toByteArray(Charsets.US_ASCII)
        assertFalse(
            "Non-DEX buffer containing shim descriptor must return false",
            DexSurgeon.isShimDex(nonDexWithDescriptor)
        )
        val shortDexWithDescriptor = "dex\n035\u0000ApkReviveInitProvider".toByteArray(Charsets.US_ASCII)
        assertFalse(
            "Truncated DEX buffer shorter than 40 bytes must return false",
            DexSurgeon.isShimDex(shortDexWithDescriptor)
        )

        assertTrue(
            "Canonical shim descriptor in valid DEX buffer must be detected",
            DexSurgeon.isShimDex(dexBufferWithDescriptor("Lcom/apkrevive/shim/ApkReviveInitProvider;"))
        )
        assertTrue(
            "Legacy com.apkrevive.runtime descriptor in valid DEX buffer must be detected",
            DexSurgeon.isShimDex(dexBufferWithDescriptor("Lcom/apkrevive/runtime/ApkReviveInitProvider;"))
        )
        assertTrue(
            "Legacy apkrevive.shim descriptor in valid DEX buffer must be detected",
            DexSurgeon.isShimDex(dexBufferWithDescriptor("Lapkrevive/shim/ApkReviveInitProvider;"))
        )
    }

    @Test
    fun scanDexEntriesFiltersAndSortsNumerically() {
        val scanned = DexSurgeon.scanDexEntries(
            listOf(
                "AndroidManifest.xml",
                "classes10.dex",
                "classes2.dex",
                "classes.dex",
                "assets/classes.dex",
                "classes3.dex"
            )
        )
        assertEquals(
            listOf("classes.dex", "classes2.dex", "classes3.dex", "classes10.dex"),
            scanned
        )

        assertEquals(emptyList<String>(), DexSurgeon.scanDexEntries(emptyList()))
        assertEquals(
            emptyList<String>(),
            DexSurgeon.scanDexEntries(
                listOf("assets/classes2.dex", "classes.dex.bak", "classes_extra.dex", "CLASSES.DEX")
            )
        )
    }

    @Test
    fun nextMultidexNameFillsContiguousGaps() {
        val repoRoot = resolveRepoRoot()
        val expected = JSONObject(
            File(repoRoot, "tests/vectors/dex/expected_dex.json").readText(Charsets.UTF_8)
        )
        val existingArray = expected.getJSONArray("existing_dex_names")
        val vectorExisting = List(existingArray.length()) { idx -> existingArray.getString(idx) }

        assertEquals("classes.dex", DexSurgeon.nextMultidexName(emptyList()))
        assertEquals(
            "classes.dex",
            DexSurgeon.nextMultidexName(listOf("classes2.dex", "classes3.dex"))
        )
        assertEquals(
            expected.getString("expected_next_multidex_name"),
            DexSurgeon.nextMultidexName(vectorExisting)
        )
        assertEquals(
            "classes2.dex",
            DexSurgeon.nextMultidexName(listOf("classes.dex", "classes3.dex"))
        )
        assertEquals(
            "classes3.dex",
            DexSurgeon.nextMultidexName(listOf("classes.dex", "classes2.dex"))
        )
        assertEquals(
            "classes2.dex",
            DexSurgeon.nextMultidexName(listOf("classes.dex"))
        )
    }
}
