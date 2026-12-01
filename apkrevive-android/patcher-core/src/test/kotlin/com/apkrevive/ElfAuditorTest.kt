package com.apkrevive

import com.apkrevive.patcher.Elf16kReport
import com.apkrevive.patcher.Elf16kStatus
import com.apkrevive.patcher.ElfAuditSummary
import com.apkrevive.patcher.ElfAuditor
import com.apkrevive.patcher.LoadSegment
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption

class ElfAuditorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private data class SegmentSpec(
        val pType: Int,
        val pFlags: Int,
        val pOffset: Long,
        val pVaddr: Long,
        val pFilesz: Long,
        val pMemsz: Long,
        val pAlign: Long
    )

    private fun resolveRepoRoot(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                if (File(dir, "tests/vectors/elf/expected_elf.json").isFile) {
                    return dir!!
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate tests/vectors/elf/expected_elf.json from ${File(".").absolutePath}")
    }

    private fun jsonArrayToStringList(array: JSONArray): List<String> =
        List(array.length()) { idx -> array.getString(idx) }

    private fun buildElf64(
        segments: List<SegmentSpec>,
        eiClass: Byte = 2,
        eiData: Byte = 1,
        eMachine: Int = 183,
        ePhoffOverride: Long? = null,
        ePhentsize: Int = 56,
        ePhnumOverride: Int? = null,
        extraBlobs: List<Pair<Int, ByteArray>> = emptyList()
    ): ByteArray {
        val order = if (eiData.toInt() == 1) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
        val ePhoff = ePhoffOverride ?: 64L
        val ePhnum = ePhnumOverride ?: segments.size
        val phEnd = if (ePhoffOverride == null && segments.isNotEmpty()) {
            ePhoff + segments.size.toLong() * ePhentsize.toLong()
        } else {
            64L
        }
        var totalSize = maxOf(64L, phEnd)
        for ((off, blob) in extraBlobs) {
            totalSize = maxOf(totalSize, off.toLong() + blob.size.toLong())
        }

        val bytes = ByteArray(totalSize.toInt())
        val buf = ByteBuffer.wrap(bytes).order(order)
        bytes[0] = 0x7F.toByte()
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = eiClass
        bytes[5] = eiData
        bytes[6] = 1

        buf.putShort(0x10, 3.toShort())
        buf.putShort(0x12, eMachine.toShort())
        buf.putInt(0x14, 1)
        buf.putLong(0x18, 0x1000L)
        buf.putLong(0x20, ePhoff)
        buf.putShort(0x34, 64.toShort())
        buf.putShort(0x36, ePhentsize.toShort())
        buf.putShort(0x38, ePhnum.toShort())
        buf.putShort(0x3A, 64.toShort())

        if (ePhoff >= 64L && ePhoff + segments.size.toLong() * ePhentsize.toLong() <= totalSize) {
            for ((idx, seg) in segments.withIndex()) {
                val off = (ePhoff + idx.toLong() * ePhentsize.toLong()).toInt()
                buf.putInt(off + 0x00, seg.pType)
                buf.putInt(off + 0x04, seg.pFlags)
                buf.putLong(off + 0x08, seg.pOffset)
                buf.putLong(off + 0x10, seg.pVaddr)
                buf.putLong(off + 0x18, seg.pVaddr)
                buf.putLong(off + 0x20, seg.pFilesz)
                buf.putLong(off + 0x28, seg.pMemsz)
                buf.putLong(off + 0x30, seg.pAlign)
            }
        }

        for ((off, blob) in extraBlobs) {
            System.arraycopy(blob, 0, bytes, off, blob.size)
        }
        return bytes
    }

    private fun buildElf64WithDynamic(entries: List<Pair<Long, Long>>): ByteArray {
        val dynOffset = 64 + 56 * 2
        val dynBuf = ByteBuffer.allocate(entries.size * 16).order(ByteOrder.LITTLE_ENDIAN)
        for ((tag, value) in entries) {
            dynBuf.putLong(tag)
            dynBuf.putLong(value)
        }
        val dynBytes = dynBuf.array()
        return buildElf64(
            segments = listOf(
                SegmentSpec(1, 5, 0x0000L, 0x10000L, 0x1000L, 0x1000L, 16384L),
                SegmentSpec(2, 6, dynOffset.toLong(), 0x20000L, dynBytes.size.toLong(), dynBytes.size.toLong(), 8L)
            ),
            extraBlobs = listOf(dynOffset to dynBytes)
        )
    }

    @Test
    fun verifyAllElfVectorFixturesMatchPythonExpectations() {
        val elfDir = File(resolveRepoRoot(), "tests/vectors/elf")
        val expectedDoc = JSONObject(File(elfDir, "expected_elf.json").readText(Charsets.UTF_8))
        val files = expectedDoc.getJSONObject("files")

        val expectedNames = setOf(
            "arm32_exempt.so",
            "arm32_textrel.so",
            "arm64_aligned_16k.so",
            "arm64_colliding_unsafe.so",
            "arm64_compat_4k.so",
            "arm64_compat_4k_rewritten.so",
            "arm64_private_needed.so"
        )
        assertEquals("expected_elf.json must contain all 7 ELF fixtures", expectedNames, files.keySet())

        for (name in expectedNames.sorted()) {
            val exp = files.getJSONObject(name)
            val elfBytes = File(elfDir, name).readBytes()
            val report: Elf16kReport = ElfAuditor.check16kb(elfBytes)

            assertEquals("[$name] status mismatch", Elf16kStatus.valueOf(exp.getString("status")), report.status)
            assertEquals("[$name] minAlign mismatch", exp.getLong("min_align"), report.minAlign)
            assertEquals("[$name] is64Bit mismatch", exp.getBoolean("is_64bit"), report.is64Bit)
            assertEquals(
                "[$name] reasons mismatch",
                jsonArrayToStringList(exp.getJSONArray("reasons")),
                report.reasons
            )
            assertEquals("[$name] checkTextrel mismatch", exp.getBoolean("has_textrel"), ElfAuditor.checkTextrel(elfBytes))
            assertEquals(
                "[$name] parseDtNeeded mismatch",
                jsonArrayToStringList(exp.getJSONArray("dt_needed")),
                ElfAuditor.parseDtNeeded(elfBytes)
            )

            if (name == "arm64_aligned_16k.so") {
                assertEquals(
                    "[$name] LoadSegment list mismatch",
                    listOf(
                        LoadSegment(0, 0x0000L, 0x0000L, 0x2000L, 0x2000L, 16384L, 5),
                        LoadSegment(1, 0x4000L, 0x4000L, 0x1000L, 0x1000L, 16384L, 6)
                    ),
                    report.segments
                )
            }
        }
    }

    @Test
    fun check16kbAndTextrelFromChannelMatchesBoundedSlice() {
        val elfDir = File(resolveRepoRoot(), "tests/vectors/elf")
        val compatBytes = File(elfDir, "arm64_compat_4k.so").readBytes()
        val textrelBytes = File(elfDir, "arm32_textrel.so").readBytes()

        val prefixGarbage = ByteArray(137) { 0xA5.toByte() }
        prefixGarbage[0] = 0x7F.toByte()
        prefixGarbage[1] = 'E'.code.toByte()
        prefixGarbage[2] = 'L'.code.toByte()
        prefixGarbage[3] = 'F'.code.toByte()
        val middleGarbage = ByteArray(97) { 0x5A.toByte() }
        val suffixGarbage = ByteArray(211) { 0xFF.toByte() }

        val containerFile = tempFolder.newFile("bounded_elf_slices.bin")
        containerFile.writeBytes(prefixGarbage + compatBytes + middleGarbage + textrelBytes + suffixGarbage)

        val compatOffset = prefixGarbage.size.toLong()
        val textrelOffset = compatOffset + compatBytes.size.toLong() + middleGarbage.size.toLong()

        FileChannel.open(containerFile.toPath(), StandardOpenOption.READ).use { channel ->
            channel.position(19L)

            val compatReport = ElfAuditor.check16kbFromChannel(channel, compatOffset, compatBytes.size.toLong())
            assertEquals(ElfAuditor.check16kb(compatBytes), compatReport)
            assertFalse(
                "compat 4KB ELF slice must not read trailing textrel ELF",
                ElfAuditor.checkTextrelFromChannel(channel, compatOffset, compatBytes.size.toLong())
            )

            val textrelReport = ElfAuditor.check16kbFromChannel(channel, textrelOffset, textrelBytes.size.toLong())
            assertEquals(ElfAuditor.check16kb(textrelBytes), textrelReport)
            assertTrue(
                "arm32_textrel slice must detect DT_TEXTREL",
                ElfAuditor.checkTextrelFromChannel(channel, textrelOffset, textrelBytes.size.toLong())
            )

            val truncated16k = ElfAuditor.check16kbFromChannel(channel, compatOffset, 32L)
            assertEquals("Truncated channel slice (<64B) must return UNSAFE", Elf16kStatus.UNSAFE, truncated16k.status)
            assertEquals(0L, truncated16k.minAlign)
            assertFalse(truncated16k.is64Bit)

            assertFalse(
                "Bounded slice ending before PT_DYNAMIC at 0x100 must not read past dataOffset + size",
                ElfAuditor.checkTextrelFromChannel(channel, textrelOffset, 128L)
            )
        }
    }

    @Test
    fun check16kbRejectsMalformedBigEndianAndMissingHeaders() {
        val truncated = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 2, 1, 1, 0) +
            ByteArray(55)
        val truncatedReport = ElfAuditor.check16kb(truncated)
        assertEquals(Elf16kStatus.UNSAFE, truncatedReport.status)
        assertEquals(0L, truncatedReport.minAlign)
        assertFalse(truncatedReport.is64Bit)
        assertTrue(truncatedReport.reasons.isNotEmpty())

        val nonElf = ByteArray(64) { 0x42 }
        val nonElfReport = ElfAuditor.check16kb(nonElf)
        assertEquals(Elf16kStatus.UNSAFE, nonElfReport.status)
        assertEquals(0L, nonElfReport.minAlign)
        assertFalse(nonElfReport.is64Bit)
        assertTrue(nonElfReport.reasons.isNotEmpty())

        val badClass = buildElf64(segments = emptyList(), eiClass = 9)
        val badClassReport = ElfAuditor.check16kb(badClass)
        assertEquals(Elf16kStatus.UNSAFE, badClassReport.status)
        assertEquals(0L, badClassReport.minAlign)
        assertFalse(badClassReport.is64Bit)
        assertTrue(badClassReport.reasons.isNotEmpty())

        val mips64 = buildElf64(
            segments = listOf(SegmentSpec(1, 5, 0x1000L, 0x10000L, 0x1000L, 0x1000L, 4096L)),
            eMachine = 8
        )
        val mipsReport = ElfAuditor.check16kb(mips64)
        assertEquals(Elf16kStatus.EXEMPT, mipsReport.status)
        assertEquals(4096L, mipsReport.minAlign)
        assertTrue(mipsReport.is64Bit)
        assertTrue(mipsReport.reasons.isNotEmpty())

        val x8664Aligned = buildElf64(
            segments = listOf(SegmentSpec(1, 5, 0x0000L, 0x0000L, 0x1000L, 0x1000L, 16384L)),
            eMachine = 62
        )
        assertEquals(Elf16kStatus.ALIGNED, ElfAuditor.check16kb(x8664Aligned).status)

        val zeroPhoff = buildElf64(segments = emptyList(), ePhoffOverride = 0L, ePhnumOverride = 1)
        val zeroPhoffReport = ElfAuditor.check16kb(zeroPhoff)
        assertEquals(Elf16kStatus.UNSAFE, zeroPhoffReport.status)
        assertEquals(0L, zeroPhoffReport.minAlign)
        assertTrue(zeroPhoffReport.is64Bit)
        assertTrue(zeroPhoffReport.reasons.isNotEmpty())

        val emptyPtLoad = buildElf64(
            segments = listOf(SegmentSpec(2, 6, 0x100L, 0x100L, 32L, 32L, 8L))
        )
        val emptyPtLoadReport = ElfAuditor.check16kb(emptyPtLoad)
        assertEquals(Elf16kStatus.UNSAFE, emptyPtLoadReport.status)
        assertEquals(0L, emptyPtLoadReport.minAlign)
        assertTrue(emptyPtLoadReport.is64Bit)
        assertTrue(emptyPtLoadReport.reasons.isNotEmpty())

        val incongruent = buildElf64(
            segments = listOf(SegmentSpec(1, 5, 0x1000L, 0x2500L, 0x500L, 0x500L, 4096L))
        )
        val incongruentReport = ElfAuditor.check16kb(incongruent)
        assertEquals(Elf16kStatus.UNSAFE, incongruentReport.status)
        assertEquals(4096L, incongruentReport.minAlign)
        assertTrue(incongruentReport.is64Bit)
        assertTrue(incongruentReport.reasons.isNotEmpty())

        val bigEndianAligned = buildElf64(
            segments = listOf(
                SegmentSpec(1, 5, 0x0000L, 0x0000L, 0x2000L, 0x2000L, 16384L),
                SegmentSpec(1, 6, 0x4000L, 0x4000L, 0x1000L, 0x1000L, 16384L)
            ),
            eiData = 2
        )
        val bigEndianAlignedReport = ElfAuditor.check16kb(bigEndianAligned)
        assertEquals(Elf16kStatus.ALIGNED, bigEndianAlignedReport.status)
        assertEquals(16384L, bigEndianAlignedReport.minAlign)
        assertTrue(bigEndianAlignedReport.is64Bit)
        assertTrue(bigEndianAlignedReport.reasons.isEmpty())

        val bigEndianOutOfBoundsPh = buildElf64(
            segments = emptyList(),
            eiData = 2,
            ePhoffOverride = 0x10000L,
            ePhnumOverride = 1
        )
        val bigEndianBadReport = ElfAuditor.check16kb(bigEndianOutOfBoundsPh)
        assertEquals(Elf16kStatus.UNSAFE, bigEndianBadReport.status)
        assertEquals(0L, bigEndianBadReport.minAlign)
        assertTrue(bigEndianBadReport.is64Bit)
        assertTrue(bigEndianBadReport.reasons.isNotEmpty())
    }

    @Test
    fun checkTextrelDetectsDtFlagsDfTextrelIn64Bit() {
        val elfWithDfTextrel = buildElf64WithDynamic(listOf(30L to 0x4L, 0L to 0L))
        assertTrue(
            "64-bit ELF with DT_FLAGS (30) containing DF_TEXTREL (0x4) must report checkTextrel == true",
            ElfAuditor.checkTextrel(elfWithDfTextrel)
        )

        val elfWithCombinedFlags = buildElf64WithDynamic(listOf(30L to 0x14L, 0L to 0L))
        assertTrue(
            "64-bit ELF with DF_TEXTREL bit set alongside other DT_FLAGS bits must report true",
            ElfAuditor.checkTextrel(elfWithCombinedFlags)
        )

        val elfWithoutTextrel = buildElf64WithDynamic(listOf(30L to 0x8L, 0L to 0L))
        assertFalse(
            "64-bit ELF with DT_FLAGS lacking DF_TEXTREL bit must report checkTextrel == false",
            ElfAuditor.checkTextrel(elfWithoutTextrel)
        )
    }

    @Test
    fun auditApkMatchesVectorApks() {
        val apkDir = File(resolveRepoRoot(), "tests/vectors/apk")

        val unalignedApk = File(apkDir, "minimal_4k_unaligned.apk")
        assertTrue("Missing fixture ${unalignedApk.absolutePath}", unalignedApk.isFile)
        val unalignedSummary: ElfAuditSummary = ElfAuditor.auditApk(unalignedApk)
        assertEquals(Elf16kStatus.COMPAT_ONLY, unalignedSummary.elf16kbStatus)
        assertEquals(4096L, unalignedSummary.minAlign64Bit)
        assertFalse(unalignedSummary.hasInvalidLayout)
        assertTrue(unalignedSummary.privateLibs.isEmpty())
        assertTrue(unalignedSummary.textrelLibs.isEmpty())

        val revivedApk = File(apkDir, "minimal_4k_revived_aligned.apk")
        assertTrue("Missing fixture ${revivedApk.absolutePath}", revivedApk.isFile)
        val revivedSummary: ElfAuditSummary = ElfAuditor.auditApk(revivedApk)
        assertEquals(Elf16kStatus.COMPAT_ONLY, revivedSummary.elf16kbStatus)
        assertEquals(4096L, revivedSummary.minAlign64Bit)
        assertFalse(revivedSummary.hasInvalidLayout)
        assertTrue(revivedSummary.privateLibs.isEmpty())
        assertTrue(revivedSummary.textrelLibs.isEmpty())
    }
}
