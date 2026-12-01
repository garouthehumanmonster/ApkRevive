package com.apkrevive.patcher

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

enum class Elf16kStatus { ALIGNED, COMPAT_ONLY, UNSAFE, EXEMPT }

data class LoadSegment(
    val index: Int,
    val pOffset: Long,
    val pVaddr: Long,
    val pFilesz: Long,
    val pMemsz: Long,
    val pAlign: Long,
    val pFlags: Int
)

data class Elf16kReport(
    val status: Elf16kStatus,
    val minAlign: Long,
    val is64Bit: Boolean,
    val reasons: List<String> = emptyList(),
    val segments: List<LoadSegment> = emptyList()
)

data class ElfAuditSummary(
    val minAlign64Bit: Long?,
    val hasInvalidLayout: Boolean,
    val elf16kbStatus: Elf16kStatus?,
    val privateLibs: List<String>,
    val textrelLibs: List<String>
)

object ElfAuditor {

    private const val ELFCLASS32 = 1
    private const val ELFCLASS64 = 2
    private const val ELFDATA2LSB = 1

    private const val EM_X86_64 = 62
    private const val EM_AARCH64 = 183

    private const val PT_LOAD = 1
    private const val PT_DYNAMIC = 2

    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_STRTAB = 5L
    private const val DT_STRSZ = 10L
    private const val DT_TEXTREL = 22L
    private const val DT_FLAGS = 30L
    private const val DF_TEXTREL = 0x4L

    private const val PAGE_16KB = 0x4000L
    private const val IN_MEMORY_SO_LIMIT_BYTES = 8L * 1024L * 1024L
    private const val DIRECT_STRTAB_LIMIT_BYTES = 256 * 1024

    val PRIVATE_BIONIC_LIBS: Set<String> = setOf(
        "libcrypto.so",
        "libssl.so",
        "libcutils.so",
        "libandroid_runtime.so",
        "libgui.so"
    )

    private interface ByteSource {
        val size: Long
        fun readAt(offset: Long, dst: ByteArray, dstOffset: Int = 0, length: Int): Boolean
    }

    private class ArrayByteSource(private val bytes: ByteArray) : ByteSource {
        override val size: Long get() = bytes.size.toLong()

        override fun readAt(offset: Long, dst: ByteArray, dstOffset: Int, length: Int): Boolean {
            if (offset < 0L || length < 0 || dstOffset < 0 || dstOffset > dst.size - length) return false
            if (offset > size - length.toLong()) return false
            System.arraycopy(bytes, offset.toInt(), dst, dstOffset, length)
            return true
        }
    }

    private class ChannelSliceSource(
        private val channel: FileChannel,
        private val baseOffset: Long,
        override val size: Long
    ) : ByteSource {
        override fun readAt(offset: Long, dst: ByteArray, dstOffset: Int, length: Int): Boolean {
            if (offset < 0L || length < 0 || dstOffset < 0 || dstOffset > dst.size - length) return false
            if (offset > size - length.toLong()) return false
            if (length == 0) return true

            val buf = ByteBuffer.wrap(dst, dstOffset, length)
            var pos = baseOffset + offset
            while (buf.hasRemaining()) {
                val read = channel.read(buf, pos)
                if (read <= 0) return false
                pos += read.toLong()
            }
            return true
        }
    }

    private data class PtLoadMapping(
        val pVaddr: Long,
        val pMemsz: Long,
        val pOffset: Long
    )

    fun check16kb(elfBytes: ByteArray): Elf16kReport =
        check16kbFromSource(ArrayByteSource(elfBytes))

    fun check16kbFromChannel(channel: FileChannel, dataOffset: Long, size: Long): Elf16kReport =
        check16kbFromSource(channelSlice(channel, dataOffset, size))

    fun checkTextrel(elfBytes: ByteArray): Boolean =
        checkTextrelFromSource(ArrayByteSource(elfBytes))

    fun checkTextrelFromChannel(channel: FileChannel, dataOffset: Long, size: Long): Boolean =
        checkTextrelFromSource(channelSlice(channel, dataOffset, size))

    fun parseDtNeeded(elfBytes: ByteArray): List<String> =
        parseDtNeededFromSource(ArrayByteSource(elfBytes))

    fun auditApk(apkFile: File): ElfAuditSummary {
        if (!apkFile.isFile) {
            return ElfAuditSummary(null, false, null, emptyList(), emptyList())
        }

        val validAligns = mutableListOf<Long>()
        val allAligns = mutableListOf<Long>()
        val statuses = mutableListOf<Elf16kStatus>()
        var hasInvalidLayout = false
        val privateLibs = mutableSetOf<String>()
        val textrelLibs = mutableSetOf<String>()

        try {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val name = entry.name
                    if (entry.isDirectory || !name.startsWith("lib/") || !name.endsWith(".so")) {
                        continue
                    }

                    val is64BitTarget = name.startsWith("lib/arm64-v8a/") || name.startsWith("lib/x86_64/")
                    val libName = name.substringAfterLast('/')

                    try {
                        withZipEntrySource(zip, entry, apkFile.parentFile) { source ->
                            if (is64BitTarget) {
                                val report = check16kbFromSource(source)
                                statuses.add(report.status)
                                if (report.status == Elf16kStatus.UNSAFE) {
                                    hasInvalidLayout = true
                                }
                                if (java.lang.Long.compareUnsigned(report.minAlign, 0L) > 0) {
                                    allAligns.add(report.minAlign)
                                    if (report.status != Elf16kStatus.UNSAFE) {
                                        validAligns.add(report.minAlign)
                                    }
                                }
                            }

                            if (checkTextrelFromSource(source)) {
                                textrelLibs.add(libName)
                            }

                            for (needed in parseDtNeededFromSource(source)) {
                                if (needed in PRIVATE_BIONIC_LIBS) {
                                    privateLibs.add(needed)
                                }
                            }
                        }
                    } catch (_: Exception) {
                    }
                }
            }
        } catch (_: Exception) {
            return ElfAuditSummary(null, false, null, emptyList(), emptyList())
        }

        val minAlign64 = if (statuses.isEmpty()) {
            null
        } else {
            val alignSource = if (validAligns.isNotEmpty()) validAligns else allAligns
            alignSource.minWithOrNull { a, b -> java.lang.Long.compareUnsigned(a, b) }
        }

        val overallStatus = when {
            statuses.isEmpty() -> null
            Elf16kStatus.UNSAFE in statuses || hasInvalidLayout -> Elf16kStatus.UNSAFE
            Elf16kStatus.COMPAT_ONLY in statuses -> Elf16kStatus.COMPAT_ONLY
            Elf16kStatus.ALIGNED in statuses -> Elf16kStatus.ALIGNED
            Elf16kStatus.EXEMPT in statuses -> Elf16kStatus.EXEMPT
            else -> Elf16kStatus.ALIGNED
        }

        return ElfAuditSummary(
            minAlign64Bit = minAlign64,
            hasInvalidLayout = hasInvalidLayout,
            elf16kbStatus = overallStatus,
            privateLibs = privateLibs.sorted(),
            textrelLibs = textrelLibs.sorted()
        )
    }

    private fun channelSlice(channel: FileChannel, dataOffset: Long, size: Long): ByteSource {
        val channelSize = channel.size()
        val boundedSize = if (dataOffset < 0L || size <= 0L || dataOffset >= channelSize) {
            0L
        } else {
            minOf(size, channelSize - dataOffset)
        }
        return ChannelSliceSource(channel, dataOffset.coerceAtLeast(0L), boundedSize)
    }

    private fun withZipEntrySource(
        zip: ZipFile,
        entry: ZipEntry,
        preferredTempDir: File?,
        block: (ByteSource) -> Unit
    ) {
        val chunk = ByteArray(64 * 1024)
        val baos = ByteArrayOutputStream()
        var tmpPath: Path? = null
        try {
            zip.getInputStream(entry).use { input ->
                var totalRead = 0L
                var tmpStream: OutputStream? = null
                var spoolFailed = false
                try {
                    while (true) {
                        val n = input.read(chunk)
                        if (n <= 0) break
                        if (tmpStream != null) {
                            tmpStream.write(chunk, 0, n)
                        } else if (totalRead + n <= IN_MEMORY_SO_LIMIT_BYTES) {
                            baos.write(chunk, 0, n)
                        } else if (!spoolFailed) {
                            val created = createTempSoFile(preferredTempDir)
                            if (created != null) {
                                tmpPath = created
                                tmpStream = Files.newOutputStream(created)
                                baos.writeTo(tmpStream)
                                baos.reset()
                                tmpStream.write(chunk, 0, n)
                            } else {
                                spoolFailed = true
                            }
                        }
                        totalRead += n.toLong()
                    }
                } finally {
                    tmpStream?.close()
                }
            }
            val spooled = tmpPath
            if (spooled != null) {
                FileChannel.open(spooled, StandardOpenOption.READ).use { channel ->
                    block(ChannelSliceSource(channel, 0L, channel.size()))
                }
            } else {
                block(ArrayByteSource(baos.toByteArray()))
            }
        } finally {
            if (tmpPath != null) {
                Files.deleteIfExists(tmpPath)
            }
        }
    }

    private fun createTempSoFile(preferredDir: File?): Path? {
        if (preferredDir != null && preferredDir.isDirectory && preferredDir.canWrite()) {
            try {
                return Files.createTempFile(preferredDir.toPath(), "apkrevive_elf_", ".so")
            } catch (_: IOException) {
            }
        }
        return try {
            Files.createTempFile("apkrevive_elf_", ".so")
        } catch (_: IOException) {
            null
        }
    }

    private fun hasElfMagic(header: ByteArray): Boolean =
        header[0] == 0x7F.toByte() &&
            header[1] == 'E'.code.toByte() &&
            header[2] == 'L'.code.toByte() &&
            header[3] == 'F'.code.toByte()

    private data class ElfHeaderInfo(
        val is64: Boolean,
        val order: ByteOrder,
        val ePhoff: Long,
        val ePhentsize: Int,
        val ePhnum: Int,
        val phMinSize: Int
    )

    private fun parseElfHeaderForDynamic(source: ByteSource): ElfHeaderInfo? {
        if (source.size < 52L) return null

        val header52 = ByteArray(52)
        if (!source.readAt(0L, header52, 0, 52) || !hasElfMagic(header52)) return null

        val eiClass = header52[4].toInt() and 0xFF
        val eiData = header52[5].toInt() and 0xFF
        val order = if (eiData == ELFDATA2LSB) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN

        val info = when (eiClass) {
            ELFCLASS32 -> {
                val buf = ByteBuffer.wrap(header52).order(order)
                ElfHeaderInfo(
                    is64 = false,
                    order = order,
                    ePhoff = buf.getInt(0x1C).toLong() and 0xFFFF_FFFFL,
                    ePhentsize = buf.getShort(0x2A).toInt() and 0xFFFF,
                    ePhnum = buf.getShort(0x2C).toInt() and 0xFFFF,
                    phMinSize = 32
                )
            }
            ELFCLASS64 -> {
                if (source.size < 64L) return null
                val header64 = ByteArray(64)
                if (!source.readAt(0L, header64, 0, 64)) return null
                val buf = ByteBuffer.wrap(header64).order(order)
                ElfHeaderInfo(
                    is64 = true,
                    order = order,
                    ePhoff = buf.getLong(0x20),
                    ePhentsize = buf.getShort(0x36).toInt() and 0xFFFF,
                    ePhnum = buf.getShort(0x38).toInt() and 0xFFFF,
                    phMinSize = 56
                )
            }
            else -> return null
        }

        if (info.ePhoff <= 0L || info.ePhnum == 0 || info.ePhentsize < info.phMinSize) return null
        return info
    }

    private fun check16kbFromSource(source: ByteSource): Elf16kReport {
        if (source.size < 64L) {
            return Elf16kReport(
                status = Elf16kStatus.UNSAFE,
                minAlign = 0L,
                is64Bit = false,
                reasons = listOf("Not a valid ELF binary or shorter than 64 bytes")
            )
        }

        val header = ByteArray(64)
        if (!source.readAt(0L, header, 0, 64) || !hasElfMagic(header)) {
            return Elf16kReport(
                status = Elf16kStatus.UNSAFE,
                minAlign = 0L,
                is64Bit = false,
                reasons = listOf("Not a valid ELF binary or shorter than 64 bytes")
            )
        }

        val eiClass = header[4].toInt() and 0xFF
        if (eiClass == ELFCLASS32) {
            return Elf16kReport(
                status = Elf16kStatus.EXEMPT,
                minAlign = 4096L,
                is64Bit = false,
                reasons = listOf("32-bit ELF; 16KB page alignment checks apply only to 64-bit binaries")
            )
        }
        if (eiClass != ELFCLASS64) {
            return Elf16kReport(
                status = Elf16kStatus.UNSAFE,
                minAlign = 0L,
                is64Bit = false,
                reasons = listOf("Unsupported ELF class: $eiClass")
            )
        }

        val eiData = header[5].toInt() and 0xFF
        val order = if (eiData == ELFDATA2LSB) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
        val hdrBuf = ByteBuffer.wrap(header).order(order)

        val eMachine = hdrBuf.getShort(0x12).toInt() and 0xFFFF
        if (eMachine != EM_AARCH64 && eMachine != EM_X86_64) {
            return Elf16kReport(
                status = Elf16kStatus.EXEMPT,
                minAlign = 4096L,
                is64Bit = true,
                reasons = listOf(
                    "Non-targeted 64-bit ELF machine architecture: $eMachine; " +
                        "16KB page alignment checks apply only to 64-bit binaries"
                )
            )
        }

        val ePhoff = hdrBuf.getLong(0x20)
        val ePhentsize = hdrBuf.getShort(0x36).toInt() and 0xFFFF
        val ePhnum = hdrBuf.getShort(0x38).toInt() and 0xFFFF

        if (ePhoff == 0L || ePhnum == 0 || ePhentsize < 56) {
            return Elf16kReport(
                status = Elf16kStatus.UNSAFE,
                minAlign = 0L,
                is64Bit = true,
                reasons = listOf("Invalid or missing ELF program header table")
            )
        }

        val segments = mutableListOf<LoadSegment>()
        val phBytes = ByteArray(56)
        val phBuf = ByteBuffer.wrap(phBytes).order(order)

        for (i in 0 until ePhnum) {
            val step = i.toLong() * ePhentsize.toLong()
            if (ePhoff < 0L || step > source.size - 56L || ePhoff > source.size - 56L - step) {
                return Elf16kReport(
                    status = Elf16kStatus.UNSAFE,
                    minAlign = 0L,
                    is64Bit = true,
                    reasons = listOf("Program header $i extends beyond file length")
                )
            }
            val off = ePhoff + step
            if (!source.readAt(off, phBytes, 0, 56)) {
                return Elf16kReport(
                    status = Elf16kStatus.UNSAFE,
                    minAlign = 0L,
                    is64Bit = true,
                    reasons = listOf("Program header $i extends beyond file length")
                )
            }
            val pType = phBuf.getInt(0)
            val pFlags = phBuf.getInt(4)
            val pOffset = phBuf.getLong(8)
            val pVaddr = phBuf.getLong(16)
            val pFilesz = phBuf.getLong(32)
            val pMemsz = phBuf.getLong(40)
            val pAlign = phBuf.getLong(48)
            if (pType == PT_LOAD) {
                segments.add(
                    LoadSegment(
                        index = i,
                        pOffset = pOffset,
                        pVaddr = pVaddr,
                        pFilesz = pFilesz,
                        pMemsz = pMemsz,
                        pAlign = pAlign,
                        pFlags = pFlags
                    )
                )
            }
        }

        if (segments.isEmpty()) {
            return Elf16kReport(
                status = Elf16kStatus.UNSAFE,
                minAlign = 0L,
                is64Bit = true,
                reasons = listOf("No PT_LOAD segments found in 64-bit ELF")
            )
        }

        val minAlign = segments
            .minWithOrNull { a, b -> java.lang.Long.compareUnsigned(a.pAlign, b.pAlign) }!!
            .pAlign
        val reasons = mutableListOf<String>()

        for (seg in segments) {
            if (java.lang.Long.compareUnsigned(seg.pAlign, 1L) > 0 &&
                java.lang.Long.remainderUnsigned(seg.pVaddr, seg.pAlign) !=
                java.lang.Long.remainderUnsigned(seg.pOffset, seg.pAlign)
            ) {
                reasons.add(
                    "Segment layout incongruent with p_align: segment ${seg.index} " +
                        "(vaddr 0x${hexUpper(seg.pVaddr)} % 0x${hexUpper(seg.pAlign)} " +
                        "!= offset 0x${hexUpper(seg.pOffset)} % 0x${hexUpper(seg.pAlign)})"
                )
            }
        }

        if (reasons.isNotEmpty()) {
            return Elf16kReport(
                status = Elf16kStatus.UNSAFE,
                minAlign = minAlign,
                is64Bit = true,
                reasons = reasons,
                segments = segments
            )
        }

        val is16kbAligned = java.lang.Long.compareUnsigned(minAlign, PAGE_16KB) >= 0
        val congruent16kb = segments.all { seg ->
            (seg.pVaddr and (PAGE_16KB - 1L)) == (seg.pOffset and (PAGE_16KB - 1L))
        }

        val sortedByVaddr = segments.sortedWith { a, b -> java.lang.Long.compareUnsigned(a.pVaddr, b.pVaddr) }
        var hasPageCollision = false
        val pageSizeBig = BigInteger.valueOf(PAGE_16KB)
        val pageMaskBig = BigInteger.valueOf(PAGE_16KB - 1L)

        for (i in 0 until sortedByVaddr.size - 1) {
            val s1 = sortedByVaddr[i]
            val s2 = sortedByVaddr[i + 1]
            val s1End = toUnsignedBigInt(s1.pVaddr).add(toUnsignedBigInt(s1.pMemsz))
            val s1PageEnd = s1End.add(pageMaskBig).divide(pageSizeBig)
            val s2PageStart = toUnsignedBigInt(s2.pVaddr).divide(pageSizeBig)
            if (s2PageStart < s1PageEnd) {
                hasPageCollision = true
                reasons.add(
                    "PT_LOAD segments ${s1.index} (vaddr 0x${hexUpper(s1.pVaddr)}..0x${s1End.toString(16).uppercase(Locale.ROOT)}) " +
                        "and ${s2.index} (vaddr 0x${hexUpper(s2.pVaddr)}) collide inside the same 16KB page boundary"
                )
            }
        }

        if (is16kbAligned && congruent16kb && !hasPageCollision) {
            return Elf16kReport(
                status = Elf16kStatus.ALIGNED,
                minAlign = minAlign,
                is64Bit = true,
                reasons = emptyList(),
                segments = segments
            )
        }

        if (hasPageCollision && is16kbAligned) {
            return Elf16kReport(
                status = Elf16kStatus.UNSAFE,
                minAlign = minAlign,
                is64Bit = true,
                reasons = reasons,
                segments = segments
            )
        }

        return Elf16kReport(
            status = Elf16kStatus.COMPAT_ONLY,
            minAlign = minAlign,
            is64Bit = true,
            reasons = listOf(
                "ELF is 4KB-linked (min_p_align=${java.lang.Long.toUnsignedString(minAlign)}); " +
                    "cannot run natively on 16KB kernel without pageSizeCompat backcompat mode"
            ),
            segments = segments
        )
    }

    private fun checkTextrelFromSource(source: ByteSource): Boolean {
        val hdr = parseElfHeaderForDynamic(source) ?: return false

        var dynOff: Long? = null
        var dynSz: Long? = null
        val phBytes = ByteArray(hdr.phMinSize)
        val phBuf = ByteBuffer.wrap(phBytes).order(hdr.order)

        for (i in 0 until hdr.ePhnum) {
            val step = i.toLong() * hdr.ePhentsize.toLong()
            if (step > source.size - hdr.phMinSize.toLong() ||
                hdr.ePhoff > source.size - hdr.phMinSize.toLong() - step
            ) {
                break
            }
            val off = hdr.ePhoff + step
            if (!source.readAt(off, phBytes, 0, hdr.phMinSize)) break
            if (phBuf.getInt(0) == PT_DYNAMIC) {
                if (hdr.is64) {
                    dynOff = phBuf.getLong(8)
                    val pFilesz = phBuf.getLong(32)
                    val pMemsz = phBuf.getLong(40)
                    dynSz = if (pFilesz != 0L) pFilesz else pMemsz
                } else {
                    dynOff = phBuf.getInt(4).toLong() and 0xFFFF_FFFFL
                    val pFilesz = phBuf.getInt(16).toLong() and 0xFFFF_FFFFL
                    val pMemsz = phBuf.getInt(20).toLong() and 0xFFFF_FFFFL
                    dynSz = if (pFilesz != 0L) pFilesz else pMemsz
                }
                break
            }
        }

        if (dynOff == null || dynSz == null) return false

        var foundTextrel = false
        forEachDynamicEntry(source, dynOff, dynSz, hdr.is64, hdr.order) { tag, value ->
            if (tag == DT_TEXTREL || (tag == DT_FLAGS && (value and DF_TEXTREL) != 0L)) {
                foundTextrel = true
                false
            } else {
                true
            }
        }
        return foundTextrel
    }

    private fun parseDtNeededFromSource(source: ByteSource): List<String> {
        val hdr = parseElfHeaderForDynamic(source) ?: return emptyList()

        val ptLoads = mutableListOf<PtLoadMapping>()
        var dynOff: Long? = null
        var dynSz: Long? = null
        val phBytes = ByteArray(hdr.phMinSize)
        val phBuf = ByteBuffer.wrap(phBytes).order(hdr.order)

        for (i in 0 until hdr.ePhnum) {
            val step = i.toLong() * hdr.ePhentsize.toLong()
            if (step > source.size - hdr.phMinSize.toLong() ||
                hdr.ePhoff > source.size - hdr.phMinSize.toLong() - step
            ) {
                break
            }
            val off = hdr.ePhoff + step
            if (!source.readAt(off, phBytes, 0, hdr.phMinSize)) break
            val pType = phBuf.getInt(0)
            if (pType == PT_LOAD) {
                if (hdr.is64) {
                    ptLoads.add(
                        PtLoadMapping(
                            pVaddr = phBuf.getLong(16),
                            pMemsz = phBuf.getLong(40),
                            pOffset = phBuf.getLong(8)
                        )
                    )
                } else {
                    ptLoads.add(
                        PtLoadMapping(
                            pVaddr = phBuf.getInt(8).toLong() and 0xFFFF_FFFFL,
                            pMemsz = phBuf.getInt(20).toLong() and 0xFFFF_FFFFL,
                            pOffset = phBuf.getInt(4).toLong() and 0xFFFF_FFFFL
                        )
                    )
                }
            } else if (pType == PT_DYNAMIC) {
                if (hdr.is64) {
                    dynOff = phBuf.getLong(8)
                    dynSz = phBuf.getLong(32)
                } else {
                    dynOff = phBuf.getInt(4).toLong() and 0xFFFF_FFFFL
                    dynSz = phBuf.getInt(16).toLong() and 0xFFFF_FFFFL
                }
            }
        }

        if (dynOff == null || dynSz == null || ptLoads.isEmpty()) return emptyList()

        val neededOffsets = mutableListOf<Long>()
        var strtabVaddr: Long? = null
        var strszVal: Long? = null

        forEachDynamicEntry(source, dynOff, dynSz, hdr.is64, hdr.order) { tag, value ->
            when (tag) {
                DT_NEEDED -> neededOffsets.add(value)
                DT_STRTAB -> strtabVaddr = value
                DT_STRSZ -> strszVal = value
            }
            true
        }

        val resolvedStrtabVaddr = strtabVaddr ?: return emptyList()
        val resolvedStrsz = strszVal ?: return emptyList()
        if (resolvedStrsz <= 0L || neededOffsets.isEmpty()) return emptyList()

        val strtabOff = vaddrToOffset(resolvedStrtabVaddr, ptLoads, source.size) ?: return emptyList()
        if (strtabOff < 0L || strtabOff > source.size || resolvedStrsz > source.size - strtabOff) {
            return emptyList()
        }

        return if (resolvedStrsz <= DIRECT_STRTAB_LIMIT_BYTES) {
            val strtab = ByteArray(resolvedStrsz.toInt())
            if (!source.readAt(strtabOff, strtab, 0, strtab.size)) return emptyList()
            extractNeededNamesFromArray(strtab, neededOffsets)
        } else {
            extractNeededNamesFromSource(source, strtabOff, resolvedStrsz, neededOffsets)
        }
    }

    private fun vaddrToOffset(vaddr: Long, ptLoads: List<PtLoadMapping>, fileSize: Long): Long? {
        for (seg in ptLoads) {
            if (java.lang.Long.compareUnsigned(vaddr, seg.pVaddr) >= 0) {
                val delta = vaddr - seg.pVaddr
                if (java.lang.Long.compareUnsigned(delta, seg.pMemsz) < 0) {
                    if (seg.pOffset >= 0L && delta >= 0L && delta <= fileSize - seg.pOffset) {
                        return seg.pOffset + delta
                    }
                    return null
                }
            }
        }
        if (vaddr >= 0L && vaddr < fileSize) {
            return vaddr
        }
        return null
    }

    private fun extractNeededNamesFromArray(strtab: ByteArray, offsets: List<Long>): List<String> {
        val needed = mutableListOf<String>()
        for (rawOff in offsets) {
            if (rawOff < 0L || rawOff >= strtab.size.toLong()) continue
            val start = rawOff.toInt()
            var end = start
            while (end < strtab.size && strtab[end] != 0.toByte()) {
                end++
            }
            if (end < strtab.size && end > start) {
                needed.add(String(strtab, start, end - start, Charsets.UTF_8))
            }
        }
        return needed
    }

    private fun extractNeededNamesFromSource(
        source: ByteSource,
        strtabOff: Long,
        strsz: Long,
        offsets: List<Long>
    ): List<String> {
        val needed = mutableListOf<String>()
        val scratch = ByteArray(256)
        for (rawOff in offsets) {
            if (rawOff < 0L || rawOff >= strsz) continue
            val maxLen = strsz - rawOff
            var cursor = 0L
            val collected = ByteArrayOutputStream()
            var foundNull = false
            while (cursor < maxLen && !foundNull) {
                val toRead = minOf(scratch.size.toLong(), maxLen - cursor).toInt()
                if (!source.readAt(strtabOff + rawOff + cursor, scratch, 0, toRead)) break
                var i = 0
                while (i < toRead) {
                    if (scratch[i] == 0.toByte()) {
                        foundNull = true
                        break
                    }
                    i++
                }
                if (i > 0) {
                    collected.write(scratch, 0, i)
                }
                cursor += toRead.toLong()
            }
            if (foundNull && collected.size() > 0) {
                needed.add(String(collected.toByteArray(), Charsets.UTF_8))
            }
        }
        return needed
    }

    private fun forEachDynamicEntry(
        source: ByteSource,
        dynOff: Long,
        dynSz: Long,
        is64: Boolean,
        order: ByteOrder,
        visitor: (tag: Long, value: Long) -> Boolean
    ) {
        if (dynOff < 0L || dynOff >= source.size || dynSz == 0L) return
        val entrySize = if (is64) 16 else 8
        val maxAvailable = source.size - dynOff
        val boundedSz = if (dynSz < 0L || dynSz > maxAvailable) maxAvailable else dynSz
        val end = dynOff + boundedSz

        val chunkBuf = ByteArray(4096)
        val chunkBb = ByteBuffer.wrap(chunkBuf).order(order)
        var curr = dynOff
        while (curr <= end - entrySize.toLong()) {
            val remaining = end - curr
            val rawChunk = minOf(chunkBuf.size.toLong(), remaining).toInt()
            val alignedChunk = (rawChunk / entrySize) * entrySize
            if (alignedChunk < entrySize) break
            if (!source.readAt(curr, chunkBuf, 0, alignedChunk)) break

            var pos = 0
            while (pos + entrySize <= alignedChunk) {
                val tag: Long
                val value: Long
                if (is64) {
                    tag = chunkBb.getLong(pos)
                    value = chunkBb.getLong(pos + 8)
                } else {
                    tag = chunkBb.getInt(pos).toLong() and 0xFFFF_FFFFL
                    value = chunkBb.getInt(pos + 4).toLong() and 0xFFFF_FFFFL
                }
                if (tag == DT_NULL) return
                if (!visitor(tag, value)) return
                pos += entrySize
            }
            curr += alignedChunk.toLong()
        }
    }

    private fun toUnsignedBigInt(value: Long): BigInteger =
        if (value >= 0L) {
            BigInteger.valueOf(value)
        } else {
            BigInteger(1, ByteBuffer.allocate(8).putLong(value).array())
        }

    private fun hexUpper(value: Long): String =
        java.lang.Long.toUnsignedString(value, 16).uppercase(Locale.ROOT)
}
