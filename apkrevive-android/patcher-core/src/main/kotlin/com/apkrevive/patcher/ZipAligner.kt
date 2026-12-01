package com.apkrevive.patcher

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.Locale
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Deflater
import java.util.zip.Inflater

data class AlignmentCheckResult(
    val aligned: Boolean,
    val entriesChecked: Int,
    val unalignedEntries: List<String>,
    val cd4KbAligned: Boolean
)

object ZipAligner {

    private const val SIG_LFH = 0x04034B50
    private const val SIG_DATA_DESC = 0x08074B50
    private const val SIG_CD = 0x02014B50
    private const val SIG_EOCD = 0x06054B50
    private const val SIG_ZIP64_LOCATOR = 0x07064B50

    private const val EOCD_MIN_SIZE = 22L
    private const val MAX_EOCD_SEARCH = 65557L
    private const val CD_HEADER_SIZE = 46
    private const val LFH_HEADER_SIZE = 30

    private const val METHOD_STORED = 0
    private const val METHOD_DEFLATED = 8
    private const val FLAG_DATA_DESCRIPTOR = 0x0008
    private const val EXTRA_ALIGN_TAG = 0xD935

    private const val SYMLINK_MODE_MASK = 0xF000L
    private const val SYMLINK_MODE_VALUE = 0xA000L
    private const val MAX_UNCOMPRESSED_TOTAL = 2L * 1024L * 1024L * 1024L
    private const val BOMB_MIN_UNCOMPRESSED = 10L * 1024L * 1024L
    private const val BOMB_MAX_RATIO = 100.0
    private const val MAX_MANIFEST_BYTES = 32 * 1024 * 1024

    private const val STREAM_BUF_SIZE = 64 * 1024
    private const val STANDARD_ALIGN_BYTES = 4
    private const val CD_ALIGN_BYTES = 4096L

    private const val VER_MADE_UNIX_20 = (3 shl 8) or 20
    private const val VER_NEEDED_20 = 20
    private const val DEX_DOS_TIME = 0
    private const val DEX_DOS_DATE = 0x5C21
    private const val DEX_EXTERNAL_ATTR = 0x01A4L shl 16

    private val DEX_MAGIC = byteArrayOf(
        'd'.code.toByte(),
        'e'.code.toByte(),
        'x'.code.toByte(),
        '\n'.code.toByte()
    )
    private val SHIM_NEEDLE = "ApkReviveInitProvider".toByteArray(Charsets.US_ASCII)

    private data class EocdRecord(
        val eocdOffset: Long,
        val totalEntries: Int,
        val cdSize: Long,
        val cdOffset: Long,
        val comment: ByteArray
    )

    private data class CdEntry(
        val verMade: Int,
        val verNeeded: Int,
        val flags: Int,
        val method: Int,
        val dosTime: Int,
        val dosDate: Int,
        val crc: Long,
        val compSize: Long,
        val uncompSize: Long,
        val diskStart: Int,
        val internalAttr: Int,
        val externalAttr: Long,
        val lfhOffset: Long,
        val lfhFnLen: Int,
        val lfhEfLen: Int,
        val dataStart: Long,
        val nameBytes: ByteArray,
        val name: String,
        val commentBytes: ByteArray
    )

    private data class ParsedArchive(
        val eocd: EocdRecord,
        val entries: List<CdEntry>
    )

    private data class WrittenCdRecord(
        val verMade: Int,
        val verNeeded: Int,
        val flags: Int,
        val method: Int,
        val dosTime: Int,
        val dosDate: Int,
        val crc: Long,
        val compSize: Long,
        val uncompSize: Long,
        val diskStart: Int,
        val internalAttr: Int,
        val externalAttr: Long,
        val lfhOffset: Long,
        val nameBytes: ByteArray,
        val commentBytes: ByteArray
    )

    private enum class EntryKind {
        SKIP_SIGNATURE,
        MANIFEST,
        PAGE_ALIGN,
        RAW_COPY
    }

    fun validateArchive(apkFile: File) {
        if (!apkFile.isFile) {
            throw InvalidArchiveException("Archive not found: ${apkFile.path}")
        }
        FileChannel.open(apkFile.toPath(), StandardOpenOption.READ).use { channel ->
            parseAndValidate(channel, readComments = false)
        }
    }

    fun rewriteAndAlign(
        inputApk: File,
        outputApk: File,
        manifestTransform: (ByteArray) -> ByteArray,
        extraDexProvider: (existingEntries: Set<String>, anyExistingDexHasShim: Boolean) -> Pair<String, ByteArray>?,
        pageAlign64Bit: Int = 16384,
        onProgress: (Float) -> Unit = {}
    ) {
        require(pageAlign64Bit > 0) { "pageAlign64Bit must be positive, got $pageAlign64Bit" }
        if (!inputApk.isFile) {
            throw InvalidArchiveException("Archive not found: ${inputApk.path}")
        }

        outputApk.parentFile?.mkdirs()
        val sameTarget = inputApk.canonicalFile == outputApk.canonicalFile
        val stagingFile = if (sameTarget) {
            Files.createTempFile(outputApk.parentFile?.toPath() ?: outputApk.toPath().toAbsolutePath().parent, "zipalign_", ".tmp").toFile()
        } else {
            outputApk
        }

        var completed = false
        try {
            FileChannel.open(inputApk.toPath(), StandardOpenOption.READ).use { inChannel ->
                val archive = parseAndValidate(inChannel, readComments = true)
                onProgress(0f)

                FileChannel.open(
                    stagingFile.toPath(),
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING
                ).use { outChannel ->
                    rewriteStream(
                        inChannel = inChannel,
                        outChannel = outChannel,
                        archive = archive,
                        manifestTransform = manifestTransform,
                        extraDexProvider = extraDexProvider,
                        pageAlign64Bit = pageAlign64Bit,
                        onProgress = onProgress
                    )
                }
            }
            if (sameTarget) {
                Files.move(
                    stagingFile.toPath(),
                    outputApk.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
            }
            completed = true
        } finally {
            if (sameTarget && !completed) {
                stagingFile.delete()
            }
        }
    }

    fun verifyAlignment(apkFile: File): AlignmentCheckResult {
        if (!apkFile.isFile) {
            throw InvalidArchiveException("Archive not found: ${apkFile.path}")
        }
        return FileChannel.open(apkFile.toPath(), StandardOpenOption.READ).use { channel ->
            val archive = parseAndValidate(channel, readComments = false)
            val unaligned = mutableListOf<String>()
            for (entry in archive.entries) {
                if (entry.method == METHOD_STORED) {
                    val reqAlign = if (needsPageAlignment(entry.name)) 16384L else 4L
                    if (entry.dataStart % reqAlign != 0L) {
                        unaligned.add(entry.name)
                    }
                }
            }
            AlignmentCheckResult(
                aligned = unaligned.isEmpty(),
                entriesChecked = archive.entries.size,
                unalignedEntries = unaligned,
                cd4KbAligned = (archive.eocd.cdOffset % CD_ALIGN_BYTES == 0L)
            )
        }
    }

    private fun rewriteStream(
        inChannel: FileChannel,
        outChannel: FileChannel,
        archive: ParsedArchive,
        manifestTransform: (ByteArray) -> ByteArray,
        extraDexProvider: (existingEntries: Set<String>, anyExistingDexHasShim: Boolean) -> Pair<String, ByteArray>?,
        pageAlign64Bit: Int,
        onProgress: (Float) -> Unit
    ) {
        val inFileSize = inChannel.size()
        val ioBuf = ByteArray(STREAM_BUF_SIZE)
        val inflateOutBuf = ByteArray(STREAM_BUF_SIZE)
        val zeroBuf = ByteArray(STREAM_BUF_SIZE)

        val retainedNames = archive.entries
            .filter { !isSignatureEntry(it.name) }
            .map { it.name }
        val dexEntryNames = DexSurgeon.scanDexEntries(retainedNames).toHashSet()

        val writtenEntries = ArrayList<WrittenCdRecord>(retainedNames.size + 1)
        val existingEntries = LinkedHashSet<String>(retainedNames.size)
        var anyExistingDexHasShim = false

        val totalWork = (archive.entries.size + 1).coerceAtLeast(1)
        for ((idx, entry) in archive.entries.withIndex()) {
            when (classifyEntry(entry.name)) {
                EntryKind.SKIP_SIGNATURE -> Unit

                EntryKind.MANIFEST -> {
                    existingEntries.add(entry.name)
                    val origBytes = readManifestBounded(inChannel, entry, ioBuf, inflateOutBuf)
                    val patchedBytes = manifestTransform(origBytes)
                    val outMethod: Int
                    val outPayload: ByteArray
                    if (entry.method == METHOD_STORED) {
                        outMethod = METHOD_STORED
                        outPayload = patchedBytes
                    } else {
                        outMethod = METHOD_DEFLATED
                        outPayload = rawDeflateBytes(patchedBytes)
                    }
                    val crcVal = CRC32().apply { update(patchedBytes) }.value
                    val outFlags = entry.flags and FLAG_DATA_DESCRIPTOR.inv()
                    val uncompLen = patchedBytes.size.toLong()
                    val compLen = outPayload.size.toLong()

                    val newLfhOffset = outChannel.position()
                    writeAlignedEntryHeader(
                        inChannel = inChannel,
                        outChannel = outChannel,
                        entry = entry,
                        newLfhOffset = newLfhOffset,
                        flags = outFlags,
                        method = outMethod,
                        crc = crcVal,
                        compSize = compLen,
                        uncompSize = uncompLen,
                        alignment = STANDARD_ALIGN_BYTES
                    )
                    writeFully(outChannel, outPayload, outPayload.size)
                    writtenEntries.add(
                        entry.toWrittenCdRecord(
                            flags = outFlags,
                            method = outMethod,
                            crc = crcVal,
                            compSize = compLen,
                            uncompSize = uncompLen,
                            newLfhOffset = newLfhOffset
                        )
                    )
                }

                EntryKind.PAGE_ALIGN -> {
                    existingEntries.add(entry.name)
                    val outFlags = entry.flags and FLAG_DATA_DESCRIPTOR.inv()
                    val newLfhOffset = outChannel.position()

                    if (entry.method == METHOD_STORED) {
                        writeAlignedEntryHeader(
                            inChannel = inChannel,
                            outChannel = outChannel,
                            entry = entry,
                            newLfhOffset = newLfhOffset,
                            flags = outFlags,
                            method = METHOD_STORED,
                            crc = entry.crc,
                            compSize = entry.compSize,
                            uncompSize = entry.uncompSize,
                            alignment = pageAlign64Bit
                        )
                        copyChannelBytes(inChannel, entry.dataStart, outChannel, entry.compSize, ioBuf)
                        writtenEntries.add(
                            entry.toWrittenCdRecord(
                                flags = outFlags,
                                method = METHOD_STORED,
                                crc = entry.crc,
                                compSize = entry.compSize,
                                uncompSize = entry.uncompSize,
                                newLfhOffset = newLfhOffset
                            )
                        )
                    } else if (entry.method == METHOD_DEFLATED) {
                        writeAlignedEntryHeader(
                            inChannel = inChannel,
                            outChannel = outChannel,
                            entry = entry,
                            newLfhOffset = newLfhOffset,
                            flags = outFlags,
                            method = METHOD_STORED,
                            crc = 0L,
                            compSize = 0L,
                            uncompSize = 0L,
                            alignment = pageAlign64Bit
                        )
                        val dataOutOffset = outChannel.position()
                        val (crcVal, writtenBytes) = inflateToChannelWithRetry(
                            inChannel = inChannel,
                            dataStart = entry.dataStart,
                            compSize = entry.compSize,
                            outChannel = outChannel,
                            dataOutOffset = dataOutOffset,
                            inBuf = ioBuf,
                            outBuf = inflateOutBuf,
                            entryName = entry.name
                        )
                        val endPos = dataOutOffset + writtenBytes
                        val patchBuf = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).apply {
                            putInt(crcVal.toInt())
                            putInt(writtenBytes.toInt())
                            putInt(writtenBytes.toInt())
                        }.array()
                        outChannel.position(newLfhOffset + 14L)
                        writeFully(outChannel, patchBuf, patchBuf.size)
                        outChannel.position(endPos)

                        writtenEntries.add(
                            entry.toWrittenCdRecord(
                                flags = outFlags,
                                method = METHOD_STORED,
                                crc = crcVal,
                                compSize = writtenBytes,
                                uncompSize = writtenBytes,
                                newLfhOffset = newLfhOffset
                            )
                        )
                    } else {
                        throw InvalidArchiveException(
                            "Unsupported compression method ${entry.method} for ${entry.name}"
                        )
                    }
                }

                EntryKind.RAW_COPY -> {
                    existingEntries.add(entry.name)
                    val isDexCandidate = !anyExistingDexHasShim && entry.name in dexEntryNames
                    val scanner = if (isDexCandidate && entry.method == METHOD_STORED) {
                        ShimDexScanner()
                    } else {
                        null
                    }

                    val newLfhOffset = outChannel.position()
                    writeAlignedEntryHeader(
                        inChannel = inChannel,
                        outChannel = outChannel,
                        entry = entry,
                        newLfhOffset = newLfhOffset,
                        flags = null,
                        method = null,
                        crc = null,
                        compSize = null,
                        uncompSize = null,
                        alignment = STANDARD_ALIGN_BYTES
                    )
                    copyChannelBytes(
                        src = inChannel,
                        srcOffset = entry.dataStart,
                        dst = outChannel,
                        length = entry.compSize,
                        ioBuf = ioBuf,
                        onChunk = if (scanner != null) { buf, len -> scanner.feed(buf, len) } else null
                    )
                    if (scanner != null && scanner.isMatch()) {
                        anyExistingDexHasShim = true
                    } else if (isDexCandidate && entry.method == METHOD_DEFLATED) {
                        if (scanDeflatedDexForShim(inChannel, entry, ioBuf, inflateOutBuf)) {
                            anyExistingDexHasShim = true
                        }
                    }

                    if ((entry.flags and FLAG_DATA_DESCRIPTOR) != 0) {
                        copyDataDescriptor(inChannel, inFileSize, entry, outChannel)
                    }

                    writtenEntries.add(
                        entry.toWrittenCdRecord(
                            flags = entry.flags,
                            method = entry.method,
                            crc = entry.crc,
                            compSize = entry.compSize,
                            uncompSize = entry.uncompSize,
                            newLfhOffset = newLfhOffset
                        )
                    )
                }
            }
            onProgress(((idx + 1).toFloat() / totalWork.toFloat()) * 0.95f)
        }

        val extraDex = extraDexProvider(existingEntries, anyExistingDexHasShim)
        if (extraDex != null) {
            val (dexName, dexBytes) = extraDex
            if (dexName in existingEntries) {
                throw ZipSecurityException(
                    SecurityViolation.DUPLICATE_ENTRY_NAME,
                    "Duplicate entry name returned by extraDexProvider: $dexName"
                )
            }
            if (".." in dexName || dexName.startsWith("/") || dexName.startsWith("\\")) {
                throw ZipSecurityException(
                    SecurityViolation.ZIP_SLIP_PATH,
                    "Zip-slip path returned by extraDexProvider: $dexName"
                )
            }
            val dexRecord = writeStoredExtraEntry(outChannel, dexName, dexBytes)
            writtenEntries.add(dexRecord)
        }

        val cdOffsetRaw = outChannel.position()
        val cdPad = (CD_ALIGN_BYTES - (cdOffsetRaw % CD_ALIGN_BYTES)) % CD_ALIGN_BYTES
        if (cdPad > 0L) {
            writeZeros(outChannel, cdPad, zeroBuf)
        }

        val newCdOffset = outChannel.position()
        if (newCdOffset > 0xFFFF_FFFFL || writtenEntries.size >= 0xFFFF) {
            throw UnsupportedZip64Exception("Output archive exceeds 32-bit ZIP limits")
        }

        val cdHeaderBuf = ByteArray(CD_HEADER_SIZE)
        val cdHeaderBb = ByteBuffer.wrap(cdHeaderBuf).order(ByteOrder.LITTLE_ENDIAN)
        for (rec in writtenEntries) {
            cdHeaderBb.clear()
            cdHeaderBb.putInt(SIG_CD)
            cdHeaderBb.putShort(rec.verMade.toShort())
            cdHeaderBb.putShort(rec.verNeeded.toShort())
            cdHeaderBb.putShort(rec.flags.toShort())
            cdHeaderBb.putShort(rec.method.toShort())
            cdHeaderBb.putShort(rec.dosTime.toShort())
            cdHeaderBb.putShort(rec.dosDate.toShort())
            cdHeaderBb.putInt(rec.crc.toInt())
            cdHeaderBb.putInt(rec.compSize.toInt())
            cdHeaderBb.putInt(rec.uncompSize.toInt())
            cdHeaderBb.putShort(rec.nameBytes.size.toShort())
            cdHeaderBb.putShort(0)
            cdHeaderBb.putShort(rec.commentBytes.size.toShort())
            cdHeaderBb.putShort(rec.diskStart.toShort())
            cdHeaderBb.putShort(rec.internalAttr.toShort())
            cdHeaderBb.putInt(rec.externalAttr.toInt())
            cdHeaderBb.putInt(rec.lfhOffset.toInt())
            writeFully(outChannel, cdHeaderBuf, CD_HEADER_SIZE)
            if (rec.nameBytes.isNotEmpty()) {
                writeFully(outChannel, rec.nameBytes, rec.nameBytes.size)
            }
            if (rec.commentBytes.isNotEmpty()) {
                writeFully(outChannel, rec.commentBytes, rec.commentBytes.size)
            }
        }

        val newCdSize = outChannel.position() - newCdOffset
        if (newCdSize > 0xFFFF_FFFFL) {
            throw UnsupportedZip64Exception("Output Central Directory exceeds 32-bit ZIP limits")
        }

        val comment = archive.eocd.comment
        val eocdBuf = ByteBuffer.allocate(EOCD_MIN_SIZE.toInt()).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(SIG_EOCD)
            putShort(0)
            putShort(0)
            putShort(writtenEntries.size.toShort())
            putShort(writtenEntries.size.toShort())
            putInt(newCdSize.toInt())
            putInt(newCdOffset.toInt())
            putShort(comment.size.toShort())
        }.array()
        writeFully(outChannel, eocdBuf, eocdBuf.size)
        if (comment.isNotEmpty()) {
            writeFully(outChannel, comment, comment.size)
        }

        onProgress(1f)
    }

    private fun parseAndValidate(channel: FileChannel, readComments: Boolean): ParsedArchive {
        val eocd = parseEocd(channel, readComment = readComments)
        val entries = parseCentralDirectory(channel, eocd, readComments = readComments)
        return ParsedArchive(eocd = eocd, entries = entries)
    }

    private fun parseEocd(channel: FileChannel, readComment: Boolean): EocdRecord {
        val fileSize = channel.size()
        if (fileSize < EOCD_MIN_SIZE) {
            throw InvalidArchiveException("Truncated ZIP archive ($fileSize bytes)")
        }

        val tailSize = minOf(fileSize, MAX_EOCD_SEARCH).toInt()
        val tailBase = fileSize - tailSize.toLong()
        val tail = ByteArray(tailSize)
        readFully(channel, tailBase, tail, 0, tailSize)

        var exactMatch = -1
        var fallbackMatch = -1
        for (i in tailSize - 22 downTo 0) {
            if (tail[i] == 0x50.toByte() &&
                tail[i + 1] == 0x4B.toByte() &&
                tail[i + 2] == 0x05.toByte() &&
                tail[i + 3] == 0x06.toByte()
            ) {
                if (fallbackMatch < 0) fallbackMatch = i
                val cLen = ((tail[i + 20].toInt() and 0xFF) or ((tail[i + 21].toInt() and 0xFF) shl 8))
                if (i + 22 + cLen == tailSize) {
                    exactMatch = i
                    break
                }
            }
        }

        val posInTail = if (exactMatch >= 0) exactMatch else fallbackMatch
        if (posInTail < 0) {
            throw InvalidArchiveException("Truncated ZIP archive: missing EOCD")
        }

        val eocdOffset = tailBase + posInTail.toLong()
        if (eocdOffset >= 20L) {
            val prev20 = if (posInTail >= 20) {
                tail.copyOfRange(posInTail - 20, posInTail)
            } else {
                ByteArray(20).also { readFully(channel, eocdOffset - 20L, it, 0, 20) }
            }
            if (containsZip64LocatorMagic(prev20)) {
                throw UnsupportedZip64Exception("Zip64 EOCD locator detected; Zip64 is not supported")
            }
        }

        val bb = ByteBuffer.wrap(tail, posInTail, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
        val diskNumber = bb.getShort(4).toInt() and 0xFFFF
        val cdStartDisk = bb.getShort(6).toInt() and 0xFFFF
        val entriesOnDisk = bb.getShort(8).toInt() and 0xFFFF
        val totalEntries = bb.getShort(10).toInt() and 0xFFFF
        val cdSize = bb.getInt(12).toLong() and 0xFFFF_FFFFL
        val cdOffset = bb.getInt(16).toLong() and 0xFFFF_FFFFL
        val commentLen = bb.getShort(20).toInt() and 0xFFFF

        if (diskNumber == 0xFFFF ||
            cdStartDisk == 0xFFFF ||
            entriesOnDisk == 0xFFFF ||
            totalEntries == 0xFFFF ||
            cdSize == 0xFFFF_FFFFL ||
            cdOffset == 0xFFFF_FFFFL
        ) {
            throw UnsupportedZip64Exception("Zip64 EOCD markers detected; Zip64 is not supported")
        }

        if (eocdOffset + 22L + commentLen.toLong() > fileSize) {
            throw InvalidArchiveException("Truncated ZIP archive EOCD comment")
        }
        if (diskNumber != 0 || cdStartDisk != 0 || entriesOnDisk != totalEntries) {
            throw InvalidArchiveException("Multi-disk ZIP archives are not supported")
        }
        if (cdOffset > eocdOffset || cdSize > eocdOffset - cdOffset) {
            throw InvalidArchiveException("Central Directory out of archive bounds")
        }

        val comment = if (readComment && commentLen > 0) {
            val commentStart = posInTail + 22
            if (commentStart + commentLen <= tailSize) {
                tail.copyOfRange(commentStart, commentStart + commentLen)
            } else {
                ByteArray(commentLen).also { readFully(channel, eocdOffset + 22L, it, 0, commentLen) }
            }
        } else {
            ByteArray(0)
        }

        return EocdRecord(
            eocdOffset = eocdOffset,
            totalEntries = totalEntries,
            cdSize = cdSize,
            cdOffset = cdOffset,
            comment = comment
        )
    }

    private fun parseCentralDirectory(
        channel: FileChannel,
        eocd: EocdRecord,
        readComments: Boolean
    ): List<CdEntry> {
        val cdHdr = ByteArray(CD_HEADER_SIZE)
        val cdBb = ByteBuffer.wrap(cdHdr).order(ByteOrder.LITTLE_ENDIAN)
        val cdEnd = eocd.cdOffset + eocd.cdSize
        var cursor = eocd.cdOffset

        val seenNames = HashSet<String>(eocd.totalEntries)
        val rawEntries = ArrayList<CdEntry>(eocd.totalEntries)
        var totalUncompressed = 0L
        var totalCompressed = 0L

        for (i in 0 until eocd.totalEntries) {
            if (cursor + CD_HEADER_SIZE.toLong() > cdEnd) {
                throw InvalidArchiveException("Truncated Central Directory entry $i")
            }
            readFully(channel, cursor, cdHdr, 0, CD_HEADER_SIZE)
            if (cdBb.getInt(0) != SIG_CD) {
                throw InvalidArchiveException("Invalid Central Directory entry signature at $cursor")
            }

            val verMade = cdBb.getShort(4).toInt() and 0xFFFF
            val verNeeded = cdBb.getShort(6).toInt() and 0xFFFF
            val flags = cdBb.getShort(8).toInt() and 0xFFFF
            val method = cdBb.getShort(10).toInt() and 0xFFFF
            val dosTime = cdBb.getShort(12).toInt() and 0xFFFF
            val dosDate = cdBb.getShort(14).toInt() and 0xFFFF
            val crc = cdBb.getInt(16).toLong() and 0xFFFF_FFFFL
            val compSize = cdBb.getInt(20).toLong() and 0xFFFF_FFFFL
            val uncompSize = cdBb.getInt(24).toLong() and 0xFFFF_FFFFL
            val fnLen = cdBb.getShort(28).toInt() and 0xFFFF
            val efLen = cdBb.getShort(30).toInt() and 0xFFFF
            val commLen = cdBb.getShort(32).toInt() and 0xFFFF
            val diskStart = cdBb.getShort(34).toInt() and 0xFFFF
            val internalAttr = cdBb.getShort(36).toInt() and 0xFFFF
            val externalAttr = cdBb.getInt(38).toLong() and 0xFFFF_FFFFL
            val lfhOffset = cdBb.getInt(42).toLong() and 0xFFFF_FFFFL

            val varSize = fnLen.toLong() + efLen.toLong() + commLen.toLong()
            if (cursor + CD_HEADER_SIZE.toLong() + varSize > cdEnd) {
                throw InvalidArchiveException("Truncated Central Directory entry fields at $cursor")
            }
            if (compSize == 0xFFFF_FFFFL ||
                uncompSize == 0xFFFF_FFFFL ||
                lfhOffset == 0xFFFF_FFFFL ||
                diskStart == 0xFFFF
            ) {
                throw UnsupportedZip64Exception("Zip64 entry metadata detected; Zip64 is not supported")
            }

            val nameBytes = ByteArray(fnLen)
            if (fnLen > 0) {
                readFully(channel, cursor + CD_HEADER_SIZE.toLong(), nameBytes, 0, fnLen)
            }
            val name = String(nameBytes, Charsets.UTF_8)

            if (!seenNames.add(name)) {
                throw ZipSecurityException(
                    SecurityViolation.DUPLICATE_ENTRY_NAME,
                    "Duplicate entry name detected in ZIP: $name"
                )
            }
            if (".." in name || name.startsWith("/") || name.startsWith("\\")) {
                throw ZipSecurityException(
                    SecurityViolation.ZIP_SLIP_PATH,
                    "Zip-slip path traversal detected: $name"
                )
            }
            if (((externalAttr ushr 16) and SYMLINK_MODE_MASK) == SYMLINK_MODE_VALUE) {
                throw ZipSecurityException(
                    SecurityViolation.SYMLINK_ENTRY,
                    "Symlink forbidden in APK archive: $name"
                )
            }

            val commentBytes = if (readComments && commLen > 0) {
                ByteArray(commLen).also {
                    readFully(channel, cursor + CD_HEADER_SIZE.toLong() + fnLen.toLong() + efLen.toLong(), it, 0, commLen)
                }
            } else {
                ByteArray(0)
            }

            totalUncompressed += uncompSize
            totalCompressed += compSize
            rawEntries.add(
                CdEntry(
                    verMade = verMade,
                    verNeeded = verNeeded,
                    flags = flags,
                    method = method,
                    dosTime = dosTime,
                    dosDate = dosDate,
                    crc = crc,
                    compSize = compSize,
                    uncompSize = uncompSize,
                    diskStart = diskStart,
                    internalAttr = internalAttr,
                    externalAttr = externalAttr,
                    lfhOffset = lfhOffset,
                    lfhFnLen = 0,
                    lfhEfLen = 0,
                    dataStart = 0L,
                    nameBytes = nameBytes,
                    name = name,
                    commentBytes = commentBytes
                )
            )

            cursor += CD_HEADER_SIZE.toLong() + varSize
        }

        if (cursor != cdEnd) {
            throw InvalidArchiveException("Central Directory size mismatch")
        }

        // Security size and ratio checks run before LFH bounds so synthetic malicious headers fail with ZipSecurityException.
        if (totalUncompressed > MAX_UNCOMPRESSED_TOTAL) {
            throw ZipSecurityException(
                SecurityViolation.ARCHIVE_OVER_2GB,
                "Uncompressed archive size ($totalUncompressed bytes) exceeds 2 GiB limit"
            )
        }
        if (totalCompressed > 0L &&
            totalUncompressed.toDouble() / totalCompressed.toDouble() > BOMB_MAX_RATIO &&
            totalUncompressed > BOMB_MIN_UNCOMPRESSED
        ) {
            throw ZipSecurityException(
                SecurityViolation.ZIP_BOMB_RATIO,
                "Zip bomb detected: compression ratio exceeds 100x limit"
            )
        }

        val lfhHdr = ByteArray(LFH_HEADER_SIZE)
        val lfhBb = ByteBuffer.wrap(lfhHdr).order(ByteOrder.LITTLE_ENDIAN)
        val validated = ArrayList<CdEntry>(rawEntries.size)

        for (entry in rawEntries) {
            if (entry.lfhOffset < 0L || entry.lfhOffset + LFH_HEADER_SIZE.toLong() > eocd.cdOffset) {
                throw InvalidArchiveException("Local File Header out of bounds for ${entry.name}")
            }
            readFully(channel, entry.lfhOffset, lfhHdr, 0, LFH_HEADER_SIZE)
            if (lfhBb.getInt(0) != SIG_LFH) {
                throw InvalidArchiveException("Invalid Local File Header signature for ${entry.name}")
            }
            val lfhComp = lfhBb.getInt(18).toLong() and 0xFFFF_FFFFL
            val lfhUncomp = lfhBb.getInt(22).toLong() and 0xFFFF_FFFFL
            if (lfhComp == 0xFFFF_FFFFL || lfhUncomp == 0xFFFF_FFFFL) {
                throw UnsupportedZip64Exception("Zip64 Local File Header markers detected")
            }
            val lfhFnLen = lfhBb.getShort(26).toInt() and 0xFFFF
            val lfhEfLen = lfhBb.getShort(28).toInt() and 0xFFFF
            val dataStart = entry.lfhOffset + LFH_HEADER_SIZE.toLong() + lfhFnLen.toLong() + lfhEfLen.toLong()
            if (dataStart > eocd.cdOffset || entry.compSize > eocd.cdOffset - dataStart) {
                throw InvalidArchiveException("Entry data out of bounds for ${entry.name}")
            }
            validated.add(entry.copy(lfhFnLen = lfhFnLen, lfhEfLen = lfhEfLen, dataStart = dataStart))
        }

        return validated
    }

    private fun writeAlignedEntryHeader(
        inChannel: FileChannel,
        outChannel: FileChannel,
        entry: CdEntry,
        newLfhOffset: Long,
        flags: Int?,
        method: Int?,
        crc: Long?,
        compSize: Long?,
        uncompSize: Long?,
        alignment: Int
    ) {
        val lfhBase = ByteArray(LFH_HEADER_SIZE + entry.lfhFnLen)
        readFully(inChannel, entry.lfhOffset, lfhBase, 0, lfhBase.size)
        val origExtra = if (entry.lfhEfLen > 0) {
            ByteArray(entry.lfhEfLen).also {
                readFully(inChannel, entry.lfhOffset + lfhBase.size.toLong(), it, 0, entry.lfhEfLen)
            }
        } else {
            ByteArray(0)
        }

        val cleanExtra = stripAlignmentPadding(origExtra)
        val baseDataOffset = newLfhOffset + lfhBase.size.toLong() + cleanExtra.size.toLong()
        val newExtra = buildAlignedExtra(cleanExtra, baseDataOffset, alignment)

        val lfhBb = ByteBuffer.wrap(lfhBase).order(ByteOrder.LITTLE_ENDIAN)
        if (flags != null) lfhBb.putShort(6, flags.toShort())
        if (method != null) lfhBb.putShort(8, method.toShort())
        if (crc != null) lfhBb.putInt(14, crc.toInt())
        if (compSize != null) lfhBb.putInt(18, compSize.toInt())
        if (uncompSize != null) lfhBb.putInt(22, uncompSize.toInt())
        lfhBb.putShort(28, newExtra.size.toShort())

        writeFully(outChannel, lfhBase, lfhBase.size)
        if (newExtra.isNotEmpty()) {
            writeFully(outChannel, newExtra, newExtra.size)
        }
    }

    private fun writeStoredExtraEntry(
        outChannel: FileChannel,
        entryName: String,
        payload: ByteArray
    ): WrittenCdRecord {
        val newLfhOffset = outChannel.position()
        val nameBytes = entryName.toByteArray(Charsets.UTF_8)
        val baseDataOffset = newLfhOffset + LFH_HEADER_SIZE.toLong() + nameBytes.size.toLong()
        val newExtra = buildAlignedExtra(ByteArray(0), baseDataOffset, STANDARD_ALIGN_BYTES)
        val crc = CRC32().apply { update(payload) }.value
        val size = payload.size.toLong()

        val lfh = ByteBuffer.allocate(LFH_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(SIG_LFH)
            putShort(VER_NEEDED_20.toShort())
            putShort(0)
            putShort(METHOD_STORED.toShort())
            putShort(DEX_DOS_TIME.toShort())
            putShort(DEX_DOS_DATE.toShort())
            putInt(crc.toInt())
            putInt(size.toInt())
            putInt(size.toInt())
            putShort(nameBytes.size.toShort())
            putShort(newExtra.size.toShort())
        }.array()

        writeFully(outChannel, lfh, lfh.size)
        writeFully(outChannel, nameBytes, nameBytes.size)
        if (newExtra.isNotEmpty()) {
            writeFully(outChannel, newExtra, newExtra.size)
        }
        writeFully(outChannel, payload, payload.size)

        return WrittenCdRecord(
            verMade = VER_MADE_UNIX_20,
            verNeeded = VER_NEEDED_20,
            flags = 0,
            method = METHOD_STORED,
            dosTime = DEX_DOS_TIME,
            dosDate = DEX_DOS_DATE,
            crc = crc,
            compSize = size,
            uncompSize = size,
            diskStart = 0,
            internalAttr = 0,
            externalAttr = DEX_EXTERNAL_ATTR,
            lfhOffset = newLfhOffset,
            nameBytes = nameBytes,
            commentBytes = ByteArray(0)
        )
    }

    private fun stripAlignmentPadding(extra: ByteArray): ByteArray {
        if (extra.isEmpty()) return extra
        val out = ByteArrayOutputStream(extra.size)
        var idx = 0
        while (idx + 4 <= extra.size) {
            val tag = (extra[idx].toInt() and 0xFF) or ((extra[idx + 1].toInt() and 0xFF) shl 8)
            val len = (extra[idx + 2].toInt() and 0xFF) or ((extra[idx + 3].toInt() and 0xFF) shl 8)
            if (idx + 4 + len > extra.size) {
                break
            }
            if (tag != EXTRA_ALIGN_TAG) {
                out.write(extra, idx, 4 + len)
            }
            idx += 4 + len
        }
        return out.toByteArray()
    }

    private fun buildAlignedExtra(cleanExtra: ByteArray, baseDataOffset: Long, alignment: Int): ByteArray {
        val alignLong = alignment.toLong()
        var padTotal = ((alignLong - (baseDataOffset % alignLong)) % alignLong).toInt()
        if (padTotal in 1 until 4) {
            padTotal += alignment
        }
        if (padTotal == 0) return cleanExtra
        val totalLen = cleanExtra.size + padTotal
        if (totalLen > 0xFFFF) {
            throw InvalidArchiveException("Aligned LFH extra field exceeds 65535 bytes ($totalLen)")
        }
        val payloadLen = padTotal - 4
        val result = ByteArray(totalLen)
        if (cleanExtra.isNotEmpty()) {
            System.arraycopy(cleanExtra, 0, result, 0, cleanExtra.size)
        }
        val off = cleanExtra.size
        result[off] = (EXTRA_ALIGN_TAG and 0xFF).toByte()
        result[off + 1] = ((EXTRA_ALIGN_TAG ushr 8) and 0xFF).toByte()
        result[off + 2] = (payloadLen and 0xFF).toByte()
        result[off + 3] = ((payloadLen ushr 8) and 0xFF).toByte()
        return result
    }

    private fun copyDataDescriptor(
        inChannel: FileChannel,
        inFileSize: Long,
        entry: CdEntry,
        outChannel: FileChannel
    ) {
        val descPos = entry.dataStart + entry.compSize
        if (descPos + 12L > inFileSize) {
            throw InvalidArchiveException("Truncated ZIP data descriptor for ${entry.name}")
        }
        val probe = ByteArray(4)
        readFully(inChannel, descPos, probe, 0, 4)
        val hasSig = ByteBuffer.wrap(probe).order(ByteOrder.LITTLE_ENDIAN).getInt(0) == SIG_DATA_DESC
        val descLen = if (hasSig) 16 else 12
        if (descPos + descLen.toLong() > inFileSize) {
            throw InvalidArchiveException("Truncated ZIP data descriptor for ${entry.name}")
        }
        val desc = ByteArray(descLen)
        readFully(inChannel, descPos, desc, 0, descLen)
        writeFully(outChannel, desc, descLen)
    }

    private fun readManifestBounded(
        inChannel: FileChannel,
        entry: CdEntry,
        inBuf: ByteArray,
        outBuf: ByteArray
    ): ByteArray {
        if (entry.method == METHOD_STORED) {
            if (entry.compSize > MAX_MANIFEST_BYTES.toLong()) {
                throw InvalidArchiveException("AndroidManifest.xml exceeds maximum size (${entry.compSize} bytes)")
            }
            val bytes = ByteArray(entry.compSize.toInt())
            if (bytes.isNotEmpty()) {
                readFully(inChannel, entry.dataStart, bytes, 0, bytes.size)
            }
            return bytes
        }
        if (entry.method != METHOD_DEFLATED) {
            throw InvalidArchiveException("Unsupported compression method ${entry.method} for AndroidManifest.xml")
        }
        if (entry.uncompSize > MAX_MANIFEST_BYTES.toLong()) {
            throw InvalidArchiveException("AndroidManifest.xml exceeds maximum size (${entry.uncompSize} bytes)")
        }

        val baos = ByteArrayOutputStream(entry.uncompSize.toInt().coerceIn(256, 65536))
        inflateWithZlibFallback(
            inChannel = inChannel,
            dataStart = entry.dataStart,
            compSize = entry.compSize,
            inBuf = inBuf,
            outBuf = outBuf,
            entryName = entry.name,
            onReset = { baos.reset() }
        ) { chunk, len ->
            if (baos.size() + len > MAX_MANIFEST_BYTES) {
                throw InvalidArchiveException("AndroidManifest.xml inflated size exceeds limit")
            }
            baos.write(chunk, 0, len)
        }
        return baos.toByteArray()
    }

    private fun scanDeflatedDexForShim(
        inChannel: FileChannel,
        entry: CdEntry,
        inBuf: ByteArray,
        outBuf: ByteArray
    ): Boolean {
        val scanner = ShimDexScanner()
        return try {
            inflateWithZlibFallback(
                inChannel = inChannel,
                dataStart = entry.dataStart,
                compSize = entry.compSize,
                inBuf = inBuf,
                outBuf = outBuf,
                entryName = entry.name,
                onReset = { scanner.reset() }
            ) { chunk, len ->
                scanner.feed(chunk, len)
            }
            scanner.isMatch()
        } catch (_: InvalidArchiveException) {
            false
        }
    }

    private fun inflateToChannelWithRetry(
        inChannel: FileChannel,
        dataStart: Long,
        compSize: Long,
        outChannel: FileChannel,
        dataOutOffset: Long,
        inBuf: ByteArray,
        outBuf: ByteArray,
        entryName: String
    ): Pair<Long, Long> {
        val crc = CRC32()
        var written = 0L
        inflateWithZlibFallback(
            inChannel = inChannel,
            dataStart = dataStart,
            compSize = compSize,
            inBuf = inBuf,
            outBuf = outBuf,
            entryName = entryName,
            onReset = {
                outChannel.position(dataOutOffset)
                outChannel.truncate(dataOutOffset)
                crc.reset()
                written = 0L
            }
        ) { chunk, len ->
            written += len.toLong()
            if (written > 0xFFFF_FFFFL) {
                throw UnsupportedZip64Exception("Inflated entry exceeds 4 GiB limit: $entryName")
            }
            crc.update(chunk, 0, len)
            writeFully(outChannel, chunk, len)
        }
        return crc.value to written
    }

    private inline fun inflateWithZlibFallback(
        inChannel: FileChannel,
        dataStart: Long,
        compSize: Long,
        inBuf: ByteArray,
        outBuf: ByteArray,
        entryName: String,
        onReset: () -> Unit,
        onOutput: (ByteArray, Int) -> Unit
    ) {
        if (inflateStream(inChannel, dataStart, compSize, inBuf, outBuf, nowrap = true, entryName, onOutput)) {
            return
        }
        onReset()
        if (!inflateStream(inChannel, dataStart, compSize, inBuf, outBuf, nowrap = false, entryName, onOutput)) {
            throw InvalidArchiveException("Corrupt deflate stream for $entryName")
        }
    }

    private inline fun inflateStream(
        inChannel: FileChannel,
        dataStart: Long,
        compSize: Long,
        inBuf: ByteArray,
        outBuf: ByteArray,
        nowrap: Boolean,
        entryName: String,
        onOutput: (ByteArray, Int) -> Unit
    ): Boolean {
        val inflater = Inflater(nowrap)
        var inRemaining = compSize
        var inPos = dataStart
        var totalOut = 0L
        try {
            while (!inflater.finished()) {
                if (inflater.needsDictionary()) {
                    throw InvalidArchiveException("Preset deflate dictionary unsupported for $entryName")
                }
                if (inflater.needsInput()) {
                    if (inRemaining <= 0L) {
                        throw InvalidArchiveException("Truncated deflate stream for $entryName")
                    }
                    val toRead = minOf(inBuf.size.toLong(), inRemaining).toInt()
                    readFully(inChannel, inPos, inBuf, 0, toRead)
                    inPos += toRead.toLong()
                    inRemaining -= toRead.toLong()
                    inflater.setInput(inBuf, 0, toRead)
                }
                val produced = try {
                    inflater.inflate(outBuf)
                } catch (e: DataFormatException) {
                    if (nowrap && totalOut == 0L) {
                        return false
                    }
                    throw InvalidArchiveException("Corrupt deflate stream for $entryName", e)
                }
                if (produced > 0) {
                    totalOut += produced.toLong()
                    onOutput(outBuf, produced)
                }
            }
            return true
        } finally {
            inflater.end()
        }
    }

    private fun rawDeflateBytes(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        return try {
            deflater.setInput(data)
            deflater.finish()
            val out = ByteArrayOutputStream(data.size.coerceAtLeast(64))
            val buf = ByteArray(8192)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private class ShimDexScanner {
        private var totalBytes = 0L
        private var magicValid = true
        private var magicLen = 0
        private var foundNeedle = false
        private val overlap = ByteArray(SHIM_NEEDLE.size - 1)
        private var overlapLen = 0
        private val bridge = ByteArray((SHIM_NEEDLE.size - 1) * 2)

        fun reset() {
            totalBytes = 0L
            magicValid = true
            magicLen = 0
            foundNeedle = false
            overlapLen = 0
        }

        fun feed(buf: ByteArray, len: Int) {
            if (len <= 0 || !magicValid) return

            var pos = 0
            while (magicLen < 4 && pos < len) {
                if (buf[pos] != DEX_MAGIC[magicLen]) {
                    magicValid = false
                    return
                }
                magicLen++
                pos++
            }
            totalBytes += len.toLong()
            if (foundNeedle) return

            if (overlapLen > 0) {
                val tailCount = minOf(len, SHIM_NEEDLE.size - 1)
                System.arraycopy(overlap, 0, bridge, 0, overlapLen)
                System.arraycopy(buf, 0, bridge, overlapLen, tailCount)
                if (containsSlice(bridge, overlapLen + tailCount, SHIM_NEEDLE)) {
                    foundNeedle = true
                    return
                }
            }
            if (containsSlice(buf, len, SHIM_NEEDLE)) {
                foundNeedle = true
                return
            }

            val maxOverlap = overlap.size
            if (len >= maxOverlap) {
                System.arraycopy(buf, len - maxOverlap, overlap, 0, maxOverlap)
                overlapLen = maxOverlap
            } else {
                val keepOld = minOf(overlapLen, maxOverlap - len)
                if (keepOld > 0) {
                    System.arraycopy(overlap, overlapLen - keepOld, overlap, 0, keepOld)
                }
                System.arraycopy(buf, 0, overlap, keepOld, len)
                overlapLen = keepOld + len
            }
        }

        fun isMatch(): Boolean = magicValid && totalBytes >= 40L && foundNeedle
    }

    private fun containsSlice(haystack: ByteArray, haystackLen: Int, needle: ByteArray): Boolean {
        if (haystackLen < needle.size) return false
        val first = needle[0]
        val maxStart = haystackLen - needle.size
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

    private fun containsZip64LocatorMagic(bytes: ByteArray): Boolean {
        for (i in 0..bytes.size - 4) {
            if (bytes[i] == 0x50.toByte() &&
                bytes[i + 1] == 0x4B.toByte() &&
                bytes[i + 2] == 0x06.toByte() &&
                bytes[i + 3] == 0x07.toByte()
            ) {
                return true
            }
        }
        return false
    }

    private fun classifyEntry(name: String): EntryKind = when {
        isSignatureEntry(name) -> EntryKind.SKIP_SIGNATURE
        name == "AndroidManifest.xml" -> EntryKind.MANIFEST
        needsPageAlignment(name) -> EntryKind.PAGE_ALIGN
        else -> EntryKind.RAW_COPY
    }

    private fun isSignatureEntry(name: String): Boolean {
        val upper = name.uppercase(Locale.ROOT)
        if (!upper.startsWith("META-INF/")) return false
        return upper == "META-INF/MANIFEST.MF" ||
            upper.endsWith(".SF") ||
            upper.endsWith(".RSA") ||
            upper.endsWith(".DSA") ||
            upper.endsWith(".EC")
    }

    private fun needsPageAlignment(name: String): Boolean =
        name.endsWith(".so") || name == "resources.arsc"

    private fun CdEntry.toWrittenCdRecord(
        flags: Int,
        method: Int,
        crc: Long,
        compSize: Long,
        uncompSize: Long,
        newLfhOffset: Long
    ): WrittenCdRecord = WrittenCdRecord(
        verMade = verMade,
        verNeeded = verNeeded,
        flags = flags,
        method = method,
        dosTime = dosTime,
        dosDate = dosDate,
        crc = crc,
        compSize = compSize,
        uncompSize = uncompSize,
        diskStart = diskStart,
        internalAttr = internalAttr,
        externalAttr = externalAttr,
        lfhOffset = newLfhOffset,
        nameBytes = nameBytes,
        commentBytes = commentBytes
    )

    private fun readFully(channel: FileChannel, offset: Long, dst: ByteArray, dstOff: Int, len: Int) {
        if (len == 0) return
        val buf = ByteBuffer.wrap(dst, dstOff, len)
        var pos = offset
        while (buf.hasRemaining()) {
            val read = channel.read(buf, pos)
            if (read <= 0) {
                throw InvalidArchiveException("Unexpected EOF reading ZIP at offset $pos")
            }
            pos += read.toLong()
        }
    }

    private fun writeFully(channel: FileChannel, src: ByteArray, len: Int) {
        if (len == 0) return
        val buf = ByteBuffer.wrap(src, 0, len)
        while (buf.hasRemaining()) {
            channel.write(buf)
        }
    }

    private fun writeZeros(channel: FileChannel, count: Long, zeroBuf: ByteArray) {
        var remaining = count
        while (remaining > 0L) {
            val n = minOf(zeroBuf.size.toLong(), remaining).toInt()
            writeFully(channel, zeroBuf, n)
            remaining -= n.toLong()
        }
    }

    private fun copyChannelBytes(
        src: FileChannel,
        srcOffset: Long,
        dst: FileChannel,
        length: Long,
        ioBuf: ByteArray,
        onChunk: ((ByteArray, Int) -> Unit)? = null
    ) {
        var pos = srcOffset
        var remaining = length
        while (remaining > 0L) {
            val toCopy = minOf(ioBuf.size.toLong(), remaining).toInt()
            readFully(src, pos, ioBuf, 0, toCopy)
            onChunk?.invoke(ioBuf, toCopy)
            writeFully(dst, ioBuf, toCopy)
            pos += toCopy.toLong()
            remaining -= toCopy.toLong()
        }
    }
}
