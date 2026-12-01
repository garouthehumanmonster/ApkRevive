package com.apkrevive

import com.apkrevive.patcher.AlignmentCheckResult
import com.apkrevive.patcher.AxmlPatchOptions
import com.apkrevive.patcher.AxmlPatcher
import com.apkrevive.patcher.DexSurgeon
import com.apkrevive.patcher.Elf16kStatus
import com.apkrevive.patcher.ElfAuditor
import com.apkrevive.patcher.InvalidArchiveException
import com.apkrevive.patcher.SecurityViolation
import com.apkrevive.patcher.UnsupportedZip64Exception
import com.apkrevive.patcher.ZipAligner
import com.apkrevive.patcher.ZipSecurityException
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FilterOutputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.util.concurrent.TimeUnit
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class ZipAlignerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private companion object {
        val APACHE_VECTOR_OPTIONS = AxmlPatchOptions(
            bumpTargetSdk = null,
            injectApacheHttp = true,
            pageSizeCompat = true,
            expandAspectRatio = true,
            requestLegacyExternalStorage = true,
            usesCleartextTraffic = true,
            forceHasCode = true,
            enforceExportedOnIntentFilter = true,
            stripSplitLocks = true,
            injectShim = true,
            enable60Hz = true,
            enableCutout = true,
            enableCrashLog = true
        )
    }

    private fun resolveRepoRoot(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                if (File(dir, "tests/vectors/apk/expected_apk.json").isFile) {
                    return dir!!
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate tests/vectors/apk/expected_apk.json from ${File(".").absolutePath}")
    }

    private data class RawZipEntrySpec(
        val name: String,
        val payload: ByteArray,
        val method: Int = 0,
        val compSizeOverride: Long? = null,
        val uncompSizeOverride: Long? = null,
        val externalAttr: Long = 0x01A4L shl 16,
        val extra: ByteArray = ByteArray(0),
        val precompressedBytes: ByteArray? = null
    )

    private fun buildSyntheticZip(
        entries: List<RawZipEntrySpec>,
        cdEntryCountOverride: Int? = null,
        cdSizeOverride: Long? = null,
        cdOffsetOverride: Long? = null,
        insertZip64LocatorBeforeEocd: Boolean = false,
        comment: ByteArray = ByteArray(0)
    ): ByteArray {
        val body = ByteArrayOutputStream()
        val cd = ByteArrayOutputStream()

        for (entry in entries) {
            val nameBytes = entry.name.toByteArray(Charsets.UTF_8)
            val crc = CRC32().apply { update(entry.payload) }.value
            val compBytes = entry.precompressedBytes ?: if (entry.method == 8) rawDeflate(entry.payload) else entry.payload
            val compSize = entry.compSizeOverride ?: compBytes.size.toLong()
            val uncompSize = entry.uncompSizeOverride ?: entry.payload.size.toLong()
            val lfhOffset = body.size().toLong()

            val lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x04034B50)
                putShort(20)
                putShort(0)
                putShort(entry.method.toShort())
                putShort(0)
                putShort(0x5C21)
                putInt(crc.toInt())
                putInt(compSize.toInt())
                putInt(uncompSize.toInt())
                putShort(nameBytes.size.toShort())
                putShort(entry.extra.size.toShort())
            }.array()
            body.write(lfh)
            body.write(nameBytes)
            body.write(entry.extra)
            body.write(compBytes)

            val cdRec = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x02014B50)
                putShort(((3 shl 8) or 20).toShort())
                putShort(20)
                putShort(0)
                putShort(entry.method.toShort())
                putShort(0)
                putShort(0x5C21)
                putInt(crc.toInt())
                putInt(compSize.toInt())
                putInt(uncompSize.toInt())
                putShort(nameBytes.size.toShort())
                putShort(0)
                putShort(0)
                putShort(0)
                putShort(0)
                putInt(entry.externalAttr.toInt())
                putInt(lfhOffset.toInt())
            }.array()
            cd.write(cdRec)
            cd.write(nameBytes)
        }

        val cdOffset = cdOffsetOverride ?: body.size().toLong()
        val cdBytes = cd.toByteArray()
        val cdSize = cdSizeOverride ?: cdBytes.size.toLong()
        val entryCount = cdEntryCountOverride ?: entries.size

        val out = ByteArrayOutputStream()
        out.write(body.toByteArray())
        out.write(cdBytes)

        if (insertZip64LocatorBeforeEocd) {
            val loc = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x07064B50)
                putInt(0)
                putLong(cdOffset)
                putInt(1)
            }.array()
            out.write(loc)
        }

        val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0x06054B50)
            putShort(0)
            putShort(0)
            putShort(entryCount.toShort())
            putShort(entryCount.toShort())
            putInt(cdSize.toInt())
            putInt(cdOffset.toInt())
            putShort(comment.size.toShort())
        }.array()
        out.write(eocd)
        out.write(comment)
        return out.toByteArray()
    }

    private fun rawDeflate(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        return try {
            deflater.setInput(data)
            deflater.finish()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun zlibDeflate(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, false)
        return try {
            deflater.setInput(data)
            deflater.finish()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun readEntryDataOffsets(apkFile: File): Map<String, Pair<Int, Long>> {
        val result = linkedMapOf<String, Pair<Int, Long>>()
        FileChannel.open(apkFile.toPath(), StandardOpenOption.READ).use { channel ->
            val fileSize = channel.size()
            val tailLen = minOf(fileSize, 65557L).toInt()
            val tail = ByteArray(tailLen)
            val tailBuf = ByteBuffer.wrap(tail)
            channel.read(tailBuf, fileSize - tailLen)
            var eocdInTail = -1
            for (i in tailLen - 22 downTo 0) {
                if (tail[i] == 0x50.toByte() &&
                    tail[i + 1] == 0x4B.toByte() &&
                    tail[i + 2] == 0x05.toByte() &&
                    tail[i + 3] == 0x06.toByte()
                ) {
                    eocdInTail = i
                    break
                }
            }
            assertTrue("Missing EOCD in ${apkFile.name}", eocdInTail >= 0)
            val eocdBb = ByteBuffer.wrap(tail, eocdInTail, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
            val count = eocdBb.getShort(10).toInt() and 0xFFFF
            val cdOffset = eocdBb.getInt(16).toLong() and 0xFFFF_FFFFL

            var cursor = cdOffset
            val cdHdr = ByteArray(46)
            val lfhHdr = ByteArray(30)
            repeat(count) {
                channel.read(ByteBuffer.wrap(cdHdr), cursor)
                val cdBb = ByteBuffer.wrap(cdHdr).order(ByteOrder.LITTLE_ENDIAN)
                val method = cdBb.getShort(10).toInt() and 0xFFFF
                val fnLen = cdBb.getShort(28).toInt() and 0xFFFF
                val efLen = cdBb.getShort(30).toInt() and 0xFFFF
                val commLen = cdBb.getShort(32).toInt() and 0xFFFF
                val lfhOffset = cdBb.getInt(42).toLong() and 0xFFFF_FFFFL
                val nameBytes = ByteArray(fnLen)
                channel.read(ByteBuffer.wrap(nameBytes), cursor + 46L)
                val name = String(nameBytes, Charsets.UTF_8)

                channel.read(ByteBuffer.wrap(lfhHdr), lfhOffset)
                val lfhBb = ByteBuffer.wrap(lfhHdr).order(ByteOrder.LITTLE_ENDIAN)
                val lfhFnLen = lfhBb.getShort(26).toInt() and 0xFFFF
                val lfhEfLen = lfhBb.getShort(28).toInt() and 0xFFFF
                val dataOffset = lfhOffset + 30L + lfhFnLen + lfhEfLen
                result[name] = method to dataOffset

                cursor += 46L + fnLen + efLen + commLen
            }
        }
        return result
    }

    @Test
    fun validateArchiveRejectsSecurityViolationsAndMalformedInputs() {
        val repoRoot = resolveRepoRoot()

        val slipApk = File(repoRoot, "tests/vectors/apk/zip_slip.apk")
        val slipEx = assertThrows(ZipSecurityException::class.java) {
            ZipAligner.validateArchive(slipApk)
        }
        assertEquals(SecurityViolation.ZIP_SLIP_PATH, slipEx.violation)

        val absSlashApk = tempFolder.newFile("abs_slash.apk").apply {
            writeBytes(buildSyntheticZip(listOf(RawZipEntrySpec("/etc/passwd", "x".toByteArray()))))
        }
        assertEquals(
            SecurityViolation.ZIP_SLIP_PATH,
            assertThrows(ZipSecurityException::class.java) { ZipAligner.validateArchive(absSlashApk) }.violation
        )

        val absBackslashApk = tempFolder.newFile("abs_backslash.apk").apply {
            writeBytes(buildSyntheticZip(listOf(RawZipEntrySpec("\\evil.so", "x".toByteArray()))))
        }
        assertEquals(
            SecurityViolation.ZIP_SLIP_PATH,
            assertThrows(ZipSecurityException::class.java) { ZipAligner.validateArchive(absBackslashApk) }.violation
        )

        val dupApk = File(repoRoot, "tests/vectors/apk/duplicate_entry.apk")
        val dupEx = assertThrows(ZipSecurityException::class.java) {
            ZipAligner.validateArchive(dupApk)
        }
        assertEquals(SecurityViolation.DUPLICATE_ENTRY_NAME, dupEx.violation)

        val symlinkApk = tempFolder.newFile("symlink.apk").apply {
            writeBytes(
                buildSyntheticZip(
                    listOf(
                        RawZipEntrySpec(
                            name = "lib/arm64-v8a/liblink.so",
                            payload = "target.so".toByteArray(),
                            externalAttr = 0xA1FFL shl 16
                        )
                    )
                )
            )
        }
        val symlinkEx = assertThrows(ZipSecurityException::class.java) {
            ZipAligner.validateArchive(symlinkApk)
        }
        assertEquals(SecurityViolation.SYMLINK_ENTRY, symlinkEx.violation)

        val zip64LocApk = tempFolder.newFile("zip64_loc.apk").apply {
            writeBytes(
                buildSyntheticZip(
                    entries = listOf(RawZipEntrySpec("classes.dex", ByteArray(16))),
                    insertZip64LocatorBeforeEocd = true
                )
            )
        }
        assertThrows(UnsupportedZip64Exception::class.java) {
            ZipAligner.validateArchive(zip64LocApk)
        }

        val zip64CountApk = tempFolder.newFile("zip64_count.apk").apply {
            writeBytes(
                buildSyntheticZip(
                    entries = listOf(RawZipEntrySpec("classes.dex", ByteArray(16))),
                    cdEntryCountOverride = 0xFFFF
                )
            )
        }
        assertThrows(UnsupportedZip64Exception::class.java) {
            ZipAligner.validateArchive(zip64CountApk)
        }

        val zip64OffsetApk = tempFolder.newFile("zip64_offset.apk").apply {
            writeBytes(
                buildSyntheticZip(
                    entries = listOf(RawZipEntrySpec("classes.dex", ByteArray(16))),
                    cdOffsetOverride = 0xFFFF_FFFFL
                )
            )
        }
        assertThrows(UnsupportedZip64Exception::class.java) {
            ZipAligner.validateArchive(zip64OffsetApk)
        }

        val over2GbApk = tempFolder.newFile("over_2gb.apk").apply {
            writeBytes(
                buildSyntheticZip(
                    entries = listOf(
                        RawZipEntrySpec(
                            name = "assets/huge.bin",
                            payload = byteArrayOf(1, 2, 3, 4),
                            method = 8,
                            uncompSizeOverride = 2L * 1024L * 1024L * 1024L + 1L
                        )
                    )
                )
            )
        }
        val over2GbEx = assertThrows(ZipSecurityException::class.java) {
            ZipAligner.validateArchive(over2GbApk)
        }
        assertEquals(SecurityViolation.ARCHIVE_OVER_2GB, over2GbEx.violation)

        val zipBombApk = tempFolder.newFile("zip_bomb.apk").apply {
            writeBytes(
                buildSyntheticZip(
                    entries = listOf(
                        RawZipEntrySpec(
                            name = "assets/bomb.bin",
                            payload = ByteArray(100),
                            method = 8,
                            compSizeOverride = 100L,
                            uncompSizeOverride = 15L * 1024L * 1024L
                        )
                    )
                )
            )
        }
        val bombEx = assertThrows(ZipSecurityException::class.java) {
            ZipAligner.validateArchive(zipBombApk)
        }
        assertEquals(SecurityViolation.ZIP_BOMB_RATIO, bombEx.violation)

        val missingApk = File(tempFolder.root, "does_not_exist.apk")
        assertThrows(InvalidArchiveException::class.java) {
            ZipAligner.validateArchive(missingApk)
        }

        val dirAsApk = tempFolder.newFolder("dir_not_file")
        assertThrows(InvalidArchiveException::class.java) {
            ZipAligner.validateArchive(dirAsApk)
        }

        val tinyApk = tempFolder.newFile("tiny.apk").apply { writeBytes(ByteArray(21)) }
        assertThrows(InvalidArchiveException::class.java) {
            ZipAligner.validateArchive(tinyApk)
        }

        val validBytes = buildSyntheticZip(listOf(RawZipEntrySpec("classes.dex", ByteArray(64))))
        val truncatedApk = tempFolder.newFile("truncated.apk").apply {
            writeBytes(validBytes.copyOf(validBytes.size - 10))
        }
        assertThrows(InvalidArchiveException::class.java) {
            ZipAligner.validateArchive(truncatedApk)
        }

        val badLfhBytes = validBytes.copyOf().apply {
            this[0] = 0x00
        }
        val badLfhApk = tempFolder.newFile("bad_lfh.apk").apply { writeBytes(badLfhBytes) }
        assertThrows(InvalidArchiveException::class.java) {
            ZipAligner.validateArchive(badLfhApk)
        }
    }

    @Test
    fun rewriteAndAlignMatchesApkVectorsAndRemainsIdempotent() {
        val repoRoot = resolveRepoRoot()
        val expectedApk = JSONObject(
            File(repoRoot, "tests/vectors/apk/expected_apk.json").readText(Charsets.UTF_8)
        )

        val unalignedApk = File(repoRoot, "tests/vectors/apk/minimal_4k_unaligned.apk")
        val unalignedCheck = ZipAligner.verifyAlignment(unalignedApk)
        assertFalse(unalignedCheck.aligned)
        assertFalse(unalignedCheck.cd4KbAligned)
        assertTrue("AndroidManifest.xml" in unalignedCheck.unalignedEntries)
        assertTrue("classes.dex" in unalignedCheck.unalignedEntries)

        val referenceRevivedApk = File(repoRoot, "tests/vectors/apk/minimal_4k_revived_aligned.apk")
        val refCheck: AlignmentCheckResult = ZipAligner.verifyAlignment(referenceRevivedApk)
        val expRevived = expectedApk.getJSONObject("minimal_4k_revived_aligned")
        assertEquals(expRevived.getBoolean("aligned"), refCheck.aligned)
        assertEquals(expRevived.getBoolean("cd_aligned_4k"), refCheck.cd4KbAligned)
        assertEquals(5, refCheck.entriesChecked)
        assertTrue(refCheck.unalignedEntries.isEmpty())

        val shimBytes = File(repoRoot, "apkrevive-android/app/src/main/assets/shim.dex").readBytes()
        val expectedPatchedManifest =
            File(repoRoot, "tests/vectors/axml/legacy_apache_nonresize_patched.bin").readBytes()
        val expectedArm64So = File(repoRoot, "tests/vectors/elf/arm64_compat_4k.so").readBytes()
        val expectedDummyDex = File(repoRoot, "tests/vectors/dex/dummy_classes.dex").readBytes()

        val outputApk = File(tempFolder.root, "revived_out.apk")
        val progressValues = mutableListOf<Float>()
        var sawShimFirstPass: Boolean? = null

        ZipAligner.rewriteAndAlign(
            inputApk = unalignedApk,
            outputApk = outputApk,
            manifestTransform = { rawManifest ->
                AxmlPatcher.patchManifest(rawManifest, APACHE_VECTOR_OPTIONS)
            },
            extraDexProvider = { existingEntries, anyExistingDexHasShim ->
                sawShimFirstPass = anyExistingDexHasShim
                if (anyExistingDexHasShim) {
                    null
                } else {
                    val dexNames = DexSurgeon.scanDexEntries(existingEntries)
                    DexSurgeon.nextMultidexName(dexNames) to shimBytes
                }
            },
            pageAlign64Bit = 16384,
            onProgress = { p -> progressValues.add(p) }
        )

        assertEquals(false, sawShimFirstPass)
        assertTrue(progressValues.isNotEmpty())
        assertEquals(1f, progressValues.last(), 0.0001f)
        for (i in 1 until progressValues.size) {
            assertTrue(progressValues[i] >= progressValues[i - 1])
        }

        val check = ZipAligner.verifyAlignment(outputApk)
        assertTrue(check.aligned)
        assertTrue(check.cd4KbAligned)
        assertEquals(5, check.entriesChecked)
        assertTrue(check.unalignedEntries.isEmpty())

        val offsets = readEntryDataOffsets(outputApk)
        assertEquals(
            setOf(
                "AndroidManifest.xml",
                "classes.dex",
                "resources.arsc",
                "lib/arm64-v8a/libtest.so",
                "classes2.dex"
            ),
            offsets.keys
        )
        for ((name, pair) in offsets) {
            val (method, dataOffset) = pair
            assertEquals("Expected STORED for $name", 0, method)
            val req = if (name.endsWith(".so") || name == "resources.arsc") 16384L else 4L
            assertEquals("Misaligned $name at $dataOffset", 0L, dataOffset % req)
        }

        val expectedArsc = ZipFile(unalignedApk).use { zf ->
            zf.getInputStream(zf.getEntry("resources.arsc")).readBytes()
        }
        ZipFile(outputApk).use { zf ->
            assertArrayEquals(
                expectedPatchedManifest,
                zf.getInputStream(zf.getEntry("AndroidManifest.xml")).readBytes()
            )
            assertArrayEquals(
                expectedDummyDex,
                zf.getInputStream(zf.getEntry("classes.dex")).readBytes()
            )
            assertArrayEquals(
                expectedArsc,
                zf.getInputStream(zf.getEntry("resources.arsc")).readBytes()
            )
            assertArrayEquals(
                expectedArm64So,
                zf.getInputStream(zf.getEntry("lib/arm64-v8a/libtest.so")).readBytes()
            )
            assertArrayEquals(
                shimBytes,
                zf.getInputStream(zf.getEntry("classes2.dex")).readBytes()
            )
        }

        val elfSummary = ElfAuditor.auditApk(outputApk)
        assertEquals(Elf16kStatus.COMPAT_ONLY, elfSummary.elf16kbStatus)
        assertEquals(4096L, elfSummary.minAlign64Bit)
        assertFalse(elfSummary.hasInvalidLayout)

        val secondPassOut = File(tempFolder.root, "revived_second_pass.apk")
        var sawShimSecondPass: Boolean? = null
        var existingSeenSecondPass: Set<String>? = null
        ZipAligner.rewriteAndAlign(
            inputApk = outputApk,
            outputApk = secondPassOut,
            manifestTransform = { rawManifest ->
                AxmlPatcher.patchManifest(rawManifest, APACHE_VECTOR_OPTIONS)
            },
            extraDexProvider = { existingEntries, anyExistingDexHasShim ->
                existingSeenSecondPass = existingEntries
                sawShimSecondPass = anyExistingDexHasShim
                if (anyExistingDexHasShim) null else "classes3.dex" to shimBytes
            }
        )

        assertEquals(true, sawShimSecondPass)
        assertNotNull(existingSeenSecondPass)
        assertFalse("classes3.dex" in existingSeenSecondPass!!)
        val secondCheck = ZipAligner.verifyAlignment(secondPassOut)
        assertTrue(secondCheck.aligned)
        assertTrue(secondCheck.cd4KbAligned)
        assertEquals(5, secondCheck.entriesChecked)
    }

    @Test
    fun rewriteAndAlignStripsSignaturesHandlesDataDescriptorsZlibFallbackAndExtras() {
        val repoRoot = resolveRepoRoot()
        val manifestRaw = File(repoRoot, "tests/vectors/axml/legacy_target22_basic.bin").readBytes()
        val manifestPatched = File(repoRoot, "tests/vectors/axml/legacy_target22_bumped24_patched.bin").readBytes()
        val arm64So = File(repoRoot, "tests/vectors/elf/arm64_compat_4k.so").readBytes()
        val dummyDex = File(repoRoot, "tests/vectors/dex/dummy_classes.dex").readBytes()
        val shimDex = File(repoRoot, "apkrevive-android/app/src/main/assets/shim.dex").readBytes()

        val streamedApk = File(tempFolder.root, "streamed_signed.apk")
        val nonSeekableWrap = object : FilterOutputStream(streamedApk.outputStream()) {}
        ZipOutputStream(nonSeekableWrap).use { zos ->
            fun putDeflated(name: String, bytes: ByteArray) {
                zos.putNextEntry(ZipEntry(name).apply { method = ZipEntry.DEFLATED })
                zos.write(bytes)
                zos.closeEntry()
            }
            putDeflated("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n".toByteArray())
            putDeflated("META-INF/CERT.SF", "Signature-Version: 1.0\n".toByteArray())
            putDeflated("META-INF/CERT.RSA", byteArrayOf(1, 2, 3, 4))
            putDeflated("META-INF/old.dsa", byteArrayOf(5, 6))
            putDeflated("META-INF/key.Ec", byteArrayOf(7, 8))
            putDeflated("META-INF/services/keep.txt", "keep-me".toByteArray())
            putDeflated("AndroidManifest.xml", manifestRaw)
            putDeflated("classes.dex", dummyDex)
            putDeflated("assets/data_desc.txt", "descriptor-survives-payload".repeat(20).toByteArray())
        }

        val rawStreamedBytes = streamedApk.readBytes()
        val customExtra = ByteBuffer.allocate(9).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x7075)
            putShort(5)
            put("extra".toByteArray(Charsets.US_ASCII))
        }.array()
        val staleAlignExtra = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0xD935.toShort())
            putShort(4)
            putInt(0)
        }.array()

        val zlibSoApk = File(tempFolder.root, "zlib_and_extra.apk")
        zlibSoApk.writeBytes(
            buildSyntheticZip(
                entries = listOf(
                    RawZipEntrySpec(
                        name = "META-INF/MANIFEST.MF",
                        payload = "sig".toByteArray(),
                        method = 0
                    ),
                    RawZipEntrySpec(
                        name = "META-INF/KEY.RSA",
                        payload = "rsa".toByteArray(),
                        method = 0
                    ),
                    RawZipEntrySpec(
                        name = "META-INF/keep.txt",
                        payload = "kept".toByteArray(),
                        method = 8
                    ),
                    RawZipEntrySpec(
                        name = "AndroidManifest.xml",
                        payload = manifestRaw,
                        method = 8
                    ),
                    RawZipEntrySpec(
                        name = "classes.dex",
                        payload = dummyDex,
                        method = 8
                    ),
                    RawZipEntrySpec(
                        name = "lib/arm64-v8a/libzlib.so",
                        payload = arm64So,
                        method = 8,
                        extra = customExtra + staleAlignExtra,
                        precompressedBytes = zlibDeflate(arm64So)
                    )
                ),
                comment = "apkrevive-comment".toByteArray(Charsets.US_ASCII)
            )
        )

        val out1 = File(tempFolder.root, "streamed_out.apk")
        ZipAligner.rewriteAndAlign(
            inputApk = streamedApk,
            outputApk = out1,
            manifestTransform = { manifestPatched },
            extraDexProvider = { existing, hasShim ->
                assertFalse("META-INF/MANIFEST.MF" in existing)
                assertFalse("META-INF/CERT.SF" in existing)
                assertFalse("META-INF/CERT.RSA" in existing)
                assertFalse("META-INF/old.dsa" in existing)
                assertFalse("META-INF/key.Ec" in existing)
                assertTrue("META-INF/services/keep.txt" in existing)
                assertFalse(hasShim)
                "classes2.dex" to shimDex
            }
        )
        assertTrue(rawStreamedBytes.isNotEmpty())
        val check1 = ZipAligner.verifyAlignment(out1)
        assertTrue(check1.aligned)
        assertTrue(check1.cd4KbAligned)
        ZipFile(out1).use { zf ->
            assertEquals(null, zf.getEntry("META-INF/MANIFEST.MF"))
            assertEquals(null, zf.getEntry("META-INF/CERT.SF"))
            assertEquals(null, zf.getEntry("META-INF/CERT.RSA"))
            assertEquals(null, zf.getEntry("META-INF/old.dsa"))
            assertEquals(null, zf.getEntry("META-INF/key.Ec"))
            assertArrayEquals(
                "keep-me".toByteArray(),
                zf.getInputStream(zf.getEntry("META-INF/services/keep.txt")).readBytes()
            )
            assertArrayEquals(
                manifestPatched,
                zf.getInputStream(zf.getEntry("AndroidManifest.xml")).readBytes()
            )
            assertEquals(ZipEntry.DEFLATED, zf.getEntry("AndroidManifest.xml").method)
            assertArrayEquals(
                "descriptor-survives-payload".repeat(20).toByteArray(),
                zf.getInputStream(zf.getEntry("assets/data_desc.txt")).readBytes()
            )
        }

        val out2 = File(tempFolder.root, "zlib_out.apk")
        ZipAligner.rewriteAndAlign(
            inputApk = zlibSoApk,
            outputApk = out2,
            manifestTransform = { manifestPatched },
            extraDexProvider = { _, _ -> null }
        )
        val check2 = ZipAligner.verifyAlignment(out2)
        assertTrue(check2.aligned)
        assertTrue(check2.cd4KbAligned)
        ZipFile(out2).use { zf ->
            assertEquals("apkrevive-comment", zf.comment)
            assertEquals(null, zf.getEntry("META-INF/MANIFEST.MF"))
            assertEquals(null, zf.getEntry("META-INF/KEY.RSA"))
            assertArrayEquals(
                arm64So,
                zf.getInputStream(zf.getEntry("lib/arm64-v8a/libzlib.so")).readBytes()
            )
            assertEquals(ZipEntry.STORED, zf.getEntry("lib/arm64-v8a/libzlib.so").method)
            val lfhExtra = zf.getEntry("lib/arm64-v8a/libzlib.so").extra
            assertEquals(null, lfhExtra)
        }

        val out2Offsets = readEntryDataOffsets(out2)
        val zlibDataOffset = out2Offsets.getValue("lib/arm64-v8a/libzlib.so").second
        assertEquals(0L, zlibDataOffset % 16384L)

        val lfhExtraBytes = FileChannel.open(out2.toPath(), StandardOpenOption.READ).use { ch ->
            val eocdTail = ByteArray(minOf(ch.size(), 65557L).toInt())
            ch.read(ByteBuffer.wrap(eocdTail), ch.size() - eocdTail.size)
            val tailBb = ByteBuffer.wrap(eocdTail).order(ByteOrder.LITTLE_ENDIAN)
            var cdOff = -1L
            for (i in eocdTail.size - 22 downTo 0) {
                if (eocdTail[i] == 0x50.toByte() && eocdTail[i + 1] == 0x4B.toByte() &&
                    eocdTail[i + 2] == 0x05.toByte() && eocdTail[i + 3] == 0x06.toByte()
                ) {
                    cdOff = tailBb.getInt(i + 16).toLong() and 0xFFFF_FFFFL
                    break
                }
            }
            val cdHdr = ByteArray(46)
            var cursor = cdOff
            var targetLfhOff = -1L
            while (cursor < ch.size()) {
                ch.read(ByteBuffer.wrap(cdHdr), cursor)
                val bb = ByteBuffer.wrap(cdHdr).order(ByteOrder.LITTLE_ENDIAN)
                if (bb.getInt(0) != 0x02014B50) break
                val fnLen = bb.getShort(28).toInt() and 0xFFFF
                val efLen = bb.getShort(30).toInt() and 0xFFFF
                val commLen = bb.getShort(32).toInt() and 0xFFFF
                val nameBytes = ByteArray(fnLen)
                ch.read(ByteBuffer.wrap(nameBytes), cursor + 46L)
                if (String(nameBytes, Charsets.UTF_8) == "lib/arm64-v8a/libzlib.so") {
                    targetLfhOff = bb.getInt(42).toLong() and 0xFFFF_FFFFL
                    break
                }
                cursor += 46L + fnLen + efLen + commLen
            }
            assertTrue("Expected LFH offset for libzlib.so", targetLfhOff >= 0L)
            val lfhHdr = ByteArray(30)
            ch.read(ByteBuffer.wrap(lfhHdr), targetLfhOff)
            val lfhBb = ByteBuffer.wrap(lfhHdr).order(ByteOrder.LITTLE_ENDIAN)
            val fnLen = lfhBb.getShort(26).toInt() and 0xFFFF
            val efLen = lfhBb.getShort(28).toInt() and 0xFFFF
            ByteArray(efLen).also { extraBuf ->
                ch.read(ByteBuffer.wrap(extraBuf), targetLfhOff + 30L + fnLen)
            }
        }
        assertTrue("Expected custom non-0xD935 extra field preserved in LFH", lfhExtraBytes.size >= customExtra.size)
        assertArrayEquals(customExtra, lfhExtraBytes.copyOfRange(0, customExtra.size))
        if (lfhExtraBytes.size > customExtra.size) {
            val tag = (lfhExtraBytes[customExtra.size].toInt() and 0xFF) or
                ((lfhExtraBytes[customExtra.size + 1].toInt() and 0xFF) shl 8)
            val len = (lfhExtraBytes[customExtra.size + 2].toInt() and 0xFF) or
                ((lfhExtraBytes[customExtra.size + 3].toInt() and 0xFF) shl 8)
            assertEquals(0xD935, tag)
            assertEquals(lfhExtraBytes.size, customExtra.size + 4 + len)
        }

        val deflatedShimApk = File(tempFolder.root, "deflated_shim.apk").apply {
            writeBytes(
                buildSyntheticZip(
                    entries = listOf(
                        RawZipEntrySpec("AndroidManifest.xml", manifestRaw, method = 8),
                        RawZipEntrySpec("classes.dex", dummyDex, method = 8),
                        RawZipEntrySpec("classes2.dex", shimDex, method = 8)
                    )
                )
            )
        }
        val deflatedShimOut = File(tempFolder.root, "deflated_shim_out.apk")
        var sawDeflatedShim: Boolean? = null
        ZipAligner.rewriteAndAlign(
            inputApk = deflatedShimApk,
            outputApk = deflatedShimOut,
            manifestTransform = { manifestPatched },
            extraDexProvider = { _, hasShim ->
                sawDeflatedShim = hasShim
                if (hasShim) null else "classes3.dex" to shimDex
            }
        )
        assertEquals(true, sawDeflatedShim)
        assertTrue(ZipAligner.verifyAlignment(deflatedShimOut).let { it.aligned && it.cd4KbAligned })
    }

    @Test
    fun streamingLargeArchiveRunsStrictlyInside64MbHeap() {
        val javaBin = File(
            System.getProperty("java.home"),
            "bin/java" + if (System.getProperty("os.name").lowercase().contains("win")) ".exe" else ""
        )
        assertTrue("Expected java binary at ${javaBin.absolutePath}", javaBin.isFile)

        val cpEntries = linkedSetOf<String>()
        System.getProperty("java.class.path")
            .split(File.pathSeparator)
            .filter { it.isNotBlank() }
            .forEach { cpEntries.add(it) }
        listOf<Class<*>>(ZipAligner::class.java, ZipAlignerTest::class.java, Unit::class.java).forEach { cls ->
            cls.protectionDomain?.codeSource?.location?.toURI()?.let { uri ->
                cpEntries.add(File(uri).absolutePath)
            }
        }
        val runtimeCp = cpEntries.joinToString(File.pathSeparator)

        val process = ProcessBuilder(
            javaBin.absolutePath,
            "-Xmx64m",
            "-cp",
            runtimeCp,
            ZipAlignerStreamingRunner::class.java.name
        ).redirectErrorStream(true).start()

        val output = process.inputStream.bufferedReader(Charsets.UTF_8).readText()
        val finished = process.waitFor(120, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
        }
        assertTrue("Child JVM timed out:\n$output", finished)
        println(output.trim())
        assertEquals("Child JVM failed under -Xmx64m:\n$output", 0, process.exitValue())
        assertTrue("Missing streaming receipt in child output:\n$output", "STREAMING_OK" in output)
    }
}

object ZipAlignerStreamingRunner {
    @JvmStatic
    fun main(args: Array<String>) {
        val workDir = Files.createTempDirectory("zipaligner_64m_").toFile()
        try {
            val inputApk = File(workDir, "large_input.apk")
            val outputApk = File(workDir, "large_aligned.apk")

            val manifestBytes = ByteArray(1024) { idx -> (idx and 0xFF).toByte() }
            val dexBytes = "dex\n035\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(256)
            val arscBytes = ByteArray(256 * 1024) { idx -> ((idx * 17) and 0xFF).toByte() }

            val chunk = ByteArray(64 * 1024)
            var state = 0x12345678
            fun fillChunk(buf: ByteArray) {
                var i = 0
                while (i + 4 <= buf.size) {
                    state = state xor (state shl 13)
                    state = state xor (state ushr 17)
                    state = state xor (state shl 5)
                    buf[i] = (state and 0xFF).toByte()
                    buf[i + 1] = ((state ushr 8) and 0xFF).toByte()
                    buf[i + 2] = ((state ushr 16) and 0xFF).toByte()
                    buf[i + 3] = ((state ushr 24) and 0xFF).toByte()
                    i += 4
                }
            }

            ZipOutputStream(inputApk.outputStream().buffered(64 * 1024)).use { zos ->
                zos.setLevel(1)

                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write(manifestBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("resources.arsc"))
                zos.write(arscBytes)
                zos.closeEntry()

                val bigSoSize = 32L * 1024L * 1024L
                zos.putNextEntry(ZipEntry("lib/arm64-v8a/libbig.so"))
                var writtenSo = 0L
                while (writtenSo < bigSoSize) {
                    fillChunk(chunk)
                    if (writtenSo == 0L) {
                        chunk[0] = 0x7F
                        chunk[1] = 'E'.code.toByte()
                        chunk[2] = 'L'.code.toByte()
                        chunk[3] = 'F'.code.toByte()
                    }
                    val toWrite = minOf(chunk.size.toLong(), bigSoSize - writtenSo).toInt()
                    zos.write(chunk, 0, toWrite)
                    writtenSo += toWrite
                }
                zos.closeEntry()

                val largeAssetSize = 102L * 1024L * 1024L
                val assetEntry = ZipEntry("assets/large_blob.bin").apply {
                    method = ZipEntry.STORED
                    size = largeAssetSize
                    compressedSize = largeAssetSize
                }
                val assetCrc = CRC32()
                var seedBackup = state
                var crcPos = 0L
                while (crcPos < largeAssetSize) {
                    fillChunk(chunk)
                    val n = minOf(chunk.size.toLong(), largeAssetSize - crcPos).toInt()
                    assetCrc.update(chunk, 0, n)
                    crcPos += n
                }
                assetEntry.crc = assetCrc.value
                zos.putNextEntry(assetEntry)
                state = seedBackup
                var writtenAsset = 0L
                while (writtenAsset < largeAssetSize) {
                    fillChunk(chunk)
                    val n = minOf(chunk.size.toLong(), largeAssetSize - writtenAsset).toInt()
                    zos.write(chunk, 0, n)
                    writtenAsset += n
                }
                zos.closeEntry()
            }

            check(inputApk.length() > 128L * 1024L * 1024L) {
                "Expected input APK > 128 MB, got ${inputApk.length()}"
            }

            ZipAligner.rewriteAndAlign(
                inputApk = inputApk,
                outputApk = outputApk,
                manifestTransform = { it },
                extraDexProvider = { _, _ -> null }
            )

            check(outputApk.length() > 128L * 1024L * 1024L) {
                "Expected output APK > 128 MB, got ${outputApk.length()}"
            }

            val verified = ZipAligner.verifyAlignment(outputApk)
            check(verified.aligned && verified.cd4KbAligned) {
                "Expected aligned and 4KB CD aligned, got $verified"
            }
            check(verified.entriesChecked == 5) {
                "Expected 5 entries checked, got ${verified.entriesChecked}"
            }
            val maxHeapMb = Runtime.getRuntime().maxMemory() / (1024L * 1024L)
            check(maxHeapMb <= 64L) { "Expected max heap <= 64 MiB, got $maxHeapMb MiB" }
            println(
                "STREAMING_OK inputBytes=${inputApk.length()} outputBytes=${outputApk.length()} " +
                    "entriesChecked=${verified.entriesChecked} aligned=${verified.aligned} " +
                    "cd4KbAligned=${verified.cd4KbAligned} maxHeapMb=$maxHeapMb"
            )
        } finally {
            workDir.deleteRecursively()
        }
    }
}
