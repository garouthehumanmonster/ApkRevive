package com.apkrevive

import com.apkrevive.patcher.AxmlAttribute
import com.apkrevive.patcher.AxmlManifestSummary
import com.apkrevive.patcher.AxmlNode
import com.apkrevive.patcher.AxmlPatchOptions
import com.apkrevive.patcher.AxmlPatcher
import com.apkrevive.patcher.InvalidManifestException
import com.apkrevive.patcher.UnsupportedAxmlChunkException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

class AxmlPatcherTest {

    private companion object {
        const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
        const val TYPE_STRING = 0x03
        const val TYPE_FLOAT = 0x04
        const val TYPE_INT_DEC = 0x10
        const val TYPE_INT_BOOL = 0x12

        const val RID_NAME = 0x01010003
        const val RID_LABEL = 0x01010001
        const val RID_HAS_CODE = 0x0101000C
        const val RID_EXPORTED = 0x01010010
        const val RID_VALUE = 0x01010024
        const val RID_MIN_SDK = 0x0101020C
        const val RID_TARGET_SDK = 0x01010270
        const val RID_MAX_ASPECT_RATIO = 0x01010526
        const val RID_IS_SPLIT_REQUIRED = 0x01010591
        const val RID_PAGE_SIZE_COMPAT = 0x0101062B
        const val RID_REQUIRED_SPLIT_TYPES = 0x0101064D
        const val RID_SPLIT_TYPES = 0x0101064E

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

        val TARGET22_VECTOR_OPTIONS = AxmlPatchOptions(
            bumpTargetSdk = 24,
            injectApacheHttp = true,
            pageSizeCompat = true,
            expandAspectRatio = false,
            requestLegacyExternalStorage = true,
            usesCleartextTraffic = true,
            forceHasCode = false,
            enforceExportedOnIntentFilter = true,
            stripSplitLocks = true,
            injectShim = false,
            enable60Hz = false,
            enableCutout = false
        )
    }

    private fun resolveRepoRoot(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                if (File(dir, "tests/vectors/axml/expected_axml.json").isFile) {
                    return dir!!
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate tests/vectors/axml/expected_axml.json from ${File(".").absolutePath}")
    }

    private fun readAxmlVector(fileName: String): ByteArray =
        File(resolveRepoRoot(), "tests/vectors/axml/$fileName").readBytes()

    private fun loadExpectedAxmlJson(): JSONObject =
        JSONObject(File(resolveRepoRoot(), "tests/vectors/axml/expected_axml.json").readText(Charsets.UTF_8))

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun findAttr(node: AxmlNode, name: String): AxmlAttribute? =
        node.attributes.firstOrNull { it.name == name || it.name.substringAfterLast(':') == name }

    private fun findChild(
        node: AxmlNode,
        tag: String,
        attrName: String? = null,
        attrValue: String? = null
    ): AxmlNode? {
        for (child in node.children) {
            val tagMatches = child.tag == tag || child.tag.substringAfterLast(':') == tag
            if (!tagMatches) continue
            if (attrName == null) return child
            val attr = findAttr(child, attrName)
            if (attr != null && attr.rawValue == attrValue) {
                return child
            }
        }
        return null
    }

    private fun assertResourceIdsAscending(node: AxmlNode, context: String) {
        val resourceIds = node.attributes.map { it.resourceId }
        val positiveIds = resourceIds.filter { it > 0 }
        assertEquals(
            "[$context] <${node.tag}> resourceIds must be ascending",
            positiveIds.sorted(),
            positiveIds
        )
        assertEquals(
            "[$context] <${node.tag}> resourceIds must be distinct",
            positiveIds.distinct(),
            positiveIds
        )
        assertTrue(
            "[$context] <${node.tag}> zero resourceIds must follow positive resourceIds",
            resourceIds.dropWhile { it > 0 }.all { it == 0 }
        )
        for (child in node.children) {
            assertResourceIdsAscending(child, context)
        }
    }

    private fun assertSummaryMatchesExpected(
        vectorKey: String,
        summary: AxmlManifestSummary,
        expected: JSONObject,
        expectedCleartext: Boolean?,
        expectedLegacyStorage: Boolean,
        expectedCutout: Boolean = false
    ) {
        assertEquals("[$vectorKey] packageName", expected.getString("package_name"), summary.packageName)
        assertEquals("[$vectorKey] minSdk", expected.getInt("min_sdk"), summary.minSdk)
        assertEquals("[$vectorKey] targetSdk", expected.getInt("target_sdk"), summary.targetSdk)
        assertEquals("[$vectorKey] versionCode", 1L, summary.versionCode)
        assertEquals("[$vectorKey] hasCode", expected.getBoolean("has_code"), summary.hasCode)
        assertEquals(
            "[$vectorKey] usesApacheHttpDecl",
            expected.getBoolean("uses_apache_http_decl"),
            summary.usesApacheHttpDecl
        )
        val expectedNonResizeable =
            !expected.isNull("resizeable_activity") && !expected.getBoolean("resizeable_activity")
        assertEquals("[$vectorKey] isNonResizeable", expectedNonResizeable, summary.isNonResizeable)
        val expectedPageSizeCompat =
            !expected.isNull("page_size_compat") && expected.getInt("page_size_compat") == 32
        assertEquals("[$vectorKey] hasPageSizeCompat", expectedPageSizeCompat, summary.hasPageSizeCompat)
        assertEquals("[$vectorKey] has60HzMetaFlag", expected.getBoolean("has_60hz_meta"), summary.has60HzMetaFlag)
        assertEquals("[$vectorKey] hasCutoutMetaFlag", expectedCutout, summary.hasCutoutMetaFlag)
        assertEquals("[$vectorKey] usesCleartextTraffic", expectedCleartext, summary.usesCleartextTraffic)
        assertEquals(
            "[$vectorKey] hasRequestLegacyExternalStorage",
            expectedLegacyStorage,
            summary.hasRequestLegacyExternalStorage
        )
        assertEquals("[$vectorKey] permissions", emptyList<String>(), summary.permissions)
    }

    private fun buildSyntheticUtf16Axml(): ByteArray {
        val strings = listOf(
            "android",
            ANDROID_NS,
            "minSdkVersion",
            "targetSdkVersion",
            "label",
            "hasCode",
            "manifest",
            "package",
            "com.example.utf16",
            "uses-sdk",
            "application",
            "App-\u4e16\u754c"
        )
        val resourceIds = intArrayOf(
            0, 0, RID_MIN_SDK, RID_TARGET_SDK, RID_LABEL, RID_HAS_CODE,
            0, 0, 0, 0, 0, 0
        )

        val spDataStream = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((index, value) in strings.withIndex()) {
            offsets[index] = spDataStream.size()
            val utf16 = value.toByteArray(Charsets.UTF_16LE)
            val lenBuf = ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN)
            lenBuf.putShort(value.length.toShort())
            spDataStream.write(lenBuf.array())
            spDataStream.write(utf16)
            spDataStream.write(byteArrayOf(0, 0))
        }
        while (spDataStream.size() % 4 != 0) {
            spDataStream.write(0)
        }
        val spData = spDataStream.toByteArray()
        val strStart = 28 + offsets.size * 4
        val spSize = strStart + spData.size

        val spChunk = ByteBuffer.allocate(spSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0001)
            putShort(28)
            putInt(spSize)
            putInt(strings.size)
            putInt(0)
            putInt(0x0000)
            putInt(strStart)
            putInt(0)
            offsets.forEach { putInt(it) }
            put(spData)
        }.array()

        val rmSize = 8 + resourceIds.size * 4
        val rmChunk = ByteBuffer.allocate(rmSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0180)
            putShort(8)
            putInt(rmSize)
            resourceIds.forEach { putInt(it) }
        }.array()

        fun nsChunk(type: Int, prefixIdx: Int, uriIdx: Int): ByteArray =
            ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(type.toShort())
                putShort(16)
                putInt(24)
                putInt(1)
                putInt(-1)
                putInt(prefixIdx)
                putInt(uriIdx)
            }.array()

        fun startElem(line: Int, nameIdx: Int, attrs: List<IntArray>): ByteArray {
            val size = 36 + attrs.size * 20
            return ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0x0102)
                putShort(16)
                putInt(size)
                putInt(line)
                putInt(-1)
                putInt(-1)
                putInt(nameIdx)
                putShort(20)
                putShort(20)
                putShort(attrs.size.toShort())
                putShort(0)
                putShort(0)
                putShort(0)
                for (a in attrs) {
                    putInt(a[0])
                    putInt(a[1])
                    putInt(a[2])
                    putShort(8)
                    put(0)
                    put(a[3].toByte())
                    putInt(a[4])
                }
            }.array()
        }

        fun endElem(line: Int, nameIdx: Int): ByteArray =
            ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0x0103)
                putShort(16)
                putInt(24)
                putInt(line)
                putInt(-1)
                putInt(-1)
                putInt(nameIdx)
            }.array()

        val bodyStream = ByteArrayOutputStream().apply {
            write(nsChunk(0x0100, 0, 1))
            write(startElem(1, 6, listOf(intArrayOf(-1, 7, 8, TYPE_STRING, 8))))
            write(
                startElem(
                    2,
                    9,
                    listOf(
                        intArrayOf(1, 2, -1, TYPE_INT_DEC, 14),
                        intArrayOf(1, 3, -1, TYPE_INT_DEC, 22)
                    )
                )
            )
            write(endElem(2, 9))
            write(
                startElem(
                    3,
                    10,
                    listOf(
                        intArrayOf(1, 4, 11, TYPE_STRING, 11),
                        intArrayOf(1, 5, -1, TYPE_INT_BOOL, -1)
                    )
                )
            )
            write(endElem(3, 10))
            write(endElem(1, 6))
            write(nsChunk(0x0101, 0, 1))
        }
        val body = bodyStream.toByteArray()
        val totalSize = 8 + spChunk.size + rmChunk.size + body.size
        return ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0003)
            putShort(8)
            putInt(totalSize)
            put(spChunk)
            put(rmChunk)
            put(body)
        }.array()
    }

    @Test
    fun inspectMatchesVectorManifestSummaries() {
        val expected = loadExpectedAxmlJson()

        assertSummaryMatchesExpected(
            vectorKey = "legacy_apache_nonresize",
            summary = AxmlPatcher.inspect(readAxmlVector("legacy_apache_nonresize.bin")),
            expected = expected.getJSONObject("legacy_apache_nonresize"),
            expectedCleartext = false,
            expectedLegacyStorage = false
        )
        assertSummaryMatchesExpected(
            vectorKey = "legacy_apache_nonresize_patched",
            summary = AxmlPatcher.inspect(readAxmlVector("legacy_apache_nonresize_patched.bin")),
            expected = expected.getJSONObject("legacy_apache_nonresize_patched"),
            expectedCleartext = true,
            expectedLegacyStorage = true,
            expectedCutout = true
        )
        assertSummaryMatchesExpected(
            vectorKey = "legacy_target22_basic",
            summary = AxmlPatcher.inspect(readAxmlVector("legacy_target22_basic.bin")),
            expected = expected.getJSONObject("legacy_target22_basic"),
            expectedCleartext = null,
            expectedLegacyStorage = false
        )
        assertSummaryMatchesExpected(
            vectorKey = "legacy_target22_bumped24_patched",
            summary = AxmlPatcher.inspect(readAxmlVector("legacy_target22_bumped24_patched.bin")),
            expected = expected.getJSONObject("legacy_target22_bumped24_patched"),
            expectedCleartext = true,
            expectedLegacyStorage = true
        )
    }

    @Test
    fun patchManifestMatchesPythonBytesBitForBit() {
        val expected = loadExpectedAxmlJson()

        val rawApache = readAxmlVector("legacy_apache_nonresize.bin")
        val expectedApacheBytes = readAxmlVector("legacy_apache_nonresize_patched.bin")
        val expectedApacheMeta = expected.getJSONObject("legacy_apache_nonresize_patched")
        val actualApache = AxmlPatcher.patchManifest(rawApache, APACHE_VECTOR_OPTIONS)

        assertEquals(expectedApacheMeta.getInt("byte_size"), actualApache.size)
        assertEquals(expectedApacheMeta.getString("sha256"), sha256Hex(actualApache))
        assertTrue(
            "Patched legacy_apache_nonresize.bin must match Python reference bytes",
            actualApache.contentEquals(expectedApacheBytes)
        )

        val rawTarget22 = readAxmlVector("legacy_target22_basic.bin")
        val expectedTarget22Bytes = readAxmlVector("legacy_target22_bumped24_patched.bin")
        val expectedTarget22Meta = expected.getJSONObject("legacy_target22_bumped24_patched")
        val actualTarget22 = AxmlPatcher.patchManifest(rawTarget22, TARGET22_VECTOR_OPTIONS)

        assertEquals(expectedTarget22Meta.getInt("byte_size"), actualTarget22.size)
        assertEquals(expectedTarget22Meta.getString("sha256"), sha256Hex(actualTarget22))
        assertTrue(
            "Patched legacy_target22_basic.bin must match Python reference bytes",
            actualTarget22.contentEquals(expectedTarget22Bytes)
        )
    }

    @Test
    fun patchManifestIsStrictlyIdempotent() {
        val rawApache = readAxmlVector("legacy_apache_nonresize.bin")
        val apachePass1 = AxmlPatcher.patchManifest(rawApache, APACHE_VECTOR_OPTIONS)
        val apachePass2 = AxmlPatcher.patchManifest(apachePass1, APACHE_VECTOR_OPTIONS)
        assertEquals(sha256Hex(apachePass1), sha256Hex(apachePass2))
        assertTrue(
            "Apache manifest patching must be strictly idempotent",
            apachePass1.contentEquals(apachePass2)
        )

        val rawTarget22 = readAxmlVector("legacy_target22_basic.bin")
        val target22Pass1 = AxmlPatcher.patchManifest(rawTarget22, TARGET22_VECTOR_OPTIONS)
        val target22Pass2 = AxmlPatcher.patchManifest(target22Pass1, TARGET22_VECTOR_OPTIONS)
        assertEquals(sha256Hex(target22Pass1), sha256Hex(target22Pass2))
        assertTrue(
            "Target 22 manifest patching must be strictly idempotent",
            target22Pass1.contentEquals(target22Pass2)
        )
    }

    @Test
    fun parseAndSerializeRoundtripPreservesSortedResourceIdsAndTypes() {
        val patchedBytes = readAxmlVector("legacy_apache_nonresize_patched.bin")
        val parsedPatched = AxmlPatcher.parse(patchedBytes)
        assertResourceIdsAscending(parsedPatched, "legacy_apache_nonresize_patched")

        val roundtrippedBytes = AxmlPatcher.serialize(parsedPatched)
        val reparsedPatched = AxmlPatcher.parse(roundtrippedBytes)
        assertResourceIdsAscending(reparsedPatched, "roundtripped_patched")

        val reparsedApp = findChild(reparsedPatched, "application")
        assertNotNull(reparsedApp)
        val pageCompatAttr = findAttr(reparsedApp!!, "pageSizeCompat")
        assertNotNull(pageCompatAttr)
        assertEquals(TYPE_INT_DEC, pageCompatAttr!!.dataType)
        assertEquals(32, pageCompatAttr.data)
        assertEquals(RID_PAGE_SIZE_COMPAT, pageCompatAttr.resourceId)

        val aspectAttr = findAttr(reparsedApp, "maxAspectRatio")
        assertNotNull(aspectAttr)
        assertEquals(TYPE_FLOAT, aspectAttr!!.dataType)
        assertEquals(0x40200000, aspectAttr.data)
        assertEquals(2.5f, java.lang.Float.intBitsToFloat(aspectAttr.data), 0.0f)
        assertEquals(RID_MAX_ASPECT_RATIO, aspectAttr.resourceId)

        val unsortedManifest = AxmlNode(
            tag = "manifest",
            attributes = mutableListOf(
                AxmlAttribute("", "package", "com.example.roundtrip", TYPE_STRING, 0, 0)
            ),
            children = mutableListOf(
                AxmlNode(
                    tag = "application",
                    attributes = mutableListOf(
                        AxmlAttribute(ANDROID_NS, "pageSizeCompat", "enabled", TYPE_INT_DEC, 32, RID_PAGE_SIZE_COMPAT),
                        AxmlAttribute(ANDROID_NS, "maxAspectRatio", "2.5", TYPE_FLOAT, 0x40200000, RID_MAX_ASPECT_RATIO),
                        AxmlAttribute(ANDROID_NS, "hasCode", "true", TYPE_INT_BOOL, -1, RID_HAS_CODE),
                        AxmlAttribute(ANDROID_NS, "name", ".App", TYPE_STRING, 0, RID_NAME),
                        AxmlAttribute("", "custom_flag", "kept", TYPE_STRING, 0, 0)
                    )
                )
            )
        )
        val serializedUnsorted = AxmlPatcher.serialize(unsortedManifest)
        val reparsedUnsorted = AxmlPatcher.parse(serializedUnsorted)
        assertResourceIdsAscending(reparsedUnsorted, "unsorted_ast_roundtrip")
        val sortedApp = findChild(reparsedUnsorted, "application")!!
        assertEquals(
            listOf(RID_NAME, RID_HAS_CODE, RID_MAX_ASPECT_RATIO, RID_PAGE_SIZE_COMPAT, 0),
            sortedApp.attributes.map { it.resourceId }
        )
        assertEquals(32, findAttr(sortedApp, "pageSizeCompat")!!.data)
        assertEquals(0x40200000, findAttr(sortedApp, "maxAspectRatio")!!.data)

        val utf16Bytes = buildSyntheticUtf16Axml()
        val utf16Summary = AxmlPatcher.inspect(utf16Bytes)
        assertEquals("com.example.utf16", utf16Summary.packageName)
        assertEquals(14, utf16Summary.minSdk)
        assertEquals(22, utf16Summary.targetSdk)
        assertTrue(utf16Summary.hasCode)

        val parsedUtf16 = AxmlPatcher.parse(utf16Bytes)
        assertResourceIdsAscending(parsedUtf16, "utf16_parsed")
        val utf16App = findChild(parsedUtf16, "application")
        assertNotNull(utf16App)
        assertEquals("App-\u4e16\u754c", findAttr(utf16App!!, "label")?.rawValue)

        val utf16Roundtrip = AxmlPatcher.parse(AxmlPatcher.serialize(parsedUtf16))
        assertResourceIdsAscending(utf16Roundtrip, "utf16_roundtrip")
        assertEquals("com.example.utf16", findAttr(utf16Roundtrip, "package")?.rawValue)
        assertEquals("App-\u4e16\u754c", findAttr(findChild(utf16Roundtrip, "application")!!, "label")?.rawValue)
    }

    @Test
    fun malformedUtf16AndInvalidInputsFailClosed() {
        val expected = loadExpectedAxmlJson().getJSONObject("malformed_utf16")
        val malformedBytes = readAxmlVector("malformed_utf16.bin")
        assertEquals(expected.getInt("byte_size"), malformedBytes.size)
        assertEquals(expected.getString("sha256"), sha256Hex(malformedBytes))

        val chunkEx = assertThrows(UnsupportedAxmlChunkException::class.java) {
            AxmlPatcher.parse(malformedBytes)
        }
        assertEquals(0x0104, chunkEx.chunkType)

        assertThrows(InvalidManifestException::class.java) {
            AxmlPatcher.parse(ByteArray(0))
        }
        assertThrows(InvalidManifestException::class.java) {
            AxmlPatcher.parse(byteArrayOf(0x03, 0x00, 0x08, 0x00))
        }
        assertThrows(InvalidManifestException::class.java) {
            AxmlPatcher.parse(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x10, 0x00, 0x00, 0x00))
        }

        val validBytes = readAxmlVector("legacy_target22_basic.bin")
        assertThrows(InvalidManifestException::class.java) {
            AxmlPatcher.parse(validBytes.copyOf(64))
        }

        val oversizedDeclared = validBytes.copyOf()
        ByteBuffer.wrap(oversizedDeclared).order(ByteOrder.LITTLE_ENDIAN).putInt(4, validBytes.size + 64)
        assertThrows(InvalidManifestException::class.java) {
            AxmlPatcher.parse(oversizedDeclared)
        }
    }

    @Test
    fun stripSplitLocksAndEnforceExported() {
        val manifest = AxmlNode(
            tag = "manifest",
            attributes = mutableListOf(
                AxmlAttribute("", "package", "com.example.splitlocked", TYPE_STRING, 0, 0),
                AxmlAttribute(ANDROID_NS, "requiredSplitTypes", "base__abi", TYPE_STRING, 0, RID_REQUIRED_SPLIT_TYPES),
                AxmlAttribute(ANDROID_NS, "splitTypes", "base__abi", TYPE_STRING, 0, RID_SPLIT_TYPES)
            ),
            children = mutableListOf(
                AxmlNode(
                    tag = "uses-sdk",
                    attributes = mutableListOf(
                        AxmlAttribute(ANDROID_NS, "minSdkVersion", "19", TYPE_INT_DEC, 19, RID_MIN_SDK),
                        AxmlAttribute(ANDROID_NS, "targetSdkVersion", "31", TYPE_INT_DEC, 31, RID_TARGET_SDK)
                    )
                ),
                AxmlNode(
                    tag = "application",
                    attributes = mutableListOf(
                        AxmlAttribute(ANDROID_NS, "hasCode", "true", TYPE_INT_BOOL, -1, RID_HAS_CODE),
                        AxmlAttribute(ANDROID_NS, "isSplitRequired", "true", TYPE_INT_BOOL, -1, RID_IS_SPLIT_REQUIRED)
                    ),
                    children = mutableListOf(
                        AxmlNode(
                            tag = "meta-data",
                            attributes = mutableListOf(
                                AxmlAttribute(ANDROID_NS, "name", "com.android.vending.splits.required", TYPE_STRING, 0, RID_NAME),
                                AxmlAttribute(ANDROID_NS, "value", "true", TYPE_INT_BOOL, -1, RID_VALUE)
                            )
                        ),
                        AxmlNode(
                            tag = "meta-data",
                            attributes = mutableListOf(
                                AxmlAttribute(ANDROID_NS, "name", "com.apkrevive.keep", TYPE_STRING, 0, RID_NAME),
                                AxmlAttribute(ANDROID_NS, "value", "keep", TYPE_STRING, 0, RID_VALUE)
                            )
                        ),
                        AxmlNode(
                            tag = "activity",
                            attributes = mutableListOf(
                                AxmlAttribute(ANDROID_NS, "name", ".MainActivity", TYPE_STRING, 0, RID_NAME)
                            ),
                            children = mutableListOf(AxmlNode(tag = "intent-filter"))
                        ),
                        AxmlNode(
                            tag = "activity",
                            attributes = mutableListOf(
                                AxmlAttribute(ANDROID_NS, "name", ".InternalActivity", TYPE_STRING, 0, RID_NAME),
                                AxmlAttribute(ANDROID_NS, "exported", "false", TYPE_INT_BOOL, 0, RID_EXPORTED)
                            ),
                            children = mutableListOf(AxmlNode(tag = "intent-filter"))
                        )
                    )
                )
            )
        )

        val rawBytes = AxmlPatcher.serialize(manifest)
        val patchedBytes = AxmlPatcher.patchManifest(
            rawBytes,
            AxmlPatchOptions(
                injectApacheHttp = false,
                stripSplitLocks = true,
                enforceExportedOnIntentFilter = true,
                injectShim = false,
                forceHasCode = false
            )
        )
        val patchedRoot = AxmlPatcher.parse(patchedBytes)
        assertResourceIdsAscending(patchedRoot, "stripSplitLocksAndEnforceExported")

        assertNull(findAttr(patchedRoot, "requiredSplitTypes"))
        assertNull(findAttr(patchedRoot, "splitTypes"))

        val app = findChild(patchedRoot, "application")
        assertNotNull(app)
        assertNull(findAttr(app!!, "isSplitRequired"))
        assertNull(findChild(app, "meta-data", "name", "com.android.vending.splits.required"))
        assertNotNull(findChild(app, "meta-data", "name", "com.apkrevive.keep"))

        val mainActivity = findChild(app, "activity", "name", ".MainActivity")
        assertNotNull(mainActivity)
        val mainExported = findAttr(mainActivity!!, "exported")
        assertNotNull("Activity with intent-filter must gain exported=true", mainExported)
        assertEquals(TYPE_INT_BOOL, mainExported!!.dataType)
        assertTrue(mainExported.data != 0)
        assertEquals(RID_EXPORTED, mainExported.resourceId)

        val internalActivity = findChild(app, "activity", "name", ".InternalActivity")
        assertNotNull(internalActivity)
        val internalExported = findAttr(internalActivity!!, "exported")
        assertNotNull(internalExported)
        assertEquals(TYPE_INT_BOOL, internalExported!!.dataType)
        assertEquals(0, internalExported.data)
    }
}
