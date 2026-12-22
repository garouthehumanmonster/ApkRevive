package com.apkrevive.patcher

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class AxmlAttribute(
    val ns: String,
    val name: String,
    val rawValue: String?,
    val dataType: Int,
    val data: Int,
    val resourceId: Int = 0
)

data class AxmlNode(
    val tag: String,
    val ns: String = "",
    val attributes: MutableList<AxmlAttribute> = mutableListOf(),
    val children: MutableList<AxmlNode> = mutableListOf()
) {
    internal var rawSourceBytes: ByteArray? = null
    internal var astSignature: NodeSignature? = null
    internal var origResourceMap: LinkedHashMap<String, Int> = linkedMapOf()
    internal var origNamespaces: MutableList<Pair<String, String>> = mutableListOf()

    internal fun treeSignature(): NodeSignature = NodeSignature(
        tag = tag,
        ns = ns,
        attributes = attributes.toList(),
        children = children.map { it.treeSignature() }
    )
}

internal data class NodeSignature(
    val tag: String,
    val ns: String,
    val attributes: List<AxmlAttribute>,
    val children: List<NodeSignature>
)

data class AxmlManifestSummary(
    val packageName: String,
    val minSdk: Int,
    val targetSdk: Int,
    val versionCode: Long,
    val hasCode: Boolean,
    val usesApacheHttpDecl: Boolean,
    val isNonResizeable: Boolean,
    val hasPageSizeCompat: Boolean,
    val usesCleartextTraffic: Boolean?,
    val hasRequestLegacyExternalStorage: Boolean,
    val has60HzMetaFlag: Boolean,
    val hasCutoutMetaFlag: Boolean,
    val permissions: List<String>
)

data class AxmlPatchOptions(
    val bumpTargetSdk: Int? = null,
    val injectApacheHttp: Boolean = false,
    val pageSizeCompat: Boolean = true,
    val expandAspectRatio: Boolean = true,
    val requestLegacyExternalStorage: Boolean = true,
    val usesCleartextTraffic: Boolean = true,
    val forceHasCode: Boolean = true,
    val enforceExportedOnIntentFilter: Boolean = true,
    val stripSplitLocks: Boolean = true,
    val injectShim: Boolean = true,
    val enable60Hz: Boolean = false,
    val enableCutout: Boolean = false,
    val enableCrashLog: Boolean = true,
    val allowAxmlContentLoss: Boolean = false
)

object AxmlPatcher {

    private const val CHUNK_XML = 0x0003
    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_RESOURCE_MAP = 0x0180
    private const val CHUNK_START_NS = 0x0100
    private const val CHUNK_END_NS = 0x0101
    private const val CHUNK_START_ELEMENT = 0x0102
    private const val CHUNK_END_ELEMENT = 0x0103

    private const val TYPE_STRING = 0x03
    private const val TYPE_FLOAT = 0x04
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOL = 0x12

    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    private const val TOOLS_NS = "http://schemas.android.com/tools"
    private const val RES_AUTO_NS = "http://schemas.android.com/apk/res-auto"
    private const val MAX_CHUNKS = 100_000

    private val NON_NAMESPACE_ATTRS = setOf("package", "split", "configForSplit", "featureSplit")
    private val SPLIT_ATTR_NAMES = setOf("isSplitRequired", "requiredSplitTypes", "splitTypes")
    private val SPLIT_META_NAMES = setOf(
        "com.android.vending.splits.required",
        "com.android.vending.splits",
        "com.android.vending.derived.apk.id"
    )
    private val COMPONENT_TAGS = setOf("activity", "activity-alias", "service", "receiver")
    private val SHIM_PROVIDER_NAMES = listOf(
        "com.apkrevive.shim.ApkReviveInitProvider",
        "com.apkrevive.runtime.ApkReviveInitProvider",
        "apkrevive.shim.ApkReviveInitProvider"
    )

    // Insertion order matches Python axml.py so serialized string pools match byte-for-byte.
    private val KNOWN_RESOURCE_IDS: LinkedHashMap<String, Int> = linkedMapOf(
        "name" to 0x01010003,
        "hasCode" to 0x0101000C,
        "value" to 0x01010024,
        "exported" to 0x01010010,
        "initOrder" to 0x0101001A,
        "authorities" to 0x01010018,
        "required" to 0x0101028E,
        "resizeableActivity" to 0x010104E1,
        "pageSizeCompat" to 0x0101062B,
        "minSdkVersion" to 0x0101020C,
        "targetSdkVersion" to 0x01010270,
        "versionCode" to 0x0101021B,
        "versionName" to 0x0101021C,
        "extractNativeLibs" to 0x010104EA,
        "isSplitRequired" to 0x01010591,
        "requiredSplitTypes" to 0x0101064D,
        "splitTypes" to 0x0101064E,
        "maxAspectRatio" to 0x01010526,
        "usesCleartextTraffic" to 0x010104EC,
        "networkSecurityConfig" to 0x01010527,
        "requestLegacyExternalStorage" to 0x01010603,
        "resource" to 0x01010025,
        "installLocation" to 0x010102B7,
        "glEsVersion" to 0x01010281,
        "maxSdkVersion" to 0x01010271,
        "icon" to 0x01010002,
        "label" to 0x01010001,
        "theme" to 0x01010000,
        "screenOrientation" to 0x0101001E,
        "configChanges" to 0x0101001F,
        "allowBackup" to 0x01010280,
        "anyDensity" to 0x0101026C,
        "compileSdkVersion" to 0x01010572,
        "compileSdkVersionCodename" to 0x01010573,
        "permission" to 0x01010006,
        "protectionLevel" to 0x01010009,
        "sharedUserLabel" to 0x0101000A,
        "sharedUserId" to 0x0101000B,
        "persistent" to 0x0101000D,
        "enabled" to 0x0101000E,
        "process" to 0x01010011,
        "taskAffinity" to 0x01010012,
        "priority" to 0x0101001C,
        "description" to 0x01010020,
        "hardwareAccelerated" to 0x010102D3,
        "largeHeap" to 0x0101035A,
        "supportsRtl" to 0x010103AF,
        "banner" to 0x010103F2,
        "directBootAware" to 0x01010505,
        "roundIcon" to 0x0101052C,
        "appComponentFactory" to 0x0101057A,
        "fullBackupOnly" to 0x01010473,
        "dataExtractionRules" to 0x010105FA
    )

    fun parse(data: ByteArray, allowContentLoss: Boolean = false): AxmlNode {
        if (data.size < 8) {
            throw InvalidManifestException("Invalid AXML: buffer too small")
        }
        val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        val chunkType = buf.getShort(0).toInt() and 0xFFFF
        val headerSize = buf.getShort(2).toInt() and 0xFFFF
        val fileSize = buf.getInt(4).toLong() and 0xFFFFFFFFL

        if (chunkType != CHUNK_XML) {
            throw InvalidManifestException("Invalid AXML magic chunk: 0x%04x".format(chunkType))
        }
        if (headerSize < 8 || headerSize > data.size) {
            throw InvalidManifestException("Invalid AXML root header size: $headerSize")
        }
        if (fileSize > data.size.toLong()) {
            throw InvalidManifestException("AXML declared size $fileSize exceeds buffer ${data.size}")
        }
        if (fileSize < headerSize.toLong()) {
            throw InvalidManifestException("Invalid AXML file size: $fileSize is smaller than header size $headerSize")
        }

        val fileEnd = fileSize.toInt()
        var offset = headerSize
        var strings = emptyList<String>()
        var resourceMap = IntArray(0)
        val rootNodes = mutableListOf<AxmlNode>()
        val elementStack = mutableListOf<AxmlNode>()
        val origNamespaces = mutableListOf<Pair<String, String>>()
        var chunkCount = 0

        while (offset < fileEnd) {
            chunkCount++
            if (chunkCount > MAX_CHUNKS) {
                throw InvalidManifestException("AXML chunk count exceeded limit (cyclic chunk loop detected)")
            }
            if (offset + 8 > fileEnd) {
                throw InvalidManifestException("Invalid AXML: unexpected EOF reading chunk header")
            }

            val cType = buf.getShort(offset).toInt() and 0xFFFF
            val cHsize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val cSizeLong = buf.getInt(offset + 4).toLong() and 0xFFFFFFFFL
            if (cHsize < 8) {
                throw InvalidManifestException("Invalid AXML chunk header size: $cHsize")
            }
            if (cSizeLong < cHsize.toLong()) {
                throw InvalidManifestException("Invalid AXML chunk size: $cSizeLong")
            }
            if (offset.toLong() + cSizeLong > fileSize) {
                throw InvalidManifestException("Invalid AXML chunk size exceeds declared file size")
            }
            val cSize = cSizeLong.toInt()
            val chunkEnd = offset + cSize

            when (cType) {
                CHUNK_STRING_POOL -> {
                    if (offset + 28 > chunkEnd) {
                        throw InvalidManifestException("String pool header truncated")
                    }
                    val strCount = buf.getInt(offset + 8).toLong() and 0xFFFFFFFFL
                    val flags = buf.getInt(offset + 16).toLong() and 0xFFFFFFFFL
                    val strStart = buf.getInt(offset + 20).toLong() and 0xFFFFFFFFL
                    val isUtf8 = (flags and 0x0100L) != 0L

                    if (strCount > Int.MAX_VALUE.toLong() ||
                        offset.toLong() + 28L + strCount * 4L > chunkEnd.toLong()
                    ) {
                        throw InvalidManifestException("String pool offset table exceeds chunk bounds")
                    }

                    val count = strCount.toInt()
                    val offsets = LongArray(count) { i ->
                        buf.getInt(offset + 28 + i * 4).toLong() and 0xFFFFFFFFL
                    }

                    val poolDataStartLong = offset.toLong() + strStart
                    if (poolDataStartLong < offset.toLong() + 28L || poolDataStartLong > chunkEnd.toLong()) {
                        throw InvalidManifestException("String pool data offset out of bounds")
                    }
                    val poolStart = poolDataStartLong.toInt()
                    val poolLen = chunkEnd - poolStart
                    strings = decodeStringPool(data, poolStart, poolLen, offsets, isUtf8)
                }

                CHUNK_RESOURCE_MAP -> {
                    val resCount = (cSize - 8) / 4
                    resourceMap = IntArray(resCount) { i ->
                        buf.getInt(offset + 8 + i * 4)
                    }
                }

                CHUNK_START_NS -> {
                    if (offset + 24 > chunkEnd) {
                        throw InvalidManifestException("Start namespace chunk truncated")
                    }
                    val prefixIdx = buf.getInt(offset + 16)
                    val uriIdx = buf.getInt(offset + 20)
                    val prefix = if (prefixIdx in strings.indices) strings[prefixIdx] else ""
                    val uri = if (uriIdx in strings.indices) strings[uriIdx] else ""
                    origNamespaces.add(prefix to uri)
                }

                CHUNK_END_NS -> Unit

                CHUNK_START_ELEMENT -> {
                    if (offset + 36 > chunkEnd) {
                        throw InvalidManifestException("Start element header truncated")
                    }
                    val nsIdx = buf.getInt(offset + 16)
                    val nameIdx = buf.getInt(offset + 20)
                    val attrStart = buf.getShort(offset + 24).toInt() and 0xFFFF
                    val attrSize = buf.getShort(offset + 26).toInt() and 0xFFFF
                    val attrCount = buf.getShort(offset + 28).toInt() and 0xFFFF

                    val tagNs = if (nsIdx in strings.indices) strings[nsIdx] else ""
                    val tagName = if (nameIdx in strings.indices) strings[nameIdx] else ""
                    val node = AxmlNode(tag = tagName, ns = tagNs)

                    var attrOffset = offset.toLong() + cHsize.toLong() + attrStart.toLong()
                    val attrStep = if (attrSize >= 20) attrSize.toLong() else 20L
                    for (i in 0 until attrCount) {
                        if (attrOffset < offset.toLong() + 36L || attrOffset + 20L > chunkEnd.toLong()) {
                            throw InvalidManifestException("Truncated AXML attribute list")
                        }
                        val ao = attrOffset.toInt()
                        val aNs = buf.getInt(ao)
                        val aName = buf.getInt(ao + 4)
                        val aRaw = buf.getInt(ao + 8)
                        val aType = data[ao + 15].toInt() and 0xFF
                        val aData = buf.getInt(ao + 16)

                        val ansStr = if (aNs in strings.indices) strings[aNs] else ""
                        val anameStr = if (aName in strings.indices) strings[aName] else ""
                        val arawStr = if (aRaw in strings.indices) strings[aRaw] else null
                        val aResId = if (aName in resourceMap.indices) resourceMap[aName] else 0

                        node.attributes.add(
                            AxmlAttribute(
                                ns = ansStr,
                                name = anameStr,
                                rawValue = arawStr,
                                dataType = aType,
                                data = aData,
                                resourceId = aResId
                            )
                        )
                        attrOffset += attrStep
                    }

                    if (elementStack.isNotEmpty()) {
                        elementStack.last().children.add(node)
                    } else {
                        rootNodes.add(node)
                    }
                    elementStack.add(node)
                }

                CHUNK_END_ELEMENT -> {
                    if (elementStack.isNotEmpty()) {
                        elementStack.removeAt(elementStack.lastIndex)
                    }
                }

                else -> {
                    if (!allowContentLoss) {
                        throw UnsupportedAxmlChunkException(
                            cType,
                            "Unsupported AXML chunk type: 0x%04x at offset %d".format(cType, offset)
                        )
                    }
                }
            }

            offset = chunkEnd
        }

        if (rootNodes.isEmpty()) {
            throw InvalidManifestException("No root element found in AXML")
        }

        val root = rootNodes.first()
        root.rawSourceBytes = data.copyOf()
        root.astSignature = root.treeSignature()
        for (i in resourceMap.indices) {
            if (i < strings.size && resourceMap[i] != 0) {
                root.origResourceMap[strings[i]] = resourceMap[i]
            }
        }
        root.origNamespaces = origNamespaces
        return root
    }

    fun serialize(root: AxmlNode): ByteArray {
        val rawSource = root.rawSourceBytes
        if (rawSource != null && root.astSignature == root.treeSignature()) {
            return rawSource.copyOf()
        }

        val stringList = mutableListOf<String>()
        val stringMap = HashMap<String, Int>()
        val resMap = LinkedHashMap<String, Int>(root.origResourceMap)
        for ((k, v) in KNOWN_RESOURCE_IDS) {
            if (k !in resMap) {
                resMap[k] = v
            }
        }

        fun normalizeNode(node: AxmlNode): AxmlNode {
            val normalizedAttrs = node.attributes.mapTo(mutableListOf()) { a ->
                val attrBaseName = a.name.substringAfterLast(':')
                if (attrBaseName in NON_NAMESPACE_ATTRS || a.name.startsWith("custom_")) {
                    a.copy(ns = "", resourceId = 0)
                } else if (a.resourceId != 0) {
                    resMap[a.name] = a.resourceId
                    resMap[attrBaseName] = a.resourceId
                    a
                } else {
                    val resolvedId = when {
                        attrBaseName in resMap -> resMap[attrBaseName]!!
                        a.name in resMap -> resMap[a.name]!!
                        attrBaseName in KNOWN_RESOURCE_IDS -> {
                            val rid = KNOWN_RESOURCE_IDS[attrBaseName]!!
                            resMap[attrBaseName] = rid
                            resMap[a.name] = rid
                            rid
                        }
                        a.ns == ANDROID_NS || a.name.startsWith("android:") -> {
                            throw InvalidManifestException(
                                "Unknown Android manifest attribute '${a.name}' (namespace '${a.ns}'): " +
                                    "no resource ID found in original manifest resource map or known platform definitions."
                            )
                        }
                        else -> 0
                    }
                    if (resolvedId != a.resourceId) a.copy(resourceId = resolvedId) else a
                }
            }
            val normalizedChildren = node.children.mapTo(mutableListOf()) { normalizeNode(it) }
            return AxmlNode(
                tag = node.tag,
                ns = node.ns,
                attributes = normalizedAttrs,
                children = normalizedChildren
            )
        }

        val normalizedRoot = normalizeNode(root)

        fun addStr(s: String?): Int {
            if (s == null) return -1
            return stringMap.getOrPut(s) {
                val idx = stringList.size
                stringList.add(s)
                idx
            }
        }

        val declaredNamespaces = mutableListOf("android" to ANDROID_NS)
        val seenNs = hashSetOf("android" to ANDROID_NS)
        val seenUris = hashSetOf(ANDROID_NS)
        for ((pfx, uri) in root.origNamespaces) {
            if (uri.isNotEmpty() && (pfx to uri) !in seenNs && uri !in seenUris) {
                declaredNamespaces.add(pfx to uri)
                seenNs.add(pfx to uri)
                seenUris.add(uri)
            }
        }

        fun inferPrefix(rawName: String, uri: String): String = when {
            ':' in rawName -> rawName.substringBefore(':')
            uri == TOOLS_NS -> "tools"
            uri == RES_AUTO_NS -> "app"
            else -> "ns${declaredNamespaces.size}"
        }

        fun collectReferencedNs(node: AxmlNode) {
            if (node.ns.isNotEmpty() && node.ns !in seenUris) {
                val pfx = inferPrefix(node.tag, node.ns)
                declaredNamespaces.add(pfx to node.ns)
                seenNs.add(pfx to node.ns)
                seenUris.add(node.ns)
            }
            for (a in node.attributes) {
                if (a.ns.isNotEmpty() && a.ns !in seenUris) {
                    val pfx = inferPrefix(a.name, a.ns)
                    declaredNamespaces.add(pfx to a.ns)
                    seenNs.add(pfx to a.ns)
                    seenUris.add(a.ns)
                } else if (':' in a.name) {
                    val pfx = a.name.substringBefore(':')
                    if (pfx == "tools" && TOOLS_NS !in seenUris) {
                        declaredNamespaces.add("tools" to TOOLS_NS)
                        seenNs.add("tools" to TOOLS_NS)
                        seenUris.add(TOOLS_NS)
                    }
                }
            }
            for (ch in node.children) {
                collectReferencedNs(ch)
            }
        }

        collectReferencedNs(normalizedRoot)

        fun resolveAttrResourceId(attr: AxmlAttribute): Int {
            if (attr.resourceId != 0) return attr.resourceId
            val baseName = attr.name.substringAfterLast(':')
            return resMap[attr.name]
                ?: resMap[baseName]
                ?: KNOWN_RESOURCE_IDS[attr.name]
                ?: KNOWN_RESOURCE_IDS[baseName]
                ?: 0
        }

        fun sortedAttributes(attrs: List<AxmlAttribute>): List<AxmlAttribute> =
            attrs.withIndex()
                .sortedWith { left, right ->
                    val lRid = resolveAttrResourceId(left.value).toLong() and 0xFFFFFFFFL
                    val rRid = resolveAttrResourceId(right.value).toLong() and 0xFFFFFFFFL
                    val lGroup = if (lRid > 0L) 0 else 1
                    val rGroup = if (rRid > 0L) 0 else 1
                    when {
                        lGroup != rGroup -> lGroup.compareTo(rGroup)
                        lRid != rRid -> lRid.compareTo(rRid)
                        else -> left.index.compareTo(right.index)
                    }
                }
                .map { it.value }

        addStr(ANDROID_NS)
        addStr("android")
        for ((pfx, uri) in declaredNamespaces) {
            addStr(pfx)
            addStr(uri)
        }
        for (k in resMap.keys) {
            addStr(k)
        }

        fun walkCollect(node: AxmlNode) {
            if (node.ns.isNotEmpty()) addStr(node.ns)
            addStr(node.tag)
            for (a in sortedAttributes(node.attributes)) {
                if (a.ns.isNotEmpty()) addStr(a.ns)
                addStr(a.name)
                if (a.rawValue != null) addStr(a.rawValue)
            }
            for (ch in node.children) {
                walkCollect(ch)
            }
        }

        walkCollect(normalizedRoot)
        val initialCount = stringList.size

        val stringPayloadStream = ByteArrayOutputStream()
        val offsets = IntArray(stringList.size)
        for ((idx, s) in stringList.withIndex()) {
            offsets[idx] = stringPayloadStream.size()
            val encoded = s.toByteArray(Charsets.UTF_8)
            writeResStringPoolU8Length(stringPayloadStream, s.length)
            writeResStringPoolU8Length(stringPayloadStream, encoded.size)
            stringPayloadStream.write(encoded)
            stringPayloadStream.write(0)
        }
        while (stringPayloadStream.size() % 4 != 0) {
            stringPayloadStream.write(0)
        }
        val rawStringsData = stringPayloadStream.toByteArray()
        val strCount = stringList.size
        val strStart = 28 + strCount * 4
        val spSize = strStart + rawStringsData.size

        val spChunk = ByteBuffer.allocate(spSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(CHUNK_STRING_POOL.toShort())
            putShort(28)
            putInt(spSize)
            putInt(strCount)
            putInt(0)
            putInt(0x0100)
            putInt(strStart)
            putInt(0)
            offsets.forEach { putInt(it) }
            put(rawStringsData)
        }.array()

        val rmSize = 8 + strCount * 4
        val rmChunk = ByteBuffer.allocate(rmSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(CHUNK_RESOURCE_MAP.toShort())
            putShort(8)
            putInt(rmSize)
            for (s in stringList) {
                val baseS = s.substringAfterLast(':')
                val rid = resMap[s]
                    ?: resMap[baseS]
                    ?: KNOWN_RESOURCE_IDS[s]
                    ?: KNOWN_RESOURCE_IDS[baseS]
                    ?: 0
                putInt(rid)
            }
        }.array()

        val nsChunkSize = declaredNamespaces.size * 24
        val startNsChunks = ByteBuffer.allocate(nsChunkSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            for ((pfx, uri) in declaredNamespaces) {
                putShort(CHUNK_START_NS.toShort())
                putShort(16)
                putInt(24)
                putInt(1)
                putInt(-1)
                putInt(stringMap[pfx]!!)
                putInt(stringMap[uri]!!)
            }
        }.array()

        val endNsChunks = ByteBuffer.allocate(nsChunkSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            for ((pfx, uri) in declaredNamespaces.asReversed()) {
                putShort(CHUNK_END_NS.toShort())
                putShort(16)
                putInt(24)
                putInt(1)
                putInt(-1)
                putInt(stringMap[pfx]!!)
                putInt(stringMap[uri]!!)
            }
        }.array()

        val bodyStream = ByteArrayOutputStream()

        fun serializeNode(node: AxmlNode, line: Int) {
            val nsIdx = if (node.ns.isNotEmpty()) addStr(node.ns) else -1
            val nameIdx = addStr(node.tag)
            val attrs = sortedAttributes(node.attributes)
            val elemSize = 36 + attrs.size * 20

            val elemBuf = ByteBuffer.allocate(elemSize).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(CHUNK_START_ELEMENT.toShort())
                putShort(16)
                putInt(elemSize)
                putInt(line)
                putInt(-1)
                putInt(nsIdx)
                putInt(nameIdx)
                putShort(20)
                putShort(20)
                putShort(attrs.size.toShort())
                putShort(0)
                putShort(0)
                putShort(0)
                for (a in attrs) {
                    val aNs = if (a.ns.isNotEmpty()) addStr(a.ns) else -1
                    val aName = addStr(a.name)
                    val aRaw = if (a.rawValue != null) addStr(a.rawValue) else -1
                    val dataVal = if (a.dataType == TYPE_STRING) {
                        if (a.rawValue != null) aRaw else -1
                    } else {
                        a.data
                    }
                    putInt(aNs)
                    putInt(aName)
                    putInt(aRaw)
                    putShort(8)
                    put(0)
                    put(a.dataType.toByte())
                    putInt(dataVal)
                }
            }.array()
            bodyStream.write(elemBuf)

            for (ch in node.children) {
                serializeNode(ch, line + 1)
            }

            val endElem = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(CHUNK_END_ELEMENT.toShort())
                putShort(16)
                putInt(24)
                putInt(line)
                putInt(-1)
                putInt(nsIdx)
                putInt(nameIdx)
            }.array()
            bodyStream.write(endElem)
        }

        serializeNode(normalizedRoot, 1)
        if (stringList.size != initialCount) {
            throw InvalidManifestException("String pool grew during node serialization")
        }

        val bodyBytes = bodyStream.toByteArray()
        val totalSize = 8 + spChunk.size + rmChunk.size + startNsChunks.size + bodyBytes.size + endNsChunks.size
        return ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(CHUNK_XML.toShort())
            putShort(8)
            putInt(totalSize)
            put(spChunk)
            put(rmChunk)
            put(startNsChunks)
            put(bodyBytes)
            put(endNsChunks)
        }.array()
    }

    fun inspect(data: ByteArray): AxmlManifestSummary {
        val root = parse(data)
        val pkgAttr = getAttr(root, "package")
        val packageName = pkgAttr?.rawValue ?: ""

        val vcAttr = getAttr(root, "versionCode")
        val versionCode = attrToLong(vcAttr, 1L)

        val usesSdk = findChild(root, "uses-sdk")
        val minSdk: Int
        val targetSdk: Int
        if (usesSdk != null) {
            val minAttr = getAttr(usesSdk, "minSdkVersion")
            minSdk = if (minAttr != null) attrToInt(minAttr, 1) else 1
            val targetAttr = getAttr(usesSdk, "targetSdkVersion")
            targetSdk = if (targetAttr != null) attrToInt(targetAttr, minSdk) else minSdk
        } else {
            minSdk = 1
            targetSdk = 1
        }

        val permissions = mutableListOf<String>()
        val seenPermissions = hashSetOf<String>()
        fun collectPermissions(parent: AxmlNode) {
            for (ch in parent.children) {
                if (ch.tag == "uses-permission" || ch.tag == "android:uses-permission") {
                    val permName = getAttr(ch, "name")?.rawValue?.trim().orEmpty()
                    if (permName.isNotEmpty() && seenPermissions.add(permName)) {
                        permissions.add(permName)
                    }
                }
            }
        }
        collectPermissions(root)

        val appNode = findChild(root, "application")
        var hasCode = true
        var usesApacheHttpDecl = false
        var isNonResizeable = false
        var hasPageSizeCompat = false
        var usesCleartextTraffic: Boolean? = null
        var hasRequestLegacyExternalStorage = false
        var has60HzMetaFlag = false
        var hasCutoutMetaFlag = false

        if (appNode != null) {
            collectPermissions(appNode)
            hasCode = attrToBool(getAttr(appNode, "hasCode"), default = true)

            val resizAttr = getAttr(appNode, "resizeableActivity")
            if (resizAttr != null) {
                isNonResizeable = !attrToBool(resizAttr, default = true)
            }

            val pageCompatAttr = getAttr(appNode, "pageSizeCompat")
            if (pageCompatAttr != null) {
                hasPageSizeCompat = if (pageCompatAttr.dataType == TYPE_STRING) {
                    pageCompatAttr.rawValue == "enabled"
                } else {
                    pageCompatAttr.data == 32
                }
            }

            val cleartextAttr = getAttr(appNode, "usesCleartextTraffic")
            if (cleartextAttr != null) {
                usesCleartextTraffic = attrToBool(cleartextAttr, default = true)
            }

            val legacyStorageAttr = getAttr(appNode, "requestLegacyExternalStorage")
            if (legacyStorageAttr != null) {
                hasRequestLegacyExternalStorage = attrToBool(legacyStorageAttr, default = true)
            }

            for (ch in appNode.children) {
                val baseTag = ch.tag.substringAfterLast(':')
                if (baseTag == "uses-library") {
                    val libName = getAttr(ch, "name")?.rawValue?.trim().orEmpty()
                    if (libName == "org.apache.http.legacy") {
                        usesApacheHttpDecl = true
                    }
                } else if (baseTag == "meta-data") {
                    val metaName = getAttr(ch, "name")?.rawValue?.trim().orEmpty()
                    val valAttr = getAttr(ch, "value")
                    val enabled = valAttr != null && attrToBool(valAttr, default = false)
                    when (metaName) {
                        "apkrevive.enable_60hz_lock", "apkrevive.lock_60hz" -> if (enabled) has60HzMetaFlag = true
                        "apkrevive.expand_cutout", "apkrevive.enable_cutout" -> if (enabled) hasCutoutMetaFlag = true
                    }
                }
            }
        }

        return AxmlManifestSummary(
            packageName = packageName,
            minSdk = minSdk,
            targetSdk = targetSdk,
            versionCode = versionCode,
            hasCode = hasCode,
            usesApacheHttpDecl = usesApacheHttpDecl,
            isNonResizeable = isNonResizeable,
            hasPageSizeCompat = hasPageSizeCompat,
            usesCleartextTraffic = usesCleartextTraffic,
            hasRequestLegacyExternalStorage = hasRequestLegacyExternalStorage,
            has60HzMetaFlag = has60HzMetaFlag,
            hasCutoutMetaFlag = hasCutoutMetaFlag,
            permissions = permissions
        )
    }

    fun patchManifest(data: ByteArray, options: AxmlPatchOptions): ByteArray {
        val root = parse(data, allowContentLoss = options.allowAxmlContentLoss)

        if (options.stripSplitLocks) {
            stripSplitLocks(root)
        }

        val usesSdk = findChild(root, "uses-sdk")
        if (usesSdk == null) {
            val newSdk = AxmlNode(tag = "uses-sdk")
            root.children.add(0, newSdk)
            setAttr(newSdk, "minSdkVersion", 14)
            setAttr(newSdk, "targetSdkVersion", options.bumpTargetSdk ?: 28)
        } else {
            if (options.bumpTargetSdk != null) {
                setAttr(usesSdk, "targetSdkVersion", options.bumpTargetSdk)
            }
            if (getAttr(usesSdk, "minSdkVersion") == null) {
                setAttr(usesSdk, "minSdkVersion", 14)
            }
        }

        val appNode = findChild(root, "application")
        if (appNode == null) {
            val outBytes = serialize(root)
            verifyNoDuplicateAttributes(parse(outBytes))
            return outBytes
        }

        if (options.injectApacheHttp) {
            val existingHttp = findChild(appNode, "uses-library", "name", "org.apache.http.legacy")
            if (existingHttp == null) {
                val libNode = AxmlNode(tag = "uses-library")
                setAttr(libNode, "name", "org.apache.http.legacy")
                setAttr(libNode, "required", false)
                appNode.children.add(libNode)
            }
        }

        if (options.expandAspectRatio) {
            setAttr(appNode, "resizeableActivity", true)
            setAttr(appNode, "maxAspectRatio", "2.5")
            val existingAspect = findChild(appNode, "meta-data", "name", "android.max_aspect")
            if (existingAspect != null) {
                setAttr(existingAspect, "value", "2.5")
            } else {
                val aspectNode = AxmlNode(tag = "meta-data")
                setAttr(aspectNode, "name", "android.max_aspect")
                setAttr(aspectNode, "value", "2.5")
                appNode.children.add(aspectNode)
            }
        } else {
            // Python axml.py always sets resizeableActivity=true even without EXPAND_ASPECT_RATIO.
            setAttr(appNode, "resizeableActivity", true)
        }

        if (options.pageSizeCompat) {
            setAttr(appNode, "pageSizeCompat", "enabled")
        }

        setAttr(appNode, "extractNativeLibs", true)
        if (options.requestLegacyExternalStorage) {
            setAttr(appNode, "requestLegacyExternalStorage", true)
        }
        if (options.usesCleartextTraffic) {
            setAttr(appNode, "usesCleartextTraffic", true)
        }

        if (options.enforceExportedOnIntentFilter) {
            for (ch in appNode.children) {
                val tagBase = ch.tag.substringAfterLast(':')
                if (tagBase in COMPONENT_TAGS) {
                    val hasIntentFilter = ch.children.any { sub ->
                        sub.tag == "intent-filter" || sub.tag.substringAfterLast(':') == "intent-filter"
                    }
                    if (hasIntentFilter && getAttr(ch, "exported") == null) {
                        setAttr(ch, "exported", true)
                    }
                }
            }
        }

        val effectiveInjectShim = options.injectShim || options.enable60Hz || options.enableCutout
        if (options.enable60Hz) {
            val meta60Hz = findChild(appNode, "meta-data", "name", "apkrevive.enable_60hz_lock")
            if (meta60Hz == null) {
                val metaNode = AxmlNode(tag = "meta-data")
                setAttr(metaNode, "name", "apkrevive.enable_60hz_lock")
                setAttr(metaNode, "value", true)
                appNode.children.add(metaNode)
            }
        }

        if (options.enableCutout) {
            val metaCutout = findChild(appNode, "meta-data", "name", "apkrevive.enable_cutout")
            if (metaCutout == null) {
                val metaNode = AxmlNode(tag = "meta-data")
                setAttr(metaNode, "name", "apkrevive.enable_cutout")
                setAttr(metaNode, "value", true)
                appNode.children.add(metaNode)
            }
        }

        if (options.forceHasCode || effectiveInjectShim) {
            setAttr(appNode, "hasCode", true)
            val pkgName = getAttr(root, "package")?.rawValue?.takeIf { it.isNotEmpty() } ?: "com.apkrevive.app"
            var provNode: AxmlNode? = null
            for (providerName in SHIM_PROVIDER_NAMES) {
                provNode = findChild(appNode, "provider", "name", providerName)
                if (provNode != null) break
            }
            if (provNode == null) {
                provNode = AxmlNode(tag = "provider")
                appNode.children.add(provNode)
            }
            setAttr(provNode, "name", "com.apkrevive.shim.ApkReviveInitProvider")
            setAttr(provNode, "authorities", "$pkgName.apkrevive.init")
            setAttr(provNode, "exported", false)
            setAttr(provNode, "initOrder", Int.MAX_VALUE)
        }

        val outBytes = serialize(root)
        val checkRoot = parse(outBytes)
        verifyNoDuplicateAttributes(checkRoot)

        if (effectiveInjectShim) {
            val checkApp = findChild(checkRoot, "application")
                ?: throw InvalidManifestException("injectShim active but application element missing")
            val providerCount = checkApp.children.count { ch ->
                (ch.tag == "provider" || ch.tag.substringAfterLast(':') == "provider") &&
                    ch.attributes.any { a ->
                        a.name.substringAfterLast(':') == "name" && a.rawValue in SHIM_PROVIDER_NAMES
                    }
            }
            if (providerCount != 1) {
                throw InvalidManifestException("Expected ApkReviveInitProvider exactly once, found $providerCount")
            }
            val hasCodeAttr = getAttr(checkApp, "hasCode")
            if (hasCodeAttr == null || !attrToBool(hasCodeAttr, default = false)) {
                throw InvalidManifestException("Expected hasCode=true when injectShim is active")
            }
        }

        if (options.injectApacheHttp) {
            val checkApp = findChild(checkRoot, "application")
                ?: throw InvalidManifestException("injectApacheHttp active but application element missing")
            val libCount = checkApp.children.count { ch ->
                (ch.tag == "uses-library" || ch.tag.substringAfterLast(':') == "uses-library") &&
                    ch.attributes.any { a ->
                        a.name.substringAfterLast(':') == "name" && a.rawValue == "org.apache.http.legacy"
                    }
            }
            if (libCount != 1) {
                throw InvalidManifestException("Expected uses-library org.apache.http.legacy exactly once, found $libCount")
            }
        }

        return outBytes
    }

    private fun decodeStringPool(
        data: ByteArray,
        poolStart: Int,
        poolLen: Int,
        offsets: LongArray,
        isUtf8: Boolean
    ): List<String> {
        val result = ArrayList<String>(offsets.size)
        for (offsetLong in offsets) {
            if (offsetLong >= poolLen.toLong()) {
                result.add("")
                continue
            }
            var p = poolStart + offsetLong.toInt()
            val poolEnd = poolStart + poolLen

            if (isUtf8) {
                if (p >= poolEnd) {
                    result.add("")
                    continue
                }
                val charLenByte = data[p].toInt() and 0xFF
                p += if ((charLenByte and 0x80) != 0) 2 else 1
                if (p >= poolEnd) {
                    result.add("")
                    continue
                }
                val b0 = data[p].toInt() and 0xFF
                val byteLen: Int
                if ((b0 and 0x80) != 0) {
                    if (p + 1 >= poolEnd) {
                        result.add("")
                        continue
                    }
                    val b1 = data[p + 1].toInt() and 0xFF
                    byteLen = ((b0 and 0x7F) shl 8) or b1
                    p += 2
                } else {
                    byteLen = b0
                    p += 1
                }
                if (p + byteLen > poolEnd) {
                    result.add("")
                    continue
                }
                result.add(String(data, p, byteLen, Charsets.UTF_8))
            } else {
                if (p + 2 > poolEnd) {
                    result.add("")
                    continue
                }
                var u16Len = (data[p].toInt() and 0xFF) or ((data[p + 1].toInt() and 0xFF) shl 8)
                p += 2
                if ((u16Len and 0x8000) != 0) {
                    if (p + 2 > poolEnd) {
                        result.add("")
                        continue
                    }
                    val lowWord = (data[p].toInt() and 0xFF) or ((data[p + 1].toInt() and 0xFF) shl 8)
                    u16Len = ((u16Len and 0x7FFF) shl 16) or lowWord
                    p += 2
                }
                val byteCountLong = u16Len.toLong() * 2L
                if (p.toLong() + byteCountLong > poolEnd.toLong()) {
                    result.add("")
                    continue
                }
                result.add(String(data, p, byteCountLong.toInt(), Charsets.UTF_16LE))
            }
        }
        return result
    }

    private fun writeResStringPoolU8Length(out: ByteArrayOutputStream, value: Int) {
        if (value < 0x80) {
            out.write(value)
        } else if (value <= 0x7FFF) {
            out.write((value shr 8) or 0x80)
            out.write(value and 0xFF)
        } else {
            throw InvalidManifestException("AXML string length exceeds 32767 limit: $value")
        }
    }

    private fun stripSplitLocks(node: AxmlNode) {
        node.attributes.removeAll { a ->
            a.name in SPLIT_ATTR_NAMES || a.name.substringAfterLast(':') in SPLIT_ATTR_NAMES
        }
        node.children.removeAll { ch ->
            ch.tag.substringAfterLast(':') == "meta-data" &&
                ch.attributes.any { a ->
                    a.name.substringAfterLast(':') == "name" && a.rawValue in SPLIT_META_NAMES
                }
        }
        for (ch in node.children) {
            stripSplitLocks(ch)
        }
    }

    private fun verifyNoDuplicateAttributes(node: AxmlNode) {
        val seen = HashSet<Pair<String, String>>(node.attributes.size)
        for (a in node.attributes) {
            if (!seen.add(a.ns to a.name)) {
                throw InvalidManifestException("Duplicate attribute (${a.ns}, ${a.name}) on node <${node.tag}>")
            }
        }
        for (ch in node.children) {
            verifyNoDuplicateAttributes(ch)
        }
    }

    private fun getAttr(node: AxmlNode, name: String): AxmlAttribute? =
        node.attributes.firstOrNull { it.name == name || it.name.substringAfterLast(':') == name }

    private fun findChild(
        node: AxmlNode,
        tag: String,
        attrName: String? = null,
        attrVal: String? = null
    ): AxmlNode? {
        for (child in node.children) {
            if (child.tag == tag || child.tag.substringAfterLast(':') == tag) {
                if (attrName == null) return child
                for (a in child.attributes) {
                    val baseAttr = a.name.substringAfterLast(':')
                    if ((a.name == attrName || baseAttr == attrName) && a.rawValue == attrVal) {
                        return child
                    }
                }
            }
        }
        return null
    }

    private fun setAttr(node: AxmlNode, name: String, value: Any, explicitNs: String? = null) {
        val baseName = name.substringAfterLast(':')
        val dataType: Int
        val data: Int
        val rawValue: String

        when {
            baseName == "pageSizeCompat" && (value == "enabled" || value == "disabled") -> {
                dataType = TYPE_INT_DEC
                data = if (value == "enabled") 32 else 64
                rawValue = value as String
            }
            value is Boolean -> {
                dataType = TYPE_INT_BOOL
                data = if (value) -1 else 0
                rawValue = if (value) "true" else "false"
            }
            value is Float -> {
                dataType = TYPE_FLOAT
                data = java.lang.Float.floatToRawIntBits(value)
                rawValue = value.toString()
            }
            value is Int -> {
                dataType = TYPE_INT_DEC
                data = value
                rawValue = value.toString()
            }
            baseName == "maxAspectRatio" && value is String -> {
                val parsedFloat = value.toFloatOrNull()
                if (parsedFloat != null) {
                    dataType = TYPE_FLOAT
                    data = java.lang.Float.floatToRawIntBits(parsedFloat)
                    rawValue = parsedFloat.toString()
                } else {
                    dataType = TYPE_STRING
                    data = 0
                    rawValue = value
                }
            }
            else -> {
                dataType = TYPE_STRING
                data = 0
                rawValue = value.toString()
            }
        }

        val resolvedNs = explicitNs ?: if (baseName in NON_NAMESPACE_ATTRS || name.startsWith("custom_")) "" else ANDROID_NS
        val resId = if (resolvedNs.isNotEmpty()) {
            KNOWN_RESOURCE_IDS[name] ?: KNOWN_RESOURCE_IDS[baseName] ?: 0
        } else {
            0
        }

        val existingIdx = node.attributes.indexOfFirst { it.name == name || it.name.substringAfterLast(':') == name }
        if (existingIdx >= 0) {
            val prev = node.attributes[existingIdx]
            node.attributes[existingIdx] = prev.copy(
                rawValue = rawValue,
                dataType = dataType,
                data = data,
                resourceId = if (resId != 0) resId else prev.resourceId
            )
        } else {
            node.attributes.add(
                AxmlAttribute(
                    ns = resolvedNs,
                    name = name,
                    rawValue = rawValue,
                    dataType = dataType,
                    data = data,
                    resourceId = resId
                )
            )
        }
    }

    private fun attrToInt(attr: AxmlAttribute?, default: Int): Int {
        if (attr == null) return default
        return when (attr.dataType) {
            TYPE_STRING -> attr.rawValue?.trim()?.let { decodeIntOrNull(it) } ?: default
            TYPE_INT_BOOL -> if (attr.data != 0) 1 else 0
            TYPE_INT_DEC, TYPE_INT_HEX -> attr.data
            else -> attr.data
        }
    }

    private fun attrToLong(attr: AxmlAttribute?, default: Long): Long {
        if (attr == null) return default
        return when (attr.dataType) {
            TYPE_STRING -> attr.rawValue?.trim()?.let { decodeLongOrNull(it) } ?: default
            TYPE_INT_BOOL -> if (attr.data != 0) 1L else 0L
            else -> attr.data.toLong() and 0xFFFFFFFFL
        }
    }

    private fun attrToBool(attr: AxmlAttribute?, default: Boolean): Boolean {
        if (attr == null) return default
        return when (attr.dataType) {
            TYPE_INT_BOOL -> attr.data != 0
            TYPE_STRING -> {
                val normalized = attr.rawValue?.trim()?.lowercase() ?: return default
                normalized != "false" && normalized != "0"
            }
            else -> attr.data != 0
        }
    }

    private fun decodeIntOrNull(text: String): Int? = try {
        Integer.decode(text)
    } catch (_: NumberFormatException) {
        null
    }

    private fun decodeLongOrNull(text: String): Long? = try {
        java.lang.Long.decode(text)
    } catch (_: NumberFormatException) {
        null
    }
}
