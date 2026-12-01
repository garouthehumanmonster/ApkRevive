package com.apkrevive

import com.apkrevive.core.ApkMetadata
import com.apkrevive.core.DeviceProfile
import com.apkrevive.core.TriageEvaluator
import com.apkrevive.core.TriageSignal
import com.apkrevive.core.Verdict
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TriageVectorParityTest {

    private fun resolveRepoRoot(): File {
        var dir: File? = File(".").absoluteFile
        repeat(6) {
            if (dir != null) {
                if (File(dir, "tests/vectors/triage/triage_vectors.json").isFile) {
                    return dir!!
                }
                dir = dir?.parentFile
            }
        }
        error("Could not locate tests/vectors/triage/triage_vectors.json from ${File(".").absolutePath}")
    }

    private fun jsonArrayToStringList(array: JSONArray?): List<String> {
        if (array == null) return emptyList()
        return List(array.length()) { idx -> array.getString(idx) }
    }

    private fun parseApkMetadata(json: JSONObject): ApkMetadata {
        val elfAlign = if (json.has("elf_load_align_64bit") && !json.isNull("elf_load_align_64bit")) {
            json.getLong("elf_load_align_64bit")
        } else {
            null
        }
        val cleartext = if (json.has("uses_cleartext_traffic") && !json.isNull("uses_cleartext_traffic")) {
            json.getBoolean("uses_cleartext_traffic")
        } else {
            null
        }
        val elfStatus = if (json.has("elf_16kb_status") && !json.isNull("elf_16kb_status")) {
            json.getString("elf_16kb_status")
        } else {
            null
        }
        return ApkMetadata(
            packageName = json.optString("package_name", ""),
            targetSdk = json.optInt("target_sdk", 1),
            minSdk = json.optInt("min_sdk", 1),
            versionCode = json.optLong("version_code", 1L),
            abis = jsonArrayToStringList(json.optJSONArray("abis")),
            elfLoadAlign64bit = elfAlign,
            privateLibs = jsonArrayToStringList(json.optJSONArray("private_libs")),
            usesApacheHttp = json.optBoolean("uses_apache_http", false),
            hasApacheLibraryDecl = json.optBoolean("has_apache_library_decl", false),
            isSplitApk = json.optBoolean("is_split_apk", false),
            hasInvalidElfLayout = json.optBoolean("has_invalid_elf_layout", false),
            usesCleartextTraffic = cleartext,
            hasNetworkSecurityConfig = json.optBoolean("has_network_security_config", false),
            legacyTlsProtocols = jsonArrayToStringList(json.optJSONArray("legacy_tls_protocols")),
            permissions = jsonArrayToStringList(json.optJSONArray("permissions")),
            hasCode = json.optBoolean("has_code", true),
            isNonResizeable = json.optBoolean("is_non_resizeable", false),
            hasFixedPhysics = json.optBoolean("has_fixed_physics", false),
            hasSelfSigCheck = json.optBoolean("has_self_sig_check", false),
            hasDrm = json.optBoolean("has_drm", false),
            sizeBytes = json.optLong("size_bytes", 0L),
            staticRemovedApis = jsonArrayToStringList(json.optJSONArray("static_removed_apis")),
            hasTextrel = json.optBoolean("has_textrel", false),
            textrelLibs = jsonArrayToStringList(json.optJSONArray("textrel_libs")),
            forcePageSizeCompat = json.optBoolean("force_page_size_compat", false),
            elf16kbStatus = elfStatus,
            hasRequestLegacyExternalStorage = json.optBoolean("has_request_legacy_external_storage", false),
            accessesScopedStoragePaths = json.optBoolean("accesses_scoped_storage_paths", false),
            hasObb = json.optBoolean("has_obb", false),
            usesGles1 = json.optBoolean("uses_gles1", false),
            deadSdks = jsonArrayToStringList(json.optJSONArray("dead_sdks")),
            hiddenApiReflections = jsonArrayToStringList(json.optJSONArray("hidden_api_reflections"))
        )
    }

    private fun parseDeviceProfile(json: JSONObject): DeviceProfile {
        val abis = if (json.has("supported_abis")) {
            jsonArrayToStringList(json.getJSONArray("supported_abis"))
        } else {
            listOf("arm64-v8a")
        }
        return DeviceProfile(
            osApiLevel = json.optInt("os_api_level", 35),
            installFloor = json.optInt("install_floor", 24),
            supportedAbis = abis,
            pageSizeBytes = json.optLong("page_size_bytes", 16384L),
            isWidescreen = json.optBoolean("is_widescreen", true),
            isHighRefresh = json.optBoolean("is_high_refresh", false)
        )
    }

    @Test
    fun allTriageVectorsMatchPythonParity() {
        val vectorFile = File(resolveRepoRoot(), "tests/vectors/triage/triage_vectors.json")
        val root = JSONObject(vectorFile.readText(Charsets.UTF_8))
        val vectors = root.getJSONArray("vectors")
        assertTrue("Expected at least 22 parity vectors", vectors.length() >= 22)

        for (i in 0 until vectors.length()) {
            val vec = vectors.getJSONObject(i)
            val id = vec.getString("id")
            val apkMeta = parseApkMetadata(vec.getJSONObject("apk"))
            val deviceProfile = parseDeviceProfile(vec.getJSONObject("device"))
            val bumpTargetSdk = if (vec.has("bump_target_sdk") && !vec.isNull("bump_target_sdk")) {
                vec.getInt("bump_target_sdk")
            } else {
                null
            }

            val result = TriageEvaluator.evaluateTriage(apkMeta, deviceProfile, bumpTargetSdk)
            val expected = vec.getJSONObject("expected")

            assertEquals("[$id] verdict mismatch", Verdict.valueOf(expected.getString("verdict")), result.verdict)
            assertEquals("[$id] reason mismatch", TriageSignal.valueOf(expected.getString("reason")), result.reason)

            if (expected.isNull("install_method")) {
                assertNull("[$id] expected null installMethod", result.installMethod)
            } else {
                assertEquals("[$id] installMethod mismatch", expected.getString("install_method"), result.installMethod)
            }

            val expectedTransforms = jsonArrayToStringList(expected.getJSONArray("required_transforms")).sorted()
            assertEquals("[$id] requiredTransforms mismatch", expectedTransforms, result.requiredTransforms.sorted())

            val expectedPrefixes = jsonArrayToStringList(expected.getJSONArray("warning_prefixes")).sorted()
            val actualPrefixes = result.warnings
                .map { it.substringBefore(':').substringBefore(' ') }
                .distinct()
                .sorted()
            assertEquals("[$id] warning prefixes mismatch", expectedPrefixes, actualPrefixes)
        }
    }
}
