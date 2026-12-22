package com.apkrevive.ui

import com.apkrevive.core.ApkMetadata
import com.apkrevive.core.DeviceProfile
import com.apkrevive.core.Verdict
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

@OptIn(ExperimentalCoroutinesApi::class)
class CompanionV051HonestyTest {

    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun resolveStringsXml(): File {
        var dir: File? = File(".").absoluteFile
        repeat(5) {
            if (dir != null) {
                val direct = File(dir, "src/main/res/values/strings.xml")
                if (direct.isFile) return direct
                val module = File(dir, "app/src/main/res/values/strings.xml")
                if (module.isFile) return module
                val nested = File(dir, "apkrevive-android/app/src/main/res/values/strings.xml")
                if (nested.isFile) return nested
                dir = dir?.parentFile
            }
        }
        error("Could not locate app/src/main/res/values/strings.xml from ${File(".").absolutePath}")
    }

    private fun loadStringResources(): Map<String, String> {
        val doc = DocumentBuilderFactory.newInstance()
            .newDocumentBuilder()
            .parse(resolveStringsXml())
        val nodes = doc.getElementsByTagName("string")
        val strings = mutableMapOf<String, String>()
        for (i in 0 until nodes.length) {
            val element = nodes.item(i) as? Element ?: continue
            val key = element.getAttribute("name")
            if (key.isNotBlank()) {
                strings[key] = element.textContent
            }
        }
        return strings
    }

    @Test
    fun installButtonCopyReflectsV060OnDevicePatching() {
        val strings = loadStringResources()
        val buttonText = strings["btn_apply_fixes_install"]
        assertNotNull("btn_apply_fixes_install string must exist", buttonText)
        val value = buttonText!!

        assertFalse(
            "v0.6.0 install button must not claim unpatched install: $value",
            value.contains("Unpatched", ignoreCase = true)
        )
        assertTrue(
            "v0.6.0 install button must reference applying fixes: $value",
            value.contains("Apply Fixes", ignoreCase = true)
        )
    }

    @Test
    fun yellowTriageDescriptionReflectsV060OnDevicePatching() {
        val strings = loadStringResources()
        val desc = strings["triage_yellow_desc"]
        assertNotNull("triage_yellow_desc string must exist", desc)
        val value = desc!!

        assertTrue(
            "triage_yellow_desc must reference v0.6.0 on-device patching: $value",
            value.contains("v0.6.0") && value.contains("shim.dex v2")
        )
        assertTrue(
            "triage_yellow_desc must reference Shizuku delivery: $value",
            value.contains("Shizuku", ignoreCase = true)
        )
    }

    @Test
    fun togglesNoticeReflectsLiveV060PatchOptions() {
        val strings = loadStringResources()
        val notice = strings["toggles_v060_notice"]
        assertNotNull("toggles_v060_notice string must exist", notice)
        val value = notice!!

        assertTrue(
            "toggles_v060_notice must mention v0.6.0 and shim.dex v2: $value",
            value.contains("v0.6.0") && value.contains("shim.dex v2")
        )
    }

    @Test
    fun uiStateAndViewModelPresetContractRemainBackwardCompatible() {
        val initial = ApkReviveUiState()
        assertFalse(initial.expandAspectRatio)
        assertFalse(initial.lock60Hz)
        assertFalse(initial.expandCutout)
        assertNull(initial.apkMetadata)
        assertNull(initial.triageResult)

        val viewModel = ApkReviveViewModel(testDispatcher)
        val preset = ApkMetadata(
            packageName = "com.legacy.physicsgame",
            targetSdk = 22,
            minSdk = 16,
            abis = listOf("arm64-v8a"),
            elfLoadAlign64bit = 16384L,
            sizeBytes = 4_000_000L,
            isNonResizeable = true,
            hasFixedPhysics = true
        )
        val profile = DeviceProfile(
            osApiLevel = 35,
            installFloor = 24,
            supportedAbis = listOf("arm64-v8a"),
            pageSizeBytes = 16384L,
            isWidescreen = true,
            isHighRefresh = true
        )

        viewModel.onPresetSelected(preset, "Legacy Physics Game", profile)

        val state = viewModel.uiState.value
        assertEquals(Verdict.YELLOW, state.triageResult?.verdict)
        assertTrue(state.triageResult?.requiredTransforms?.contains("EXPAND_ASPECT_RATIO") == true)
        assertTrue(state.triageResult?.requiredTransforms?.contains("LOCK_60HZ_DISPLAY_MODE") == true)
        assertTrue(state.expandAspectRatio)
        assertTrue(state.lock60Hz)

        viewModel.onToggleAspectRatio(false)
        viewModel.onToggleLock60Hz(false)
        viewModel.onToggleCutout(true)
        assertFalse(viewModel.uiState.value.expandAspectRatio)
        assertFalse(viewModel.uiState.value.lock60Hz)
        assertTrue(viewModel.uiState.value.expandCutout)
    }
}
