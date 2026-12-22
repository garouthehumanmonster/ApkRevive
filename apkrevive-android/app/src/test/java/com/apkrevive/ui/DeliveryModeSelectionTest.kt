package com.apkrevive.ui

import com.apkrevive.installer.DeliveryMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DeliveryModeSelectionTest {

    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun recommendsShizukuWhenAuthorizedOtherwiseStandard() {
        val vm = ApkReviveViewModel(testDispatcher)
        assertEquals(
            DeliveryMode.SHIZUKU_INSTALL,
            vm.resolveRecommendedDeliveryMode(shizukuAuthorized = true, targetSdk = 22, hostFloor = 24)
        )
        assertEquals(
            DeliveryMode.STANDARD_INSTALL,
            vm.resolveRecommendedDeliveryMode(shizukuAuthorized = false, targetSdk = 22, hostFloor = 24)
        )
    }

    @Test
    fun togglesBumpTargetSdkAndDeliveryMode() {
        val vm = ApkReviveViewModel(testDispatcher)
        assertFalse(vm.uiState.value.bumpTargetSdk)
        assertEquals(DeliveryMode.SHIZUKU_INSTALL, vm.uiState.value.deliveryMode)

        vm.onToggleBumpTargetSdk(true)
        vm.onSelectDeliveryMode(DeliveryMode.EXPORT_APK)
        assertTrue(vm.uiState.value.bumpTargetSdk)
        assertEquals(DeliveryMode.EXPORT_APK, vm.uiState.value.deliveryMode)
    }
}
