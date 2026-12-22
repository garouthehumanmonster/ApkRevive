package com.apkrevive.installer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShizukuPermissionGrantTest {

    @Test
    fun filterAndBuildCommandsAllowlistsOnlyDangerousPermissionsAndAddsLegacyStorage() {
        val requested = listOf(
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.INTERNET",
            "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.CAMERA",
            "android.permission.CAMERA"
        )

        val filtered = ShizukuPermissionGranter.filterGrantablePermissions(requested)
        assertEquals(
            listOf("android.permission.READ_EXTERNAL_STORAGE", "android.permission.CAMERA"),
            filtered
        )

        val commands = ShizukuPermissionGranter.buildGrantCommands("com.legacy.game", requested)
        assertEquals(
            listOf(
                listOf("pm", "grant", "com.legacy.game", "android.permission.READ_EXTERNAL_STORAGE"),
                listOf("pm", "grant", "com.legacy.game", "android.permission.CAMERA"),
                listOf("appops", "set", "com.legacy.game", "LEGACY_STORAGE", "allow")
            ),
            commands
        )
    }

    @Test
    fun rejectInvalidPackageNamesAgainstShellInjection() {
        assertTrue(ShizukuPermissionGranter.validatePackageName("com.example.legacy_app1"))
        assertFalse(ShizukuPermissionGranter.validatePackageName("com.example;rm -rf /"))
        assertFalse(ShizukuPermissionGranter.validatePackageName("../evil"))
        assertFalse(ShizukuPermissionGranter.validatePackageName("singleword"))

        val results = ShizukuPermissionGranter.grantPermissions(
            "com.bad;id",
            listOf("android.permission.CAMERA")
        ) { _ -> error("runner must not be called for invalid package") }
        assertEquals(1, results.size)
        assertFalse(results[0].granted)
    }

    @Test
    fun grantPermissionsReportsPerCommandOutcomes() {
        val calls = mutableListOf<List<String>>()
        val results = ShizukuPermissionGranter.grantPermissions(
            "com.legacy.game",
            listOf("android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.RECORD_AUDIO")
        ) { cmd ->
            calls.add(cmd)
            if (cmd.any { it.contains("RECORD_AUDIO") }) 1 to "SecurityException" else 0 to ""
        }

        assertEquals(3, calls.size)
        assertEquals(3, results.size)
        assertTrue(results[0].granted)
        assertFalse(results[1].granted)
        assertEquals("SecurityException", results[1].errorReason)
        assertTrue(results[2].granted)
        assertEquals("appops:LEGACY_STORAGE", results[2].permission)
    }
}
