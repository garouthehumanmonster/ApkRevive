package com.apkrevive.installer

import rikka.shizuku.Shizuku

enum class DeliveryMode {
    SHIZUKU_INSTALL,
    STANDARD_INSTALL,
    EXPORT_APK
}

data class PermissionGrantResult(
    val permission: String,
    val granted: Boolean,
    val errorReason: String? = null
)

object ShizukuPermissionGranter {

    private val SAFE_PACKAGE_REGEX = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")

    val LEGACY_STORAGE_PERMISSIONS: Set<String> = setOf(
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE"
    )

    val GRANTABLE_DANGEROUS_PERMISSIONS: Set<String> = setOf(
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
        "android.permission.READ_PHONE_STATE",
        "android.permission.CALL_PHONE",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.BODY_SENSORS"
    )

    fun validatePackageName(packageName: String): Boolean =
        SAFE_PACKAGE_REGEX.matches(packageName)

    fun filterGrantablePermissions(requested: Collection<String>): List<String> =
        requested.distinct().filter { it in GRANTABLE_DANGEROUS_PERMISSIONS }

    fun buildGrantCommands(packageName: String, permissions: Collection<String>): List<List<String>> {
        require(validatePackageName(packageName)) { "Invalid package name: $packageName" }
        val filtered = filterGrantablePermissions(permissions)
        val commands = mutableListOf<List<String>>()
        for (perm in filtered) {
            commands.add(listOf("pm", "grant", packageName, perm))
        }
        if (filtered.any { it in LEGACY_STORAGE_PERMISSIONS }) {
            commands.add(listOf("appops", "set", packageName, "LEGACY_STORAGE", "allow"))
        }
        return commands
    }

    fun grantPermissions(
        packageName: String,
        permissions: Collection<String>,
        commandRunner: (List<String>) -> Pair<Int, String> = ::runShizukuCommand
    ): List<PermissionGrantResult> {
        if (!validatePackageName(packageName)) {
            return listOf(
                PermissionGrantResult(
                    permission = packageName,
                    granted = false,
                    errorReason = "Invalid package name"
                )
            )
        }
        val filtered = filterGrantablePermissions(permissions)
        val results = mutableListOf<PermissionGrantResult>()
        for (perm in filtered) {
            val (exitCode, output) = commandRunner(listOf("pm", "grant", packageName, perm))
            results.add(
                PermissionGrantResult(
                    permission = perm,
                    granted = exitCode == 0,
                    errorReason = if (exitCode == 0) null else output.ifBlank { "exit $exitCode" }
                )
            )
        }
        if (filtered.any { it in LEGACY_STORAGE_PERMISSIONS }) {
            val (exitCode, output) = commandRunner(listOf("appops", "set", packageName, "LEGACY_STORAGE", "allow"))
            results.add(
                PermissionGrantResult(
                    permission = "appops:LEGACY_STORAGE",
                    granted = exitCode == 0,
                    errorReason = if (exitCode == 0) null else output.ifBlank { "exit $exitCode" }
                )
            )
        }
        return results
    }

    private fun runShizukuCommand(args: List<String>): Pair<Int, String> {
        if (!ShizukuPackageInstallerBridge.isShizukuPermissionGranted()) {
            return -1 to "Shizuku permission not granted"
        }
        return try {
            val newProcessMethod = Shizuku::class.java.getDeclaredMethod(
                "newProcess",
                Array<String>::class.java,
                Array<String>::class.java,
                String::class.java
            )
            newProcessMethod.isAccessible = true
            val process = newProcessMethod.invoke(null, args.toTypedArray(), null, null) as Process
            val exitCode = process.waitFor()
            val stdout = process.inputStream.bufferedReader().use { it.readText() }.trim()
            val stderr = process.errorStream.bufferedReader().use { it.readText() }.trim()
            exitCode to stderr.ifBlank { stdout }
        } catch (t: Throwable) {
            -1 to (t.message ?: t.javaClass.simpleName)
        }
    }
}
