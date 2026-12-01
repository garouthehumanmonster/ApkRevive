package com.apkrevive.core

object TriageEvaluator {

    val BIONIC_GREYLIST = setOf(
        "libandroid_runtime.so",
        "libcutils.so",
        "libcrypto.so",
        "libssl.so"
    )

    val PUBLIC_SYSTEM_LIBRARIES = setOf(
        "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so",
        "libandroid.so", "libjnigraphics.so", "libEGL.so", "libGLESv1_CM.so",
        "libGLESv2.so", "libGLESv3.so", "libOpenSLES.so", "libOpenMAXAL.so",
        "libvulkan.so", "libmediandk.so", "libaaudio.so", "libstdc++.so"
    )

    val DEPRECATED_PERMISSIONS = mapOf(
        "android.permission.WRITE_EXTERNAL_STORAGE" to "Use MediaStore API or Storage Access Framework (SAF).",
        "android.permission.READ_PHONE_STATE" to "Restricted hardware ID access; use Android ID or app-generated UUID.",
        "android.permission.GET_TASKS" to "Deprecated in API 21; use ActivityManager.getRunningAppProcesses().",
        "android.permission.PROCESS_OUTGOING_CALLS" to "Deprecated in API 29; use CallScreeningService.",
        "android.permission.USE_FINGERPRINT" to "Deprecated in API 28; use androidx.biometric.BiometricPrompt.",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Restricted overlay permission; requires user grant via Settings."
    )

    val DANGEROUS_PERMISSIONS = setOf(
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
        "android.permission.READ_PHONE_STATE",
        "android.permission.CALL_PHONE",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.ADD_VOICEMAIL",
        "android.permission.USE_SIP",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.BODY_SENSORS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_WAP_PUSH",
        "android.permission.RECEIVE_MMS",
        "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.ACCESS_MEDIA_LOCATION"
    )

    val TRANSFORM_RISK_LEVELS = mapOf(
        "INJECT_USES_LIBRARY_APACHE_HTTP" to "LOW",
        "SET_HAS_CODE_TRUE" to "MEDIUM",
        "LOCK_60HZ_DISPLAY_MODE" to "MEDIUM",
        "EXPAND_ASPECT_RATIO" to "HIGH",
        "PAGE_SIZE_COMPAT" to "HIGH",
        "BUMP_TARGET_SDK" to "MEDIUM",
        "STANDALONE_INSTALL" to "LOW"
    )

    private val ABIS_32BIT = setOf("armeabi-v7a", "armeabi", "x86", "mips")
    private val ABIS_64BIT = setOf("arm64-v8a", "x86_64")
    private val STORAGE_PERMISSIONS = setOf(
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE"
    )

    fun evaluateTriage(
        apkMeta: ApkMetadata,
        deviceProfile: DeviceProfile,
        bumpTargetSdk: Int? = null
    ): TriageResult {
        val targetSdk = apkMeta.targetSdk
        val apkAbis = apkMeta.abis.toSet()
        val elfLoadAlign = apkMeta.elfLoadAlign64bit
        val privateLibs = apkMeta.privateLibs
        val usesApacheHttp = apkMeta.usesApacheHttp
        val hasCode = apkMeta.hasCode
        val isNonResizeable = apkMeta.isNonResizeable
        val hasFixedPhysics = apkMeta.hasFixedPhysics
        val hasSelfSigCheck = apkMeta.hasSelfSigCheck
        val hasDrm = apkMeta.hasDrm
        val apkSize = apkMeta.sizeBytes

        val deviceSdk = deviceProfile.osApiLevel
        val deviceFloor = deviceProfile.installFloor
        val deviceAbis = deviceProfile.supportedAbis.toSet()
        val devicePageSize = deviceProfile.pageSizeBytes
        val deviceIsWidescreen = deviceProfile.isWidescreen
        val deviceIsHighRefresh = deviceProfile.isHighRefresh

        val warnings = mutableListOf<String>()
        val requiredTransforms = mutableListOf<String>()

        if (apkMeta.isSplitApk) {
            return TriageResult(
                verdict = Verdict.RED,
                reason = TriageSignal.SPLIT_APK_UNSUPPORTED,
                details = "Split APKs cannot be modernized independently. Modernize the base APK.",
                warnings = warnings,
                requiredTransforms = emptyList()
            )
        }

        if (apkAbis.isNotEmpty()) {
            val matchingAbis = apkAbis.intersect(deviceAbis)
            if (matchingAbis.isEmpty()) {
                val isApk32Bit = apkAbis.all { it in ABIS_32BIT }
                val isDevice64Bit = deviceAbis.all { it in ABIS_64BIT }
                if (isApk32Bit && isDevice64Bit) {
                    warnings.add(
                        "WARN_32BIT_ONLY_ON_64BIT: Application bundles only 32-bit native libraries (${apkAbis.sorted()}), " +
                            "but target device supports only 64-bit ABIs (${deviceAbis.sorted()})."
                    )
                }
                return TriageResult(
                    verdict = Verdict.RED,
                    reason = TriageSignal.INCOMPATIBLE_DEVICE_ABI,
                    details = "APK ABIs ${apkMeta.abis.sorted()} do not match device ABIs ${deviceProfile.supportedAbis.sorted()}",
                    warnings = warnings,
                    requiredTransforms = emptyList()
                )
            }
        }

        if (apkMeta.hiddenApiReflections.isNotEmpty() && deviceSdk >= 28) {
            warnings.add(
                "WARN_HIDDEN_API_REFLECTION: Non-SDK / hidden Android API reflection detected (${apkMeta.hiddenApiReflections.distinct().sorted()})."
            )
        }

        if (apkMeta.usesGles1) {
            warnings.add(
                "WARN_GLES1_DEPRECATED: Application depends on legacy OpenGL ES 1.x APIs or libraries (libGLESv1_CM)."
            )
        }

        if (apkMeta.deadSdks.isNotEmpty()) {
            warnings.add(
                "WARN_DEAD_SDKS: Defunct or sunset legacy SDKs detected (${apkMeta.deadSdks.distinct().sorted()})."
            )
        }

        if (apkMeta.hasTextrel || apkMeta.textrelLibs.isNotEmpty()) {
            val textrelNames = apkMeta.textrelLibs.distinct().sorted()
            val libStr = if (textrelNames.isNotEmpty()) " ($textrelNames)" else ""
            warnings.add(
                "WARN_TEXTREL: Native library containing text relocations (DT_TEXTREL) detected$libStr. " +
                    "Android 6.0+ (API 23+) dynamic linker refuses to load binaries with text relocations for security (W^X memory policy)."
            )
            if (deviceSdk >= 23) {
                return TriageResult(
                    verdict = Verdict.RED,
                    reason = TriageSignal.INCOMPATIBLE_TEXTREL,
                    details = "Native library containing text relocations (DT_TEXTREL) is forbidden on Android 6.0+ (API $deviceSdk): " +
                        if (textrelNames.isNotEmpty()) textrelNames.toString() else "unknown library",
                    warnings = warnings,
                    requiredTransforms = emptyList()
                )
            }
        }

        val usesCleartext = apkMeta.usesCleartextTraffic
        val hasNsc = apkMeta.hasNetworkSecurityConfig
        val shouldWarnCleartext = (
            targetSdk >= 28 &&
                deviceSdk >= 28 &&
                (usesCleartext == false || (usesCleartext == null && !hasNsc))
            ) || (usesCleartext == false)
        if (shouldWarnCleartext) {
            warnings.add("WARN_CLEARTEXT: Cleartext HTTP traffic is blocked by default on Android 9+ (API 28+).")
        }

        if (apkMeta.legacyTlsProtocols.isNotEmpty()) {
            warnings.add(
                "WARN_LEGACY_TLS: Deprecated TLS protocol references (${apkMeta.legacyTlsProtocols.distinct().sorted()}) detected."
            )
        }

        val hasStoragePerms = apkMeta.permissions.any { it in STORAGE_PERMISSIONS }
        val isScopedStorageRisk = (
            targetSdk >= 30 &&
                deviceSdk >= 30 &&
                (hasStoragePerms || apkMeta.hasRequestLegacyExternalStorage)
            ) || (deviceSdk >= 30 && (apkMeta.accessesScopedStoragePaths || apkMeta.hasObb))
        if (isScopedStorageRisk) {
            warnings.add(
                "WARN_SCOPED_STORAGE_OBB: Application requests external storage permissions, declares legacy storage request, " +
                    "or accesses external storage/OBB paths on Android 11+ (API 30+)."
            )
        }

        val foundDeprecated = apkMeta.permissions.filter { it in DEPRECATED_PERMISSIONS }.distinct().sorted()
        if (foundDeprecated.isNotEmpty()) {
            val remediationsText = foundDeprecated.joinToString("; ") { "$it: ${DEPRECATED_PERMISSIONS[it]}" }
            warnings.add(
                "WARN_DEPRECATED_PERMISSIONS: Deprecated or restricted permissions detected: $foundDeprecated. Remediation: $remediationsText"
            )
        }

        val effectiveTargetSdk = bumpTargetSdk ?: targetSdk
        val bionicIsolationActive = effectiveTargetSdk >= 24 && deviceSdk >= 24
        if (privateLibs.isNotEmpty()) {
            val blockedLibs = mutableListOf<String>()
            for (lib in privateLibs) {
                if (lib in PUBLIC_SYSTEM_LIBRARIES) {
                    continue
                }
                if (!bionicIsolationActive && lib in BIONIC_GREYLIST) {
                    continue
                }
                blockedLibs.add(lib)
            }

            if (blockedLibs.isNotEmpty()) {
                return TriageResult(
                    verdict = Verdict.RED,
                    reason = TriageSignal.UNRESOLVABLE_SYSTEM_LIBRARY,
                    details = "Blocked private platform libraries: $blockedLibs (effective targetSdk=$effectiveTargetSdk)",
                    warnings = warnings,
                    requiredTransforms = emptyList()
                )
            }
        }

        val has64BitNative = apkAbis.intersect(ABIS_64BIT).isNotEmpty()
        val elf16kbStatus = apkMeta.elf16kbStatus
        val hasInvalidElf = apkMeta.hasInvalidElfLayout
        val forcePageSizeCompat = apkMeta.forcePageSizeCompat
        var has16kbAdvisory = false

        val is16kbKernelApplicable = has64BitNative &&
            deviceSdk >= 35 &&
            devicePageSize == 16384L &&
            elf16kbStatus != "ALIGNED" &&
            elf16kbStatus != "EXEMPT" &&
            (elf16kbStatus == "COMPAT_ONLY" ||
                elf16kbStatus == "UNSAFE" ||
                (elfLoadAlign != null && elfLoadAlign < 16384L) ||
                hasInvalidElf)

        if (is16kbKernelApplicable || (devicePageSize == 16384L && (elf16kbStatus == "UNSAFE" || hasInvalidElf))) {
            if (elf16kbStatus == "UNSAFE" || hasInvalidElf) {
                val detailMsg = if (deviceSdk < 36) {
                    "64-bit ELF has invalid or <16KB segment alignment on 16KB kernel (OS API=$deviceSdk < 36)"
                } else {
                    "64-bit ELF has invalid or <16KB segment alignment: fake header patch with colliding 16KB pages cannot run safely on 16KB kernel"
                }
                return TriageResult(
                    verdict = Verdict.RED,
                    reason = TriageSignal.INCOMPATIBLE_PAGE_SIZE,
                    details = detailMsg,
                    warnings = warnings,
                    requiredTransforms = emptyList()
                )
            }

            if (deviceSdk < 36) {
                return TriageResult(
                    verdict = Verdict.RED,
                    reason = TriageSignal.INCOMPATIBLE_PAGE_SIZE,
                    details = "64-bit ELF has invalid or <16KB segment alignment on 16KB kernel (OS API=$deviceSdk < 36)",
                    warnings = warnings,
                    requiredTransforms = emptyList()
                )
            } else if (forcePageSizeCompat) {
                requiredTransforms.add("PAGE_SIZE_COMPAT")
            } else {
                has16kbAdvisory = true
                warnings.add(
                    "WARN_PAGE_SIZE_COMPAT_ADVISORY: 16KB kernel detected on API >= 36; " +
                        "platform OS compatibility mode handles 4KB ELF alignment dynamically without binary transformation."
                )
            }
        }

        if (elf16kbStatus == "EXEMPT") {
            warnings.add(
                "WARN_ELF_EXEMPT: 32-bit ELF binaries or non-target machines are exempt from 16KB page alignment checks."
            )
        }

        if (targetSdk >= 28 && deviceSdk >= 28 && usesApacheHttp && !apkMeta.hasApacheLibraryDecl) {
            requiredTransforms.add("INJECT_USES_LIBRARY_APACHE_HTTP")
        }

        if (!hasCode && ("PAGE_SIZE_COMPAT" in requiredTransforms || hasFixedPhysics || isNonResizeable)) {
            requiredTransforms.add("SET_HAS_CODE_TRUE")
        }

        if (isNonResizeable && deviceIsWidescreen) {
            requiredTransforms.add("EXPAND_ASPECT_RATIO")
        }

        if (hasFixedPhysics && deviceIsHighRefresh) {
            requiredTransforms.add("LOCK_60HZ_DISPLAY_MODE")
        }

        if (hasDrm) {
            warnings.add("DRM_DETECTED (Informational: unmodified install will not bypass license)")
        }
        if (apkMeta.staticRemovedApis.isNotEmpty()) {
            warnings.add("STATIC_REMOVED_APIS_REFERENCED: ${apkMeta.staticRemovedApis}")
        }

        if (bumpTargetSdk != null && bumpTargetSdk >= 23) {
            val dangerousMatches = apkMeta.permissions
                .filter { it in DANGEROUS_PERMISSIONS || "android.permission.$it" in DANGEROUS_PERMISSIONS }
                .distinct()
                .sorted()
            if (dangerousMatches.isNotEmpty()) {
                warnings.add(
                    "WARN_RUNTIME_PERMISSIONS_ON_BUMP: targetSdkVersion bumped to $bumpTargetSdk (>= 23). " +
                        "Dangerous permissions ($dangerousMatches) become runtime permissions."
                )
            }
        }

        if (bumpTargetSdk != null && bumpTargetSdk != targetSdk) {
            requiredTransforms.add("BUMP_TARGET_SDK")
        }

        val targetAbi = if ("x86_64" in deviceAbis) {
            "x86_64"
        } else if ("arm64-v8a" in deviceAbis) {
            "arm64-v8a"
        } else {
            null
        }
        val pageSizeVerified = if ("PAGE_SIZE_COMPAT" in requiredTransforms || has16kbAdvisory) {
            deviceSdk == 37 && targetAbi == "x86_64"
        } else {
            true
        }

        if (requiredTransforms.isNotEmpty()) {
            val risks = requiredTransforms.associateWith { TRANSFORM_RISK_LEVELS[it] ?: "MEDIUM" }
            if (apkSize > 2L * 1024L * 1024L * 1024L) {
                return TriageResult(
                    verdict = Verdict.RED,
                    reason = TriageSignal.EXCEEDS_2GB_LIMIT_FOR_REPACKING,
                    details = "Archive size $apkSize exceeds 2GB container repacker limit",
                    warnings = warnings,
                    requiredTransforms = requiredTransforms,
                    installMethod = null,
                    transformRisks = risks,
                    pageSizeCompatVerified = pageSizeVerified
                )
            }

            if (hasSelfSigCheck) {
                return TriageResult(
                    verdict = Verdict.NEEDS_USER_INPUT,
                    reason = TriageSignal.SIGNATURE_VERIFICATION_DETECTED,
                    details = "APK contains self-signature checks; re-signing will alter signature fingerprint",
                    warnings = warnings,
                    requiredTransforms = requiredTransforms,
                    installMethod = null,
                    transformRisks = risks,
                    pageSizeCompatVerified = pageSizeVerified
                )
            }

            return TriageResult(
                verdict = Verdict.YELLOW,
                reason = TriageSignal.MODIFICATION_REQUIRED,
                details = "Requires transforms: $requiredTransforms",
                warnings = warnings,
                requiredTransforms = requiredTransforms,
                installMethod = null,
                transformRisks = risks,
                pageSizeCompatVerified = pageSizeVerified,
                verdictDisplay = if (pageSizeVerified) null else "YELLOW (UNVERIFIED)"
            )
        }

        val isBlockedByFloor = if (bumpTargetSdk != null) {
            effectiveTargetSdk < deviceFloor
        } else {
            (deviceSdk == 34 && effectiveTargetSdk < 23) ||
                (deviceSdk >= 35 && effectiveTargetSdk < 24) ||
                effectiveTargetSdk < deviceFloor
        }
        val installMethod = if (isBlockedByFloor) {
            "BYPASS_LOW_TARGET_SDK_BLOCK"
        } else {
            "DIRECT_INSTALL"
        }

        return TriageResult(
            verdict = Verdict.GREEN,
            reason = TriageSignal.RUNNABLE_UNMODIFIED,
            installMethod = installMethod,
            details = "No transforms needed. Install method: $installMethod (targetSdk=$effectiveTargetSdk, floor=$deviceFloor)",
            warnings = warnings,
            requiredTransforms = emptyList(),
            transformRisks = emptyMap(),
            pageSizeCompatVerified = pageSizeVerified,
            verdictDisplay = if (pageSizeVerified) null else "GREEN (UNVERIFIED)"
        )
    }
}
