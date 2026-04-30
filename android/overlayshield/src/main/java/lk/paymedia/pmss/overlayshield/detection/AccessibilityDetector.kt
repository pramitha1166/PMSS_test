/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.view.accessibility.AccessibilityManager
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Detects potentially abusive accessibility services that could read
 * screen content, perform gestures, or inject events.
 *
 * Accessibility services are a powerful Android framework mechanism
 * that, when abused, can:
 * - Read all screen content including passwords and PINs
 * - Perform gestures and clicks on behalf of the user
 * - Intercept and inject input events
 * - Control the device remotely (RAT functionality)
 *
 * ## Detection Strategy
 *
 * 1. Enumerate all enabled accessibility services via [AccessibilityManager].
 * 2. Classify each service as system or third-party.
 * 3. Flag services with dangerous capability combinations.
 * 4. Compare against a configurable whitelist of trusted packages.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe.
 *
 * @param context The application context.
 * @param trustedPackages Set of package names that should not be flagged
 *     even if they have dangerous capabilities.
 */
internal class AccessibilityDetector(
    private val context: Context,
    private val trustedPackages: Set<String>
) {

    private val accessibilityManager: AccessibilityManager? =
        context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager

    private val packageManager: PackageManager = context.packageManager

    /**
     * Performs a full accessibility service detection scan.
     *
     * Enumerates all enabled accessibility services, identifies those
     * that are non-system and not in the trusted whitelist, and flags
     * services with dangerous capability combinations.
     *
     * @return An [AccessibilityDetectionResult] with the list of
     *     flagged services and summary flags.
     */
    fun detect(): AccessibilityDetectionResult {
        val flaggedServices = mutableListOf<FlaggedService>()

        try {
            val enabledServices = getEnabledAccessibilityServices()

            for (serviceInfo in enabledServices) {
                val packageName = serviceInfo.resolveInfo?.serviceInfo?.packageName ?: continue
                val serviceName = serviceInfo.resolveInfo?.serviceInfo?.name ?: "unknown"

                // Skip trusted packages
                if (packageName in trustedPackages) {
                    PMSSLogger.d(TAG, "Skipping trusted accessibility service: $packageName")
                    continue
                }

                // Check if system app
                val isSystem = isSystemAccessibilityService(packageName)
                if (isSystem) {
                    continue
                }

                // Analyse capabilities
                val capabilities = analyseCapabilities(serviceInfo)
                val threatLevel = assessThreatLevel(capabilities)

                if (threatLevel != ThreatLevel.NONE) {
                    flaggedServices.add(
                        FlaggedService(
                            packageName = packageName,
                            serviceName = serviceName,
                            capabilities = capabilities,
                            threatLevel = threatLevel,
                            canRetrieveWindowContent = capabilities.canRetrieveWindowContent,
                            canPerformGestures = capabilities.canPerformGestures,
                            canRequestTouchExploration = capabilities.canRequestTouchExploration,
                            canControlMagnification = capabilities.canControlMagnification
                        )
                    )
                    PMSSLogger.w(TAG, "Flagged accessibility service: $packageName " +
                        "(threat=$threatLevel, capabilities=$capabilities)")
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error during accessibility detection scan", e)
        }

        val hasDangerousServices = flaggedServices.any {
            it.threatLevel == ThreatLevel.HIGH || it.threatLevel == ThreatLevel.CRITICAL
        }

        return AccessibilityDetectionResult(
            flaggedServices = flaggedServices,
            hasDangerousServices = hasDangerousServices,
            totalEnabledServices = getEnabledServiceCount()
        )
    }

    /**
     * Quick check: returns `true` if any non-trusted, non-system
     * accessibility service with dangerous capabilities is enabled.
     *
     * @return `true` if a potentially abusive service is detected.
     */
    fun hasDangerousServices(): Boolean {
        return try {
            val enabledServices = getEnabledAccessibilityServices()
            enabledServices.any { serviceInfo ->
                val packageName = serviceInfo.resolveInfo?.serviceInfo?.packageName ?: return@any false
                if (packageName in trustedPackages || isSystemAccessibilityService(packageName)) {
                    return@any false
                }
                val capabilities = analyseCapabilities(serviceInfo)
                val threatLevel = assessThreatLevel(capabilities)
                threatLevel == ThreatLevel.HIGH || threatLevel == ThreatLevel.CRITICAL
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error checking for dangerous accessibility services", e)
            false
        }
    }

    /**
     * Returns the list of currently enabled accessibility services.
     *
     * @return List of [AccessibilityServiceInfo] for enabled services.
     */
    internal fun getEnabledAccessibilityServices(): List<AccessibilityServiceInfo> {
        return try {
            accessibilityManager?.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            ) ?: emptyList()
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to enumerate accessibility services", e)
            emptyList()
        }
    }

    /**
     * Returns the total count of enabled accessibility services.
     */
    private fun getEnabledServiceCount(): Int {
        return try {
            accessibilityManager?.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            )?.size ?: 0
        } catch (e: Exception) {
            0
        }
    }

    /**
     * Checks if an accessibility service is a system application.
     *
     * @param packageName The package name of the service.
     * @return `true` if the service is part of the system image.
     */
    internal fun isSystemAccessibilityService(packageName: String): Boolean {
        return try {
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getApplicationInfo(
                    packageName,
                    PackageManager.ApplicationInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(packageName, 0)
            }
            (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        } catch (e: PackageManager.NameNotFoundException) {
            PMSSLogger.d(TAG, "Package not found: $packageName")
            false
        }
    }

    /**
     * Analyses the capabilities declared by an accessibility service.
     *
     * @param serviceInfo The service info to analyse.
     * @return A [ServiceCapabilities] summary.
     */
    internal fun analyseCapabilities(
        serviceInfo: AccessibilityServiceInfo
    ): ServiceCapabilities {
        val capabilities = serviceInfo.capabilities

        val canRetrieveWindowContent = (capabilities and
            AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0

        val canPerformGestures = (capabilities and
            AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES) != 0

        val canRequestTouchExploration = (capabilities and
            AccessibilityServiceInfo.CAPABILITY_CAN_REQUEST_TOUCH_EXPLORATION) != 0

        val canControlMagnification = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            (capabilities and
                AccessibilityServiceInfo.CAPABILITY_CAN_CONTROL_MAGNIFICATION) != 0
        } else {
            false
        }

        val canRequestFingerprint = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            (capabilities and
                AccessibilityServiceInfo.CAPABILITY_CAN_REQUEST_FINGERPRINT_GESTURES) != 0
        } else {
            false
        }

        val canTakeScreenshot = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            (capabilities and
                AccessibilityServiceInfo.CAPABILITY_CAN_TAKE_SCREENSHOT) != 0
        } else {
            false
        }

        return ServiceCapabilities(
            canRetrieveWindowContent = canRetrieveWindowContent,
            canPerformGestures = canPerformGestures,
            canRequestTouchExploration = canRequestTouchExploration,
            canControlMagnification = canControlMagnification,
            canRequestFingerprint = canRequestFingerprint,
            canTakeScreenshot = canTakeScreenshot
        )
    }

    /**
     * Assesses the threat level of a service based on its capabilities.
     *
     * The most dangerous combination is a service that can both
     * retrieve window content AND perform gestures, as this allows
     * full remote control of the device.
     *
     * @param capabilities The service capabilities to assess.
     * @return The assessed [ThreatLevel].
     */
    internal fun assessThreatLevel(capabilities: ServiceCapabilities): ThreatLevel {
        // Critical: can read screen AND control the device AND take screenshots
        if (capabilities.canRetrieveWindowContent &&
            capabilities.canPerformGestures &&
            capabilities.canTakeScreenshot
        ) {
            return ThreatLevel.CRITICAL
        }

        // High: can read screen content AND perform gestures (RAT capability)
        if (capabilities.canRetrieveWindowContent && capabilities.canPerformGestures) {
            return ThreatLevel.HIGH
        }

        // Medium: can read screen content OR perform gestures
        if (capabilities.canRetrieveWindowContent || capabilities.canPerformGestures) {
            return ThreatLevel.MEDIUM
        }

        // Low: has touch exploration or magnification only
        if (capabilities.canRequestTouchExploration || capabilities.canControlMagnification) {
            return ThreatLevel.LOW
        }

        return ThreatLevel.NONE
    }

    /**
     * Summary of an accessibility service's declared capabilities.
     */
    data class ServiceCapabilities(
        val canRetrieveWindowContent: Boolean,
        val canPerformGestures: Boolean,
        val canRequestTouchExploration: Boolean,
        val canControlMagnification: Boolean,
        val canRequestFingerprint: Boolean,
        val canTakeScreenshot: Boolean
    )

    /**
     * Threat level assessment for an accessibility service.
     */
    enum class ThreatLevel {
        /** No detectable threat. */
        NONE,
        /** Minimal capabilities; unlikely to be abusive. */
        LOW,
        /** Has screen reading or gesture capabilities individually. */
        MEDIUM,
        /** Can both read screen content and perform gestures. */
        HIGH,
        /** Full device control including screenshots. */
        CRITICAL
    }

    /**
     * Result of an accessibility detection scan.
     *
     * @property flaggedServices List of non-system, non-trusted services
     *     with notable capabilities.
     * @property hasDangerousServices `true` if any service has HIGH
     *     or CRITICAL threat level.
     * @property totalEnabledServices Total number of enabled accessibility
     *     services (including system and trusted).
     */
    data class AccessibilityDetectionResult(
        val flaggedServices: List<FlaggedService>,
        val hasDangerousServices: Boolean,
        val totalEnabledServices: Int
    )

    /**
     * Information about a flagged accessibility service.
     *
     * @property packageName The package name of the service.
     * @property serviceName The fully qualified service class name.
     * @property capabilities The declared capabilities of the service.
     * @property threatLevel The assessed threat level.
     * @property canRetrieveWindowContent Convenience flag: can read screen.
     * @property canPerformGestures Convenience flag: can simulate gestures.
     * @property canRequestTouchExploration Convenience flag: touch exploration.
     * @property canControlMagnification Convenience flag: magnification control.
     */
    data class FlaggedService(
        val packageName: String,
        val serviceName: String,
        val capabilities: ServiceCapabilities,
        val threatLevel: ThreatLevel,
        val canRetrieveWindowContent: Boolean,
        val canPerformGestures: Boolean,
        val canRequestTouchExploration: Boolean,
        val canControlMagnification: Boolean
    )

    companion object {
        private const val TAG = "AccessibilityDetector"
    }
}
